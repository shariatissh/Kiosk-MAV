"""Streaming file-by-file sanitisation pipeline with read-back verification, signed manifest and atomic rollback.

Per transfer (executed by a bounded worker pool, see ``worker.py``):

  1. fail-closed gate (healthy engines, deep validator available)
  2. resolve destination + USB device, mount read-only, enumerate, unified pre-flight (``preflight.py``)
  3. for every pre-flight-valid file:
        scratch watermark -> copy USB->scratch with SHA-256 -> deep validation (structure/ffprobe)
        -> optional image CDR -> multi-engine scan -> per-file coverage decision (``verdict.py``)
        -> upload to the destination's hidden .inflight directory + read-back SHA-256 verification
  4. success: manifest + detached Ed25519 signature, atomic promote; any abort: complete rollback
  5. always: scratch cleanup, USB unmount, driver connection closed, heartbeat cleared
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import secrets
import shutil
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.app import __version__, cdr, software_gate
from backend.app.audit import record_audit
from backend.app.config import get_config_manager
from backend.app.db import (
    QuarantineRecord,
    StorageDestination,
    TransferFile,
    TransferSession,
    get_session_factory,
)
from backend.app.pipeline.preflight import LEFT_OUT_VERDICTS, PREFLIGHT_WORKERS, evaluate_preflight
from backend.app.roles import apply_role_to_policy
from backend.app.scanners.registry import (
    check_fail_closed_gate,
    discount_unhealthy,
    get_active_scanners,
    scan_file_multi_engine,
    scan_files_multi_engine,
)
from backend.app.scanners.validator import ValidationStatus, validate_media_file
from backend.app.scanners.verdict import FileVerdict, evaluate_scan_results
from backend.app.storage.base import TransferCancelledError, render_destination_subpath
from backend.app.storage.factory import build_driver_from_row
from backend.app.usb.archives import archive_origin
from backend.app.usb.monitor import collect_selected_files, find_usb_device, mount_usb_readonly, unmount_usb

# I5: one authoritative definition of terminal states (v1's WebSocket forgot aborted_policy).
TERMINAL_STATUSES = frozenset(
    {"completed", "aborted_malware", "aborted_spoof", "aborted_policy", "aborted_user", "failed", "interrupted"}
)
ACTIVE_STATUSES = frozenset({"pending", "queued", "running"})
LIVE_EVENTS = 40  # latest decisions carried in every live message (2.8)


class ProgressHub:
    """Thread-safe live progress broadcaster for WebSocket clients."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._state: dict[str, dict[str, Any]] = {}
        self._subscribers: dict[str, list[tuple[asyncio.AbstractEventLoop, asyncio.Queue]]] = {}

    def publish(self, session_id: str, payload: dict[str, Any]) -> None:
        with self._lock:
            self._state[session_id] = payload
            subs = list(self._subscribers.get(session_id, []))
            if payload.get("status") in TERMINAL_STATUSES and len(self._state) > 500:
                # bounded memory: forget the oldest finished sessions
                for key in list(self._state)[:100]:
                    if self._state[key].get("status") in TERMINAL_STATUSES and key not in self._subscribers:
                        self._state.pop(key, None)
        for loop, queue in subs:
            try:
                loop.call_soon_threadsafe(queue.put_nowait, payload)
            except Exception:
                pass

    def get_latest(self, session_id: str) -> dict[str, Any] | None:
        with self._lock:
            return self._state.get(session_id)

    def subscribe(self, session_id: str, loop: asyncio.AbstractEventLoop) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=100)
        with self._lock:
            self._subscribers.setdefault(session_id, []).append((loop, q))
            latest = self._state.get(session_id)
        if latest:
            try:
                q.put_nowait(latest)
            except Exception:
                pass
        return q

    def unsubscribe(self, session_id: str, queue: asyncio.Queue) -> None:
        with self._lock:
            subs = [(lp, q) for (lp, q) in self._subscribers.get(session_id, []) if q is not queue]
            if subs:
                self._subscribers[session_id] = subs
            else:
                self._subscribers.pop(session_id, None)


class ScratchSpaceError(IOError):
    """Raised when the scratch disk cannot safely hold the next file."""


progress_hub = ProgressHub()
_cancel_flags: dict[str, threading.Event] = {}


def request_cancel_transfer(session_id: str) -> bool:
    from backend.app.pipeline.worker import get_worker_pool

    if get_worker_pool().cancel_queued(session_id):
        _cancel_flags.pop(session_id, None)  # 2.17: it never started, so it is closed here and now
    else:
        ev = _cancel_flags.get(session_id)
        if ev is not None:
            ev.set()
            return True
    db = get_session_factory()()
    try:
        row = db.query(TransferSession).filter(TransferSession.id == session_id).first()
        if row and row.status in ACTIVE_STATUSES:
            row.status = "aborted_user"
            row.status_message = "بررسی را کاربر لغو کرد" if row.kind == "check" else "انتقال را کاربر لغو کرد"
            row.finished_at = datetime.now(timezone.utc)
            db.commit()
            progress_hub.publish(session_id, {
                "session_id": session_id, "kind": row.kind, "status": "aborted_user", "message": row.status_message,
                "total_files": row.total_files, "processed_files": row.processed_files, "clean_files": 0,
                "skipped_junk_files": row.skipped_junk_files, "blocked_policy_files": row.blocked_policy_files,
                "infected_files": row.infected_files, "total_bytes": row.total_bytes, "transferred_bytes": 0,
                "speed_mbps": 0, "eta_seconds": 0,
            })
            return True
    finally:
        db.close()
    return False


def _copy_to_scratch_with_sha256(src: Path, dst: Path, cancel_event: threading.Event | None = None) -> str:
    """Streams bytes from the read-only USB to scratch while hashing (the scratch copy is what gets
    validated, scanned and uploaded, so a USB that changes content mid-transfer cannot race us)."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    h = hashlib.sha256()
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o640)
    try:
        with src.open("rb") as fin, os.fdopen(fd, "wb") as fout:
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    raise TransferCancelledError("Transfer cancelled while reading from USB")
                chunk = fin.read(4 * 1024 * 1024)
                if not chunk:
                    break
                fout.write(chunk)
                h.update(chunk)
    except BaseException:
        dst.unlink(missing_ok=True)
        raise
    st = src.stat()
    os.utime(dst, (st.st_atime, st.st_mtime))
    os.chmod(dst, 0o640)  # group-readable for the AV daemons (clamav/kesl are in the kiosk-mav group)
    return h.hexdigest()


def _quarantine(scratch_file: Path, quarantine_root: Path, session_id: str, rel_path: str, sha256: str) -> tuple[Path, str]:
    from backend.app.quarantine import encrypt_to_vault

    qdir = quarantine_root / session_id
    qpath = qdir / f"{sha256[:16]}_{secrets.token_hex(4)}.kmavq"
    wrapped = encrypt_to_vault(scratch_file, qpath)
    return qpath, wrapped


# 2.11.1: files go to the antivirus engines in groups. A group closes at whichever comes first: this many files,
# this many bytes (never more than a quarter of the scratch folder's free space), or this many seconds spent copying
# it (a slow stick still shows antivirus progress often). A file larger than the byte limit is a group of its own.
SCAN_GROUP_FILES = 64
SCAN_GROUP_BYTES = 256 * 1024 * 1024
SCAN_GROUP_SECONDS = 15.0
# 2.12.3: the first group is small so the first verdicts show within seconds; each next group may be twice as big
# (files, bytes and copy seconds) until the limits above: 8, 16, 32, 64 files; 32, 64, 128, 256 MB; 3, 6, 12, 15 s.
SCAN_GROUP_FIRST_FILES = 8
SCAN_GROUP_FIRST_BYTES = 32 * 1024 * 1024
SCAN_GROUP_FIRST_SECONDS = 3.0


def _group_bytes_cap(scratch_dir: Path, max_usage_percent: float = 100.0) -> int:
    """Adapts to the disk at the start of every group: at most a quarter of the free space and half of what is
    left below the scan policy's scratch usage limit, never more than SCAN_GROUP_BYTES."""
    try:
        u = shutil.disk_usage(scratch_dir)
    except OSError:
        return SCAN_GROUP_BYTES
    room = int(u.total * max_usage_percent / 100) - u.used
    return max(16 * 1024 * 1024, min(SCAN_GROUP_BYTES, u.free // 4, max(0, room) // 2))


def _group_files_cap(scanners: list[Any]) -> int:
    """Groups only help an engine that checks many files with one start (ESET); with none of those every file
    is its own group, as before 2.11.1, so nothing waits on the disk for no gain."""
    return SCAN_GROUP_FILES if any(getattr(s, "checks_groups", lambda: False)() for s in scanners) else 1


def _group_limits(group_no: int, files_cap: int, bytes_cap: int) -> tuple[int, int, float]:
    """Limits of the group_no-th group (0 = first): grows by doubling from the SCAN_GROUP_FIRST_* values up to the
    caps. With files_cap 1 (no engine checks groups) every file stays its own group."""
    grow = 2 ** min(group_no, 16)
    return (max(1, min(files_cap, SCAN_GROUP_FIRST_FILES * grow)),
            min(bytes_cap, SCAN_GROUP_FIRST_BYTES * grow),
            min(SCAN_GROUP_SECONDS, SCAN_GROUP_FIRST_SECONDS * grow))


DESTINATION_RESERVE = 64 * 1024 * 1024  # kept free at the destination for its own housekeeping and the receipt


class _Counters:
    def __init__(self, total_files: int, total_bytes: int) -> None:
        self.total_files = total_files
        self.total_bytes = total_bytes
        self.processed = 0
        self.clean = 0
        self.junk = 0
        self.blocked = 0
        self.infected = 0
        self.transferred = 0


def run_transfer_pipeline(
    session_id: str,
    username: str,
    auth_provider: str,
    device_id: str,
    destination_id: int,
    project_name: str,
    selected_paths: list[str] | None = None,
    user_role: str = "user",
    scope_paths: list[str] | None = None,
) -> None:
    """Executes the full sanitisation pipeline synchronously (inside a worker thread).

    2.17: ``scope_paths`` is what the user picked on the drive when the review ran ([] = the whole drive); the same walk
    gives every file the same name again, and ``selected_paths`` then says which of them to take. Without it,
    ``selected_paths`` are walked directly."""
    cm = get_config_manager()
    cfg = cm.config
    cancel_ev = _cancel_flags.setdefault(session_id, threading.Event())
    db = get_session_factory()()
    policy, role_pol = apply_role_to_policy(user_role, global_policy=cfg.policy, db=db)

    scratch_session_dir = Path(cfg.paths.scratch_dir) / session_id
    quarantine_root = Path(cfg.paths.quarantine_dir)
    storage_driver = None
    storage_started = False
    committed_path = ""  # 2.17: set the moment the files are at the destination; no later error may deny that
    mounted_device = False
    started_monotonic = time.monotonic()
    usb_serial = ""
    c = _Counters(0, 0)
    held_software: list[software_gate.HeldFile] = []  # 2.15: become approval requests only if the transfer completes
    held_codes: set[str] = set()
    # 2.8: live screen. ``stage`` says what happens to the current file; ``events`` are the latest decisions
    # (every outcome, not only clean files) with a sequence number, so a screen that missed a message still
    # gets them from the next one.
    live: dict[str, Any] = {"stage": "prepare", "file": "", "dest": "", "seq": 0, "engines": [],
                            "precheck_done": 0, "precheck_total": 0, "found": 0, "last": 0.0, "scan_started": 0.0,
                            "valid_bytes": 0, "left_bytes": 0, "finished": 0}
    events: deque[dict[str, Any]] = deque(maxlen=LIVE_EVENTS)

    def _emit(status: str, message: str, current_file: str | None = None, destination_path: str | None = None,
              recent_event: dict[str, Any] | None = None, stage: str | None = None) -> None:
        if stage is not None:
            live["stage"] = stage
        if current_file is not None:
            live["file"] = current_file
        if destination_path is not None:
            live["dest"] = destination_path
        if recent_event is not None:
            live["seq"] += 1
            events.append(dict(recent_event, seq=live["seq"]))
        now = time.monotonic()
        live["last"] = now
        elapsed = max(0.1, now - started_monotonic)
        if live["stage"] in ("copy", "content", "antivirus", "save") and not live["scan_started"]:
            live["scan_started"] = now
        # speed and time left count only the scan itself (listing and the quick check are not copying), and the
        # estimate waits until a few files and a few seconds were measured, so it is never a wild guess
        spent = now - live["scan_started"] if live["scan_started"] else 0.0
        bps = c.transferred / spent if spent > 0 else 0.0
        done_bytes = live["valid_bytes"] - live["left_bytes"]  # bytes of files already finished, clean or not
        rate = done_bytes / spent if spent > 0 else 0.0
        eta = (int(live["left_bytes"] / rate) + 1 if rate > 0 and live["left_bytes"] > 0 and live["finished"] >= 3
               and spent >= 3 else 0)
        progress_hub.publish(session_id, {
            "session_id": session_id, "status": status, "message": message, "current_file": live["file"],
            "total_files": c.total_files, "processed_files": c.processed, "clean_files": c.clean,
            "skipped_junk_files": c.junk, "blocked_policy_files": c.blocked, "infected_files": c.infected,
            "total_bytes": c.total_bytes, "transferred_bytes": c.transferred,
            "speed_mbps": round(bps / (1024 * 1024), 2), "eta_seconds": eta,
            "destination_path": live["dest"], "recent_event": recent_event,
            "stage": live["stage"], "engines": live["engines"], "events": list(events), "seq": live["seq"],
            "found_files": live["found"], "precheck_done": live["precheck_done"],
            "precheck_total": live["precheck_total"], "elapsed": round(elapsed, 1),
        })

    def _outcome(path: str, kind: str, size: int = 0, reason: str = "", emit: bool = True) -> None:
        ev: dict[str, Any] = {"path": path, "status": kind, "size_bytes": size}
        if reason:
            ev["reason"] = reason[:300]
        if emit:
            _emit("running", f"{kind}: {path}", recent_event=ev)
        else:
            live["seq"] += 1
            events.append(dict(ev, seq=live["seq"]))

    class _Walk:
        """Progress of the file list and the quick check before copying (throttled to a few messages a second)."""

        def _tick(self, stage: str) -> None:
            if time.monotonic() - live["last"] >= 0.25:
                _emit("running", "", stage=stage)

        def folder(self, path: str) -> None:
            if cancel_ev.is_set():
                raise TransferCancelledError("cancelled while listing files")
            self._tick("list")

        def archive(self, path: str) -> None:
            live["file"] = path
            self._tick("list")

        def found(self, rel: str, size: int) -> None:
            live["found"] += 1
            self._tick("list")

        def reading(self, rel: str) -> None:
            live["file"] = rel

        def decided(self, item: Any, kind: str) -> None:
            if cancel_ev.is_set():
                raise TransferCancelledError("cancelled during the quick check")
            live["precheck_done"] += 1
            self._tick("precheck")

    def _finish_committed(row: TransferSession, path: str, counts: _Counters, exc: Exception) -> None:
        db.rollback()
        row.status = "completed"
        row.status_message = (f"Completed safely: {counts.clean} clean file(s) committed"
                              f" (a later step failed: {exc})")[:4000]
        row.destination_path = path
        row.finished_at = datetime.now(timezone.utc)
        _sync_row(row, heartbeat=False)
        record_audit(action="transfer.completed_with_error", actor=username, severity="ERROR",
                     resource_type="transfer_session", resource_id=session_id,
                     details={"clean_files": counts.clean, "destination_path": path, "error": str(exc)[:2000]})

    def _sync_row(row: TransferSession, heartbeat: bool = True) -> None:
        row.processed_files = c.processed
        row.clean_files = c.clean
        row.skipped_junk_files = c.junk
        row.blocked_policy_files = c.blocked
        row.infected_files = c.infected
        row.transferred_bytes = c.transferred
        if heartbeat:
            row.heartbeat_at = datetime.now(timezone.utc)
        db.commit()

    session_row = db.query(TransferSession).filter(TransferSession.id == session_id).first()
    if not session_row:
        db.close()
        return
    if session_row.status in TERMINAL_STATUSES:  # cancelled while queued
        db.close()
        _cancel_flags.pop(session_id, None)
        return

    try:
        # 1. Fail-closed gate
        gate_ok, gate_msg, engine_snapshots = check_fail_closed_gate(db=db)
        session_row.engines_snapshot_json = json.dumps(engine_snapshots, ensure_ascii=False)
        if not gate_ok:
            session_row.status = "failed"
            session_row.status_message = gate_msg
            session_row.finished_at = datetime.now(timezone.utc)
            db.commit()
            record_audit(action="transfer.blocked_fail_closed", actor=username, severity="CRITICAL",
                         resource_type="transfer_session", resource_id=session_id, details={"reason": gate_msg})
            _emit("failed", gate_msg)
            return
        active_scanners = discount_unhealthy(get_active_scanners(db=db), engine_snapshots)
        live["engines"] = [str(getattr(sc, "name", "") or type(sc).__name__) for sc in active_scanners]

        # 2. Destination & device
        dest_row = db.query(StorageDestination).filter(
            StorageDestination.id == destination_id, StorageDestination.enabled.is_(True)
        ).first()
        if not dest_row:
            raise ValueError("Selected storage destination is unavailable or disabled")
        storage_driver = build_driver_from_row(dest_row, username=username, provider=auth_provider or "local")

        usb_dev = find_usb_device(device_id)
        if not usb_dev:
            raise ValueError(f"USB device '{device_id}' disconnected before transfer start")
        usb_serial = usb_dev.serial
        mount_path = mount_usb_readonly(device_id)
        mounted_device = True

        session_row.usb_device = usb_dev.device_path
        session_row.usb_device_id = device_id
        session_row.usb_vendor = usb_dev.vendor
        session_row.usb_model = usb_dev.model
        session_row.usb_serial = usb_dev.serial
        session_row.destination_name = getattr(storage_driver, "display_name", "") or dest_row.name
        session_row.status = "running"
        session_row.status_message = "Enumerating files on USB drive..."
        session_row.heartbeat_at = datetime.now(timezone.utc)
        db.commit()

        _emit("running", "Listing the files", stage="list")
        walk = _Walk()
        missing: list[str] = []
        try:
            file_list = collect_selected_files(mount_path, selected_paths if scope_paths is None else scope_paths,
                                               expand_archives=role_pol.archive_action == "extract",
                                               allowed_exts=policy.allowed_extensions, actor=username, progress=walk,
                                               missing=missing)
            if scope_paths is not None and selected_paths:
                wanted = set(selected_paths)
                file_list = [f for f in file_list if f[1] in wanted]
                missing = sorted(wanted - {rel for _src, rel, _size in file_list})
        except TransferCancelledError:
            file_list = []
            cancel_ev.set()
        if cancel_ev.is_set():
            raise TransferCancelledError("Transfer cancelled by operator")
        if not file_list:
            raise ValueError("No files found in the selected USB path")
        # 2.2: files that came out of an archive carry the archive's path and SHA-256 into the manifest
        archive_origins = {rel: o for src, rel, _ in file_list if (o := archive_origin(src))}
        c.total_files = len(file_list) + len(missing)
        c.total_bytes = sum(sz for _, _, sz in file_list)
        session_row.total_files = c.total_files
        session_row.total_bytes = c.total_bytes
        db.commit()

        # 2.5 Unified pre-flight (header-only, before any copy or scan)
        live["precheck_total"] = len(file_list)
        _emit("running", "Quick check of every file", stage="precheck")
        pre = evaluate_preflight(file_list, policy, role_pol, progress=walk, workers=PREFLIGHT_WORKERS)
        if pre.quota_violations:
            raise ValueError(" | ".join(pre.quota_violations))

        if pre.spoofed and policy.spoof_action == "strict_abort_rollback":
            reasons = []
            for it in pre.spoofed:
                db.add(TransferFile(session_id=session_id, relative_path=it.rel, size_bytes=it.size,
                                    detected_mime=it.mime, status="spoofed", reason=it.reason))
                reasons.append(f"{it.rel}: {it.reason}")
            msg = "فایل جعلی پیش از اسکن پیدا و مسدود شد (پسوندش با محتوایش جور نیست): " + " | ".join(reasons[:5])
            c.processed = c.infected = len(pre.spoofed)
            session_row.status = "aborted_spoof"
            session_row.status_message = msg
            session_row.finished_at = datetime.now(timezone.utc)
            _sync_row(session_row, heartbeat=False)
            record_audit(action="security.preflight_spoof_rejected", actor=username, severity="CRITICAL",
                         resource_type="transfer_session", resource_id=session_id,
                         details={"usb_serial": usb_serial, "files": reasons[:20]})
            _emit("aborted_spoof", msg)
            return

        stoppers = pre.stoppers
        if stoppers and policy.unsupported_action in ("block_preflight", "strict_abort_rollback"):
            names = []
            for it in stoppers:
                db.add(TransferFile(session_id=session_id, relative_path=it.rel, size_bytes=it.size,
                                    detected_mime=it.mime, status="blocked_policy", reason=it.reason))
                names.append(it.rel)
            msg = f"انتقال پیش از اسکن متوقف شد: {len(stoppers)} فایل غیرمجاز هست: " + ", ".join(names[:10])
            c.processed = c.blocked = len(stoppers)
            session_row.status = "aborted_policy"
            session_row.status_message = msg
            session_row.finished_at = datetime.now(timezone.utc)
            _sync_row(session_row, heartbeat=False)
            record_audit(action="transfer.preflight_blocked_policy", actor=username, severity="WARNING",
                         resource_type="transfer_session", resource_id=session_id,
                         details={"usb_serial": usb_serial, "blocked_files": names[:30]})
            _emit("aborted_policy", msg)
            return

        manifest_files: list[dict[str, Any]] = []
        for it in pre.junk:
            c.junk += 1
            c.processed += 1
            db.add(TransferFile(session_id=session_id, relative_path=it.rel, size_bytes=it.size,
                                status="skipped_junk", reason=it.reason))
            manifest_files.append({"path": it.rel, "status": "skipped_junk", "reason": it.reason})
        for status, items in (("blocked_policy", pre.blocked), ("spoofed", pre.spoofed)):  # skip/per-file modes only
            for it in items:
                if status == "blocked_policy":
                    c.blocked += 1
                else:
                    c.infected += 1
                c.processed += 1
                db.add(TransferFile(session_id=session_id, relative_path=it.rel, size_bytes=it.size,
                                    detected_mime=it.mime, status=status, reason=it.reason))
                manifest_files.append({"path": it.rel, "size_bytes": it.size, "status": status, "reason": it.reason})
                _outcome(it.rel, status, it.size, it.reason, emit=False)

        for rel in missing:  # 2.17: picked by the user, no longer on the drive: said, not dropped silently
            why = "هنگام انتقال روی حافظه پیدا نشد (پاک شده یا نامش عوض شده است)"
            c.blocked += 1
            c.processed += 1
            db.add(TransferFile(session_id=session_id, relative_path=rel, size_bytes=0, status="blocked_policy",
                                reason=why))
            manifest_files.append({"path": rel, "size_bytes": 0, "status": "blocked_policy", "reason": why})
            _outcome(rel, "blocked_policy", 0, why, emit=False)

        if not pre.valid:
            raise ValueError("در پوشه انتخاب‌شده هیچ فایل مجازی نیست")

        # 3. Atomic staging session
        final_rel_path = render_destination_subpath(
            template=dest_row.path_template, username=username, project_name=project_name, transfer_id=session_id,
        )
        planned_final_path = storage_driver.begin_session(session_id, final_rel_path)
        storage_started = True
        session_row.destination_path = planned_final_path
        db.commit()
        free = storage_driver.free_bytes()  # 2.17: a full destination is said now, not after an hour of copying
        if free is not None and free < pre.valid_bytes + DESTINATION_RESERVE:
            raise ValueError(f"فضای خالی مقصد کافی نیست: {pre.valid_bytes / 1e9:.1f} گیگابایت فایل هست و "
                             f"{free / 1e9:.1f} گیگابایت جا. جا باز کنید یا فایل کمتری بفرستید.")

        scratch_session_dir.mkdir(parents=True, exist_ok=True, mode=0o750)
        _emit("running", f"Pre-flight passed! Scanning {len(pre.valid)} file(s) with {len(active_scanners)} AV engine(s)...",
              destination_path=planned_final_path, stage="copy")

        abort_status: str | None = None
        abort_reason = ""

        # 4. File loop (2.11.1: in groups). Each group is copied and content-checked file by file, then the
        # antivirus engines check the whole group at once: an Engine Pack starts its engine once for the group
        # instead of once per file (ESET's and Kaspersky's scanners load their whole engine at every start),
        # and every engine still gives every file its own verdict. Then each file is decided and saved in order.
        live["valid_bytes"] = live["left_bytes"] = pre.valid_bytes
        names_used = {it.rel.lower() for it in pre.valid}  # a rebuilt document may need another name
        done_before = [0]
        for it in pre.valid:
            done_before.append(done_before[-1] + it.size)

        def _advance(i: int) -> None:
            live["finished"] = i
            live["left_bytes"] = pre.valid_bytes - done_before[i]

        stop = False
        pos = 0
        files_cap = _group_files_cap(active_scanners)
        group_no = 0
        while pos < len(pre.valid):
            made: list[Path] = []
            prepared: list[tuple[int, Any, Path, str, Any]] = []
            max_files, cap, max_secs = _group_limits(
                group_no, files_cap, _group_bytes_cap(scratch_session_dir, policy.scratch_max_usage_percent))
            group_no += 1
            t_group = time.monotonic()
            taken = group_bytes = 0
            try:
                for idx in range(pos, len(pre.valid)):
                    item = pre.valid[idx]
                    if taken and (taken >= max_files or group_bytes + item.size > cap
                                  or time.monotonic() - t_group > max_secs):
                        break
                    taken += 1
                    group_bytes += item.size
                    src_path, rel_path, size_bytes = item.src, item.rel, item.size
                    if cancel_ev.is_set():
                        abort_status, abort_reason = "aborted_user", "Transfer cancelled by operator"
                        stop = True
                        break
                    _emit("running", f"Processing {rel_path}", current_file=rel_path, stage="copy")

                    usage = shutil.disk_usage(scratch_session_dir)
                    projected = ((usage.used + size_bytes) / usage.total) * 100
                    if projected >= policy.scratch_max_usage_percent or usage.free < size_bytes + 512 * 1024 * 1024:
                        raise ScratchSpaceError(
                            f"Scratch disk would reach {projected:.1f}% (limit {policy.scratch_max_usage_percent}%) "
                            f"or lacks free space for '{rel_path}' ({size_bytes} bytes)"
                        )

                    scratch_file = scratch_session_dir / f"f_{idx:06d}{Path(rel_path).suffix.lower()}"
                    made.append(scratch_file)
                    file_sha256 = _copy_to_scratch_with_sha256(src_path, scratch_file, cancel_event=cancel_ev)
                    if cancel_ev.is_set():
                        raise TransferCancelledError("Transfer cancelled before media validation")

                    _emit("running", f"Checking the content of {rel_path}", stage="content")
                    val = validate_media_file(scratch_file, rel_path, policy)
                    if val.status == ValidationStatus.UNVERIFIABLE:
                        raise RuntimeError(f"Fail-Closed: '{rel_path}' could not be verified: {val.reason}")
                    if val.status == ValidationStatus.SKIPPED_JUNK:
                        c.junk += 1
                        c.processed += 1
                        db.add(TransferFile(session_id=session_id, relative_path=rel_path, size_bytes=size_bytes,
                                            sha256=file_sha256, detected_mime=val.detected_mime, status="skipped_junk",
                                            reason=val.reason))
                        manifest_files.append({"path": rel_path, "status": "skipped_junk", "reason": val.reason})
                        _outcome(rel_path, "skipped_junk", size_bytes, val.reason)
                        continue
                    if val.status == ValidationStatus.BLOCKED_POLICY:
                        c.blocked += 1
                        c.processed += 1
                        db.add(TransferFile(session_id=session_id, relative_path=rel_path, size_bytes=size_bytes,
                                            sha256=file_sha256, detected_mime=val.detected_mime, status="blocked_policy",
                                            reason=val.reason))
                        manifest_files.append({"path": rel_path, "size_bytes": size_bytes, "sha256": file_sha256,
                                               "status": "blocked_policy", "reason": val.reason})
                        _outcome(rel_path, "blocked_policy", size_bytes, val.reason)
                        if val.verdict in LEFT_OUT_VERDICTS:
                            # 2.12: a broken file, or a real file of another format, is left out; the transfer goes on
                            record_audit(action="transfer.file_not_transferred", actor=username, severity="WARNING",
                                         resource_type="transfer_session", resource_id=session_id,
                                         details={"file": rel_path, "sha256": file_sha256, "verdict": val.verdict,
                                                  "real_type": val.real_type, "reason": val.reason})
                            continue
                        if policy.unsupported_action in ("strict_abort_rollback", "block_preflight"):
                            abort_status = "aborted_policy"
                            abort_reason = f"File blocked by deep validation: {rel_path} ({val.reason})"
                            stop = True
                            break
                        continue
                    if val.status == ValidationStatus.SPOOFED:
                        from backend.app.quarantine import purge_after_date

                        c.infected += 1
                        c.processed += 1
                        qpath, wrapped = _quarantine(scratch_file, quarantine_root, session_id, rel_path, file_sha256)
                        db.add(QuarantineRecord(
                            session_id=session_id, username=username, usb_serial=usb_serial, original_path=rel_path,
                            quarantine_path=str(qpath), sha256=file_sha256, size_bytes=size_bytes, threat_type="spoofed",
                            threat_name=val.reason[:240], detected_by="MediaValidator", encrypted=True,
                            wrapped_key=wrapped, purge_after=purge_after_date(),
                        ))
                        db.add(TransferFile(session_id=session_id, relative_path=rel_path, size_bytes=size_bytes,
                                            sha256=file_sha256, detected_mime=val.detected_mime, status="spoofed",
                                            reason=val.reason))
                        db.commit()
                        record_audit(action="security.spoofed_file_detected", actor=username, severity="CRITICAL",
                                     resource_type="transfer_session", resource_id=session_id,
                                     details={"file": rel_path, "sha256": file_sha256, "usb_serial": usb_serial, "reason": val.reason})
                        manifest_files.append({"path": rel_path, "sha256": file_sha256, "status": "spoofed", "reason": val.reason})
                        _outcome(rel_path, "spoofed", size_bytes, val.reason)
                        if policy.spoof_action == "strict_abort_rollback":
                            abort_status = "aborted_spoof"
                            abort_reason = f"SECURITY ALERT: Spoofed/malformed file '{rel_path}' ({val.reason}). Transfer aborted & rolled back."
                            stop = True
                            break
                        continue

                    prepared.append((idx, item, scratch_file, file_sha256, val))
                pos += taken
                if stop or not prepared:
                    if not stop:
                        _advance(pos)
                    continue

                if cancel_ev.is_set():
                    raise TransferCancelledError("Transfer cancelled before AV scan")
                first_rel = prepared[0][1].rel
                _emit("running", f"Antivirus check of {first_rel}" if len(prepared) == 1
                      else f"Antivirus check of {len(prepared)} files ({first_rel} ...)", current_file=first_rel,
                      stage="antivirus")
                group_results = scan_files_multi_engine([pr[2] for pr in prepared], active_scanners)
                if cancel_ev.is_set():
                    raise TransferCancelledError("Transfer cancelled after AV scan")

                for (idx, item, scratch_file, file_sha256, val), scan_results in zip(prepared, group_results, strict=True):
                    src_path, rel_path, size_bytes = item.src, item.rel, item.size
                    _advance(idx)
                    cdr_file: Path | None = None
                    try:
                        scan_dicts = [r.to_dict() for r in scan_results]
                        decision = evaluate_scan_results(scan_results, policy)

                        if decision.verdict == FileVerdict.INFECTED:
                            from backend.app.quarantine import purge_after_date

                            c.infected += 1
                            c.processed += 1
                            hit = decision.infected_hits[0]
                            qpath, wrapped = _quarantine(scratch_file, quarantine_root, session_id, rel_path, file_sha256)
                            db.add(QuarantineRecord(
                                session_id=session_id, username=username, usb_serial=usb_serial, original_path=rel_path,
                                quarantine_path=str(qpath), sha256=file_sha256, size_bytes=size_bytes, threat_type="malware",
                                threat_name=(hit.threat_name or "Malware")[:240],
                                detected_by=", ".join(h.engine_name for h in decision.infected_hits)[:128],
                                encrypted=True, wrapped_key=wrapped, purge_after=purge_after_date(),
                            ))
                            db.add(TransferFile(session_id=session_id, relative_path=rel_path, size_bytes=size_bytes,
                                                sha256=file_sha256, detected_mime=val.detected_mime, status="infected",
                                                reason=decision.reason, scan_results_json=json.dumps(scan_dicts, ensure_ascii=False)))
                            db.commit()
                            record_audit(action="security.malware_detected", actor=username, severity="CRITICAL",
                                         resource_type="transfer_session", resource_id=session_id,
                                         details={"file": rel_path, "sha256": file_sha256, "usb_serial": usb_serial,
                                                  "detections": decision.reason})
                            manifest_files.append({"path": rel_path, "sha256": file_sha256, "status": "infected",
                                                   "detections": decision.reason})
                            _outcome(rel_path, "infected", size_bytes, decision.reason)
                            if policy.malware_action == "strict_abort_rollback":
                                abort_status = "aborted_malware"
                                abort_reason = f"MALWARE DETECTED in '{rel_path}' ({decision.reason}). Transfer aborted & rolled back."
                                stop = True
                                break
                            continue

                        if not decision.releasable:
                            db.add(TransferFile(session_id=session_id, relative_path=rel_path, size_bytes=size_bytes,
                                                sha256=file_sha256, detected_mime=val.detected_mime,
                                                status="scan_error" if decision.verdict == FileVerdict.ERROR else "uncovered",
                                                reason=decision.reason[:1000],
                                                scan_results_json=json.dumps(scan_dicts, ensure_ascii=False)))
                            db.commit()
                            raise RuntimeError(f"Fail-Closed on '{rel_path}': {decision.reason}")

                        # 2.15: software (programs, scripts, disk images, firmware) needs every antivirus clean. A file
                        # approved for this role goes through; any other clean one is held, encrypted, for an
                        # administrator, and the transfer goes on without it (software_gate).
                        software_approval: dict[str, Any] | None = None
                        if software_gate.is_software(rel_path):
                            sw = software_gate.check(db, rel_path, file_sha256, username, user_role, scan_results,
                                                     len(active_scanners), auth_provider or "local", path=scratch_file)
                            if sw.action == "release":
                                software_approval = sw.approval
                            else:
                                c.processed += 1
                                if (sw.action == "hold" and not sw.waiting_code
                                        and all(h.sha256 != file_sha256 for h in held_software)
                                        and not software_gate.has_room(quarantine_root, size_bytes,
                                                                       cfg.policy.software_hold_max_gb)):
                                    sw = software_gate.Decision("block", software_gate.NO_ROOM)
                                if sw.action == "hold" and not sw.waiting_code:
                                    held_code = next((h.code for h in held_software if h.sha256 == file_sha256), "")
                                    if not held_code:
                                        h = software_gate.hold(db, scratch_file, quarantine_root, rel_path, file_sha256,
                                                               size_bytes, scan_results, held_codes)
                                        held_software.append(h)
                                        held_code = h.code
                                    why, fstatus = software_gate.held_reason(held_code), "held_approval"
                                elif sw.action == "hold":
                                    why, fstatus = sw.reason, "held_approval"
                                else:
                                    why, fstatus = sw.reason, "blocked_policy"
                                    c.blocked += 1
                                db.add(TransferFile(session_id=session_id, relative_path=rel_path, size_bytes=size_bytes,
                                                    sha256=file_sha256, detected_mime=val.detected_mime, status=fstatus,
                                                    reason=why, scan_results_json=json.dumps(scan_dicts, ensure_ascii=False)))
                                db.commit()
                                if fstatus == "blocked_policy":
                                    record_audit(action="transfer.software_held", actor=username, severity="WARNING",
                                                 resource_type="transfer_session", resource_id=session_id,
                                                 details={"file": rel_path, "sha256": file_sha256,
                                                          "usb_serial": usb_serial, "reason": why})
                                manifest_files.append({"path": rel_path, "size_bytes": size_bytes, "sha256": file_sha256,
                                                       "status": fstatus, "reason": why})
                                _outcome(rel_path, fstatus, size_bytes, why)
                                continue

                        # CDR: still images (policy) and documents with active content (role "clean", 2.17)
                        upload_path, upload_sha, send_as = scratch_file, file_sha256, rel_path
                        cdr_info: dict[str, Any] | None = None
                        if kind := cdr.plan(rel_path, val, policy):
                            try:
                                cdr_file, cdr_sha, info, send_as = cdr.prepare(
                                    kind, scratch_file, scratch_session_dir, f"c_{idx:06d}", rel_path, val, names_used)
                            except cdr.CdrError as exc:
                                # 2.17: this one file is left out like any damaged file; the rest goes on
                                why = cdr.left_out_reason(exc, kind)
                                c.blocked += 1
                                c.processed += 1
                                db.add(TransferFile(
                                    session_id=session_id, relative_path=rel_path, size_bytes=size_bytes,
                                    sha256=file_sha256, detected_mime=val.detected_mime, status="blocked_policy",
                                    reason=why, scan_results_json=json.dumps(scan_dicts, ensure_ascii=False)))
                                record_audit(action="transfer.file_not_transferred", actor=username,
                                             severity="WARNING", resource_type="transfer_session",
                                             resource_id=session_id,
                                             details={"file": rel_path, "sha256": file_sha256,
                                                      "verdict": "damaged" if kind == "image" else "active_content", "reason": why})
                                manifest_files.append({"path": rel_path, "size_bytes": size_bytes, "sha256": file_sha256,
                                                       "status": "blocked_policy", "reason": why})
                                _outcome(rel_path, "blocked_policy", size_bytes, why)
                                continue
                            cdr_decision = evaluate_scan_results(scan_file_multi_engine(cdr_file, active_scanners), policy)
                            if not cdr_decision.releasable:
                                raise RuntimeError(f"The rebuilt copy of '{rel_path}' failed scanning: {cdr_decision.reason}")
                            upload_path, upload_sha = cdr_file, cdr_sha
                            cdr_info = {"original_sha256": file_sha256, **info}
                            names_used.add(send_as.lower())

                        _emit("running", f"Saving {rel_path}", stage="save")
                        storage_driver.upload_file(local_path=upload_path, rel_file_path=send_as,
                                                   expected_sha256=upload_sha, cancel_event=cancel_ev)
                        c.clean += 1
                        c.processed += 1
                        c.transferred += size_bytes
                        db.add(TransferFile(session_id=session_id, relative_path=rel_path, size_bytes=size_bytes,
                                            sha256=upload_sha, detected_mime=val.detected_mime, status="clean",
                                            reason="Verified clean" + (
                                                "" if not cdr_info else " (CDR reconstructed)" if cdr_info.get("kind") != "document" else
                                                f" (rebuilt without: {', '.join(cdr_info['removed'])[:300]}"
                                                + (f"; saved as {send_as})" if send_as != rel_path else ")"))
                                            + (f" | {val.note}" if val.note else ""),
                                            scan_results_json=json.dumps(scan_dicts, ensure_ascii=False)))
                        entry: dict[str, Any] = {
                            "path": send_as, "size_bytes": upload_path.stat().st_size, "sha256": upload_sha, "mime": val.detected_mime,
                            "status": "clean", "verified_read_back": True,
                            "scanners": [{"engine": r.engine_name, "verdict": r.verdict.value, "ms": r.duration_ms} for r in scan_results],
                        }
                        if cdr_info:
                            entry["cdr"] = cdr_info
                        if val.note:
                            entry["content_note"] = val.note_dict()  # 2.12: e.g. a PNG saved as .jpg, a motion photo
                        if software_approval:
                            entry["software_approval"] = software_approval
                            record_audit(action="transfer.software_released", actor=username, severity="WARNING",
                                         resource_type="transfer_session", resource_id=session_id,
                                         details={"file": rel_path, **software_approval})
                        if cdr_info and cdr_info.get("kind") == "document":
                            record_audit(action="transfer.active_content_removed", actor=username, severity="WARNING",
                                         resource_type="transfer_session", resource_id=session_id,
                                         details={"file": rel_path, "saved_as": send_as, "sha256": upload_sha, **cdr_info})
                        elif val.active_content:
                            entry["active_content_allowed"] = val.active_content
                            record_audit(action="transfer.active_content_allowed", actor=username, severity="WARNING",
                                         resource_type="transfer_session", resource_id=session_id,
                                         details={"file": rel_path, "sha256": upload_sha, "findings": val.active_content,
                                                  "role": user_role})
                        manifest_files.append(entry)
                        _sync_row(session_row)
                        ev_clean: dict[str, Any] = {"path": rel_path, "status": "clean", "size_bytes": size_bytes}
                        if val.note:
                            ev_clean["note"] = val.note_dict()
                        if cdr_info and cdr_info.get("kind") == "document":
                            ev_clean["rebuilt"] = {"removed": cdr_info["removed"], "saved_as": send_as}
                        _emit("running", f"Transferred {c.clean}/{c.total_files}: {rel_path}", current_file=rel_path,
                              recent_event=ev_clean)
                    finally:
                        if cdr_file is not None:
                            cdr_file.unlink(missing_ok=True)
                if not stop:
                    _advance(pos)
            except TransferCancelledError:
                abort_status = "aborted_user"
                abort_reason = "انتقال را کاربر لغو کرد و فایل‌های موقت پاک شدند."
                stop = True
            finally:
                for f in made:
                    f.unlink(missing_ok=True)
            if stop:
                break

        # 5. Finalise
        if abort_status:
            software_gate.discard(held_software)  # nothing from a rolled-back transfer waits for approval
            held_software = []
            if storage_started and storage_driver:
                storage_driver.abort_session()
            rolled_back = c.clean
            c.clean = 0
            c.transferred = 0
            session_row.status = abort_status
            session_row.status_message = abort_reason
            session_row.finished_at = datetime.now(timezone.utc)
            _sync_row(session_row, heartbeat=False)
            record_audit(action=f"transfer.{abort_status}", actor=username,
                         severity="CRITICAL" if ("malware" in abort_status or "spoof" in abort_status) else "WARNING",
                         resource_type="transfer_session", resource_id=session_id,
                         details={"reason": abort_reason, "usb_serial": usb_serial, "rolled_back_files": rolled_back})
            _emit(abort_status, abort_reason)
            return

        manifest_obj = {
            "schema": "kiosk-mav-manifest/2",
            "kiosk_mav_version": __version__,
            "transfer_id": session_id,
            "completed_at_utc": datetime.now(timezone.utc).isoformat(),
            "operator": {"username": username, "auth_provider": auth_provider, "role": user_role},
            "project_name": project_name,
            "policy": {
                "malware_action": policy.malware_action, "spoof_action": policy.spoof_action,
                "unsupported_action": policy.unsupported_action,
                "min_clean_verdicts_per_file": policy.min_clean_verdicts_per_file, "cdr_images": policy.cdr_images,
                "active_content_action": policy.active_content_action,
                "software_action": getattr(policy, "software_action", "block"),
            },
            "usb_device": {"device": usb_dev.device_path, "vendor": usb_dev.vendor, "model": usb_dev.model,
                           "serial": usb_dev.serial, "filesystem": usb_dev.filesystem},
            "destination": {"name": session_row.destination_name, "driver": dest_row.driver, "path": planned_final_path,
                            "receipt_in_folder": bool(getattr(storage_driver, "write_receipt", False))},
            "av_engines": engine_snapshots,
            "summary": {"total_files": c.total_files, "clean_files": c.clean, "skipped_junk_files": c.junk,
                        "blocked_policy_files": c.blocked, "infected_files": c.infected,
                        "held_for_approval_files": len(held_software), "transferred_bytes": c.transferred},
            "files": [dict(f, source_archive=archive_origins[f["path"]]) if f.get("path") in archive_origins else f
                      for f in manifest_files],
        }
        manifest_bytes = json.dumps(manifest_obj, indent=2, ensure_ascii=False).encode("utf-8")
        from backend.app.signing import SIG_SUFFIX, sign_manifest

        sig_bytes, sig_doc = sign_manifest(manifest_bytes)
        # 2.11: the signed receipt is always kept in the database (Reports › Transfers can download it); it is
        # written next to the files only when the destination asks for it (archive checks with kiosk-mav-verify).
        # Photographers and office staff otherwise found two unexplained .json files in every folder.
        in_folder = bool(getattr(storage_driver, "write_receipt", False))
        final_committed_path = storage_driver.commit_session(
            manifest_bytes if in_folder else None,
            extra_files={"_SCAN_MANIFEST.json" + SIG_SUFFIX: sig_bytes} if in_folder else None,
        )
        committed_path = final_committed_path

        if held_software:  # 2.15: the held files now wait for an administrator, next to this transfer's folder
            software_gate.record_requests(
                db, held_software, session_id=session_id, username=username, auth_provider=auth_provider,
                user_role=user_role, destination_id=destination_id, destination_name=session_row.destination_name,
                dest_rel_path=software_gate.committed_rel_path(final_rel_path, final_committed_path),
                project_name=project_name)
            held_software = []
        session_row.status = "completed"
        session_row.status_message = (
            f"Completed safely: {c.clean} clean file(s) committed"
            + (f" ({c.infected} quarantined)" if c.infected else "")
            + (f" ({n_held} software file(s) waiting for approval)" if (n_held := sum(
                1 for f in manifest_files if f.get("status") == "held_approval")) else "")
        )
        session_row.destination_path = final_committed_path
        session_row.manifest_json = manifest_bytes.decode("utf-8")
        session_row.manifest_signature = sig_doc["signature"]
        session_row.manifest_key_id = sig_doc["key_id"]
        session_row.manifest_sig_json = sig_bytes.decode("utf-8")
        session_row.finished_at = datetime.now(timezone.utc)
        _sync_row(session_row, heartbeat=False)
        record_audit(action="transfer.completed", actor=username, severity="INFO", resource_type="transfer_session",
                     resource_id=session_id,
                     details={"clean_files": c.clean, "transferred_bytes": c.transferred,
                              "destination_path": final_committed_path, "usb_serial": usb_serial,
                              "manifest_sha256": sig_doc["sha256"], "manifest_key_id": sig_doc["key_id"],
                              "receipt_in_folder": in_folder})
        _emit("completed", session_row.status_message, destination_path=final_committed_path, stage="done")
    except Exception as exc:
        if committed_path:
            # 2.17: the files are at the destination; whatever failed afterwards (a held software record, the
            # database, the event log) must not turn the report into "failed, rolled back"
            _finish_committed(session_row, committed_path, c, exc)
            _emit("completed", session_row.status_message, destination_path=committed_path, stage="done")
            return
        software_gate.discard(held_software)
        held_software = []
        if storage_started and storage_driver:
            try:
                storage_driver.abort_session()
            except Exception:
                pass
        try:
            db.rollback()
        except Exception:
            pass
        c.clean = 0
        c.transferred = 0
        cancelled = isinstance(exc, TransferCancelledError)  # 2.8: cancel while listing or quick-checking
        session_row.status = "aborted_user" if cancelled else "failed"
        session_row.status_message = ("انتقال را کاربر لغو کرد" if cancelled
                                      else f"Transfer failed (rolled back): {exc}"[:4000])
        session_row.finished_at = datetime.now(timezone.utc)
        _sync_row(session_row, heartbeat=False)
        record_audit(action="transfer.aborted_user" if cancelled else "transfer.failed", actor=username,
                     severity="WARNING" if cancelled else "ERROR", resource_type="transfer_session",
                     resource_id=session_id, details={"error": str(exc)[:2000]})
        _emit(session_row.status, session_row.status_message)
    finally:
        if scratch_session_dir.exists():
            shutil.rmtree(scratch_session_dir, ignore_errors=True)
        if storage_driver is not None:
            try:
                storage_driver.close()
            except Exception:
                pass
        if mounted_device:
            unmount_usb(device_id)  # I8: never leave the stick mounted after the session
        _cancel_flags.pop(session_id, None)
        db.close()


def start_transfer_async(
    username: str,
    auth_provider: str,
    device_id: str,
    destination_id: int,
    project_name: str,
    selected_paths: list[str] | None = None,
    user_role: str = "user",
    scope_paths: list[str] | None = None,
) -> TransferSession:
    """Creates the TransferSession row and queues it on the bounded worker pool (I8)."""
    from backend.app.pipeline.worker import get_worker_pool

    session_id = f"TX-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(4).upper()}"
    policy = get_config_manager().config.policy
    _cancel_flags[session_id] = threading.Event()
    db = get_session_factory()()
    try:
        row = TransferSession(
            id=session_id, username=username, auth_provider=auth_provider, project_name=project_name.strip(),
            destination_id=destination_id, policy_mode=policy.malware_action, status="queued",
            status_message="Queued for fail-closed AV gate...", usb_device_id=device_id, user_role=user_role,
            selected_paths_json=json.dumps(selected_paths or [], ensure_ascii=False),
        )
        db.add(row)
        db.commit()
        db.refresh(row)
    finally:
        db.close()

    get_worker_pool().submit(
        run_transfer_pipeline,
        session_id=session_id, username=username, auth_provider=auth_provider, device_id=device_id,
        destination_id=destination_id, project_name=project_name.strip(), selected_paths=selected_paths,
        user_role=user_role, scope_paths=scope_paths,
    )
    return row
