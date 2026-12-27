"""2.17 "Only check, no transfer" (review item 92): every antivirus looks at the files of a drive and the person sees
what each of them is. Nothing is copied to a destination, kept, quarantined or changed on the drive.

It runs in the same worker pool as the transfers and as a row of the same table (``kind = "check"``), so the live
screen, cancelling, the restart recovery, the retention and "My transfers" work for it without code of their own.

Differences from a transfer:

* **every** file is scanned, also the ones the role does not allow and the small system files (``autorun.inf`` is a
  classic way to infect a computer): the question here is "is something bad on it", not "may it go through";
* one bad file does not end it; the rest is checked as well. A file that cannot be read or is too large for the kiosk's
  working disk is said to be **not checked**, never "clean";
* the limits of the role on size and number do not apply, because nothing goes anywhere.

File states in ``transfer_files``: ``clean`` (and a transfer would take it), ``blocked_policy`` (no virus, but a transfer
would leave it out; the reason says why), ``skipped_junk``, ``spoofed`` (its name lies about what it is), ``infected``
and ``scan_error`` (not checked).
"""

from __future__ import annotations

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

from backend.app.audit import record_audit
from backend.app.config import get_config_manager
from backend.app.db import TransferFile, TransferSession, get_session_factory
from backend.app.pipeline import engine as eng
from backend.app.pipeline.preflight import PREFLIGHT_WORKERS, PreflightItem, evaluate_preflight
from backend.app.roles import apply_role_to_policy
from backend.app.scanners.registry import check_fail_closed_gate, discount_unhealthy, get_active_scanners, scan_files_multi_engine
from backend.app.scanners.validator import ValidationStatus, validate_media_file
from backend.app.scanners.verdict import FileVerdict, evaluate_scan_results
from backend.app.storage.base import TransferCancelledError
from backend.app.usb.monitor import collect_selected_files, find_usb_device, mount_usb_readonly, unmount_usb

FREE_RESERVE = 512 * 1024 * 1024  # never fill the working disk to the brim
NAMED_IN_LOG = 50                 # infected files that get an event of their own


class _Live:
    """The same live message as a transfer's, from the few numbers a check has."""

    def __init__(self, session_id: str, cancel: threading.Event) -> None:
        self.id, self.cancel = session_id, cancel
        self.t0 = self.last = time.monotonic()
        self.scan_t0 = 0.0
        self.stage, self.file = "prepare", ""
        self.engines: list[str] = []
        self.total = self.bytes_total = self.bytes_done = self.found_n = self.pre_done = self.pre_total = self.seq = 0
        self.n = {"clean": 0, "blocked_policy": 0, "skipped_junk": 0, "infected": 0, "spoofed": 0, "scan_error": 0}
        self.events: deque[dict[str, Any]] = deque(maxlen=eng.LIVE_EVENTS)

    @property
    def processed(self) -> int:
        return sum(self.n.values())

    @property
    def dangerous(self) -> int:
        return self.n["infected"] + self.n["spoofed"]

    def emit(self, status: str = "running", message: str = "", stage: str | None = None, event: dict[str, Any] | None = None) -> None:
        now = self.last = time.monotonic()
        if stage:
            self.stage = stage
        if self.stage == "copy" and not self.scan_t0:
            self.scan_t0 = now
        if event:
            self.seq += 1
            event = dict(event, seq=self.seq)
            self.events.append(event)
        spent = now - self.scan_t0 if self.scan_t0 else 0.0
        rate = self.bytes_done / spent if spent > 0 else 0.0
        left = self.bytes_total - self.bytes_done
        eng.progress_hub.publish(self.id, {
            "session_id": self.id, "kind": "check", "status": status, "message": message, "current_file": self.file,
            "total_files": self.total, "processed_files": self.processed, "clean_files": self.n["clean"],
            "skipped_junk_files": self.n["skipped_junk"], "blocked_policy_files": self.n["blocked_policy"],
            "infected_files": self.dangerous, "unchecked_files": self.n["scan_error"], "total_bytes": self.bytes_total,
            "transferred_bytes": self.bytes_done, "speed_mbps": round(rate / (1024 * 1024), 2),
            "eta_seconds": int(left / rate) + 1 if rate > 0 and left > 0 and self.processed >= 3 and spent >= 3 else 0,
            "destination_path": "", "recent_event": event, "stage": self.stage, "engines": self.engines,
            "events": list(self.events), "seq": self.seq, "found_files": self.found_n, "precheck_done": self.pre_done,
            "precheck_total": self.pre_total, "elapsed": round(now - self.t0, 1),
        })

    def stop_if_cancelled(self) -> None:
        if self.cancel.is_set():
            raise TransferCancelledError("cancelled")

    def _tick(self, stage: str) -> None:
        self.stop_if_cancelled()
        if time.monotonic() - self.last >= 0.25:
            self.emit(stage=stage)

    # called by the walk and the quick check
    def folder(self, path: str) -> None:
        self._tick("list")

    def archive(self, path: str) -> None:
        self.file = path
        self._tick("list")

    def found(self, rel: str, size: int) -> None:
        self.found_n += 1
        self._tick("list")

    def reading(self, rel: str) -> None:
        self.file = rel

    def decided(self, item: Any, kind: str) -> None:
        self.pre_done += 1
        self._tick("precheck")


def _expected(item: PreflightItem, kind: str, copy: Path, policy: Any) -> tuple[str, str]:
    """What a transfer would do with a file no antivirus objects to: (state, reason)."""
    if kind != "valid":
        return {"blocked": "blocked_policy", "spoofed": "spoofed", "junk": "skipped_junk"}[kind], item.reason
    val = validate_media_file(copy, item.rel, policy)
    if val.status == ValidationStatus.VALID:
        return "clean", ""
    return {ValidationStatus.SKIPPED_JUNK: "skipped_junk", ValidationStatus.SPOOFED: "spoofed",
            ValidationStatus.BLOCKED_POLICY: "blocked_policy"}.get(val.status, "scan_error"), val.reason


def run_check(session_id: str, username: str, device_id: str, selected_paths: list[str] | None = None,
              user_role: str = "user") -> None:
    """Runs in a worker thread, like ``run_transfer_pipeline``."""
    cfg = get_config_manager().config
    cancel = eng._cancel_flags.setdefault(session_id, threading.Event())
    scratch = Path(cfg.paths.scratch_dir) / session_id
    live = _Live(session_id, cancel)
    mounted = False
    db = get_session_factory()()
    policy, role_pol = apply_role_to_policy(user_role, global_policy=cfg.policy, db=db)
    row = db.get(TransferSession, session_id)
    if row is None or row.status in eng.TERMINAL_STATUSES:
        db.close()
        eng._cancel_flags.pop(session_id, None)
        return

    def sync(running: bool = True) -> None:
        row.processed_files, row.clean_files, row.skipped_junk_files = live.processed, live.n["clean"], live.n["skipped_junk"]
        row.blocked_policy_files, row.infected_files = live.n["blocked_policy"], live.dangerous
        row.heartbeat_at = datetime.now(timezone.utc) if running else None
        db.commit()

    def finish(status: str, message: str, severity: str, **details: Any) -> None:
        row.status, row.status_message, row.finished_at = status, message[:4000], datetime.now(timezone.utc)
        sync(running=False)
        record_audit(action="check.completed" if status == "completed" else "check.stopped", actor=username, severity=severity,
                     resource_type="transfer_session", resource_id=session_id,
                     details={"usb_serial": row.usb_serial, "files": live.total, "infected": live.n["infected"],
                              "disguised": live.n["spoofed"], "not_checked": live.n["scan_error"], **details})
        live.emit(status, message, stage="done" if status == "completed" else None)

    def note(item_rel: str, size: int, state: str, reason: str, sha: str = "", mime: str = "", results: list[Any] | None = None) -> None:
        live.n[state] += 1
        live.bytes_done += size
        db.add(TransferFile(session_id=session_id, relative_path=item_rel, size_bytes=size, sha256=sha, detected_mime=mime,
                            status=state, reason=reason[:1000],
                            scan_results_json=json.dumps([r.to_dict() for r in results or []], ensure_ascii=False)))
        if state == "infected" and live.n["infected"] <= NAMED_IN_LOG:
            record_audit(action="security.malware_on_drive", actor=username, severity="CRITICAL", resource_type="transfer_session",
                         resource_id=session_id, details={"file": item_rel, "sha256": sha, "usb_serial": row.usb_serial, "detections": reason})
        ev: dict[str, Any] = {"path": item_rel, "status": state, "size_bytes": size}
        if reason:
            ev["reason"] = reason[:300]
        live.emit(event=ev)

    try:
        ok, why, snapshots = check_fail_closed_gate(db=db)
        row.engines_snapshot_json = json.dumps(snapshots, ensure_ascii=False)
        if not ok:
            finish("failed", why, "ERROR", reason=why)
            return
        scanners = discount_unhealthy(get_active_scanners(db=db), snapshots)
        live.engines = [str(getattr(s, "name", "") or type(s).__name__) for s in scanners]
        dev = find_usb_device(device_id)
        if not dev:
            raise ValueError(f"USB device '{device_id}' disconnected before the check started")
        root = mount_usb_readonly(device_id)
        mounted = True
        row.usb_device, row.usb_vendor, row.usb_model, row.usb_serial = dev.device_path, dev.vendor, dev.model, dev.serial
        row.status, row.status_message = "running", "Checking the drive"
        sync()

        live.emit(stage="list")
        missing: list[str] = []
        files = collect_selected_files(root, selected_paths, expand_archives=role_pol.archive_action == "extract",
                                       allowed_exts=policy.allowed_extensions, actor=username, progress=live, missing=missing)
        if not files and not missing:
            raise ValueError("No files found on the drive")
        live.total, live.bytes_total, live.pre_total = len(files) + len(missing), sum(s for _p, _r, s in files), len(files)
        row.total_files, row.total_bytes = live.total, live.bytes_total
        sync()
        live.emit(stage="precheck")
        pre = evaluate_preflight(files, policy, role_pol, progress=live, workers=PREFLIGHT_WORKERS)
        kinds = [(it, kind) for kind, items in (("valid", pre.valid), ("spoofed", pre.spoofed), ("blocked", pre.blocked), ("junk", pre.junk))
                 for it in items]
        for rel in missing:
            note(rel, 0, "scan_error", "هنگام بررسی روی حافظه پیدا نشد (پاک شده یا نامش عوض شده است)")

        scratch.mkdir(parents=True, exist_ok=True, mode=0o750)
        files_cap = eng._group_files_cap(scanners)
        pos = group = 0
        while pos < len(kinds):
            live.stop_if_cancelled()
            max_files, cap, max_secs = eng._group_limits(group, files_cap, eng._group_bytes_cap(scratch, policy.scratch_max_usage_percent))
            group += 1
            began, ready, taken, size_sum = time.monotonic(), [], 0, 0
            try:
                for item, kind in kinds[pos:]:
                    if taken and (taken >= max_files or size_sum + item.size > cap or time.monotonic() - began > max_secs):
                        break
                    taken += 1
                    size_sum += item.size
                    live.file = item.rel
                    live.emit(stage="copy")
                    if item.size + FREE_RESERVE > shutil.disk_usage(scratch).free:
                        note(item.rel, item.size, "scan_error", "برای بررسی این فایل در کیوسک جای کافی نیست")
                        continue
                    copy = scratch / f"k_{pos + taken:06d}{Path(item.rel).suffix.lower()[:16]}"
                    try:
                        sha = eng._copy_to_scratch_with_sha256(item.src, copy, cancel_event=cancel)
                    except OSError as exc:
                        if find_usb_device(device_id) is None:
                            raise ValueError("The drive was pulled out during the check") from exc
                        note(item.rel, item.size, "scan_error", f"از روی حافظه خوانده نشد ({os.strerror(exc.errno) if exc.errno else exc})")
                        continue
                    ready.append((item, kind, copy, sha))
                pos += taken
                if not ready:
                    continue
                live.file = ready[0][0].rel
                live.emit(stage="antivirus")
                answers = scan_files_multi_engine([r[2] for r in ready], scanners)
                live.stop_if_cancelled()
                for (item, kind, copy, sha), results in zip(ready, answers, strict=True):
                    live.file = item.rel
                    decision = evaluate_scan_results(results, policy)
                    if decision.verdict == FileVerdict.INFECTED:
                        state, reason = "infected", decision.reason
                    elif not decision.releasable:
                        state, reason = "scan_error", decision.reason
                    else:
                        state, reason = _expected(item, kind, copy, policy)
                    note(item.rel, item.size, state, reason, sha, item.mime, results)
                sync()
            finally:
                for r in ready:
                    r[2].unlink(missing_ok=True)
        bad = live.dangerous
        finish("completed", f"Check finished: {live.total} file(s), {bad} dangerous, {live.n['scan_error']} not checked",
               "CRITICAL" if live.n["infected"] else "WARNING" if bad or live.n["scan_error"] else "INFO")
    except TransferCancelledError:
        db.rollback()
        finish("aborted_user", "بررسی را کاربر لغو کرد", "WARNING")
    except Exception as exc:
        db.rollback()
        finish("failed", f"Check failed: {exc}", "ERROR", error=str(exc)[:2000])
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
        if mounted:
            unmount_usb(device_id)
        eng._cancel_flags.pop(session_id, None)
        db.close()


def start_check(*, username: str, auth_provider: str, device_id: str, selected_paths: list[str], user_role: str, label: str) -> TransferSession:
    from backend.app.pipeline.worker import get_worker_pool

    session_id = f"CK-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(4).upper()}"
    eng._cancel_flags[session_id] = threading.Event()
    db = get_session_factory()()
    try:
        row = TransferSession(id=session_id, kind="check", username=username, auth_provider=auth_provider, project_name=label[:200],
                              status="queued", status_message="Waiting for its turn", usb_device_id=device_id, user_role=user_role,
                              selected_paths_json=json.dumps(selected_paths, ensure_ascii=False))
        db.add(row)
        db.commit()
        db.refresh(row)
    finally:
        db.close()
    get_worker_pool().submit(run_check, session_id=session_id, username=username, device_id=device_id,
                             selected_paths=selected_paths or None, user_role=user_role)
    return row
