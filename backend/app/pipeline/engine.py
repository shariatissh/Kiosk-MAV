"""Streaming File-by-File Sanitization Pipeline with Bit-Exact SHA-256 & Atomic Rollback."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import secrets
import shutil
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.app import __version__
from backend.app.audit import record_audit
from backend.app.config import get_config_manager
from backend.app.db import (
    QuarantineRecord,
    StorageDestination,
    TransferFile,
    TransferSession,
    get_session_factory,
)
from backend.app.roles import apply_role_to_policy, check_file_size_quota, check_session_quotas
from backend.app.scanners.verdict import FileVerdict, evaluate_scan_results
from backend.app.scanners.registry import (
    check_fail_closed_gate,
    get_active_scanners,
    scan_file_multi_engine,
)
from backend.app.scanners.validator import (
    ValidationStatus,
    fast_preflight_validate_file,
    validate_media_file,
)
from backend.app.storage.base import TransferCancelledError, render_destination_subpath
from backend.app.storage.factory import build_driver_from_row
from backend.app.usb.monitor import (
    collect_selected_files,
    find_usb_device,
    mount_usb_readonly,
)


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
            subs = self._subscribers.get(session_id, [])
            self._subscribers[session_id] = [(l, q) for (l, q) in subs if q is not queue]


class ScratchSpaceError(IOError):
    """Raised when the scratch disk cannot safely hold the next file."""


progress_hub = ProgressHub()
_cancel_flags: dict[str, threading.Event] = {}


def request_cancel_transfer(session_id: str) -> bool:
    ev = _cancel_flags.get(session_id)
    if ev is not None:
        ev.set()
        return True
    # Fallback: if session is still pending/running in DB without an active flag (e.g. crashed/queued), mark aborted
    db = get_session_factory()()
    try:
        row = db.query(TransferSession).filter(TransferSession.id == session_id).first()
        if row and row.status in ("pending", "running"):
            row.status = "aborted_user"
            row.status_message = "انتقال توسط کاربر لغو شد"
            row.finished_at = datetime.now(timezone.utc)
            db.commit()
            progress_hub.publish(
                session_id,
                {
                    "session_id": session_id,
                    "status": "aborted_user",
                    "message": row.status_message,
                    "total_files": row.total_files,
                    "processed_files": row.processed_files,
                    "clean_files": 0,
                    "skipped_junk_files": row.skipped_junk_files,
                    "blocked_policy_files": row.blocked_policy_files,
                    "infected_files": row.infected_files,
                    "total_bytes": row.total_bytes,
                    "transferred_bytes": 0,
                    "speed_mbps": 0,
                    "eta_seconds": 0,
                },
            )
            return True
    finally:
        db.close()
    return False


def _copy_to_scratch_with_sha256(src: Path, dst: Path, cancel_event: threading.Event | None = None) -> str:
    """Streams bytes from read-only USB to NVMe scratch while calculating SHA-256 and preserving timestamps."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    h = hashlib.sha256()
    with src.open("rb") as fin, dst.open("wb") as fout:
        while True:
            if cancel_event is not None and cancel_event.is_set():
                fout.close()
                dst.unlink(missing_ok=True)
                raise TransferCancelledError("Transfer cancelled while reading from USB")
            chunk = fin.read(4 * 1024 * 1024)
            if not chunk:
                break
            fout.write(chunk)
            h.update(chunk)
    st = src.stat()
    os.utime(dst, (st.st_atime, st.st_mtime))
    os.chmod(dst, 0o644)  # Readable by AV daemons (clamav/kesl)
    return h.hexdigest()


def _preserve_quarantine_evidence(
    scratch_file: Path,
    quarantine_root: Path,
    session_id: str,
    rel_path: str,
    sha256: str,
) -> Path:
    qdir = quarantine_root / session_id
    qdir.mkdir(parents=True, exist_ok=True)
    safe_name = f"{sha256[:16]}_{Path(rel_path).name}.quarantined"
    qpath = qdir / safe_name
    shutil.copy2(scratch_file, qpath)
    os.chmod(qpath, 0o400)  # Strictly non-executable, read-only evidence
    return qpath


def run_transfer_pipeline(
    session_id: str,
    username: str,
    auth_provider: str,
    device_id: str,
    destination_id: int,
    project_name: str,
    selected_paths: list[str] | None = None,
    user_role: str = "user",
) -> None:
    """Executes the full sanitization pipeline synchronously (invoked inside a worker thread)."""
    cm = get_config_manager()
    cfg = cm.config
    cancel_ev = _cancel_flags.setdefault(session_id, threading.Event())
    factory = get_session_factory()
    db = factory()
    policy, role_pol = apply_role_to_policy(user_role, global_policy=cfg.policy, db=db)

    scratch_session_dir = Path(cfg.paths.scratch_dir) / session_id
    quarantine_root = Path(cfg.paths.quarantine_dir)
    storage_driver = None
    storage_started = False
    started_monotonic = time.monotonic()

    def _emit(
        status: str,
        message: str,
        current_file: str = "",
        total_files: int = 0,
        processed_files: int = 0,
        clean_files: int = 0,
        skipped_junk: int = 0,
        blocked_policy: int = 0,
        infected_files: int = 0,
        total_bytes: int = 0,
        transferred_bytes: int = 0,
        destination_path: str = "",
        recent_event: dict[str, Any] | None = None,
    ) -> None:
        elapsed = max(0.1, time.monotonic() - started_monotonic)
        bps = transferred_bytes / elapsed
        eta = int((total_bytes - transferred_bytes) / bps) if bps > 0 and total_bytes > transferred_bytes else 0
        progress_hub.publish(
            session_id,
            {
                "session_id": session_id,
                "status": status,
                "message": message,
                "current_file": current_file,
                "total_files": total_files,
                "processed_files": processed_files,
                "clean_files": clean_files,
                "skipped_junk_files": skipped_junk,
                "blocked_policy_files": blocked_policy,
                "infected_files": infected_files,
                "total_bytes": total_bytes,
                "transferred_bytes": transferred_bytes,
                "speed_mbps": round(bps / (1024 * 1024), 2),
                "eta_seconds": eta,
                "destination_path": destination_path,
                "recent_event": recent_event,
            },
        )

    session_row = db.query(TransferSession).filter(TransferSession.id == session_id).first()
    if not session_row:
        db.close()
        return

    try:
        # 1. Fail-Closed Pre-Transfer Security Gate
        gate_ok, gate_msg, engine_snapshots = check_fail_closed_gate(db=db)
        session_row.engines_snapshot_json = json.dumps(engine_snapshots, ensure_ascii=False)
        if not gate_ok:
            session_row.status = "failed"
            session_row.status_message = gate_msg
            session_row.finished_at = datetime.now(timezone.utc)
            db.commit()
            record_audit(
                action="transfer.blocked_fail_closed",
                actor=username,
                severity="CRITICAL",
                resource_type="transfer_session",
                resource_id=session_id,
                details={"reason": gate_msg},
                db=db,
            )
            _emit("failed", gate_msg)
            return

        # Snapshot active scanner instances for this transfer (immune to mid-transfer hot-reload)
        active_scanners = get_active_scanners(db=db)

        # 2. Resolve Destination & USB Device
        dest_row = db.query(StorageDestination).filter(StorageDestination.id == destination_id, StorageDestination.enabled.is_(True)).first()
        if not dest_row:
            raise ValueError("Selected storage destination is unavailable or disabled")
        storage_driver = build_driver_from_row(dest_row)

        usb_dev = find_usb_device(device_id)
        if not usb_dev:
            raise ValueError(f"USB device '{device_id}' disconnected before transfer start")
        mount_path = mount_usb_readonly(device_id)

        session_row.usb_device = usb_dev.device_path
        session_row.usb_vendor = usb_dev.vendor
        session_row.usb_model = usb_dev.model
        session_row.usb_serial = usb_dev.serial
        session_row.destination_name = dest_row.name
        session_row.status = "running"
        session_row.status_message = "Enumerating files on USB drive..."
        db.commit()

        file_list = collect_selected_files(mount_path, selected_paths)
        if not file_list:
            raise ValueError("No files found in the selected USB path")

        total_files = len(file_list)
        total_bytes = sum(sz for _, _, sz in file_list)
        session_row.total_files = total_files
        session_row.total_bytes = total_bytes
        db.commit()

        # 2.5. Phase 0: Instant Header-Only Pre-Flight Check (BEFORE NVMe copy & BEFORE AV scan!)
        preflight_blocked: list[tuple[str, int, str, str]] = []
        preflight_spoofed: list[tuple[Path, str, int, str, str]] = []
        preflight_junk: list[tuple[str, int, str]] = []
        valid_queue: list[tuple[Path, str, int]] = []

        for src_path, rel_path, size_bytes in file_list:
            pre = fast_preflight_validate_file(src_path, rel_path, policy)
            if pre.status == ValidationStatus.SKIPPED_JUNK:
                preflight_junk.append((rel_path, size_bytes, pre.reason))
            elif pre.status == ValidationStatus.BLOCKED_POLICY:
                preflight_blocked.append((rel_path, size_bytes, pre.detected_mime, pre.reason))
            elif pre.status == ValidationStatus.SPOOFED:
                preflight_spoofed.append((src_path, rel_path, size_bytes, pre.detected_mime, pre.reason))
            else:
                sz_ok, sz_msg = check_file_size_quota(size_bytes, role_pol)
                if not sz_ok:
                    preflight_blocked.append((rel_path, size_bytes, pre.detected_mime, sz_msg))
                else:
                    valid_queue.append((src_path, rel_path, size_bytes))

        # Check Role Session Quotas (max files & max total session size)
        valid_bytes_total = sum(sz for _, _, sz in valid_queue)
        quota_errs = check_session_quotas(len(valid_queue), valid_bytes_total, role_pol)
        if quota_errs:
            raise ValueError(" | ".join(quota_errs))

        # Reject spoofed/renamed files (e.g., PDF renamed to .jpg/.mp4) IMMEDIATELY before any copy/AV scan!
        if preflight_spoofed and policy.spoof_action == "strict_abort_rollback":
            reasons_list = []
            for src_path, rel_path, size_bytes, mime, reason in preflight_spoofed:
                db.add(
                    TransferFile(
                        session_id=session_id,
                        relative_path=rel_path,
                        size_bytes=size_bytes,
                        detected_mime=mime,
                        status="spoofed",
                        reason=reason,
                    )
                )
                reasons_list.append(f"{rel_path}: {reason}")
            msg = (
                "مسدودسازی فوری پیش از اسکن (تغییر نام جعلی/Spoof): "
                + " | ".join(reasons_list[:5])
            )
            session_row.status = "aborted_spoof"
            session_row.status_message = msg
            session_row.infected_files = len(preflight_spoofed)
            session_row.finished_at = datetime.now(timezone.utc)
            db.commit()
            record_audit(
                action="security.preflight_spoof_rejected",
                actor=username,
                severity="CRITICAL",
                resource_type="transfer_session",
                resource_id=session_id,
                details={"usb_serial": usb_dev.serial, "files": reasons_list[:20]},
                db=db,
            )
            _emit(
                "aborted_spoof",
                msg,
                total_files=total_files,
                processed_files=len(preflight_spoofed),
                infected_files=len(preflight_spoofed),
                total_bytes=total_bytes,
            )
            return

        # Reject disallowed extensions IMMEDIATELY before any copy/AV scan (when block_preflight or strict)!
        if preflight_blocked and policy.unsupported_action in ("block_preflight", "strict_abort_rollback"):
            blocked_names = []
            for rel_path, size_bytes, mime, reason in preflight_blocked:
                db.add(
                    TransferFile(
                        session_id=session_id,
                        relative_path=rel_path,
                        size_bytes=size_bytes,
                        detected_mime=mime,
                        status="blocked_policy",
                        reason=reason,
                    )
                )
                blocked_names.append(rel_path)
            msg = (
                f"انتقال متوقف شد (پیش از اسکن): {len(preflight_blocked)} فایل با فرمت غیرمجاز وجود دارد: "
                + ", ".join(blocked_names[:10])
            )
            session_row.status = "aborted_policy"
            session_row.status_message = msg
            session_row.blocked_policy_files = len(preflight_blocked)
            session_row.finished_at = datetime.now(timezone.utc)
            db.commit()
            record_audit(
                action="transfer.preflight_blocked_policy",
                actor=username,
                severity="WARNING",
                resource_type="transfer_session",
                resource_id=session_id,
                details={"usb_serial": usb_dev.serial, "blocked_files": blocked_names[:30]},
                db=db,
            )
            _emit(
                "aborted_policy",
                msg,
                total_files=total_files,
                processed_files=len(preflight_blocked),
                blocked_policy=len(preflight_blocked),
                total_bytes=total_bytes,
            )
            return

        # Record benign OS junk & (if skip_and_log) skipped unsupported files WITHOUT copying them to NVMe!
        processed = 0
        clean_count = 0
        skipped_junk = 0
        blocked_policy = 0
        infected_count = 0
        transferred_bytes = 0
        manifest_files: list[dict[str, Any]] = []

        for rel_path, size_bytes, reason in preflight_junk:
            skipped_junk += 1
            processed += 1
            db.add(
                TransferFile(
                    session_id=session_id,
                    relative_path=rel_path,
                    size_bytes=size_bytes,
                    status="skipped_junk",
                    reason=reason,
                )
            )
            manifest_files.append({"path": rel_path, "status": "skipped_junk", "reason": reason})

        for rel_path, size_bytes, mime, reason in preflight_blocked:
            blocked_policy += 1
            processed += 1
            db.add(
                TransferFile(
                    session_id=session_id,
                    relative_path=rel_path,
                    size_bytes=size_bytes,
                    detected_mime=mime,
                    status="blocked_policy",
                    reason=reason,
                )
            )
            manifest_files.append({"path": rel_path, "size_bytes": size_bytes, "status": "blocked_policy", "reason": reason})

        if not valid_queue:
            raise ValueError("هیچ فایل مجاز عکس/فیلمی در مسیر انتخاب‌شده وجود ندارد")

        # 3. Begin Atomic Staging Session (.inflight_<session_id>)
        final_rel_path = render_destination_subpath(
            template=dest_row.path_template,
            username=username,
            project_name=project_name,
            transfer_id=session_id,
        )
        planned_final_path = storage_driver.begin_session(session_id, final_rel_path)
        storage_started = True
        session_row.destination_path = planned_final_path
        db.commit()

        scratch_session_dir.mkdir(parents=True, exist_ok=True)
        _emit(
            "running",
            f"Pre-flight passed! Scanning {len(valid_queue)} valid media file(s) with {len(active_scanners)} AV engine(s)...",
            total_files=total_files,
            processed_files=processed,
            skipped_junk=skipped_junk,
            blocked_policy=blocked_policy,
            total_bytes=total_bytes,
            destination_path=planned_final_path,
        )

        abort_status: str | None = None
        abort_reason: str = ""

        # 4. Streaming File-by-File Sanitization Loop (ONLY pre-flight validated media files reach NVMe & AV!)
        for src_path, rel_path, size_bytes in valid_queue:
            if cancel_ev.is_set():
                abort_status = "aborted_user"
                abort_reason = "Transfer cancelled by operator"
                break

            _emit(
                "running",
                f"Processing {rel_path}",
                current_file=rel_path,
                total_files=total_files,
                processed_files=processed,
                clean_files=clean_count,
                skipped_junk=skipped_junk,
                blocked_policy=blocked_policy,
                infected_files=infected_count,
                total_bytes=total_bytes,
                transferred_bytes=transferred_bytes,
                destination_path=planned_final_path,
            )

            # I10: Scratch disk watermark. A failure to read disk usage is itself fatal (fail-closed).
            usage = shutil.disk_usage(scratch_session_dir)
            projected_used_pct = ((usage.used + size_bytes) / usage.total) * 100
            if projected_used_pct >= policy.scratch_max_usage_percent or usage.free < size_bytes + 512 * 1024 * 1024:
                raise ScratchSpaceError(
                    f"Scratch disk would reach {projected_used_pct:.1f}% (limit {policy.scratch_max_usage_percent}%) "
                    f"or lacks free space for '{rel_path}' ({size_bytes} bytes)"
                )

            # Copy from Read-Only USB to NVMe Scratch (protects against TOCTOU + computes bit-exact SHA-256)
            scratch_file = scratch_session_dir / f"f_{processed}_{Path(rel_path).name}"
            file_sha256 = ""
            try:
                file_sha256 = _copy_to_scratch_with_sha256(src_path, scratch_file, cancel_event=cancel_ev)

                if cancel_ev.is_set():
                    raise TransferCancelledError("Transfer cancelled before media validation")

                # Tier 1/2/3 Validation (Junk / Policy / Magic-Byte Spoof / ffprobe)
                val = validate_media_file(scratch_file, rel_path, policy)

                if val.status == ValidationStatus.UNVERIFIABLE:
                    raise RuntimeError(f"Fail-Closed: '{rel_path}' could not be verified: {val.reason}")

                if val.status == ValidationStatus.SKIPPED_JUNK:
                    skipped_junk += 1
                    processed += 1
                    rec = TransferFile(
                        session_id=session_id,
                        relative_path=rel_path,
                        size_bytes=size_bytes,
                        sha256=file_sha256,
                        detected_mime=val.detected_mime,
                        status="skipped_junk",
                        reason=val.reason,
                    )
                    db.add(rec)
                    manifest_files.append({"path": rel_path, "status": "skipped_junk", "reason": val.reason})
                    continue

                if val.status == ValidationStatus.BLOCKED_POLICY:
                    blocked_policy += 1
                    processed += 1
                    rec = TransferFile(
                        session_id=session_id,
                        relative_path=rel_path,
                        size_bytes=size_bytes,
                        sha256=file_sha256,
                        detected_mime=val.detected_mime,
                        status="blocked_policy",
                        reason=val.reason,
                    )
                    db.add(rec)
                    manifest_files.append(
                        {"path": rel_path, "size_bytes": size_bytes, "sha256": file_sha256, "status": "blocked_policy", "reason": val.reason}
                    )
                    if policy.unsupported_action == "strict_abort_rollback":
                        abort_status = "aborted_spoof"
                        abort_reason = f"Unsupported file blocked under strict policy: {rel_path} ({val.reason})"
                        break
                    continue

                if val.status == ValidationStatus.SPOOFED:
                    infected_count += 1
                    processed += 1
                    qpath = _preserve_quarantine_evidence(scratch_file, quarantine_root, session_id, rel_path, file_sha256)
                    db.add(
                        QuarantineRecord(
                            session_id=session_id,
                            username=username,
                            usb_serial=usb_dev.serial,
                            original_path=rel_path,
                            quarantine_path=str(qpath),
                            sha256=file_sha256,
                            size_bytes=size_bytes,
                            threat_type="spoofed",
                            threat_name=val.reason[:240],
                            detected_by="MediaValidator(MagicByte/ffprobe)",
                        )
                    )
                    db.add(
                        TransferFile(
                            session_id=session_id,
                            relative_path=rel_path,
                            size_bytes=size_bytes,
                            sha256=file_sha256,
                            detected_mime=val.detected_mime,
                            status="spoofed",
                            reason=val.reason,
                        )
                    )
                    db.commit()
                    record_audit(
                        action="security.spoofed_file_detected",
                        actor=username,
                        severity="CRITICAL",
                        resource_type="transfer_session",
                        resource_id=session_id,
                        details={
                            "file": rel_path,
                            "sha256": file_sha256,
                            "usb_serial": usb_dev.serial,
                            "reason": val.reason,
                        },
                        db=db,
                    )
                    manifest_files.append({"path": rel_path, "sha256": file_sha256, "status": "spoofed", "reason": val.reason})
                    if policy.spoof_action == "strict_abort_rollback":
                        abort_status = "aborted_spoof"
                        abort_reason = f"SECURITY ALERT: Spoofed file '{rel_path}' detected ({val.reason}). Entire transfer aborted & rolled back."
                        break
                    continue

                if cancel_ev.is_set():
                    raise TransferCancelledError("Transfer cancelled before AV scan")

                # Parallel Multi-AV Scan
                scan_results = scan_file_multi_engine(scratch_file, active_scanners)
                if cancel_ev.is_set():
                    raise TransferCancelledError("Transfer cancelled after AV scan")
                scan_dicts = [r.to_dict() for r in scan_results]

                decision = evaluate_scan_results(scan_results, policy)

                if decision.verdict == FileVerdict.INFECTED:
                    infected_hits = decision.infected_hits
                    infected_count += 1
                    processed += 1
                    hit = infected_hits[0]
                    detectors = decision.reason
                    qpath = _preserve_quarantine_evidence(scratch_file, quarantine_root, session_id, rel_path, file_sha256)
                    db.add(
                        QuarantineRecord(
                            session_id=session_id,
                            username=username,
                            usb_serial=usb_dev.serial,
                            original_path=rel_path,
                            quarantine_path=str(qpath),
                            sha256=file_sha256,
                            size_bytes=size_bytes,
                            threat_type="malware",
                            threat_name=hit.threat_name or "Malware",
                            detected_by=", ".join(h.engine_name for h in infected_hits),
                        )
                    )
                    db.add(
                        TransferFile(
                            session_id=session_id,
                            relative_path=rel_path,
                            size_bytes=size_bytes,
                            sha256=file_sha256,
                            detected_mime=val.detected_mime,
                            status="infected",
                            reason=detectors,
                            scan_results_json=json.dumps(scan_dicts, ensure_ascii=False),
                        )
                    )
                    db.commit()
                    record_audit(
                        action="security.malware_detected",
                        actor=username,
                        severity="CRITICAL",
                        resource_type="transfer_session",
                        resource_id=session_id,
                        details={
                            "file": rel_path,
                            "sha256": file_sha256,
                            "usb_serial": usb_dev.serial,
                            "detections": detectors,
                        },
                        db=db,
                    )
                    manifest_files.append(
                        {"path": rel_path, "sha256": file_sha256, "status": "infected", "detections": detectors}
                    )
                    if policy.malware_action == "strict_abort_rollback":
                        abort_status = "aborted_malware"
                        abort_reason = f"MALWARE DETECTED in '{rel_path}' ({detectors}). Entire transfer aborted & staged files rolled back."
                        break
                    continue

                if not decision.releasable:
                    # C1: errors AND insufficient coverage are both fail-closed: nothing unscanned is released.
                    db.add(
                        TransferFile(
                            session_id=session_id,
                            relative_path=rel_path,
                            size_bytes=size_bytes,
                            sha256=file_sha256,
                            detected_mime=val.detected_mime,
                            status="scan_error" if decision.verdict == FileVerdict.ERROR else "uncovered",
                            reason=decision.reason[:1000],
                            scan_results_json=json.dumps(scan_dicts, ensure_ascii=False),
                        )
                    )
                    db.commit()
                    raise RuntimeError(f"Fail-Closed on '{rel_path}': {decision.reason}")

                # File is verified bit-exact & clean -> Stream to Atomic Staging Destination
                storage_driver.upload_file(
                    local_path=scratch_file,
                    rel_file_path=rel_path,
                    expected_sha256=file_sha256 if policy.verify_end_to_end_sha256 else "",
                    cancel_event=cancel_ev,
                )
                clean_count += 1
                processed += 1
                transferred_bytes += size_bytes

                db.add(
                    TransferFile(
                        session_id=session_id,
                        relative_path=rel_path,
                        size_bytes=size_bytes,
                        sha256=file_sha256,
                        detected_mime=val.detected_mime,
                        status="clean",
                        reason="Verified clean",
                        scan_results_json=json.dumps(scan_dicts, ensure_ascii=False),
                    )
                )
                manifest_files.append(
                    {
                        "path": rel_path,
                        "size_bytes": size_bytes,
                        "sha256": file_sha256,
                        "mime": val.detected_mime,
                        "status": "clean",
                        "scanners": [
                            {"engine": r.engine_name, "verdict": r.verdict.value, "ms": r.duration_ms}
                            for r in scan_results
                        ],
                    }
                )

                session_row.processed_files = processed
                session_row.clean_files = clean_count
                session_row.skipped_junk_files = skipped_junk
                session_row.blocked_policy_files = blocked_policy
                session_row.infected_files = infected_count
                session_row.transferred_bytes = transferred_bytes
                db.commit()

                _emit(
                    "running",
                    f"Transferred {clean_count}/{total_files}: {rel_path}",
                    current_file=rel_path,
                    total_files=total_files,
                    processed_files=processed,
                    clean_files=clean_count,
                    skipped_junk=skipped_junk,
                    blocked_policy=blocked_policy,
                    infected_files=infected_count,
                    total_bytes=total_bytes,
                    transferred_bytes=transferred_bytes,
                    destination_path=planned_final_path,
                    recent_event={"path": rel_path, "status": "clean", "size_bytes": size_bytes},
                )
            except TransferCancelledError:
                abort_status = "aborted_user"
                abort_reason = "انتقال توسط کاربر لغو شد و فایل‌های موقت پاکسازی (Rollback) شدند."
                break
            finally:
                # Immediately reclaim NVMe scratch space after each file!
                scratch_file.unlink(missing_ok=True)

        # 5. Finalize: Atomic Rollback OR Atomic Promote + Manifest
        if abort_status:
            if storage_started and storage_driver:
                storage_driver.abort_session()
            session_row.status = abort_status
            session_row.status_message = abort_reason
            session_row.processed_files = processed
            session_row.clean_files = 0  # Rolled back
            session_row.skipped_junk_files = skipped_junk
            session_row.blocked_policy_files = blocked_policy
            session_row.infected_files = infected_count
            session_row.transferred_bytes = 0
            session_row.finished_at = datetime.now(timezone.utc)
            db.commit()
            record_audit(
                action=f"transfer.{abort_status}",
                actor=username,
                severity="CRITICAL" if "malware" in abort_status or "spoof" in abort_status else "WARNING",
                resource_type="transfer_session",
                resource_id=session_id,
                details={"reason": abort_reason, "usb_serial": usb_dev.serial},
                db=db,
            )
            _emit(
                abort_status,
                abort_reason,
                total_files=total_files,
                processed_files=processed,
                clean_files=0,
                skipped_junk=skipped_junk,
                blocked_policy=blocked_policy,
                infected_files=infected_count,
                total_bytes=total_bytes,
                transferred_bytes=0,
            )
            return

        manifest_obj = {
            "kiosk_mav_version": __version__,
            "transfer_id": session_id,
            "completed_at_utc": datetime.now(timezone.utc).isoformat(),
            "operator": {"username": username, "auth_provider": auth_provider},
            "project_name": project_name,
            "policy_mode": policy.malware_action,
            "usb_device": {
                "device": usb_dev.device_path,
                "vendor": usb_dev.vendor,
                "model": usb_dev.model,
                "serial": usb_dev.serial,
                "filesystem": usb_dev.filesystem,
            },
            "destination": {
                "name": dest_row.name,
                "driver": dest_row.driver,
                "path": planned_final_path,
            },
            "av_engines": engine_snapshots,
            "summary": {
                "total_files": total_files,
                "clean_files": clean_count,
                "skipped_junk_files": skipped_junk,
                "blocked_policy_files": blocked_policy,
                "infected_files": infected_count,
                "transferred_bytes": transferred_bytes,
            },
            "files": manifest_files,
        }
        manifest_bytes = json.dumps(manifest_obj, indent=2, ensure_ascii=False).encode("utf-8")
        final_committed_path = storage_driver.commit_session(manifest_bytes)

        session_row.status = "completed"
        session_row.status_message = (
            f"Completed safely: {clean_count} clean file(s) committed to staging"
            + (f" ({infected_count} quarantined)" if infected_count else "")
        )
        session_row.destination_path = final_committed_path
        session_row.processed_files = processed
        session_row.clean_files = clean_count
        session_row.skipped_junk_files = skipped_junk
        session_row.blocked_policy_files = blocked_policy
        session_row.infected_files = infected_count
        session_row.transferred_bytes = transferred_bytes
        session_row.manifest_json = manifest_bytes.decode("utf-8")
        session_row.finished_at = datetime.now(timezone.utc)
        db.commit()

        record_audit(
            action="transfer.completed",
            actor=username,
            severity="INFO",
            resource_type="transfer_session",
            resource_id=session_id,
            details={
                "clean_files": clean_count,
                "transferred_bytes": transferred_bytes,
                "destination_path": final_committed_path,
                "usb_serial": usb_dev.serial,
            },
            db=db,
        )
        _emit(
            "completed",
            session_row.status_message,
            total_files=total_files,
            processed_files=processed,
            clean_files=clean_count,
            skipped_junk=skipped_junk,
            blocked_policy=blocked_policy,
            infected_files=infected_count,
            total_bytes=total_bytes,
            transferred_bytes=transferred_bytes,
            destination_path=final_committed_path,
        )
    except Exception as exc:
        if storage_started and storage_driver:
            try:
                storage_driver.abort_session()
            except Exception:
                pass
        session_row.status = "failed"
        session_row.status_message = f"Transfer failed (rolled back): {exc}"
        session_row.finished_at = datetime.now(timezone.utc)
        db.commit()
        record_audit(
            action="transfer.failed",
            actor=username,
            severity="ERROR",
            resource_type="transfer_session",
            resource_id=session_id,
            details={"error": str(exc)},
            db=db,
        )
        _emit("failed", session_row.status_message)
    finally:
        if scratch_session_dir.exists():
            shutil.rmtree(scratch_session_dir, ignore_errors=True)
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
) -> TransferSession:
    """Creates a TransferSession record and launches the background streaming pipeline thread."""
    session_id = f"TX-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(3).upper()}"
    policy = get_config_manager().config.policy
    # Pre-create cancel Event BEFORE launching worker thread so immediate Cancel never races!
    _cancel_flags[session_id] = threading.Event()
    db = get_session_factory()()
    try:
        row = TransferSession(
            id=session_id,
            username=username,
            auth_provider=auth_provider,
            project_name=project_name.strip(),
            destination_id=destination_id,
            policy_mode=policy.malware_action,
            status="pending",
            status_message="Queued for Fail-Closed AV check...",
        )
        db.add(row)
        db.commit()
        db.refresh(row)
    finally:
        db.close()

    worker = threading.Thread(
        target=run_transfer_pipeline,
        kwargs={
            "session_id": session_id,
            "username": username,
            "auth_provider": auth_provider,
            "device_id": device_id,
            "destination_id": destination_id,
            "project_name": project_name.strip(),
            "selected_paths": selected_paths,
            "user_role": user_role,
        },
        daemon=True,
        name=f"kiosk-worker-{session_id}",
    )
    worker.start()
    return row
