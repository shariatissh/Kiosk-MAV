"""Bounded transfer worker pool, crash recovery and the janitor (I8, I10, I16).

v1 started one unbounded ``threading.Thread`` per transfer and kept no record of what was running, so:

* N concurrent operators meant N parallel AV scans that exhausted RAM/scratch;
* a service restart left sessions forever "running", their ``.inflight_*`` directories on the share and
  their scratch copies (possibly live malware) on disk;
* nothing ever deleted old scratch, quarantine evidence, transfer rows, audit rows or auth sessions.

v2:

* ``get_worker_pool()`` – a ``ThreadPoolExecutor`` sized by ``policy.max_concurrent_workers``; extra
  transfers wait in status ``queued``.
* ``recover_interrupted_sessions()`` – run once at startup: every session still in an active status is marked
  ``failed`` ("interrupted by service restart"), its destination ``.inflight`` is aborted and its scratch removed.
* ``Janitor`` – a daemon thread that periodically expires auth sessions / OIDC states, removes orphaned
  scratch, purges quarantine evidence past ``purge_after``, prunes transfers and audit rows past retention,
  and fails sessions whose heartbeat is older than ``stale_session_minutes``.
"""

from __future__ import annotations

import logging
import shutil
import threading
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from collections.abc import Callable

from backend.app import quarantine_release
from backend.app.audit import record_audit
from backend.app.config import get_config_manager
from backend.app.db import (
    AuditLog,
    AuthSession,
    OidcState,
    QuarantineRecord,
    StorageDestination,
    TransferFile,
    TransferSession,
    get_session_factory,
)

log = logging.getLogger("kiosk_mav.worker")

_pool: ThreadPoolExecutor | None = None
_pool_size = 0
_pool_lock = threading.Lock()
_futures: dict[str, Future] = {}


def _aware(ts: datetime | None) -> datetime | None:
    if ts is None:
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)


def get_worker_pool() -> _WorkerPool:
    return _WorkerPool()


class _WorkerPool:
    """Thin facade so callers never hold a stale executor after a resize."""

    def submit(self, fn: Callable[..., Any], **kwargs: Any) -> Future:
        global _pool, _pool_size
        size = get_config_manager().config.policy.max_concurrent_workers
        with _pool_lock:
            if _pool is None or _pool_size != size:
                old = _pool
                _pool = ThreadPoolExecutor(max_workers=size, thread_name_prefix="transfer")
                _pool_size = size
                if old is not None:
                    old.shutdown(wait=False)  # running jobs finish; queued ones already submitted keep running
            fut = _pool.submit(_guarded, fn, kwargs)
            sid = kwargs.get("session_id")
            if sid:
                _futures[sid] = fut
                def _forget(_f: Future, s: str = sid) -> None:
                    _futures.pop(s, None)

                fut.add_done_callback(_forget)
            return fut

    @staticmethod
    def cancel_queued(session_id: str) -> bool:
        """2.17: True when the transfer was still waiting for its turn and now never starts."""
        fut = _futures.get(session_id)
        return fut is not None and fut.cancel()

    @staticmethod
    def active_count() -> int:
        return sum(1 for f in list(_futures.values()) if not f.done())


def _guarded(fn: Callable[..., Any], kwargs: dict[str, Any]) -> Any:
    try:
        return fn(**kwargs)
    except Exception:  # pragma: no cover - run_transfer_pipeline already records its own failures
        log.exception("transfer worker crashed")
        sid = kwargs.get("session_id")
        if sid:
            _mark_failed(sid, "Internal worker error (see service log)")
        return None


def shutdown_pool(wait: bool = False) -> None:
    global _pool
    with _pool_lock:
        if _pool is not None:
            _pool.shutdown(wait=wait, cancel_futures=True)
            _pool = None


def _mark_failed(session_id: str, message: str) -> None:
    from backend.app.pipeline.engine import ACTIVE_STATUSES

    db = get_session_factory()()
    try:
        row = db.get(TransferSession, session_id)
        if row and row.status in ACTIVE_STATUSES:
            row.status = "failed"
            row.status_message = message
            row.finished_at = datetime.now(timezone.utc)
            row.heartbeat_at = None
            db.commit()
    finally:
        db.close()


def _abort_remote_inflight(db, row: TransferSession) -> str:
    if not row.destination_id:
        return "no destination"
    dest = db.get(StorageDestination, row.destination_id)
    if dest is None:
        return "destination deleted"
    from backend.app.storage.factory import build_driver_from_row

    driver = None
    try:
        driver = build_driver_from_row(dest, username=row.username, provider=row.auth_provider or "local")
        driver.transfer_id = row.id
        driver.inflight_rel_path = f".inflight_{row.id}"
        driver.abort_session()
        return "aborted"
    except Exception as exc:  # destination may be offline; the janitor does not retry remote cleanup
        return f"abort failed: {exc.__class__.__name__}"
    finally:
        if driver is not None:
            try:
                driver.close()
            except Exception:
                pass


def _cleanup_session_artifacts(db, row: TransferSession) -> dict[str, str]:
    cfg = get_config_manager().config
    scratch = Path(cfg.paths.scratch_dir) / row.id
    if scratch.exists():
        shutil.rmtree(scratch, ignore_errors=True)
    result = {"scratch": "removed", "inflight": _abort_remote_inflight(db, row)}
    if row.usb_device_id:
        try:
            from backend.app.usb.monitor import unmount_usb

            unmount_usb(row.usb_device_id)
            result["usb"] = "unmounted"
        except Exception as exc:
            result["usb"] = f"unmount failed: {exc.__class__.__name__}"
    return result


def recover_interrupted_sessions() -> list[str]:
    """Fails every session left active by a crash/restart and cleans up after it (I10)."""
    from backend.app.pipeline.engine import ACTIVE_STATUSES

    recovered: list[str] = []
    db = get_session_factory()()
    try:
        rows = db.query(TransferSession).filter(TransferSession.status.in_(list(ACTIVE_STATUSES))).all()
        for row in rows:
            if row.id in _futures and not _futures[row.id].done():
                continue  # really running in this process (tests / hot reload)
            details = _cleanup_session_artifacts(db, row)
            row.status = "failed"
            row.status_message = "Interrupted by service restart; destination staging rolled back"
            row.finished_at = datetime.now(timezone.utc)
            row.heartbeat_at = None
            db.commit()
            recovered.append(row.id)
            record_audit(action="transfer.recovered_after_restart", severity="WARNING",
                         resource_type="transfer_session", resource_id=row.id, details=details)
    finally:
        db.close()
    return recovered


# ------------------------------------------------------------------------------------------- janitor
class Janitor:
    def __init__(self, interval_seconds: float = 300.0) -> None:
        self.interval = interval_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.last_run: datetime | None = None
        self.last_report: dict[str, int] = {}

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="janitor", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        while not self._stop.wait(self.interval if self.last_run else 30.0):
            try:
                self.run_once()
            except Exception:
                log.exception("janitor pass failed")

    def run_once(self) -> dict[str, int]:
        from backend.app.pipeline.engine import ACTIVE_STATUSES

        cfg = get_config_manager().config
        pol = cfg.policy
        now = datetime.now(timezone.utc)
        report = {"auth_sessions": 0, "oidc_states": 0, "scratch_dirs": 0, "quarantine_purged": 0,
                  "transfers_pruned": 0, "audit_pruned": 0, "stale_failed": 0, "mav_pruned": 0}
        db = get_session_factory()()
        try:
            # 0. 2.5: web MAV scan records older than mav.history_days
            if cfg.deployment.role == "mav":
                from backend.app.mav import purge_old

                report["mav_pruned"] = purge_old(db)

            # 1. auth sessions and OIDC states
            report["auth_sessions"] = db.query(AuthSession).filter(
                (AuthSession.expires_at < now) | (AuthSession.revoked_at.is_not(None))
            ).delete(synchronize_session=False)
            report["oidc_states"] = db.query(OidcState).filter(
                OidcState.created_at < now - timedelta(minutes=15)
            ).delete(synchronize_session=False)
            db.commit()

            # 2. stale sessions (worker hung, heartbeat stopped)
            stale_before = now - timedelta(minutes=pol.stale_session_minutes)
            for row in db.query(TransferSession).filter(TransferSession.status.in_(list(ACTIVE_STATUSES))).all():
                hb = _aware(row.heartbeat_at) or _aware(row.started_at)
                if hb and hb < stale_before and not (row.id in _futures and not _futures[row.id].done()):
                    details = _cleanup_session_artifacts(db, row)
                    row.status = "failed"
                    row.status_message = "Heartbeat lost; session failed by janitor"
                    row.finished_at = now
                    db.commit()
                    report["stale_failed"] += 1
                    record_audit(action="transfer.stale_failed", severity="WARNING",
                                 resource_type="transfer_session", resource_id=row.id, details=details)

            # 3. orphaned scratch directories
            active_ids = {r[0] for r in db.query(TransferSession.id).filter(
                TransferSession.status.in_(list(ACTIVE_STATUSES))).all()}
            scratch_root = Path(cfg.paths.scratch_dir)
            if scratch_root.is_dir():
                for child in scratch_root.iterdir():
                    if child.name in ("_archives", "mav", "filetest"):  # 2.2 opened archives (until eject); 2.5 MAV uploads;
                        # 2.13 file tests delete their own folder (2.17: a long test lost its files here)
                        continue
                    if child.name.startswith("sw_"):  # 2.15: an approved software file being delivered
                        from backend.app.software_release import _delivering

                        if _delivering:
                            continue
                    if child.name.startswith("rel_") and quarantine_release.running():  # 2.17: a file being given back
                        continue
                    if child.is_dir() and child.name not in active_ids:
                        shutil.rmtree(child, ignore_errors=True)
                        report["scratch_dirs"] += 1
                from backend.app.usb.archives import SANDBOX_TTL_SECONDS
                from backend.app.usb.archives import forget as forget_archives
                report["archive_dirs"] = forget_archives(older_than=SANDBOX_TTL_SECONDS)

            # 4. quarantine retention
            for q in db.query(QuarantineRecord).filter(
                QuarantineRecord.status == "quarantined",
                QuarantineRecord.purge_after.is_not(None),
                QuarantineRecord.purge_after < now,
            ).all():
                if q.id in quarantine_release.running():
                    continue
                Path(q.quarantine_path).unlink(missing_ok=True)
                q.status = "purged"
                q.wrapped_key = ""
                report["quarantine_purged"] += 1
            db.commit()

            from backend.app.quarantine import purge_over_limit

            report["quarantine_purged"] += purge_over_limit(db, Path(cfg.paths.quarantine_dir), pol.quarantine_max_gb)

            # 4b. 2.15: held software nobody decided on (and copies a crash left behind)
            from backend.app.software_gate import vault_dir
            from backend.app.software_release import expire as expire_software

            report["software_expired"] = expire_software(db, now, vault_dir(Path(cfg.paths.quarantine_dir)))

            # 4c. 2.17: drives whose people have left (idle or expired session, pulled out without "Eject")
            if cfg.deployment.role == "kiosk":
                from backend.app.auth.local_screen import release_left

                report["drives_closed"] = len(release_left(db))

            # 5. transfer history retention
            cutoff = now - timedelta(days=pol.transfer_retention_days)
            old_ids = [r[0] for r in db.query(TransferSession.id).filter(
                TransferSession.finished_at.is_not(None), TransferSession.finished_at < cutoff).all()]
            if old_ids:
                db.query(TransferFile).filter(TransferFile.session_id.in_(old_ids)).delete(synchronize_session=False)
                report["transfers_pruned"] = db.query(TransferSession).filter(
                    TransferSession.id.in_(old_ids)).delete(synchronize_session=False)
                db.commit()

            # 6. audit retention: drop an old *prefix* only, so the remaining chain still verifies; the new
            #    anchor (first remaining entry hash) is itself recorded as an audit event.
            audit_cutoff = now - timedelta(days=pol.audit_retention_days)
            last_old = db.query(AuditLog.id).filter(AuditLog.timestamp < audit_cutoff).order_by(
                AuditLog.id.desc()).first()
            if last_old:
                report["audit_pruned"] = db.query(AuditLog).filter(AuditLog.id <= last_old[0]).delete(
                    synchronize_session=False)
                db.commit()
                from backend.app.audit import note_pruned

                note_pruned(db)
                anchor = db.query(AuditLog).order_by(AuditLog.id.asc()).first()
                record_audit(action="audit.retention_pruned", severity="INFO", resource_type="audit",
                             details={"pruned": report["audit_pruned"],
                                      "new_anchor_id": anchor.id if anchor else None,
                                      "new_anchor_prev_hash": anchor.prev_hash if anchor else None})
        finally:
            db.close()
        self.last_run = now
        self.last_report = report
        return report


janitor = Janitor()
