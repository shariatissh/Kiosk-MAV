"""2.17: giving a file back from the quarantine after a false alarm.

* Two different administrators must agree, always; the person who brought the file is never one of them. A kiosk with
  one administrator needs a second one for this: a file an antivirus called malware is not one person's decision.
* The approvals do not release the file. They allow the kiosk to check it *again*: the content check and every
  antivirus with today's databases. Only when all of them call it clean is it sent. While one still reports it, the
  file stays where it is and the page says which one; after that antivirus was updated the check can be repeated, the
  approvals stay good for ``APPROVAL_DAYS``.
* The file goes to the destination of its transfer, into ``<transfer folder>/released-<number>/``, read back and
  compared like every file. The quarantine copy is then deleted and the record says who released it.
"""

from __future__ import annotations

import hashlib
import json
import logging
import shutil
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from sqlalchemy.orm import Session

from backend.app.audit import record_audit
from backend.app.db import QuarantineRecord, StorageDestination, TransferSession, get_session_factory, utcnow

log = logging.getLogger("kiosk_mav.quarantine")
NEED = 2
APPROVAL_DAYS = 14
_running: set[int] = set()
_lock = threading.Lock()


class ReleaseRefused(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


class _Kept(Exception):
    """The new check did not clear the file; ``code`` for the page."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def running() -> set[int]:
    """Records being checked or sent right now: the janitor leaves them alone."""
    with _lock:
        return set(_running)


def state(rec: QuarantineRecord) -> dict[str, Any]:
    """{} or {approvals, reason, result, message, at}; ``running`` while the check goes on."""
    try:
        doc = json.loads(rec.release_json or "{}")
    except ValueError:
        doc = {}
    if not doc:
        return {}
    since = datetime.now(timezone.utc) - timedelta(days=APPROVAL_DAYS)
    if rec.status == "quarantined":  # an old approval no longer counts
        doc["approvals"] = [a for a in doc.get("approvals") or [] if datetime.fromisoformat(a["at"]) > since]
        if not doc["approvals"]:
            return {}
    return {**doc, "needed": NEED, "running": rec.id in _running}


def _get(db: Session, rec_id: int) -> QuarantineRecord:
    rec = db.query(QuarantineRecord).filter(QuarantineRecord.id == rec_id).first()
    if rec is None:
        raise ReleaseRefused(404, "GONE", "این فایل در قرنطینه نیست.")
    if rec.status != "quarantined" or not rec.encrypted or not Path(rec.quarantine_path).is_file():
        raise ReleaseRefused(409, "GONE", "نسخه این فایل دیگر در قرنطینه نیست.")
    if rec.id in _running:
        raise ReleaseRefused(409, "RUNNING", "همین الان دارد دوباره بررسی می‌شود.")
    return rec


def _target(db: Session, rec: QuarantineRecord) -> tuple[TransferSession, StorageDestination]:
    tx = db.get(TransferSession, rec.session_id)
    dest = db.get(StorageDestination, tx.destination_id) if tx and tx.destination_id else None
    if tx is None:
        raise ReleaseRefused(409, "NO_TRANSFER", "سابقه انتقال این فایل پاک شده و مقصدش معلوم نیست.")
    if dest is None or not dest.enabled:
        raise ReleaseRefused(409, "NO_DESTINATION", "مقصد این انتقال دیگر فعال نیست.")
    return tx, dest


def approve(db: Session, rec_id: int, admin: str, provider: str, reason: str) -> dict[str, Any]:
    from backend.app.software_release import admins

    rec = _get(db, rec_id)
    tx, _dest = _target(db, rec)
    doc = state(rec)
    approvals = list(doc.get("approvals") or [])
    if (provider, admin) == (tx.auth_provider or "local", rec.username):
        raise ReleaseRefused(403, "OWN_FILE", "کسی که فایل را آورده نمی‌تواند برگرداندنش را تأیید کند.")
    if any((a.get("provider"), a["by"]) == (provider, admin) for a in approvals):
        raise ReleaseRefused(409, "SAME_ADMIN", "شما تأیید کرده‌اید؛ تأیید دوم باید با حساب یک مدیر دیگر باشد.")
    if not approvals and not reason.strip():
        raise ReleaseRefused(400, "NO_REASON", "بنویسید چرا این تشخیص اشتباه است.")
    others = [a for a in admins(db) if a not in ((provider, admin), (tx.auth_provider or "local", rec.username))]
    if not approvals and not others:
        raise ReleaseRefused(409, "ONE_ADMIN", "برای برگرداندن فایل، دو مدیر لازم است و این کیوسک مدیر دیگری ندارد.")
    approvals.append({"by": admin, "provider": provider, "at": utcnow().isoformat(), "note": reason.strip()[:500]})
    doc = {"approvals": approvals, "reason": doc.get("reason") or reason.strip()[:500], "result": "", "message": ""}
    rec.release_json = json.dumps(doc, ensure_ascii=False)
    db.commit()
    record_audit(action="quarantine.release_approved", actor=admin, severity="WARNING", resource_type="quarantine_record",
                 resource_id=str(rec.id), details={"file": rec.original_path, "sha256": rec.sha256, "threat": rec.threat_name,
                                                   "approvals": len(approvals), "needed": NEED, "note": reason.strip()[:500]})
    if len(approvals) >= NEED:
        start(rec.id)
    return state(rec)


def withdraw(db: Session, rec_id: int, admin: str) -> dict[str, Any]:
    rec = _get(db, rec_id)
    rec.release_json = "{}"
    db.commit()
    record_audit(action="quarantine.release_withdrawn", actor=admin, resource_type="quarantine_record", resource_id=str(rec.id),
                 details={"file": rec.original_path, "sha256": rec.sha256})
    return {}


def again(db: Session, rec_id: int, admin: str) -> dict[str, Any]:
    rec = _get(db, rec_id)
    _target(db, rec)
    if len(state(rec).get("approvals") or []) < NEED:
        raise ReleaseRefused(409, "NOT_APPROVED", "اول دو مدیر باید تأیید کنند.")
    record_audit(action="quarantine.release_checked_again", actor=admin, resource_type="quarantine_record", resource_id=str(rec.id),
                 details={"file": rec.original_path, "sha256": rec.sha256})
    start(rec.id)
    return state(rec)


def start(rec_id: int) -> None:
    with _lock:
        if rec_id in _running:
            return
        _running.add(rec_id)
    threading.Thread(target=_thread, args=(rec_id,), name=f"release-{rec_id}", daemon=True).start()


def _thread(rec_id: int) -> None:
    try:
        run(rec_id)
    finally:
        with _lock:
            _running.discard(rec_id)


def _check(db: Session, rec: QuarantineRecord, tx: TransferSession, plain: Path) -> list[dict[str, Any]]:
    from backend.app.config import get_config_manager
    from backend.app.roles import apply_role_to_policy
    from backend.app.scanners.base import ScanVerdict
    from backend.app.scanners.registry import (
        check_fail_closed_gate, discount_unhealthy, get_active_scanners, scan_file_multi_engine)
    from backend.app.scanners.validator import ValidationStatus, validate_media_file
    from backend.app.software_gate import all_clean, is_software

    if is_software(rec.original_path):
        raise _Kept("SOFTWARE", "a program is released through software approval, not from the quarantine")
    ok, msg, snap = check_fail_closed_gate(db=db)
    if not ok:
        raise _Kept("NOT_READY", msg)
    policy, _role = apply_role_to_policy(tx.user_role, get_config_manager().config.policy, db)
    val = validate_media_file(plain, rec.original_path, policy)
    if val.status != ValidationStatus.VALID:
        raise _Kept("CONTENT", str(val.reason))
    if val.rebuild:  # given back as it was, never changed: a file with active content the role does not allow stays
        raise _Kept("CONTENT", "active content: " + ", ".join(val.active_content or []))
    scanners = discount_unhealthy(get_active_scanners(db=db), snap)
    results = scan_file_multi_engine(plain, scanners)
    hits = [r for r in results if r.verdict == ScanVerdict.INFECTED]
    if hits:
        raise _Kept("STILL_DETECTED", ", ".join(f"{r.engine_name}: {r.threat_name or 'Malware'}" for r in hits))
    if not all_clean(results, len(scanners)):
        raise _Kept("NOT_CLEAN", "not every antivirus answered “clean”")
    return [{"engine": r.engine_name, "verdict": "clean"} for r in results]


def run(rec_id: int) -> str:
    """Checks and sends one approved file; returns the result code ("released" when it was sent)."""
    from backend.app.config import get_config_manager
    from backend.app.quarantine import decrypt_stream
    from backend.app.storage.base import render_destination_subpath
    from backend.app.storage.factory import build_driver_from_row

    work = Path(get_config_manager().config.paths.scratch_dir) / f"rel_{rec_id}"
    driver, started = None, False
    with get_session_factory()() as db:
        rec = db.get(QuarantineRecord, rec_id)
        if rec is None or rec.status != "quarantined" or len(state(rec).get("approvals") or []) < NEED:
            return "NOT_APPROVED"
        doc = json.loads(rec.release_json)
        by = [a["by"] for a in doc["approvals"]]
        what = {"file": rec.original_path, "sha256": rec.sha256, "approved_by": by}
        try:
            tx, dest = _target(db, rec)
            shutil.rmtree(work, ignore_errors=True)
            work.mkdir(parents=True, mode=0o750)
            plain = work / ("f" + PurePosixPath(rec.original_path.replace("\\", "/")).suffix.lower())
            h = hashlib.sha256()
            with plain.open("wb") as out:
                for chunk in decrypt_stream(Path(rec.quarantine_path), rec.wrapped_key):
                    out.write(chunk)
                    h.update(chunk)
            if h.hexdigest() != rec.sha256:
                raise _Kept("DAMAGED", "the quarantine copy is not the original file")
            scan = _check(db, rec, tx, plain)
            driver = build_driver_from_row(dest, username=tx.username, provider=tx.auth_provider or "local")
            started_at = tx.started_at if tx.started_at.tzinfo else tx.started_at.replace(tzinfo=timezone.utc)
            folder = render_destination_subpath(dest.path_template, tx.username, tx.project_name, tx.id, now=started_at.astimezone())
            driver.begin_session(f"QR-{rec.id}", f"{folder}/released-{rec.id}")
            started = True
            driver.upload_file(plain, rec.original_path, rec.sha256)
            final = driver.commit_session(None)
            started = False
            Path(rec.quarantine_path).unlink(missing_ok=True)
            rec.status, rec.wrapped_key = "released", ""
            rec.release_json = json.dumps({**doc, "result": "released", "message": "", "path": final, "scan": scan,
                                           "at": utcnow().isoformat()}, ensure_ascii=False)
            db.commit()
            record_audit(action="quarantine.released", actor=by[-1], severity="WARNING", resource_type="quarantine_record",
                         resource_id=str(rec.id), details={**what, "destination_path": final, "scan": scan})
            return "released"
        except Exception as exc:
            if started and driver is not None:
                try:
                    driver.abort_session()
                except Exception:
                    log.warning("could not clean up after a failed release")
            code = getattr(exc, "code", "DELIVERY")
            db.rollback()
            rec = db.get(QuarantineRecord, rec_id)
            if rec is not None:
                rec.release_json = json.dumps({**doc, "result": code, "message": str(exc)[:500], "at": utcnow().isoformat()}, ensure_ascii=False)
                db.commit()
            record_audit(action="quarantine.release_refused", actor=by[-1], severity="WARNING", resource_type="quarantine_record",
                         resource_id=str(rec_id), details={**what, "code": code, "why": str(exc)[:300]})
            return str(code)
        finally:
            shutil.rmtree(work, ignore_errors=True)
            if driver is not None:
                driver.close()


def released_for(db: Session, session_id: str) -> list[dict[str, Any]]:
    """For "My transfers": files of this transfer that came back from the quarantine later."""
    rows = db.query(QuarantineRecord).filter(QuarantineRecord.session_id == session_id, QuarantineRecord.status == "released").all()
    return [{"path": r.original_path, "destination_path": state(r).get("path", ""), "at": state(r).get("at", "")} for r in rows]
