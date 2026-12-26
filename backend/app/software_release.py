"""2.15: the administrator side of "hold and release" (see software_gate).

* ``approve``: one administrator's approval of a waiting request. With enough approvals (the role's setting at the
  time the file was held: 1 or 2 different administrators) the request is ``approved`` and delivered in the
  background. Scope "role" also puts the exact file on the approved list for the requester's role, so it goes
  straight through next time.
* Who may approve: any administrator except the person who brought the file, unless there are not enough other
  administrators on this kiosk (a one-administrator office must not be stuck); that case is audited as
  ``self_approved``.
* ``deliver``: decrypts the held copy, checks its SHA-256, scans it again with every antivirus (today's databases),
  writes it into ``<transfer folder>/approved-<code>/`` on the transfer's destination (read back and verified by the
  storage driver like every file) and deletes the held copy. A file an antivirus now calls infected goes to the
  quarantine instead. A destination that cannot be reached leaves the request ``approved`` with the error, and an
  administrator can try again.
* ``expire``: requests nobody decided on are deleted after HOLD_DAYS (janitor). 2.17: so are approved ones that
  could not be delivered for HOLD_DAYS after the approval (destination gone, engine broken), and the log says so.
* ``resume``: approved files a restart caught before their delivery are sent on their own at the next start (2.17).
"""

from __future__ import annotations

import hashlib
import json
import shutil
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from backend.app.audit import record_audit
from backend.app.software_gate import HOLD_DAYS, all_clean, roles_of

_delivering: set[int] = set()
_lock = threading.Lock()


class ReleaseError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def approvals_of(row: Any) -> list[dict[str, Any]]:
    try:
        items = json.loads(row.approvals_json or "[]")
    except ValueError:
        items = []
    return items if isinstance(items, list) else []


EXTERNAL_ADMIN_DAYS = 180  # an LDAP/SSO administrator not seen for this long no longer counts as "another one"


def admins(db: Session) -> list[tuple[str, str]]:
    """Everybody who could approve, as (sign-in method, name). 2.17: with LDAP and SSO administrators; only local ones
    were counted, so in an office with LDAP administrators anybody was allowed to approve their own request."""
    from backend.app.config import get_config_manager
    from backend.app.db import ExternalAccount, RoleProfile, User

    roles = [r.name for r in db.query(RoleProfile).filter(RoleProfile.is_admin.is_(True)).all()]
    out = [("local", u.username) for u in db.query(User).filter(User.is_active.is_(True), User.role.in_(roles)).all()]
    auth = get_config_manager().config.auth
    on = [p for p, enabled in (("ldap", auth.ldap.enabled), ("oidc", auth.oidc.enabled)) if enabled]
    since = datetime.now(timezone.utc) - timedelta(days=EXTERNAL_ADMIN_DAYS)
    return out + [(x.provider, x.username) for x in db.query(ExternalAccount).filter(
        ExternalAccount.provider.in_(on), ExternalAccount.role.in_(roles), ExternalAccount.last_login_at > since).all()]


def admin_usernames(db: Session) -> list[str]:
    return [name for _provider, name in admins(db)]


def history(db: Session, sha256: str, exclude_id: int) -> dict[str, int]:
    from backend.app.db import SoftwareRequest

    out = {"delivered": 0, "rejected": 0, "expired": 0}
    for (st,) in db.query(SoftwareRequest.status).filter(SoftwareRequest.sha256 == sha256,
                                                          SoftwareRequest.id != exclude_id).all():
        if st in out:
            out[st] += 1
    return out


def serialize(db: Session, r: Any, admin_view: bool = True) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": r.id, "code": r.code, "session_id": r.session_id, "file_name": r.file_name, "rel_path": r.rel_path,
        "size_bytes": r.size_bytes, "status": r.status, "reason": r.reason, "destination_name": r.destination_name,
        "project_name": r.project_name, "created_at": r.created_at, "expires_at": r.expires_at,
        "decided_at": r.decided_at, "delivered_at": r.delivered_at, "delivered_path": r.delivered_path,
        "note": r.note, "approvals_needed": r.approvals_needed, "approvals": approvals_of(r),
        "delivering": r.id in _delivering,
    }
    if admin_view:
        from backend.app.db import ApprovedSoftware, RoleProfile

        role = db.query(RoleProfile).filter(RoleProfile.name == r.user_role).first()
        listed = db.query(ApprovedSoftware).filter(ApprovedSoftware.sha256 == r.sha256).first()
        data.update({
            "sha256": r.sha256, "username": r.username, "user_role": r.user_role,
            "user_role_label": (role.display_name or role.name) if role else r.user_role,
            "scan": json.loads(r.scan_json or "[]"), "info": json.loads(r.info_json or "{}"),
            "scope": r.scope, "decided_by": r.decided_by, "error": r.error,
            "history": history(db, r.sha256, r.id),
            "listed": bool(listed and listed.status == "approved"),
        })
    elif r.status == "rejected":
        data["note"] = r.note
    return data


def approve(db: Session, request_id: int, admin: str, scope: str, note: str, provider: str = "local") -> Any:
    """``scope`` is what this administrator agrees to. 2.17: with two approvals the file goes on the role's list only
    when both said so; the second one can no longer widen what the first one approved."""
    from backend.app.db import ApprovedSoftware, SoftwareRequest, utcnow

    row = db.query(SoftwareRequest).filter(SoftwareRequest.id == request_id).first()
    if row is None:
        raise ReleaseError(404, "Not found")
    if row.status != "waiting":
        raise ReleaseError(409, "این درخواست دیگر منتظر تأیید نیست.")
    approvals = approvals_of(row)
    if any(a.get("by") == admin and a.get("provider", "local") == provider for a in approvals):
        raise ReleaseError(409, "شما این فایل را تأیید کرده‌اید؛ تأیید بعدی باید با حساب یک مدیر دیگر باشد.")
    need = max(1, int(row.approvals_needed or 1))
    self_approved = False
    if (provider, admin) == (row.auth_provider or "local", row.username):
        others = [a for a in admins(db) if a != (provider, admin)]
        if len(others) >= need:
            raise ReleaseError(403, "کسی که فایل را آورده نمی‌تواند خودش آن را تأیید کند؛ از مدیر دیگری بخواهید.")
        self_approved = True  # not enough other administrators: allowed, and said so in the log
    approvals.append({"by": admin, "at": utcnow().isoformat(), "self": self_approved, "provider": provider,
                      "scope": scope if scope in ("once", "role") else "once"})
    row.approvals_json = json.dumps(approvals, ensure_ascii=False)
    if note.strip():
        row.note = note.strip()[:500]
    row.scope = "role" if all(a.get("scope", row.scope) == "role" for a in approvals) else "once"
    final = len(approvals) >= need
    if final:
        row.status, row.decided_by, row.decided_at = "approved", admin, utcnow()
        if row.scope == "role":
            listed = db.query(ApprovedSoftware).filter(ApprovedSoftware.sha256 == row.sha256).first()
            if listed is None:
                listed = ApprovedSoftware(sha256=row.sha256, size_bytes=row.size_bytes, requested_by=row.username)
                db.add(listed)
            roles = roles_of(listed) if listed.status == "approved" else []
            if listed.status == "approved" and not roles:
                pass  # already allowed for every role
            elif row.user_role not in roles:
                roles.append(row.user_role)
            listed.roles_json = json.dumps(roles, ensure_ascii=False)
            listed.file_name = listed.file_name or row.file_name
            listed.status = "approved"
            names = [a["by"] for a in approvals]
            listed.proposed_by, listed.proposed_at = names[0], utcnow()
            listed.approved_by, listed.approved_at = names[-1], utcnow()
            listed.closed_by, listed.closed_at = "", None
            listed.note = (f"{row.code}: " + (row.reason or ""))[:500]
    db.commit()
    db.refresh(row)
    record_audit(action="software.self_approved" if self_approved else "software.approved", actor=admin,
                 severity="WARNING", resource_type="software_request", resource_id=row.code,
                 details={"file": row.rel_path, "sha256": row.sha256, "requested_by": row.username,
                          "approvals": approvals, "needed": need, "final": final, "scope": row.scope})
    if final:
        start_delivery(row.id)
    return row


def reject(db: Session, request_id: int, admin: str, note: str) -> Any:
    from backend.app.db import SoftwareRequest, utcnow

    row = db.query(SoftwareRequest).filter(SoftwareRequest.id == request_id).first()
    if row is None:
        raise ReleaseError(404, "Not found")
    if row.status not in ("waiting", "approved"):
        raise ReleaseError(409, "این درخواست بسته شده است.")
    if row.id in _delivering:
        raise ReleaseError(409, "این فایل در حال ارسال به مقصد است.")
    row.status, row.decided_by, row.decided_at = "rejected", admin, utcnow()
    row.note = note.strip()[:500] or row.note
    _drop_copy(row)
    db.commit()
    db.refresh(row)
    record_audit(action="software.rejected", actor=admin, severity="WARNING", resource_type="software_request",
                 resource_id=row.code, details={"file": row.rel_path, "sha256": row.sha256,
                                                "requested_by": row.username, "note": row.note})
    return row


def _drop_copy(row: Any) -> None:
    if row.vault_path:
        Path(row.vault_path).unlink(missing_ok=True)
    row.vault_path, row.wrapped_key = "", ""


def start_delivery(request_id: int) -> bool:
    with _lock:
        if request_id in _delivering:
            return False
        _delivering.add(request_id)
    threading.Thread(target=_deliver_thread, args=(request_id,), name=f"sw-deliver-{request_id}", daemon=True).start()
    return True


def _deliver_thread(request_id: int) -> None:
    try:
        deliver(request_id)
    finally:
        with _lock:
            _delivering.discard(request_id)


def deliver(request_id: int) -> None:
    from backend.app.config import get_config_manager
    from backend.app.db import QuarantineRecord, SoftwareRequest, StorageDestination, get_session_factory, utcnow
    from backend.app.quarantine import decrypt_stream, encrypt_to_vault, purge_after_date
    from backend.app.scanners.registry import (
        check_fail_closed_gate,
        discount_unhealthy,
        get_active_scanners,
        scan_file_multi_engine,
    )
    from backend.app.scanners.base import ScanVerdict
    from backend.app.signing import SIG_SUFFIX, sign_manifest
    from backend.app.storage.factory import build_driver_from_row
    from backend.app import __version__

    db = get_session_factory()()
    cfg = get_config_manager().config
    row = db.query(SoftwareRequest).filter(SoftwareRequest.id == request_id).first()
    if row is None or row.status != "approved":
        db.close()
        return
    work = Path(cfg.paths.scratch_dir) / f"sw_{row.code}"
    driver = None
    started = False
    try:
        if not row.vault_path or not Path(row.vault_path).is_file():
            raise RuntimeError("نسخه نگه‌داشته فایل پیدا نشد.")
        work.mkdir(parents=True, exist_ok=True, mode=0o750)
        plain = work / Path(row.rel_path.replace("\\", "/")).name
        h = hashlib.sha256()
        with plain.open("wb") as out:
            for chunk in decrypt_stream(Path(row.vault_path), row.wrapped_key):
                out.write(chunk)
                h.update(chunk)
        plain.chmod(0o640)
        if h.hexdigest() != row.sha256:
            raise RuntimeError("کد فایل نگه‌داشته با کد اصلی یکی نیست.")

        gate_ok, gate_msg, snap = check_fail_closed_gate(db=db)
        if not gate_ok:
            raise RuntimeError(f"آنتی‌ویروس‌ها آماده نیستند: {gate_msg}")
        scanners = discount_unhealthy(get_active_scanners(db=db), snap)
        results = scan_file_multi_engine(plain, scanners)
        scan = [{"engine": r.engine_name, "verdict": r.verdict.value if hasattr(r.verdict, "value") else str(r.verdict)}
                for r in results]
        if any(r.verdict == ScanVerdict.INFECTED for r in results):
            qpath = Path(cfg.paths.quarantine_dir) / f"sw_{row.code}" / f"{row.sha256[:16]}.kmavq"
            wrapped = encrypt_to_vault(plain, qpath)
            hits = [r for r in results if r.verdict == ScanVerdict.INFECTED]
            db.add(QuarantineRecord(
                session_id=row.session_id, username=row.username, original_path=row.rel_path, quarantine_path=str(qpath), sha256=row.sha256,
                size_bytes=row.size_bytes, threat_type="malware",
                threat_name=", ".join(f"{x.engine_name}:{x.threat_name or 'Malware'}" for x in hits)[:255],
                detected_by=", ".join(x.engine_name for x in hits)[:128], encrypted=True, wrapped_key=wrapped,
                purge_after=purge_after_date()))
            row.status = "rejected"
            row.note = "پیش از ارسال، آنتی‌ویروس با بانک ویروس تازه در این فایل بدافزار پیدا کرد؛ فایل به قرنطینه رفت."
            row.scan_json = json.dumps(scan, ensure_ascii=False)
            _drop_copy(row)
            db.commit()
            record_audit(action="software.malware_on_release", severity="CRITICAL", resource_type="software_request",
                         resource_id=row.code, details={"file": row.rel_path, "sha256": row.sha256, "scan": scan})
            return
        if not all_clean(results, len(scanners)):
            raise RuntimeError("همه آنتی‌ویروس‌ها نتیجه «سالم» ندادند؛ بعد از رفع مشکل آنتی‌ویروس دوباره بفرستید.")

        dest = db.query(StorageDestination).filter(StorageDestination.id == row.destination_id,
                                                   StorageDestination.enabled.is_(True)).first()
        if dest is None:
            raise RuntimeError("مقصد این انتقال دیگر فعال نیست.")
        driver = build_driver_from_row(dest, username=row.username, provider=row.auth_provider or "local")
        folder = f"{row.dest_rel_path.strip('/')}/approved-{row.code}".strip("/")
        driver.begin_session(f"SW-{row.code}", folder)
        started = True
        driver.upload_file(local_path=plain, rel_file_path=row.rel_path, expected_sha256=row.sha256)
        manifest = {
            "schema": "kiosk-mav-software-release/1", "kiosk_mav_version": __version__, "request": row.code,
            "transfer_id": row.session_id, "released_at_utc": datetime.now(timezone.utc).isoformat(),
            "operator": {"username": row.username, "role": row.user_role}, "reason": row.reason,
            "approvals": approvals_of(row), "scope": row.scope,
            "files": [{"path": row.rel_path, "size_bytes": row.size_bytes, "sha256": row.sha256, "status": "clean",
                       "software_approval": {"request": row.code, "approved_by": [a["by"] for a in approvals_of(row)]},
                       "scanners": scan}],
        }
        mbytes = json.dumps(manifest, indent=2, ensure_ascii=False).encode("utf-8")
        sig_bytes, _doc = sign_manifest(mbytes)
        in_folder = bool(getattr(driver, "write_receipt", False))
        final = driver.commit_session(mbytes if in_folder else None,
                                      extra_files={"_SCAN_MANIFEST.json" + SIG_SUFFIX: sig_bytes} if in_folder else None)
        started = False
        row.status, row.delivered_path, row.delivered_at, row.error = "delivered", final, utcnow(), ""
        row.scan_json = json.dumps(scan, ensure_ascii=False)
        _drop_copy(row)
        db.commit()
        record_audit(action="software.delivered", actor=row.decided_by or "system", severity="WARNING",
                     resource_type="software_request", resource_id=row.code,
                     details={"file": row.rel_path, "sha256": row.sha256, "destination_path": final,
                              "approvals": approvals_of(row), "requested_by": row.username, "scan": scan})
    except Exception as exc:  # stays "approved": an administrator can try again
        if started and driver is not None:
            try:
                driver.abort_session()
            except Exception:
                pass
        db.rollback()
        row = db.query(SoftwareRequest).filter(SoftwareRequest.id == request_id).first()
        if row is not None:
            row.error = str(exc)[:2000]
            db.commit()
            record_audit(action="software.delivery_failed", severity="ERROR", resource_type="software_request",
                         resource_id=row.code, details={"file": row.rel_path, "error": str(exc)[:500]})
    finally:
        shutil.rmtree(work, ignore_errors=True)
        if driver is not None:
            try:
                driver.close()
            except Exception:
                pass
        db.close()


def retry(db: Session, request_id: int, admin: str) -> Any:
    from backend.app.db import SoftwareRequest

    row = db.query(SoftwareRequest).filter(SoftwareRequest.id == request_id).first()
    if row is None:
        raise ReleaseError(404, "Not found")
    if row.status != "approved":
        raise ReleaseError(409, "فقط فایل تأییدشده‌ای که هنوز به مقصد نرسیده دوباره فرستاده می‌شود.")
    row.error = ""
    db.commit()
    record_audit(action="software.delivery_retry", actor=admin, severity="INFO", resource_type="software_request",
                 resource_id=row.code, details={"file": row.rel_path})
    start_delivery(row.id)
    return row


def resume(db: Session) -> list[str]:
    """At start-up: approved, not delivered, and no error recorded means the service stopped in between. A delivery
    that failed keeps its error and waits for an administrator's "send again"."""
    from backend.app.db import SoftwareRequest

    codes = []
    for row in db.query(SoftwareRequest).filter(SoftwareRequest.status == "approved", SoftwareRequest.error == "").all():
        if start_delivery(row.id):
            codes.append(row.code)
            record_audit(action="software.delivery_resumed", severity="INFO", resource_type="software_request",
                         resource_id=row.code, details={"file": row.rel_path})
    return codes


def expire(db: Session, now: datetime, vault_root: Path) -> int:
    """Janitor: waiting requests past ``expires_at`` are closed and their copy deleted; vault files no request
    points to (a crash mid-transfer) are removed after a day."""
    from backend.app.db import SoftwareRequest

    n = 0
    for row in db.query(SoftwareRequest).filter(SoftwareRequest.status == "waiting",
                                                SoftwareRequest.expires_at.is_not(None),
                                                SoftwareRequest.expires_at < now).all():
        row.status = "expired"
        _drop_copy(row)
        n += 1
        record_audit(action="software.expired", severity="INFO", resource_type="software_request",
                     resource_id=row.code, details={"file": row.rel_path, "requested_by": row.username})
    for row in db.query(SoftwareRequest).filter(SoftwareRequest.status == "approved",
                                                SoftwareRequest.decided_at.is_not(None),
                                                SoftwareRequest.decided_at < now - timedelta(days=HOLD_DAYS)).all():
        if row.id in _delivering:
            continue
        row.status = "expired"
        row.error = row.error or "در مهلت تعیین‌شده به مقصد نرسید."
        _drop_copy(row)
        n += 1
        record_audit(action="software.expired_undelivered", severity="WARNING", resource_type="software_request",
                     resource_id=row.code, details={"file": row.rel_path, "requested_by": row.username,
                                                    "error": row.error[:500]})
    db.commit()
    if vault_root.is_dir():
        used = {p for (p,) in db.query(SoftwareRequest.vault_path).filter(SoftwareRequest.vault_path != "").all()}
        for f in vault_root.iterdir():
            try:
                old = (now.timestamp() - f.stat().st_mtime) > 86400
            except OSError:
                continue
            if f.is_file() and str(f) not in used and old:
                f.unlink(missing_ok=True)
    return n
