"""USB devices, read-only multi-directory browser & pre-transfer review API router."""

from __future__ import annotations

import threading
import time

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.app.audit import record_audit
from backend.app.auth.local_screen import note_use
from backend.app.auth.security import CurrentUser, get_current_user
from backend.app.db import TransferSession, get_db, get_session_factory
from backend.app.pipeline.preflight import PREFLIGHT_WORKERS, evaluate_preflight
from backend.app.pipeline.review import ReviewJob, get_review, set_phase, start_review
from backend.app.roles import apply_role_to_policy
from backend.app.usb.archives import ArchiveError, ArchivePasswordRequired, ArchiveWrongPassword
from backend.app.usb.monitor import (
    DriveLockedError,
    WrongPassphraseError,
    browse_readonly_directory,
    collect_selected_files,
    find_usb_device,
    list_usb_devices,
    mount_usb_readonly,
    safe_eject_usb,
    unlock_archive,
    unlock_usb,
)

router = APIRouter(prefix="/api/usb", tags=["usb"])


class PreflightRequest(BaseModel):
    selected_paths: list[str] = Field(default_factory=list)


class UnlockRequest(BaseModel):
    # BitLocker password or 48-digit recovery key, LUKS passphrase or FileVault (APFS) password
    secret: str = Field(..., min_length=1, max_length=1024)


# 2.2: brute-force protection for encrypted drives: 5 wrong tries per drive serial in 15 minutes.
UNLOCK_MAX_FAILURES = 5
UNLOCK_WINDOW_SECONDS = 15 * 60
_unlock_failures: dict[str, list[float]] = {}
_unlock_lock = threading.Lock()


def _failures(serial: str, now: float) -> list[float]:
    recent = [t for t in _unlock_failures.get(serial, []) if now - t < UNLOCK_WINDOW_SECONDS]
    _unlock_failures[serial] = recent
    return recent


def _mount_error(exc: Exception) -> HTTPException:
    if isinstance(exc, ArchivePasswordRequired):
        return HTTPException(status_code=423, detail={"code": exc.code, "message": str(exc)})
    if isinstance(exc, ArchiveError):
        return HTTPException(status_code=422, detail={"code": exc.code, "message": str(exc)})
    if isinstance(exc, DriveLockedError):
        return HTTPException(status_code=423, detail=str(exc) or "این حافظه رمزگذاری شده است؛ ابتدا قفل آن را باز کنید.")
    return HTTPException(status_code=400, detail=str(exc))


def _preflight_payload(pf, effective_policy, role_pol, username: str, device_id: str) -> dict:
    valid_files = [i.to_dict() for i in pf.valid]
    blocked_files = [i.to_dict() for i in pf.blocked]
    spoofed_files = [i.to_dict() for i in pf.spoofed]

    if spoofed_files:
        record_audit(action="security.preflight_spoof_blocked", actor=username, severity="CRITICAL",
                     resource_type="usb_device", resource_id=device_id, details={"spoofed_files": spoofed_files[:20]})

    return {
        "ok": bool(valid_files) and not spoofed_files and not pf.quota_violations,
        "total_files": pf.total_files,
        "valid_count": len(valid_files),
        "valid_bytes": pf.valid_bytes,
        "junk_count": len(pf.junk),
        "blocked_count": len(blocked_files),
        "spoofed_count": len(spoofed_files),
        # 2.12: transferred files whose content differs from the extension in a harmless way (shown with a note)
        "noted_count": sum(1 for i in pf.valid if i.note),
        "damaged_count": sum(1 for i in pf.blocked if i.verdict == "damaged"),
        "other_format_count": sum(1 for i in pf.blocked if i.verdict == "other"),
        "valid_files": valid_files[:5000],
        "blocked_files": blocked_files[:5000],
        "spoofed_files": spoofed_files[:5000],
        "directories": pf.directories(),
        "role_policy": role_pol.to_dict(),
        "quota_violations": pf.quota_violations,
        "unsupported_action": effective_policy.unsupported_action,
        # the review screen blocks "start" when a spoofed file was found and the policy aborts on spoofs
        "spoof_action": effective_policy.spoof_action,
    }


@router.post("/devices/{device_id}/preflight")
def api_preflight_usb(
    device_id: str,
    payload: PreflightRequest,
    user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Header-only pre-transfer review grouped by directory, with role quotas (shared evaluator, Q3).
    One request that answers when everything is read; the screen uses the live ``/review`` job since 2.8."""
    _refuse_org_drive(device_id)
    effective_policy, role_pol = apply_role_to_policy(user.role, db=db)
    try:
        note_use(device_id, user.session_id)
        mp = mount_usb_readonly(device_id)
        files = collect_selected_files(mp, payload.selected_paths or None,
                                       expand_archives=role_pol.archive_action == "extract",
                                       allowed_exts=effective_policy.allowed_extensions, actor=user.username)
    except Exception as exc:
        raise _mount_error(exc)

    pf = evaluate_preflight(files, effective_policy, role_pol, workers=PREFLIGHT_WORKERS)
    return _preflight_payload(pf, effective_policy, role_pol, user.username, device_id)


def _error_for_screen(exc: Exception) -> dict:
    err = exc if isinstance(exc, HTTPException) else _mount_error(exc)
    return {"status": err.status_code, "detail": err.detail}


@router.post("/devices/{device_id}/review")
def api_start_review(
    device_id: str,
    payload: PreflightRequest,
    user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """2.8: starts the live review (walk + header check) and answers at once with the job id. The screen polls
    ``GET /api/usb/reviews/{id}``. Errors found before the walk (org drive, locked drive) answer here."""
    _refuse_org_drive(device_id)
    effective_policy, role_pol = apply_role_to_policy(user.role, db=db)
    try:
        note_use(device_id, user.session_id)
        mp = mount_usb_readonly(device_id)
    except Exception as exc:
        raise _mount_error(exc)
    selected = payload.selected_paths or []

    def work(job: ReviewJob) -> dict:
        set_phase(job, "walk")
        files = collect_selected_files(mp, selected or None,
                                       expand_archives=role_pol.archive_action == "extract",
                                       allowed_exts=effective_policy.allowed_extensions, actor=user.username,
                                       progress=job)
        set_phase(job, "check")
        pf = evaluate_preflight(files, effective_policy, role_pol, progress=job, workers=PREFLIGHT_WORKERS)
        job.valid_paths = {i.rel: i.size for i in pf.valid}
        return _preflight_payload(pf, effective_policy, role_pol, user.username, device_id)

    job = start_review(user.identity, device_id, selected, effective_policy, work, _error_for_screen)
    return {"id": job.id}


@router.get("/reviews/{review_id}")
def api_review_progress(review_id: str, since: int = Query(default=0, ge=0),
                        user: CurrentUser = Depends(get_current_user)):
    job = get_review(review_id, user.identity)
    if job is None:
        raise HTTPException(status_code=404, detail="این بررسی پیدا نشد یا خیلی وقت پیش تمام شده است؛ دوباره بررسی کنید.")
    return job.snapshot(since)


@router.post("/reviews/{review_id}/cancel")
def api_review_cancel(review_id: str, user: CurrentUser = Depends(get_current_user)):
    job = get_review(review_id, user.identity)
    if job is None:
        raise HTTPException(status_code=404, detail="این بررسی پیدا نشد.")
    job.cancel.set()
    return {"ok": True}


def _device_busy(device_id: str) -> bool:
    db = get_session_factory()()
    try:
        return db.query(TransferSession.id).filter(
            TransferSession.usb_device_id == device_id,
            TransferSession.status.in_(["pending", "queued", "running"]),
        ).first() is not None
    finally:
        db.close()


@router.get("/devices")
def api_list_usb(user: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)):
    from backend.app.storage.secure import assignment_for, registered_serials

    org = registered_serials(db)
    mine = assignment_for(db, user.username, user.provider)
    out = []
    for d in list_usb_devices():
        row = d.to_dict()
        if d.serial and d.serial in org:  # 2.2: a registered org drive is a destination only
            drive = org[d.serial]
            row["org_drive"] = {"id": drive.id, "label": drive.label,
                                "mine": bool(mine and mine.kind == "drive" and mine.org_drive_id == drive.id)}
        out.append(row)
    return out


def _refuse_org_drive(device_id: str) -> None:
    from backend.app.storage.secure import registered_serials

    dev = find_usb_device(device_id)
    if dev is None or not dev.serial:
        return
    db = get_session_factory()()
    try:
        if dev.serial in registered_serials(db):
            raise HTTPException(status_code=400, detail="این حافظه، حافظه امن سازمانی ثبت‌شده است و فقط مقصد انتقال است، نه مبدأ.")
    finally:
        db.close()


@router.post("/devices/{device_id}/mount")
def api_mount_usb(device_id: str, user: CurrentUser = Depends(get_current_user)):
    _refuse_org_drive(device_id)
    try:
        note_use(device_id, user.session_id)
        mp = mount_usb_readonly(device_id)
    except Exception as exc:
        raise _mount_error(exc)
    record_audit(
        action="usb.mounted_ro",
        actor=user.username,
        resource_type="usb_device",
        resource_id=device_id,
        details={"mountpoint": str(mp)},
    )
    return {"ok": True, "device_id": device_id, "mountpoint": str(mp)}


@router.get("/devices/{device_id}/browse")
def api_browse_usb(
    device_id: str,
    path: str = Query(default=""),
    user: CurrentUser = Depends(get_current_user),
):
    _refuse_org_drive(device_id)
    try:
        note_use(device_id, user.session_id)
        mp = mount_usb_readonly(device_id)
        return browse_readonly_directory(mp, subpath=path, role_name=user.role, actor=user.username)
    except Exception as exc:
        raise _mount_error(exc)


class ArchiveUnlockRequest(BaseModel):
    path: str = Field(..., min_length=3, max_length=4096)  # the archive folder path, ending with "::"
    password: str = Field(..., min_length=1, max_length=1024)


@router.post("/devices/{device_id}/archive-unlock")
def api_unlock_archive(device_id: str, payload: ArchiveUnlockRequest, user: CurrentUser = Depends(get_current_user)):
    """2.2: opens a password-protected zip/7z/rar into the kiosk's sandbox. The password is used once and
    never stored or logged; a wrong password extracts nothing."""
    _effective, role_pol = apply_role_to_policy(user.role)
    if role_pol.archive_action != "extract":
        raise HTTPException(status_code=403, detail="نقش شما اجازه باز کردن فایل‌های فشرده را ندارد.")
    try:
        note_use(device_id, user.session_id)
        mp = mount_usb_readonly(device_id)
        return unlock_archive(mp, payload.path, payload.password, actor=user.username)
    except ArchiveWrongPassword as exc:
        raise HTTPException(status_code=403, detail={"code": exc.code, "message": str(exc)})
    except Exception as exc:
        raise _mount_error(exc)


@router.post("/devices/{device_id}/unlock")
def api_unlock_usb(device_id: str, payload: UnlockRequest, user: CurrentUser = Depends(get_current_user)):
    """Opens a BitLocker / LUKS / FileVault volume read-only. The secret is passed to the root helper on
    stdin, never logged and never stored; 5 wrong tries per drive lock it for 15 minutes."""
    dev = find_usb_device(device_id)
    if not dev:
        raise HTTPException(status_code=404, detail="حافظه پیدا نشد یا جدا شده است.")
    now = time.time()
    with _unlock_lock:
        fails = _failures(dev.serial, now)
        if len(fails) >= UNLOCK_MAX_FAILURES:
            wait = int(UNLOCK_WINDOW_SECONDS - (now - fails[0])) // 60 + 1
            raise HTTPException(status_code=429, detail=f"رمز این حافظه چند بار اشتباه وارد شد. {wait} دقیقه دیگر دوباره امتحان کنید.")
    try:
        note_use(device_id, user.session_id)
        unlock_usb(device_id, payload.secret)
    except WrongPassphraseError:
        with _unlock_lock:
            fails = _failures(dev.serial, time.time())
            fails.append(time.time())
            left = UNLOCK_MAX_FAILURES - len(fails)
        record_audit(action="usb.unlock_failed", actor=user.username, severity="WARNING" if left > 0 else "CRITICAL",
                     resource_type="usb_device", resource_id=device_id,
                     details={"serial": dev.serial, "encryption": dev.encryption or dev.filesystem, "tries_left": left})
        raise HTTPException(status_code=403, detail=(
            f"رمز یا کلید بازیابی درست نیست. {left} بار دیگر می‌توانید امتحان کنید." if left > 0
            else "رمز چند بار اشتباه وارد شد؛ این حافظه ۱۵ دقیقه قفل می‌ماند."))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    with _unlock_lock:
        _unlock_failures.pop(dev.serial, None)
    record_audit(action="usb.unlocked_ro", actor=user.username, resource_type="usb_device", resource_id=device_id,
                 details={"serial": dev.serial, "encryption": dev.encryption or dev.filesystem, "model": dev.model})
    return {"ok": True}


@router.post("/devices/{device_id}/eject")
def api_eject_usb(device_id: str, user: CurrentUser = Depends(get_current_user)):
    from backend.app.storage.secure import IN_USE

    if _device_busy(device_id) or device_id in IN_USE:
        raise HTTPException(status_code=409, detail="این حافظه در حال انتقال است؛ ابتدا انتقال را لغو کنید یا منتظر پایان آن بمانید.")
    res = safe_eject_usb(device_id)
    record_audit(
        action="usb.ejected",
        actor=user.username,
        resource_type="usb_device",
        resource_id=device_id,
        details=res,
    )
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("message", "Eject failed"))
    return res
