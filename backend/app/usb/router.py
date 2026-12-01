"""USB devices, read-only multi-directory browser & pre-transfer review API router."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.app.audit import record_audit
from backend.app.auth.security import CurrentUser, get_current_user
from backend.app.db import TransferSession, get_db, get_session_factory
from backend.app.pipeline.preflight import evaluate_preflight
from backend.app.roles import apply_role_to_policy
from backend.app.usb.monitor import (
    browse_readonly_directory,
    collect_selected_files,
    list_usb_devices,
    mount_usb_readonly,
    safe_eject_usb,
)

router = APIRouter(prefix="/api/usb", tags=["usb"])


class PreflightRequest(BaseModel):
    selected_paths: list[str] = Field(default_factory=list)


@router.post("/devices/{device_id}/preflight")
def api_preflight_usb(
    device_id: str,
    payload: PreflightRequest,
    user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Header-only pre-transfer review grouped by directory, with role quotas (shared evaluator, Q3)."""
    effective_policy, role_pol = apply_role_to_policy(user.role, db=db)
    try:
        mp = mount_usb_readonly(device_id)
        files = collect_selected_files(mp, payload.selected_paths or None)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    pf = evaluate_preflight(files, effective_policy, role_pol)
    valid_files = [i.to_dict() for i in pf.valid]
    blocked_files = [i.to_dict() for i in pf.blocked]
    spoofed_files = [i.to_dict() for i in pf.spoofed]

    if spoofed_files:
        record_audit(action="security.preflight_spoof_blocked", actor=user.username, severity="CRITICAL",
                     resource_type="usb_device", resource_id=device_id, details={"spoofed_files": spoofed_files[:20]})

    return {
        "ok": bool(valid_files) and not spoofed_files and not pf.quota_violations,
        "total_files": pf.total_files,
        "valid_count": len(valid_files),
        "valid_bytes": pf.valid_bytes,
        "junk_count": len(pf.junk),
        "blocked_count": len(blocked_files),
        "spoofed_count": len(spoofed_files),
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
def api_list_usb(_user: CurrentUser = Depends(get_current_user)):
    return [d.to_dict() for d in list_usb_devices()]


@router.post("/devices/{device_id}/mount")
def api_mount_usb(device_id: str, user: CurrentUser = Depends(get_current_user)):
    try:
        mp = mount_usb_readonly(device_id)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))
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
    try:
        mp = mount_usb_readonly(device_id)
        return browse_readonly_directory(mp, subpath=path, role_name=user.role)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/devices/{device_id}/eject")
def api_eject_usb(device_id: str, user: CurrentUser = Depends(get_current_user)):
    if _device_busy(device_id):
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
