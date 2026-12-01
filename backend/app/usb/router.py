"""USB Devices & Read-Only Browser API Router."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from backend.app.audit import record_audit
from backend.app.auth.security import CurrentUser, get_current_user
from backend.app.config import get_config_manager
from backend.app.scanners.validator import ValidationStatus, fast_preflight_validate_file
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
):
    """Instant (<1ms/file) header-only pre-flight check BEFORE copying or AV scanning."""
    policy = get_config_manager().config.policy
    try:
        mp = mount_usb_readonly(device_id)
        files = collect_selected_files(mp, payload.selected_paths or None)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    valid_count = 0
    junk_count = 0
    blocked_files = []
    spoofed_files = []

    for fp, rel, sz in files:
        res = fast_preflight_validate_file(fp, rel, policy)
        if res.status == ValidationStatus.VALID:
            valid_count += 1
        elif res.status == ValidationStatus.SKIPPED_JUNK:
            junk_count += 1
        elif res.status == ValidationStatus.BLOCKED_POLICY:
            blocked_files.append({"path": rel, "size_bytes": sz, "reason": res.reason, "mime": res.detected_mime})
        elif res.status == ValidationStatus.SPOOFED:
            spoofed_files.append({"path": rel, "size_bytes": sz, "reason": res.reason, "mime": res.detected_mime})

    if spoofed_files:
        record_audit(
            action="security.preflight_spoof_blocked",
            actor=user.username,
            severity="CRITICAL",
            resource_type="usb_device",
            resource_id=device_id,
            details={"spoofed_files": spoofed_files[:20]},
        )

    can_proceed = (
        valid_count > 0
        and len(spoofed_files) == 0
        and (len(blocked_files) == 0 or policy.unsupported_action == "skip_and_log")
    )
    return {
        "ok": can_proceed,
        "total_files": len(files),
        "valid_count": valid_count,
        "junk_count": junk_count,
        "blocked_files": blocked_files,
        "spoofed_files": spoofed_files,
        "unsupported_action": policy.unsupported_action,
    }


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
    _user: CurrentUser = Depends(get_current_user),
):
    try:
        mp = mount_usb_readonly(device_id)
        return browse_readonly_directory(mp, subpath=path)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/devices/{device_id}/eject")
def api_eject_usb(device_id: str, user: CurrentUser = Depends(get_current_user)):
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
