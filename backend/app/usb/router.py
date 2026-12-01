"""USB Devices & Read-Only Browser API Router."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query

from backend.app.audit import record_audit
from backend.app.auth.security import CurrentUser, get_current_user
from backend.app.usb.monitor import (
    browse_readonly_directory,
    list_usb_devices,
    mount_usb_readonly,
    safe_eject_usb,
)

router = APIRouter(prefix="/api/usb", tags=["usb"])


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
