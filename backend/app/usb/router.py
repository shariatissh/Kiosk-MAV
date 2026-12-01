"""USB Devices, Read-Only Multi-Directory Browser & Pre-Transfer Review API Router."""

from __future__ import annotations

from collections import OrderedDict
from pathlib import PurePosixPath
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.app.audit import record_audit
from backend.app.auth.security import CurrentUser, get_current_user
from backend.app.db import get_db
from backend.app.roles import apply_role_to_policy, check_file_size_quota, check_session_quotas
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
    db: Session = Depends(get_db),
):
    """Instant (<1ms/file) header-only pre-transfer review grouped by directory with Role Quotas."""
    effective_policy, role_pol = apply_role_to_policy(user.role, db=db)
    try:
        mp = mount_usb_readonly(device_id)
        files = collect_selected_files(mp, payload.selected_paths or None)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    valid_files: list[dict[str, Any]] = []
    blocked_files: list[dict[str, Any]] = []
    spoofed_files: list[dict[str, Any]] = []
    junk_count = 0
    valid_bytes = 0
    dir_map: OrderedDict[str, dict[str, Any]] = OrderedDict()

    def _get_dir_bucket(rel: str) -> dict[str, Any]:
        parent = str(PurePosixPath(rel).parent)
        dir_key = "/" if parent in (".", "") else f"/{parent}"
        if dir_key not in dir_map:
            dir_map[dir_key] = {
                "directory": dir_key,
                "valid_files": [],
                "blocked_files": [],
                "spoofed_files": [],
                "junk_count": 0,
                "valid_bytes": 0,
            }
        return dir_map[dir_key]

    for fp, rel, sz in files:
        bucket = _get_dir_bucket(rel)
        res = fast_preflight_validate_file(fp, rel, effective_policy)

        if res.status == ValidationStatus.SKIPPED_JUNK:
            junk_count += 1
            bucket["junk_count"] += 1
            continue

        if res.status == ValidationStatus.SPOOFED:
            item = {"path": rel, "name": fp.name, "size_bytes": sz, "reason": res.reason, "mime": res.detected_mime}
            spoofed_files.append(item)
            bucket["spoofed_files"].append(item)
            continue

        if res.status == ValidationStatus.BLOCKED_POLICY:
            item = {"path": rel, "name": fp.name, "size_bytes": sz, "reason": res.reason, "mime": res.detected_mime}
            blocked_files.append(item)
            bucket["blocked_files"].append(item)
            continue

        # Check Role per-file size quota
        sz_ok, sz_msg = check_file_size_quota(sz, role_pol)
        if not sz_ok:
            item = {"path": rel, "name": fp.name, "size_bytes": sz, "reason": sz_msg, "mime": res.detected_mime}
            blocked_files.append(item)
            bucket["blocked_files"].append(item)
            continue

        item = {"path": rel, "name": fp.name, "size_bytes": sz, "mime": res.detected_mime}
        valid_files.append(item)
        bucket["valid_files"].append(item)
        bucket["valid_bytes"] += sz
        valid_bytes += sz

    quota_violations = check_session_quotas(len(valid_files), valid_bytes, role_pol)

    if spoofed_files:
        record_audit(
            action="security.preflight_spoof_blocked",
            actor=user.username,
            severity="CRITICAL",
            resource_type="usb_device",
            resource_id=device_id,
            details={"spoofed_files": spoofed_files[:20]},
            db=db,
        )

    return {
        "ok": len(valid_files) > 0 and len(spoofed_files) == 0 and len(quota_violations) == 0,
        "total_files": len(files),
        "valid_count": len(valid_files),
        "valid_bytes": valid_bytes,
        "junk_count": junk_count,
        "blocked_count": len(blocked_files),
        "spoofed_count": len(spoofed_files),
        "valid_files": valid_files,
        "blocked_files": blocked_files,
        "spoofed_files": spoofed_files,
        "directories": list(dir_map.values()),
        "role_policy": role_pol.to_dict(),
        "quota_violations": quota_violations,
        "unsupported_action": effective_policy.unsupported_action,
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
    user: CurrentUser = Depends(get_current_user),
):
    try:
        mp = mount_usb_readonly(device_id)
        return browse_readonly_directory(mp, subpath=path, role_name=user.role)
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
