"""Transfer Pipeline & Live WebSocket Progress API Router."""

from __future__ import annotations

import asyncio
import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.app.audit import record_audit
from backend.app.auth.security import CurrentUser, decode_access_token, get_current_user
from backend.app.db import StorageDestination, TransferFile, TransferSession, get_db
from backend.app.pipeline.engine import (
    progress_hub,
    request_cancel_transfer,
    start_transfer_async,
)
from backend.app.roles import apply_role_to_policy, check_file_size_quota, check_session_quotas
from backend.app.scanners.validator import ValidationStatus, fast_preflight_validate_file
from backend.app.usb.monitor import collect_selected_files, mount_usb_readonly

router = APIRouter(prefix="/api/transfers", tags=["transfers"])


class StartTransferRequest(BaseModel):
    device_id: str = Field(..., min_length=1, max_length=128)
    destination_id: int | None = None
    project_name: str = Field(..., min_length=1, max_length=200)
    selected_paths: list[str] = Field(default_factory=list)


def _serialize_session(row: TransferSession) -> dict[str, Any]:
    return {
        "id": row.id,
        "username": row.username,
        "auth_provider": row.auth_provider,
        "project_name": row.project_name,
        "destination_id": row.destination_id,
        "destination_name": row.destination_name,
        "destination_path": row.destination_path,
        "usb_device": row.usb_device,
        "usb_vendor": row.usb_vendor,
        "usb_model": row.usb_model,
        "usb_serial": row.usb_serial,
        "policy_mode": row.policy_mode,
        "status": row.status,
        "status_message": row.status_message,
        "total_files": row.total_files,
        "processed_files": row.processed_files,
        "clean_files": row.clean_files,
        "skipped_junk_files": row.skipped_junk_files,
        "blocked_policy_files": row.blocked_policy_files,
        "infected_files": row.infected_files,
        "total_bytes": row.total_bytes,
        "transferred_bytes": row.transferred_bytes,
        "engines_snapshot": json.loads(row.engines_snapshot_json or "[]"),
        "started_at": row.started_at,
        "finished_at": row.finished_at,
    }


@router.post("/start")
def api_start_transfer(
    payload: StartTransferRequest,
    user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    dest_id = payload.destination_id
    if dest_id is None:
        default_dest = (
            db.query(StorageDestination)
            .filter(StorageDestination.enabled.is_(True))
            .order_by(StorageDestination.is_default.desc(), StorageDestination.id.asc())
            .first()
        )
        if not default_dest:
            raise HTTPException(status_code=400, detail="No active storage destination configured")
        dest_id = default_dest.id

    # Instant Header-Only Pre-Flight Check with User's Role Quotas BEFORE starting scan!
    policy, role_pol = apply_role_to_policy(user.role, db=db)

    if role_pol.allowed_destination_ids and dest_id not in role_pol.allowed_destination_ids and not (user.is_admin or user.role == "admin"):
        raise HTTPException(
            status_code=403,
            detail=f"نقش «{role_pol.display_name}» اجازه ارسال به مقصد انتخاب‌شده را ندارد.",
        )

    try:
        mp = mount_usb_readonly(payload.device_id)
        files = collect_selected_files(mp, payload.selected_paths or None)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    if not files:
        raise HTTPException(status_code=400, detail="هیچ فایلی در مسیر انتخاب‌شده روی USB یافت نشد.")

    valid_count = 0
    valid_bytes = 0
    blocked_files = []
    spoofed_files = []
    for fp, rel, sz in files:
        res = fast_preflight_validate_file(fp, rel, policy)
        if res.status == ValidationStatus.VALID:
            sz_ok, sz_msg = check_file_size_quota(sz, role_pol)
            if not sz_ok:
                blocked_files.append({"path": rel, "reason": sz_msg})
            else:
                valid_count += 1
                valid_bytes += sz
        elif res.status == ValidationStatus.BLOCKED_POLICY:
            blocked_files.append({"path": rel, "reason": res.reason})
        elif res.status == ValidationStatus.SPOOFED:
            spoofed_files.append({"path": rel, "reason": res.reason})

    if spoofed_files and policy.spoof_action == "strict_abort_rollback":
        record_audit(
            action="security.preflight_spoof_rejected",
            actor=user.username,
            severity="CRITICAL",
            resource_type="usb_device",
            resource_id=payload.device_id,
            details={"spoofed_files": spoofed_files[:20]},
            db=db,
        )
        raise HTTPException(
            status_code=400,
            detail={
                "code": "PREFLIGHT_SPOOFED",
                "message": "فایل تغییرنام‌یافته/جعلی پیش از شروع اسکن شناسایی و مسدود شد! ادامه انتقال مجاز نیست.",
                "spoofed_files": spoofed_files[:50],
                "blocked_files": blocked_files[:50],
            },
        )

    if blocked_files and policy.unsupported_action in ("block_preflight", "strict_abort_rollback"):
        record_audit(
            action="transfer.preflight_blocked_policy",
            actor=user.username,
            severity="WARNING",
            resource_type="usb_device",
            resource_id=payload.device_id,
            details={"blocked_files": blocked_files[:30]},
            db=db,
        )
        raise HTTPException(
            status_code=400,
            detail={
                "code": "PREFLIGHT_BLOCKED",
                "message": "فایل‌های غیرمجاز یا خارج از محدودیت نقش شما در لیست انتخاب‌شده وجود دارند.",
                "blocked_files": blocked_files[:50],
                "spoofed_files": [],
            },
        )

    quota_violations = check_session_quotas(valid_count, valid_bytes, role_pol)
    if quota_violations:
        raise HTTPException(
            status_code=400,
            detail={
                "code": "PREFLIGHT_QUOTA",
                "message": " | ".join(quota_violations),
                "blocked_files": [],
                "spoofed_files": [],
            },
        )

    if valid_count == 0:
        raise HTTPException(status_code=400, detail="هیچ فایل مجاز عکس/فیلمی برای انتقال وجود ندارد.")

    row = start_transfer_async(
        username=user.username,
        auth_provider=user.provider,
        device_id=payload.device_id,
        destination_id=dest_id,
        project_name=payload.project_name,
        selected_paths=payload.selected_paths or None,
        user_role=user.role,
    )
    return _serialize_session(row)


@router.post("/{session_id}/cancel")
def api_cancel_transfer(
    session_id: str,
    user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    row = db.query(TransferSession).filter(TransferSession.id == session_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Transfer session not found")
    if not (user.is_admin or user.role == "admin") and row.username != user.username:
        raise HTTPException(status_code=403, detail="Forbidden")
    cancelled = request_cancel_transfer(session_id)
    record_audit(
        action="transfer.cancel_requested",
        actor=user.username,
        severity="WARNING",
        resource_type="transfer_session",
        resource_id=session_id,
        details={"signalled": cancelled},
        db=db,
    )
    return {"ok": True, "signalled": cancelled}


@router.get("")
def api_list_transfers(
    limit: int = 50,
    user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(TransferSession)
    if not (user.is_admin or user.role == "admin"):
        q = q.filter(TransferSession.username == user.username)
    rows = q.order_by(TransferSession.started_at.desc()).limit(min(limit, 200)).all()
    return [_serialize_session(r) for r in rows]


@router.get("/{session_id}")
def api_get_transfer(
    session_id: str,
    user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    row = db.query(TransferSession).filter(TransferSession.id == session_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Transfer session not found")
    if not (user.is_admin or user.role == "admin") and row.username != user.username:
        raise HTTPException(status_code=403, detail="Forbidden")
    files = (
        db.query(TransferFile)
        .filter(TransferFile.session_id == session_id)
        .order_by(TransferFile.id.asc())
        .limit(1000)
        .all()
    )
    data = _serialize_session(row)
    data["files"] = [
        {
            "id": f.id,
            "relative_path": f.relative_path,
            "size_bytes": f.size_bytes,
            "sha256": f.sha256,
            "detected_mime": f.detected_mime,
            "status": f.status,
            "reason": f.reason,
            "scan_results": json.loads(f.scan_results_json or "[]"),
        }
        for f in files
    ]
    data["manifest"] = json.loads(row.manifest_json) if row.manifest_json else None
    return data


@router.websocket("/ws/{session_id}")
async def ws_transfer_progress(websocket: WebSocket, session_id: str):
    token = websocket.query_params.get("token") or websocket.cookies.get("kiosk_mav_token")
    if not token:
        await websocket.close(code=4401)
        return
    try:
        decode_access_token(token)
    except Exception:
        await websocket.close(code=4401)
        return

    await websocket.accept()
    loop = asyncio.get_running_loop()
    queue = progress_hub.subscribe(session_id, loop)
    try:
        while True:
            try:
                payload = await asyncio.wait_for(queue.get(), timeout=20.0)
                await websocket.send_json(payload)
                if payload.get("status") in ("completed", "aborted_malware", "aborted_spoof", "aborted_user", "failed"):
                    break
            except asyncio.TimeoutError:
                await websocket.send_json({"type": "heartbeat", "session_id": session_id})
    except WebSocketDisconnect:
        pass
    finally:
        progress_hub.unsubscribe(session_id, queue)
