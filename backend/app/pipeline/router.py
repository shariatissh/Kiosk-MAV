"""Transfer pipeline & live WebSocket progress API (v2).

* Q3 – the pre-flight evaluation is the single shared ``evaluate_preflight`` (also used by the USB review
  endpoint and the worker).
* I5 – transfers are owned by (username, auth provider); a local "ali" can never see or cancel the LDAP
  "ali"'s transfer. The WebSocket authenticates with the server-side session cookie (no ``?token=`` in URLs),
  checks the Origin header and the ownership of the requested session.
* I9 – one active transfer per operator and per USB device.
"""

from __future__ import annotations

import asyncio
import json
import threading
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import or_
from sqlalchemy.orm import Session

from backend.app import listing
from backend.app.audit import record_audit
from backend.app.auth.security import SESSION_COOKIE, CurrentUser, client_ip, get_current_user, require_admin, resolve_session
from backend.app.db import RoleProfile, StorageDestination, TransferFile, TransferSession, get_db, get_session_factory
from backend.app.storage.secure import SECURE_DRIVER, registered_serials, user_view
from backend.app.pipeline.engine import (
    ACTIVE_STATUSES,
    TERMINAL_STATUSES,
    progress_hub,
    request_cancel_transfer,
    start_transfer_async,
)
from backend.app.pipeline.preflight import PREFLIGHT_WORKERS, evaluate_preflight
from backend.app.pipeline.review import get_review, reusable_review
from backend.app.roles import apply_role_to_policy, check_session_quotas
from backend.app.usb.monitor import DriveLockedError, collect_selected_files, find_usb_device, mount_usb_readonly

router = APIRouter(prefix="/api/transfers", tags=["transfers"])

_start_lock = threading.Lock()


class StartTransferRequest(BaseModel):
    device_id: str = Field(..., min_length=1, max_length=128)
    destination_id: int | None = None
    project_name: str = Field(..., min_length=1, max_length=200)
    selected_paths: list[str] = Field(default_factory=list, max_length=10000)
    # 2.8: the live review this start follows. With it the files are "every file the review allowed, minus
    # ``excluded``" (no 10 000-file limit) and the start does not read every file a second time.
    review_id: str | None = Field(default=None, max_length=64)
    excluded: list[str] = Field(default_factory=list, max_length=200000)


def owns(user: CurrentUser, row: TransferSession) -> bool:
    return user.is_admin or (row.username == user.username and (row.auth_provider or "local") == user.provider)


def _get_owned(db: Session, session_id: str, user: CurrentUser) -> TransferSession:
    row = db.query(TransferSession).filter(TransferSession.id == session_id).first()
    # 404 (not 403) for foreign sessions so IDs cannot be enumerated.
    if not row or not owns(user, row):
        raise HTTPException(status_code=404, detail="Transfer session not found")
    return row


def _serialize_session(row: TransferSession) -> dict[str, Any]:
    return {
        "id": row.id,
        "kind": row.kind or "transfer",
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
        "manifest_key_id": getattr(row, "manifest_key_id", "") or "",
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
            .filter(StorageDestination.enabled.is_(True), StorageDestination.driver != SECURE_DRIVER)
            .order_by(StorageDestination.is_default.desc(), StorageDestination.id.asc())
            .first()
        )
        if not default_dest:
            raise HTTPException(status_code=400, detail="No active storage destination configured")
        dest_id = default_dest.id
        is_secure = False
    else:
        dest = db.get(StorageDestination, dest_id)
        if dest is None or not dest.enabled:
            raise HTTPException(status_code=400, detail="مقصد انتخاب‌شده وجود ندارد یا خاموش است.")
        is_secure = dest.driver == SECURE_DRIVER

    # 2.2: a registered org drive is a destination only, never a source
    src = find_usb_device(payload.device_id)
    org_drives = registered_serials(db)
    if src is not None and src.serial and src.serial in org_drives:
        raise HTTPException(status_code=400, detail="این حافظه، حافظه امن سازمانی ثبت‌شده است و فقط مقصد انتقال است، نه مبدأ.")
    if is_secure:
        view = user_view(db, user.username, user.provider)
        if view is None:
            raise HTTPException(status_code=403, detail="برای شما حافظه امن سازمانی تعیین نشده است.")
        if not view["available"]:
            raise HTTPException(status_code=409, detail={"code": "SECURE_UNAVAILABLE", "message": view["reason"]})

    policy, role_pol = apply_role_to_policy(user.role, db=db)
    # the user's own secure storage is assigned by the admin per user, so role destination limits don't apply
    if (not is_secure and role_pol.allowed_destination_ids and dest_id not in role_pol.allowed_destination_ids
            and not user.is_admin):
        raise HTTPException(status_code=403, detail=f"نقش «{role_pol.display_name}» اجازه ارسال به مقصد انتخاب‌شده را ندارد.")

    if payload.review_id:
        found = get_review(payload.review_id, user.identity)
        if found is not None and found.phase == "done" and found.device_id == payload.device_id:
            skip = set(payload.excluded)
            payload.selected_paths = [p for p in found.valid_paths if p not in skip]
        review = reusable_review(payload.review_id, user.identity, payload.device_id, payload.selected_paths)
        if review is None:
            # never fall back to "the whole drive": the screen runs the review again
            raise HTTPException(status_code=409, detail={
                "code": "REVIEW_EXPIRED",
                "message": "نتیجهٔ بررسی قدیمی شده است یا فایلی انتخاب نشده؛ فایل‌ها یک بار دیگر بررسی می‌شوند."})
        # The live review already read these files a moment ago and allowed every one of them; the transfer
        # worker checks every file again before copying, so nothing is skipped by not reading them here.
        sizes = [review.valid_paths[p] for p in payload.selected_paths]
        violations = check_session_quotas(len(sizes), sum(sizes), role_pol)
        if violations:
            raise HTTPException(status_code=400, detail={
                "code": "PREFLIGHT_QUOTA", "message": " | ".join(violations), "blocked_files": [], "spoofed_files": [],
            })
        return _queue_transfer(payload, user, dest_id, len(sizes), sum(sizes), review.selected_paths)

    try:
        mp = mount_usb_readonly(payload.device_id)
        files = collect_selected_files(mp, payload.selected_paths or None,
                                       expand_archives=role_pol.archive_action == "extract",
                                       allowed_exts=policy.allowed_extensions, actor=user.username)
    except DriveLockedError as exc:
        raise HTTPException(status_code=423, detail=str(exc) or "این حافظه رمزگذاری شده است؛ ابتدا قفل آن را باز کنید.")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if not files:
        raise HTTPException(status_code=400, detail="در پوشه انتخاب‌شده روی حافظه هیچ فایلی پیدا نشد.")

    pf = evaluate_preflight(files, policy, role_pol, workers=PREFLIGHT_WORKERS)
    spoofed = [i.to_dict() for i in pf.spoofed]
    blocked = [i.to_dict() for i in pf.blocked]

    if spoofed and policy.spoof_action == "strict_abort_rollback":
        record_audit(action="security.preflight_spoof_rejected", actor=user.username, severity="CRITICAL",
                     resource_type="usb_device", resource_id=payload.device_id, details={"spoofed_files": spoofed[:20]})
        raise HTTPException(status_code=400, detail={
            "code": "PREFLIGHT_SPOOFED",
            "message": "پیش از اسکن، فایل جعلی پیدا و مسدود شد (پسوندش با محتوایش جور نیست)؛ این انتقال ادامه پیدا نمی‌کند.",
            "spoofed_files": spoofed[:50], "blocked_files": blocked[:50],
        })
    stoppers = [i.to_dict() for i in pf.stoppers]
    if stoppers and policy.unsupported_action in ("block_preflight", "strict_abort_rollback"):
        record_audit(action="transfer.preflight_blocked_policy", actor=user.username, severity="WARNING",
                     resource_type="usb_device", resource_id=payload.device_id, details={"blocked_files": stoppers[:30]})
        raise HTTPException(status_code=400, detail={
            "code": "PREFLIGHT_BLOCKED",
            "message": "بین فایل‌های انتخاب‌شده فایل‌هایی هست که نقش شما اجازه نمی‌دهد یا از محدودیت‌های نقش بیشتر است.",
            "blocked_files": stoppers[:50], "spoofed_files": [],
        })
    if pf.quota_violations:
        raise HTTPException(status_code=400, detail={
            "code": "PREFLIGHT_QUOTA", "message": " | ".join(pf.quota_violations), "blocked_files": [], "spoofed_files": [],
        })
    if not pf.valid:
        raise HTTPException(status_code=400, detail="هیچ فایل مجازی برای انتقال نیست؛ نقش شما اجازه هیچ‌کدام از فایل‌های انتخاب‌شده را نمی‌دهد.")

    return _queue_transfer(payload, user, dest_id, len(pf.valid), pf.valid_bytes)


def _refuse_if_busy(device_id: str, user: CurrentUser) -> None:
    sf = get_session_factory()()
    try:
        active = sf.query(TransferSession).filter(TransferSession.status.in_(list(ACTIVE_STATUSES)))
        if active.filter(TransferSession.usb_device_id == device_id).first():
            raise HTTPException(status_code=409, detail={
                "code": "DEVICE_BUSY", "message": "یک انتقال یا بررسی دیگر روی همین حافظه در جریان است."})
        if active.filter(TransferSession.username == user.username,
                         TransferSession.auth_provider == user.provider).first():
            raise HTTPException(status_code=409, detail={
                "code": "USER_BUSY", "message": "شما یک انتقال یا بررسی فعال دارید؛ تا پایان آن صبر کنید یا آن را لغو کنید."})
    finally:
        sf.close()


class StartCheckRequest(BaseModel):
    device_id: str = Field(..., min_length=1, max_length=128)
    selected_paths: list[str] = Field(default_factory=list, max_length=10000)  # [] = the whole drive


@router.post("/check")
def api_start_check(payload: StartCheckRequest, user: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)):
    """2.17: "only check": what is on this drive? Nothing is transferred (pipeline/check.py)."""
    from backend.app.config import get_config_manager
    from backend.app.pipeline.check import start_check

    if not get_config_manager().config.policy.allow_check_only:
        raise HTTPException(status_code=403, detail={"code": "CHECK_OFF", "message": "«فقط بررسی» را مدیر سیستم خاموش کرده است."})
    dev = find_usb_device(payload.device_id)
    if dev is None:
        raise HTTPException(status_code=404, detail="این حافظه دیگر به کیوسک وصل نیست.")
    if dev.serial and dev.serial in registered_serials(db):
        raise HTTPException(status_code=400, detail="این حافظه، حافظه امن سازمانی ثبت‌شده است و فقط مقصد انتقال است، نه مبدأ.")
    try:
        mount_usb_readonly(payload.device_id)
    except DriveLockedError as exc:
        raise HTTPException(status_code=423, detail=str(exc) or "این حافظه رمزگذاری شده است؛ ابتدا قفل آن را باز کنید.")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    with _start_lock:
        _refuse_if_busy(payload.device_id, user)
        row = start_check(username=user.username, auth_provider=user.provider, device_id=payload.device_id,
                          selected_paths=payload.selected_paths, user_role=user.role, label=dev.label or dev.model or "USB")
    record_audit(action="check.queued", actor=user.username, resource_type="transfer_session", resource_id=row.id,
                 details={"device_id": payload.device_id, "whole_drive": not payload.selected_paths})
    return _serialize_session(row)


def _queue_transfer(payload: StartTransferRequest, user: CurrentUser, dest_id: int, n_valid: int, valid_bytes: int,
                    scope: list[str] | None = None):
    with _start_lock:  # check + insert must be atomic, otherwise two clicks start two transfers (I9)
        _refuse_if_busy(payload.device_id, user)
        row = start_transfer_async(
            username=user.username,
            auth_provider=user.provider,
            device_id=payload.device_id,
            destination_id=dest_id,
            project_name=payload.project_name,
            selected_paths=payload.selected_paths or None,
            user_role=user.role,
            scope_paths=scope,
        )
    record_audit(action="transfer.queued", actor=user.username, resource_type="transfer_session", resource_id=row.id,
                 details={"device_id": payload.device_id, "destination_id": dest_id, "valid_files": n_valid,
                          "valid_bytes": valid_bytes, "review_reused": bool(payload.review_id)})
    return _serialize_session(row)


@router.post("/{session_id}/cancel")
def api_cancel_transfer(
    session_id: str,
    user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    row = _get_owned(db, session_id, user)
    if row.status in TERMINAL_STATUSES:
        return {"ok": True, "signalled": False, "status": row.status}
    cancelled = request_cancel_transfer(session_id)
    record_audit(
        action="transfer.cancel_requested",
        actor=user.username,
        severity="WARNING",
        resource_type="transfer_session",
        resource_id=session_id,
        details={"signalled": cancelled},
    )
    return {"ok": True, "signalled": cancelled}


@router.get("")
def api_list_transfers(
    request: Request,
    response: Response,
    page: listing.Listing = Depends(),
    mine: bool = False,
    status: str = "",
    search: str = "",
    user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Everyone sees their own transfers; an administrator sees all of them, or with ``mine`` only their own."""
    q = page.period(db.query(TransferSession), TransferSession.started_at)
    if mine or not user.is_admin:
        q = q.filter(TransferSession.username == user.username, TransferSession.auth_provider == user.provider)
    if status == "threat":
        q = q.filter(or_(TransferSession.status.in_(["aborted_malware", "aborted_spoof"]), TransferSession.infected_files > 0))
    elif status == "check":
        q = q.filter(TransferSession.kind == "check")
    elif status:
        q = q.filter(TransferSession.status == status)
    if search.strip():
        pat = listing.like(search)
        q = q.filter(or_(*[c.ilike(pat, escape="\\") for c in (
            TransferSession.id, TransferSession.project_name, TransferSession.username, TransferSession.destination_name,
            TransferSession.usb_serial)]))
    q = q.order_by(TransferSession.started_at.desc(), TransferSession.id.desc())
    if page.csv:
        record_audit(action="admin.report_exported" if user.is_admin else "transfer.list_downloaded", actor=user.username,
                     resource_type="report", resource_id="transfers", source_ip=client_ip(request),
                     details={"query": str(request.url.query)[:500]})
        return listing.csv_file(
            "kiosk-mav-transfers.csv",
            ["id", "kind", "started_at", "finished_at", "status", "user", "project", "destination", "folder", "usb", "files",
             "clean", "infected", "blocked", "skipped", "bytes"],
            q.limit(listing.CSV_MAX),
            lambda t: [t.id, t.kind or "transfer", t.started_at, t.finished_at, t.status, t.username, t.project_name,
                       t.destination_name, t.destination_path, t.usb_serial, t.total_files, t.clean_files, t.infected_files,
                       t.blocked_policy_files, t.skipped_junk_files, t.transferred_bytes])
    return [_serialize_session(r) for r in page.page(q, response)]


class SoftwareReasonIn(BaseModel):
    reason: str = Field(..., min_length=1, max_length=500)


@router.post("/software-requests/{code}/reason")
def api_software_reason(code: str, payload: SoftwareReasonIn, user: CurrentUser = Depends(get_current_user),
                        db: Session = Depends(get_db)):
    """2.15: the person who brought a held software file says why it is needed (the administrator sees it)."""
    from backend.app.db import SoftwareRequest

    row = db.query(SoftwareRequest).filter(SoftwareRequest.code == code).first()
    if row is None or row.username != user.username or (row.auth_provider or "local") != user.provider:
        raise HTTPException(status_code=404, detail="Not found")
    if row.status != "waiting":
        raise HTTPException(status_code=409, detail="درباره این درخواست تصمیم گرفته شده است.")
    row.reason = payload.reason.strip()[:500]
    db.commit()
    record_audit(action="software.reason", actor=user.username, resource_type="software_request",
                 resource_id=row.code, details={"reason": row.reason})
    return {"ok": True, "code": row.code, "reason": row.reason}


@router.get("/{session_id}")
def api_get_transfer(
    session_id: str,
    user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    row = _get_owned(db, session_id, user)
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
    # 2.17: the list above stops at 1000; the printed receipt says how many there are
    data["files_total"] = db.query(TransferFile.id).filter(TransferFile.session_id == session_id).count()
    # 2.15: software files of this transfer that wait for (or got) an administrator's approval
    from backend.app.db import SoftwareRequest
    from backend.app.quarantine_release import released_for
    from backend.app.software_release import serialize as serialize_request

    data["software_requests"] = [
        serialize_request(db, r, admin_view=user.is_admin)
        for r in db.query(SoftwareRequest).filter(SoftwareRequest.session_id == session_id)
        .order_by(SoftwareRequest.id.asc()).all()]
    data["released_files"] = released_for(db, session_id)  # 2.17: given back from the quarantine later
    data["manifest"] = json.loads(row.manifest_json) if row.manifest_json else None
    # 2.11: whether the signed receipt was also written into the destination folder (always before 2.11)
    data["has_receipt"] = bool(row.manifest_json and row.manifest_signature)
    data["receipt_in_folder"] = bool(((data["manifest"] or {}).get("destination") or {}).get("receipt_in_folder", True)) \
        if data["has_receipt"] else False
    return data


def receipt_signature_bytes(row: TransferSession) -> bytes:
    """The exact ``_SCAN_MANIFEST.json.sig``. Transfers before 2.11 kept only the signature itself, so the document
    is rebuilt from it with the kiosk's key, which is only possible while the key that signed it is still in use."""
    if getattr(row, "manifest_sig_json", ""):
        return row.manifest_sig_json.encode("utf-8")
    import base64
    import hashlib

    from backend.app.signing import key_id, load_private_key, public_key_raw

    pub = load_private_key().public_key()
    if key_id(pub) != row.manifest_key_id:
        raise HTTPException(status_code=409, detail=(
            "امضای این انتقال با کلیدی ساخته شده که دیگر روی این کیوسک نیست؛ فایل امضا را از پوشه مقصد بردارید. "
            "This transfer was signed with a key the kiosk no longer uses; take the .sig file from the destination folder."))
    data = row.manifest_json.encode("utf-8")
    doc = {"alg": "Ed25519", "purpose": "kiosk-mav-manifest-v1", "key_id": row.manifest_key_id,
           "public_key": base64.b64encode(public_key_raw(pub)).decode("ascii"),
           "sha256": hashlib.sha256(data).hexdigest(), "signature": row.manifest_signature}
    return json.dumps(doc, indent=2).encode("utf-8")


@router.get("/{session_id}/receipt.zip")
def api_download_receipt(
    session_id: str,
    admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """2.11: the signed receipt (_SCAN_MANIFEST.json + .sig) of a completed transfer, for audits and for
    ``kiosk-mav-verify --receipt`` when the destination does not keep it next to the files. Administrators only."""
    import io
    import zipfile

    row = db.query(TransferSession).filter(TransferSession.id == session_id).first()
    if not row or not row.manifest_json or not row.manifest_signature:
        raise HTTPException(status_code=404, detail="این انتقال رسید امضاشده ندارد. / This transfer has no signed receipt.")
    sig = receipt_signature_bytes(row)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("_SCAN_MANIFEST.json", row.manifest_json.encode("utf-8"))
        zf.writestr("_SCAN_MANIFEST.json.sig", sig)
    record_audit(action="transfer.receipt_downloaded", actor=admin.username, severity="INFO",
                 resource_type="transfer_session", resource_id=row.id, details={})
    safe = "".join(ch for ch in row.id if ch.isalnum() or ch in "-_")[:64] or "transfer"
    return Response(content=buf.getvalue(), media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="receipt-{safe}.zip"',
                             "Cache-Control": "no-store"})


def _origin_ok(websocket: WebSocket) -> bool:
    origin = websocket.headers.get("origin")
    if not origin:
        return True  # non-browser clients send no Origin; they still need a valid session token
    host = websocket.headers.get("host", "")
    return urlsplit(origin).netloc.lower() == host.lower()


@router.websocket("/ws/{session_id}")
async def ws_transfer_progress(websocket: WebSocket, session_id: str):
    if not _origin_ok(websocket):
        await websocket.close(code=4403)
        return
    token = websocket.cookies.get(SESSION_COOKIE)
    auth = websocket.headers.get("authorization", "")
    if not token and auth.lower().startswith("bearer "):
        token = auth[7:].strip()
    if not token:
        await websocket.close(code=4401)
        return

    db = get_session_factory()()
    try:
        sess = resolve_session(db, token)
        if sess is None:
            await websocket.close(code=4401)
            return
        rp = db.query(RoleProfile).filter(RoleProfile.name == sess.role).first()
        user = CurrentUser(username=sess.username, display_name=sess.display_name, email=sess.email, role=sess.role,
                           provider=sess.provider, is_admin=bool(rp.is_admin) if rp else False, session_id=sess.id)
        row = db.query(TransferSession).filter(TransferSession.id == session_id).first()
        if row is None or not owns(user, row):
            await websocket.close(code=4404)
            return
        snapshot = _serialize_session(row)
    finally:
        db.close()

    await websocket.accept()
    loop = asyncio.get_running_loop()
    queue = progress_hub.subscribe(session_id, loop)
    try:
        # Send the current state first so a late subscriber (or a reconnect) never misses a terminal status.
        await websocket.send_json(json.loads(json.dumps({"type": "snapshot", **snapshot}, default=str)))
        if snapshot["status"] in TERMINAL_STATUSES:
            return
        while True:
            try:
                payload = await asyncio.wait_for(queue.get(), timeout=20.0)
                await websocket.send_json(payload)
                if payload.get("status") in TERMINAL_STATUSES:
                    break
            except TimeoutError:
                await websocket.send_json({"type": "heartbeat", "session_id": session_id})
    except WebSocketDisconnect:
        pass
    finally:
        progress_hub.unsubscribe(session_id, queue)
        try:
            await websocket.close()
        except Exception:
            pass
