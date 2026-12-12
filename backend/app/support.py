"""Remote support, phase 1 (2.2).

* **Request support**: a button on the kiosk (also on the sign-in screen) tells the administrators that someone
  needs help, with the kiosk's name and address, the user, the time and the screen they were on. It shows up in
  the admin panel (Support) and goes to the SIEM as ``support.requested``.
* **Remote session**: an administrator starts a time-limited session that only their own computer can reach: in
  the browser (noVNC, bridged by this backend over the admin's own authenticated HTTPS session, nothing to
  install) or with a VNC app (TLS + one-time password). Off unless root ran ``kiosk-mav-ctl remote-support on``; view-only by default;
  the kiosk shows a banner the whole time and the person at the kiosk can end it. Everything is audited.
"""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import socket
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request, WebSocket
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.app.audit import record_audit
from backend.app.auth.security import (
    CurrentUser,
    client_ip,
    get_current_user,
    is_local_kiosk_client,
    require_admin,
)
from backend.app.config import get_config_manager
from backend.app.db import SupportRequest, get_db

router = APIRouter(tags=["support"])

_PW_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"
_CONTEXT_KEYS = ("view", "step", "step_name", "page", "device", "error", "lang")
_lock = threading.Lock()


class RequestSupport(BaseModel):
    message: str = Field(default="", max_length=500)
    context: dict[str, Any] = Field(default_factory=dict)


class StartRemote(BaseModel):
    minutes: int = Field(default=15, ge=1, le=120)
    view_only: bool = True
    request_id: int | None = None
    viewer: Literal["web", "app"] = "web"


# --------------------------------------------------------------------------------------------- helpers
def remote_enabled() -> bool:
    return Path(os.environ.get("KIOSK_MAV_REMOTE_FLAG", "/etc/kiosk-mav/allow-remote-support")).exists()


def kiosk_identity() -> dict[str, str]:
    """The kiosk's name, host name and primary address (no traffic is sent to find it)."""
    addr = ""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            addr = s.getsockname()[0]
    except OSError:
        pass
    return {"name": get_config_manager().config.ui.site_name, "host": socket.gethostname(), "address": addr}


def _state_path() -> Path:
    return Path(get_config_manager().config.paths.data_dir) / "remote-session.json"


def _read_state() -> dict[str, Any] | None:
    try:
        return json.loads(_state_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _write_state(state: dict[str, Any] | None) -> None:
    p = _state_path()
    if state is None:
        p.unlink(missing_ok=True)
        return
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(state), encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(p)


def _helper_stop() -> None:
    from backend.app.privileged import run_privileged

    try:
        run_privileged("remote.stop", [], timeout=30)
    except Exception:
        pass


def current_session() -> dict[str, Any] | None:
    """The running session, or None. An expired one is ended (and audited) here."""
    with _lock:
        st = _read_state()
        if st is None:
            return None
        if datetime.fromisoformat(st["expires_at"]) <= datetime.now(timezone.utc):
            _write_state(None)
            _helper_stop()
            record_audit(action="remote.session_expired", actor="system", resource_type="remote_session",
                         resource_id=st.get("id", ""), details={"admin": st.get("admin"), "admin_ip": st.get("admin_ip")})
            return None
        return st


def end_session(actor: str, reason: str, source_ip: str = "") -> bool:
    with _lock:
        st = _read_state()
        _write_state(None)
    _helper_stop()
    if st is None:
        return False
    record_audit(action="remote.session_ended", actor=actor, severity="WARNING", resource_type="remote_session",
                 resource_id=st.get("id", ""), source_ip=source_ip,
                 details={"reason": reason, "admin": st.get("admin"), "admin_ip": st.get("admin_ip")})
    return True


def _public_session(st: dict[str, Any] | None) -> dict[str, Any]:
    if st is None:
        return {"active": False}
    return {"active": True, "admin": st.get("admin_display") or st.get("admin"), "view_only": st.get("view_only", True),
            "started_at": st.get("started_at"), "expires_at": st.get("expires_at")}


def _optional_user(request: Request, db: Session) -> CurrentUser | None:
    try:
        return get_current_user(request, db)
    except HTTPException:
        return None


def _tell_console() -> None:
    """2.8.9: a device connected to a central console tells it at once (in the background)."""
    try:
        from backend.app.central.commands import push_support_soon

        push_support_soon()
    except Exception:
        pass


def _mine(st: dict[str, Any], user: CurrentUser, ip: str) -> bool:
    """The session is this administrator's: they started it here, or the central console started it for the
    computer they are using now (2.8.9; the console's administrator is not a user of this device)."""
    return st.get("admin") == user.username or (bool(st.get("by_console")) and st.get("admin_ip") == ip)


def _clean_context(ctx: dict[str, Any]) -> dict[str, str]:
    return {k: str(ctx[k])[:300] for k in _CONTEXT_KEYS if k in ctx and ctx[k] not in (None, "")}


def _serialize(r: SupportRequest) -> dict[str, Any]:
    try:
        ctx = json.loads(r.context_json or "{}")
    except ValueError:
        ctx = {}
    return {"id": r.id, "username": r.username, "display_name": r.display_name, "kiosk_name": r.kiosk_name,
            "client_ip": r.client_ip, "message": r.message, "context": ctx, "status": r.status,
            "created_at": r.created_at, "handled_by": r.handled_by, "handled_at": r.handled_at}


# ------------------------------------------------------------------------------------- kiosk side
@router.post("/api/support/request")
def api_request_support(payload: RequestSupport, request: Request, db: Session = Depends(get_db)):
    user = _optional_user(request, db)
    local = is_local_kiosk_client(request)
    if user is None and not local:
        raise HTTPException(status_code=401, detail="Authentication required")
    ip = client_ip(request)
    kiosk = kiosk_identity()
    # the kiosk's own address when pressed on the kiosk screen, otherwise the browser's address
    where = (kiosk["address"] if local and kiosk["address"] else ip)[:64]
    username = user.username if user else ""
    # one open request per user (or per kiosk screen when nobody is signed in)
    q = db.query(SupportRequest).filter(SupportRequest.status == "open", SupportRequest.username == username)
    if not username:
        q = q.filter(SupportRequest.client_ip == where)
    existing = q.order_by(SupportRequest.id.desc()).first()
    if existing is not None:
        return {**_serialize(existing), "already": True}
    limit = get_config_manager().config.remote_support.support_requests_per_hour
    hour_ago = datetime.now(timezone.utc) - timedelta(hours=1)
    recent = db.query(SupportRequest).filter(SupportRequest.client_ip == where, SupportRequest.created_at >= hour_ago).count()
    if recent >= limit:
        raise HTTPException(status_code=429, detail="درخواست‌های زیادی از این کیوسک فرستاده شده است؛ کمی بعد دوباره امتحان کنید.")
    ctx = _clean_context(payload.context)
    row = SupportRequest(username=username, display_name=user.display_name if user else "",
                         kiosk_name=f"{kiosk['name']} ({kiosk['host']})"[:128],
                         client_ip=where,
                         message=payload.message.strip()[:500], context_json=json.dumps(ctx, ensure_ascii=False))
    db.add(row)
    db.commit()
    db.refresh(row)
    record_audit(action="support.requested", actor=username or "kiosk-screen", severity="WARNING",
                 resource_type="support_request", resource_id=str(row.id), source_ip=ip,
                 details={"kiosk": row.kiosk_name, "kiosk_ip": row.client_ip, "user": username,
                          "display_name": row.display_name, "message": row.message, "screen": ctx}, db=db)
    _tell_console()
    return {**_serialize(row), "already": False}


@router.get("/api/support/mine")
def api_my_request(request: Request, db: Session = Depends(get_db)):
    user = _optional_user(request, db)
    if user is None and not is_local_kiosk_client(request):
        raise HTTPException(status_code=401, detail="Authentication required")
    q = db.query(SupportRequest).filter(SupportRequest.username == (user.username if user else ""))
    if user is None:
        q = q.filter(SupportRequest.client_ip.in_([client_ip(request)[:64], kiosk_identity()["address"]]))
    row = q.order_by(SupportRequest.id.desc()).first()
    return _serialize(row) if row is not None and row.status == "open" else None


@router.post("/api/support/{req_id}/cancel")
def api_cancel_request(req_id: int, request: Request, db: Session = Depends(get_db)):
    user = _optional_user(request, db)
    row = db.get(SupportRequest, req_id)
    if row is None or row.status != "open":
        raise HTTPException(status_code=404, detail="درخواست پیدا نشد.")
    if (user is None and (row.username or not is_local_kiosk_client(request))) or (user and row.username != user.username):
        raise HTTPException(status_code=403, detail="این درخواست مال شما نیست.")
    row.status = "cancelled"
    db.commit()
    record_audit(action="support.cancelled", actor=row.username or "kiosk-screen", resource_type="support_request",
                 resource_id=str(row.id), source_ip=client_ip(request), details={}, db=db)
    _tell_console()
    return {"ok": True}


@router.get("/api/support/remote-status")
def api_remote_status(request: Request, db: Session = Depends(get_db)):
    """For the on-screen banner: shown on every kiosk screen, the sign-in screen included."""
    if not is_local_kiosk_client(request) and _optional_user(request, db) is None:
        raise HTTPException(status_code=401, detail="Authentication required")
    return _public_session(current_session())


@router.post("/api/support/remote/stop")
def api_user_stop_remote(request: Request, db: Session = Depends(get_db)):
    """The person at the kiosk may always end a remote session."""
    user = _optional_user(request, db)
    if user is None and not is_local_kiosk_client(request):
        raise HTTPException(status_code=401, detail="Authentication required")
    ended = end_session(user.username if user else "kiosk-screen", "ended at the kiosk", client_ip(request))
    return {"ok": True, "ended": ended}


# ------------------------------------------------------------------------------------- admin side
@router.get("/api/admin/support")
def api_admin_support(request: Request, _admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    rows = db.query(SupportRequest).order_by(SupportRequest.id.desc()).limit(100).all()
    rows.sort(key=lambda r: (r.status != "open", -r.id))
    cfg = get_config_manager().config.remote_support
    helper: dict[str, str] = {}
    if remote_enabled():
        from backend.app.privileged import run_privileged

        try:
            res = run_privileged("remote.status", [], timeout=15)
            helper = dict(line.split("=", 1) for line in (res.stdout or "").splitlines() if "=" in line)
        except Exception:
            helper = {}
    st = current_session()
    return {
        "requests": [_serialize(r) for r in rows],
        "open_count": sum(1 for r in rows if r.status == "open"),
        "kiosk": kiosk_identity(),
        "remote": {
            "enabled": remote_enabled(), "servers": helper.get("servers", ""), "nft": helper.get("nft") == "1",
            "fingerprint": helper.get("fingerprint", ""), "max_minutes": cfg.max_minutes,
            "default_minutes": min(cfg.default_minutes, cfg.max_minutes),
            "session": ({**_public_session(st), "admin_ip": st.get("admin_ip"), "port": st.get("port"),
                         "fingerprint": st.get("fingerprint"), "id": st.get("id"), "viewer": st.get("viewer", "app"),
                         "by_console": bool(st.get("by_console")),
                         "mine": _mine(st, _admin, client_ip(request))} if st else None),
        },
    }


@router.post("/api/admin/support/{req_id}/handle")
def api_handle_request(req_id: int, admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    row = db.get(SupportRequest, req_id)
    if row is None:
        raise HTTPException(status_code=404, detail="درخواست پیدا نشد.")
    row.status, row.handled_by, row.handled_at = "handled", admin.username, datetime.now(timezone.utc)
    db.commit()
    record_audit(action="support.handled", actor=admin.username, resource_type="support_request",
                 resource_id=str(row.id), details={"user": row.username}, db=db)
    _tell_console()
    return {"ok": True}


@router.post("/api/admin/remote/start")
def api_start_remote(payload: StartRemote, request: Request, admin: CurrentUser = Depends(require_admin)):
    if not remote_enabled():
        raise HTTPException(status_code=409, detail={"code": "REMOTE_OFF", "message":
                            "پشتیبانی از راه دور روی این کیوسک خاموش است. روی خود کیوسک با دسترسی root این را اجرا کنید: "
                            "sudo kiosk-mav-ctl remote-support on"})
    ip = client_ip(request)
    if is_local_kiosk_client(request):
        raise HTTPException(status_code=400, detail="جلسه از راه دور برای وصل شدن از رایانه دیگری است؛ پنل مدیریت را از رایانه خودتان باز کنید.")
    cfg = get_config_manager().config.remote_support
    if payload.minutes > cfg.max_minutes:
        raise HTTPException(status_code=400, detail=f"بیشترین مدت جلسه {cfg.max_minutes} دقیقه است.")
    if current_session() is not None:
        raise HTTPException(status_code=409, detail="یک جلسه از راه دور در حال اجراست؛ ابتدا آن را تمام کنید.")
    password = "".join(secrets.choice(_PW_ALPHABET) for _ in range(8))
    from backend.app.privileged import HelperUnavailable, run_privileged

    try:
        res = run_privileged("remote.start", [str(payload.minutes), "1" if payload.view_only else "0", ip,
                                              *(["web"] if payload.viewer == "web" else [])],
                             timeout=60, stdin=password)
    except HelperUnavailable as exc:
        raise HTTPException(status_code=503, detail="ابزار پشتیبانی از راه دور روی این کیوسک نصب نیست.") from exc
    if not res.ok:
        msg = (res.stderr or res.stdout or "").replace("kiosk-mav-remote: ", "").strip()[:300]
        record_audit(action="remote.session_failed", actor=admin.username, severity="WARNING", source_ip=ip,
                     resource_type="remote_session", details={"error": msg})
        raise HTTPException(status_code=400, detail=msg or "جلسه از راه دور شروع نشد.")
    out = dict(line.split("=", 1) for line in (res.stdout or "").splitlines() if "=" in line)
    now = datetime.now(timezone.utc)
    st = {"id": secrets.token_hex(6), "admin": admin.username, "admin_display": admin.display_name, "admin_ip": ip,
          "view_only": payload.view_only, "started_at": now.isoformat(),
          "expires_at": (now + timedelta(minutes=payload.minutes)).isoformat(), "port": int(out.get("port", 5900) or 5900),
          "fingerprint": out.get("fingerprint", ""), "backend": out.get("backend", ""), "request_id": payload.request_id,
          "viewer": payload.viewer}
    with _lock:
        _write_state(st)
    record_audit(action="remote.session_started", actor=admin.username, severity="WARNING", source_ip=ip,
                 resource_type="remote_session", resource_id=str(st["id"]),
                 details={"admin_ip": ip, "minutes": payload.minutes, "view_only": payload.view_only,
                          "request_id": payload.request_id, "backend": st["backend"], "viewer": payload.viewer})
    host = request.url.hostname or kiosk_identity()["address"]
    return {"host": host, "port": st["port"], "password": password if payload.viewer == "app" else "",
            "fingerprint": st["fingerprint"], "viewer": payload.viewer,
            "view_only": payload.view_only, "expires_at": st["expires_at"], "admin_ip": ip}


@router.post("/api/admin/remote/stop")
def api_admin_stop_remote(request: Request, admin: CurrentUser = Depends(require_admin)):
    return {"ok": True, "ended": end_session(admin.username, "ended by the administrator", client_ip(request))}


# ------------------------------------------------------------------------------------- browser viewer (noVNC)
def _origin_ok(websocket: WebSocket) -> bool:
    origin = websocket.headers.get("origin")
    if not origin:
        return True  # non-browser clients send no Origin; they still need the admin's session
    return urlsplit(origin).netloc.lower() == websocket.headers.get("host", "").lower()


def _ws_admin(websocket: WebSocket) -> tuple[CurrentUser | None, dict[str, Any] | None]:
    """The administrator behind this WebSocket and the running browser session they started, else (None, None).

    Same rules as every admin call (live role, admin network, mandatory 2FA) plus: the session must have been
    started in browser mode by THIS administrator, from THIS address, and still be running.
    """
    from backend.app.auth.security import SESSION_COOKIE, ip_in_networks, resolve_session
    from backend.app.db import RoleProfile, get_session_factory

    token = websocket.cookies.get(SESSION_COOKIE)
    auth = websocket.headers.get("authorization", "")
    if not token and auth.lower().startswith("bearer "):
        token = auth[7:].strip()
    if not token:
        return None, None
    db = get_session_factory()()
    try:
        row = resolve_session(db, token)
        if row is None:
            return None, None
        rp = db.query(RoleProfile).filter(RoleProfile.name == row.role).first()
        if not (rp and rp.is_admin):
            return None, None
        user = CurrentUser(username=row.username, display_name=row.display_name or row.username, email=row.email,
                           role=row.role, provider=row.provider, is_admin=True, session_id=row.id,
                           mfa_verified=bool(row.mfa_verified))
    finally:
        db.close()
    cfg = get_config_manager().config.auth
    ip = websocket.client.host if websocket.client else ""
    if not ip_in_networks(ip, cfg.admin_allowed_networks):
        return None, None
    if cfg.require_totp_for_admins and not user.mfa_verified:
        return None, None
    st = current_session()
    if (st is None or st.get("viewer") != "web" or not _mine(st, user, ip) or st.get("admin_ip") != ip
            or not remote_enabled()):
        return None, None
    return user, st


@router.websocket("/api/admin/remote/ws")
async def ws_remote_viewer(websocket: WebSocket):
    """Bridges the administrator's noVNC to the kiosk's VNC server (loopback only) for the running session."""
    if not _origin_ok(websocket):
        await websocket.close(code=4403)
        return
    user, st = _ws_admin(websocket)
    if user is None or st is None:
        await websocket.close(code=4401)
        return
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", int(st.get("port") or 5900)), timeout=5)
    except (OSError, TimeoutError):
        await websocket.close(code=4502)
        return
    offered = [p.strip() for p in websocket.headers.get("sec-websocket-protocol", "").split(",")]
    await websocket.accept(subprotocol="binary" if "binary" in offered else None)
    record_audit(action="remote.viewer_connected", actor=user.username, severity="WARNING",
                 source_ip=websocket.client.host if websocket.client else "", resource_type="remote_session",
                 resource_id=str(st.get("id", "")), details={"viewer": "web", "view_only": st.get("view_only", True)})
    expires = datetime.fromisoformat(st["expires_at"])

    async def to_kiosk() -> None:
        while True:
            msg = await websocket.receive()
            if msg.get("type") == "websocket.disconnect":
                return
            data = msg.get("bytes")
            if data is None and msg.get("text") is not None:
                data = msg["text"].encode("latin-1", "ignore")
            if data:
                writer.write(data)
                await writer.drain()

    async def to_browser() -> None:
        while True:
            data = await reader.read(65536)
            if not data:
                return
            await websocket.send_bytes(data)

    async def watchdog() -> None:
        # the session ends on time or when somebody (admin or the person at the kiosk) stops it
        while datetime.now(timezone.utc) < expires:
            await asyncio.sleep(2)
            cur = _read_state()
            if cur is None or cur.get("id") != st.get("id"):
                return

    tasks = [asyncio.create_task(f()) for f in (to_kiosk, to_browser, watchdog)]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for t in tasks:
            t.cancel()
        writer.close()
        try:
            await websocket.close()
        except Exception:
            pass
