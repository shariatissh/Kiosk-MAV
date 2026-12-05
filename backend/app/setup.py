"""2.4: first-run setup in the browser ("setup console").

The command-line installer only lays down the base system and then *opens* setup: it writes
``setup.completed: false`` to config.yaml and creates a one-time **setup code** (printed on the installer's
terminal, re-issued only by root with ``sudo kiosk-mav-ctl setup-code``). Everything else is done step by
step in the web UI.

Takeover protection (why this is safe on a network):

* the public part is a single action, *claim*: create the first local administrator. It needs the setup code
  (16 characters, ~80 bits), expires after ``CODE_TTL_HOURS``, and is burnt after ``MAX_FAILURES`` wrong
  tries; it works only while setup is open and no administrator account exists yet;
* a successful claim burns the code at once, so the public part is closed for good; every later step uses the
  normal admin API with the new administrator's session (``require_admin``);
* the browser that claims from another computer gets its own network added to ``admin_allowed_networks`` (it
  is shown and can be edited on the same form), otherwise ``require_admin`` would lock it out of the next step;
* *finish* (admin only) needs the administrator's two-step sign-in, a healthy antivirus count that meets the
  policy and at least one destination; then ``setup.completed`` is true and every ``/api/setup`` action answers
  404 (only ``status`` stays, saying "closed"). Nothing in the web API can open setup again.

The code is stored hashed in ``<config dir>/setup-code.json`` (owned by the service, mode 0600), not in
config.yaml: root's CLI writes it while the service runs, and the service reads it fresh on every try.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.app.audit import record_audit
from backend.app.auth.security import (
    CurrentUser,
    client_ip,
    create_session,
    hash_password,
    is_local_kiosk_client,
    password_policy_errors,
    require_admin,
    set_session_cookies,
)
from backend.app.config import get_config_manager, normalize_networks, write_file_safely
from backend.app.db import RoleProfile, ScannerEngine, StorageDestination, User, get_db

router = APIRouter(prefix="/api/setup", tags=["setup"])

CODE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"  # no 0/O, 1/I: read off a screen and typed by hand
CODE_LENGTH = 16
CODE_TTL_HOURS = 72
MAX_FAILURES = 10
LOOPBACK = ["127.0.0.0/8", "::1/128"]


def _now() -> datetime:
    return datetime.now(timezone.utc)


def code_file() -> Path:
    return get_config_manager().config_path.parent / "setup-code.json"


def _read_code() -> dict[str, Any]:
    try:
        doc = json.loads(code_file().read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_code(doc: dict[str, Any]) -> None:
    write_file_safely(code_file(), json.dumps(doc), default_mode=0o600)


def _burn_code(reason: str) -> None:
    _write_code({"burnt": reason, "at": _now().isoformat()})


def normalize_code(code: str) -> str:
    return "".join(ch for ch in code.upper() if ch.isalnum())


def _hash(code: str) -> str:
    return hashlib.sha256(("kiosk-mav-setup:" + normalize_code(code)).encode("ascii", "ignore")).hexdigest()


def format_code(code: str) -> str:
    return "-".join(code[i:i + 4] for i in range(0, len(code), 4))


def is_open() -> bool:
    return not get_config_manager().config.setup.completed


def admin_exists(db: Session) -> bool:
    admin_roles = [r.name for r in db.query(RoleProfile).filter(RoleProfile.is_admin.is_(True)).all()]
    return db.query(User).filter(User.role.in_(admin_roles), User.is_active.is_(True)).count() > 0 if admin_roles else False


def open_setup(db: Session) -> str:
    """Open setup on a fresh installation, or re-issue the code while setup is still open. Run by root's CLI.

    Returns the new code (formatted). Refuses on an installation that is already set up (setup completed, or an
    administrator exists, e.g. an upgraded one): administrators are then managed in the admin panel, or with
    ``kiosk-mav-ctl create-admin`` as a last resort.
    """
    cm = get_config_manager()
    if cm.config.setup.completed:
        if cm.config.setup.started_at or admin_exists(db):
            raise RuntimeError("this kiosk is already set up")
        cm.update_section("setup", {"completed": False, "started_at": _now().isoformat()})
    elif cm.config.setup.first_admin or admin_exists(db):
        raise RuntimeError("the first administrator already exists; sign in to continue setup")
    code = "".join(secrets.choice(CODE_ALPHABET) for _ in range(CODE_LENGTH))
    _write_code({"sha256": _hash(code), "expires_at": (_now() + timedelta(hours=CODE_TTL_HOURS)).isoformat(),
                 "failures": 0})
    return format_code(code)


def _check_code(code: str, request: Request, db: Session) -> None:
    """Raise 403/410 unless ``code`` is the live setup code. Counts and burns on failures."""
    doc = _read_code()
    ip = client_ip(request)
    if not doc.get("sha256"):
        raise HTTPException(status_code=410, detail={"code": "SETUP_CODE_GONE",
                            "message": "There is no valid setup code. On the kiosk run: sudo kiosk-mav-ctl setup-code"})
    try:
        expired = datetime.fromisoformat(doc.get("expires_at", "")) < _now()
    except ValueError:
        expired = True
    if expired:
        _burn_code("expired")
        raise HTTPException(status_code=410, detail={"code": "SETUP_CODE_EXPIRED",
                            "message": "The setup code has expired. On the kiosk run: sudo kiosk-mav-ctl setup-code"})
    if not hmac.compare_digest(doc["sha256"], _hash(code)):
        failures = int(doc.get("failures", 0)) + 1
        if failures >= MAX_FAILURES:
            _burn_code("too_many_failures")
        else:
            doc["failures"] = failures
            _write_code(doc)
        record_audit(action="setup.code_failed", actor="anonymous", severity="WARNING", resource_type="setup",
                     source_ip=ip, details={"failures": failures, "burnt": failures >= MAX_FAILURES}, db=db)
        raise HTTPException(status_code=403, detail={"code": "SETUP_CODE_INVALID", "message": "Wrong setup code",
                            "tries_left": max(0, MAX_FAILURES - failures)})


def suggested_network(ip: str) -> str:
    """The management network to pre-fill for a browser on another computer: its /24 (IPv4) or /64 (IPv6)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    if addr.is_loopback:
        return ""
    prefix = 24 if addr.version == 4 else 64
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))


def _require_open() -> None:
    if not is_open():
        raise HTTPException(status_code=404, detail="Not found")


def require_setup_admin(request: Request, admin: CurrentUser = Depends(require_admin)) -> CurrentUser:
    _require_open()
    return admin


# ------------------------------------------------------------------ public part
@router.get("/status")
def setup_status(request: Request, db: Session = Depends(get_db)):
    if not is_open():
        return {"open": False}
    claimed = bool(get_config_manager().config.setup.first_admin) or admin_exists(db)
    doc = _read_code()
    return {
        "open": True,
        "stage": "signin" if claimed else "claim",
        "code_valid": bool(doc.get("sha256")) if not claimed else False,
        "local": is_local_kiosk_client(request),
        "suggested_network": suggested_network(client_ip(request)),
        "password_min_length": get_config_manager().config.auth.password_min_length,
        "role": get_config_manager().config.deployment.role,
    }


class CodeCheck(BaseModel):
    code: str = Field(..., min_length=4, max_length=40)


@router.post("/verify-code")
def verify_code(payload: CodeCheck, request: Request, db: Session = Depends(get_db)):
    _require_open()
    if get_config_manager().config.setup.first_admin or admin_exists(db):
        raise HTTPException(status_code=409, detail={"code": "SETUP_CLAIMED", "message": "An administrator already exists. Sign in."})
    _check_code(payload.code, request, db)
    return {"ok": True}


class ClaimRequest(BaseModel):
    code: str = Field(..., min_length=4, max_length=40)
    username: str = Field(..., min_length=2, max_length=128, pattern=r"^[A-Za-z0-9._@-]+$")
    password: str = Field(..., min_length=1, max_length=256)
    display_name: str = Field(default="", max_length=255)
    management_networks: str = Field(default="", max_length=2000)


@router.post("/claim")
def claim(payload: ClaimRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    """Create the first administrator. One time only; the code is burnt on success."""
    _require_open()
    cm = get_config_manager()
    if cm.config.setup.first_admin or admin_exists(db):
        raise HTTPException(status_code=409, detail={"code": "SETUP_CLAIMED", "message": "An administrator already exists. Sign in."})
    _check_code(payload.code, request, db)
    username = payload.username.strip()
    errors = password_policy_errors(payload.password, username)
    if errors:
        raise HTTPException(status_code=400, detail={"code": "PASSWORD_POLICY", "errors": errors})
    try:
        nets = normalize_networks(payload.management_networks)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail={"code": "BAD_NETWORK", "message": f"Not a valid IP range: {exc}"}) from exc
    ip = client_ip(request)
    if not is_local_kiosk_client(request):
        from backend.app.auth.security import ip_in_networks

        if not ip_in_networks(ip, nets):
            raise HTTPException(status_code=400, detail={"code": "NETWORK_EXCLUDES_YOU", "message":
                                "The management networks must include this computer, or you cannot continue setup from it."})
    admin_role = db.query(RoleProfile).filter(RoleProfile.is_admin.is_(True)).order_by(RoleProfile.id).first()
    if admin_role is None:
        raise HTTPException(status_code=500, detail="No administrator role exists")
    if db.query(User).filter(User.username == username).first() is not None:
        raise HTTPException(status_code=409, detail="This user name is taken")
    now = _now()
    db.add(User(username=username, display_name=payload.display_name.strip() or username, email="",
                password_hash=hash_password(payload.password), password_changed_at=now, role=admin_role.name,
                is_active=True))
    db.commit()
    _burn_code("claimed")
    cm.update_section("auth", {"admin_allowed_networks": [*LOOPBACK, *nets]})
    cm.update_section("setup", {"first_admin": username})
    record_audit(action="setup.admin_created", actor=username, severity="WARNING", resource_type="setup",
                 resource_id=username, source_ip=ip, details={"management_networks": nets}, db=db)

    from backend.app.auth.router import _user_payload
    from backend.app.auth.security import CurrentUser as CU

    user = CU(username=username, display_name=payload.display_name.strip() or username, email="",
              role=admin_role.name, provider="local", is_admin=True)
    token, sess = create_session(db, user, request, mfa_verified=False)
    set_session_cookies(response, token, sess.csrf_token, request)
    return _user_payload(user, token, sess.csrf_token)


# ------------------------------------------------------------------ admin part (only while setup is open)
def _progress(admin: CurrentUser, db: Session) -> dict[str, Any]:
    from backend.app.main import collect_health

    cm = get_config_manager()
    cfg = cm.config
    local = db.query(User).filter(User.username == admin.username).first() if admin.provider == "local" else None
    engines = db.query(ScannerEngine).filter(ScannerEngine.enabled.is_(True)).all()
    healthy = [e.name for e in engines if e.last_health_status == "healthy"]
    need = max(cfg.policy.min_required_engines, cfg.policy.min_clean_verdicts_per_file)
    dests = db.query(StorageDestination).filter(StorageDestination.enabled.is_(True)).all()
    dests_ok = [d.name for d in dests if d.last_test_status == "ok"]
    roles = db.query(RoleProfile).filter(RoleProfile.is_admin.is_(False)).all()
    roles_with_formats = [r.name for r in roles if (r.allowed_extensions_json or "[]") not in ("[]", "")]
    users = db.query(User).filter(User.is_active.is_(True)).count()
    health = collect_health()
    mgmt = [n for n in cfg.auth.admin_allowed_networks if n not in LOOPBACK]
    steps: dict[str, dict[str, Any]] = {
        "admin": {"ok": True, "username": admin.username},
        "totp": {"ok": bool(local and local.totp_enabled) or admin.provider != "local", "required": True},
        "access": {"ok": True, "networks": mgmt},
        "organization": {"ok": bool(cfg.branding.public_name or cfg.ui.site_name != "Kiosk-MAV"),
                         "name": cfg.branding.public_name or cfg.ui.site_name, "language": cfg.ui.default_language,
                         "required": False},
        "engines": {"ok": len(healthy) >= need, "enabled": len(engines), "healthy": healthy, "need": need,
                    "required": True},
        "policy": {"ok": True, "malware_action": cfg.policy.malware_action, "required": False},
        "roles": {"ok": bool(roles_with_formats), "roles": len(roles), "with_formats": roles_with_formats,
                  "required": False},
        "destinations": {"ok": bool(dests), "enabled": len(dests), "tested_ok": dests_ok, "required": True},
        "signin": {"ok": True, "ldap": cfg.auth.ldap.enabled, "oidc": cfg.auth.oidc.enabled, "users": users,
                   "required": False},
    }
    # 2.5: which steps an installation has depends on its role (a central console scans and delivers nothing;
    # a web MAV server scans but has no destinations or per-role formats)
    role = cfg.deployment.role
    if role == "central":
        from backend.app.central import ca as central_ca

        for k in ("engines", "policy", "roles", "destinations"):
            steps.pop(k)
        steps["console"] = {"ok": central_ca.is_initialised(), "required": True,
                            "address": cfg.central.public_address, "port": cfg.central.agent_port}
    elif role == "mav":
        for k in ("roles", "destinations"):
            steps.pop(k)
    blockers = [k for k, v in steps.items() if v.get("required") and not v["ok"]]
    return {"open": True, "role": role, "steps": steps, "blockers": blockers, "health": {
        "status": health["status"], "ready": health["ready"], "problems": health["problems"]},
        "require_totp_for_admins": cfg.auth.require_totp_for_admins, "ldap_enabled": cfg.auth.ldap.enabled}


@router.get("/progress")
def progress(request: Request, admin: CurrentUser = Depends(require_setup_admin), db: Session = Depends(get_db)):
    out = _progress(admin, db)
    out["you"] = {"ip": client_ip(request), "local": is_local_kiosk_client(request),
                  "kiosk_address": request.url.hostname or ""}
    return out


class AccessRequest(BaseModel):
    management_networks: str = Field(default="", max_length=2000)


@router.put("/access")
def set_access(payload: AccessRequest, request: Request, admin: CurrentUser = Depends(require_setup_admin),
               db: Session = Depends(get_db)):
    """Networks administrators may sign in from (the kiosk's own screen is always allowed)."""
    try:
        nets = normalize_networks(payload.management_networks)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail={"code": "BAD_NETWORK", "message": f"Not a valid IP range: {exc}"}) from exc
    from backend.app.auth.security import ip_in_networks

    if not is_local_kiosk_client(request) and not ip_in_networks(client_ip(request), nets):
        raise HTTPException(status_code=400, detail={"code": "NETWORK_EXCLUDES_YOU", "message":
                            "The management networks must include this computer, or you would lock yourself out."})
    get_config_manager().update_section("auth", {"admin_allowed_networks": [*LOOPBACK, *nets]})
    record_audit(action="setup.access_updated", actor=admin.username, resource_type="setup",
                 source_ip=client_ip(request), details={"management_networks": nets}, db=db)
    return {"ok": True, "networks": nets}


class FinishRequest(BaseModel):
    require_totp_for_admins: bool = True


@router.post("/complete")
def complete(payload: FinishRequest, request: Request, admin: CurrentUser = Depends(require_setup_admin),
             db: Session = Depends(get_db)):
    state = _progress(admin, db)
    if state["blockers"]:
        raise HTTPException(status_code=409, detail={"code": "SETUP_INCOMPLETE", "blockers": state["blockers"],
                            "message": "Some required steps are not done yet"})
    cm = get_config_manager()
    cm.update_section("auth", {"require_totp_for_admins": bool(payload.require_totp_for_admins)})
    cm.update_section("setup", {"completed": True, "completed_at": _now().isoformat(), "completed_by": admin.username})
    _burn_code("completed")
    record_audit(action="setup.completed", actor=admin.username, severity="WARNING", resource_type="setup",
                 source_ip=client_ip(request),
                 details={"require_totp_for_admins": bool(payload.require_totp_for_admins)}, db=db)
    return {"ok": True}
