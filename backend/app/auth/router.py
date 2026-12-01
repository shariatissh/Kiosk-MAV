"""Authentication & User Management API Router."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.app.audit import record_audit
from backend.app.auth.ldap_auth import authenticate_ldap, test_ldap_connection
from backend.app.auth.local_auth import authenticate_local, ensure_local_user
from backend.app.auth.oidc_auth import (
    build_authorization_url,
    complete_oidc_callback,
    test_oidc_discovery,
)
from backend.app.auth.security import (
    CurrentUser,
    create_access_token,
    get_current_user,
    require_admin,
)
from backend.app.config import LdapConfig, OidcConfig, get_config_manager
from backend.app.db import User, get_db

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=128)
    password: str = Field(..., min_length=1, max_length=256)
    provider: Literal["auto", "local", "ldap"] = "auto"


class LocalUserCreate(BaseModel):
    username: str = Field(..., min_length=2, max_length=128)
    password: str = Field(..., min_length=6, max_length=256)
    display_name: str = ""
    email: str = ""
    role: str = Field(default="user", min_length=2, max_length=64)


class LocalUserUpdate(BaseModel):
    password: str | None = Field(default=None, min_length=6, max_length=256)
    display_name: str | None = None
    email: str | None = None
    role: str | None = Field(default=None, min_length=2, max_length=64)
    is_active: bool | None = None


class AuthConfigUpdate(BaseModel):
    local_enabled: bool = True
    session_ttl_minutes: int = 480
    ldap: LdapConfig
    ldap_bind_password: str | None = None
    oidc: OidcConfig
    oidc_client_secret: str | None = None


class LdapTestRequest(BaseModel):
    ldap: LdapConfig
    bind_password: str | None = None


class OidcTestRequest(BaseModel):
    oidc: OidcConfig


@router.get("/providers")
def list_auth_providers():
    cfg = get_config_manager().config
    return {
        "site_name": cfg.ui.site_name,
        "default_language": cfg.ui.default_language,
        "kiosk_mode": cfg.ui.kiosk_mode,
        "local_enabled": cfg.auth.local_enabled,
        "ldap_enabled": cfg.auth.ldap.enabled,
        "oidc_enabled": cfg.auth.oidc.enabled,
        "oidc_provider_name": cfg.auth.oidc.provider_name,
    }


@router.post("/login")
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    cfg = get_config_manager().config.auth
    client_ip = request.client.host if request.client else ""
    user: CurrentUser | None = None

    if payload.provider in ("auto", "local") and cfg.local_enabled:
        user = authenticate_local(db, payload.username.strip(), payload.password)

    if user is None and payload.provider in ("auto", "ldap") and cfg.ldap.enabled:
        user = authenticate_ldap(payload.username.strip(), payload.password)

    if user is None:
        record_audit(
            action="auth.login_failed",
            actor=payload.username.strip(),
            severity="WARNING",
            resource_type="auth",
            source_ip=client_ip,
            details={"provider_requested": payload.provider},
            db=db,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    token = create_access_token(user)
    response.set_cookie(
        key="kiosk_mav_token",
        value=token,
        httponly=True,
        samesite="lax",
        max_age=cfg.session_ttl_minutes * 60,
    )
    record_audit(
        action="auth.login_success",
        actor=user.username,
        severity="INFO",
        resource_type="auth",
        source_ip=client_ip,
        details={"provider": user.provider, "role": user.role},
        db=db,
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "username": user.username,
            "display_name": user.display_name,
            "email": user.email,
            "role": user.role,
            "is_admin": user.is_admin,
            "provider": user.provider,
        },
    }


@router.post("/logout")
def logout(response: Response, user: CurrentUser = Depends(get_current_user)):
    response.delete_cookie("kiosk_mav_token")
    record_audit(action="auth.logout", actor=user.username, resource_type="auth")
    return {"ok": True}


@router.get("/me")
def me(user: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)):
    from backend.app.roles import get_effective_role_policy

    role_policy = get_effective_role_policy(user.role, db=db)
    return {
        "username": user.username,
        "display_name": user.display_name,
        "email": user.email,
        "role": user.role,
        "is_admin": role_policy.is_admin or user.is_admin,
        "provider": user.provider,
        "role_policy": role_policy.to_dict(),
    }


@router.get("/oidc/start")
def oidc_start(request: Request):
    cfg = get_config_manager().config.auth.oidc
    if not cfg.enabled:
        raise HTTPException(status_code=400, detail="OIDC is not enabled")
    redirect_uri = cfg.redirect_uri or str(request.url_for("oidc_callback"))
    try:
        url = build_authorization_url(redirect_uri_override=redirect_uri)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"OIDC initialization failed: {exc}")
    return RedirectResponse(url=url)


@router.get("/oidc/callback", name="oidc_callback")
def oidc_callback(code: str, state: str, request: Request):
    client_ip = request.client.host if request.client else ""
    try:
        user = complete_oidc_callback(code=code, state=state)
    except Exception as exc:
        record_audit(
            action="auth.oidc_failed",
            actor="anonymous",
            severity="WARNING",
            resource_type="auth",
            source_ip=client_ip,
            details={"error": str(exc)},
        )
        raise HTTPException(status_code=401, detail=f"OIDC login failed: {exc}")

    token = create_access_token(user)
    cfg = get_config_manager().config.auth
    record_audit(
        action="auth.login_success",
        actor=user.username,
        resource_type="auth",
        source_ip=client_ip,
        details={"provider": "oidc", "role": user.role},
    )
    resp = RedirectResponse(url="/")
    resp.set_cookie(
        key="kiosk_mav_token",
        value=token,
        httponly=True,
        samesite="lax",
        max_age=cfg.session_ttl_minutes * 60,
    )
    return resp


# ---- Admin User Management ----
@router.get("/users")
def list_users(_admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    users = db.query(User).order_by(User.id.asc()).all()
    return [
        {
            "id": u.id,
            "username": u.username,
            "display_name": u.display_name,
            "email": u.email,
            "role": u.role,
            "is_active": u.is_active,
            "created_at": u.created_at,
            "last_login_at": u.last_login_at,
        }
        for u in users
    ]


@router.post("/users")
def create_user(
    payload: LocalUserCreate,
    admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    existing = db.query(User).filter(User.username == payload.username.strip()).first()
    if existing:
        raise HTTPException(status_code=409, detail="Username already exists")
    u = ensure_local_user(
        db=db,
        username=payload.username.strip(),
        password=payload.password,
        role=payload.role,
        display_name=payload.display_name,
        email=payload.email,
    )
    record_audit(
        action="admin.user_created",
        actor=admin.username,
        resource_type="user",
        resource_id=u.username,
        details={"role": u.role},
        db=db,
    )
    return {"id": u.id, "username": u.username, "role": u.role}


@router.put("/users/{user_id}")
def update_user(
    user_id: int,
    payload: LocalUserUpdate,
    admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    from backend.app.auth.security import hash_password

    u = db.query(User).filter(User.id == user_id).first()
    if not u:
        raise HTTPException(status_code=404, detail="User not found")
    if payload.password:
        u.password_hash = hash_password(payload.password)
    if payload.display_name is not None:
        u.display_name = payload.display_name
    if payload.email is not None:
        u.email = payload.email
    if payload.role is not None:
        if u.username == admin.username and payload.role != "admin":
            raise HTTPException(status_code=400, detail="Cannot demote yourself")
        u.role = payload.role
    if payload.is_active is not None:
        if u.username == admin.username and not payload.is_active:
            raise HTTPException(status_code=400, detail="Cannot deactivate yourself")
        u.is_active = payload.is_active
    db.commit()
    record_audit(
        action="admin.user_updated",
        actor=admin.username,
        resource_type="user",
        resource_id=u.username,
        details={"role": u.role, "is_active": u.is_active},
        db=db,
    )
    return {"ok": True}


@router.delete("/users/{user_id}")
def delete_user(
    user_id: int,
    admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    u = db.query(User).filter(User.id == user_id).first()
    if not u:
        raise HTTPException(status_code=404, detail="User not found")
    if u.username == admin.username:
        raise HTTPException(status_code=400, detail="Cannot delete yourself")
    admin_count = db.query(User).filter(User.role == "admin", User.is_active.is_(True)).count()
    if u.role == "admin" and admin_count <= 1:
        raise HTTPException(status_code=400, detail="Cannot delete the last active admin user")
    uname = u.username
    db.delete(u)
    db.commit()
    record_audit(
        action="admin.user_deleted",
        actor=admin.username,
        resource_type="user",
        resource_id=uname,
        db=db,
    )
    return {"ok": True}


# ---- Admin Auth Provider Config ----
@router.get("/config")
def get_auth_config(_admin: CurrentUser = Depends(require_admin)):
    cm = get_config_manager()
    auth = cm.config.auth
    return {
        "local_enabled": auth.local_enabled,
        "session_ttl_minutes": auth.session_ttl_minutes,
        "ldap": auth.ldap.model_dump(),
        "ldap_has_bind_password": bool(cm.get_secret(auth.ldap.bind_password_secret)),
        "oidc": auth.oidc.model_dump(),
        "oidc_has_client_secret": bool(cm.get_secret(auth.oidc.client_secret_ref)),
    }


@router.put("/config")
def update_auth_config(
    payload: AuthConfigUpdate,
    admin: CurrentUser = Depends(require_admin),
):
    cm = get_config_manager()
    if not payload.local_enabled and not payload.ldap.enabled and not payload.oidc.enabled:
        raise HTTPException(status_code=400, detail="At least one authentication provider must remain enabled")
    if payload.ldap_bind_password:
        cm.set_secret(payload.ldap.bind_password_secret, payload.ldap_bind_password)
    if payload.oidc_client_secret:
        cm.set_secret(payload.oidc.client_secret_ref, payload.oidc_client_secret)
    cm.update_section(
        "auth",
        {
            "local_enabled": payload.local_enabled,
            "session_ttl_minutes": payload.session_ttl_minutes,
            "ldap": payload.ldap.model_dump(),
            "oidc": payload.oidc.model_dump(),
        },
    )
    record_audit(
        action="admin.auth_config_updated",
        actor=admin.username,
        resource_type="auth_config",
        details={
            "local_enabled": payload.local_enabled,
            "ldap_enabled": payload.ldap.enabled,
            "oidc_enabled": payload.oidc.enabled,
        },
    )
    return {"ok": True}


@router.post("/test-ldap")
def api_test_ldap(payload: LdapTestRequest, _admin: CurrentUser = Depends(require_admin)):
    return test_ldap_connection(cfg=payload.ldap, bind_password=payload.bind_password)


@router.post("/test-oidc")
def api_test_oidc(payload: OidcTestRequest, _admin: CurrentUser = Depends(require_admin)):
    return test_oidc_discovery(cfg=payload.oidc)
