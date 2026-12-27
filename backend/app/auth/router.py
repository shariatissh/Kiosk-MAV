"""Authentication & User Management API Router."""

from __future__ import annotations

import secrets
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.app.audit import record_audit
from backend.app.auth.ldap_auth import LdapUnavailable, authenticate_ldap, test_ldap_connection
from backend.app.auth import throttle, totp
from backend.app.auth.local_screen import release_left
from backend.app.auth.local_auth import authenticate_local, ensure_local_user
from backend.app.auth.oidc_auth import (
    build_authorization_url,
    complete_oidc_callback,
    kiosk_sso,
    test_oidc_discovery,
)
from backend.app.auth.security import (
    CurrentUser,
    clear_session_cookies,
    client_ip,
    create_session,
    get_current_user,
    hash_password,
    ip_in_networks,
    is_local_kiosk_client,
    password_policy_errors,
    require_admin,
    revoke_sessions,
    set_session_cookies,
    verify_password,
)
from backend.app.config import AuthConfig, LdapConfig, OidcConfig, get_config_manager
from backend.app.db import AuthSession, ExternalAccount, RoleProfile, User, get_db

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=128)
    password: str = Field(..., min_length=1, max_length=256)
    provider: Literal["auto", "local", "ldap"] = "auto"
    otp: str | None = Field(default=None, max_length=12)


class LocalUserCreate(BaseModel):
    username: str = Field(..., min_length=2, max_length=128, pattern=r"^[A-Za-z0-9._@-]+$")
    password: str = Field(..., min_length=1, max_length=256)
    display_name: str = Field(default="", max_length=255)
    email: str = Field(default="", max_length=255)
    role: str = Field(default="user", min_length=2, max_length=64)
    must_change_password: bool = False


class LocalUserUpdate(BaseModel):
    password: str | None = Field(default=None, min_length=1, max_length=256)
    display_name: str | None = Field(default=None, max_length=255)
    email: str | None = Field(default=None, max_length=255)
    role: str | None = Field(default=None, min_length=2, max_length=64)
    is_active: bool | None = None


class PasswordChange(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=256)
    new_password: str = Field(..., min_length=1, max_length=256)


class TotpVerify(BaseModel):
    code: str = Field(..., min_length=6, max_length=12)  # 6 digits, or a recovery code (2.17)


class AuthConfigUpdate(BaseModel):
    local_enabled: bool = True
    session_ttl_minutes: int = Field(default=60, ge=5, le=1440)
    idle_timeout_minutes: int = Field(default=10, ge=1, le=240)
    local_admin_breakglass: bool | None = None  # 2.3; None = keep
    require_totp_for_admins: bool | None = None  # 2.4: None = keep (older clients do not send it)
    ldap: LdapConfig
    ldap_bind_password: str | None = None
    oidc: OidcConfig
    oidc_client_secret: str | None = None


class LdapTestRequest(BaseModel):
    ldap: LdapConfig
    bind_password: str | None = None


class OidcTestRequest(BaseModel):
    oidc: OidcConfig



LDAP_DOWN = {
    "down": "سرور حساب‌های سازمان جواب نمی‌دهد. رمز شما مشکلی ندارد؛ چند دقیقه دیگر دوباره امتحان کنید یا به مدیر سیستم خبر دهید.",
    "service_account": "کیوسک نتوانست به سرور حساب‌های سازمان وصل شود (حساب سرویس پذیرفته نشد). به مدیر سیستم خبر دهید.",
    "tls": "ورود با حساب سازمان با تنظیمات فعلی امن نیست و بسته است. به مدیر سیستم خبر دهید.",
    "config": "ورود با حساب سازمان هنوز کامل تنظیم نشده است. به مدیر سیستم خبر دهید.",
}


def users_may_sign_in_remotely(auth_cfg: AuthConfig) -> bool:
    """Standard users sign in at the kiosk's own screen only, unless ``auth.allow_remote_operator_login`` is on.
    2.5.2: a web MAV server exists so that people check files from their own computers, so on the ``mav`` role
    standard users may always sign in over the network (administrators still need the management networks)."""
    return bool(auth_cfg.allow_remote_operator_login) or get_config_manager().config.deployment.role == "mav"

def _user_payload(user: CurrentUser, token: str, csrf: str) -> dict:
    return {
        "access_token": token,  # for API automation only; browsers use the HttpOnly cookie
        "token_type": "bearer",
        "csrf_token": csrf,
        "user": {
            "username": user.username,
            "display_name": user.display_name,
            "email": user.email,
            "role": user.role,
            "is_admin": user.is_admin,
            "provider": user.provider,
        },
    }


@router.get("/providers")
def list_auth_providers(request: Request):
    from backend.app.branding import public_brand

    cfg = get_config_manager().config
    brand = public_brand()
    if is_local_kiosk_client(request):
        kiosk_sso.came_back()  # the kiosk's own page is open again
    return {
        "site_name": brand["name"],  # 2.2: the organisation's public name when branding sets one
        "brand": brand,
        "default_language": cfg.ui.default_language,
        "kiosk_mode": cfg.ui.kiosk_mode,
        "local_enabled": cfg.auth.local_enabled,
        # 2.3: a local admin can always sign in at the kiosk's own screen (shown there as a hint)
        "breakglass": bool(not cfg.auth.local_enabled and cfg.auth.local_admin_breakglass and is_local_kiosk_client(request)),
        "ldap_enabled": cfg.auth.ldap.enabled,
        "oidc_enabled": cfg.auth.oidc.enabled,
        "oidc_provider_name": cfg.auth.oidc.provider_name,
        "idle_timeout_minutes": cfg.auth.idle_timeout_minutes,
        # 2.5: kiosk | central | mav, so the browser shows the screens of this installation's role
        "app_role": cfg.deployment.role,
        **({"mav_max_upload_mb": cfg.mav.max_upload_mb} if cfg.deployment.role == "mav" else {}),
    }


@router.post("/login")
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    cfg = get_config_manager().config.auth
    ip = client_ip(request)
    username = payload.username.strip()

    until = throttle.locked_until(db, username, ip)
    if until is not None:
        record_audit(action="auth.login_locked", actor=username, severity="WARNING", resource_type="auth",
                     source_ip=ip, details={"locked_until": until.isoformat()}, db=db)
        raise HTTPException(status_code=429, detail="Too many failed attempts. Try again later.",
                            headers={"Retry-After": str(max(1, int((until - datetime.now(timezone.utc)).total_seconds())))})

    user: CurrentUser | None = None
    local_row = None
    # 2.3 break-glass: at the kiosk's own screen a local ADMIN may sign in even when local accounts are off
    breakglass = not cfg.local_enabled and cfg.local_admin_breakglass and is_local_kiosk_client(request)
    if payload.provider in ("auto", "local") and (cfg.local_enabled or breakglass):
        user, local_row = authenticate_local(db, username, payload.password)
    if user is None and payload.provider in ("auto", "ldap") and cfg.ldap.enabled:
        try:
            user = authenticate_ldap(username, payload.password)
        except LdapUnavailable as exc:
            # 2.17: an outage is said, and never counts as a wrong password; except for a name that also exists
            # here, whose local password was just wrong (otherwise an outage would switch the lockout off)
            if local_row is not None:
                throttle.register_failure(db, username, ip)
            record_audit(action="auth.ldap_unavailable", actor=username, severity="ERROR", resource_type="auth",
                         source_ip=ip, details={"why": exc.code, "error": str(exc)[:300]}, db=db)
            raise HTTPException(status_code=424, detail={"code": "LDAP_UNAVAILABLE", "message": LDAP_DOWN[exc.code]})
        if user is not None:
            local_row = None  # 2.17: a local account of the same name is another person; its rules do not apply

    if user is None:
        locked = throttle.register_failure(db, username, ip)
        record_audit(action="auth.login_failed", actor=username, severity="WARNING", resource_type="auth",
                     source_ip=ip, details={"provider_requested": payload.provider, "locked": bool(locked)}, db=db)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password")

    # Live role resolution (unknown roles never get admin)
    rp = db.query(RoleProfile).filter(RoleProfile.name == user.role).first()
    user.is_admin = bool(rp.is_admin) if rp else False
    if rp is None:
        record_audit(action="auth.login_denied_unknown_role", actor=user.username, severity="WARNING",
                     resource_type="auth", source_ip=ip, details={"role": user.role}, db=db)
        raise HTTPException(status_code=403, detail="Your account is not mapped to a valid role")

    if breakglass and local_row is not None:
        if not user.is_admin:
            throttle.register_failure(db, username, ip)
            record_audit(action="auth.login_failed", actor=username, severity="WARNING", resource_type="auth",
                         source_ip=ip, details={"reason": "local accounts are off (break-glass is for admins only)"}, db=db)
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password")
        record_audit(action="auth.breakglass_login", actor=user.username, severity="WARNING", resource_type="auth",
                     source_ip=ip, details={"reason": "local admin at the kiosk screen while local accounts are off"}, db=db)
    # 2.4: until first-run setup is finished only administrators may sign in (the kiosk is not ready for work)
    if not user.is_admin and not get_config_manager().config.setup.completed:
        raise HTTPException(status_code=403, detail={"code": "SETUP_NOT_FINISHED",
                            "message": "This kiosk is still being set up. Try again when the administrator has finished."})

    # I18: operators work at the physical kiosk; only admins may sign in over the network (if allowed).
    if not is_local_kiosk_client(request):
        if not user.is_admin and not users_may_sign_in_remotely(cfg):
            raise HTTPException(status_code=403, detail="Operator sign-in is only allowed at the kiosk terminal")
        if user.is_admin and not ip_in_networks(ip, cfg.admin_allowed_networks):
            raise HTTPException(status_code=403, detail="Admin sign-in is not permitted from this network")

    mfa_ok = False
    recovery_left: int | None = None
    account = local_row if user.provider == "local" else totp.remember_external(db, user)
    if account is not None and account.totp_enabled:
        if not payload.otp:
            raise HTTPException(status_code=401, detail={"code": "TOTP_REQUIRED", "message": "Two-factor code required"})
        if totp.use_recovery_code(account, payload.otp):
            db.commit()
            recovery_left = totp.recovery_left(account)
            record_audit(action="auth.recovery_code_used", actor=username, severity="WARNING", resource_type="auth",
                         source_ip=ip, details={"provider": user.provider, "left": recovery_left}, db=db)
        elif totp.verify(account, payload.otp):
            db.commit()
        else:
            throttle.register_failure(db, username, ip)
            record_audit(action="auth.totp_failed", actor=username, severity="WARNING", resource_type="auth", source_ip=ip, db=db)
            raise HTTPException(status_code=401, detail={"code": "TOTP_INVALID", "message": "Invalid two-factor code"})
        mfa_ok = True

    throttle.register_success(db, username)
    release_left(db, actor="system")  # 2.17: drives the person before opened and never closed
    token, sess = create_session(db, user, request, mfa_verified=mfa_ok)
    set_session_cookies(response, token, sess.csrf_token, request)
    record_audit(action="auth.login_success", actor=user.username, severity="INFO", resource_type="auth",
                 source_ip=ip, details={"provider": user.provider, "role": user.role, "mfa": mfa_ok}, db=db)
    body = _user_payload(user, token, sess.csrf_token)
    if recovery_left is not None:
        body["recovery_codes_left"] = recovery_left
    body["must_change_password"] = bool(local_row.must_change_password) if local_row is not None else False
    return body


@router.post("/logout")
def logout(response: Response, user: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.session_id is not None:
        row = db.get(AuthSession, user.session_id)
        if row is not None and row.revoked_at is None:
            row.revoked_at = datetime.now(timezone.utc)
            row.revoked_reason = "logout"
            db.commit()
    clear_session_cookies(response)
    record_audit(action="auth.logout", actor=user.username, resource_type="auth", db=db)
    release_left(db, actor=user.username)
    return {"ok": True}


@router.get("/me")
def me(user: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)):
    from backend.app.roles import get_effective_role_policy

    role_policy = get_effective_role_policy(user.role, db=db)
    local = db.query(User).filter(User.username == user.username).first() if user.provider == "local" else None
    account = totp.account_for(db, user.provider, user.username)
    return {
        "username": user.username,
        "display_name": user.display_name,
        "email": user.email,
        "role": user.role,
        "is_admin": user.is_admin,
        "provider": user.provider,
        "csrf_token": user.csrf_token,
        "totp_enabled": bool(account and account.totp_enabled),
        "recovery_codes_left": totp.recovery_left(account) if account is not None and account.totp_enabled else None,
        "must_change_password": bool(local.must_change_password) if local else False,
        "idle_timeout_minutes": get_config_manager().config.auth.idle_timeout_minutes,
        "role_policy": role_policy.to_dict(),
    }


@router.post("/password")
def change_own_password(payload: PasswordChange, request: Request, user: CurrentUser = Depends(get_current_user),
                        db: Session = Depends(get_db)):
    if user.provider != "local":
        raise HTTPException(status_code=400, detail="Password is managed by your directory/identity provider")
    if throttle.locked_until(db, user.username, client_ip(request)) is not None:
        raise HTTPException(status_code=429, detail="چند بار رمز فعلی اشتباه وارد شد؛ چند دقیقه صبر کنید.")
    row = db.query(User).filter(User.username == user.username).first()
    if row is None or not verify_password(payload.current_password, row.password_hash):
        throttle.register_failure(db, user.username, client_ip(request))
        raise HTTPException(status_code=403, detail="Current password is incorrect")
    errors = password_policy_errors(payload.new_password, user.username)
    if errors:
        raise HTTPException(status_code=400, detail={"code": "PASSWORD_POLICY", "errors": errors})
    row.password_hash = hash_password(payload.new_password)
    row.password_changed_at = datetime.now(timezone.utc)
    row.must_change_password = False
    db.commit()
    revoke_sessions(db, user.username, "local", reason="password_changed", except_id=user.session_id)
    record_audit(action="auth.password_changed", actor=user.username, resource_type="user", resource_id=user.username, db=db)
    return {"ok": True}


def _own_account(user: CurrentUser, db: Session):
    if user.provider not in ("local", "ldap"):
        raise HTTPException(status_code=400, detail="ورود دومرحله‌ای حساب شما را همان سرور ورود یکپارچه (SSO) تنظیم می‌کند.")
    row = totp.account_for(db, user.provider, user.username)
    if row is None:
        raise HTTPException(status_code=404, detail="User not found")
    return row


def _check_factor(db: Session, user: CurrentUser, row, code: str, ip: str) -> None:
    """A code from the phone or a recovery code, with the same limit on wrong tries as signing in."""
    if throttle.locked_until(db, user.username, ip) is not None:
        raise HTTPException(status_code=429, detail="چند بار کد اشتباه وارد شد؛ چند دقیقه صبر کنید.")
    if totp.verify(row, code) or totp.use_recovery_code(row, code):
        return
    throttle.register_failure(db, user.username, ip)
    raise HTTPException(status_code=400, detail="کد درست نیست. اگر همین حالا از آن استفاده کرده‌اید، منتظر کد بعدی بمانید.")


@router.post("/totp/setup")
def totp_setup(user: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)):
    row = _own_account(user, db)
    if row.totp_enabled:
        raise HTTPException(status_code=409, detail="TOTP already enabled")
    secret = totp.new_secret()
    totp.store_secret(row, secret)
    db.commit()
    uri = totp.provisioning_uri(secret, row.username)
    from backend.app.auth.qr import qr_svg

    # 2.4: a QR code to scan with the phone; the text key stays as a fallback for apps without a camera
    return {"secret": secret, "otpauth_uri": uri, "qr_svg": qr_svg(uri)}


@router.post("/totp/enable")
def totp_enable(payload: TotpVerify, request: Request, user: CurrentUser = Depends(get_current_user),
                db: Session = Depends(get_db)):
    row = _own_account(user, db)
    if not row.totp_secret_enc:
        raise HTTPException(status_code=400, detail="Run TOTP setup first")
    if row.totp_enabled:
        raise HTTPException(status_code=409, detail="TOTP already enabled")
    _check_factor(db, user, row, payload.code, client_ip(request))
    row.totp_enabled = True
    codes = totp.new_recovery_codes(row)
    # 2.4: this session has just proved the second factor, so it counts as two-step verified (otherwise an
    # administrator would have to sign out and in again before require_totp_for_admins lets them continue)
    if user.session_id is not None:
        sess = db.get(AuthSession, user.session_id)
        if sess is not None:
            sess.mfa_verified = True
    db.commit()
    revoke_sessions(db, user.username, user.provider, reason="mfa_enrolled", except_id=user.session_id)
    record_audit(action="auth.totp_enabled", actor=user.username, resource_type="user", resource_id=user.username, db=db)
    return {"ok": True, "recovery_codes": codes}


@router.post("/totp/recovery-codes")
def totp_recovery_codes(payload: TotpVerify, request: Request, user: CurrentUser = Depends(get_current_user),
                        db: Session = Depends(get_db)):
    """2.17: ten new recovery codes; the old ones stop working."""
    row = _own_account(user, db)
    if not row.totp_enabled:
        raise HTTPException(status_code=400, detail="ورود دومرحله‌ای روشن نیست.")
    _check_factor(db, user, row, payload.code, client_ip(request))
    codes = totp.new_recovery_codes(row)
    db.commit()
    record_audit(action="auth.recovery_codes_renewed", actor=user.username, resource_type="user",
                 resource_id=user.username, db=db)
    return {"recovery_codes": codes}


@router.post("/totp/disable")
def totp_disable(payload: TotpVerify, request: Request, user: CurrentUser = Depends(get_current_user),
                 db: Session = Depends(get_db)):
    """2.17: for a new phone: turn it off with a code (or a recovery code), then on again."""
    row = _own_account(user, db)
    if not row.totp_enabled:
        return {"ok": True}
    _check_factor(db, user, row, payload.code, client_ip(request))
    totp.clear(row)
    if user.session_id is not None and (sess := db.get(AuthSession, user.session_id)) is not None:
        sess.mfa_verified = False
    db.commit()
    record_audit(action="auth.totp_disabled", actor=user.username, severity="WARNING", resource_type="user",
                 resource_id=user.username, db=db)
    return {"ok": True}


def _reset_factor(db: Session, admin: CurrentUser, provider: str, row) -> dict:
    if provider == admin.provider and row.username == admin.username:
        raise HTTPException(status_code=400, detail="ورود دومرحله‌ای خودتان را از منوی بالای صفحه، با کد، خاموش کنید.")
    totp.clear(row)
    db.commit()
    revoke_sessions(db, row.username, provider, reason="mfa_reset")
    record_audit(action="admin.totp_reset", actor=admin.username, severity="WARNING", resource_type="user",
                 resource_id=row.username, details={"provider": provider}, db=db)
    return {"ok": True}


@router.post("/users/{user_id}/reset-2fa")
def reset_user_2fa(user_id: int, admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    """2.17: for somebody who lost their phone and has no recovery code left."""
    row = db.get(User, user_id)
    if row is None:
        raise HTTPException(status_code=404, detail="User not found")
    return _reset_factor(db, admin, "local", row)


@router.get("/external-accounts")
def list_external_accounts(_admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    """2.17: people who signed in through LDAP or SSO (their name and password are managed there, not here)."""
    return [{"id": a.id, "provider": a.provider, "username": a.username, "display_name": a.display_name,
             "email": a.email, "role": a.role, "last_login_at": a.last_login_at, "totp_enabled": a.totp_enabled,
             "recovery_codes_left": totp.recovery_left(a)}
            for a in db.query(ExternalAccount).order_by(ExternalAccount.username.asc()).all()]


@router.post("/external-accounts/{account_id}/reset-2fa")
def reset_external_2fa(account_id: int, admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    row = db.get(ExternalAccount, account_id)
    if row is None:
        raise HTTPException(status_code=404, detail="User not found")
    return _reset_factor(db, admin, row.provider, row)


@router.get("/sessions")
def list_sessions(_admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    now = datetime.now(timezone.utc)
    rows = (
        db.query(AuthSession)
        .filter(AuthSession.revoked_at.is_(None))
        .order_by(AuthSession.last_seen_at.desc())
        .limit(500)
        .all()
    )
    out = []
    for r in rows:
        exp = r.expires_at if r.expires_at.tzinfo else r.expires_at.replace(tzinfo=timezone.utc)
        if exp <= now:
            continue
        out.append({"id": r.id, "username": r.username, "provider": r.provider, "role": r.role,
                    "client_ip": r.client_ip, "user_agent": r.user_agent, "created_at": r.created_at,
                    "last_seen_at": r.last_seen_at, "expires_at": r.expires_at, "mfa_verified": r.mfa_verified})
    return out


@router.delete("/sessions/{session_id}")
def revoke_session(session_id: int, admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    row = db.get(AuthSession, session_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Session not found")
    row.revoked_at = datetime.now(timezone.utc)
    row.revoked_reason = f"admin:{admin.username}"[:64]
    db.commit()
    record_audit(action="admin.session_revoked", actor=admin.username, resource_type="auth_session",
                 resource_id=str(session_id), details={"username": row.username}, db=db)
    return {"ok": True}


SSO_COOKIE = "kiosk_mav_sso"
SSO_UI_COOKIE = "kiosk_mav_sso_ui"
SSO_UI_FLAGS = ("kiosk", "osk", "sso")  # what the display session puts in the kiosk screen's address


def _back_to_app(ui: str, error: str = "") -> RedirectResponse:
    """The start page, with the kiosk screen's own address flags kept (``?kiosk=1&osk=1``: without them the kiosk
    would come back without its on-screen keyboard)."""
    query = [f"{k}=1" for k in SSO_UI_FLAGS if k in ui.split(".")] + ([f"sso_error={error}"] if error else [])
    resp = RedirectResponse(url="/" + (f"?{'&'.join(query)}" if query else ""), status_code=303)
    resp.delete_cookie(SSO_COOKIE, path="/api/auth/oidc")
    resp.delete_cookie(SSO_UI_COOKIE, path="/api/auth/oidc")
    return resp


def _sso_error(code: str, ui: str = "") -> RedirectResponse:
    """2.17: back to the sign-in page, which says in the person's language what went wrong (it was raw JSON)."""
    return _back_to_app(ui, code)


@router.get("/oidc/kiosk-wait")
def oidc_kiosk_wait(request: Request):
    """For the kiosk's display session: somebody left the kiosk on the SSO server's page, start the browser again."""
    if not is_local_kiosk_client(request):
        raise HTTPException(status_code=404, detail="Not found")
    return {"overdue": kiosk_sso.overdue()}


@router.get("/oidc/start")
def oidc_start(request: Request, ui: str = ""):
    cfg = get_config_manager().config.auth.oidc
    ui = ".".join(k for k in SSO_UI_FLAGS if k in ui.split("."))
    if not cfg.enabled:
        return _sso_error("off", ui)
    # 2.17: at the kiosk's own screen the browser is on the loopback address, so it must come back there (the public
    # address is not on its allow-list), and the SSO server must ask for the password again: the screen is shared
    own_screen = "kiosk" in ui.split(".") and is_local_kiosk_client(request)
    here = str(request.url_for("oidc_callback"))
    redirect_uri = here if own_screen else cfg.redirect_uri or here
    browser = secrets.token_urlsafe(24)
    try:
        url = build_authorization_url(redirect_uri, browser=browser, ask_again=own_screen)
    except Exception as exc:
        record_audit(action="auth.oidc_failed", actor="anonymous", severity="ERROR", resource_type="auth",
                     source_ip=client_ip(request), details={"step": "start", "error": str(exc)[:500]})
        return _sso_error("unreachable", ui)
    if own_screen:
        kiosk_sso.left()
    resp = RedirectResponse(url=url)
    secure = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
    # Lax, not Strict: the browser comes back from the SSO server's address
    resp.set_cookie(SSO_COOKIE, browser, max_age=600, httponly=True, secure=secure, samesite="lax",
                    path="/api/auth/oidc")
    resp.set_cookie(SSO_UI_COOKIE, ui, max_age=600, httponly=True, secure=secure, samesite="lax", path="/api/auth/oidc")
    return resp


@router.get("/oidc/callback", name="oidc_callback")
def oidc_callback(request: Request, code: str = "", state: str = "", error: str = "", db: Session = Depends(get_db)):
    ip = client_ip(request)
    ui = request.cookies.get(SSO_UI_COOKIE, "")
    if is_local_kiosk_client(request):
        kiosk_sso.came_back()
    if error or not code or not state:
        record_audit(action="auth.oidc_failed", actor="anonymous", severity="WARNING", resource_type="auth",
                     source_ip=ip, details={"step": "provider", "error": error[:200]}, db=db)
        return _sso_error("cancelled" if error in ("access_denied", "login_required") else "failed", ui)
    try:
        user = complete_oidc_callback(code=code, state=state, browser=request.cookies.get(SSO_COOKIE, ""))
    except Exception as exc:
        record_audit(action="auth.oidc_failed", actor="anonymous", severity="WARNING", resource_type="auth",
                     source_ip=ip, details={"step": "token", "error": str(exc)[:500]}, db=db)
        return _sso_error("failed", ui)
    rp = db.query(RoleProfile).filter(RoleProfile.name == user.role).first()
    if rp is None:
        record_audit(action="auth.login_denied_unknown_role", actor=user.username, severity="WARNING",
                     resource_type="auth", source_ip=ip, details={"role": user.role, "provider": "oidc"}, db=db)
        return _sso_error("role", ui)
    user.is_admin = bool(rp.is_admin)
    if not user.is_admin and not get_config_manager().config.setup.completed:
        return _sso_error("setup", ui)
    cfg = get_config_manager().config.auth
    if not is_local_kiosk_client(request):
        if not user.is_admin and not users_may_sign_in_remotely(cfg):
            return _sso_error("kiosk_only", ui)
        if user.is_admin and not ip_in_networks(ip, cfg.admin_allowed_networks):
            return _sso_error("network", ui)
    totp.remember_external(db, user)
    release_left(db)
    token, sess = create_session(db, user, request, mfa_verified=user.mfa_verified)
    record_audit(action="auth.login_success", actor=user.username, resource_type="auth", source_ip=ip,
                 details={"provider": "oidc", "role": user.role, "mfa": user.mfa_verified}, db=db)
    resp = _back_to_app(ui)
    set_session_cookies(resp, token, sess.csrf_token, request)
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
            "totp_enabled": u.totp_enabled,
            "recovery_codes_left": totp.recovery_left(u),
            "must_change_password": u.must_change_password,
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
    if not db.query(RoleProfile).filter(RoleProfile.name == payload.role).first():
        raise HTTPException(status_code=400, detail=f"Unknown role '{payload.role}'")
    errors = password_policy_errors(payload.password, payload.username.strip())
    if errors:
        raise HTTPException(status_code=400, detail={"code": "PASSWORD_POLICY", "errors": errors})
    u = ensure_local_user(
        db=db,
        username=payload.username.strip(),
        password=payload.password,
        role=payload.role,
        display_name=payload.display_name,
        email=payload.email,
    )
    if payload.must_change_password:
        u.must_change_password = True
        db.commit()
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
    u = db.query(User).filter(User.id == user_id).first()
    if not u:
        raise HTTPException(status_code=404, detail="User not found")
    revoke = False
    if payload.password:
        errors = password_policy_errors(payload.password, u.username)
        if errors:
            raise HTTPException(status_code=400, detail={"code": "PASSWORD_POLICY", "errors": errors})
        u.password_hash = hash_password(payload.password)
        u.password_changed_at = datetime.now(timezone.utc)
        u.must_change_password = True
        u.failed_logins = 0
        revoke = True
    if payload.display_name is not None:
        u.display_name = payload.display_name
    if payload.email is not None:
        u.email = payload.email
    if payload.role is not None:
        if u.username == admin.username and payload.role != u.role:
            raise HTTPException(status_code=400, detail="Cannot change your own role")
        if not db.query(RoleProfile).filter(RoleProfile.name == payload.role).first():
            raise HTTPException(status_code=400, detail=f"Unknown role '{payload.role}'")
        if payload.role != u.role:
            revoke = True
        u.role = payload.role
    if payload.is_active is not None:
        if u.username == admin.username and not payload.is_active:
            raise HTTPException(status_code=400, detail="Cannot deactivate yourself")
        if not payload.is_active:
            revoke = True
        u.is_active = payload.is_active
    db.commit()
    if revoke:
        revoke_sessions(db, u.username, "local", reason="account_changed")
    record_audit(
        action="admin.user_updated",
        actor=admin.username,
        resource_type="user",
        resource_id=u.username,
        details={"role": u.role, "is_active": u.is_active},
        db=db,
    )
    return {"ok": True}


def _last_local_admin(db: Session, u: User) -> bool:
    """Is this the only local account that can still open the administrator pages?"""
    from backend.app.db import RoleProfile

    roles = [r.name for r in db.query(RoleProfile).filter(RoleProfile.is_admin.is_(True)).all()]
    others = db.query(User).filter(User.role.in_(roles), User.is_active.is_(True), User.id != u.id).count()
    return u.role in roles and others == 0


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
    if u.is_active and _last_local_admin(db, u):
        raise HTTPException(status_code=400, detail="Cannot delete the last active admin user")
    uname = u.username
    db.delete(u)
    db.commit()
    revoke_sessions(db, uname, "local", reason="account_deleted")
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
        "idle_timeout_minutes": auth.idle_timeout_minutes,
        "local_admin_breakglass": auth.local_admin_breakglass,
        "require_totp_for_admins": auth.require_totp_for_admins,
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
    if payload.require_totp_for_admins and not cm.config.auth.require_totp_for_admins and not admin.mfa_verified:
        # turning it on from a session without the second factor would lock this administrator out at once
        raise HTTPException(status_code=400, detail={"code": "TOTP_FIRST", "message":
                            "Turn on your own two-step sign-in (menu under your name) and sign in again first"})
    for ref, value in ((payload.ldap.bind_password_secret, payload.ldap_bind_password),
                       (payload.oidc.client_secret_ref, payload.oidc_client_secret)):
        if value:
            cm.set_secret(ref, value)
        elif value == "":  # 2.17: an empty one deletes the stored password, none keeps it
            cm.delete_secret(ref)
    try:
        cm.update_section(
            "auth",
        {
            "local_enabled": payload.local_enabled,
            "session_ttl_minutes": payload.session_ttl_minutes,
            "idle_timeout_minutes": payload.idle_timeout_minutes,
            "ldap": payload.ldap.model_dump(),
            "oidc": payload.oidc.model_dump(),
            **({"local_admin_breakglass": payload.local_admin_breakglass}
               if payload.local_admin_breakglass is not None else {}),
            **({} if payload.require_totp_for_admins is None else {"require_totp_for_admins": payload.require_totp_for_admins}),
        },
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    record_audit(
        action="admin.auth_config_updated",
        actor=admin.username,
        resource_type="auth_config",
        details={
            "local_enabled": payload.local_enabled,
            "ldap_enabled": payload.ldap.enabled,
            "oidc_enabled": payload.oidc.enabled,
            "local_admin_breakglass": get_config_manager().config.auth.local_admin_breakglass,
            "require_totp_for_admins": cm.config.auth.require_totp_for_admins,
        },
    )
    return {"ok": True}


@router.post("/test-ldap")
def api_test_ldap(payload: LdapTestRequest, _admin: CurrentUser = Depends(require_admin)):
    return test_ldap_connection(cfg=payload.ldap, bind_password=payload.bind_password)


@router.post("/test-oidc")
def api_test_oidc(payload: OidcTestRequest, _admin: CurrentUser = Depends(require_admin)):
    return test_oidc_discovery(cfg=payload.oidc)
