"""Password hashing, password policy, server-side sessions, CSRF and network policy (v2).

v1 issued 8-hour HS256 JWTs that could not be revoked, accepted them from a ``?token=`` query parameter
(leaks into logs/history) and the SPA kept them in localStorage. v2 (I1/I2/I18):

* sessions live in the database; the browser gets an opaque random token in an HttpOnly, Secure,
  SameSite=Strict cookie. Only its SHA-256 is stored server-side;
* absolute lifetime (``session_ttl_minutes``) AND idle timeout (``idle_timeout_minutes``);
* logout, password change, deactivation and admin action revoke sessions immediately;
* double-submit CSRF token required for state-changing requests that authenticate with the cookie;
* ``Authorization: Bearer <token>`` is still accepted for API automation (not sent by browsers
  automatically, so CSRF does not apply);
* admin endpoints are only reachable from ``admin_allowed_networks``; optional mandatory TOTP for admins.
"""

from __future__ import annotations

from typing import overload

import base64
import hashlib
import hmac
import ipaddress
import os
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from backend.app.config import get_config_manager, is_dev_mode
from backend.app.db import AuthSession, get_db

try:
    from argon2 import PasswordHasher
    from argon2.exceptions import VerifyMismatchError

    _argon2 = PasswordHasher()
    HAS_ARGON2 = True
except Exception:  # pragma: no cover
    _argon2 = None  # type: ignore[assignment]
    HAS_ARGON2 = False

SESSION_COOKIE = "kiosk_mav_session"
CSRF_COOKIE = "kiosk_mav_csrf"
CSRF_HEADER = "X-CSRF-Token"
PASSWORD_CHANGE_PATHS = frozenset({"/api/auth/me", "/api/auth/password", "/api/auth/logout"})
UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_LAST_SEEN_WRITE_INTERVAL = timedelta(seconds=30)


# ------------------------------------------------------------------------------------------ passwords
def hash_password(password: str) -> str:
    if HAS_ARGON2 and _argon2 is not None:
        return _argon2.hash(password)
    salt = os.urandom(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**15, r=8, p=1, maxmem=64 * 1024 * 1024)
    return "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(dk).decode()


def verify_password(password: str, stored_hash: str) -> bool:
    if stored_hash.startswith("$argon2"):
        if not HAS_ARGON2 or _argon2 is None:
            return False
        try:
            return _argon2.verify(stored_hash, password)
        except VerifyMismatchError:
            return False
        except Exception:
            return False
    if stored_hash.startswith("scrypt$"):
        try:
            _, salt_b64, dk_b64 = stored_hash.split("$", 2)
            salt = base64.b64decode(salt_b64)
            expected = base64.b64decode(dk_b64)
            for n in (2**15, 2**14):  # v1 used n=2**14
                actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=8, p=1, maxmem=64 * 1024 * 1024)
                if hmac.compare_digest(actual, expected):
                    return True
            return False
        except Exception:
            return False
    return False


def password_needs_rehash(stored_hash: str) -> bool:
    if not stored_hash.startswith("$argon2") or _argon2 is None:
        return True
    try:
        return _argon2.check_needs_rehash(stored_hash)
    except Exception:
        return True


# Dummy hash so that unknown usernames cost the same time as known ones (no user enumeration by timing).
_DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


def burn_password_check(password: str) -> None:
    verify_password(password, _DUMMY_HASH)


_COMMON_PASSWORDS = {
    "password", "password1", "password123", "123456789012", "qwertyuiop", "administrator", "kioskmav",
    "letmein123", "welcome123", "p@ssw0rd", "p@ssword123", "changeme123", "admin123456", "iloveyou123",
}


def password_policy_errors(password: str, username: str = "") -> list[str]:
    cfg = get_config_manager().config.auth
    errors: list[str] = []
    if len(password) < cfg.password_min_length:
        errors.append(f"رمز باید دست‌کم {cfg.password_min_length} حرف باشد")
    classes = sum(
        bool(re.search(p, password)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]")
    )
    if classes < 3:
        errors.append("رمز باید دست‌کم سه نوع از این‌ها را داشته باشد: حرف کوچک، حرف بزرگ، عدد و نماد")
    lowered = password.lower()
    if username and len(username) >= 4 and username.lower() in lowered:
        errors.append("نام کاربری نباید داخل رمز باشد")
    if lowered in _COMMON_PASSWORDS:
        errors.append("این رمز خیلی رایج است و راحت حدس زده می‌شود؛ رمز دیگری انتخاب کنید")
    return errors


# ------------------------------------------------------------------------------------------ identity
@dataclass
class CurrentUser:
    username: str
    display_name: str
    email: str
    role: str
    provider: str  # local | ldap | oidc
    is_admin: bool = False
    session_id: int | None = None
    csrf_token: str = ""
    mfa_verified: bool = False
    via_cookie: bool = False

    @property
    def identity(self) -> str:
        """2.17: who this really is; the name alone is not enough, two sign-in methods may have the same one."""
        return self.username if self.provider == "local" else f"{self.provider}:{self.username}"


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


def ip_in_networks(ip: str, networks: list[str]) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for net in networks:
        try:
            if addr in ipaddress.ip_network(net, strict=False):
                return True
        except ValueError:
            continue
    return False


def is_local_kiosk_client(request: Request) -> bool:
    ip = client_ip(request)
    if is_dev_mode() and ip in ("testclient", ""):
        return True
    return ip_in_networks(ip, ["127.0.0.0/8", "::1/128"])


def create_session(db: Session, user: CurrentUser, request: Request, mfa_verified: bool = False) -> tuple[str, AuthSession]:
    cfg = get_config_manager().config.auth
    token = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    row = AuthSession(
        token_hash=_hash_token(token),
        username=user.username,
        provider=user.provider,
        display_name=user.display_name,
        email=user.email,
        role=user.role,
        is_admin=bool(user.is_admin),
        csrf_token=secrets.token_urlsafe(24),
        client_ip=client_ip(request)[:64],
        user_agent=(request.headers.get("user-agent") or "")[:255],
        mfa_verified=mfa_verified,
        created_at=now,
        last_seen_at=now,
        expires_at=now + timedelta(minutes=cfg.session_ttl_minutes),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return token, row


def revoke_sessions(db: Session, username: str, provider: str | None = None, reason: str = "revoked", except_id: int | None = None) -> int:
    q = db.query(AuthSession).filter(AuthSession.username == username, AuthSession.revoked_at.is_(None))
    if provider:
        q = q.filter(AuthSession.provider == provider)
    if except_id is not None:
        q = q.filter(AuthSession.id != except_id)
    now = datetime.now(timezone.utc)
    count = 0
    for row in q.all():
        row.revoked_at = now
        row.revoked_reason = reason[:64]
        count += 1
    db.commit()
    return count


@overload
def _aware(dt: datetime) -> datetime: ...
@overload
def _aware(dt: None) -> None: ...
def _aware(dt: datetime | None) -> datetime | None:
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def extract_token(request: Request) -> tuple[str | None, bool]:
    """Returns (token, via_cookie). The v1 ``?token=`` query parameter is no longer accepted."""
    auth_header = request.headers.get("Authorization", "")
    if auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip(), False
    cookie_token = request.cookies.get(SESSION_COOKIE)
    if cookie_token:
        return cookie_token, True
    return None, False


def resolve_session(db: Session, token: str) -> AuthSession | None:
    row = db.query(AuthSession).filter(AuthSession.token_hash == _hash_token(token)).first()
    if row is None or row.revoked_at is not None:
        return None
    cfg = get_config_manager().config.auth
    now = datetime.now(timezone.utc)
    if _aware(row.expires_at) <= now:
        return None
    if _aware(row.last_seen_at) + timedelta(minutes=cfg.idle_timeout_minutes) <= now:
        row.revoked_at = now
        row.revoked_reason = "idle_timeout"
        db.commit()
        return None
    if now - _aware(row.last_seen_at) >= _LAST_SEEN_WRITE_INTERVAL:
        row.last_seen_at = now
        db.commit()
    return row


def get_current_user(request: Request, db: Session = Depends(get_db)) -> CurrentUser:
    token, via_cookie = extract_token(request)
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    row = resolve_session(db, token)
    if row is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired or revoked")
    if via_cookie and request.method in UNSAFE_METHODS:
        sent = request.headers.get(CSRF_HEADER, "")
        if not sent or not hmac.compare_digest(sent, row.csrf_token):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="CSRF token missing or invalid")
    if row.provider == "local" and request.url.path not in PASSWORD_CHANGE_PATHS:
        # 2.17: a temporary password opens nothing but the page that replaces it (it was only a window in the browser)
        from backend.app.db import User

        must = db.query(User.must_change_password).filter(User.username == row.username).first()
        if must is not None and must[0]:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail={
                "code": "PASSWORD_CHANGE_REQUIRED", "message": "اول رمز موقت خود را عوض کنید."})
    # Admin rights are evaluated live from the role profile, so demoting a role takes effect immediately.
    from backend.app.db import RoleProfile

    rp = db.query(RoleProfile).filter(RoleProfile.name == row.role).first()
    return CurrentUser(
        username=row.username,
        display_name=row.display_name or row.username,
        email=row.email,
        role=row.role,
        provider=row.provider,
        is_admin=bool(rp.is_admin) if rp else False,
        session_id=row.id,
        csrf_token=row.csrf_token,
        mfa_verified=bool(row.mfa_verified),
        via_cookie=via_cookie,
    )


def require_admin(request: Request, user: CurrentUser = Depends(get_current_user)) -> CurrentUser:
    user = require_admin_identity(request, user)
    # 2.5: a device in lockdown (managed by a central console) opens its admin panel only on its own screen
    # (normal) or not at all (strict), except for the group's exception users or after an emergency code
    from backend.app.central.agent import admin_lockdown_denial

    denial = admin_lockdown_denial(user.username, is_local_kiosk_client(request))
    if denial:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=denial)
    return user


def require_admin_identity(request: Request, user: CurrentUser = Depends(get_current_user)) -> CurrentUser:
    """An administrator (network, two-step and setup rules checked) without the 2.5 lockdown check: only for the
    device's own "central console" status and emergency-code endpoints."""
    if not user.is_admin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin privileges required")
    cfg = get_config_manager().config.auth
    ip = client_ip(request)
    if not (is_local_kiosk_client(request) or ip_in_networks(ip, cfg.admin_allowed_networks)):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin access is not permitted from this network")
    if cfg.require_totp_for_admins and not user.mfa_verified:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin access requires two-factor authentication")
    # 2.4: during first-run setup a local administrator must turn on two-step sign-in before any other step
    if not user.mfa_verified and user.provider == "local" and not get_config_manager().config.setup.completed:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail={
            "code": "SETUP_TOTP_FIRST", "message": "Turn on two-step sign-in first (first-run setup)"})
    return user


def set_session_cookies(response, token: str, csrf_token: str, request: Request) -> None:
    ttl = get_config_manager().config.auth.session_ttl_minutes * 60
    # The local kiosk display talks plain HTTP to 127.0.0.1, every other client comes through TLS nginx.
    secure = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
    response.set_cookie(SESSION_COOKIE, token, max_age=ttl, httponly=True, secure=secure, samesite="strict", path="/")
    # Readable by the SPA (double-submit pattern); worthless without the HttpOnly session cookie.
    response.set_cookie(CSRF_COOKIE, csrf_token, max_age=ttl, httponly=False, secure=secure, samesite="strict", path="/")


def clear_session_cookies(response) -> None:
    response.delete_cookie(SESSION_COOKIE, path="/")
    response.delete_cookie(CSRF_COOKIE, path="/")
