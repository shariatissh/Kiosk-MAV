"""Password hashing (Argon2id with scrypt fallback) and JWT session handling."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, HTTPException, Request, status

from backend.app.config import get_config_manager

try:
    from argon2 import PasswordHasher
    from argon2.exceptions import VerifyMismatchError

    _argon2 = PasswordHasher()
    HAS_ARGON2 = True
except Exception:
    _argon2 = None
    HAS_ARGON2 = False


def hash_password(password: str) -> str:
    if HAS_ARGON2 and _argon2 is not None:
        return _argon2.hash(password)
    salt = os.urandom(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1)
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
            actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1)
            return hmac.compare_digest(actual, expected)
        except Exception:
            return False
    return False


@dataclass
class CurrentUser:
    username: str
    display_name: str
    email: str
    role: str  # RoleProfile.name (e.g. "admin" | "user" | "photographer" | ...)
    provider: str  # "local" | "ldap" | "oidc"
    is_admin: bool = False


def create_access_token(user: CurrentUser) -> str:
    cm = get_config_manager()
    ttl = cm.config.auth.session_ttl_minutes
    secret = cm.get_secret("jwt_secret")
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user.username,
        "name": user.display_name or user.username,
        "email": user.email,
        "role": user.role,
        "is_admin": bool(user.is_admin or user.role == "admin"),
        "provider": user.provider,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=ttl)).timestamp()),
    }
    return jwt.encode(payload, secret, algorithm="HS256")


def decode_access_token(token: str) -> CurrentUser:
    secret = get_config_manager().get_secret("jwt_secret")
    try:
        payload = jwt.decode(token, secret, algorithms=["HS256"])
        role = payload.get("role", "user")
        return CurrentUser(
            username=payload["sub"],
            display_name=payload.get("name", payload["sub"]),
            email=payload.get("email", ""),
            role=role,
            provider=payload.get("provider", "local"),
            is_admin=bool(payload.get("is_admin", role == "admin")),
        )
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired")
    except Exception:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid authentication token")


def extract_token_from_request(request: Request) -> str | None:
    auth_header = request.headers.get("Authorization", "")
    if auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip()
    cookie_token = request.cookies.get("kiosk_mav_token")
    if cookie_token:
        return cookie_token
    query_token = request.query_params.get("token")
    if query_token:
        return query_token
    return None


def get_current_user(request: Request) -> CurrentUser:
    token = extract_token_from_request(request)
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    return decode_access_token(token)


def require_admin(user: CurrentUser = Depends(get_current_user)) -> CurrentUser:
    if not (user.is_admin or user.role == "admin"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin privileges required")
    return user
