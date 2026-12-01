"""Local database authentication and break-glass admin management."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy.orm import Session

from backend.app.auth.security import (
    CurrentUser,
    burn_password_check,
    hash_password,
    password_needs_rehash,
    verify_password,
)
from backend.app.db import RoleProfile, User


def authenticate_local(db: Session, username: str, password: str) -> tuple[CurrentUser | None, User | None]:
    user = db.query(User).filter(User.username == username, User.is_active.is_(True)).first()
    if not user:
        burn_password_check(password)
        return None, None
    if not verify_password(password, user.password_hash):
        user.failed_logins = (user.failed_logins or 0) + 1
        db.commit()
        return None, user
    if password_needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
    user.failed_logins = 0
    user.last_login_at = datetime.now(timezone.utc)
    db.commit()
    rp = db.query(RoleProfile).filter(RoleProfile.name == user.role).first()
    is_admin = bool(rp.is_admin) if rp else (user.role == "admin")
    return (
        CurrentUser(
            username=user.username,
            display_name=user.display_name or user.username,
            email=user.email or "",
            role=user.role,
            provider="local",
            is_admin=is_admin,
        ),
        user,
    )


def ensure_local_user(
    db: Session,
    username: str,
    password: str,
    role: str = "admin",
    display_name: str = "",
    email: str = "",
) -> User:
    now = datetime.now(timezone.utc)
    existing = db.query(User).filter(User.username == username).first()
    if existing:
        existing.password_hash = hash_password(password)
        existing.password_changed_at = now
        existing.role = role
        if display_name:
            existing.display_name = display_name
        if email:
            existing.email = email
        existing.is_active = True
        db.commit()
        db.refresh(existing)
        return existing
    user = User(
        username=username,
        display_name=display_name or username,
        email=email,
        password_hash=hash_password(password),
        password_changed_at=now,
        role=role,
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user
