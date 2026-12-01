"""Brute-force protection (I2): per-username and per-source-IP lockout, provider independent."""

from __future__ import annotations

from typing import overload

from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from backend.app.config import get_config_manager
from backend.app.db import LoginThrottle

IP_MULTIPLIER = 5  # an IP may fail for several users before it is locked out itself


@overload
def _aware(dt: datetime) -> datetime: ...
@overload
def _aware(dt: None) -> None: ...
def _aware(dt: datetime | None) -> datetime | None:
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def _keys(username: str, ip: str) -> list[tuple[str, int]]:
    cfg = get_config_manager().config.auth
    keys = [(f"user:{username.strip().lower()[:150]}", cfg.max_failed_logins)]
    if ip:
        keys.append((f"ip:{ip[:64]}", cfg.max_failed_logins * IP_MULTIPLIER))
    return keys


def locked_until(db: Session, username: str, ip: str) -> datetime | None:
    now = datetime.now(timezone.utc)
    latest: datetime | None = None
    for key, _limit in _keys(username, ip):
        row = db.get(LoginThrottle, key)
        until = _aware(row.locked_until) if row else None
        if until and until > now and (latest is None or until > latest):
            latest = until
    return latest


def register_failure(db: Session, username: str, ip: str) -> datetime | None:
    cfg = get_config_manager().config.auth
    now = datetime.now(timezone.utc)
    window = timedelta(minutes=cfg.lockout_minutes)
    locked: datetime | None = None
    for key, limit in _keys(username, ip):
        row = db.get(LoginThrottle, key)
        if row is None:
            row = LoginThrottle(key=key, failures=0, window_started_at=now)
            db.add(row)
        if _aware(row.window_started_at) + window < now:
            row.failures = 0
            row.window_started_at = now
        row.failures += 1
        if row.failures >= limit:
            row.locked_until = now + window
            locked = row.locked_until
    db.commit()
    return locked


def register_success(db: Session, username: str) -> None:
    row = db.get(LoginThrottle, f"user:{username.strip().lower()[:150]}")
    if row is not None:
        db.delete(row)
        db.commit()
