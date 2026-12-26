"""Optional TOTP second factor (I2) (RFC 6238, 30 s, 6 digits) with recovery codes.

2.17: also for people who sign in through LDAP (their factor lives in ``external_accounts``); a code works only once;
ten one-time recovery codes are given when the factor is turned on, for the day the phone is lost. An ``account`` here
is a ``User`` or an ``ExternalAccount``: both have the same four columns.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from datetime import datetime, timezone
from typing import Any

import pyotp
from sqlalchemy.orm import Session

from backend.app.config import get_config_manager
from backend.app.db import ExternalAccount, User

RECOVERY_CODES = 10
_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O, 1/I


def account_for(db: Session, provider: str, username: str) -> Any | None:
    if provider == "local":
        return db.query(User).filter(User.username == username).first()
    return db.query(ExternalAccount).filter(ExternalAccount.provider == provider,
                                            ExternalAccount.username == username).first()


def remember_external(db: Session, user: Any) -> ExternalAccount:
    """The row of a person the directory or the SSO server has just vouched for."""
    row = account_for(db, user.provider, user.username)
    now = datetime.now(timezone.utc)
    if row is None:
        row = ExternalAccount(provider=user.provider, username=user.username, first_seen_at=now)
        db.add(row)
    row.display_name, row.email, row.role, row.last_login_at = user.display_name, user.email, user.role, now
    db.commit()
    return row


def new_secret() -> str:
    return pyotp.random_base32()


def provisioning_uri(secret: str, username: str) -> str:
    issuer = get_config_manager().config.ui.site_name or "Kiosk-MAV"
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=issuer)


def store_secret(account: Any, secret: str) -> None:
    account.totp_secret_enc = get_config_manager().encrypt_value(secret.encode("ascii"))
    account.totp_last_step = 0


def load_secret(account: Any) -> str:
    if not account.totp_secret_enc:
        return ""
    return get_config_manager().decrypt_value(account.totp_secret_enc).decode("ascii")


def verify(account: Any, code: str) -> bool:
    """Checks a 6-digit code (the one before and after count too, for clocks that differ). The caller commits: the
    accepted time step is remembered on the row, so the same code never works a second time."""
    secret = load_secret(account)
    code = (code or "").strip()
    if not secret or not code.isdigit():
        return False
    totp, now = pyotp.TOTP(secret), int(time.time()) // 30
    for step in (now, now - 1, now + 1):
        if hmac.compare_digest(totp.at(step * 30), code):
            if step <= (account.totp_last_step or 0):
                return False
            account.totp_last_step = step
            return True
    return False


# ------------------------------------------------------------------------------------------------ recovery codes
def _norm(code: str) -> str:
    return "".join(c for c in (code or "").upper() if c.isalnum())


def _digest(code: str) -> str:
    return hashlib.sha256(b"kmav-recovery|" + _norm(code).encode("utf-8")).hexdigest()


def _hashes(account: Any) -> list[str]:
    if not account.recovery_codes_enc:
        return []
    return list(json.loads(get_config_manager().decrypt_value(account.recovery_codes_enc)))


def _store(account: Any, hashes: list[str]) -> None:
    account.recovery_codes_enc = get_config_manager().encrypt_value(json.dumps(hashes).encode("ascii"))


def new_recovery_codes(account: Any) -> list[str]:
    """Ten fresh codes (shown once; the old ones stop working). Only their hashes are kept, encrypted."""
    codes = ["-".join("".join(secrets.choice(_ALPHABET) for _ in range(5)) for _ in range(2))
             for _ in range(RECOVERY_CODES)]
    _store(account, [_digest(c) for c in codes])
    return codes


def recovery_left(account: Any) -> int:
    return len(_hashes(account))


def use_recovery_code(account: Any, code: str) -> bool:
    if len(_norm(code)) != 10:
        return False
    want, hashes = _digest(code), _hashes(account)
    left = [h for h in hashes if not hmac.compare_digest(h, want)]
    if len(left) == len(hashes):
        return False
    _store(account, left)
    return True


def clear(account: Any) -> None:
    """Turns the second factor off (the person, an administrator, or root with ``kiosk-mav-ctl reset-2fa``)."""
    account.totp_secret_enc, account.totp_enabled = "", False
    account.recovery_codes_enc, account.totp_last_step = "", 0
