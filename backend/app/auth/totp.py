"""Optional TOTP second factor (I2) for local accounts (RFC 6238, 30 s, 6 digits)."""

from __future__ import annotations

import pyotp

from backend.app.config import get_config_manager
from backend.app.db import User


def new_secret() -> str:
    return pyotp.random_base32()


def provisioning_uri(secret: str, username: str) -> str:
    issuer = get_config_manager().config.ui.site_name or "Kiosk-MAV"
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=issuer)


def store_secret(user: User, secret: str) -> None:
    user.totp_secret_enc = get_config_manager().encrypt_value(secret.encode("ascii"))


def load_secret(user: User) -> str:
    if not user.totp_secret_enc:
        return ""
    return get_config_manager().decrypt_value(user.totp_secret_enc).decode("ascii")


def verify(user: User, code: str) -> bool:
    secret = load_secret(user)
    if not secret or not code or not code.strip().isdigit():
        return False
    return pyotp.TOTP(secret).verify(code.strip(), valid_window=1)
