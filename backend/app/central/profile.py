"""2.5: the settings a central console may manage on its devices (a "settings profile" per device group).

The list is an allow-list: a key that is not here can never be set from the centre, whatever a signed state
says. Identity wiring (LDAP/SSO), the local break-glass login, remote network changes, the antivirus
engines' own connection details, roles and destinations stay local decisions on purpose.

Each field carries its own Persian and English label and hint, so the console's form and the kiosk's
"managed by the central console" marks need no second list in the front end.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

POLICY_ACTIONS = [
    ("strict_abort_rollback", "کل انتقال متوقف شود (همه فایل‌ها برگردانده می‌شوند)", "Stop the whole transfer and roll back"),
    ("per_file_quarantine", "فقط همان فایل قرنطینه شود", "Quarantine only that file"),
]

FIELDS: list[dict[str, Any]] = [
    # ------------------------------------------------------------------ scan policy
    {"section": "policy", "key": "malware_action", "type": "choice", "choices": POLICY_ACTIONS,
     "fa": "وقتی بدافزار پیدا شد", "en": "When a file is infected"},
    {"section": "policy", "key": "spoof_action", "type": "choice", "choices": POLICY_ACTIONS,
     "fa": "وقتی فایل جعلی پیدا شد (پسوندش با محتوایش جور نیست)", "en": "When a file is disguised (false extension)"},
    {"section": "policy", "key": "unsupported_action", "type": "choice", "choices": [
        ("block_preflight", "پیش از اسکن کنار گذاشته شوند", "Stop before the transfer starts"),
        ("skip_and_log", "بدون پیام کنار گذاشته شوند (فقط در گزارش ثبت شود)", "Skip the file and log it"),
        ("strict_abort_rollback", "کل انتقال متوقف شود", "Stop the whole transfer")],
     "fa": "فایل‌هایی که نقش کاربر اجازه نمی‌دهد", "en": "When a format is not allowed"},
    {"section": "policy", "key": "min_required_engines", "type": "int", "min": 1, "max": 10,
     "fa": "کمترین تعداد آنتی‌ویروس آماده", "en": "Minimum healthy engines"},
    {"section": "policy", "key": "min_clean_verdicts_per_file", "type": "int", "min": 1, "max": 10,
     "fa": "چند آنتی‌ویروس باید فایل را سالم بدانند", "en": "Minimum “clean” verdicts per file"},
    {"section": "policy", "key": "max_concurrent_workers", "type": "int", "min": 1, "max": 16,
     "fa": "چند انتقال هم‌زمان", "en": "Concurrent transfers"},
    {"section": "policy", "key": "cdr_images", "type": "bool",
     "fa": "بازسازی عکس‌ها (CDR، پاک کردن اطلاعات همراه عکس)", "en": "Rebuild photos (strip metadata)"},
    {"section": "policy", "key": "quarantine_retention_days", "type": "int", "min": 1, "max": 3650,
     "fa": "نگه‌داری قرنطینه (روز)", "en": "Keep quarantine (days)"},
    {"section": "policy", "key": "transfer_retention_days", "type": "int", "min": 7, "max": 36500,
     "fa": "نگه‌داری سوابق انتقال (روز)", "en": "Keep transfer records (days)"},
    {"section": "policy", "key": "audit_retention_days", "type": "int", "min": 30, "max": 36500,
     "fa": "نگه‌داری رویدادهای سیستم (روز)", "en": "Keep system events (days)"},
    # ------------------------------------------------------------------ sign-in
    {"section": "auth", "key": "require_totp_for_admins", "type": "bool",
     "fa": "ورود دومرحله‌ای برای همه مدیران اجباری", "en": "Two-step sign-in required for all administrators"},
    {"section": "auth", "key": "session_ttl_minutes", "type": "int", "min": 5, "max": 1440,
     "fa": "حداکثر مدت ماندن در حساب (دقیقه)", "en": "Longest session (minutes)"},
    {"section": "auth", "key": "idle_timeout_minutes", "type": "int", "min": 1, "max": 240,
     "fa": "خروج خودکار اگر کاری انجام نشود (دقیقه)", "en": "Sign out after inactivity (minutes)"},
    {"section": "auth", "key": "max_failed_logins", "type": "int", "min": 3, "max": 50,
     "fa": "چند رمز اشتباه تا قفل شدن حساب", "en": "Failed sign-ins before lock-out"},
    {"section": "auth", "key": "lockout_minutes", "type": "int", "min": 1, "max": 1440,
     "fa": "مدت قفل ماندن حساب (دقیقه)", "en": "Lock-out (minutes)"},
    {"section": "auth", "key": "password_min_length", "type": "int", "min": 8, "max": 128,
     "fa": "کمترین تعداد حروف رمز", "en": "Shortest password"},
    {"section": "auth", "key": "admin_allowed_networks", "type": "networks",
     "fa": "شبکه‌های مدیریت (اجازه باز کردن پنل مدیریت)", "en": "Networks allowed to open the admin panel",
     "hint_fa": "صفحه خود دستگاه همیشه اجازه دارد. شبکه کنسول مرکزی را هم در فهرست بگذارید.",
     "hint_en": "The device's own screen always stays allowed. Include the central console's network."},
    # ------------------------------------------------------------------ event forwarding
    {"section": "siem", "key": "enabled", "type": "bool", "fa": "ارسال رویدادها به SIEM", "en": "Send events to the SIEM"},
    {"section": "siem", "key": "protocol", "type": "choice", "choices": [
        ("tls", "TLS (رمزنگاری‌شده)", "TLS (encrypted)"), ("tcp", "TCP", "TCP"), ("udp", "UDP", "UDP")],
     "fa": "پروتکل SIEM", "en": "SIEM protocol"},
    {"section": "siem", "key": "host", "type": "host", "fa": "نشانی SIEM", "en": "SIEM address"},
    {"section": "siem", "key": "port", "type": "int", "min": 1, "max": 65535, "fa": "درگاه SIEM", "en": "SIEM port"},
    # ------------------------------------------------------------------ look
    {"section": "ui", "key": "default_language", "type": "choice",
     "choices": [("fa", "فارسی", "Persian"), ("en", "English", "English")],
     "fa": "زبان پیش‌فرض", "en": "Default language"},
    {"section": "branding", "key": "public_name", "type": "text", "max": 60,
     "fa": "نام نمایشی سازمان", "en": "Organisation display name"},
    {"section": "branding", "key": "tagline", "type": "text", "max": 120,
     "fa": "زیرعنوان صفحه ورود", "en": "Sign-in screen tagline"},
    # ------------------------------------------------------------------ support and system
    {"section": "remote_support", "key": "max_minutes", "type": "int", "min": 5, "max": 120,
     "fa": "حداکثر مدت جلسه پشتیبانی از راه دور (دقیقه)", "en": "Longest remote support session (minutes)"},
    {"section": "system_console", "key": "allow_power_actions", "type": "bool",
     "fa": "راه‌اندازی مجدد و خاموش کردن از پنل", "en": "Restart and shut down from the panel"},
    {"section": "system_console", "key": "network_rollback_seconds", "type": "int", "min": 30, "max": 600,
     "fa": "فرصت تأیید تغییر شبکه (ثانیه)", "en": "Automatic network rollback (seconds)"},
]

SECTIONS = sorted({f["section"] for f in FIELDS})
_BY_KEY = {(f["section"], f["key"]): f for f in FIELDS}
_HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$|^[0-9a-fA-F:]{2,39}$")
_TEXT_BAD = re.compile(r"[<>\"`\\]")
LOOPBACK = ["127.0.0.0/8", "::1/128"]


class ProfileError(ValueError):
    pass


def field(section: str, key: str) -> dict[str, Any] | None:
    return _BY_KEY.get((section, key))


def schema() -> list[dict[str, Any]]:
    """The form description the console renders (choices as {value, fa, en}; ``default`` = the product default,
    used as the starting value when an administrator turns a setting on in a group profile)."""
    from backend.app.config import AppConfig

    defaults = AppConfig().model_dump(mode="json")
    out = []
    for f in FIELDS:
        d = {k: v for k, v in f.items() if k != "choices"}
        if "choices" in f:
            d["choices"] = [{"value": v, "fa": fa, "en": en} for v, fa, en in f["choices"]]
        d["default"] = (defaults.get(f["section"]) or {}).get(f["key"])
        out.append(d)
    return out


def labels(keys: list[str]) -> list[dict[str, str]]:
    """Persian and English names of managed keys ("policy.malware_action"), for the device's own banners."""
    out = []
    for k in keys:
        section, _, key = k.partition(".")
        f = field(section, key)
        out.append({"key": k, "section": section, "fa": f["fa"] if f else k, "en": f["en"] if f else k})
    return out


def clean_value(f: dict[str, Any], value: Any) -> Any:
    """Type-checks and normalises one value; raises ProfileError with a short reason."""
    name = f"{f['section']}.{f['key']}"
    t = f["type"]
    if t == "bool":
        if not isinstance(value, bool):
            raise ProfileError(f"{name}: must be true or false")
        return value
    if t == "int":
        if isinstance(value, bool) or not isinstance(value, int):
            raise ProfileError(f"{name}: must be a whole number")
        if not f["min"] <= value <= f["max"]:
            raise ProfileError(f"{name}: must be between {f['min']} and {f['max']}")
        return value
    if t == "choice":
        allowed = [c[0] for c in f["choices"]]
        if value not in allowed:
            raise ProfileError(f"{name}: must be one of {', '.join(allowed)}")
        return value
    if t == "text":
        if not isinstance(value, str):
            raise ProfileError(f"{name}: must be text")
        v = " ".join(value.split())
        if len(v) > f.get("max", 120) or _TEXT_BAD.search(v):
            raise ProfileError(f"{name}: too long or has < > \" ` \\")
        return v
    if t == "host":
        if not isinstance(value, str) or (value and not _HOST_RE.match(value.strip())):
            raise ProfileError(f"{name}: not a host name or IP address")
        return value.strip()
    if t == "networks":
        items = value if isinstance(value, list) else str(value or "").replace(";", ",").replace(" ", ",").split(",")
        nets: list[str] = []
        for raw in items:
            item = str(raw).strip()
            if not item:
                continue
            try:
                net = str(ipaddress.ip_network(item, strict=False))
            except ValueError as exc:
                raise ProfileError(f"{name}: “{item[:60]}” is not an IP range") from exc
            if net not in nets:
                nets.append(net)
        # the device's own screen is always allowed: a profile must never lock the local admin out
        return [*LOOPBACK, *[n for n in nets if n not in LOOPBACK]]
    raise ProfileError(f"{name}: unknown type")


def clean_settings(settings: Any) -> dict[str, dict[str, Any]]:
    """Validates a whole profile ``{section: {key: value}}`` against the allow-list (all-or-nothing)."""
    if not isinstance(settings, dict):
        raise ProfileError("settings must be an object")
    out: dict[str, dict[str, Any]] = {}
    for section, values in settings.items():
        if not isinstance(values, dict):
            raise ProfileError(f"{section}: must be an object")
        for key, value in values.items():
            f = field(str(section), str(key))
            if f is None:
                raise ProfileError(f"{section}.{key} cannot be managed centrally")
            out.setdefault(section, {})[key] = clean_value(f, value)
    if "branding" in out and "accent" in out["branding"]:  # pragma: no cover - not in the allow-list today
        raise ProfileError("branding.accent cannot be managed centrally")
    return out


def managed_keys(settings: dict[str, dict[str, Any]]) -> list[str]:
    return sorted(f"{s}.{k}" for s, vals in settings.items() for k in vals)
