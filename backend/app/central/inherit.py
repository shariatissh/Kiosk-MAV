"""2.8.7: per-device settings on top of the group profile (inheritance, like ESET PROTECT policies or KSC "locks").

A device takes every setting its group manages. For one setting at a time an administrator may break that
inheritance on one device:

* ``value``: the device gets its own value from the console (enforced like any managed setting);
* ``local``: the setting is not managed on this device at all; the device's own administrator decides it;
* ``inherit`` (no override): back to the group.

A device with no group can still get ``value`` settings. Besides the profile fields (``profile.FIELDS``) two
management options can be set per device: the lockdown level and "put local changes back automatically".

Overrides live in ``central_devices.overrides_json`` as ``{"policy.malware_action": {"mode": "value", "value": …},
"auth.lockout_minutes": {"mode": "local"}}``. They are validated with the same allow-list as group profiles, so a
device override can never reach a setting a group could not.
"""

from __future__ import annotations

import json
from typing import Any

from backend.app.central import profile

MGMT: dict[str, dict[str, Any]] = {
    "mgmt.lockdown": {"section": "mgmt", "key": "lockdown", "type": "choice",
                      "choices": [("off", "خاموش", "Off"), ("normal", "عادی", "Normal"), ("strict", "سخت‌گیرانه", "Strict")],
                      "fa": "قفل (lockdown)", "en": "Lockdown"},
    "mgmt.auto_remediate": {"section": "mgmt", "key": "auto_remediate", "type": "bool",
                            "fa": "برگرداندن خودکار تغییرات محلی", "en": "Put local changes back automatically"},
}
MODES = ("value", "local", "inherit")


class OverrideError(ValueError):
    pass


def field(key: str) -> dict[str, Any] | None:
    if key in MGMT:
        return MGMT[key]
    section, _, k = key.partition(".")
    return profile.field(section, k)


def load(raw: str | None) -> dict[str, dict[str, Any]]:
    """The stored overrides; anything that is no longer valid (a field removed in a later version) is dropped."""
    try:
        doc = json.loads(raw or "{}")
    except ValueError:
        return {}
    out: dict[str, dict[str, Any]] = {}
    if not isinstance(doc, dict):
        return out
    for key, ov in doc.items():
        try:
            out[key] = clean(key, (ov or {}).get("mode", ""), (ov or {}).get("value"))
        except (OverrideError, AttributeError):
            continue
    return out


def dump(overrides: dict[str, dict[str, Any]]) -> str:
    return json.dumps(overrides, ensure_ascii=False, sort_keys=True)


def clean(key: str, mode: str, value: Any = None) -> dict[str, Any]:
    f = field(key)
    if f is None:
        raise OverrideError(f"{key} cannot be managed centrally")
    if mode not in ("value", "local"):
        raise OverrideError("mode must be value or local")
    if mode == "local":
        if key in MGMT:
            raise OverrideError(f"{key} always has a value")
        return {"mode": "local"}
    if f["type"] == "choice" and key in MGMT:
        if value not in [c[0] for c in f["choices"]]:
            raise OverrideError(f"{key}: must be one of off, normal, strict")
        return {"mode": "value", "value": value}
    if f["type"] == "bool" and key in MGMT:
        if not isinstance(value, bool):
            raise OverrideError(f"{key}: must be true or false")
        return {"mode": "value", "value": value}
    try:
        return {"mode": "value", "value": profile.clean_value(f, value)}
    except profile.ProfileError as exc:
        raise OverrideError(str(exc)) from exc


def apply(group_settings: dict[str, dict[str, Any]], lockdown: str, auto_remediate: bool,
          overrides: dict[str, dict[str, Any]]) -> tuple[dict[str, dict[str, Any]], str, bool]:
    """The effective settings, lockdown and auto-remediate of one device."""
    settings = {s: dict(v) for s, v in (group_settings or {}).items()}
    for key, ov in overrides.items():
        if key in MGMT:
            if ov.get("mode") == "value":
                if key == "mgmt.lockdown":
                    lockdown = ov["value"]
                else:
                    auto_remediate = bool(ov["value"])
            continue
        section, _, k = key.partition(".")
        if ov.get("mode") == "local":
            settings.get(section, {}).pop(k, None)
        elif ov.get("mode") == "value":
            settings.setdefault(section, {})[k] = ov["value"]
    return {s: v for s, v in settings.items() if v}, lockdown, auto_remediate


def group_parts(group: Any | None) -> tuple[dict[str, dict[str, Any]], str, bool, str]:
    if group is None:
        return {}, "off", False, ""
    return (profile.clean_settings(json.loads(group.profile_json or "{}")), group.lockdown, bool(group.auto_remediate),
            group.name)


def effective(group: Any | None, overrides: dict[str, dict[str, Any]]) -> dict[str, Any]:
    gs, lock, auto, _name = group_parts(group)
    settings, lock, auto = apply(gs, lock, auto, overrides)
    return {"settings": settings, "lockdown": lock, "auto_remediate": auto}


def view(group: Any | None, overrides: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Every setting with where its value comes from, for the device page:

    ``source``: ``group`` (inherited), ``device`` (set on this device), ``local`` (not managed on this device although
    the group manages it), ``none`` (managed by nobody: the device decides)."""
    from backend.app.config import AppConfig

    defaults = AppConfig().model_dump(mode="json")
    gs, glock, gauto, gname = group_parts(group)
    rows = []
    for f in [*MGMT.values(), *profile.FIELDS]:
        key = f"{f['section']}.{f['key']}"
        g_val: Any
        if key == "mgmt.lockdown":
            g_has, g_val = group is not None, glock
        elif key == "mgmt.auto_remediate":
            g_has, g_val = group is not None, gauto
        else:
            g_has = f["key"] in gs.get(f["section"], {})
            g_val = gs.get(f["section"], {}).get(f["key"])
        ov = overrides.get(key)
        if ov and ov["mode"] == "value":
            source, val = "device", ov["value"]
        elif ov and ov["mode"] == "local":
            source, val = "local", None
        elif g_has:
            source, val = "group", g_val
        else:
            source, val = "none", None
        d = {k: v for k, v in f.items() if k != "choices"}
        if "choices" in f:
            d["choices"] = [{"value": v, "fa": fa, "en": en} for v, fa, en in f["choices"]]
        d.update(id=key, source=source, value=val, group_value=g_val if g_has else None, group_manages=g_has,
                 default=(False if key == "mgmt.auto_remediate" else "off" if key == "mgmt.lockdown"
                          else (defaults.get(f["section"]) or {}).get(f["key"])))
        rows.append(d)
    return {"group": gname, "rows": rows,
            "counts": {s: sum(1 for r in rows if r["source"] == s) for s in ("group", "device", "local", "none")}}
