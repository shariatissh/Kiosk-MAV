"""2.5: the signed "desired state" a central console hands to one device, and the emergency codes.

State document (JSON, signed by the console's Ed25519 key with purpose ``kiosk-mav-state-v1``; the device
pinned that key when it connected, over the pinned TLS channel)::

    {"schema": "kiosk-mav-state/1", "serial": 7, "device_id": "kmav-…", "issued_at": "…Z",
     "group": "Branch kiosks", "settings": {section: {key: value}}, "lockdown": "off|normal|strict",
     "exception_users": [...], "auto_remediate": false, "av_central_updates": true, "checkin_minutes": 5}

A device applies it only if the signature is by the pinned key, it names this device, the serial is newer than
the one applied (anti-replay; a re-apply from the console gets a new serial) and every setting is on the
allow-list in ``profile.py`` and validates with the rest of the configuration (all-or-nothing, production
locks included). There is no expiry: like a host profile, it stays until the console sends another one.

Emergency code (challenge / response, works with no network between device and console): the device shows a
one-time request code; the console's admin types it on the device's page and gets an answer code for one
action (``U`` = open the local panel for N hours, ``D`` = disconnect from the console) computed with a
per-device secret both sides got at enrolment::

    answer = action + hours(2 digits) + base32(HMAC-SHA256(secret, "kmav-emergency|device|request|action|hours"))[:12]
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from datetime import datetime, timezone
from typing import Any

from backend.app.central import profile

SCHEMA = "kiosk-mav-state/1"
PURPOSE = "kiosk-mav-state-v1"
LOCKDOWN_MODES = ("off", "normal", "strict")
MAX_STATE = 1024 * 1024  # 2.17: with the group's roles and destinations
CODE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
EMERGENCY_ACTIONS = {"U": "unlock", "D": "disconnect"}
EMERGENCY_MAX_HOURS = 24


class StateRejected(ValueError):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


def build(device_id: str, serial: int, group: Any | None, checkin_minutes: int,
          overrides: dict[str, dict[str, Any]] | None = None) -> bytes:
    """2.8.7: ``overrides`` are the device's own settings on top of its group (central/inherit.py)."""
    from backend.app.central import inherit

    eff = inherit.effective(group, overrides or {})
    if group is not None:
        doc = {"group": group.name, "settings": eff["settings"], "lockdown": eff["lockdown"],
               "exception_users": json.loads(group.exception_users_json or "[]"),
               "auto_remediate": eff["auto_remediate"], "av_central_updates": bool(group.av_central_updates)}
    else:  # a device in no group: managed only by its own settings (if any), still connected and monitored
        doc = {"group": "", "settings": eff["settings"], "lockdown": eff["lockdown"], "exception_users": [],
               "auto_remediate": eff["auto_remediate"], "av_central_updates": False}
    if group is not None and (objects := json.loads(getattr(group, "shared_json", "") or "{}")):
        from backend.app.central import shared

        doc["shared"] = shared.unseal(objects)  # 2.17; an older device ignores it
    doc.update(schema=SCHEMA, serial=int(serial), device_id=device_id,
               issued_at=_now().strftime("%Y-%m-%dT%H:%M:%SZ"), checkin_minutes=int(checkin_minutes))
    return json.dumps(doc, sort_keys=True, ensure_ascii=False).encode("utf-8")


def sign(data: bytes) -> dict[str, Any]:
    from backend.app.signing import sign_bytes

    return sign_bytes(data, purpose=PURPOSE)


def verify(data: bytes, sig: dict[str, Any], *, device_id: str, pinned_key_b64: str,
           applied_serial: int) -> dict[str, Any]:
    """Checks a state document completely; returns it (settings cleaned). Raises StateRejected."""
    from backend.app.signing import verify_bytes

    if len(data) > MAX_STATE:
        raise StateRejected("state too large")
    if not pinned_key_b64:
        raise StateRejected("no console key pinned")
    ok, msg = verify_bytes(data, sig, [base64.b64decode(pinned_key_b64)], purpose=PURPOSE)
    if not ok:
        raise StateRejected(msg)
    try:
        doc = json.loads(data)
    except ValueError as exc:
        raise StateRejected("state is not JSON") from exc
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA:
        raise StateRejected("unknown state schema")
    if doc.get("device_id") != device_id:
        raise StateRejected("state is for another device")
    serial = doc.get("serial")
    if not isinstance(serial, int) or isinstance(serial, bool) or serial <= applied_serial:
        raise StateRejected(f"serial {serial} is not newer than applied serial {applied_serial}")
    try:
        issued = datetime.fromisoformat(str(doc["issued_at"]).replace("Z", "+00:00"))
    except (KeyError, ValueError) as exc:
        raise StateRejected("missing issued_at") from exc
    if (issued - _now()).total_seconds() > 300:
        raise StateRejected("state issued in the future (clock skew > 5 min)")
    if doc.get("lockdown") not in LOCKDOWN_MODES:
        raise StateRejected("unknown lockdown mode")
    users = doc.get("exception_users")
    if not isinstance(users, list) or not all(isinstance(u, str) and 0 < len(u) <= 128 for u in users) or len(users) > 50:
        raise StateRejected("bad exception users")
    try:
        doc["settings"] = profile.clean_settings(doc.get("settings") or {})
    except profile.ProfileError as exc:
        raise StateRejected(str(exc)) from exc
    from backend.app.central import shared

    try:
        doc["shared"] = shared.clean(doc.get("shared"))
    except shared.SharedError as exc:
        raise StateRejected(f"shared: {exc}") from exc
    cm = doc.get("checkin_minutes")
    if not isinstance(cm, int) or not 1 <= cm <= 60:
        raise StateRejected("bad check-in interval")
    return doc


# ------------------------------------------------------------------------------------------ emergency codes
def new_secret() -> str:
    return base64.b64encode(secrets.token_bytes(32)).decode("ascii")


def new_request_code() -> str:
    raw = "".join(secrets.choice(CODE_ALPHABET) for _ in range(8))
    return f"{raw[:4]}-{raw[4:]}"


def normalize(code: str) -> str:
    return "".join(ch for ch in str(code).upper() if ch.isalnum())


def _mac(secret_b64: str, device_id: str, request: str, action: str, hours: int) -> str:
    msg = f"kmav-emergency|{device_id}|{normalize(request)}|{action}|{hours}".encode("ascii")
    digest = hmac.new(base64.b64decode(secret_b64), msg, hashlib.sha256).digest()
    n = int.from_bytes(digest[:8], "big")
    return "".join(CODE_ALPHABET[(n >> (5 * i)) & 31] for i in range(12))


def answer_code(secret_b64: str, device_id: str, request: str, action: str, hours: int) -> str:
    if action not in EMERGENCY_ACTIONS:
        raise ValueError("unknown action")
    if not 1 <= hours <= EMERGENCY_MAX_HOURS:
        raise ValueError("hours out of range")
    if len(normalize(request)) != 8:
        raise ValueError("the request code has 8 characters")
    mac = _mac(secret_b64, device_id, request, action, hours)
    return f"{action}{hours:02d}-{mac[:4]}-{mac[4:8]}-{mac[8:]}"


def check_answer(secret_b64: str, device_id: str, request: str, answer: str) -> tuple[str, int] | None:
    """(action, hours) when ``answer`` was made for ``request`` by the console; None otherwise."""
    a = normalize(answer)
    if len(a) != 15 or a[0] not in EMERGENCY_ACTIONS or not a[1:3].isdigit():
        return None
    action, hours = a[0], int(a[1:3])
    if not 1 <= hours <= EMERGENCY_MAX_HOURS:
        return None
    if hmac.compare_digest(a[3:], _mac(secret_b64, device_id, request, action, hours)):
        return action, hours
    return None
