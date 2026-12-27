"""2.17: roles, destinations, custom formats and antivirus choices of a group, from the console.

The console has no second set of forms for them. An administrator sets one device up as it should be and takes its
setup over into the group ("take from a device"): the device sends it (``export``), the console shows it, and what
the administrator keeps becomes part of the group's signed state (state.py, key ``shared``). Every device of the group
then gets the same objects.

Rules that keep this safe and predictable:

* objects are matched by name (engines by type and container), so numbers of rows never travel;
* applying creates and changes, never deletes: a role a group no longer names stays on the device as its own;
* whether a role is an administrator role is never taken from the console, and a role made this way never is one;
* a storage password travels only inside the mutual-TLS connection and is encrypted at rest on both sides;
* one object a device cannot take (an engine that is not installed there) does not stop the others; it is reported
  like any other difference from the group ("not compliant").
"""

from __future__ import annotations

import contextvars
import json
import logging
import re
from typing import Any, Literal

from pydantic import BaseModel, Field, ValidationError, field_validator

log = logging.getLogger("kiosk_mav.agent")

PARTS = ("formats", "destinations", "roles", "engines")
_applying: contextvars.ContextVar[bool] = contextvars.ContextVar("kmav_shared_applying", default=False)
_EXT = re.compile(r"^[a-z0-9][a-z0-9_-]{0,30}$")


class SharedError(ValueError):
    pass


class FormatDoc(BaseModel):
    ext: str = Field(..., pattern=_EXT.pattern)
    label: str = Field(default="", max_length=128)
    kind: Literal["signature", "text"] = "signature"
    signatures: list[dict[str, Any]] = Field(default_factory=list, max_length=16)
    max_size_mb: int = Field(default=0, ge=0)


class DestinationDoc(BaseModel):
    name: str = Field(..., min_length=2, max_length=128)
    driver: Literal["local", "smb", "sftp", "nfs"]
    enabled: bool = True
    is_default: bool = False
    path_template: str = Field(default="", max_length=255)
    config: dict[str, Any] = Field(default_factory=dict)
    password: str | None = Field(default=None, max_length=512)  # only between device and console
    password_enc: str = Field(default="", max_length=2048)  # as stored, on either side

    @field_validator("config")
    @classmethod
    def _config(cls, v: dict[str, Any]) -> dict[str, Any]:
        out = {k: x for k, x in v.items() if isinstance(k, str) and k not in ("password", "password_secret_ref", "has_password")
               and isinstance(x, (str, int, float, bool, type(None)))}
        if len(json.dumps(out)) > 16_000:
            raise ValueError("config too large")
        return out


class RoleDoc(BaseModel):
    name: str = Field(..., pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$")
    display_name: str = Field(default="", max_length=128)
    description: str = Field(default="", max_length=2000)
    max_file_size_mb: int = Field(default=0, ge=0)
    max_session_size_mb: int = Field(default=0, ge=0)
    max_files_per_session: int = Field(default=0, ge=0)
    allowed_extensions: list[str] = Field(default_factory=list, max_length=1000)
    # names; empty = every destination; None = taken over without the destinations: each device keeps its own choice
    destinations: list[str] | None = Field(default=None, max_length=200)
    active_content_action: Literal["block", "allow", "clean"] = "block"
    archive_action: Literal["extract", "block"] = "extract"
    software_action: Literal["block", "approved"] = "block"
    software_approvals: Literal[1, 2] = 1

    @field_validator("allowed_extensions")
    @classmethod
    def _exts(cls, v: list[str]) -> list[str]:
        if not all(_EXT.match(x) for x in v):
            raise ValueError("bad extension")
        return sorted(set(v))


class EngineDoc(BaseModel):
    engine_type: str = Field(..., min_length=2, max_length=64)
    pack_id: str = Field(default="", max_length=64)
    name: str = Field(default="", max_length=128)  # only shown
    enabled: bool = True
    required: bool = True
    priority: int = Field(default=10, ge=1, le=1000)
    max_file_size_mb: int = Field(default=0, ge=0, le=1048576)
    oversize_policy: Literal["skip_with_log", "block"] = "skip_with_log"
    timeout_seconds: int = Field(default=300, ge=5, le=7200)
    max_db_age_hours: int = Field(default=72, ge=0, le=8760)


class SharedDoc(BaseModel):
    formats: list[FormatDoc] = Field(default_factory=list, max_length=200)
    destinations: list[DestinationDoc] = Field(default_factory=list, max_length=100)
    roles: list[RoleDoc] = Field(default_factory=list, max_length=100)
    engines: list[EngineDoc] = Field(default_factory=list, max_length=20)


ENGINE_FIELDS = ("enabled", "required", "priority", "max_file_size_mb", "oversize_policy", "timeout_seconds", "max_db_age_hours")
ROLE_FIELDS = ("display_name", "description", "max_file_size_mb", "max_session_size_mb", "max_files_per_session",
               "allowed_extensions", "destinations", "active_content_action", "archive_action", "software_action", "software_approvals")
DEST_FIELDS = ("driver", "enabled", "is_default", "path_template", "config")


def clean(doc: Any) -> dict[str, Any]:
    """The whole document or a SharedError; unknown keys are dropped."""
    try:
        d = SharedDoc.model_validate(doc or {})
    except ValidationError as exc:
        e = exc.errors()[0]
        raise SharedError(f"{'.'.join(str(x) for x in e['loc'])}: {e['msg']}"[:200]) from exc
    for part, key in (("formats", "ext"), ("destinations", "name"), ("roles", "name")):
        names = [getattr(x, key) for x in getattr(d, part)]
        if len(set(names)) != len(names):
            raise SharedError(f"{part}: the same name twice")
    known = {x.name for x in d.destinations}
    for r in d.roles:
        if missing := [n for n in r.destinations or [] if n not in known]:
            raise SharedError(f"MISSING_DESTINATION: role {r.name} uses “{missing[0]}”, which is not in the list")
    if sum(x.is_default for x in d.destinations) > 1:
        raise SharedError("destinations: more than one default")
    return {k: v for k, v in d.model_dump().items() if v}


def public(doc: dict[str, Any]) -> dict[str, Any]:
    """For the browser: a password only as "has one"."""
    out = json.loads(json.dumps(doc or {}))
    for d in out.get("destinations") or []:
        d["has_password"] = bool(d.pop("password_enc", "") or d.pop("password", None))
        d.pop("password", None)
    return out


def seal(doc: dict[str, Any], keep: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Encrypts the passwords for storage. A destination that comes without one keeps the one of the same name in
    ``keep`` (documents stored before, the newest first)."""
    from backend.app.config import get_config_manager

    cm = get_config_manager()
    old: dict[str, str] = {}
    for k in reversed(keep or []):
        old.update({d["name"]: d["password_enc"] for d in k.get("destinations") or [] if d.get("password_enc")})
    for d in doc.get("destinations") or []:
        pw = d.pop("password", None)
        d["password_enc"] = cm.encrypt_value(pw.encode()) if pw else old.get(d["name"], "")
    return doc


def unseal(doc: dict[str, Any]) -> dict[str, Any]:
    """With the passwords in plain text, for the state of one device (sent over mutual TLS)."""
    from backend.app.config import get_config_manager

    cm = get_config_manager()
    out = json.loads(json.dumps(doc or {}))
    for d in out.get("destinations") or []:
        enc = d.pop("password_enc", "")
        d["password"] = cm.decrypt_value(enc).decode() if enc else None
    return out


# ------------------------------------------------------------------------------------------------ on the device
def _password(cfg: dict[str, Any]) -> str:
    from backend.app.config import get_config_manager

    ref = cfg.get("password_secret_ref")
    return (get_config_manager().get_secret(ref) or "") if ref else ""


def _current(db: Any) -> dict[str, dict[str, dict[str, Any]]]:
    """This device's objects in the same shape, by part and key."""
    from backend.app.db import CustomFormat, RoleProfile, ScannerEngine, StorageDestination
    from backend.app.storage.base import wants_receipt

    out: dict[str, dict[str, dict[str, Any]]] = {p: {} for p in PARTS}
    names: dict[int, str] = {}
    for d in db.query(StorageDestination).filter(StorageDestination.driver != "secure_storage").all():
        cfg = json.loads(d.config_json or "{}")
        pw = _password(cfg)
        cfg["write_manifest"] = wants_receipt(cfg)
        names[d.id] = d.name
        doc = DestinationDoc(name=d.name, driver=d.driver, enabled=d.enabled, is_default=d.is_default,
                             path_template=d.path_template or "", config=cfg, password=pw or None)
        out["destinations"][d.name] = {**doc.model_dump(exclude={"password_enc"}), "_id": d.id}
    for f in db.query(CustomFormat).all():
        out["formats"][f.ext] = {"ext": f.ext, "label": f.label, "kind": f.kind, "max_size_mb": f.max_size_mb,
                                 "signatures": json.loads(f.signatures_json or "[]"), "_id": f.id}
    for r in db.query(RoleProfile).all():
        ids = json.loads(r.allowed_destination_ids_json or "[]")
        out["roles"][r.name] = {
            "name": r.name, "display_name": r.display_name or "", "description": r.description or "",
            "max_file_size_mb": r.max_file_size_mb, "max_session_size_mb": r.max_session_size_mb,
            "max_files_per_session": r.max_files_per_session,
            "allowed_extensions": sorted(set(json.loads(r.allowed_extensions_json or "[]"))),
            "destinations": sorted(names[i] for i in ids if i in names), "active_content_action": r.active_content_action or "block",
            "archive_action": r.archive_action or "extract", "software_action": r.software_action or "block",
            "software_approvals": 2 if (r.software_approvals or 1) >= 2 else 1, "_id": r.id}
    for e in db.query(ScannerEngine).all():
        pack = str(json.loads(e.config_json or "{}").get("pack_id") or "") if e.engine_type == "pack" else ""
        out["engines"][f"{e.engine_type}:{pack}"] = {"engine_type": e.engine_type, "pack_id": pack, "name": e.name,
                                                     **{k: getattr(e, k) for k in ENGINE_FIELDS}, "_id": e.id}
    return out


def export(parts: list[str], passwords: bool) -> dict[str, Any]:
    from backend.app.db import get_session_factory

    with get_session_factory()() as db:
        cur = _current(db)
    doc: dict[str, Any] = {p: [{k: v for k, v in x.items() if k != "_id"} for x in cur[p].values()] for p in PARTS if p in parts}
    if not passwords:
        for d in doc.get("destinations") or []:
            d["password"] = None
    if "roles" in doc and "destinations" not in doc:
        for r in doc["roles"]:
            r["destinations"] = None
    return clean(doc)


def _key(part: str, item: dict[str, Any]) -> str:
    return f"{item['engine_type']}:{item.get('pack_id', '')}" if part == "engines" else item["ext" if part == "formats" else "name"]


def _changes(part: str, want: dict[str, Any], have: dict[str, Any]) -> dict[str, tuple[Any, Any]]:
    fields = {"roles": ROLE_FIELDS, "destinations": DEST_FIELDS, "engines": ENGINE_FIELDS, "formats": ()}[part]
    out: dict[str, tuple[Any, Any]] = {}
    for f in fields:
        a, b = want.get(f), have.get(f)
        if f == "destinations" and a is None:
            continue
        if f in ("allowed_extensions", "destinations"):
            a, b = sorted(a or []), sorted(b or [])
        if f == "config":  # a key the console does not name is the device's own
            a = a or {}
            b = {k: (b or {}).get(k) for k in a}
        if f == "display_name":
            a, b = a or want["name"], b or have["name"]
        if a != b:
            out[f] = (a, b)
    if part == "destinations" and want.get("password") and want["password"] != have.get("password"):
        out["password"] = ("•", "•")  # never the values: this list goes to pages and to the console
    return out


def diffs(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """Where this device differs from the group's objects (``doc`` as stored: passwords encrypted)."""
    if not doc:
        return []
    from backend.app.db import get_session_factory

    with get_session_factory()() as db:
        cur = _current(db)
    out = []
    for part in PARTS:
        for item in unseal(doc).get(part) or []:
            key = _key(part, item)
            have = cur[part].get(key)
            base = f"shared.{part}.{item.get('name') or key}"
            if have is None:
                out.append({"key": base, "profile": "exists", "device": "missing"})
                continue
            for f, (a, b) in _changes(part, item, have).items():
                out.append({"key": f"{base}.{f}", "profile": _short(a), "device": _short(b)})
    return out


def _short(v: Any) -> Any:
    return f"{len(v)} item(s)" if isinstance(v, list) and len(v) > 8 else v


def apply(doc: dict[str, Any], actor: str = "central") -> list[str]:
    """Makes this device's objects like ``doc`` (as stored). Returns what could not be done."""
    if not doc:
        return []
    from fastapi import HTTPException

    from backend.app import admin_router as ar
    from backend.app.auth.security import CurrentUser
    from backend.app.db import get_session_factory
    from backend.app.scanners import router as sr
    from backend.app.storage import router as dr

    me = CurrentUser(username=actor, display_name=actor, email="", role="admin", provider="central", is_admin=True)
    problems: list[str] = []
    doc = unseal(doc)
    token = _applying.set(True)
    try:
        for part in PARTS:
            for item in doc.get(part) or []:
                key = _key(part, item)
                with get_session_factory()() as db:
                    cur = _current(db)
                    have = cur[part].get(key)
                    if have is not None and not _changes(part, item, have):
                        continue
                    try:
                        if part == "formats":
                            if have is None:
                                ar.api_create_custom_format(ar.CustomFormatIn(**{k: item[k] for k in ("ext", "label", "kind", "signatures", "max_size_mb")}), me, db)
                        elif part == "destinations":
                            cfg = dict(item["config"])
                            if item.get("password"):
                                cfg["password"] = item["password"]
                            vals = {k: item[k] for k in ("name", "enabled", "is_default", "path_template")}
                            if have is None:
                                dr.api_create_destination(dr.DestinationCreate(driver=item["driver"], config=cfg, **vals), me, db)
                            elif have["driver"] != item["driver"]:
                                raise ValueError("another kind of destination has this name here")
                            else:
                                dr.api_update_destination(have["_id"], dr.DestinationUpdate(config={**have["config"], **cfg}, **vals), me, db)
                        elif part == "roles":
                            vals = {k: item[k] for k in ROLE_FIELDS if k != "destinations"}
                            names = item.get("destinations")
                            if names is None and have is None:
                                raise ValueError("a new role needs its destinations: take them over from the device as well")
                            if names is not None:
                                vals["allowed_destination_ids"] = [cur["destinations"][n]["_id"] for n in names if n in cur["destinations"]]
                                if len(vals["allowed_destination_ids"]) != len(names):
                                    raise ValueError("a destination of this role is missing")  # an empty list would mean "all"
                            if have is None:
                                ar.api_create_role(ar.RoleProfileCreate(name=item["name"], is_admin=False, **vals), me, db)
                            else:
                                ar.api_update_role(have["_id"], ar.RoleProfileUpdate(**vals), me, db)
                        elif have is None:
                            raise ValueError("this antivirus is not installed here")
                        else:
                            sr.api_update_scanner(have["_id"], sr.ScannerUpdate(**{k: item[k] for k in ENGINE_FIELDS}), me, db)
                    except (HTTPException, ValueError) as exc:
                        db.rollback()
                        why = exc.detail if isinstance(exc, HTTPException) else exc
                        problems.append(f"{part} {item.get('name') or key}: {why}"[:300])
    finally:
        _applying.reset(token)
    if problems:
        log.warning("group objects not applied: %s", "; ".join(problems))
    return problems


def check_local(part: str, key: str, changed: list[str] | None) -> None:
    """Called by the device's own panel before it changes an object. Under lockdown what the group manages stays:
    ``changed`` names the fields that would get another value; None = the object would be deleted."""
    if _applying.get():
        return
    from fastapi import HTTPException

    from backend.app.central import agent as ag

    if ag.lockdown_mode() == "off":
        return
    doc = ag.managed_shared()
    if any(_key(part, x) == key for x in doc.get(part) or []) and (changed is None or changed):
        raise HTTPException(status_code=409, detail={"code": "CENTRALLY_MANAGED", "message":
                            "این مورد از کنسول مرکزی تعیین شده و دستگاه قفل است؛ آن را در گروه دستگاه در کنسول تغییر دهید."})


def managed_names(doc: dict[str, Any]) -> dict[str, list[str]]:
    return {p: [x.get("name") or _key(p, x) for x in doc.get(p) or []] for p in PARTS if doc.get(p)}


def managed_keys(doc: dict[str, Any]) -> dict[str, list[str]]:
    """By the key the device's pages know (engines: type and container)."""
    return {p: [_key(p, x) for x in doc.get(p) or []] for p in PARTS if doc.get(p)}
