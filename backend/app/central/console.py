"""2.5: the central management console (installation role ``central``).

Two routers:

* ``/api/central/...`` – the console's admin panel (devices, connect codes, groups and their signed settings
  profiles with optional lockdown, alerts, antivirus updates, emergency codes, console settings);
* ``/api/agent/v1/...`` – what devices call. Only reachable through nginx's agent port (``central.agent_port``,
  8443), which checks the device's client certificate against the console's CA and adds a secret header that
  only it knows; the application checks that secret, re-checks the certificate and looks the device up by the
  certificate's fingerprint. The main HTTPS port (443) answers 404 for ``/api/agent/``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import shutil
import time
from datetime import datetime, timedelta, timezone
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, Response, UploadFile
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import or_
from sqlalchemy.orm import Session

from backend.app import listing
from backend.app.audit import changed_values, record_audit
from backend.app.auth.security import CurrentUser, client_ip, require_admin
from backend.app.central import ca as caf
from backend.app.central import engines, inherit, monitor, notify, packs, profile, shared, vulnscan
from backend.app.central import state as st
from backend.app.config import get_config_manager
from backend.app.db import (
    CentralAlert, CentralCheckin, CentralConnectCode, CentralDevice, CentralGroup, get_db)

CODE_ALPHABET = st.CODE_ALPHABET
_DEVICE_ID_RE = re.compile(r"^kmav-[a-z0-9]{8,32}$")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: datetime | None) -> datetime | None:
    return None if dt is None else (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc))


def _iso(dt: datetime | None) -> str:
    dt = _aware(dt)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt else ""


def is_central() -> bool:
    return get_config_manager().config.deployment.role == "central"


def require_central() -> None:
    if not is_central():
        raise HTTPException(status_code=404, detail="Not found")


def central_admin(_c: None = Depends(require_central), admin: CurrentUser = Depends(require_admin)) -> CurrentUser:
    return admin


def next_serial(db: Session) -> int:
    from sqlalchemy import func

    return int(db.query(func.max(CentralDevice.desired_serial)).scalar() or 0) + 1


def _code_hash(code: str) -> str:
    return hashlib.sha256(("kiosk-mav-connect:" + st.normalize(code)).encode("ascii")).hexdigest()


def console_address() -> str:
    cfg = get_config_manager().config.central
    if cfg.public_address:
        return cfg.public_address
    return primary_ip()


def primary_ip() -> str:
    """The address of the interface that holds the default route (no packet is sent)."""
    import socket

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))  # TEST-NET-1: never routed, only selects the outgoing interface
        return str(s.getsockname()[0])
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


# ================================================================================================ agent API
agent_router = APIRouter(prefix="/api/agent/v1", tags=["central-agent-api"])
_enroll_failures: dict[str, list[float]] = {}
ENROLL_FAILURES_PER_HOUR = 20


def _via_agent_port(request: Request) -> None:
    require_central()
    secret = caf.agent_secret()
    got = request.headers.get("x-kmav-agent-secret", "")
    if not secret or not hmac.compare_digest(got.encode(), secret.encode()):
        raise HTTPException(status_code=404, detail="Not found")


def agent_device(request: Request, db: Session = Depends(get_db)) -> CentralDevice:
    _via_agent_port(request)
    if request.headers.get("x-kmav-client-verify") != "SUCCESS":
        raise HTTPException(status_code=401, detail={"code": "NO_CLIENT_CERT", "message": "client certificate required"})
    try:
        cert = caf.verify_device_cert(request.headers.get("x-kmav-client-cert", ""))
    except caf.CAError as exc:
        raise HTTPException(status_code=401, detail={"code": "BAD_CLIENT_CERT", "message": str(exc)}) from exc
    fp = caf.fingerprint(cert)
    dev = db.query(CentralDevice).filter(CentralDevice.device_id == caf.cert_device_id(cert)).first()
    if dev is None or dev.status != "active":
        raise HTTPException(status_code=403, detail={"code": "DEVICE_REMOVED", "message": "this device was removed from the console"})
    if not hmac.compare_digest(fp, dev.cert_fingerprint) and not (dev.prev_cert_fingerprint and hmac.compare_digest(fp, dev.prev_cert_fingerprint)):
        raise HTTPException(status_code=401, detail={"code": "OLD_CLIENT_CERT", "message": "certificate replaced"})
    request.state.cert_fingerprint = fp
    return dev


@agent_router.get("/ca")
def agent_ca():
    require_central()
    return PlainTextResponse(caf.ca_pem(), media_type="application/x-pem-file")


class EnrollIn(BaseModel):
    code: str = Field(..., min_length=16, max_length=24)
    csr: str = Field(..., min_length=100, max_length=8000)
    facts: dict[str, Any] = Field(default_factory=dict)


def _throttle(ip: str) -> None:
    now = time.time()
    tries = [t for t in _enroll_failures.get(ip, []) if now - t < 3600]
    _enroll_failures[ip] = tries
    if len(tries) >= ENROLL_FAILURES_PER_HOUR:
        raise HTTPException(status_code=429, detail={"code": "TOO_MANY", "message": "Too many wrong connect codes; try again in an hour"})


@agent_router.post("/enroll")
def agent_enroll(payload: EnrollIn, request: Request, db: Session = Depends(get_db)):
    _via_agent_port(request)
    ip = client_ip(request)
    _throttle(ip)
    row = db.query(CentralConnectCode).filter(CentralConnectCode.code_hash == _code_hash(payload.code)).first()
    exp = _aware(row.expires_at) if row else None
    if row is None or row.status != "open" or exp is None or exp < _now():
        _enroll_failures.setdefault(ip, []).append(time.time())
        reason = "unknown" if row is None else ("expired" if row.status == "open" or row.status == "expired" else row.status)
        if row is not None:  # 2.8.6: the history shows a code that is tried after it stopped working
            if row.status == "open":
                row.status = "expired"
                row.closed_at = row.expires_at
            row.late_tries = (row.late_tries or 0) + 1
            row.last_try_at = _now()
            row.last_try_ip = ip[:64]
            db.commit()
        record_audit(action="central.connect_refused", actor="anonymous", severity="WARNING", resource_type="central_device",
                     resource_id=str(row.id) if row is not None else "", source_ip=ip,
                     details={"reason": reason, "code_name": row.name if row is not None else ""})
        raise HTTPException(status_code=403, detail={"code": "CODE_REFUSED", "message":
                            "کد اتصال اشتباه است، مهلتش تمام شده یا قبلاً استفاده شده. در کنسول مرکزی کد تازه بسازید."})
    facts = {k: payload.facts.get(k) for k in ("hostname", "role", "name", "version") if isinstance(payload.facts.get(k), str)}
    device_id = "kmav-" + secrets.token_hex(8)
    try:
        cert = caf.sign_device_csr(payload.csr, device_id, get_config_manager().config.central.device_cert_days)
    except caf.CAError as exc:
        raise HTTPException(status_code=400, detail={"code": "BAD_CSR", "message": str(exc)}) from exc
    secret = st.new_secret()
    cm = get_config_manager()
    role = facts.get("role") if facts.get("role") in ("kiosk", "mav") else "kiosk"
    dev = CentralDevice(device_id=device_id, name=(row.name or facts.get("name") or facts.get("hostname") or device_id)[:128],
                        role=role, group_id=row.group_id, status="active", cert_fingerprint=caf.fingerprint(cert),
                        cert_not_after=cert.not_valid_after_utc, enrolled_at=_now(), enrolled_by=row.created_by,
                        last_ip=ip, facts_json=json.dumps(facts, ensure_ascii=False), desired_serial=next_serial(db),
                        applied_serial=0, emergency_secret=cm.encrypt_value(secret.encode("ascii")))
    db.add(dev)
    row.status = "used"
    row.used_at = _now()
    row.used_by_device = device_id
    db.commit()
    record_audit(action="central.device_connected", actor=row.created_by or "central", severity="WARNING",
                 resource_type="central_device", resource_id=device_id, source_ip=ip,
                 details={"name": dev.name, "hostname": facts.get("hostname", ""), "role": role,
                          "version": facts.get("version", ""), "group_id": row.group_id})
    from backend.app.signing import load_private_key, public_key_raw
    import base64

    return {"device_id": device_id, "cert": caf.cert_pem(cert),
            "state_key": base64.b64encode(public_key_raw(load_private_key().public_key())).decode("ascii"),
            "emergency_secret": secret, "checkin_minutes": cm.config.central.checkin_minutes}


class CheckinIn(BaseModel):
    facts: dict[str, Any] = Field(default_factory=dict)


def _clip_facts(f: dict[str, Any]) -> dict[str, Any]:
    raw = json.dumps(f, ensure_ascii=False, default=str)
    if len(raw) > 64 * 1024:
        raise HTTPException(status_code=413, detail="facts too large")
    out = json.loads(raw)
    # 2.17: what the console calculates with must have the right type, whatever a device (or a damaged file) sends
    for k in ("transfers_24h", "threats_24h", "quarantine", "support_open", "applied_serial"):
        if k in out:
            out[k] = _int(out[k])
    for k in ("engines", "hardening", "compliance"):
        if k in out:
            out[k] = [x for x in (out[k] if isinstance(out[k], list) else []) if isinstance(x, dict)]
    for e in out.get("engines") or []:
        for k in ("db_age_hours", "max_db_age_hours", "serial"):
            if e.get(k) is not None and (isinstance(e[k], bool) or not isinstance(e[k], (int, float))):
                e[k] = None
    for k in ("problems",):
        if k in out:
            out[k] = [str(x)[:64] for x in out[k]] if isinstance(out[k], list) else []
    for k in ("last_drift", "audit_chain", "remote_support"):
        if k in out and not isinstance(out[k], dict):
            out[k] = {}
    if isinstance(out.get("scratch_used_percent"), str):
        out["scratch_used_percent"] = None
    return out


@agent_router.post("/checkin")
def agent_checkin(payload: CheckinIn, request: Request, dev: CentralDevice = Depends(agent_device),
                  db: Session = Depends(get_db)):
    facts = _clip_facts(payload.facts)
    prev = json.loads(dev.facts_json or "{}")
    dev = db.merge(dev)
    dev.facts_json = json.dumps(facts, ensure_ascii=False)
    dev.last_seen_at = _now()
    dev.last_ip = client_ip(request)
    if facts.get("role") in ("kiosk", "mav"):
        dev.role = facts["role"]
    db.add(CentralCheckin(device_pk=dev.id, at=_now(), ready=bool(facts.get("ready", True)),
                          status=str(facts.get("status") or "ok")[:16], threats=int(facts.get("threats_24h") or 0),
                          transfers=int(facts.get("transfers_24h") or 0)))
    monitor.came_back(db, dev)  # 2.8.8: "back online" on the timeline, before evaluate() resolves the alert
    monitor.evaluate(db, dev, facts, prev)
    monitor.commit(db)
    from backend.app.central import rollouts

    offer = rollouts.checkin(db, dev, facts)  # 2.17: an upgrade that is this device's turn
    monitor.commit(db)
    na = _aware(dev.cert_not_after)
    inv_hash = str(facts.get("inventory_hash") or "")
    cfg = get_config_manager().config.central
    return {"desired_serial": dev.desired_serial, "checkin_minutes": cfg.checkin_minutes,
            "renew": bool(na and na - _now() < timedelta(days=30)),
            # 2.5.3: ask for the software inventory when the device's differs from the one the console has
            "inventory_wanted": bool(inv_hash) and inv_hash != vulnscan.stored_hash(db, dev),
            # 2.8.8: how much the device reports about finished transfers (central/reports.py)
            "transfer_reports": cfg.transfer_reports if dev.role == "kiosk" else "off",
            # 2.8.9: the device also pushes its support requests (and does so at once when one is made)
            "support_wanted": True,
            # 2.10: antivirus engine containers built here (a device installs a newer serial; older devices ignore it)
            "engines": engines.offers() if dev.role in ("kiosk", "mav") else [], "upgrade": offer}


class EventsIn(BaseModel):
    events: list[dict[str, Any]] = Field(default_factory=list, max_length=200)


def _parse_ts(v: Any) -> datetime | None:
    try:
        return _aware(datetime.fromisoformat(str(v).replace("Z", "+00:00"))) if v else None
    except ValueError:
        return None


def _clip(d: dict[str, Any], keys: tuple[str, ...]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k in keys:
        v = d.get(k)
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            out[k] = v
        elif isinstance(v, str):
            out[k] = v[:64]
    return out


EVENT_FIELDS = ("how", "previous", "boot_time", "down_from", "down_seconds", "since", "until", "seconds", "tries", "reason")


@agent_router.post("/events")
def agent_events(payload: EventsIn, dev: CentralDevice = Depends(agent_device), db: Session = Depends(get_db)):
    """2.8.8: power and availability events (central/power.py). Each has a uid; one the console has is ignored."""
    dev = db.merge(dev)
    accepted: list[str] = []
    now = _now()
    for ev in payload.events:
        uid, kind = str(ev.get("uid") or "")[:40], str(ev.get("kind") or "")
        if not re.match(r"^[A-Za-z0-9-]{4,40}$", uid) or kind not in monitor.DEVICE_EVENT_KINDS:
            continue
        if uid in accepted:  # the session does not flush by itself: a repeat inside one batch is caught here
            continue
        at = _parse_ts(ev.get("at")) or now
        at = min(at, now)  # a device clock ahead of the console's does not put events in the future
        detail = _clip(ev, EVENT_FIELDS)
        accepted.append(uid)
        if monitor.add_event(db, dev, kind, detail, at=at, uid=uid, source="device") is None:
            continue
        seen = _aware(dev.last_seen_at)
        if kind == "shutdown" and (seen is None or at >= seen):
            # only a shutdown after the last check-in says how the device is down now (a late one is history)
            dev.power_json = json.dumps({"how": detail.get("how", ""), "at": _iso(at)})
        elif kind == "startup" and detail.get("previous") == "unexpected":
            monitor.open_alert(db, dev, "unexpected_shutdown", {k: detail.get(k) for k in ("down_from", "boot_time", "down_seconds")})
        elif kind == "service_start" and detail.get("previous") == "service_crash":
            monitor.open_alert(db, dev, "service_crash", {k: detail.get(k) for k in ("down_from", "down_seconds")})
        if kind in ("startup", "service_start") and dev.power_json != "{}":
            dev.power_json = "{}"
    monitor.commit(db)
    return {"accepted": accepted}


class TransfersIn(BaseModel):
    transfers: list[dict[str, Any]] = Field(default_factory=list, max_length=200)
    level: str = Field(default="full", max_length=16)


def _int(v: Any) -> int:
    try:
        return max(0, int(v))
    except (TypeError, ValueError):
        return 0


def _stopped(items: Any, full: bool) -> list[dict[str, Any]]:
    out = []
    for f in (items if isinstance(items, list) else [])[:20]:
        if not isinstance(f, dict):
            continue
        g = {"status": str(f.get("status") or "")[:32], "size": _int(f.get("size")),
             "sha256": str(f.get("sha256") or "")[:64],
             "threats": [str(x)[:128] for x in (f.get("threats") or [])[:5]],
             "engines": [str(x)[:64] for x in (f.get("engines") or [])[:5]]}
        if full:
            g["path"] = str(f.get("path") or "")[:512]
        out.append(g)
    return out


@agent_router.post("/transfers")
def agent_transfers(payload: TransfersIn, dev: CentralDevice = Depends(agent_device), db: Session = Depends(get_db)):
    """2.8.8: finished transfers reported by a kiosk (central/reports.py). A repeat (same uid) is ignored."""
    from backend.app.db import CentralTransfer

    raw = json.dumps(payload.transfers, ensure_ascii=False, default=str)
    if len(raw) > 2 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="reports too large")
    want = get_config_manager().config.central.transfer_reports
    if want == "off":
        return {"ok": True, "stored": 0}
    # the console keeps no more than it asked for, whatever the device sent
    full = want == "full" and payload.level == "full"
    dev = db.merge(dev)
    stored = 0
    seen: set[str] = set()
    for t in payload.transfers:
        uid = str(t.get("uid") or "")[:64]
        if not uid or uid in seen:
            continue
        seen.add(uid)
        if db.query(CentralTransfer.id).filter(CentralTransfer.device_pk == dev.id, CentralTransfer.uid == uid).first():
            continue
        db.add(CentralTransfer(
            device_pk=dev.id, uid=uid, status=str(t.get("status") or "")[:32], started_at=_parse_ts(t.get("started_at")),
            finished_at=_parse_ts(t.get("finished_at")), username=str(t.get("user") or "")[:128] if full else "",
            project=str(t.get("project") or "")[:255] if full else "", destination=str(t.get("destination") or "")[:128],
            usb=str(t.get("usb") or "")[:128], total_files=_int(t.get("total_files")), clean_files=_int(t.get("clean_files")),
            infected_files=_int(t.get("infected_files")), blocked_files=_int(t.get("blocked_files")),
            skipped_files=_int(t.get("skipped_files")), total_bytes=_int(t.get("total_bytes")),
            transferred_bytes=_int(t.get("transferred_bytes")), message=str(t.get("message") or "")[:300],
            level="full" if full else "anonymous", stopped_json=json.dumps(_stopped(t.get("stopped"), full), ensure_ascii=False),
            received_at=_now()))
        stored += 1
    db.commit()
    return {"ok": True, "stored": stored}


class InventoryIn(BaseModel):
    inventory: dict[str, Any] = Field(default_factory=dict)


@agent_router.post("/inventory")
def agent_inventory(payload: InventoryIn, dev: CentralDevice = Depends(agent_device), db: Session = Depends(get_db)):
    """2.5.3: the device's software inventory (inventory.py), checked against the vulnerability database by the
    console's minute timer."""
    from backend.app.inventory import inventory_hash

    inv = payload.inventory
    raw = json.dumps(inv, ensure_ascii=False, default=str)
    if len(raw) > 4 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="inventory too large")
    if not isinstance(inv.get("packages", []), list) or not isinstance(inv.get("bundled", []), list):
        raise HTTPException(status_code=400, detail="bad inventory")
    inv["hash"] = inventory_hash(inv)  # the console's own hash of what it stores
    dev = db.merge(dev)
    vulnscan.store_inventory(db, dev, inv)
    db.commit()
    return {"ok": True, "packages": len(inv.get("packages") or []), "hash": inv["hash"]}


@agent_router.get("/state")
def agent_state(dev: CentralDevice = Depends(agent_device), db: Session = Depends(get_db)):
    group = db.get(CentralGroup, dev.group_id) if dev.group_id else None
    data = st.build(dev.device_id, dev.desired_serial, group, get_config_manager().config.central.checkin_minutes,
                    inherit.load(dev.overrides_json))
    return {"state": data.decode("utf-8"), "signature": st.sign(data)}


class AppliedIn(BaseModel):
    serial: int
    ok: bool
    reason: str = Field(default="", max_length=500)
    compliance: list[dict[str, Any]] = Field(default_factory=list)


@agent_router.post("/applied")
def agent_applied(payload: AppliedIn, dev: CentralDevice = Depends(agent_device), db: Session = Depends(get_db)):
    dev = db.merge(dev)
    if payload.ok:
        dev.applied_serial = max(dev.applied_serial, payload.serial)
        monitor.resolve(db, dev, {"profile_rejected"})
        facts = json.loads(dev.facts_json or "{}")
        facts["compliance"] = payload.compliance[:50]
        facts["applied_serial"] = dev.applied_serial
        dev.facts_json = json.dumps(facts, ensure_ascii=False)
        if not payload.compliance:
            monitor.resolve(db, dev, {"not_compliant"})
    else:
        monitor.open_alert(db, dev, "profile_rejected", {"serial": payload.serial, "reason": payload.reason})
    monitor.commit(db)
    return {"ok": True}


class RenewIn(BaseModel):
    csr: str = Field(..., min_length=100, max_length=8000)


@agent_router.post("/renew")
def agent_renew(payload: RenewIn, request: Request, dev: CentralDevice = Depends(agent_device), db: Session = Depends(get_db)):
    try:
        cert = caf.sign_device_csr(payload.csr, dev.device_id, get_config_manager().config.central.device_cert_days)
    except caf.CAError as exc:
        raise HTTPException(status_code=400, detail={"code": "BAD_CSR", "message": str(exc)}) from exc
    dev = db.merge(dev)
    # 2.17: the certificate the device is using right now stays valid until it uses the new one. (Before, the last one
    # *issued* did: after two lost answers in a row that was a certificate the device never got.)
    dev.prev_cert_fingerprint = request.state.cert_fingerprint
    dev.cert_fingerprint = caf.fingerprint(cert)
    dev.cert_not_after = cert.not_valid_after_utc
    monitor.resolve(db, dev, {"cert_expiring"})
    monitor.commit(db)
    record_audit(action="central.device_cert_renewed", actor="central", resource_type="central_device",
                 resource_id=dev.device_id, details={"not_after": _iso(dev.cert_not_after)})
    return {"cert": caf.cert_pem(cert)}


class LeaveIn(BaseModel):
    reason: str = Field(default="local", max_length=32)


@agent_router.post("/leave")
def agent_leave(payload: LeaveIn, dev: CentralDevice = Depends(agent_device), db: Session = Depends(get_db)):
    dev = db.merge(dev)
    dev.status = "revoked"
    dev.revoked_at = _now()
    dev.revoked_by = "device:" + payload.reason
    monitor.resolve(db, dev, set(monitor.SEVERITY) - monitor.EVENT_KINDS)
    monitor.open_alert(db, dev, "device_left", {"reason": payload.reason})
    monitor.commit(db)
    record_audit(action="central.device_left", actor="device", severity="WARNING", resource_type="central_device",
                 resource_id=dev.device_id, details={"reason": payload.reason, "name": dev.name})
    return {"ok": True}


@agent_router.get("/avpacks/{engine}")
def agent_avpack(engine: str, _dev: CentralDevice = Depends(agent_device)):
    if engine not in packs.ENGINES or not packs.pack_file(engine).exists():
        raise HTTPException(status_code=404, detail="no package")
    return FileResponse(str(packs.pack_file(engine)), media_type="application/octet-stream")


@agent_router.get("/engines/{pack_id}")
def agent_engine(pack_id: str, _dev: CentralDevice = Depends(agent_device)):
    """2.10: the signed engine bundle (.kmavengine) of one antivirus engine container."""
    if not contract_pack_id_ok(pack_id) or not engines.bundle_file(pack_id).exists():
        raise HTTPException(status_code=404, detail="no engine bundle")
    return FileResponse(str(engines.bundle_file(pack_id)), media_type="application/octet-stream")


def contract_pack_id_ok(pack_id: str) -> bool:
    from backend.app.enginepack.contract import PACK_ID_RE

    return bool(PACK_ID_RE.match(pack_id or ""))


# ================================================================================================ admin API
router = APIRouter(prefix="/api/central", tags=["central-console"])


def _version(text: Any) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", str(text or ""))[:3])


def _group_view(g: CentralGroup, counts: dict[int, int]) -> dict[str, Any]:
    settings = json.loads(g.profile_json or "{}")
    return {"id": g.id, "name": g.name, "description": g.description, "settings": settings,
            "managed": profile.managed_keys(settings), "lockdown": g.lockdown,
            "exception_users": json.loads(g.exception_users_json or "[]"), "auto_remediate": g.auto_remediate,
            "av_central_updates": g.av_central_updates, "devices": counts.get(g.id, 0),
            "shared": shared.public(json.loads(g.shared_json or "{}")), "shared_draft": shared.public(json.loads(g.shared_draft_json or "{}")),
            "updated_at": _iso(g.updated_at), "updated_by": g.updated_by}


def _attention(dev: CentralDevice, alerts: list[CentralAlert]) -> str:
    sev = {a.severity for a in alerts if a.status in ("open", "acknowledged") and a.kind not in monitor.EVENT_KINDS}
    return "critical" if "critical" in sev else "warning" if "warning" in sev else "ok"


def _device_view(dev: CentralDevice, groups: dict[int, CentralGroup], alerts: list[CentralAlert]) -> dict[str, Any]:
    facts = json.loads(dev.facts_json or "{}")
    engines = facts.get("engines") or []
    ages = [e.get("db_age_hours") for e in engines if e.get("enabled") and e.get("db_age_hours") is not None]
    g = groups.get(dev.group_id or -1)
    ovr = inherit.load(dev.overrides_json)  # 2.8.7: the device's own settings change its effective lockdown too
    return {
        "id": dev.id, "device_id": dev.device_id, "name": dev.name, "role": dev.role, "status": dev.status,
        "state": monitor.device_state(dev), "group_id": dev.group_id, "group": g.name if g else "",
        "lockdown": inherit.effective(g, ovr)["lockdown"] if ovr else (g.lockdown if g else "off"),
        "overrides": len(ovr), "version": facts.get("version", ""), "hostname": facts.get("hostname", ""),
        "ready": facts.get("ready"), "problems": facts.get("problems", []), "last_seen": _iso(dev.last_seen_at),
        "last_ip": dev.last_ip, "enrolled_at": _iso(dev.enrolled_at), "engines_enabled": sum(1 for e in engines if e.get("enabled")),
        "engines_healthy": sum(1 for e in engines if e.get("enabled") and e.get("health") == "healthy"),
        "oldest_db_hours": max(ages) if ages else None, "threats_24h": facts.get("threats_24h", 0),
        "transfers_24h": facts.get("transfers_24h", 0), "compliance": facts.get("compliance", []),
        "in_sync": dev.applied_serial >= dev.desired_serial, "override_until": facts.get("override_until", ""),
        "alerts": sum(1 for a in alerts if a.status == "open"), "attention": _attention(dev, alerts),
        "cert_not_after": _iso(dev.cert_not_after), "notes": dev.notes,
    }


def _alerts_by_device(db: Session) -> dict[int, list[CentralAlert]]:
    out: dict[int, list[CentralAlert]] = {}
    for a in db.query(CentralAlert).filter(CentralAlert.status.in_(["open", "acknowledged"])).all():
        if a.device_pk is not None:
            out.setdefault(a.device_pk, []).append(a)
    return out


def _setting_labels(keys: Iterable[str]) -> dict[str, dict[str, str]]:
    """Names of settings for a list of differences; objects of a group ("shared.…") are named by the page itself."""
    found = [x for x in profile.labels([k for k in keys if not str(k).startswith("shared.")]) if x["fa"] != x["key"]]
    return {lang: {x["key"]: x[lang] for x in found} for lang in ("fa", "en")}


def _alert_view(a: CentralAlert, devs: dict[int, CentralDevice]) -> dict[str, Any]:
    d = devs.get(a.device_pk or -1)
    detail = json.loads(a.detail_json or "{}")
    if a.kind == "not_compliant":
        detail["labels"] = _setting_labels(detail.get("settings") or [])
    return {"id": a.id, "kind": a.kind, "severity": a.severity, "status": a.status, "detail": detail,
            "device_id": d.id if d else None, "device": d.name if d else "", "opened_at": _iso(a.opened_at),
            "last_seen_at": _iso(a.last_seen_at), "resolved_at": _iso(a.resolved_at),
            "acknowledged_by": a.acknowledged_by, "event": a.kind in monitor.EVENT_KINDS}


@router.get("/overview")
def api_overview(_admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    devices = db.query(CentralDevice).filter(CentralDevice.status == "active").all()
    groups = {g.id: g for g in db.query(CentralGroup).all()}
    by_dev = _alerts_by_device(db)
    views = [_device_view(d, groups, by_dev.get(d.id, [])) for d in devices]
    open_alerts = db.query(CentralAlert).filter(CentralAlert.status == "open").all()
    devmap = {d.id: d for d in devices}
    versions: dict[str, int] = {}
    for v in views:
        versions[v["version"] or "?"] = versions.get(v["version"] or "?", 0) + 1
    sev = {"critical": 0, "warning": 0, "info": 0}
    for a in open_alerts:
        sev[a.severity] = sev.get(a.severity, 0) + 1
    order = {"critical": 0, "warning": 1, "info": 2}
    return {
        "devices": len(views), "online": sum(1 for v in views if v["state"] == "online"),
        "offline": sum(1 for v in views if v["state"] in ("offline", "never")),
        "off": sum(1 for v in views if v["state"] == "off"),  # 2.8.8: shut down on purpose
        "attention": sum(1 for v in views if v["attention"] != "ok"),
        "not_ready": sum(1 for v in views if v["ready"] is False),
        "stale_db": sum(1 for v in views if (v["oldest_db_hours"] or 0) > get_config_manager().config.central.stale_db_hours),
        "out_of_sync": sum(1 for v in views if not v["in_sync"] or v["compliance"]),
        "threats_24h": sum(int(v["threats_24h"] or 0) for v in views),
        "transfers_24h": sum(int(v["transfers_24h"] or 0) for v in views),
        "alerts": sev, "versions": versions, "groups": len(groups),
        "needs_attention": sorted([v for v in views if v["attention"] != "ok"], key=lambda v: (order[v["attention"]], v["name"]))[:12],
        "recent_alerts": [_alert_view(a, devmap) for a in sorted(open_alerts, key=lambda a: (order.get(a.severity, 3), -(a.id)))[:10]],
        "ca_ready": caf.is_initialised(),
        "console_disk": _safe_disk(),  # 2.8.4
    }


def _safe_disk() -> dict[str, Any]:
    try:
        return monitor.console_disk()
    except OSError:
        return {}


@router.get("/devices")
def api_devices(include_removed: bool = False, _admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    q = db.query(CentralDevice)
    if not include_removed:
        q = q.filter(CentralDevice.status == "active")
    groups = {g.id: g for g in db.query(CentralGroup).all()}
    by_dev = _alerts_by_device(db)
    return [_device_view(d, groups, by_dev.get(d.id, [])) for d in q.order_by(CentralDevice.name).all()]


def _get_device(db: Session, dev_id: int) -> CentralDevice:
    dev = db.get(CentralDevice, dev_id)
    if dev is None:
        raise HTTPException(status_code=404, detail="Device not found")
    return dev


@router.get("/devices/{dev_id}")
def api_device(dev_id: int, _admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    dev = _get_device(db, dev_id)
    groups = {g.id: g for g in db.query(CentralGroup).all()}
    alerts = db.query(CentralAlert).filter(CentralAlert.device_pk == dev.id).order_by(CentralAlert.id.desc()).limit(50).all()
    since = _now() - timedelta(hours=48)
    hist = (db.query(CentralCheckin).filter(CentralCheckin.device_pk == dev.id, CentralCheckin.at >= since)
            .order_by(CentralCheckin.at).all())
    view = _device_view(dev, groups, [a for a in alerts if a.status in ("open", "acknowledged")])
    view["facts"] = json.loads(dev.facts_json or "{}")
    view["compliance_labels"] = _setting_labels(str(c.get("key", "")) for c in view["compliance"])
    view["alert_list"] = [_alert_view(a, {dev.id: dev}) for a in alerts]
    view["history"] = [{"at": _iso(h.at), "ready": h.ready, "threats": h.threats, "transfers": h.transfers} for h in hist]
    view["desired_serial"] = dev.desired_serial
    view["applied_serial"] = dev.applied_serial
    return view


class DeviceUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    group_id: int | None = None
    notes: str | None = Field(default=None, max_length=512)
    clear_group: bool = False


@router.put("/devices/{dev_id}")
def api_update_device(dev_id: int, payload: DeviceUpdate, admin: CurrentUser = Depends(central_admin),
                      db: Session = Depends(get_db)):
    dev = _get_device(db, dev_id)
    changes: dict[str, Any] = {}
    if payload.name is not None and payload.name.strip() != dev.name:
        changes["name"] = dev.name = payload.name.strip()
    if payload.notes is not None:
        dev.notes = payload.notes.strip()
    new_group = None if payload.clear_group else payload.group_id
    if payload.clear_group or (payload.group_id is not None and payload.group_id != dev.group_id):
        if new_group is not None and db.get(CentralGroup, new_group) is None:
            raise HTTPException(status_code=400, detail="Group not found")
        changes["group_id"] = dev.group_id = new_group
        dev.desired_serial = next_serial(db)
    db.commit()
    if changes:
        record_audit(action="central.device_updated", actor=admin.username, resource_type="central_device",
                     resource_id=dev.device_id, details=changes)
    return {"ok": True}


@router.post("/devices/{dev_id}/reapply")
def api_reapply(dev_id: int, admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    """Sends the group profile again: a device in lockdown "off" gets its locally changed settings put back."""
    dev = _get_device(db, dev_id)
    dev.desired_serial = next_serial(db)
    db.commit()
    record_audit(action="central.device_reapply", actor=admin.username, severity="WARNING",
                 resource_type="central_device", resource_id=dev.device_id)
    return {"ok": True, "desired_serial": dev.desired_serial}


# ------------------------------------------------------------------------------------------ 2.8.7 inheritance
@router.get("/devices/{dev_id}/settings")
def api_device_settings(dev_id: int, _admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    """Every manageable setting of one device and where its value comes from (group, this device, local, nobody)."""
    dev = _get_device(db, dev_id)
    group = db.get(CentralGroup, dev.group_id) if dev.group_id else None
    out = inherit.view(group, inherit.load(dev.overrides_json))
    out.update(group_id=dev.group_id, in_sync=dev.applied_serial >= dev.desired_serial,
               compliance=json.loads(dev.facts_json or "{}").get("compliance", []))
    return out


class OverrideIn(BaseModel):
    key: str = Field(..., min_length=3, max_length=80)
    mode: str = Field(..., pattern=r"^(value|local|inherit)$")
    value: Any = None


@router.put("/devices/{dev_id}/settings")
def api_device_override(dev_id: int, payload: OverrideIn, request: Request, admin: CurrentUser = Depends(central_admin),
                        db: Session = Depends(get_db)):
    """Breaks the inheritance of one setting on one device (``value`` or ``local``) or restores it (``inherit``)."""
    dev = _get_device(db, dev_id)
    if dev.status != "active":
        raise HTTPException(status_code=409, detail={"code": "REMOVED", "message": "This device was removed from the console"})
    ovr = inherit.load(dev.overrides_json)
    before = ovr.get(payload.key)
    if payload.mode == "inherit":
        if inherit.field(payload.key) is None:
            raise HTTPException(status_code=400, detail={"code": "BAD_KEY", "message": f"{payload.key} cannot be managed centrally"})
        ovr.pop(payload.key, None)
    else:
        try:
            ovr[payload.key] = inherit.clean(payload.key, payload.mode, payload.value)
        except inherit.OverrideError as exc:
            raise HTTPException(status_code=400, detail={"code": "BAD_VALUE", "message": str(exc)}) from exc
    after = ovr.get(payload.key)
    if before != after:
        dev.overrides_json = inherit.dump(ovr)
        dev.desired_serial = next_serial(db)
    db.commit()
    if before != after:
        group = db.get(CentralGroup, dev.group_id) if dev.group_id else None
        record_audit(action="central.device_setting", actor=admin.username, severity="WARNING", resource_type="central_device",
                     resource_id=dev.device_id, source_ip=client_ip(request),
                     details={"device": dev.name, "key": payload.key, "mode": payload.mode, "before": before, "after": after,
                              "group": group.name if group else ""})
    return {"ok": True, "changed": before != after, "desired_serial": dev.desired_serial}


@router.post("/devices/{dev_id}/settings/reset")
def api_device_override_reset(dev_id: int, request: Request, admin: CurrentUser = Depends(central_admin),
                              db: Session = Depends(get_db)):
    """Every setting of the device back to its group (all its own settings removed)."""
    dev = _get_device(db, dev_id)
    ovr = inherit.load(dev.overrides_json)
    if ovr:
        dev.overrides_json = "{}"
        dev.desired_serial = next_serial(db)
        db.commit()
        record_audit(action="central.device_setting", actor=admin.username, severity="WARNING", resource_type="central_device",
                     resource_id=dev.device_id, source_ip=client_ip(request),
                     details={"device": dev.name, "reset": sorted(ovr)})
    return {"ok": True, "removed": len(ovr)}


@router.post("/devices/{dev_id}/remove")
def api_remove(dev_id: int, admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    """Like removing a host from vCenter: the device becomes fully local again at its next check-in."""
    dev = _get_device(db, dev_id)
    if dev.status == "active":
        dev.status = "revoked"
        dev.revoked_at = _now()
        dev.revoked_by = admin.username
        monitor.resolve(db, dev, set(monitor.SEVERITY))
        monitor.commit(db)
        record_audit(action="central.device_removed", actor=admin.username, severity="WARNING",
                     resource_type="central_device", resource_id=dev.device_id, details={"name": dev.name})
    return {"ok": True}


@router.delete("/devices/{dev_id}")
def api_delete_device(dev_id: int, admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    dev = _get_device(db, dev_id)
    if dev.status == "active":
        raise HTTPException(status_code=409, detail={"code": "STILL_ACTIVE", "message": "Remove the device first"})
    record_audit(action="central.device_deleted", actor=admin.username, severity="WARNING",
                 resource_type="central_device", resource_id=dev.device_id, details={"name": dev.name})
    db.delete(dev)
    db.commit()
    return {"ok": True}


class EmergencyIn(BaseModel):
    request_code: str = Field(..., min_length=8, max_length=12)
    action: str = Field(..., pattern=r"^(unlock|disconnect)$")
    hours: int = Field(default=2, ge=1, le=st.EMERGENCY_MAX_HOURS)
    reason: str = Field(..., min_length=3, max_length=300)


@router.post("/devices/{dev_id}/emergency")
def api_emergency(dev_id: int, payload: EmergencyIn, request: Request, admin: CurrentUser = Depends(central_admin),
                  db: Session = Depends(get_db)):
    dev = _get_device(db, dev_id)
    if dev.status != "active":
        raise HTTPException(status_code=409, detail={"code": "REMOVED", "message": "The device was removed"})
    if len(st.normalize(payload.request_code)) != 8:
        raise HTTPException(status_code=400, detail={"code": "BAD_REQUEST_CODE", "message": "The request code has 8 characters"})
    secret = get_config_manager().decrypt_value(dev.emergency_secret).decode("ascii")
    action = "U" if payload.action == "unlock" else "D"
    hours = payload.hours if action == "U" else 1
    answer = st.answer_code(secret, dev.device_id, payload.request_code, action, hours)
    record_audit(action="central.emergency_code_issued", actor=admin.username, severity="CRITICAL",
                 resource_type="central_device", resource_id=dev.device_id, source_ip=client_ip(request),
                 details={"name": dev.name, "action": payload.action, "hours": hours, "reason": payload.reason})
    return {"answer": answer, "action": payload.action, "hours": hours}


# ------------------------------------------------------------------------------------------ connect codes
class ConnectCodeIn(BaseModel):
    name: str = Field(default="", max_length=128)
    group_id: int | None = None
    hours: int | None = Field(default=None, ge=1, le=168)


def _code_status(r: CentralConnectCode, now: datetime) -> str:
    return "expired" if r.status == "open" and (_aware(r.expires_at) or now) < now else r.status


@router.get("/connect-codes")
def api_connect_codes(scope: str = "all", limit: int = 200, _admin: CurrentUser = Depends(central_admin),
                      db: Session = Depends(get_db)):
    """2.8.6: ``scope=active`` the codes that still work (waiting for a device), ``history`` the ones that are done
    (used, expired, cancelled; newest first), ``all`` both (the 2.5 list). A used code names its device and what
    became of it, so a code whose device never checked in stands out."""
    if scope not in ("all", "active", "history"):
        raise HTTPException(status_code=400, detail="scope must be all, active or history")
    now = _now()
    rows = db.query(CentralConnectCode).order_by(CentralConnectCode.id.desc()).limit(max(1, min(limit, 1000)) * 2).all()
    groups = {g.id: g.name for g in db.query(CentralGroup).all()}
    devs = {d.device_id: d for d in db.query(CentralDevice).filter(
        CentralDevice.device_id.in_([r.used_by_device for r in rows if r.used_by_device])).all()} if rows else {}
    out = []
    for r in rows:
        status = _code_status(r, now)
        if (scope == "active" and status != "open") or (scope == "history" and status == "open"):
            continue
        dev = devs.get(r.used_by_device)
        exp = _aware(r.expires_at)
        out.append({
            "id": r.id, "name": r.name, "group": groups.get(r.group_id or -1, ""), "created_by": r.created_by,
            "created_at": _iso(r.created_at), "expires_at": _iso(r.expires_at), "used_at": _iso(r.used_at),
            "device": r.used_by_device, "device_pk": dev.id if dev else None, "device_name": dev.name if dev else "",
            "device_state": monitor.device_state(dev, now) if dev else ("gone" if r.used_by_device else ""),
            "status": status, "closed_by": r.closed_by, "closed_at": _iso(r.closed_at or (r.expires_at if status == "expired" else None)),
            "seconds_left": max(0, int((exp - now).total_seconds())) if status == "open" and exp else 0,
            "late_tries": r.late_tries or 0, "last_try_at": _iso(r.last_try_at), "last_try_ip": r.last_try_ip,
        })
        if len(out) >= limit:
            break
    return out


@router.post("/connect-codes/cancel-open")
def api_cancel_open_codes(request: Request, admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    """2.8.6: cancels every code that still works (e.g. after a code was shared by mistake)."""
    now = _now()
    rows = [r for r in db.query(CentralConnectCode).filter(CentralConnectCode.status == "open").all()
            if _code_status(r, now) == "open"]
    for r in rows:
        r.status, r.closed_by, r.closed_at = "cancelled", admin.username, now
    db.commit()
    if rows:
        record_audit(action="central.connect_code_cancelled", actor=admin.username, severity="WARNING",
                     resource_type="central_connect_code", resource_id=",".join(str(r.id) for r in rows),
                     source_ip=client_ip(request), details={"count": len(rows), "all_open": True})
    return {"ok": True, "cancelled": len(rows)}


@router.post("/connect-codes")
def api_new_connect_code(payload: ConnectCodeIn, request: Request, admin: CurrentUser = Depends(central_admin),
                         db: Session = Depends(get_db)):
    if not caf.is_initialised():
        raise HTTPException(status_code=409, detail={"code": "CA_MISSING", "message":
                            "The console's certificate authority is missing. On the console run: sudo kiosk-mav-ctl central-init"})
    if payload.group_id is not None and db.get(CentralGroup, payload.group_id) is None:
        raise HTTPException(status_code=400, detail="Group not found")
    cfg = get_config_manager().config.central
    raw = "".join(secrets.choice(CODE_ALPHABET) for _ in range(16))
    code = "-".join(raw[i:i + 4] for i in range(0, 16, 4))
    hours = payload.hours or cfg.connect_code_hours
    row = CentralConnectCode(code_hash=_code_hash(code), name=payload.name.strip(), group_id=payload.group_id,
                             status="open", created_by=admin.username, created_at=_now(),
                             expires_at=_now() + timedelta(hours=hours))
    db.add(row)
    db.commit()
    addr = console_address()
    host = f"[{addr}]" if ":" in addr and not addr.startswith("[") else addr
    text = f"kmav://{host}:{cfg.agent_port}/{code}#{caf.ca_fingerprint()}"
    record_audit(action="central.connect_code_created", actor=admin.username, severity="WARNING",
                 resource_type="central_connect_code", resource_id=str(row.id), source_ip=client_ip(request),
                 details={"name": row.name, "group_id": row.group_id, "hours": hours})
    return {"id": row.id, "connect_code": text, "expires_at": _iso(row.expires_at), "address": addr,
            "port": cfg.agent_port}


@router.delete("/connect-codes/{code_id}")
def api_cancel_code(code_id: int, admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    row = db.get(CentralConnectCode, code_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Not found")
    if row.status == "open":
        row.status = "cancelled"
        row.closed_by = admin.username
        row.closed_at = _now()
        db.commit()
        record_audit(action="central.connect_code_cancelled", actor=admin.username, resource_type="central_connect_code",
                     resource_id=str(row.id), details={"name": row.name})
    return {"ok": True, "status": row.status}


# ------------------------------------------------------------------------------------------ groups
@router.get("/profile-schema")
def api_profile_schema(_admin: CurrentUser = Depends(central_admin)):
    return {"fields": profile.schema(), "lockdown_modes": list(st.LOCKDOWN_MODES)}


def _group_counts(db: Session) -> dict[int, int]:
    out: dict[int, int] = {}
    for d in db.query(CentralDevice).filter(CentralDevice.status == "active").all():
        if d.group_id:
            out[d.group_id] = out.get(d.group_id, 0) + 1
    return out


@router.get("/groups")
def api_groups(_admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    counts = _group_counts(db)
    own: dict[int, list[str]] = {}  # 2.8.7: devices of each group that have settings of their own
    for d in db.query(CentralDevice).filter(CentralDevice.status == "active", CentralDevice.overrides_json != "{}").all():
        if d.group_id and inherit.load(d.overrides_json):
            own.setdefault(d.group_id, []).append(d.name)
    out = []
    for g in db.query(CentralGroup).order_by(CentralGroup.name).all():
        v = _group_view(g, counts)
        v["devices_with_own_settings"] = sorted(own.get(g.id, []))
        out.append(v)
    return out


class GroupIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    description: str = Field(default="", max_length=512)
    settings: dict[str, Any] = Field(default_factory=dict)
    lockdown: str = Field(default="off", pattern=r"^(off|normal|strict)$")
    exception_users: list[str] = Field(default_factory=list, max_length=50)
    auto_remediate: bool = False
    av_central_updates: bool = False


def _clean_group(payload: GroupIn) -> dict[str, Any]:
    try:
        settings = profile.clean_settings(payload.settings)
    except profile.ProfileError as exc:
        raise HTTPException(status_code=400, detail={"code": "BAD_PROFILE", "message": str(exc)}) from exc
    users = []
    for u in payload.exception_users:
        u = u.strip()
        if not u:
            continue
        if not re.match(r"^[A-Za-z0-9._@\\-]{1,128}$", u):
            raise HTTPException(status_code=400, detail={"code": "BAD_USER", "message": f"Not a user name: {u[:40]}"})
        if u not in users:
            users.append(u)
    return {"name": payload.name.strip(), "description": payload.description.strip(),
            "profile_json": json.dumps(settings, ensure_ascii=False), "lockdown": payload.lockdown,
            "exception_users_json": json.dumps(users), "auto_remediate": payload.auto_remediate,
            "av_central_updates": payload.av_central_updates}


def _bump_group(db: Session, group_id: int) -> int:
    n = 0
    serial = next_serial(db)
    for d in db.query(CentralDevice).filter(CentralDevice.group_id == group_id, CentralDevice.status == "active").all():
        d.desired_serial = serial
        n += 1
    return n


@router.post("/groups")
def api_create_group(payload: GroupIn, admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    vals = _clean_group(payload)
    if db.query(CentralGroup).filter(CentralGroup.name == vals["name"]).first():
        raise HTTPException(status_code=409, detail={"code": "NAME_TAKEN", "message": "A group with this name exists"})
    g = CentralGroup(**vals, created_at=_now(), updated_at=_now(), updated_by=admin.username)
    db.add(g)
    db.commit()
    record_audit(action="central.group_created", actor=admin.username, severity="WARNING", resource_type="central_group",
                 resource_id=str(g.id), details={"name": g.name, "lockdown": g.lockdown,
                                                 "settings": profile.managed_keys(json.loads(g.profile_json))})
    return _group_view(g, {})


@router.put("/groups/{group_id}")
def api_update_group(group_id: int, payload: GroupIn, admin: CurrentUser = Depends(central_admin),
                     db: Session = Depends(get_db)):
    g = db.get(CentralGroup, group_id)
    if g is None:
        raise HTTPException(status_code=404, detail="Group not found")
    vals = _clean_group(payload)
    other = db.query(CentralGroup).filter(CentralGroup.name == vals["name"], CentralGroup.id != g.id).first()
    if other:
        raise HTTPException(status_code=409, detail={"code": "NAME_TAKEN", "message": "A group with this name exists"})
    for k, v in vals.items():
        setattr(g, k, v)
    g.updated_at = _now()
    g.updated_by = admin.username
    n = _bump_group(db, g.id)
    db.commit()
    record_audit(action="central.group_updated", actor=admin.username, severity="WARNING", resource_type="central_group",
                 resource_id=str(g.id), details={"name": g.name, "lockdown": g.lockdown, "devices": n,
                                                 "settings": profile.managed_keys(json.loads(g.profile_json))})
    return _group_view(g, _group_counts(db))


@router.delete("/groups/{group_id}")
def api_delete_group(group_id: int, admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    g = db.get(CentralGroup, group_id)
    if g is None:
        raise HTTPException(status_code=404, detail="Group not found")
    serial = next_serial(db)
    for d in db.query(CentralDevice).filter(CentralDevice.group_id == g.id).all():
        d.group_id = None
        d.desired_serial = serial
    name = g.name
    db.delete(g)
    db.commit()
    record_audit(action="central.group_deleted", actor=admin.username, severity="WARNING", resource_type="central_group",
                 resource_id=str(group_id), details={"name": name})
    return {"ok": True}


# ------------------------------------------------------------------ 2.17: a group's roles, destinations and engines
class SetupIn(BaseModel):
    command: int
    setup: dict[str, Any]


@agent_router.post("/setup")
def agent_setup(payload: SetupIn, dev: CentralDevice = Depends(agent_device), db: Session = Depends(get_db)):
    """What ``setup.export`` was asked for. Only the asked device may answer, once, and it only becomes a draft."""
    from backend.app.db import CentralCommand

    c = db.get(CentralCommand, payload.command)
    if c is None or c.device_pk != dev.id or c.kind != "setup.export" or c.status not in ("sent", "queued"):
        raise HTTPException(status_code=404, detail="not asked for")
    args = json.loads(c.args_json or "{}")
    g = db.get(CentralGroup, int(args.get("group") or 0))
    if g is None:
        raise HTTPException(status_code=404, detail="the group is gone")
    try:
        doc = shared.clean({k: v for k, v in payload.setup.items() if k in (args.get("parts") or [])})
    except shared.SharedError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    g.shared_draft_json = json.dumps(shared.seal(doc, [json.loads(g.shared_json or "{}")]), ensure_ascii=False)
    db.commit()
    return {"ok": True}


class TakeSetupIn(BaseModel):
    device: int
    parts: list[Literal["formats", "destinations", "roles", "engines"]] = Field(..., min_length=1, max_length=4)
    passwords: bool = False


@router.post("/groups/{group_id}/setup/take")
def api_take_setup(group_id: int, payload: TakeSetupIn, admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    """Asks a device for its roles, destinations and engines; they become this group's draft. Progress: /commands/{id}."""
    g = db.get(CentralGroup, group_id)
    if g is None:
        raise HTTPException(status_code=404, detail="Group not found")
    dev = _get_device(db, payload.device)
    if dev.status != "active" or monitor.device_state(dev) != "online":
        raise HTTPException(status_code=409, detail={"code": "NOT_ONLINE", "message": "This device is not connected right now"})
    if _version(json.loads(dev.facts_json or "{}").get("version")) < (2, 17):
        raise HTTPException(status_code=409, detail={"code": "TOO_OLD", "message": "This device needs Kiosk-MAV 2.17 or newer"})
    row = queue_command(db, dev, "setup.export", {"group": g.id, "parts": payload.parts, "passwords": payload.passwords}, admin.username)
    record_audit(action="central.setup_requested", actor=admin.username, severity="WARNING", resource_type="central_group",
                 resource_id=str(g.id), details={"name": g.name, "device": dev.name, "parts": payload.parts, "passwords": payload.passwords})
    return {"id": row.id, "status": row.status}


class GroupSetupIn(BaseModel):
    setup: dict[str, Any]


@router.put("/groups/{group_id}/setup")
def api_put_setup(group_id: int, payload: GroupSetupIn, admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    """The objects every device of the group gets from now on (usually the draft, without what was unticked)."""
    g = db.get(CentralGroup, group_id)
    if g is None:
        raise HTTPException(status_code=404, detail="Group not found")
    before = json.loads(g.shared_json or "{}")
    try:
        doc = shared.clean(payload.setup)
    except shared.SharedError as exc:
        code, _, _rest = str(exc).partition(":")
        raise HTTPException(status_code=400, detail={"code": code if code.isupper() else "BAD_SETUP", "message": str(exc)}) from exc
    doc = shared.seal(doc, [json.loads(g.shared_draft_json or "{}"), before])
    g.shared_json = json.dumps(doc, ensure_ascii=False)
    g.shared_draft_json = "{}"
    g.updated_at, g.updated_by = _now(), admin.username
    n = _bump_group(db, g.id)
    db.commit()
    record_audit(action="central.group_setup_updated", actor=admin.username, severity="WARNING", resource_type="central_group",
                 resource_id=str(g.id), details={"name": g.name, "devices": n, "before": shared.managed_names(before), "now": shared.managed_names(doc)})
    return _group_view(g, _group_counts(db))


@router.delete("/groups/{group_id}/setup/draft")
def api_drop_setup_draft(group_id: int, _admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    g = db.get(CentralGroup, group_id)
    if g is None:
        raise HTTPException(status_code=404, detail="Group not found")
    g.shared_draft_json = "{}"
    db.commit()
    return _group_view(g, _group_counts(db))


# ------------------------------------------------------------------------------------------ alerts
@router.get("/alerts")
def api_alerts(response: Response, page: listing.Listing = Depends(), status: str = "active",
               _admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    q = page.period(db.query(CentralAlert), CentralAlert.opened_at)
    if status == "active":
        q = q.filter(CentralAlert.status.in_(["open", "acknowledged"]))
    elif status in ("open", "acknowledged", "resolved"):
        q = q.filter(CentralAlert.status == status)
    devs = {d.id: d for d in db.query(CentralDevice).all()}
    rows = page.page(q.order_by(CentralAlert.id.desc()), response)
    return [_alert_view(a, devs) for a in rows]


@router.post("/alerts/{alert_id}/ack")
def api_ack(alert_id: int, admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    a = db.get(CentralAlert, alert_id)
    if a is None:
        raise HTTPException(status_code=404, detail="Not found")
    if a.status == "open":
        if a.kind in monitor.EVENT_KINDS:  # an event is done once someone has seen it
            a.status = "resolved"
            a.resolved_at = _now()
        else:
            a.status = "acknowledged"
        a.acknowledged_by = admin.username
        a.acknowledged_at = _now()
        db.commit()
        record_audit(action="central.alert_acknowledged", actor=admin.username, resource_type="central_alert",
                     resource_id=str(a.id), details={"kind": a.kind})
    return {"ok": True}


# ------------------------------------------------------------------------------------------ monitoring (2.8.8)
THREAT_STATUSES = ("aborted_malware", "aborted_spoof")


def _event_view(e: Any, devs: dict[int, CentralDevice]) -> dict[str, Any]:
    d = devs.get(e.device_pk)
    return {"id": e.id, "kind": e.kind, "at": _iso(e.at), "source": e.source, "detail": json.loads(e.detail_json or "{}"),
            "device_id": e.device_pk, "device": d.name if d else ""}


def _transfer_view(t: Any, devs: dict[int, CentralDevice], with_files: bool = False) -> dict[str, Any]:
    d = devs.get(t.device_pk)
    v = {"id": t.id, "device_id": t.device_pk, "device": d.name if d else "", "status": t.status,
         "started_at": _iso(t.started_at), "finished_at": _iso(t.finished_at), "user": t.username, "project": t.project,
         "destination": t.destination, "usb": t.usb, "total_files": t.total_files, "clean_files": t.clean_files,
         "infected_files": t.infected_files, "blocked_files": t.blocked_files, "skipped_files": t.skipped_files,
         "total_bytes": t.total_bytes, "transferred_bytes": t.transferred_bytes, "message": t.message, "level": t.level,
         "threat": t.status in THREAT_STATUSES or t.infected_files > 0}
    if with_files:
        v["stopped"] = json.loads(t.stopped_json or "[]")
    return v


@router.get("/monitoring")
def api_monitoring(range_: str = Query("24h", alias="range"), group: int = 0, tz: int = 0,
                   _admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    """2.9.1: the fleet dashboard (central/dashboard.py): state now, availability over the chosen period
    (24h / 7d / 30d) without planned shutdowns, outages, unexpected shutdowns and transfers, with the period
    before for comparison. ``group`` 0 = every device, -1 = devices without a group. ``tz`` is the browser's
    ``getTimezoneOffset()`` (minutes), so hours and days are the viewer's own."""
    from backend.app.central import dashboard

    return dashboard.build(db, range_ if isinstance(range_, str) else "24h", group, tz)


@router.get("/events")
def api_events(response: Response, page: listing.Listing = Depends(), device: int | None = None, kind: str = "",
               _admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    from backend.app.db import CentralEvent

    q = page.period(db.query(CentralEvent), CentralEvent.at)
    if device:
        q = q.filter(CentralEvent.device_pk == device)
    if kind == "unexpected":
        q = q.filter(CentralEvent.kind.in_(["startup", "service_start"]),
                     or_(*[CentralEvent.detail_json.like(f'%"previous": "{x}"%') for x in ("unexpected", "service_crash")]))
    elif kind:
        q = q.filter(CentralEvent.kind == kind[:32])
    q = q.order_by(CentralEvent.at.desc(), CentralEvent.id.desc())
    if page.csv:
        names = {d.id: d.name for d in db.query(CentralDevice).all()}
        return listing.csv_file("kiosk-mav-device-events.csv", ["time", "device", "event", "source", "details"],
                                q.limit(listing.CSV_MAX),
                                lambda e: [e.at, names.get(e.device_pk, ""), e.kind, e.source, e.detail_json])
    rows = page.page(q, response)
    devs = {d.id: d for d in db.query(CentralDevice).filter(CentralDevice.id.in_({e.device_pk for e in rows} or {-1})).all()}
    return [_event_view(e, devs) for e in rows]


def _transfer_query(db: Session, page: listing.Listing, device: int | None, status: str, q: str):
    from backend.app.db import CentralTransfer

    qq = page.period(db.query(CentralTransfer), CentralTransfer.finished_at)
    if device:
        qq = qq.filter(CentralTransfer.device_pk == device)
    if status == "threats":
        qq = qq.filter(or_(CentralTransfer.status.in_(THREAT_STATUSES), CentralTransfer.infected_files > 0))
    elif status == "completed":
        qq = qq.filter(CentralTransfer.status == "completed", CentralTransfer.infected_files == 0)
    elif status == "failed":
        qq = qq.filter(CentralTransfer.status.in_(["failed", "aborted_user", "aborted_policy"]))
    if q.strip():
        like = listing.like(q[:64])
        qq = qq.filter(or_(*[c.ilike(like, escape="\\") for c in (
            CentralTransfer.username, CentralTransfer.project, CentralTransfer.destination, CentralTransfer.usb,
            CentralTransfer.stopped_json)]))
    return qq.order_by(CentralTransfer.finished_at.desc(), CentralTransfer.id.desc())


@router.get("/transfers")
def api_transfers(request: Request, response: Response, page: listing.Listing = Depends(), device: int | None = None,
                  status: str = "", q: str = "", admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    qq = _transfer_query(db, page, device, status, q)
    if page.csv:
        record_audit(action="admin.report_exported", actor=admin.username, resource_type="report", resource_id="transfers",
                     source_ip=client_ip(request), details={"query": str(request.url.query)[:500]})
        devs = {d.id: d for d in db.query(CentralDevice).all()}
        return listing.csv_file(
            "kiosk-mav-transfers.csv",
            ["finished_at", "started_at", "device", "status", "user", "project", "destination", "usb", "files",
             "clean", "infected", "blocked", "skipped", "bytes", "threats"],
            qq.limit(listing.CSV_MAX),
            lambda t: [_iso(t.finished_at), _iso(t.started_at), devs[t.device_pk].name if t.device_pk in devs else "",
                       t.status, t.username, t.project, t.destination, t.usb, t.total_files, t.clean_files,
                       t.infected_files, t.blocked_files, t.skipped_files, t.transferred_bytes,
                       "; ".join(sorted({x for f in json.loads(t.stopped_json or "[]") for x in f.get("threats", [])}))])
    rows = page.page(qq, response)
    total = int(response.headers["X-Total-Count"])
    devs = {d.id: d for d in db.query(CentralDevice).filter(CentralDevice.id.in_({t.device_pk for t in rows} or {-1})).all()}
    return {"total": total, "rows": [_transfer_view(t, devs) for t in rows],
            "transfer_reports": get_config_manager().config.central.transfer_reports}


@router.get("/transfers/{tid}")
def api_transfer(tid: int, _admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    from backend.app.db import CentralTransfer

    t = db.get(CentralTransfer, tid)
    if t is None:
        raise HTTPException(status_code=404, detail="Transfer not found")
    d = db.get(CentralDevice, t.device_pk)
    return _transfer_view(t, {d.id: d} if d else {}, with_files=True)


# ------------------------------------------------------------------------------------------ antivirus updates
@router.get("/updates")
def api_updates(_admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    from backend.app.signing import key_id, load_private_key

    devices = db.query(CentralDevice).filter(CentralDevice.status == "active").all()
    use: dict[str, int] = {e: 0 for e in packs.ENGINES}
    for d in devices:
        for e in json.loads(d.facts_json or "{}").get("engines") or []:
            if e.get("type") in use and e.get("update_source") == "central":
                use[e["type"]] += 1
    import base64

    from backend.app.central import packbuilder
    from backend.app.signing import public_key_raw

    pub = load_private_key().public_key()
    return {"engines": [{"engine": e, "pack": packs.info(e), "devices_using": use.get(e, 0)} for e in packs.ENGINES],
            "trusted_keys": get_config_manager().config.fleet.trusted_public_keys,
            "console_key_id": key_id(pub),
            # 2.9.0: what a kiosk that is not connected to this console must trust to take a package built here
            "console_public_key": base64.b64encode(public_key_raw(pub)).decode("ascii"),
            "builds": packbuilder.list_builds()}


def _save_uploads(files: list[UploadFile], limit: int) -> tuple[Path, list[tuple[str, Path]]]:
    from backend.app.scanners import updates

    tmpdir = packs.root() / f".upload-{secrets.token_hex(6)}"
    tmpdir.mkdir(parents=True, mode=0o750)
    saved = []
    for i, up in enumerate(files):
        dest = tmpdir / f"{i}.bin"
        total = 0
        with dest.open("wb") as out:
            while chunk := up.file.read(1024 * 1024):
                total += len(chunk)
                if total > limit:
                    shutil.rmtree(tmpdir, ignore_errors=True)
                    raise HTTPException(status_code=413, detail=f"«{up.filename}» بزرگ‌تر از حد مجاز است.")
                out.write(chunk)
        saved.append((up.filename or "", dest))
    _ = updates
    return tmpdir, saved


@router.post("/updates/clamav/cvd")
def api_upload_cvd(files: list[UploadFile] = File(...), admin: CurrentUser = Depends(central_admin)):
    from backend.app.scanners import updates

    if not files or len(files) > updates.MAX_CVD_FILES:
        raise HTTPException(status_code=400, detail=f"۱ تا {updates.MAX_CVD_FILES} فایل در هر بار.")
    tmpdir, saved = _save_uploads(files, updates.MAX_CVD_BYTES)
    try:
        doc = packs.add_cvd_files(saved, admin.username)
    except updates.PackRejected as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    record_audit(action="central.avpack_published", actor=admin.username, severity="WARNING", resource_type="central_avpack",
                 resource_id="clamav", details={"label": doc["label"], "source": "cvd"})
    return doc


@router.post("/updates/{engine}/pack")
def api_upload_pack(engine: str, file: UploadFile = File(...), admin: CurrentUser = Depends(central_admin)):
    from backend.app.scanners import updates

    if engine not in packs.ENGINES:
        raise HTTPException(status_code=404, detail="Unknown engine")
    tmpdir, saved = _save_uploads([file], updates.MAX_PACK_BYTES)
    try:
        doc = packs.add_signed_pack(engine, saved[0][1], admin.username)
    except updates.PackNotNewer as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except updates.PackRejected as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    record_audit(action="central.avpack_published", actor=admin.username, severity="WARNING", resource_type="central_avpack",
                 resource_id=engine, details={"label": doc["label"], "source": "kmavpack", "org_key": doc.get("org_key_id")})
    return doc


# ------------------------------------------------------------------------------------ 2.10: engine containers
@router.get("/engines")
def api_engines(_admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    import shutil as _sh

    devices = db.query(CentralDevice).filter(CentralDevice.status == "active").all()
    running: dict[str, list[dict[str, Any]]] = {}
    for d in devices:
        for e in json.loads(d.facts_json or "{}").get("engines") or []:
            if e.get("type") == "pack" and e.get("runtime") == "container" and e.get("pack_id"):
                running.setdefault(str(e["pack_id"]), []).append(
                    {"device": d.name, "serial": e.get("serial"), "health": e.get("health", ""), "enabled": e.get("enabled")})
    items = engines.status()
    for it in items:
        it["devices"] = running.get(it["pack_id"], [])
    from datetime import datetime as _dt

    # 2.10.2: the schedule hour is the console's clock; the page says which zone that is
    return {"engines": items, "incus": bool(_sh.which("incus")), "tz": _dt.now().astimezone().strftime("%Z (UTC%z)")}


@router.post("/engines/{pack_id}/build")
def api_engine_build(pack_id: str, source: str = Form("upload"), files: list[UploadFile] | None = File(None),
                     admin: CurrentUser = Depends(central_admin)):
    """2.10: builds the engine container image (background) from the recipe and the uploaded inputs."""
    if source not in ("upload", "official", "console"):
        raise HTTPException(status_code=400, detail="منبع نامعتبر است.")
    try:
        engines.recipe(pack_id)
    except engines.BuildRejected:
        raise HTTPException(status_code=404, detail="Unknown engine") from None
    input_dir = None
    if files:
        tmpdir, saved = _save_uploads(files, engines.MAX_INPUT_BYTES)
        try:
            input_dir = engines.save_inputs(pack_id, saved)
        except engines.BuildRejected as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)
    try:
        job = engines.start_build(pack_id, input_dir, source, admin.username)
    except engines.BuildRejected as exc:
        if input_dir:
            shutil.rmtree(input_dir, ignore_errors=True)
        raise HTTPException(status_code=409, detail=str(exc)) from None
    record_audit(action="central.engine_build_started", actor=admin.username, severity="INFO", resource_type="engine_pack",
                 resource_id=pack_id, details={"source": source, "files": len(files or [])})
    return job


class AutoInstallIn(BaseModel):
    on: bool


class EngineScheduleIn(BaseModel):
    enabled: bool
    hour: int = 3
    every_days: int = 1
    source: str = "official"


@router.put("/engines/{pack_id}/schedule")
def api_engine_schedule(pack_id: str, payload: EngineScheduleIn, admin: CurrentUser = Depends(central_admin)):
    """2.10.1: rebuild this engine on a schedule (fresh database), reusing the files of the last build."""
    try:
        s = engines.set_schedule(pack_id, payload.enabled, payload.hour, payload.every_days, payload.source)
    except engines.BuildRejected as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    record_audit(action="central.engine_schedule", actor=admin.username, severity="WARNING", resource_type="engine_pack",
                 resource_id=pack_id, details={k: s[k] for k in ("enabled", "hour", "every_days", "source")})
    return s


@router.post("/engines/{pack_id}/refresh")
def api_engine_refresh(pack_id: str, admin: CurrentUser = Depends(central_admin)):
    """2.14: a new image from the last published one: only the vendor's update runs (no files needed)."""
    try:
        job = engines.start_build(pack_id, None, "kept", admin.username, mode="refresh")
    except engines.BuildRejected as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    record_audit(action="central.engine_build_started", actor=admin.username, severity="INFO", resource_type="engine_pack",
                 resource_id=pack_id, details={"source": "kept", "mode": "refresh"})
    return job


@router.post("/engines/{pack_id}/rebuild")
def api_engine_rebuild(pack_id: str, admin: CurrentUser = Depends(central_admin)):
    """2.14: a build from scratch with the files the console keeps (nothing to upload)."""
    try:
        missing = engines.missing_slots(pack_id)
        if missing:
            raise engines.BuildRejected("the console does not hold: " + ", ".join(missing))
        job = engines.start_build(pack_id, engines.kept_copy(pack_id), "kept", admin.username)
    except engines.BuildRejected as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    record_audit(action="central.engine_build_started", actor=admin.username, severity="INFO", resource_type="engine_pack",
                 resource_id=pack_id, details={"source": "kept", "mode": "full"})
    return job


@router.post("/engines/{pack_id}/cancel")
def api_engine_cancel(pack_id: str, admin: CurrentUser = Depends(central_admin)):
    """2.14: stops the running build or installer download of this engine."""
    from backend.app.central import vendorfetch

    try:
        engines.recipe(pack_id)
    except engines.BuildRejected:
        raise HTTPException(status_code=404, detail="Unknown engine") from None
    done = vendorfetch.cancel(pack_id) or engines.cancel_build(pack_id, admin.username)
    if not done:
        raise HTTPException(status_code=409, detail="nothing is running for this engine")
    return {"ok": True}


@router.post("/engines/{pack_id}/licence")
def api_engine_licence(pack_id: str, which: str = Form("current"), code: str = Form(""),
                       files: list[UploadFile] | None = File(None), admin: CurrentUser = Depends(central_admin)):
    """2.14: a licence (file or typed key) as the current licence (activated at once, nothing else is needed) or as
    the next licence (used when the current one ends)."""
    from backend.app.central import licences

    if which not in ("current", "next"):
        raise HTTPException(status_code=400, detail="which must be current or next")
    try:
        engines.recipe(pack_id)
    except engines.BuildRejected:
        raise HTTPException(status_code=404, detail="Unknown engine") from None
    tmpdir, saved = _save_uploads(files or [], 1024 * 1024) if files else (None, [])
    try:
        fn = licences.set_current if which == "current" else licences.set_next
        return fn(pack_id, saved, code, admin.username)
    except (licences.LicenceRejected, engines.BuildRejected) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    finally:
        if tmpdir:
            shutil.rmtree(tmpdir, ignore_errors=True)


@router.delete("/engines/{pack_id}/licence/next")
def api_engine_licence_next_clear(pack_id: str, admin: CurrentUser = Depends(central_admin)):
    from backend.app.central import licences

    try:
        licences.clear_next(pack_id, admin.username)
    except engines.BuildRejected:
        raise HTTPException(status_code=404, detail="Unknown engine") from None
    return {"ok": True}


class InstallerSourceIn(BaseModel):
    url: str = ""
    auto: bool = True
    sha256: str = Field(default="", max_length=100)  # 2.17: needed for an http address, checked whenever given


@router.put("/engines/{pack_id}/installer")
def api_engine_installer_source(pack_id: str, payload: InstallerSourceIn, admin: CurrentUser = Depends(central_admin)):
    """2.14: where the console downloads this engine's installer (the vendor's address, an internal mirror, or none)."""
    from backend.app.central import vendorfetch

    try:
        v = vendorfetch.set_source(pack_id, payload.url, payload.auto, payload.sha256)
    except (vendorfetch.FetchError, engines.BuildRejected) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    record_audit(action="central.engine_installer_source", actor=admin.username, severity="WARNING",
                 resource_type="engine_pack", resource_id=pack_id, details={"url": v["url"], "auto": v["auto"], "sha256": v["want_sha256"]})
    return v


@router.post("/engines/{pack_id}/installer/check")
def api_engine_installer_check(pack_id: str, _admin: CurrentUser = Depends(central_admin)):
    from backend.app.central import vendorfetch

    try:
        return vendorfetch.check(pack_id)
    except (vendorfetch.FetchError, engines.BuildRejected) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None


class InstallerDownloadIn(BaseModel):
    force: bool = False
    build: bool = True


@router.post("/engines/{pack_id}/installer/download")
def api_engine_installer_download(pack_id: str, payload: InstallerDownloadIn | None = None,
                                  admin: CurrentUser = Depends(central_admin)):
    from backend.app.central import vendorfetch

    p = payload or InstallerDownloadIn()
    try:
        return vendorfetch.start(pack_id, admin.username, force=p.force, then_build=p.build)
    except (vendorfetch.FetchError, engines.BuildRejected) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None


@router.put("/engines/{pack_id}/auto-install")
def api_engine_auto_install(pack_id: str, payload: AutoInstallIn, admin: CurrentUser = Depends(central_admin)):
    try:
        m = engines.set_auto_install(pack_id, payload.on)
    except engines.BuildRejected as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    record_audit(action="central.engine_auto_install", actor=admin.username, severity="WARNING", resource_type="engine_pack",
                 resource_id=pack_id, details={"on": payload.on})
    return m


@router.get("/engines/{pack_id}/download")
def api_engine_download(pack_id: str, _admin: CurrentUser = Depends(central_admin)):
    if not contract_pack_id_ok(pack_id) or not engines.bundle_file(pack_id).exists():
        raise HTTPException(status_code=404, detail="no engine bundle")
    return FileResponse(str(engines.bundle_file(pack_id)), media_type="application/octet-stream",
                        filename=engines.bundle_file(pack_id).name)


@router.delete("/engines/{pack_id}")
def api_engine_remove(pack_id: str, admin: CurrentUser = Depends(central_admin)):
    try:
        engines.remove(pack_id)
    except engines.BuildRejected as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from None
    record_audit(action="central.engine_removed", actor=admin.username, severity="WARNING", resource_type="engine_pack",
                 resource_id=pack_id, details={})
    return {"ok": True}


class KeysIn(BaseModel):
    keys: list[str] = Field(default_factory=list, max_length=10)


@router.put("/updates/keys")
def api_trusted_keys(payload: KeysIn, admin: CurrentUser = Depends(central_admin)):
    """Organisation public keys (Ed25519, base64 or PEM) whose signed packages the console accepts."""
    import base64

    from backend.app.signing import public_key_raw

    clean = []
    for k in payload.keys:
        k = k.strip()
        if not k:
            continue
        try:
            if k.startswith("-----BEGIN"):
                from cryptography.hazmat.primitives import serialization
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

                pub = serialization.load_pem_public_key(k.encode("ascii"))
                if not isinstance(pub, Ed25519PublicKey):
                    raise ValueError
                k = base64.b64encode(public_key_raw(pub)).decode("ascii")
            elif len(base64.b64decode(k, validate=True)) != 32:
                raise ValueError
        except Exception as exc:
            raise HTTPException(status_code=400, detail={"code": "BAD_KEY", "message": f"Not an Ed25519 public key: {k[:24]}…"}) from exc
        if k not in clean:
            clean.append(k)
    get_config_manager().update_section("fleet", {"trusted_public_keys": clean})
    record_audit(action="central.trusted_keys_updated", actor=admin.username, severity="WARNING",
                 resource_type="central_avpack", details={"keys": len(clean)})
    return {"trusted_keys": clean}


# ------------------------------------------------------------------------------------------ 2.5.3 security
@router.get("/security")
def api_security(_admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    """Hardening and vulnerabilities of every device, the vulnerability database and the release check."""
    return vulnscan.fleet_view(db)


@router.get("/devices/{dev_id}/security")
def api_device_security(dev_id: int, _admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    return vulnscan.device_view(db, _get_device(db, dev_id))


@router.post("/security/feeds")
async def api_upload_feed(request: Request, admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    """An OSV vulnerability file (e.g. Ubuntu/all.zip from osv-vulnerabilities, ~1 GB), uploaded offline.

    2.8.4: the page sends the file as the raw request body (``application/octet-stream``, name in ``X-File-Name``)
    and it is streamed straight into the feed folder: no multipart temp copy in /tmp, and the disk space is checked
    from Content-Length before a byte is written. A multipart form with a ``file`` field still works."""
    from starlette.concurrency import run_in_threadpool

    tmp = vulnscan.feed_dir() / f".upload-{secrets.token_hex(6)}"
    size = request.headers.get("content-length")
    total = 0
    try:
        if size and size.isdigit():
            if int(size) > vulnscan.MAX_FEED_BYTES + 1024 * 1024:
                raise HTTPException(status_code=413, detail="فایل بزرگ‌تر از ۲ گیگابایت است. / The file is larger than 2 GB.")
            try:
                vulnscan._check_space(int(size))
            except vulnscan.FeedError as exc:
                raise HTTPException(status_code=507, detail=str(exc)) from exc
        ctype = request.headers.get("content-type", "")
        if ctype.startswith("multipart/"):
            form = await request.form()
            up = form.get("file")
            if up is None or not hasattr(up, "read"):
                raise HTTPException(status_code=400, detail="no file")
            name = getattr(up, "filename", "") or "osv"
            with tmp.open("wb") as out:
                while chunk := await up.read(1024 * 1024):
                    total += len(chunk)
                    if total > vulnscan.MAX_FEED_BYTES:
                        raise HTTPException(status_code=413, detail="فایل بزرگ‌تر از ۲ گیگابایت است. / The file is larger than 2 GB.")
                    out.write(chunk)
        else:
            from urllib.parse import unquote

            name = unquote(request.headers.get("x-file-name", "") or "osv")[:255]
            with tmp.open("wb") as out:
                async for chunk in request.stream():
                    total += len(chunk)
                    if total > vulnscan.MAX_FEED_BYTES:
                        raise HTTPException(status_code=413, detail="فایل بزرگ‌تر از ۲ گیگابایت است. / The file is larger than 2 GB.")
                    out.write(chunk)
        if not total:
            raise HTTPException(status_code=400, detail="فایل خالی است. / The file is empty.")
        row = await run_in_threadpool(vulnscan.import_feed, db, tmp, name, admin.username)
        db.commit()
    except vulnscan.FeedError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        tmp.unlink(missing_ok=True)
    record_audit(action="central.vuln_feed_imported", actor=admin.username, severity="WARNING", resource_type="central_vuln_feed",
                 resource_id=str(row.id), details={"name": row.name, "records": row.records, "sha256": row.sha256[:16],
                                                   "families": json.loads(row.families_json)})
    return {"id": row.id, "name": row.name, "records": row.records, "families": json.loads(row.families_json),
            "newest": row.newest_modified}


@router.delete("/security/feeds/{feed_id}")
def api_delete_feed(feed_id: int, admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    try:
        vulnscan.delete_feed(db, feed_id)
    except vulnscan.FeedError as exc:
        raise HTTPException(status_code=404, detail="Not found") from exc
    db.commit()
    record_audit(action="central.vuln_feed_deleted", actor=admin.username, severity="WARNING", resource_type="central_vuln_feed",
                 resource_id=str(feed_id))
    return {"ok": True}


class DownloadIn(BaseModel):
    urls: list[str] | None = Field(default=None, max_length=10)
    force: bool = False


@router.post("/security/refresh", status_code=202)
def api_refresh_feeds(payload: DownloadIn | None = None, admin: CurrentUser = Depends(central_admin)):
    """2.8.4: starts downloading the configured OSV files in the background (needs internet access on the console);
    the page follows it with GET /security/refresh. An unchanged file is skipped unless ``force``."""
    p = payload or DownloadIn()
    try:
        return vulnscan.start_download(admin.username, p.urls, force=p.force)
    except vulnscan.FeedError as exc:
        raise HTTPException(status_code=409, detail={"code": "DOWNLOAD_RUNNING", "message": str(exc)}) from exc


@router.get("/security/refresh")
def api_refresh_status(_admin: CurrentUser = Depends(central_admin)):
    """The background download: state (idle/running/done/failed/cancelled), stage, bytes, size, speed, results."""
    return vulnscan.online_view()


@router.post("/security/refresh/cancel")
def api_refresh_cancel(admin: CurrentUser = Depends(central_admin)):
    if not vulnscan.cancel_download():
        raise HTTPException(status_code=409, detail={"code": "NOT_RUNNING", "message": "No download is running"})
    record_audit(action="central.vuln_feed_download_cancelled", actor=admin.username, resource_type="central_vuln_feed")
    return {"ok": True}


@router.post("/security/check")
def api_check_feeds(admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    """2.8.4: asks the configured addresses whether a newer file is published (no download)."""
    return vulnscan.check_online(db, admin.username)


@router.post("/security/recheck")
def api_recheck(_admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    """Checks every device against the database now (otherwise every ``vuln_check_hours``)."""
    return vulnscan.evaluate_all(db, force=True)


class SecuritySettingsIn(BaseModel):
    vuln_check_hours: int | None = Field(default=None, ge=1, le=168)
    vuln_feed_max_age_days: int | None = Field(default=None, ge=1, le=365)
    vuln_alert_min_severity: str | None = Field(default=None, pattern="^(medium|high|critical)$")
    vuln_update_mode: str | None = Field(default=None, pattern="^(off|notify|auto)$")
    vuln_online_refresh: bool | None = None  # before 2.8.4: true = "auto", false = "off"
    vuln_feed_urls: list[str] | None = Field(default=None, max_length=10)
    vuln_include_ubuntu_pro: bool | None = None


@router.put("/security/settings")
def api_security_settings(payload: SecuritySettingsIn, admin: CurrentUser = Depends(central_admin),
                          db: Session = Depends(get_db)):
    vals = payload.model_dump(exclude_none=True)
    old = vals.pop("vuln_online_refresh", None)
    if old is not None and "vuln_update_mode" not in vals:
        vals["vuln_update_mode"] = "auto" if old else "off"
    if "vuln_feed_urls" in vals:
        urls = [u.strip() for u in vals["vuln_feed_urls"] if u.strip()]
        if any(not re.match(r"^https://[A-Za-z0-9.-]+(:\d+)?/\S*$", u) for u in urls):
            raise HTTPException(status_code=400, detail={"code": "BAD_URL", "message": "Only https:// addresses"})
        vals["vuln_feed_urls"] = urls
    get_config_manager().update_section("central", vals)
    record_audit(action="central.security_settings_updated", actor=admin.username, resource_type="central", details=vals)
    return vulnscan.fleet_view(db)["settings"]


# ------------------------------------------------------------------------------------------ 2.17: alert messages
class NotifyIn(BaseModel):
    language: Literal["fa", "en"] | None = None
    min_severity: Literal["info", "warning", "critical"] | None = None
    send_resolved: bool | None = None
    muted_kinds: list[str] | None = Field(default=None, max_length=50)
    ca_file: str | None = Field(default=None, max_length=500)
    email_enabled: bool | None = None
    smtp_host: str | None = Field(default=None, max_length=253)
    smtp_port: int | None = Field(default=None, ge=1, le=65535)
    smtp_security: Literal["starttls", "tls", "none"] | None = None
    smtp_user: str | None = Field(default=None, max_length=255)
    email_from: str | None = Field(default=None, max_length=255)
    email_to: list[str] | None = Field(default=None, max_length=20)
    sms_enabled: bool | None = None
    sms_url: str | None = Field(default=None, max_length=1000)
    sms_method: Literal["GET", "POST"] | None = None
    sms_body: str | None = Field(default=None, max_length=2000)
    sms_to: list[str] | None = Field(default=None, max_length=20)
    webhook_enabled: bool | None = None
    webhook_url: str | None = Field(default=None, max_length=1000)
    # never sent back; None = keep, "" = delete
    smtp_password: str | None = Field(default=None, max_length=500)
    sms_token: str | None = Field(default=None, max_length=500)
    webhook_secret: str | None = Field(default=None, max_length=500)


def _bad(field: str, message: str) -> HTTPException:
    return HTTPException(status_code=400, detail={"code": "BAD_FIELD", "field": field, "message": message})


def _notify_values(payload: NotifyIn) -> dict[str, Any]:
    vals = payload.model_dump(exclude_none=True, exclude=set(notify.SECRETS))
    for k, v in list(vals.items()):
        if isinstance(v, str) and k != "sms_body":
            vals[k] = v.strip()
    for k in ("email_to", "sms_to"):
        if k in vals:
            vals[k] = list(dict.fromkeys(x.strip() for x in vals[k] if x.strip()))
    mail = re.compile(r"^[^\s@,;<>\"]+@[^\s@,;<>\"]+$")
    for a in vals.get("email_to", []):
        if not mail.match(a):
            raise _bad("email_to", f"Not an e-mail address: {a}")
    if vals.get("email_from") and not mail.match(vals["email_from"]):
        raise _bad("email_from", "Not an e-mail address")
    for n in vals.get("sms_to", []):
        if not re.match(r"^\+?\d{5,15}$", n):
            raise _bad("sms_to", f"Not a mobile number: {n}")
    if vals.get("smtp_host") and not re.match(r"^[A-Za-z0-9.:_-]+$", vals["smtp_host"]):
        raise _bad("smtp_host", "Not a host name or IP address")
    for k in ("sms_url", "webhook_url"):
        if vals.get(k) and not notify.url_ok(vals[k]):
            raise _bad(k, "The address must start with https:// or http://")
    if vals.get("ca_file") and not Path(vals["ca_file"]).is_file():
        raise _bad("ca_file", "This file does not exist on the console")
    if "muted_kinds" in vals:
        vals["muted_kinds"] = [k for k in vals["muted_kinds"] if k in monitor.SEVERITY]
    return vals


@router.get("/notify")
def api_notify(_admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    """How alerts are sent out, and the last messages. Passwords and tokens are only reported as set / not set."""
    return {**notify.view(), "recent": notify.recent(db)}


@router.put("/notify")
def api_put_notify(payload: NotifyIn, admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    vals = _notify_values(payload)
    cm = get_config_manager()
    after = cm.config.notify.model_copy(update=vals)
    if "{text}" not in after.sms_url + after.sms_body and after.sms_enabled:
        raise _bad("sms_url", "The address or the body must contain {text}")
    if "{to}" not in after.sms_url + after.sms_body and after.sms_enabled:
        raise _bad("sms_url", "The address or the body must contain {to}")
    before = cm.config.notify.model_dump()
    # a stored password is only ever used with the server it was entered for
    moved = {"smtp_password": ("smtp_host",), "sms_token": ("sms_url",), "webhook_secret": ("webhook_url",)}
    for name, key in notify.SECRETS.items():
        given = getattr(payload, name)
        if given:
            cm.set_secret(key, given)
        elif given == "" or (cm.get_secret(key) and any(
                notify.host_of(before[f]) != notify.host_of(getattr(after, f)) for f in moved[name])):
            cm.delete_secret(key)
    cm.update_section("notify", vals)
    record_audit(action="central.notify_updated", actor=admin.username, resource_type="central",
                 details={"changes": changed_values(before, cm.config.notify.model_dump()),
                          "secrets": [k for k in notify.SECRETS if getattr(payload, k) is not None]})
    return api_notify(admin, db)


class NotifyTestIn(BaseModel):
    channel: Literal["email", "sms", "webhook"]


@router.post("/notify/test")
def api_notify_test(payload: NotifyTestIn, admin: CurrentUser = Depends(central_admin)):
    """Sends one test message with the saved settings and says what happened."""
    cfg = get_config_manager().config.notify
    text = "این یک پیام آزمایشی از کنسول Kiosk-MAV است." if cfg.language == "fa" else "This is a test message from the Kiosk-MAV console."
    res: dict[str, Any] = {"ok": True, "kind": "", "error": ""}
    try:
        notify.deliver(payload.channel, {"id": 0, "kind": "test", "severity": "info", "event": "test", "device": "",
                                         "subject": "Kiosk-MAV | " + text, "body": text, "at": _iso(_now())}, cfg)
    except notify.NotifyError as exc:
        res = {"ok": False, "kind": exc.kind, "error": exc.message}
    record_audit(action="central.notify_tested", actor=admin.username, severity="INFO" if res["ok"] else "WARNING",
                 resource_type="central", details={"channel": payload.channel, **res})
    return res


# ------------------------------------------------------------------------------------------ console settings
class CentralSettingsIn(BaseModel):
    public_address: str | None = Field(default=None, max_length=253)
    checkin_minutes: int | None = Field(default=None, ge=1, le=60)
    offline_after_minutes: int | None = Field(default=None, ge=3, le=1440)
    stale_db_hours: int | None = Field(default=None, ge=6, le=720)
    connect_code_hours: int | None = Field(default=None, ge=1, le=168)
    history_days: int | None = Field(default=None, ge=1, le=365)
    # 2.8.8: transfer reports from kiosks and how long reports/events are kept
    transfer_reports: Literal["full", "anonymous", "off"] | None = None
    report_days: int | None = Field(default=None, ge=7, le=3650)


@router.get("/settings")
def api_settings(_admin: CurrentUser = Depends(central_admin)):
    cfg = get_config_manager().config.central
    return {**cfg.model_dump(), "address_in_use": console_address(), "ca_ready": caf.is_initialised(),
            "ca_fingerprint": caf.ca_fingerprint() if caf.is_initialised() else ""}


@router.put("/settings")
def api_put_settings(payload: CentralSettingsIn, admin: CurrentUser = Depends(central_admin)):
    vals = payload.model_dump(exclude_none=True)
    if "public_address" in vals:
        a = vals["public_address"].strip()
        if a and not re.match(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$|^[0-9a-fA-F:]{2,39}$", a):
            raise HTTPException(status_code=400, detail={"code": "BAD_ADDRESS", "message": "Not a host name or IP address"})
        vals["public_address"] = a
    cfg = get_config_manager().config.central
    if vals.get("offline_after_minutes", cfg.offline_after_minutes) < 2 * vals.get("checkin_minutes", cfg.checkin_minutes):
        raise HTTPException(status_code=400, detail={"code": "OFFLINE_TOO_SHORT", "message":
                            "“Offline after” must be at least twice the check-in interval"})
    get_config_manager().update_section("central", vals)
    record_audit(action="central.settings_updated", actor=admin.username, resource_type="central", details=vals)
    return api_settings(admin)


def valid_device_id(value: str) -> bool:
    return bool(_DEVICE_ID_RE.match(value))


# ================================================================================================ 2.8.9: support and commands
COMMAND_KINDS = ("checkin", "remote.start", "remote.stop")
_waiters: dict[int, Any] = {}  # device pk -> asyncio.Event of the device's open long poll
_loop_ref: dict[str, Any] = {}


def _wake(device_pk: int) -> None:
    ev, loop = _waiters.get(device_pk), _loop_ref.get("loop")
    if ev is not None and loop is not None:
        try:
            loop.call_soon_threadsafe(ev.set)
        except RuntimeError:
            pass


def queue_command(db: Session, dev: CentralDevice, kind: str, args: dict[str, Any], by: str) -> Any:
    from backend.app.db import CentralCommand

    row = CentralCommand(device_pk=dev.id, kind=kind, args_json=json.dumps(args, ensure_ascii=False), status="queued",
                         created_by=by, created_at=_now())
    db.add(row)
    db.commit()
    _wake(dev.id)
    return row


class SupportIn(BaseModel):
    requests: list[dict[str, Any]] = Field(default_factory=list, max_length=100)
    remote: dict[str, Any] = Field(default_factory=dict)


@agent_router.post("/support")
def agent_support(payload: SupportIn, dev: CentralDevice = Depends(agent_device), db: Session = Depends(get_db)):
    """The device's support requests (open ones and those that changed lately). New ones raise the alert at once."""
    from backend.app.db import CentralSupport

    dev = db.merge(dev)
    seen: set[int] = set()
    for r in payload.requests:
        try:
            uid = int(r.get("uid") or 0)
        except (TypeError, ValueError):
            continue
        status = str(r.get("status") or "")
        if uid <= 0 or uid in seen or status not in ("open", "handled", "cancelled"):
            continue
        seen.add(uid)
        row = db.query(CentralSupport).filter(CentralSupport.device_pk == dev.id, CentralSupport.uid == uid).first()
        raw_ctx = r.get("context")
        ctx: dict[str, Any] = raw_ctx if isinstance(raw_ctx, dict) else {}
        if row is None:
            row = CentralSupport(device_pk=dev.id, uid=uid, created_at=_parse_ts(r.get("created_at")) or _now())
            db.add(row)
            if status == "open":
                monitor._later(db, dict(action="central.support_requested", actor="device", severity="WARNING",
                                        resource_type="central_device", resource_id=dev.device_id,
                                        details={"device": dev.name, "user": str(r.get("user") or "")[:128],
                                                 "message": str(r.get("message") or "")[:300]}))
        if row.status == "handled" and status == "open":
            status = "handled"  # handled on the console; the device has not heard it yet
        row.status = status
        row.username = str(r.get("user") or "")[:128]
        row.display_name = str(r.get("display_name") or "")[:255]
        row.address = str(r.get("address") or "")[:64]
        row.message = str(r.get("message") or "")[:500]
        row.context_json = json.dumps({k: str(v)[:300] for k, v in list(ctx.items())[:10]}, ensure_ascii=False)
        if r.get("handled_by") and not row.handled_by:
            row.handled_by = str(r["handled_by"])[:128]
            row.handled_at = _parse_ts(r.get("handled_at"))
        row.updated_at = _now()
    db.flush()
    facts = json.loads(dev.facts_json or "{}")
    if isinstance(payload.remote, dict):
        facts["remote_support"] = {k: payload.remote.get(k) for k in ("enabled", "session", "session_until", "session_by")}
    n_open = db.query(CentralSupport).filter(CentralSupport.device_pk == dev.id, CentralSupport.status == "open").count()
    facts["support_open"] = n_open
    dev.facts_json = json.dumps(facts, ensure_ascii=False)
    if n_open:
        monitor.open_alert(db, dev, "support_waiting", monitor.support_detail(db, dev))
    else:
        monitor.resolve(db, dev, {"support_waiting"})
    monitor.commit(db)
    return {"ok": True, "open": n_open}


def _take_commands(device_pk: int) -> list[dict[str, Any]]:
    from backend.app.db import CentralCommand, get_session_factory

    db = get_session_factory()()
    try:
        monitor.expire_commands(db)
        rows = (db.query(CentralCommand).filter(CentralCommand.device_pk == device_pk, CentralCommand.status == "queued")
                .order_by(CentralCommand.id).limit(5).all())
        out = []
        for c in rows:
            c.status, c.sent_at = "sent", _now()
            out.append({"id": c.id, "kind": c.kind, "args": json.loads(c.args_json or "{}"), "by": c.created_by})
        db.commit()
        return out
    finally:
        db.close()


def _auth_device_pk(request: Request) -> int:
    """agent_device with its own short session: a long poll must not hold a database connection while it waits."""
    from backend.app.db import get_session_factory

    db = get_session_factory()()
    try:
        return int(agent_device(request, db).id)
    finally:
        db.close()


@agent_router.get("/commands")
async def agent_commands(request: Request, wait: int = 25):
    """Long poll: answers as soon as a command is queued for this device, or empty after ``wait`` seconds."""
    import asyncio

    from starlette.concurrency import run_in_threadpool

    pk = await run_in_threadpool(_auth_device_pk, request)
    _loop_ref["loop"] = asyncio.get_running_loop()
    end = time.monotonic() + max(0, min(int(wait), 50))
    while True:
        cmds = await run_in_threadpool(_take_commands, pk)
        if cmds or time.monotonic() >= end:
            return {"commands": cmds}
        ev = _waiters.get(pk)
        if ev is None:
            ev = _waiters[pk] = asyncio.Event()
        ev.clear()
        try:
            await asyncio.wait_for(ev.wait(), timeout=min(10.0, max(0.1, end - time.monotonic())))
        except TimeoutError:
            pass


class CommandResultIn(BaseModel):
    ok: bool = False
    result: dict[str, Any] = Field(default_factory=dict)
    error: str = Field(default="", max_length=500)


@agent_router.post("/commands/{cid}")
def agent_command_result(cid: int, payload: CommandResultIn, dev: CentralDevice = Depends(agent_device),
                         db: Session = Depends(get_db)):
    from backend.app.db import CentralCommand

    c = db.get(CentralCommand, cid)
    if c is None or c.device_pk != dev.id:
        raise HTTPException(status_code=404, detail="no such command")
    if c.status in ("sent", "queued"):
        c.status = "done" if payload.ok else "failed"
        c.done_at = _now()
        text = json.dumps(payload.result, ensure_ascii=False, default=str)
        c.result_json = text if len(text) <= 20000 else json.dumps({"truncated": True, "text": text[:4000]}, ensure_ascii=False)
        c.error = payload.error[:500]
        db.commit()
        record_audit(action="central.command_done", actor="device", severity="INFO" if payload.ok else "WARNING",
                     resource_type="central_device", resource_id=dev.device_id,
                     details={"command": c.id, "kind": c.kind, "ok": payload.ok, "error": c.error[:200]})
    return {"ok": True}


class CommandIn(BaseModel):
    kind: Literal["checkin", "remote.start", "remote.stop"]
    minutes: int = Field(default=15, ge=1, le=120)
    view_only: bool = True
    viewer: Literal["web", "app"] = "web"
    request_id: int | None = None


@router.post("/devices/{dev_id}/commands")
def api_device_command(dev_id: int, payload: CommandIn, request: Request, admin: CurrentUser = Depends(central_admin),
                       db: Session = Depends(get_db)):
    """Asks one device to do something now. A remote session opens only for this administrator's computer."""
    import ipaddress

    dev = _get_device(db, dev_id)
    if dev.status != "active":
        raise HTTPException(status_code=409, detail={"code": "REMOVED", "message": "This device was removed from the console"})
    args: dict[str, Any] = {}
    if payload.kind == "remote.start":
        ip = client_ip(request)
        try:
            loop = ipaddress.ip_address(ip).is_loopback
        except ValueError:
            loop = True
        if loop:
            raise HTTPException(status_code=400, detail={"code": "LOCAL_BROWSER", "message":
                                "Open the console from your own computer: the session opens for the computer that asks"})
        args = {"minutes": payload.minutes, "view_only": payload.view_only, "viewer": payload.viewer, "admin_ip": ip,
                "request_id": payload.request_id}
    row = queue_command(db, dev, payload.kind, args, admin.username)
    record_audit(action="central.command", actor=admin.username, severity="WARNING" if payload.kind.startswith("remote") else "INFO",
                 resource_type="central_device", resource_id=dev.device_id, source_ip=client_ip(request),
                 details={"kind": payload.kind, "command": row.id, "device": dev.name,
                          **({k: v for k, v in args.items() if k != "request_id"} if args else {})})
    return {"id": row.id, "status": row.status}


@router.get("/commands/{cid}")
def api_command(cid: int, admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    """A command's progress. The one-time VNC password is shown once, and only to the administrator who asked."""
    from backend.app.db import CentralCommand

    c = db.get(CentralCommand, cid)
    if c is None:
        raise HTTPException(status_code=404, detail="no such command")
    monitor.expire_commands(db)
    db.commit()
    res = json.loads(c.result_json or "{}")
    if res.get("password"):
        if c.created_by == admin.username:
            stored = dict(res)
            stored["password"] = ""
            stored["password_shown"] = True
            c.result_json = json.dumps(stored)
            db.commit()
        else:
            res["password"] = ""
    dev = db.get(CentralDevice, c.device_pk)
    return {"id": c.id, "kind": c.kind, "status": c.status, "created_by": c.created_by, "created_at": _iso(c.created_at),
            "sent_at": _iso(c.sent_at), "done_at": _iso(c.done_at), "result": res, "error": c.error,
            "device": {"id": dev.id, "name": dev.name, "address": dev.last_ip, "hostname": json.loads(dev.facts_json or "{}").get("hostname", "")} if dev else None}


def _support_view(r: Any, devs: dict[int, CentralDevice]) -> dict[str, Any]:
    d = devs.get(r.device_pk)
    facts = json.loads(d.facts_json or "{}") if d else {}
    return {"id": r.id, "uid": r.uid, "status": r.status, "user": r.username, "display_name": r.display_name,
            "address": r.address, "message": r.message, "context": json.loads(r.context_json or "{}"),
            "created_at": _iso(r.created_at), "handled_by": r.handled_by, "handled_at": _iso(r.handled_at),
            "device_id": r.device_pk, "device": d.name if d else "", "device_state": monitor.device_state(d) if d else "gone",
            "device_address": d.last_ip if d else "", "hostname": facts.get("hostname", ""),
            "remote": facts.get("remote_support") or {}}


@router.get("/support")
def api_support(scope: str = "open", device: int | None = None, _admin: CurrentUser = Depends(central_admin),
                db: Session = Depends(get_db)):
    from backend.app.db import CentralSupport

    q = db.query(CentralSupport)
    if device:
        q = q.filter(CentralSupport.device_pk == device)
    q = q.filter(CentralSupport.status == "open") if scope == "open" else q.filter(CentralSupport.status != "open") if scope == "history" else q
    rows = q.order_by(CentralSupport.created_at.desc()).limit(300).all()
    devs = {d.id: d for d in db.query(CentralDevice).filter(CentralDevice.id.in_({r.device_pk for r in rows} or {-1})).all()}
    return [_support_view(r, devs) for r in rows]


@router.post("/support/{sid}/handle")
def api_support_handle(sid: int, admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    from backend.app.db import CentralSupport

    r = db.get(CentralSupport, sid)
    if r is None:
        raise HTTPException(status_code=404, detail="no such request")
    dev = db.get(CentralDevice, r.device_pk)
    if r.status == "open":
        r.status, r.handled_by, r.handled_at = "handled", admin.username, _now()
        db.commit()
        if dev is not None and dev.status == "active":
            queue_command_handle(db, dev, r.uid, admin.username)
            if not db.query(CentralSupport).filter(CentralSupport.device_pk == dev.id, CentralSupport.status == "open").count():
                monitor.resolve(db, dev, {"support_waiting"})
                monitor.commit(db)
        record_audit(action="central.support_handled", actor=admin.username, resource_type="central_device",
                     resource_id=dev.device_id if dev else "", details={"request": r.uid, "user": r.username})
    return {"ok": True}


def queue_command_handle(db: Session, dev: CentralDevice, uid: int, by: str) -> None:
    from backend.app.db import CentralCommand

    db.add(CentralCommand(device_pk=dev.id, kind="support.handle", args_json=json.dumps({"id": uid}), status="queued",
                          created_by=by, created_at=_now()))
    db.commit()
    _wake(dev.id)


# ------------------------------------------------------------------------------------------ 2.9.0 package builder
def _builder_run(form_items: list[tuple[str, Any]], engine: str, label: str, publish: bool, keep: bool, actor: str) -> dict[str, Any]:
    from backend.app.central import packbuilder
    from backend.app.scanners import updates

    work = packbuilder.work_dir()
    try:
        up = work / "up"
        up.mkdir()
        items: list[tuple[list[str], Path]] = []
        total = 0
        for i, (rel, f) in enumerate(form_items):
            dest = up / f"{i}.bin"
            with dest.open("wb") as out:
                while chunk := f.file.read(1024 * 1024):
                    total += len(chunk)
                    if total > updates.MAX_PACK_BYTES:
                        raise packbuilder.BuildError("حجم فایل‌ها از سقف یک بسته (۳ گیگابایت) بیشتر است.")
                    out.write(chunk)
            items.append((rel.replace("\\", "/").split("/"), dest))
        if len(items) == 1 and packbuilder.is_archive(form_items[0][0]):
            ex = work / "ex"
            ex.mkdir()
            items = packbuilder.extract_archive(items[0][1], form_items[0][0], ex)
        return packbuilder.build(engine, items, label, publish, keep, actor, work)
    finally:
        shutil.rmtree(work, ignore_errors=True)


@router.post("/updates/build")
async def api_build_pack(request: Request, admin: CurrentUser = Depends(central_admin)):
    """Builds a console-signed .kmavpack from files the administrator sends (a folder, files or one archive)."""
    from starlette.concurrency import run_in_threadpool

    from backend.app.central import packbuilder
    from backend.app.scanners import updates

    form = await request.form(max_files=updates.MAX_PACK_FILES, max_fields=updates.MAX_PACK_FILES + 20)
    try:
        engine = str(form.get("engine") or "")
        if engine not in packs.ENGINES:
            raise HTTPException(status_code=400, detail="آنتی‌ویروس را انتخاب کنید (ClamAV، کسپرسکی یا ESET).")
        files = [f for f in form.getlist("files") if hasattr(f, "file")]
        paths = [str(p) for p in form.getlist("paths")]
        if not files:
            raise HTTPException(status_code=400, detail="هیچ فایلی فرستاده نشد.")
        named = [(paths[i] if i < len(paths) and paths[i] else (getattr(f, "filename", "") or f"file{i}"), f) for i, f in enumerate(files)]
        publish, keep = form.get("publish") == "1", form.get("keep") == "1"
        try:
            res = await run_in_threadpool(_builder_run, named, engine, str(form.get("label") or ""), publish, keep, admin.username)
        except (packbuilder.BuildError, updates.PackRejected) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        await form.close()
    record_audit(action="central.avpack_built", actor=admin.username, severity="WARNING", resource_type="central_avpack",
                 resource_id=engine, details={"label": res["label"], "files": res["files"], "bytes": res["bytes"],
                                              "published": publish, "kept": keep, "build": (res.get("build") or {}).get("id")})
    if publish:
        record_audit(action="central.avpack_published", actor=admin.username, severity="WARNING", resource_type="central_avpack",
                     resource_id=engine, details={"label": res["label"], "source": "builder"})
    return res


@router.get("/updates/builds/{bid}/download")
def api_build_download(bid: str, admin: CurrentUser = Depends(central_admin)):
    from backend.app.central import packbuilder

    found = packbuilder.build_file(bid)
    if found is None:
        raise HTTPException(status_code=404, detail="بسته پیدا نشد.")
    path, doc = found
    record_audit(action="central.avpack_downloaded", actor=admin.username, resource_type="central_avpack",
                 resource_id=str(doc.get("engine", "")), details={"build": bid, "label": doc.get("label")})
    return FileResponse(str(path), media_type="application/octet-stream", filename=str(doc.get("file_name") or f"{bid}.kmavpack"))


@router.delete("/updates/builds/{bid}")
def api_build_delete(bid: str, admin: CurrentUser = Depends(central_admin)):
    from backend.app.central import packbuilder

    if not packbuilder.delete_build(bid):
        raise HTTPException(status_code=404, detail="بسته پیدا نشد.")
    record_audit(action="central.avpack_build_deleted", actor=admin.username, resource_type="central_avpack", details={"build": bid})
    return {"ok": True}
