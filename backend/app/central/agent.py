"""2.5: the management agent ("MAV Agent") on a kiosk or MAV server that a central console manages.

Model: like an ESXi host in vCenter. The device keeps its own admin panel; the console adds a signed settings
profile for the device's group, monitoring, alerts, antivirus updates and an optional *lockdown*:

* ``off`` (default) – nothing is locked. A setting changed on the device is reported to the console as "not
  compliant with the profile"; the console's "Apply again" (or the group's automatic remediation) puts the
  profile value back;
* ``normal`` – settings the profile manages are locked on the device, the device's admin panel opens only on
  its own screen (like the DCUI) or for the group's exception users, and a change made behind the panel's
  back (for example in config.yaml) is put back at the next check-in and reported;
* ``strict`` – the device's admin panel is closed for everybody except exception users, even on its own
  screen; a one-time emergency code from the console opens it for a few hours (works offline).

Connecting: the console's admin makes a one-time *connect code* ``kmav://<address>:<port>/<code>#<CA sha256>``
and pastes it into the device's panel. The device fetches the console's CA, checks it against the SHA-256 in
the code (so nobody in the middle can swap it), makes its own key pair, sends a certificate request with the
code, and gets back a client certificate (mutual TLS from then on), the console's state-signing key (pinned)
and a per-device emergency secret. Nothing else is typed or edited by hand.

Files in ``<data_dir>/agent/``: ``device.pem`` (0600: key + certificate;
``device.key`` and ``device.crt`` are copies), ``ca.crt`` (pinned console CA) and
``state.json`` (pinned keys, applied profile, lockdown, compliance, emergency state; the secret encrypted).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import socket
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from backend.app.audit import record_audit
from backend.app.auth.security import require_admin, require_admin_identity
from backend.app.central import profile, upgrade
from backend.app.central import state as st
from backend.app.config import AppConfig, enforce_production_lock, get_config_manager

log = logging.getLogger("kiosk_mav.agent")

AGENT_SERVER_NAME = "central.kiosk-mav.internal"
CODE_RE = re.compile(r"^kmav://(?P<host>\[[0-9A-Fa-f:]+\]|[A-Za-z0-9.-]{1,253}):(?P<port>\d{1,5})/"
                     r"(?P<code>[A-Za-z0-9-]{16,24})#(?P<fp>[0-9a-fA-F]{64})$")
RENEW_BEFORE_DAYS = 30
REQUEST_TTL_MINUTES = 30
REQUEST_MAX_TRIES = 5
_lock = threading.RLock()


class AgentError(RuntimeError):
    """A user-facing problem (message in Persian; ``code`` for the front end)."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime | None) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt else ""


def _parse(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


# ------------------------------------------------------------------------------------------------ files
def agent_dir() -> Path:
    return Path(get_config_manager().config.paths.data_dir) / "agent"


_cache: dict[str, Any] = {"mtime": None, "state": {}}


def load_state() -> dict[str, Any]:
    p = agent_dir() / "state.json"
    try:
        mtime = p.stat().st_mtime_ns
    except OSError:
        return {}
    if _cache["mtime"] == mtime and _cache.get("path") == str(p):
        return dict(_cache["state"])
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        doc = {}
    _cache.update(mtime=mtime, state=doc, path=str(p))
    return dict(doc)


def save_state(doc: dict[str, Any]) -> None:
    d = agent_dir()
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = d / f".state-{secrets.token_hex(3)}.json"
    tmp.write_text(json.dumps(doc, indent=2, ensure_ascii=False), encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(d / "state.json")
    _cache["mtime"] = None


def _write_private(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(path.name + f".tmp-{secrets.token_hex(3)}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    tmp.replace(path)


def _save_identity(key_pem: bytes, cert_pem: str) -> None:
    """The device's key and certificate. 2.17: together in one file that is replaced in one step; with two files a
    power cut in between left a key and a certificate that do not belong together, and the device was locked out.
    The separate files are written as well, for a rollback to an older version."""
    _write_private(agent_dir() / "device.pem", key_pem + b"\n" + cert_pem.encode("ascii"))
    _write_private(agent_dir() / "device.key", key_pem)
    _write_private(agent_dir() / "device.crt", cert_pem.encode("ascii"), 0o644)


def is_enrolled() -> bool:
    return bool(get_config_manager().config.agent.enrolled)


# ------------------------------------------------------------------------------------------------ lockdown
def override_active(s: dict[str, Any] | None = None) -> bool:
    s = load_state() if s is None else s
    until = _parse(s.get("override_until"))
    return bool(until and until > _now())


def lockdown_mode() -> str:
    """The lockdown in force right now: off when not connected, revoked, or opened with an emergency code."""
    if not is_enrolled():
        return "off"
    s = load_state()
    if s.get("revoked") or override_active(s):
        return "off"
    mode = s.get("lockdown", "off")
    return mode if mode in st.LOCKDOWN_MODES else "off"


def managed_settings() -> dict[str, dict[str, Any]]:
    if not is_enrolled():
        return {}
    s = load_state()
    return {} if s.get("revoked") else dict(s.get("settings") or {})


def managed_shared() -> dict[str, Any]:
    """2.17: the group's roles, destinations, formats and antivirus choices (shared.py), as stored here."""
    if not is_enrolled():
        return {}
    s = load_state()
    doc = s.get("shared")
    return {} if s.get("revoked") or not isinstance(doc, dict) else doc


def check_local_change(section: str, current: dict[str, Any], values: dict[str, Any]) -> None:
    """Called by ConfigManager.update_section: under normal/strict lockdown a managed setting cannot be changed
    on the device (sending the same value is fine, so a form that posts the whole section still saves)."""
    if lockdown_mode() == "off":
        return
    managed = managed_settings().get(section) or {}
    changed = [k for k, v in values.items() if k in managed and v != managed[k]]
    if changed:
        raise ValueError(f"CENTRALLY_MANAGED: {', '.join(f'{section}.{k}' for k in changed)} is managed by the "
                         "central console (lockdown is on); change it in the console's group profile")


def admin_lockdown_denial(username: str, is_local_screen: bool) -> dict[str, str] | None:
    """None if this administrator may use the device's admin panel now, else the error detail."""
    mode = lockdown_mode()
    if mode == "off":
        return None
    exceptions = load_state().get("exception_users") or []
    if username in exceptions:
        return None
    if mode == "normal" and is_local_screen:
        return None
    return {"code": "LOCKDOWN_" + mode.upper(), "message": (
        "This device is in lockdown: its admin panel opens only on its own screen; manage it from the central console"
        if mode == "normal" else
        "This device is in strict lockdown: manage it from the central console, or open it with an emergency code")}


# ------------------------------------------------------------------------------------------------ compliance
def compliance(cfg: AppConfig | None = None, settings: dict[str, dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Managed settings whose value on the device differs from the profile."""
    cfg = cfg or get_config_manager().config
    objects = managed_shared() if settings is None else {}
    settings = managed_settings() if settings is None else settings
    data = cfg.model_dump(mode="json")
    out = []
    for section, values in settings.items():
        for key, want in values.items():
            have = (data.get(section) or {}).get(key)
            if have != want:
                out.append({"key": f"{section}.{key}", "profile": want, "device": have})
    if objects:
        from backend.app.central import shared

        out += shared.diffs(objects)
    return out


def _merged(settings: dict[str, dict[str, Any]]) -> AppConfig:
    cm = get_config_manager()
    current = cm.config.model_dump(mode="json")
    trial = json.loads(json.dumps(current))
    for section, values in settings.items():
        enforce_production_lock(section, current.get(section) or {}, values)
        trial.setdefault(section, {}).update(values)
    return AppConfig.model_validate(trial)


def _apply_settings(settings: dict[str, dict[str, Any]]) -> None:
    cm = get_config_manager()
    with cm.lock:
        cm.save(_merged(settings))


# ------------------------------------------------------------------------------------------------ transport
class Transport:
    """HTTPS to the console's agent port: TLS pinned to the console's CA, the console's fixed name checked through
    SNI, and this device's client certificate. Tests replace ``transport`` with an in-process one."""

    timeout = 30.0

    def fetch_ca(self, base: str) -> str:
        """The console's CA certificate. Not trusted yet: the caller checks it against the connect code."""
        import httpx

        r = httpx.get(base + "/api/agent/v1/ca", verify=False, timeout=self.timeout)  # noqa: S501 - pinned below
        r.raise_for_status()
        return r.text

    def _ctx(self, ca_pem: str, with_cert: bool):
        import ssl

        ctx = ssl.create_default_context(cadata=ca_pem)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if with_cert:
            pem = agent_dir() / "device.pem"
            if pem.exists():
                ctx.load_cert_chain(str(pem))
            else:  # connected before 2.17
                ctx.load_cert_chain(str(agent_dir() / "device.crt"), str(agent_dir() / "device.key"))
        return ctx

    def call(self, base: str, ca_pem: str, method: str, path: str, body: dict[str, Any] | None = None,
             with_cert: bool = True, stream_to: Path | None = None, max_bytes: int = 0,
             timeout: float | None = None) -> tuple[int, Any]:
        import httpx

        ext = {"sni_hostname": AGENT_SERVER_NAME}
        with httpx.Client(verify=self._ctx(ca_pem, with_cert), timeout=timeout or self.timeout) as c:
            if stream_to is not None:
                with c.stream(method, base + path, extensions=ext) as r:
                    if r.status_code != 200:
                        r.read()
                        return r.status_code, _json_or_text(r.content)
                    total = 0
                    with stream_to.open("wb") as out:
                        for chunk in r.iter_bytes(1024 * 1024):
                            total += len(chunk)
                            if max_bytes and total > max_bytes:
                                raise AgentError("TOO_BIG", "فایل دریافتی از کنسول بزرگ‌تر از حد مجاز است.")
                            out.write(chunk)
                    return 200, None
            r = c.request(method, base + path, json=body, extensions=ext)
            return r.status_code, _json_or_text(r.content)


def _json_or_text(content: bytes) -> Any:
    try:
        return json.loads(content)
    except ValueError:
        return content.decode("utf-8", "replace")[:500]


transport: Transport = Transport()


def _base() -> str:
    return get_config_manager().config.agent.central_url


def _ca() -> str:
    return (agent_dir() / "ca.crt").read_text(encoding="ascii")


def _call(method: str, path: str, body: dict[str, Any] | None = None, **kw: Any) -> tuple[int, Any]:
    return transport.call(_base(), _ca(), method, path, body, **kw)


# ------------------------------------------------------------------------------------------------ facts
def collect_facts() -> dict[str, Any]:
    """What the console shows and alerts on. Counts only; never a file name, user name or setting value."""
    from backend.app import __version__
    from backend.app.db import (
        QuarantineRecord, ScannerEngine, SupportRequest, TransferSession, get_session_factory)
    from backend.app.main import collect_health

    cfg = get_config_manager().config
    h = collect_health()
    since = _now() - timedelta(hours=24)
    db = get_session_factory()()
    try:
        engines = []
        for e in db.query(ScannerEngine).order_by(ScannerEngine.priority, ScannerEngine.id).all():
            upd = e.last_db_updated_at
            if upd is not None and upd.tzinfo is None:
                upd = upd.replace(tzinfo=timezone.utc)
            source = json.loads(e.update_json or "{}").get("source", "vendor") if e.update_json else "vendor"
            # 2.6: where it runs and which build scans, so the console sees the same as the kiosk's engines page
            try:
                from backend.app.enginepack.runtime import describe_json

                rt = describe_json(e.engine_type, e.config_json)
            except Exception:
                rt = {}
            engines.append({
                "runtime": rt.get("runtime", ""), "engine_version": rt.get("version", ""), "digest": rt.get("digest", ""),
                "name": e.name, "type": e.engine_type, "enabled": e.enabled, "required": e.required,
                "health": e.last_health_status, "db_version": e.last_db_version,
                "db_age_hours": round((_now() - upd).total_seconds() / 3600, 1) if upd else None,
                "max_db_age_hours": e.max_db_age_hours, "update_source": source,
                # 2.10: which engine container (pack) and serial runs here
                "pack_id": rt.get("source_detail", "") if e.engine_type == "pack" else "",
                "serial": rt.get("serial") if e.engine_type == "pack" else None,
            })
        tx = db.query(TransferSession).filter(TransferSession.started_at >= since, TransferSession.kind == "transfer")
        transfers = tx.count()
        threats = tx.filter(TransferSession.status.in_(["aborted_malware", "aborted_spoof"])).count()
        threats += db.query(QuarantineRecord).filter(QuarantineRecord.created_at >= since).count()
        threats += db.query(TransferSession).filter(  # 2.17: an infected drive found by "only check"
            TransferSession.started_at >= since, TransferSession.kind == "check", TransferSession.infected_files > 0).count()
        if cfg.deployment.role == "mav":  # a web MAV server: uploaded files instead of transfers
            from backend.app.db import MavScan

            scans = db.query(MavScan).filter(MavScan.created_at >= since)
            transfers = scans.count()
            threats = scans.filter(MavScan.verdict == "infected").count()
        quarantine = db.query(QuarantineRecord).filter(QuarantineRecord.status == "quarantined").count()
        support = db.query(SupportRequest).filter(SupportRequest.status == "open").count()
    finally:
        db.close()
    s = load_state()
    scratch = h["checks"].get("scratch_disk", {})
    return {
        "version": __version__, "role": cfg.deployment.role, "hostname": socket.gethostname(),
        "name": cfg.branding.public_name or cfg.ui.site_name,
        "status": h["status"], "ready": h["ready"], "problems": h["problems"],
        "engines": engines, "scratch_used_percent": scratch.get("used_percent"),
        "transfers_24h": transfers, "threats_24h": threats, "quarantine": quarantine, "support_open": support,
        "kernel_usb_cves_ok": bool(h["checks"].get("kernel_usb_cves", {}).get("ok", True)),
        # 2.5.3: hardening baseline (all checks, texts only for those that need a fix) and the inventory hash
        "hardening": _hardening_facts(), "inventory_hash": _inventory().get("hash", ""),
        "applied_serial": int(s.get("applied_serial", 0)), "compliance": compliance(),
        "lockdown": s.get("lockdown", "off"), "override_until": s.get("override_until", ""),
        "cert_not_after": s.get("cert_not_after", ""), "last_error": s.get("last_error", ""),
        "last_drift": s.get("last_drift") or {}, "time": _iso(_now()), "remote_support": _remote_facts(),
        "audit_chain": _audit_facts(),
        # 2.17: upgrades from the console (upgrade.py): how the last one went, and whether this device takes one
        "upgrade": upgrade.facts(), "can_upgrade": upgrade.able(),
    }


def _audit_facts() -> dict[str, Any]:
    """2.17: where this device's event log ends (signed checkpoint), so the console notices when it is cut."""
    from backend.app.audit import chain_facts

    try:
        return chain_facts()
    except Exception:
        log.exception("audit checkpoint could not be read")
        return {}


def _remote_facts() -> dict[str, Any]:
    """2.8.9: whether a remote session can be started on this device (root's switch) and whether one runs."""
    try:
        from backend.app.central.commands import remote_facts

        return remote_facts()
    except Exception:
        return {}


_INV_CACHE: dict[str, Any] = {}


def _inventory() -> dict[str, Any]:
    """The software inventory (inventory.py), rebuilt only when dpkg's database, the kernel or the version changed."""
    import platform

    from backend.app import __version__
    from backend.app import inventory

    try:
        mt = Path("/var/lib/dpkg/status").stat().st_mtime_ns
    except OSError:
        mt = 0
    key = f"{mt}|{platform.release()}|{__version__}"
    if _INV_CACHE.get("key") != key:
        try:
            _INV_CACHE.update(key=key, inv=inventory.collect())
        except Exception:
            log.exception("inventory failed")
            return {}
    return _INV_CACHE["inv"]


def _hardening_facts() -> list[dict[str, Any]]:
    from backend.app import hardening

    try:
        return hardening.compact(hardening.cached_checks())
    except Exception:
        log.exception("hardening checks failed")
        return []


# ------------------------------------------------------------------------------------------------ connect
def parse_connect_code(text: str) -> dict[str, Any]:
    m = CODE_RE.match("".join(str(text).split()))
    if not m:
        raise AgentError("BAD_CODE", "این کد اتصال نیست. آن را کامل از صفحه «افزودن دستگاه» کنسول مرکزی کپی کنید "
                                     "(با kmav:// شروع می‌شود).")
    port = int(m["port"])
    if not 1 <= port <= 65535:
        raise AgentError("BAD_CODE", "شماره درگاه داخل کد اتصال درست نیست.")
    return {"host": m["host"], "port": port, "code": m["code"].upper(), "fingerprint": m["fp"].lower()}


def _new_key_and_csr() -> tuple[bytes, str]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "kiosk-mav-device")]))
           .sign(key, hashes.SHA256()))
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return pem, csr.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _check_issued(cert_pem: str, ca_pem: str, device_id: str, key_pem: bytes) -> datetime:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    cert = x509.load_pem_x509_certificate(cert_pem.encode("ascii"))
    ca = x509.load_pem_x509_certificate(ca_pem.encode("ascii"))
    cert.verify_directly_issued_by(ca)
    cn = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
    if not cn or cn[0].value != device_id:
        raise AgentError("BAD_REPLY", "گواهی‌ای که کنسول داد با این دستگاه جور نیست.")
    key = serialization.load_pem_private_key(key_pem, password=None)
    if cert.public_key().public_numbers() != key.public_key().public_numbers():  # type: ignore[union-attr]
        raise AgentError("BAD_REPLY", "گواهی‌ای که کنسول داد با کلید این دستگاه جور نیست.")
    return cert.not_valid_after_utc


def connect(code_text: str, actor: str) -> dict[str, Any]:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    cm = get_config_manager()
    if cm.config.deployment.role == "central":
        raise AgentError("IS_CENTRAL", "این سرور خودش کنسول مرکزی است و به کنسول دیگری وصل نمی‌شود.")
    with _lock:
        if is_enrolled():
            raise AgentError("ALREADY", "این دستگاه همین حالا به یک کنسول مرکزی وصل است.")
        c = parse_connect_code(code_text)
        host = c["host"]
        base = f"https://{host}:{c['port']}"
        try:
            ca_pem = transport.fetch_ca(base)
            ca = x509.load_pem_x509_certificate(ca_pem.encode("ascii"))
        except AgentError:
            raise
        except Exception as exc:
            raise AgentError("UNREACHABLE", f"کنسول مرکزی در {host}:{c['port']} در دسترس نیست "
                                            f"({exc.__class__.__name__}). نشانی، درگاه و دیوار آتش (فایروال) را بررسی کنید.") from exc
        fp = hashlib.sha256(ca.public_bytes(serialization.Encoding.DER)).hexdigest()
        if fp != c["fingerprint"]:
            record_audit(action="agent.connect_ca_mismatch", actor=actor, severity="CRITICAL", resource_type="agent",
                         details={"console": f"{host}:{c['port']}"})
            raise AgentError("CA_MISMATCH", "گواهی کنسول با کد اتصال جور نیست. ممکن است کسی در مسیر شبکه خودش را جای کنسول جا زده باشد یا کد مال "
                                            "کنسول دیگری است. اتصال انجام نشد.")
        key_pem, csr = _new_key_and_csr()
        facts = {"hostname": socket.gethostname(), "role": cm.config.deployment.role,
                 "name": cm.config.branding.public_name or cm.config.ui.site_name}
        try:
            from backend.app import __version__

            facts["version"] = __version__
            code, body = transport.call(base, ca_pem, "POST", "/api/agent/v1/enroll",
                                        {"code": c["code"], "csr": csr, "facts": facts}, with_cert=False)
        except Exception as exc:
            raise AgentError("UNREACHABLE", f"ارتباط با کنسول مرکزی برقرار نشد ({exc.__class__.__name__}).") from exc
        if code != 200 or not isinstance(body, dict):
            detail = body.get("detail") if isinstance(body, dict) else None
            msg = detail.get("message") if isinstance(detail, dict) else None
            raise AgentError("REFUSED", msg or "کنسول مرکزی کد اتصال را نپذیرفت (کد اشتباه است، مهلتش تمام شده یا قبلاً استفاده شده).")
        device_id = str(body.get("device_id") or "")
        if not re.match(r"^kmav-[a-z0-9]{8,32}$", device_id):
            raise AgentError("BAD_REPLY", "کنسول پاسخ نامفهومی داد.")
        not_after = _check_issued(str(body.get("cert") or ""), ca_pem, device_id, key_pem)
        d = agent_dir()
        if d.exists():
            shutil.rmtree(d)
        _save_identity(key_pem, str(body["cert"]))
        _write_private(d / "ca.crt", ca_pem.encode("ascii"), 0o644)
        save_state({
            "console": f"{host}:{c['port']}", "ca_fingerprint": fp, "device_id": device_id,
            "state_key": str(body.get("state_key") or ""),
            "emergency_secret": cm.encrypt_value(str(body.get("emergency_secret") or "").encode("ascii")),
            "cert_not_after": _iso(not_after), "connected_at": _iso(_now()), "connected_by": actor,
            "applied_serial": 0, "settings": {}, "lockdown": "off", "exception_users": [],
            "auto_remediate": False, "av_central_updates": False, "group": "",
        })
        cm.update_section("agent", {"enrolled": True, "central_url": base, "device_id": device_id,
                                    "checkin_minutes": int(body.get("checkin_minutes") or 5)})
        record_audit(action="agent.connected", actor=actor, severity="WARNING", resource_type="agent",
                     resource_id=device_id, details={"console": f"{host}:{c['port']}", "ca": fp[:16]})
    try:
        res = run_once(background=True)
    except Exception as exc:  # connected all the same; the next check-in retries
        res = {"status": "error", "reason": exc.__class__.__name__}
    from backend.app.enginepack.containers import offer_key

    offer_key(str(load_state().get("state_key") or ""), actor)
    agent_loop.start()
    return {"device_id": device_id, "console": f"{host}:{c['port']}", "first_checkin": res}


def _release(reason: str, actor: str) -> None:
    """Back to a fully local device (keys and pinned console removed; settings keep their current values)."""
    cm = get_config_manager()
    s = load_state()
    if agent_dir().exists():
        shutil.rmtree(agent_dir(), ignore_errors=True)
    _cache["mtime"] = None
    cm.update_section("agent", {"enrolled": False, "central_url": "", "device_id": "", "checkin_minutes": 5})
    record_audit(action="agent.disconnected", actor=actor, severity="WARNING", resource_type="agent",
                 resource_id=str(s.get("device_id", "")), details={"reason": reason, "console": s.get("console", ""),
                                                                   "update_sources": _engines_to_local()})


def leave(actor: str, *, emergency: bool = False) -> dict[str, Any]:
    """Disconnect from the console. Allowed while lockdown is off (like removing a host from vCenter on the host)
    or with an emergency code; under lockdown the console removes the device."""
    with _lock:
        if not is_enrolled():
            raise AgentError("NOT_CONNECTED", "این دستگاه به کنسول مرکزی وصل نیست.")
        if not emergency and lockdown_mode() != "off":
            raise AgentError("LOCKDOWN", "دستگاه در حالت قفل است؛ آن را از کنسول مرکزی حذف کنید یا کد اضطراری بگیرید.")
        told = False
        try:
            code, _ = _call("POST", "/api/agent/v1/leave", {"reason": "emergency" if emergency else "local"})
            told = code == 200
        except Exception:
            told = False
        _release("emergency_code" if emergency else "local_admin", actor)
    return {"ok": True, "console_told": told}


# ------------------------------------------------------------------------------------------------ check-in
def _set_error(msg: str) -> None:
    s = load_state()
    if s.get("last_error") != msg:
        s["last_error"] = msg
        save_state(s)


def _apply_state(doc: dict[str, Any], actor: str = "central") -> None:
    from backend.app.central import shared

    settings = doc["settings"]
    objects = shared.seal(doc.get("shared") or {}, [managed_shared()])
    _apply_settings(settings)
    problems = shared.apply(objects)
    s = load_state()
    s["shared"] = objects
    s.update(applied_serial=doc["serial"], applied_at=_iso(_now()), settings=settings, lockdown=doc["lockdown"],
             exception_users=doc["exception_users"], auto_remediate=bool(doc.get("auto_remediate")),
             av_central_updates=bool(doc.get("av_central_updates")), group=doc.get("group", ""))
    save_state(s)
    get_config_manager().update_section("agent", {"checkin_minutes": doc["checkin_minutes"]})
    record_audit(action="agent.profile_applied", actor=actor, severity="WARNING", resource_type="agent",
                 resource_id=str(doc["serial"]), details={"group": doc.get("group", ""), "lockdown": doc["lockdown"],
                                                         "settings": profile.managed_keys(settings),
                                                         **({"objects": shared.managed_names(objects)} if objects else {}),
                                                         **({"not_applied": problems} if problems else {})})
    if doc.get("av_central_updates"):
        _engines_to_central()


def _engines_to_central() -> list[str]:
    """Antivirus engines that can take packages get "from central management" as their update source."""
    from backend.app.db import ScannerEngine, get_session_factory
    from backend.app.scanners import updates

    changed = []
    db = get_session_factory()()
    try:
        for e in db.query(ScannerEngine).all():
            if not updates.supports_sources(e.engine_type):
                continue
            cur = updates.load_settings(e.update_json)
            if cur.get("source") == "central":
                continue
            # 2.17: remembered, so that a device that leaves the console does not go on asking it for updates
            cur["before_central"] = {"source": cur.get("source") or "vendor", "mirror_url": cur.get("mirror_url") or ""}
            cur.update(source="central", mirror_url="")
            e.update_json = json.dumps(cur)
            changed.append(e.name)
        db.commit()
    finally:
        db.close()
    if changed:
        record_audit(action="agent.av_source_central", actor="central", resource_type="scanner_engine",
                     details={"engines": changed})
    return changed


def _engines_to_local() -> list[str]:
    """2.17: after leaving the console every engine goes back to the source it had before (the vendor's servers when
    nothing is known), otherwise the databases would silently grow old until transfers stop."""
    from backend.app.db import ScannerEngine, get_session_factory
    from backend.app.scanners import updates

    changed = []
    with get_session_factory()() as db:
        for e in db.query(ScannerEngine).all():
            cur = updates.load_settings(e.update_json)
            if cur.get("source") != "central":
                continue
            old = cur.pop("before_central", None) or {}
            allowed = updates.ENGINE_SOURCES.get(e.engine_type, ("vendor",))
            source = old.get("source") if old.get("source") in allowed and old.get("source") != "central" else "vendor"
            cur.update(source=source, mirror_url=old.get("mirror_url", "") if source == "mirror" else "")
            e.update_json = json.dumps(cur)
            changed.append(f"{e.name}: {source}")
        db.commit()
    return changed


def _drift_pass() -> list[dict[str, Any]]:
    """Puts managed values back where the lockdown or the group's automatic remediation says so."""
    s = load_state()
    diffs = compliance()
    if not diffs or override_active(s):
        return diffs
    if s.get("lockdown", "off") in ("normal", "strict") or s.get("auto_remediate"):
        try:
            _apply_settings(s.get("settings") or {})
            from backend.app.central import shared

            shared.apply(managed_shared())
        except Exception as exc:  # a profile value the device can no longer accept: report, do not loop
            _set_error(f"drift correction failed: {exc.__class__.__name__}")
            return diffs
        left = compliance()  # an object this device cannot take stays a difference; it is not "corrected" every time
        stuck = {d["key"] for d in left}
        fixed = [d["key"] for d in diffs if d["key"] not in stuck]
        if fixed:
            record_audit(action="agent.drift_corrected", actor="central", severity="WARNING", resource_type="agent",
                         details={"settings": fixed})
            s = load_state()
            s["last_drift"] = {"at": _iso(_now()), "settings": fixed}
            save_state(s)
        return left
    return diffs


def _renew_if_due(force: bool = False) -> bool:
    s = load_state()
    na = _parse(s.get("cert_not_after"))
    if not force and na and na - _now() > timedelta(days=RENEW_BEFORE_DAYS):
        return False
    key_pem, csr = _new_key_and_csr()
    code, body = _call("POST", "/api/agent/v1/renew", {"csr": csr})
    if code != 200 or not isinstance(body, dict):
        return False
    not_after = _check_issued(str(body.get("cert") or ""), _ca(), str(s.get("device_id")), key_pem)
    _save_identity(key_pem, str(body["cert"]))
    s = load_state()
    s["cert_not_after"] = _iso(not_after)
    save_state(s)
    record_audit(action="agent.certificate_renewed", actor="agent", resource_type="agent",
                 details={"not_after": _iso(not_after)})
    return True


_engine_sync = threading.Lock()


def _sync_engines(offers: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Installs what the console publishes. A bundle is up to several gigabytes: 2.17 takes no agent lock for it, so
    an emergency code, connecting and leaving work while it runs. One at a time; the next check-in asks again."""
    from backend.app.enginepack import containers

    if not _engine_sync.acquire(blocking=False):
        return []
    try:
        return containers.sync_from_console(offers)
    except Exception as exc:
        log.warning("engine containers not synced: %s", exc.__class__.__name__)
        return []
    finally:
        _engine_sync.release()


def run_once(background: bool = False) -> dict[str, Any]:
    """One check-in. ``background``: engine downloads go on in a thread of their own, so the next check-ins, the
    minute heartbeat and the page that asked for this one do not wait for them."""
    result = _checkin()
    offers = result.pop("_offers", None)
    if offers:
        if background:
            threading.Thread(target=_sync_engines, args=(offers,), name="engine-sync", daemon=True).start()
        elif synced := _sync_engines(offers):
            result["engines"] = synced
    return result


def _checkin() -> dict[str, Any]:
    """Correct drift, report, fetch a newer profile, renew the certificate when due."""
    with _lock:
        if not is_enrolled():
            return {"status": "not_connected"}
        s = load_state()
        if s.get("revoked"):
            return {"status": "revoked"}
        diffs = _drift_pass()
        facts = collect_facts()
        facts["compliance"] = diffs
        try:
            code, body = _call("POST", "/api/agent/v1/checkin", {"facts": facts})
        except AgentError:
            raise
        except Exception as exc:
            _set_error(f"console unreachable ({exc.__class__.__name__})")
            # 2.8.8: how long the console could not be reached is reported once it can be again
            s = load_state()
            s.setdefault("unreachable_since", _iso(_now()))
            s["unreachable_tries"] = int(s.get("unreachable_tries", 0)) + 1
            s["unreachable_reason"] = exc.__class__.__name__
            save_state(s)
            return {"status": "unreachable", "reason": exc.__class__.__name__}
        if code == 200 and s.get("unreachable_since"):
            from backend.app.central import power

            since = _parse(s.get("unreachable_since"))
            power.queue("console_unreachable", since=s.get("unreachable_since"), until=_iso(_now()),
                        seconds=int((_now() - since).total_seconds()) if since else None,
                        tries=int(s.get("unreachable_tries", 0)), reason=str(s.get("unreachable_reason", ""))[:64])
            s = load_state()
            for k in ("unreachable_since", "unreachable_tries", "unreachable_reason"):
                s.pop(k, None)
            save_state(s)
        if code in (401, 403) and isinstance(body, dict) and (body.get("detail") or {}).get("code") == "DEVICE_REMOVED":
            _release("removed_by_console", "central")
            return {"status": "removed"}
        if code != 200 or not isinstance(body, dict):
            _set_error(f"console answered {code}")
            return {"status": "error", "http": code}
        result: dict[str, Any] = {"status": "ok", "applied_serial": int(s.get("applied_serial", 0))}
        if body.get("inventory_wanted"):  # 2.5.3: the console has not seen this software inventory yet
            try:
                icode, _ = _call("POST", "/api/agent/v1/inventory", {"inventory": _inventory()})
                result["inventory_sent"] = icode == 200
            except Exception as exc:
                log.warning("inventory not sent: %s", exc.__class__.__name__)
        if int(body.get("desired_serial") or 0) > int(s.get("applied_serial", 0)):
            code, doc = _call("GET", "/api/agent/v1/state")
            try:
                if code != 200 or not isinstance(doc, dict):
                    raise st.StateRejected(f"console answered {code}")
                data = str(doc.get("state", "")).encode("utf-8")
                verified = st.verify(data, doc.get("signature") or {}, device_id=str(s.get("device_id")),
                                     pinned_key_b64=str(s.get("state_key", "")),
                                     applied_serial=int(s.get("applied_serial", 0)))
                _merged(verified["settings"])  # validates against the whole configuration first
                _apply_state(verified)
                result.update(status="applied", applied_serial=verified["serial"])
                _call("POST", "/api/agent/v1/applied", {"serial": verified["serial"], "ok": True,
                                                        "compliance": compliance()})
            except (st.StateRejected, ValueError) as exc:
                record_audit(action="agent.profile_rejected", actor="central", severity="CRITICAL",
                             resource_type="agent", details={"reason": str(exc)[:300]})
                _call("POST", "/api/agent/v1/applied", {"serial": int(body.get("desired_serial") or 0), "ok": False,
                                                        "reason": str(exc)[:300]})
                result.update(status="rejected", reason=str(exc)[:300])
        try:
            if _renew_if_due(bool(body.get("renew"))):
                result["renewed"] = True
        except Exception as exc:
            log.warning("certificate renewal failed: %s", exc.__class__.__name__)
        # 2.8.8: power/availability events and transfer reports (a console older than 2.8.8 asks for neither)
        try:
            from backend.app.central import power

            result["events_sent"] = power.flush()
        except Exception as exc:
            log.warning("events not sent: %s", exc.__class__.__name__)
        if body.get("support_wanted"):  # 2.8.9: support requests (a console older than 2.8.9 does not ask)
            from backend.app.central import commands

            result["support_sent"] = commands.push_support()
        level = body.get("transfer_reports")
        if level in ("full", "anonymous"):
            try:
                from backend.app.central import reports

                result["transfers_sent"] = reports.send(level)
            except Exception as exc:
                log.warning("transfer reports not sent: %s", exc.__class__.__name__)
        elif level == "off":
            s = load_state()
            if s.get("transfer_reports") != "off":  # nothing is kept for later: reports start again from now
                s.update(transfer_reports="off", transfer_cursor=_iso(_now()))
                save_state(s)
        # 2.10: antivirus engine containers the console publishes (a console older than 2.10 sends none)
        upgrade.handle(body.get("upgrade"))
        offers = body.get("engines")
        if isinstance(offers, list) and offers:
            result["_offers"] = offers
        s = load_state()
        s["last_checkin"] = _iso(_now())
        if result["status"] != "rejected":
            s["last_error"] = ""
        save_state(s)
        return result


def download_pack(engine_type: str, dest: Path, max_bytes: int) -> int:
    """GET the console's current antivirus package for ``engine_type`` (mutual TLS). Returns the HTTP status."""
    code, _ = _call("GET", f"/api/agent/v1/avpacks/{engine_type}", stream_to=dest, max_bytes=max_bytes)
    return code


def download_engine(pack_id: str, dest: Path, max_bytes: int) -> int:
    """2.10: GET the console's engine bundle (.kmavengine) for ``pack_id`` (mutual TLS). Returns the HTTP status."""
    code, _ = _call("GET", f"/api/agent/v1/engines/{pack_id}", stream_to=dest, max_bytes=max_bytes, timeout=3600)
    return code


def pinned_pack_key() -> list[bytes]:
    """The console's signing key, trusted for antivirus packages it hands out (besides fleet.trusted_public_keys)."""
    import base64

    if not is_enrolled():
        return []
    k = load_state().get("state_key")
    return [base64.b64decode(k)] if k else []


# ------------------------------------------------------------------------------------------------ emergency
def emergency_request(actor: str) -> dict[str, Any]:
    if not is_enrolled():
        raise AgentError("NOT_CONNECTED", "این دستگاه به کنسول مرکزی وصل نیست.")
    s = load_state()
    req = s.get("emergency_request") or {}
    exp = _parse(req.get("expires_at"))
    if not req or not exp or exp < _now():
        req = {"code": st.new_request_code(), "expires_at": _iso(_now() + timedelta(minutes=REQUEST_TTL_MINUTES)),
               "tries": 0}
        s["emergency_request"] = req
        save_state(s)
        record_audit(action="agent.emergency_requested", actor=actor, severity="WARNING", resource_type="agent")
    return {"request_code": req["code"], "device_id": s.get("device_id"), "expires_at": req["expires_at"]}


def emergency_answer(answer: str, actor: str) -> dict[str, Any]:
    with _lock:
        if not is_enrolled():
            raise AgentError("NOT_CONNECTED", "این دستگاه به کنسول مرکزی وصل نیست.")
        s = load_state()
        req = s.get("emergency_request") or {}
        exp = _parse(req.get("expires_at"))
        if not req or not exp or exp < _now():
            raise AgentError("NO_REQUEST", "مهلت کد درخواست تمام شده؛ «کد درخواست تازه» بگیرید.")
        secret = get_config_manager().decrypt_value(str(s.get("emergency_secret", ""))).decode("ascii")
        res = st.check_answer(secret, str(s.get("device_id")), req["code"], answer)
        if res is None:
            req["tries"] = int(req.get("tries", 0)) + 1
            if req["tries"] >= REQUEST_MAX_TRIES:
                s.pop("emergency_request", None)
            else:
                s["emergency_request"] = req
            save_state(s)
            record_audit(action="agent.emergency_failed", actor=actor, severity="WARNING", resource_type="agent",
                         details={"tries": req["tries"]})
            raise AgentError("BAD_ANSWER", "کد پاسخ درست نیست." + (" کد درخواست دیگر کار نمی‌کند؛ کد تازه بگیرید."
                                                                   if req["tries"] >= REQUEST_MAX_TRIES else ""))
        action, hours = res
        s.pop("emergency_request", None)
        if action == "D":
            save_state(s)
            record_audit(action="agent.emergency_used", actor=actor, severity="CRITICAL", resource_type="agent",
                         details={"action": "disconnect"})
            return {"action": "disconnect", **leave(actor, emergency=True)}
        until = _now() + timedelta(hours=hours)
        s.update(override_until=_iso(until), override_by=actor)
        save_state(s)
        record_audit(action="agent.emergency_used", actor=actor, severity="CRITICAL", resource_type="agent",
                     details={"action": "unlock", "hours": hours, "until": _iso(until)})
        return {"action": "unlock", "until": _iso(until)}


def end_override(actor: str) -> None:
    s = load_state()
    if s.pop("override_until", None):
        s.pop("override_by", None)
        save_state(s)
        record_audit(action="agent.emergency_closed", actor=actor, resource_type="agent")


# ------------------------------------------------------------------------------------------------ loop
class AgentLoop:
    def __init__(self) -> None:
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.last: dict[str, Any] = {}

    def start(self) -> None:
        if os.environ.get("KIOSK_MAV_DISABLE_AGENT") == "1":
            return
        if self._thread and self._thread.is_alive():
            return
        try:  # 2.8.8: how the previous run ended (power cut, reboot, crash...), for the console
            from backend.app.central import power

            power.on_startup()
        except Exception:
            log.exception("start-up event not recorded")
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="central-agent", daemon=True)
        self._thread.start()
        from backend.app.central.commands import command_loop  # 2.8.9: the fast command channel

        command_loop.start()

    def stop(self) -> None:
        running = bool(self._thread and self._thread.is_alive())
        self._stop.set()
        from backend.app.central.commands import command_loop

        command_loop.stop()
        if running and is_enrolled():
            try:  # 2.8.8: reboot / power off / service stop, told to the console right away
                from backend.app.central import power

                power.on_shutdown()
            except Exception:
                log.exception("shutdown event not recorded")

    def _loop(self) -> None:
        from backend.app.central import power

        due = time.monotonic() + 15.0
        while not self._stop.wait(60.0 if time.monotonic() + 60.0 < due else max(1.0, due - time.monotonic())):
            cfg = get_config_manager().config.agent
            if not cfg.enrolled:
                continue
            power.heartbeat()  # 2.8.8: every minute, so the down time after a power cut is known to the minute
            if time.monotonic() < due:
                continue
            # a little jitter so a fleet that rebooted together does not check in at the same second
            due = time.monotonic() + cfg.checkin_minutes * 60.0 + secrets.randbelow(20)
            try:
                self.last = run_once(background=True)
                self.last["at"] = time.time()
            except Exception:
                log.exception("agent check-in failed")


agent_loop = AgentLoop()


# ------------------------------------------------------------------------------------------------ device API
router = APIRouter(prefix="/api/admin/agent", tags=["central-agent"])


def _err(exc: AgentError, status: int = 400) -> HTTPException:
    return HTTPException(status_code=status, detail={"code": exc.code, "message": str(exc)})


def _managed_objects() -> dict[str, list[str]]:
    from backend.app.central import shared

    return shared.managed_keys(managed_shared())


def _status_view() -> dict[str, Any]:
    cfg = get_config_manager().config
    s = load_state()
    return {
        "role": cfg.deployment.role, "enrolled": cfg.agent.enrolled, "console": s.get("console", ""),
        "device_id": cfg.agent.device_id, "group": s.get("group", ""), "lockdown": s.get("lockdown", "off"),
        "lockdown_in_force": lockdown_mode(), "exception_users": s.get("exception_users", []),
        "auto_remediate": bool(s.get("auto_remediate")), "av_central_updates": bool(s.get("av_central_updates")),
        "managed": profile.managed_keys(managed_settings()),
        "managed_objects": _managed_objects(),
        "managed_labels": profile.labels(profile.managed_keys(managed_settings())), "compliance": compliance() if cfg.agent.enrolled else [],
        "applied_serial": s.get("applied_serial", 0), "applied_at": s.get("applied_at", ""),
        "last_checkin": s.get("last_checkin", ""), "last_error": s.get("last_error", ""),
        "last_drift": s.get("last_drift"), "cert_not_after": s.get("cert_not_after", ""),
        # 2.8.8: what this device reports to the console besides its state
        "transfer_reports": s.get("transfer_reports", ""), "transfers_reported_at": s.get("transfers_reported_at", ""),
        "pending_events": len(s.get("pending_events") or []),
        "connected_at": s.get("connected_at", ""), "override_until": s.get("override_until", "")
        if override_active(s) else "", "checkin_minutes": cfg.agent.checkin_minutes,
        "emergency_request": (s.get("emergency_request") or {}).get("code", "")
        if _parse((s.get("emergency_request") or {}).get("expires_at")) and
        _parse((s.get("emergency_request") or {}).get("expires_at")) > _now() else "",  # type: ignore[operator]
    }


@router.get("")
def api_status(_admin_user=Depends(require_admin_identity)):
    """Readable during lockdown too, so the device's screen can say why its panel is closed."""
    return _status_view()


class ConnectIn(BaseModel):
    connect_code: str = Field(..., min_length=20, max_length=400)


@router.post("/connect")
def api_connect(payload: ConnectIn, request: Request, admin=Depends(require_admin)):
    try:
        res = connect(payload.connect_code, admin.username)
    except AgentError as exc:
        raise _err(exc) from exc
    return {"ok": True, **res, "status": _status_view()}


@router.post("/checkin")
def api_checkin_now(admin=Depends(require_admin)):
    try:
        res = run_once(background=True)
    except AgentError as exc:
        raise _err(exc) from exc
    agent_loop.last = res
    return {"result": res, "status": _status_view()}


@router.post("/leave")
def api_leave(admin=Depends(require_admin)):
    try:
        res = leave(admin.username)
    except AgentError as exc:
        raise _err(exc, 409) from exc
    return {**res, "status": _status_view()}


@router.post("/emergency/request")
def api_emergency_request(admin=Depends(require_admin_identity)):
    try:
        return emergency_request(admin.username)
    except AgentError as exc:
        raise _err(exc, 409) from exc


class AnswerIn(BaseModel):
    answer: str = Field(..., min_length=10, max_length=40)


@router.post("/emergency/answer")
def api_emergency_answer(payload: AnswerIn, admin=Depends(require_admin_identity)):
    try:
        res = emergency_answer(payload.answer, admin.username)
    except AgentError as exc:
        raise _err(exc, 400 if exc.code == "BAD_ANSWER" else 409) from exc
    return {**res, "status": _status_view()}


@router.post("/emergency/close")
def api_emergency_close(admin=Depends(require_admin_identity)):
    end_override(admin.username)
    return {"ok": True, "status": _status_view()}
