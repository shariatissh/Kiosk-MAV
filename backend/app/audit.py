"""Unified, tamper-evident audit trail (DB hash chain) + asynchronous RFC 5424 SIEM forwarder (v2).

* Q5 – audit entries are written in their own DB session, so recording an audit event never commits (or
  rolls back) the caller's unrelated pending changes.
* I14 – every row carries ``prev_hash`` and ``entry_hash = SHA256(prev_hash || canonical(row))``; deleting
  or editing any row breaks the chain, which ``verify_audit_chain`` / ``kiosk-mav-ctl audit-verify`` detect.
* 2.17 – the chain alone cannot show that its *last* rows were cut off, so after every entry a small signed
  checkpoint (last id and its fingerprint) is written next to the database; a connected device also
  gives it to its central console with every check-in, and the console raises an alarm when it ever goes backwards.
* 2.17 – ``source_ip`` is filled in from the request being served when the caller does not name one.
* I14 – SIEM delivery is asynchronous (bounded queue + background thread) over UDP, TCP or TLS with
  RFC 6587 octet-counting framing; a slow or dead collector can no longer stall a transfer for 2 s per event.
"""

from __future__ import annotations

import errno
import hashlib
import json
import logging
import os
import queue
import socket
import ssl
import threading
import time
from contextvars import ContextVar
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from backend.app.config import get_config_manager
from backend.app.db import AuditLog, get_session_factory

FACILITY_CODES = {
    "user": 1, "daemon": 3, "auth": 4, "syslog": 5, "authpriv": 10,
    "local0": 16, "local1": 17, "local2": 18, "local3": 19, "local4": 20, "local5": 21, "local6": 22, "local7": 23,
}
SEVERITY_CODES = {"CRITICAL": 2, "ERROR": 3, "WARNING": 4, "INFO": 6}

_chain_lock = threading.Lock()
log = logging.getLogger("kiosk_mav.audit")

GENESIS = "0" * 64
CHECKPOINT_PURPOSE = "kiosk-mav-audit-checkpoint-v1"
# the address of the client whose request is being served (set by the middleware in main.py; "" in background work)
request_ip: ContextVar[str] = ContextVar("kmav_request_ip", default="")
# one syslog message: a UDP datagram cannot carry more than 65,507 bytes; over TCP/TLS this only keeps one odd event
# from filling the collector
MAX_UDP_FRAME = 60_000
MAX_STREAM_FRAME = 256_000


def _canonical(entry: AuditLog) -> bytes:
    ts = entry.timestamp
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return json.dumps(
        [
            ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            entry.severity, entry.actor, entry.action, entry.resource_type,
            entry.resource_id, entry.source_ip, entry.details_json,
        ],
        ensure_ascii=False, separators=(",", ":"),
    ).encode("utf-8")


def compute_entry_hash(prev_hash: str, entry: AuditLog) -> str:
    return hashlib.sha256(prev_hash.encode("ascii") + b"|" + _canonical(entry)).hexdigest()


# ------------------------------------------------------------------------------------------- SIEM
class _SiemForwarder:
    def __init__(self) -> None:
        self._q: queue.Queue[bytes] | None = None
        self._thread: threading.Thread | None = None
        self._sock: socket.socket | None = None
        self._sock_key: tuple | None = None
        self.dropped = 0
        self.sent = 0
        self.failures = 0
        self.last_error = ""
        self._lock = threading.Lock()

    def _ensure_started(self, size: int) -> None:
        with self._lock:
            if self._thread is None or not self._thread.is_alive():
                self._q = queue.Queue(maxsize=size)
                self._thread = threading.Thread(target=self._run, name="siem-forwarder", daemon=True)
                self._thread.start()

    def submit(self, frame: bytes, size: int) -> None:
        self._ensure_started(size)
        assert self._q is not None
        try:
            self._q.put_nowait(frame)
        except queue.Full:
            self.dropped += 1

    def _connect(self, cfg: Any = None):
        cfg = cfg or get_config_manager().config.siem
        key = (cfg.protocol, cfg.host, cfg.port, cfg.tls_ca_file, cfg.tls_verify)
        if self._sock is not None and self._sock_key == key:
            return self._sock, cfg.protocol
        self._close()
        if cfg.protocol == "udp":
            sock = socket.socket(socket.AF_INET6 if ":" in cfg.host else socket.AF_INET, socket.SOCK_DGRAM)
            sock.connect((cfg.host, cfg.port))
        else:
            raw = socket.create_connection((cfg.host, cfg.port), timeout=5.0)
            if cfg.protocol == "tls":
                ctx = ssl.create_default_context(cafile=cfg.tls_ca_file or None)
                if not cfg.tls_verify:
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                sock = ctx.wrap_socket(raw, server_hostname=cfg.host)
            else:
                sock = raw
            sock.settimeout(5.0)
        self._sock, self._sock_key = sock, key
        return sock, cfg.protocol

    def _close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        self._sock = None
        self._sock_key = None

    def _run(self) -> None:
        backoff = 1.0
        while True:
            assert self._q is not None
            frame = self._q.get()
            while True:
                if not get_config_manager().config.siem.enabled:  # turned off while the collector was unreachable
                    self.dropped += 1
                    break
                try:
                    sock, proto = self._connect()
                    if proto == "udp":
                        sock.send(frame)
                    else:
                        sock.sendall(str(len(frame)).encode("ascii") + b" " + frame)  # RFC 6587 octet counting
                    self.sent += 1
                    backoff = 1.0
                    break
                except OSError as exc:
                    self.failures += 1
                    self.last_error = str(exc)[:200]
                    self._close()
                    if exc.errno == errno.EMSGSIZE:  # this message can never be sent: the ones behind it can
                        self.dropped += 1
                        break
                    time.sleep(backoff)
                    backoff = min(backoff * 2, 60.0)
                    if self._q.full():
                        self.dropped += 1
                        break


siem = _SiemForwarder()


def _frame(cfg: Any, severity: str, actor: str, action: str, resource_type: str, resource_id: str,
           details: dict[str, Any], entry_hash: str = "", entry_id: int | None = None) -> bytes:
    pri = FACILITY_CODES.get(cfg.facility, 20) * 8 + SEVERITY_CODES.get(severity.upper(), 6)
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    msgid = "".join(c for c in action if 33 <= ord(c) <= 126)[:32] or "-"

    def build(d: dict[str, Any]) -> bytes:
        payload = json.dumps(
            {"severity": severity, "actor": actor, "action": action, "resource_type": resource_type,
             "resource_id": resource_id, "details": d, "chain_hash": entry_hash, "chain_id": entry_id},
            ensure_ascii=False, default=str)
        return f"<{pri}>1 {ts} {socket.gethostname()} {cfg.app_name} - {msgid} - {payload}".encode()

    frame = build(details)
    limit = MAX_UDP_FRAME if cfg.protocol == "udp" else MAX_STREAM_FRAME
    if len(frame) > limit:  # 2.17: the event still arrives, with what fits; the whole of it stays in the event log
        text = json.dumps(details, ensure_ascii=False, default=str)
        frame = build({"truncated": True, "size": len(text), "start": text[:limit // 8]})
    return frame


def send_syslog_event(severity: str, actor: str, action: str, resource_type: str, resource_id: str,
                      details: dict[str, Any], entry_hash: str = "", entry_id: int | None = None) -> None:
    cfg = get_config_manager().config.siem
    if not cfg.enabled or not cfg.host:
        return
    siem.submit(_frame(cfg, severity, actor, action, resource_type, resource_id, details, entry_hash, entry_id),
                cfg.queue_size)


def siem_test(cfg: Any, actor: str) -> dict[str, Any]:
    """2.17: sends one test event with these settings (saved or not) and says what happened."""
    probe = _SiemForwarder()
    try:
        sock, proto = probe._connect(cfg)
        frame = _frame(cfg, "INFO", actor, "siem.test", "siem", "", {"message": "Kiosk-MAV test event"})
        if proto == "udp":
            sock.send(frame)
            time.sleep(0.3)  # "port unreachable" comes back a moment later, and only on the next call
            sock.send(frame)
        else:
            sock.sendall(str(len(frame)).encode("ascii") + b" " + frame)
        return {"ok": True, "protocol": proto, "confirmed": proto != "udp", "error": ""}
    except (OSError, ValueError) as exc:
        kind = ("dns" if isinstance(exc, socket.gaierror) else "tls" if isinstance(exc, ssl.SSLError)
                else "refused" if isinstance(exc, ConnectionRefusedError) else "timeout" if isinstance(exc, TimeoutError)
                else "ca_file" if isinstance(exc, FileNotFoundError) else "other")
        return {"ok": False, "protocol": cfg.protocol, "confirmed": False, "error": str(exc)[:200], "kind": kind}
    finally:
        probe._close()


# ------------------------------------------------------------------------------------ signed checkpoint (2.17)
def checkpoint_path() -> Path:
    return Path(get_config_manager().config.paths.data_dir) / "audit-checkpoint.json"


def _write_checkpoint(body: dict[str, Any]) -> None:
    from backend.app import signing
    from backend.app.config import write_file_safely

    data = json.dumps(body, sort_keys=True, separators=(",", ":"))
    f = checkpoint_path()
    new = not f.exists()
    write_file_safely(f, json.dumps({"body": data, "sig": signing.sign_bytes(data.encode("ascii"), CHECKPOINT_PURPOSE)}))
    if new and os.geteuid() == 0:  # a command run by root (kiosk-mav-ctl): the file belongs to the service
        st = f.parent.stat()
        os.chown(f, st.st_uid, st.st_gid)


def read_checkpoint() -> tuple[str, dict[str, Any]]:
    """("ok" | "missing" | "invalid", its content)."""
    from backend.app import signing

    try:
        doc = json.loads(checkpoint_path().read_text(encoding="ascii"))
    except FileNotFoundError:
        return "missing", {}
    except (OSError, ValueError):
        return "invalid", {}
    try:
        own = [signing.public_key_raw(signing.load_private_key().public_key())]
        ok, _msg = signing.verify_bytes(doc["body"].encode("ascii"), doc["sig"], own, purpose=CHECKPOINT_PURPOSE)
        return ("ok", json.loads(doc["body"])) if ok else ("invalid", {})
    except Exception:
        return "invalid", {}


def _advance_checkpoint(entry: AuditLog) -> None:
    state, cp = read_checkpoint()
    if state == "invalid":
        return  # left as it is: the check must keep saying that somebody changed it
    if state == "missing":
        with get_session_factory()() as s:
            first = s.query(AuditLog.prev_hash).filter(AuditLog.entry_hash != "").order_by(AuditLog.id.asc()).first()
        cp = {"start_prev": first[0] if first else GENESIS, "since_id": entry.id}
    _write_checkpoint({**cp, "last_id": entry.id, "head": entry.entry_hash,
                       "at": datetime.now(timezone.utc).isoformat(timespec="seconds")})


def note_pruned(session: Session) -> None:
    """Old entries were removed on purpose (retention): the chain now starts later."""
    state, cp = read_checkpoint()
    first = session.query(AuditLog).filter(AuditLog.entry_hash != "").order_by(AuditLog.id.asc()).first()
    if state != "invalid" and first is not None:
        _write_checkpoint({**cp, "start_prev": first.prev_hash})


# ------------------------------------------------------------------------------------------- API
def record_audit(
    action: str,
    actor: str = "system",
    severity: str = "INFO",
    resource_type: str = "",
    resource_id: str = "",
    source_ip: str = "",
    details: dict[str, Any] | None = None,
    db: Session | None = None,  # accepted for backwards compatibility; a private session is always used
) -> AuditLog:
    details = details or {}
    session = get_session_factory()()
    try:
        with _chain_lock:
            last = session.query(AuditLog.entry_hash).order_by(AuditLog.id.desc()).first()
            prev_hash = (last[0] if last and last[0] else GENESIS)
            entry = AuditLog(
                timestamp=datetime.now(timezone.utc),
                severity=severity.upper()[:16],
                actor=str(actor)[:128],
                action=str(action)[:128],
                resource_type=str(resource_type)[:64],
                resource_id=str(resource_id)[:128],
                source_ip=str(source_ip or request_ip.get())[:64],
                details_json=json.dumps(details, ensure_ascii=False, default=str),
                prev_hash=prev_hash,
            )
            entry.entry_hash = compute_entry_hash(prev_hash, entry)
            session.add(entry)
            session.commit()
            session.refresh(entry)
            try:
                _advance_checkpoint(entry)
            except Exception:  # the entry itself is saved
                log.exception("could not write the audit checkpoint")
    finally:
        session.close()
    send_syslog_event(entry.severity, entry.actor, entry.action, entry.resource_type, entry.resource_id, details,
                      entry.entry_hash, entry.id)
    return entry


def changed_values(before: dict[str, Any], after: dict[str, Any]) -> dict[str, list[Any]]:
    """{setting: [old, new]} for the event log, only what really changed."""
    return {k: [before.get(k), v] for k, v in after.items() if before.get(k) != v}


def verify_audit_chain(db: Session | None = None) -> dict[str, Any]:
    """Recomputes the whole chain. Rows written by v1 (no hash) may only stand before the first chained one.

    2.17: the signed checkpoint must match too, so a cut-off end, a removed beginning and a row without a fingerprint
    are found. Without a checkpoint (the first check after an upgrade, or somebody deleted the file) the chain is
    checked as before and ``checkpoint`` says "missing"."""
    own = db is None
    session = db or get_session_factory()()
    prev = None
    checked = legacy = last_id = 0
    seen_checkpoint = False

    def broken(row_id: int | None, reason: str) -> dict[str, Any]:
        return {"ok": False, "broken_at_id": row_id, "reason": reason, "checked": checked, "legacy_unchained": legacy,
                "checkpoint": state}

    try:
        with _chain_lock:  # nothing may be written between reading the checkpoint and the last row
            state, cp = read_checkpoint()
            newest = session.query(AuditLog.id).order_by(AuditLog.id.desc()).first()
        for row in session.query(AuditLog).order_by(AuditLog.id.asc()).yield_per(1000):
            if newest is None or row.id > newest[0]:
                break
            last_id = row.id
            if not row.entry_hash:
                if prev is not None:
                    return broken(row.id, "entry without a fingerprint inside the chain")
                legacy += 1
                continue
            if prev is None and state == "ok" and cp.get("start_prev") and row.prev_hash != cp["start_prev"]:
                return broken(row.id, "entries before this one are missing")
            if prev is not None and row.prev_hash != prev:
                return broken(row.id, "prev_hash does not link to previous entry")
            if compute_entry_hash(row.prev_hash, row) != row.entry_hash:
                return broken(row.id, "entry content was modified")
            if state == "ok" and row.id == cp.get("last_id"):
                if row.entry_hash != cp.get("head"):
                    return broken(row.id, "entry differs from the signed checkpoint")
                seen_checkpoint = True
            prev = row.entry_hash
            checked += 1
        if state == "invalid":
            return broken(None, "the signed checkpoint was changed")
        if state == "ok" and not seen_checkpoint:
            return broken(last_id or None, "the last entries are missing")
        return {"ok": True, "checked": checked, "legacy_unchained": legacy, "head": prev, "checkpoint": state,
                "signed_since_id": cp.get("since_id")}
    finally:
        if own:
            session.close()


def chain_facts() -> dict[str, Any]:
    """What a connected device tells its console: where its event log ends."""
    from backend.app.backups import ops_state

    state, cp = read_checkpoint()
    restore = ops_state("restore")
    # a restored backup brings its own, older log: the console names that reason instead of raising the alarm
    return {"state": state, "last_id": cp.get("last_id"), "head": cp.get("head"), "at": cp.get("at"),
            "restored": str(restore.get("id") or "") if restore.get("state") == "done" else ""}
