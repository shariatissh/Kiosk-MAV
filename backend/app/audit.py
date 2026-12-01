"""Unified, tamper-evident audit trail (DB hash chain) + asynchronous RFC 5424 SIEM forwarder (v2).

* Q5 – audit entries are written in their own DB session, so recording an audit event never commits (or
  rolls back) the caller's unrelated pending changes.
* I14 – every row carries ``prev_hash`` and ``entry_hash = SHA256(prev_hash || canonical(row))``; deleting
  or editing any row breaks the chain, which ``verify_audit_chain`` / ``kiosk-mav-ctl audit-verify`` detect.
* I14 – SIEM delivery is asynchronous (bounded queue + background thread) over UDP, TCP or TLS with
  RFC 6587 octet-counting framing; a slow or dead collector can no longer stall a transfer for 2 s per event.
"""

from __future__ import annotations

import hashlib
import json
import queue
import socket
import ssl
import threading
import time
from datetime import datetime, timezone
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

    def _connect(self):
        cfg = get_config_manager().config.siem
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
                try:
                    sock, proto = self._connect()
                    if proto == "udp":
                        sock.send(frame)
                    else:
                        sock.sendall(str(len(frame)).encode("ascii") + b" " + frame)  # RFC 6587 octet counting
                    self.sent += 1
                    backoff = 1.0
                    break
                except OSError:
                    self.failures += 1
                    self._close()
                    time.sleep(backoff)
                    backoff = min(backoff * 2, 60.0)
                    if self._q.full():
                        self.dropped += 1
                        break


siem = _SiemForwarder()


def send_syslog_event(severity: str, actor: str, action: str, resource_type: str, resource_id: str,
                      details: dict[str, Any], entry_hash: str = "") -> None:
    cfg = get_config_manager().config.siem
    if not cfg.enabled or not cfg.host:
        return
    pri = FACILITY_CODES.get(cfg.facility, 20) * 8 + SEVERITY_CODES.get(severity.upper(), 6)
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    payload = json.dumps(
        {"severity": severity, "actor": actor, "action": action, "resource_type": resource_type,
         "resource_id": resource_id, "details": details, "chain_hash": entry_hash},
        ensure_ascii=False, default=str,
    )
    msgid = "".join(c for c in action if 33 <= ord(c) <= 126)[:32] or "-"
    frame = f"<{pri}>1 {ts} {socket.gethostname()} {cfg.app_name} - {msgid} - {payload}".encode("utf-8")
    siem.submit(frame, cfg.queue_size)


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
            prev_hash = (last[0] if last and last[0] else "0" * 64)
            entry = AuditLog(
                timestamp=datetime.now(timezone.utc),
                severity=severity.upper()[:16],
                actor=str(actor)[:128],
                action=str(action)[:128],
                resource_type=str(resource_type)[:64],
                resource_id=str(resource_id)[:128],
                source_ip=str(source_ip)[:64],
                details_json=json.dumps(details, ensure_ascii=False, default=str),
                prev_hash=prev_hash,
            )
            entry.entry_hash = compute_entry_hash(prev_hash, entry)
            session.add(entry)
            session.commit()
            session.refresh(entry)
    finally:
        session.close()
    send_syslog_event(entry.severity, entry.actor, entry.action, entry.resource_type, entry.resource_id, details, entry.entry_hash)
    return entry


def verify_audit_chain(db: Session | None = None) -> dict[str, Any]:
    """Recomputes the whole chain. Rows written by v1 (no hash) form an unverified prefix."""
    own = db is None
    session = db or get_session_factory()()
    try:
        prev = None
        checked = 0
        legacy = 0
        for row in session.query(AuditLog).order_by(AuditLog.id.asc()).yield_per(1000):
            if not row.entry_hash:
                legacy += 1
                continue
            if prev is not None and row.prev_hash != prev:
                return {"ok": False, "broken_at_id": row.id, "reason": "prev_hash does not link to previous entry",
                        "checked": checked, "legacy_unchained": legacy}
            if compute_entry_hash(row.prev_hash, row) != row.entry_hash:
                return {"ok": False, "broken_at_id": row.id, "reason": "entry content was modified",
                        "checked": checked, "legacy_unchained": legacy}
            prev = row.entry_hash
            checked += 1
        return {"ok": True, "checked": checked, "legacy_unchained": legacy, "head": prev}
    finally:
        if own:
            session.close()
