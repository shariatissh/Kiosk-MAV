"""Unified Audit Trail (Database + RFC 5424 Syslog/SIEM Forwarder)."""

from __future__ import annotations

import json
import socket
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.app.config import get_config_manager
from backend.app.db import AuditLog, get_session_factory

FACILITY_CODES = {
    "user": 1,
    "daemon": 3,
    "auth": 4,
    "syslog": 5,
    "authpriv": 10,
    "local0": 16,
    "local1": 17,
    "local2": 18,
    "local3": 19,
    "local4": 20,
    "local5": 21,
    "local6": 22,
    "local7": 23,
}

SEVERITY_CODES = {
    "CRITICAL": 2,
    "ERROR": 3,
    "WARNING": 4,
    "INFO": 6,
}


def send_syslog_event(
    severity: str,
    actor: str,
    action: str,
    resource_type: str,
    resource_id: str,
    details: dict[str, Any],
) -> None:
    cfg = get_config_manager().config.siem
    if not cfg.enabled or not cfg.host:
        return

    fac = FACILITY_CODES.get(cfg.facility, 20)
    sev = SEVERITY_CODES.get(severity.upper(), 6)
    pri = fac * 8 + sev
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    hostname = socket.gethostname()
    msg_payload = json.dumps(
        {
            "severity": severity,
            "actor": actor,
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "details": details,
        },
        ensure_ascii=False,
    )
    rfc5424 = f"<{pri}>1 {ts} {hostname} {cfg.app_name} - {action} - {msg_payload}\n".encode("utf-8")

    try:
        if cfg.protocol == "tcp":
            with socket.create_connection((cfg.host, cfg.port), timeout=2.0) as sock:
                sock.sendall(rfc5424)
        else:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.sendto(rfc5424, (cfg.host, cfg.port))
    except OSError:
        # Never crash core sanitization operations if SIEM collector is unreachable
        pass


def record_audit(
    action: str,
    actor: str = "system",
    severity: str = "INFO",
    resource_type: str = "",
    resource_id: str = "",
    source_ip: str = "",
    details: dict[str, Any] | None = None,
    db: Session | None = None,
) -> AuditLog:
    details = details or {}
    own_session = db is None
    session = db or get_session_factory()()
    try:
        entry = AuditLog(
            severity=severity.upper(),
            actor=actor,
            action=action,
            resource_type=resource_type,
            resource_id=str(resource_id),
            source_ip=source_ip,
            details_json=json.dumps(details, ensure_ascii=False, default=str),
        )
        session.add(entry)
        session.commit()
        session.refresh(entry)
    finally:
        if own_session:
            session.close()

    send_syslog_event(severity.upper(), actor, action, resource_type, str(resource_id), details)
    return entry
