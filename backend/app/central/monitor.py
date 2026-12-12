"""2.5: monitoring and alerts on the central console.

Alerts are opened from each check-in (and by a minute timer for devices that stopped checking in), kept to one
open alert per device and kind, updated while the problem lasts and resolved on their own when it clears.
Opening and resolving are recorded in the tamper-evident audit chain, so they also reach the SIEM when event
forwarding is on. An administrator can acknowledge an alert (it stays until the problem is gone).
"""

from __future__ import annotations

import json
import logging
import threading
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.app.audit import record_audit
from backend.app.config import get_config_manager
from backend.app.db import CentralAlert, CentralCheckin, CentralConnectCode, CentralDevice, get_session_factory

log = logging.getLogger("kiosk_mav.central")

SEVERITY = {
    "offline": "critical", "not_ready": "critical", "profile_rejected": "critical",
    "stale_db": "warning", "engine_problem": "warning", "not_compliant": "warning", "emergency_open": "warning",
    "cert_expiring": "warning", "kernel_usb": "warning", "support_waiting": "warning",
    # 2.5.3 security assessment (central/vulnscan.py); "hardening" and "vulnerable" become critical when a
    # critical check fails / a critical fix is waiting
    "hardening": "warning", "vulnerable": "warning", "release_needed": "warning", "vuln_feed": "warning",
    "drift_corrected": "info", "threats_blocked": "info", "device_left": "info",
    # 2.8.4: console-level: a newer vulnerability database is published ("notify" mode), and the console's own disk
    "vuln_feed_update": "info", "console_disk": "warning",
}
# 2.8.4: the console's data disk (database, vulnerability files, antivirus packages). Below these it alerts.
DISK_WARN_FREE = (0.10, 2 * 1024 ** 3)   # 10 % or 2 GB free, whichever is larger
DISK_CRIT_FREE = (0.03, 512 * 1024 ** 2)  # 3 % or 512 MB free: SQLite is about to fail ("disk I/O error")
# kinds that describe something that happened (not a state): they stay open until acknowledged
EVENT_KINDS = {"drift_corrected", "threats_blocked", "device_left"}
AUDIT_SEVERITY = {"critical": "CRITICAL", "warning": "WARNING", "info": "INFO"}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _parse(ts: Any) -> datetime | None:
    try:
        return _aware(datetime.fromisoformat(str(ts).replace("Z", "+00:00"))) if ts else None
    except ValueError:
        return None


def open_alert(db: Session, dev: CentralDevice | None, kind: str, detail: dict[str, Any],
               severity: str | None = None) -> CentralAlert:
    q = db.query(CentralAlert).filter(CentralAlert.kind == kind, CentralAlert.status.in_(["open", "acknowledged"]))
    q = q.filter(CentralAlert.device_pk == dev.id) if dev else q.filter(CentralAlert.device_pk.is_(None))
    row = q.first()
    now = _now()
    sev = severity or SEVERITY.get(kind, "warning")
    if row is not None:
        row.last_seen_at = now
        row.severity = sev
        if json.loads(row.detail_json or "{}") != detail:
            row.detail_json = json.dumps(detail, ensure_ascii=False)
            if kind in EVENT_KINDS and row.status == "acknowledged":
                row.status = "open"  # a new event of the same kind asks for attention again
        return row
    row = CentralAlert(device_pk=dev.id if dev else None, kind=kind, severity=sev,
                       detail_json=json.dumps(detail, ensure_ascii=False), status="open", opened_at=now,
                       last_seen_at=now)
    db.add(row)
    _later(db, dict(action="central.alert_opened", actor="central", severity=AUDIT_SEVERITY[row.severity],
                    resource_type="central_alert", row=row,
                    details={"kind": kind, "device": dev.device_id if dev else "", "name": dev.name if dev else "",
                             **{k: v for k, v in detail.items() if k in ("engines", "problems", "settings", "count", "checks",
                                                                         "packages", "components", "reason")}}))
    return row


def _later(db: Session, entry: dict[str, Any]) -> None:
    """Audit records are written after the caller's commit: the audit chain uses its own session, and SQLite
    allows one writer, so writing it while this session holds the write lock would wait for itself."""
    db.info.setdefault("kmav_audit", []).append(entry)


def commit(db: Session) -> None:
    db.commit()
    for e in db.info.pop("kmav_audit", []):
        row = e.pop("row", None)
        if row is not None:
            e["resource_id"] = str(row.id)
        try:
            record_audit(**e)
        except Exception:  # the alert itself is saved; never fail a check-in over its audit line
            log.exception("could not record %s", e.get("action"))


def resolve(db: Session, dev: CentralDevice, kinds: set[str]) -> None:
    rows = (db.query(CentralAlert).filter(CentralAlert.device_pk == dev.id, CentralAlert.kind.in_(kinds),
                                          CentralAlert.status.in_(["open", "acknowledged"])).all())
    now = _now()
    for row in rows:
        row.status = "resolved"
        row.resolved_at = now
        _later(db, dict(action="central.alert_resolved", actor="central", resource_type="central_alert",
                        resource_id=str(row.id), details={"kind": row.kind, "device": dev.device_id}))


def resolve_console(db: Session, kinds: set[str]) -> None:
    """Resolves console-level alerts (no device), e.g. the vulnerability database alert."""
    now = _now()
    for row in (db.query(CentralAlert).filter(CentralAlert.device_pk.is_(None), CentralAlert.kind.in_(kinds),
                                              CentralAlert.status.in_(["open", "acknowledged"])).all()):
        row.status = "resolved"
        row.resolved_at = now
        _later(db, dict(action="central.alert_resolved", actor="central", resource_type="central_alert",
                        resource_id=str(row.id), details={"kind": row.kind, "device": ""}))


def evaluate(db: Session, dev: CentralDevice, facts: dict[str, Any], prev: dict[str, Any]) -> None:
    """Opens/updates/resolves the state alerts of one device from its latest check-in."""
    cfg = get_config_manager().config.central
    active: dict[str, dict[str, Any]] = {}
    if not facts.get("ready", True):
        active["not_ready"] = {"problems": list(facts.get("problems") or [])[:10]}
    stale, broken = [], []
    for e in facts.get("engines") or []:
        if not e.get("enabled"):
            continue
        age = e.get("db_age_hours")
        if age is not None and age > cfg.stale_db_hours:
            stale.append({"name": e.get("name"), "hours": age})
        elif e.get("health") not in ("healthy", None):
            broken.append({"name": e.get("name"), "health": e.get("health")})
    if stale:
        active["stale_db"] = {"engines": stale[:10], "limit_hours": cfg.stale_db_hours}
    if broken:
        active["engine_problem"] = {"engines": broken[:10]}
    comp = facts.get("compliance") or []
    if comp:
        active["not_compliant"] = {"settings": [c.get("key") for c in comp][:30]}
    until = _parse(facts.get("override_until"))
    if until and until > _now():
        active["emergency_open"] = {"until": facts.get("override_until")}
    na = _parse(facts.get("cert_not_after"))
    if na and na - _now() < timedelta(days=14):
        active["cert_expiring"] = {"not_after": facts.get("cert_not_after")}
    if facts.get("kernel_usb_cves_ok") is False:
        active["kernel_usb"] = {}
    if int(facts.get("support_open") or 0) > 0:
        active["support_waiting"] = {"count": int(facts["support_open"])}
    # 2.5.3: hardening baseline (hardening.py): failed baseline checks of warning/critical level raise an alert;
    # "recommended" (info) items only show on the Security page
    hfail = [h for h in facts.get("hardening") or [] if isinstance(h, dict) and h.get("state") == "fail"
             and h.get("id") != "kernel_usb_cves"  # has its own "kernel_usb" alert
             and h.get("severity") in ("critical", "warning")]
    sev_override: dict[str, str] = {}
    if hfail:
        active["hardening"] = {"checks": [str(h.get("id")) for h in hfail][:30]}
        if any(h.get("severity") == "critical" for h in hfail):
            sev_override["hardening"] = "critical"
    for kind, detail in active.items():
        open_alert(db, dev, kind, detail, severity=sev_override.get(kind))
    state_kinds = {"not_ready", "stale_db", "engine_problem", "not_compliant", "emergency_open", "cert_expiring",
                   "kernel_usb", "support_waiting", "offline", "hardening"}
    resolve(db, dev, state_kinds - set(active))
    # events
    threats = int(facts.get("threats_24h") or 0)
    if threats > int(prev.get("threats_24h") or 0):
        open_alert(db, dev, "threats_blocked", {"count": threats})
    drift = facts.get("last_drift") or {}
    if drift and drift != (prev.get("last_drift") or {}):
        open_alert(db, dev, "drift_corrected", {"settings": drift.get("settings", [])[:30], "at": drift.get("at")})


def device_state(dev: CentralDevice, now: datetime | None = None) -> str:
    """online | offline | never (never checked in) | removed."""
    if dev.status != "active":
        return "removed"
    seen = _aware(dev.last_seen_at)
    if seen is None:
        return "never"
    limit = get_config_manager().config.central.offline_after_minutes
    return "online" if (now or _now()) - seen <= timedelta(minutes=limit) else "offline"


def console_disk() -> dict[str, Any]:
    import shutil

    path = get_config_manager().config.paths.data_dir
    u = shutil.disk_usage(path)
    level = "ok"
    if u.free < max(u.total * DISK_CRIT_FREE[0], DISK_CRIT_FREE[1]):
        level = "critical"
    elif u.free < max(u.total * DISK_WARN_FREE[0], DISK_WARN_FREE[1]):
        level = "warning"
    return {"path": str(path), "free": int(u.free), "total": int(u.total), "level": level,
            "free_percent": round(100 * u.free / u.total, 1) if u.total else 0}


def check_console_disk(db: Session) -> dict[str, Any]:
    try:
        d = console_disk()
    except OSError:
        return {}
    if d["level"] == "ok":
        resolve_console(db, {"console_disk"})
    else:
        open_alert(db, None, "console_disk", {k: d[k] for k in ("path", "free", "total", "free_percent")}, severity=d["level"])
    return d


def sweep(db: Session) -> dict[str, int]:
    """The minute timer: offline devices, expired connect codes, old check-in history."""
    cfg = get_config_manager().config.central
    now = _now()
    offline = 0
    for dev in db.query(CentralDevice).filter(CentralDevice.status == "active").all():
        stt = device_state(dev, now)
        if stt == "offline":
            offline += 1
            open_alert(db, dev, "offline", {"last_seen": dev.last_seen_at.isoformat() if dev.last_seen_at else ""})
        elif stt == "online":
            resolve(db, dev, {"offline"})
    for code in db.query(CentralConnectCode).filter(CentralConnectCode.status == "open").all():
        if _aware(code.expires_at) and _aware(code.expires_at) < now:  # type: ignore[operator]
            code.status = "expired"
            code.closed_at = code.expires_at
    check_console_disk(db)
    db.query(CentralCheckin).filter(CentralCheckin.at < now - timedelta(days=cfg.history_days)).delete()
    db.query(CentralAlert).filter(CentralAlert.status == "resolved",
                                  CentralAlert.resolved_at < now - timedelta(days=max(cfg.history_days, 90))).delete()
    commit(db)
    return {"offline": offline}


class Monitor:
    def __init__(self) -> None:
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="central-monitor", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        while not self._stop.wait(60.0):
            db = get_session_factory()()
            try:
                sweep(db)
            except Exception:
                log.exception("central monitor pass failed")
                db.rollback()
            try:  # 2.5.3: vulnerability assessment of devices that are due (and online refresh, if on)
                from backend.app.central import vulnscan

                vulnscan.tick(db)
            except Exception:
                log.exception("vulnerability assessment pass failed")
                db.rollback()
            finally:
                db.close()


monitor = Monitor()
