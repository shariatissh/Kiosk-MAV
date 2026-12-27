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
from backend.app.central import notify
from backend.app.config import get_config_manager
from backend.app.db import (
    CentralAlert, CentralCheckin, CentralConnectCode, CentralDevice, CentralEvent, CentralTransfer, get_session_factory)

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
    # 2.8.8: power and availability (central/power.py on the device)
    "unexpected_shutdown": "warning", "service_crash": "warning", "powered_off": "info",
    # 2.14: an engine licence ends within 30 days (critical from 7 days or once it has ended; central/licences.py)
    "engine_licence": "warning",
    # 2.17: a device's event log ends earlier than it did before, or its signed end was changed
    "audit_cut": "critical",
    # 2.17: console-level: a scheduled build failed (the devices keep their engine, which slowly gets old); a
    # scheduled backup failed; an upgrade of the devices from the console stopped
    "engine_build_failed": "warning", "backup_failed": "warning", "rollout_stopped": "critical",
}
# 2.8.4: the console's data disk (database, vulnerability files, antivirus packages). Below these it alerts.
DISK_WARN_FREE = (0.10, 2 * 1024 ** 3)   # 10 % or 2 GB free, whichever is larger
DISK_CRIT_FREE = (0.03, 512 * 1024 ** 2)  # 3 % or 512 MB free: SQLite is about to fail ("disk I/O error")
# kinds that describe something that happened (not a state): they stay open until acknowledged
EVENT_KINDS = {"drift_corrected", "threats_blocked", "device_left", "unexpected_shutdown", "service_crash", "audit_cut"}
# 2.8.8: what a device may report (power.py) and what the console adds itself
DEVICE_EVENT_KINDS = {"startup", "service_start", "shutdown", "console_unreachable"}
CONSOLE_EVENT_KINDS = {"offline", "online", "powered_off"}
LEVEL = {"info": 0, "warning": 1, "critical": 2}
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
        worse = LEVEL.get(sev, 1) > LEVEL.get(row.severity, 1)
        row.last_seen_at = now
        row.severity = sev
        if json.loads(row.detail_json or "{}") != detail:
            row.detail_json = json.dumps(detail, ensure_ascii=False)
            if kind in EVENT_KINDS and row.status == "acknowledged":
                row.status = "open"  # a new event of the same kind asks for attention again
                worse = True
        if worse:
            notify.queue(db, row, dev.name if dev else "")
        return row
    row = CentralAlert(device_pk=dev.id if dev else None, kind=kind, severity=sev,
                       detail_json=json.dumps(detail, ensure_ascii=False), status="open", opened_at=now,
                       last_seen_at=now)
    db.add(row)
    notify.queue(db, row, dev.name if dev else "")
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
    if db.info.pop("kmav_notify", None):
        notify.kick()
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
        notify.queue(db, row, dev.name, "resolved")
        _later(db, dict(action="central.alert_resolved", actor="central", resource_type="central_alert",
                        resource_id=str(row.id), details={"kind": row.kind, "device": dev.device_id}))


def resolve_console(db: Session, kinds: set[str]) -> None:
    """Resolves console-level alerts (no device), e.g. the vulnerability database alert."""
    now = _now()
    for row in (db.query(CentralAlert).filter(CentralAlert.device_pk.is_(None), CentralAlert.kind.in_(kinds),
                                              CentralAlert.status.in_(["open", "acknowledged"])).all()):
        row.status = "resolved"
        row.resolved_at = now
        notify.queue(db, row, "", "resolved")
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
    sup = support_detail(db, dev)
    if sup:
        active["support_waiting"] = sup
    elif int(facts.get("support_open") or 0) > 0 and not _support_synced(db, dev):
        active["support_waiting"] = {"count": int(facts["support_open"])}  # a device older than 2.8.9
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
                   "kernel_usb", "support_waiting", "offline", "powered_off", "hardening"}
    resolve(db, dev, state_kinds - set(active))
    # events
    now_a, was_a = facts.get("audit_chain") or {}, prev.get("audit_chain") or {}
    if now_a.get("state") == "invalid" and was_a.get("state") != "invalid":
        open_alert(db, dev, "audit_cut", {"reason": "checkpoint"})
    elif isinstance(was_a.get("last_id"), int) and ("audit_chain" in facts or facts.get("version") == prev.get("version")):
        last = now_a.get("last_id")
        if not isinstance(last, int) or last < was_a["last_id"] or (
                last == was_a["last_id"] and now_a.get("head") != was_a.get("head")):
            restored = bool(now_a.get("restored")) and now_a["restored"] != was_a.get("restored")
            open_alert(db, dev, "audit_cut", {"reason": "restored" if restored else "shorter", "before": was_a["last_id"], "now": last},
                       severity="warning" if restored else None)
    threats = int(facts.get("threats_24h") or 0)
    if threats > int(prev.get("threats_24h") or 0):
        open_alert(db, dev, "threats_blocked", {"count": threats})
    drift = facts.get("last_drift") or {}
    if drift and drift != (prev.get("last_drift") or {}):
        open_alert(db, dev, "drift_corrected", {"settings": drift.get("settings", [])[:30], "at": drift.get("at")})


def power(dev: CentralDevice) -> dict[str, Any]:
    try:
        doc = json.loads(dev.power_json or "{}")
    except ValueError:
        return {}
    return doc if isinstance(doc, dict) else {}


def _support_synced(db: Session, dev: CentralDevice) -> bool:
    from backend.app.db import CentralSupport

    return db.query(CentralSupport.id).filter(CentralSupport.device_pk == dev.id).first() is not None


def support_detail(db: Session, dev: CentralDevice) -> dict[str, Any]:
    """2.8.9: the waiting support requests of a device as it reported them (who, what, when), for the alert."""
    from backend.app.db import CentralSupport

    rows = (db.query(CentralSupport).filter(CentralSupport.device_pk == dev.id, CentralSupport.status == "open")
            .order_by(CentralSupport.created_at.desc()).all())
    if not rows:
        return {}
    r = rows[0]
    return {"count": len(rows), "user": r.display_name or r.username, "message": (r.message or "")[:200],
            "at": r.created_at.isoformat() if r.created_at else "", "request": r.id}


def device_state(dev: CentralDevice, now: datetime | None = None) -> str:
    """online | offline | off (shut down on purpose, 2.8.8) | never (never checked in) | removed."""
    if dev.status != "active":
        return "removed"
    seen = _aware(dev.last_seen_at)
    if seen is None:
        return "never"
    limit = get_config_manager().config.central.offline_after_minutes
    if (now or _now()) - seen <= timedelta(minutes=limit):
        return "online"
    # a device that said it was powering off is "shut down", not lost; one that said it was rebooting and did not
    # come back is offline like any other
    return "off" if power(dev).get("how") in ("poweroff", "shutdown") else "offline"


def add_event(db: Session, dev: CentralDevice, kind: str, detail: dict[str, Any], at: datetime | None = None,
              uid: str = "", source: str = "console") -> CentralEvent | None:
    """One line of the device timeline. A device event the console already has (same uid) is ignored."""
    import secrets

    uid = uid or ("c-" + secrets.token_hex(8))
    if source == "device" and db.query(CentralEvent.id).filter(CentralEvent.device_pk == dev.id,
                                                                 CentralEvent.uid == uid).first():
        return None
    row = CentralEvent(device_pk=dev.id, uid=uid[:40], kind=kind, at=at or _now(), received_at=_now(), source=source,
                       detail_json=json.dumps(detail, ensure_ascii=False, default=str))
    db.add(row)
    return row


def came_back(db: Session, dev: CentralDevice) -> None:
    """A check-in from a device that was offline or shut down: "back online" on its timeline, alerts resolved."""
    rows = (db.query(CentralAlert).filter(CentralAlert.device_pk == dev.id, CentralAlert.kind.in_(["offline", "powered_off"]),
                                          CentralAlert.status.in_(["open", "acknowledged"])).all())
    if rows:
        since = min(_aware(r.opened_at) for r in rows)  # type: ignore[type-var]
        add_event(db, dev, "online", {"after": rows[0].kind, "since": since.isoformat() if since else "",
                                      "seconds": int((_now() - since).total_seconds()) if since else None})
    resolve(db, dev, {"offline", "powered_off"})
    if dev.power_json and dev.power_json != "{}":
        dev.power_json = "{}"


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
        if stt in ("offline", "off"):
            offline += 1
            kind = "offline" if stt == "offline" else "powered_off"
            seen = dev.last_seen_at.isoformat() if dev.last_seen_at else ""
            had = (db.query(CentralAlert.id).filter(CentralAlert.device_pk == dev.id, CentralAlert.kind == kind,
                                                    CentralAlert.status.in_(["open", "acknowledged"])).first())
            detail: dict[str, Any] = {"last_seen": seen}
            if stt == "off" or power(dev).get("how"):
                detail.update(power={k: v for k, v in power(dev).items() if k in ("how", "at")})
            open_alert(db, dev, kind, detail)
            resolve(db, dev, {"offline", "powered_off"} - {kind})
            if not had:  # 2.8.8: on the device timeline once, when it happens
                add_event(db, dev, kind, detail)
        elif stt == "online":
            resolve(db, dev, {"offline", "powered_off"})
    for code in db.query(CentralConnectCode).filter(CentralConnectCode.status == "open").all():
        if _aware(code.expires_at) and _aware(code.expires_at) < now:  # type: ignore[operator]
            code.status = "expired"
            code.closed_at = code.expires_at
    check_console_disk(db)
    db.query(CentralCheckin).filter(CentralCheckin.at < now - timedelta(days=cfg.history_days)).delete()
    db.query(CentralEvent).filter(CentralEvent.at < now - timedelta(days=cfg.report_days)).delete()
    expire_commands(db, now)
    db.query(CentralTransfer).filter(CentralTransfer.received_at < now - timedelta(days=cfg.report_days)).delete()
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
            try:  # 2.10.1: scheduled engine container builds
                from backend.app.central import engines

                engines.tick()
            except Exception:
                log.exception("scheduled engine build check failed")
            db = get_session_factory()()
            try:  # 2.14: engine licences (alerts 30/14/7/1 days ahead, next licence, same-key renewals)
                from backend.app.central import licences

                licences.tick(db)
            except Exception:
                log.exception("engine licence check failed")
                db.rollback()
            finally:
                db.close()
            db = get_session_factory()()
            try:  # 2.17: upgrades of the devices: time limits, and the next wave when the last one works
                from backend.app.central import rollouts

                rollouts.tick(db)
            except Exception:
                log.exception("rollout check failed")
                db.rollback()
            finally:
                db.close()
            notify._quiet_tick()  # 2.17: messages that could not be sent before


monitor = Monitor()


def expire_commands(db: Session, now: datetime | None = None) -> int:
    """2.8.9: a command no device picked up within 2 minutes, or answered within 3, is given up."""
    from backend.app.db import CentralCommand

    now = now or _now()
    n = 0
    for c in db.query(CentralCommand).filter(CentralCommand.status.in_(["queued", "sent"])).all():
        since = _aware(c.sent_at if c.status == "sent" else c.created_at)
        if since and now - since > timedelta(minutes=3 if c.status == "sent" else 2):
            c.error = "the device did not answer" if c.status == "sent" else "the device did not pick it up (is it online?)"
            c.status = "expired"
            c.done_at = now
            n += 1
    return n
