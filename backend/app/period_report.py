"""2.17 the report of a period (review item 91): one page for managers and auditors, a month as a rule.

The panel chooses the period (a Persian or Gregorian month in the viewer's own time zone), asks for the numbers here,
and prints them; the browser's "Save as PDF" makes the file. So no PDF program is needed on the device, and Persian
text comes out right, selectable and searchable.

A kiosk reports its own transfers, a web scan server its scans, and the central console what its kiosks reported.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.app import __version__
from backend.app.audit import record_audit
from backend.app.auth.security import CurrentUser, require_admin
from backend.app.config import get_config_manager
from backend.app.db import AuditLog, QuarantineRecord, ScannerEngine, TransferFile, TransferSession, get_db

router = APIRouter(prefix="/api/admin/reports", tags=["reports"])

MAX_DAYS = 370
TOP = 20
MAX_INCIDENTS = 200
THREATS = ("aborted_malware", "aborted_spoof")
# what is counted from the event log, by the heading of the report
EVENTS: dict[str, tuple[str, ...]] = {
    "sign_in": ("auth.login_success", "auth.login_failed", "auth.login_locked", "auth.breakglass_login"),
    "software": ("software.held", "software.delivered", "software.rejected", "software.expired", "transfer.software_released"),
    "quarantine": ("quarantine.released", "quarantine.release_refused", "quarantine.purged_for_space", "admin.quarantine_purged",
                   "admin.quarantine_downloaded"),
    "changes": ("admin.policy_updated", "admin.role_created", "admin.role_updated", "admin.role_deleted", "admin.user_created",
                "admin.user_updated", "admin.user_deleted", "admin.destination_added", "admin.destination_updated",
                "admin.destination_deleted", "admin.scanner_added", "admin.scanner_updated", "admin.scanner_deleted",
                "admin.auth_config_updated", "system.network_changed", "system.host_changed", "system.shell_opened"),
}


def _utc(t: datetime | None) -> datetime | None:
    return None if t is None else t.replace(tzinfo=timezone.utc) if t.tzinfo is None else t.astimezone(timezone.utc)


def _iso(t: datetime | None) -> str:
    t = _utc(t)
    return t.isoformat(timespec="seconds").replace("+00:00", "Z") if t else ""


def _kind(status: str, dangerous: int) -> str:
    if status in THREATS or dangerous > 0:
        return "threat"
    return {"completed": "completed", "aborted_policy": "refused", "aborted_user": "cancelled"}.get(status, "failed")


def _sum(rows: Iterable[Any], blocked: str) -> dict[str, int]:
    out = {k: 0 for k in ("count", "completed", "threat", "refused", "cancelled", "failed", "files", "bytes", "dangerous", "left_out")}
    for r in rows:
        out["count"] += 1
        out[_kind(r.status, r.infected_files or 0)] += 1
        out["files"] += r.clean_files or 0
        out["bytes"] += r.transferred_bytes or 0
        out["dangerous"] += r.infected_files or 0
        out["left_out"] += getattr(r, blocked) or 0
    return out


def _by(rows: Iterable[Any], key: Any) -> list[dict[str, Any]]:
    acc: dict[str, dict[str, Any]] = {}
    for r in rows:
        a = acc.setdefault(key(r) or "", {"name": key(r) or "", "count": 0, "threats": 0, "files": 0, "bytes": 0})
        a["count"] += 1
        a["threats"] += 1 if _kind(r.status, r.infected_files or 0) == "threat" else 0
        a["files"] += r.clean_files or 0
        a["bytes"] += r.transferred_bytes or 0
    return sorted(acc.values(), key=lambda a: (-a["count"], a["name"]))[:TOP]


def _top(c: Counter[str]) -> list[dict[str, Any]]:
    return [{"name": k, "files": n} for k, n in c.most_common(TOP)]


def _events(db: Session, since: datetime, until: datetime) -> dict[str, dict[str, int]]:
    n: dict[str, int] = {str(a): int(k) for a, k in db.query(AuditLog.action, func.count(AuditLog.id)).filter(
        AuditLog.timestamp >= since, AuditLog.timestamp < until).group_by(AuditLog.action).all()}
    return {head: {a: n[a] for a in actions if n.get(a)} for head, actions in EVENTS.items()}


def _threat_names(results: str) -> set[str]:
    try:
        rows = json.loads(results or "[]")
    except ValueError:
        return set()
    return {str(r["threat_name"])[:200] for r in rows if isinstance(r, dict) and r.get("threat_name") and r.get("verdict") == "infected"}


def kiosk(db: Session, since: datetime, until: datetime) -> dict[str, Any]:
    T = TransferSession
    rows = (db.query(T).filter(T.finished_at >= since, T.finished_at < until).order_by(T.finished_at).all())
    transfers = [t for t in rows if (t.kind or "transfer") == "transfer"]
    checks = [t for t in rows if t.kind == "check"]
    names: Counter[str] = Counter()
    left: Counter[str] = Counter()
    found = (db.query(TransferFile.relative_path, TransferFile.status, TransferFile.scan_results_json, TransferSession.kind)
             .join(T, TransferFile.session_id == T.id)
             .filter(T.finished_at >= since, T.finished_at < until, TransferFile.status.in_(["infected", "spoofed", "blocked_policy"])))
    for path, status, results, kind in found:
        if status == "infected":
            names.update(_threat_names(results) or {"?"})
        elif kind != "check":
            ext = path.rsplit("/", 1)[-1].rpartition(".")
            left["disguised" if status == "spoofed" else f".{ext[2].lower()[:16]}" if ext[1] else "—"] += 1
    Q = QuarantineRecord
    return {
        "transfers": _sum(transfers, "blocked_policy_files"),
        "checks": {"count": len(checks), "infected": sum(1 for t in checks if t.infected_files)},
        "by_user": _by(transfers, lambda t: t.username), "by_destination": _by(transfers, lambda t: t.destination_name),
        "threats": _top(names), "left_out": _top(left),
        "incidents": [{"at": _iso(t.finished_at), "kind": t.kind or "transfer", "id": t.id, "user": t.username, "project": t.project_name,
                       "usb": " ".join(x for x in (t.usb_vendor, t.usb_model) if x).strip(), "usb_serial": t.usb_serial,
                       "files": t.infected_files, "status": t.status}
                      for t in rows if _kind(t.status, t.infected_files or 0) == "threat"][:MAX_INCIDENTS],
        "quarantine": {"added": db.query(Q).filter(Q.created_at >= since, Q.created_at < until).count(),
                       "now": db.query(Q).filter(Q.status == "quarantined").count()},
    }


def mav(db: Session, since: datetime, until: datetime) -> dict[str, Any]:
    from backend.app.db import MavScan

    rows = db.query(MavScan).filter(MavScan.created_at >= since, MavScan.created_at < until).order_by(MavScan.created_at).all()
    names: Counter[str] = Counter()
    users: dict[str, dict[str, Any]] = {}
    for r in rows:
        u = users.setdefault(r.username, {"name": r.username, "count": 0, "threats": 0, "files": 0, "bytes": 0})
        u["count"] += 1
        u["files"] += 1
        u["bytes"] += r.size_bytes or 0
        if r.verdict == "infected":
            u["threats"] += 1
            names.update(_threat_names(r.engines_json) or {"?"})
    bad = [r for r in rows if r.verdict == "infected"]
    return {
        "scans": {"count": len(rows), "clean": sum(1 for r in rows if r.verdict == "clean"), "threat": len(bad),
                  "failed": sum(1 for r in rows if r.verdict not in ("clean", "infected")), "bytes": sum(r.size_bytes or 0 for r in rows)},
        "by_user": sorted(users.values(), key=lambda a: (-a["count"], a["name"]))[:TOP], "threats": _top(names),
        "incidents": [{"at": _iso(r.created_at), "kind": "scan", "id": r.id, "user": r.username, "project": r.filename, "usb": "",
                       "usb_serial": "", "files": 1, "status": r.verdict} for r in bad][:MAX_INCIDENTS],
    }


def console(db: Session, since: datetime, until: datetime) -> dict[str, Any]:
    from backend.app.central.dashboard import _incident_counts, _period_events
    from backend.app.db import CentralAlert, CentralDevice, CentralTransfer

    devs = {d.id: d for d in db.query(CentralDevice).order_by(CentralDevice.name).all()}
    C = CentralTransfer
    rows = db.query(C).filter(C.finished_at >= since, C.finished_at < until).order_by(C.finished_at).all()
    inc = _incident_counts(_period_events(db, list(devs), since, until))
    per: dict[int, list[Any]] = {}
    names: Counter[str] = Counter()
    for t in rows:
        per.setdefault(t.device_pk, []).append(t)
        for f in json.loads(t.stopped_json or "[]"):
            if f.get("status") == "infected":
                names.update({str(x)[:200] for x in f.get("threats") or []} or {"?"})
    alerts: Counter[tuple[str, str]] = Counter(
        (a.kind, a.severity) for a in db.query(CentralAlert).filter(CentralAlert.opened_at >= since, CentralAlert.opened_at < until).all())
    return {
        "transfers": _sum(rows, "blocked_files"),
        "devices": [{"id": d.id, "name": d.name, "status": d.status, "version": (json.loads(d.facts_json or "{}").get("version") or ""),
                     "transfers": _sum(per.get(d.id, []), "blocked_files"),
                     **inc.get(d.id, {"outages": 0, "unexpected": 0, "crashes": 0})}
                    for d in devs.values() if d.status == "active" or per.get(d.id)],
        "by_user": _by((t for t in rows if t.username), lambda t: t.username), "threats": _top(names),
        "alerts": [{"kind": k, "severity": s, "count": n} for (k, s), n in alerts.most_common()],
        "incidents": [{"at": _iso(t.finished_at), "kind": "transfer", "id": t.uid, "user": t.username, "project": t.project,
                       "device": devs[t.device_pk].name if t.device_pk in devs else "", "usb": t.usb, "usb_serial": "",
                       "files": t.infected_files, "status": t.status}
                      for t in rows if _kind(t.status, t.infected_files or 0) == "threat"][:MAX_INCIDENTS],
    }


@router.get("/period")
def api_period(since: datetime, until: datetime, admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)) -> dict[str, Any]:
    a, b = _utc(since), _utc(until)
    if a is None or b is None or not timedelta(0) < b - a <= timedelta(days=MAX_DAYS):
        raise HTTPException(status_code=400, detail={"code": "BAD_PERIOD", "message": "بازه گزارش درست نیست."})
    cfg = get_config_manager().config
    role = cfg.deployment.role
    build = {"central": console, "mav": mav}.get(role, kiosk)
    body = build(db, a, b)
    before = build(db, a - (b - a), a)
    keep = "scans" if role == "mav" else "transfers"
    kept = {"central": cfg.central.report_days, "mav": cfg.mav.history_days}.get(role, cfg.policy.transfer_retention_days)
    record_audit(action="admin.report_made", actor=admin.username, resource_type="report", resource_id=f"{a.date()}..{b.date()}",
                 details={"since": _iso(a), "until": _iso(b)}, db=db)
    return {
        "role": role, "since": _iso(a), "until": _iso(b), "made_at": _iso(datetime.now(timezone.utc)), "made_by": admin.username,
        "version": __version__, "partial": b > datetime.now(timezone.utc),
        # rows older than the retention are gone, so a report that reaches further back is not complete
        "retention_days": kept, "before_retention": a < datetime.now(timezone.utc) - timedelta(days=kept),
        "before": before[keep], "events": _events(db, a, b),
        "engines": [{"name": e.name, "enabled": e.enabled, "health": e.last_health_status, "db_version": e.last_db_version}
                    for e in db.query(ScannerEngine).order_by(ScannerEngine.id).all()],
        **body,
    }
