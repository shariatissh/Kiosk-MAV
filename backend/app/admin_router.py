"""Admin Control Plane API: Security Policy, Quarantine Vault, Audit Logs, SIEM & System Health."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from backend.app.audit import record_audit
from backend.app.auth.security import CurrentUser, require_admin
from backend.app.config import SecurityPolicyConfig, SiemConfig, UiConfig, get_config_manager
from backend.app.db import AuditLog, QuarantineRecord, ScannerEngine, StorageDestination, TransferSession, get_db

router = APIRouter(prefix="/api/admin", tags=["admin"])


def _usbguard_status() -> dict[str, Any]:
    if not shutil.which("usbguard"):
        return {"installed": False, "active": False, "message": "USBGuard not installed"}
    try:
        proc = subprocess.run(
            ["systemctl", "is-active", "usbguard"],
            capture_output=True,
            text=True,
            timeout=5,
            shell=False,
        )
        active = proc.stdout.strip() == "active"
        return {
            "installed": True,
            "active": active,
            "message": "USBGuard active (Mass Storage only enforced)" if active else f"USBGuard state: {proc.stdout.strip()}",
        }
    except Exception as exc:
        return {"installed": True, "active": False, "message": str(exc)}


@router.get("/overview")
def api_admin_overview(
    _admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    cfg = get_config_manager().config
    scratch_path = Path(cfg.paths.scratch_dir)
    scratch_path.mkdir(parents=True, exist_ok=True)
    disk = shutil.disk_usage(scratch_path)

    engines = db.query(ScannerEngine).all()
    destinations = db.query(StorageDestination).all()
    total_transfers = db.query(TransferSession).count()
    completed_transfers = db.query(TransferSession).filter(TransferSession.status == "completed").count()
    aborted_threats = (
        db.query(TransferSession)
        .filter(TransferSession.status.in_(["aborted_malware", "aborted_spoof"]))
        .count()
    )
    active_quarantine = (
        db.query(QuarantineRecord).filter(QuarantineRecord.status == "quarantined").count()
    )

    return {
        "scratch_disk": {
            "path": str(scratch_path),
            "total_gb": round(disk.total / (1024**3), 2),
            "used_gb": round(disk.used / (1024**3), 2),
            "free_gb": round(disk.free / (1024**3), 2),
            "used_percent": round((disk.used / disk.total) * 100, 1) if disk.total else 0,
        },
        "usbguard": _usbguard_status(),
        "scanners_total": len(engines),
        "scanners_enabled": sum(1 for e in engines if e.enabled),
        "scanners_healthy": sum(1 for e in engines if e.enabled and e.last_health_status == "healthy"),
        "destinations_enabled": sum(1 for d in destinations if d.enabled),
        "transfers_total": total_transfers,
        "transfers_completed": completed_transfers,
        "transfers_blocked_threats": aborted_threats,
        "quarantine_count": active_quarantine,
        "policy_mode": cfg.policy.malware_action,
    }


@router.get("/policy")
def api_get_policy(_admin: CurrentUser = Depends(require_admin)):
    cfg = get_config_manager().config
    return {
        "policy": cfg.policy.model_dump(),
        "siem": cfg.siem.model_dump(),
        "ui": cfg.ui.model_dump(),
    }


@router.put("/policy")
def api_update_policy(
    payload: SecurityPolicyConfig,
    admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    cm = get_config_manager()
    cm.update_section("policy", payload.model_dump())
    record_audit(
        action="admin.policy_updated",
        actor=admin.username,
        severity="WARNING",
        resource_type="security_policy",
        details={
            "malware_action": payload.malware_action,
            "spoof_action": payload.spoof_action,
            "min_required_engines": payload.min_required_engines,
            "allowed_extensions_count": len(payload.allowed_extensions),
        },
        db=db,
    )
    return {"ok": True, "policy": cm.config.policy.model_dump()}


@router.put("/siem")
def api_update_siem(
    payload: SiemConfig,
    admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    cm = get_config_manager()
    cm.update_section("siem", payload.model_dump())
    record_audit(
        action="admin.siem_updated",
        actor=admin.username,
        resource_type="siem",
        details=payload.model_dump(),
        db=db,
    )
    return {"ok": True, "siem": cm.config.siem.model_dump()}


@router.put("/ui")
def api_update_ui(
    payload: UiConfig,
    admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    cm = get_config_manager()
    cm.update_section("ui", payload.model_dump())
    record_audit(
        action="admin.ui_updated",
        actor=admin.username,
        resource_type="ui",
        details=payload.model_dump(),
        db=db,
    )
    return {"ok": True, "ui": cm.config.ui.model_dump()}


@router.get("/quarantine")
def api_list_quarantine(
    limit: int = 100,
    _admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(QuarantineRecord)
        .order_by(QuarantineRecord.created_at.desc())
        .limit(min(limit, 500))
        .all()
    )
    return [
        {
            "id": r.id,
            "session_id": r.session_id,
            "username": r.username,
            "usb_serial": r.usb_serial,
            "original_path": r.original_path,
            "quarantine_path": r.quarantine_path,
            "sha256": r.sha256,
            "size_bytes": r.size_bytes,
            "threat_type": r.threat_type,
            "threat_name": r.threat_name,
            "detected_by": r.detected_by,
            "status": r.status,
            "created_at": r.created_at,
        }
        for r in rows
    ]


@router.delete("/quarantine/{record_id}")
def api_purge_quarantine(
    record_id: int,
    admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    rec = db.query(QuarantineRecord).filter(QuarantineRecord.id == record_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Quarantine record not found")
    qp = Path(rec.quarantine_path)
    if qp.exists():
        try:
            qp.chmod(0o600)
            qp.unlink()
        except OSError:
            pass
    rec.status = "purged"
    db.commit()
    record_audit(
        action="admin.quarantine_purged",
        actor=admin.username,
        severity="WARNING",
        resource_type="quarantine_record",
        resource_id=str(record_id),
        details={"sha256": rec.sha256, "threat_name": rec.threat_name},
        db=db,
    )
    return {"ok": True}


@router.get("/audit-logs")
def api_list_audit_logs(
    limit: int = 150,
    severity: str | None = None,
    _admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    q = db.query(AuditLog)
    if severity:
        q = q.filter(AuditLog.severity == severity.upper())
    rows = q.order_by(AuditLog.timestamp.desc()).limit(min(limit, 500)).all()
    return [
        {
            "id": r.id,
            "timestamp": r.timestamp,
            "severity": r.severity,
            "actor": r.actor,
            "action": r.action,
            "resource_type": r.resource_type,
            "resource_id": r.resource_id,
            "source_ip": r.source_ip,
            "details": json.loads(r.details_json or "{}"),
        }
        for r in rows
    ]
