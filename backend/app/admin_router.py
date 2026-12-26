"""Admin Control Plane API: Security Policy, Quarantine Vault, Audit Logs, SIEM & System Health."""

from __future__ import annotations

import json
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Literal

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import or_
from sqlalchemy.orm import Session

from backend.app.usb.monitor import media_capabilities
from backend.app import listing, quarantine_release
from backend.app.audit import changed_values, record_audit, siem_test, verify_audit_chain
from backend.app.auth.security import CurrentUser, client_ip, require_admin, revoke_sessions
from backend.app.config import SecurityPolicyConfig, SiemConfig, UiConfig, get_config_manager
from backend.app.db import (
    AuditLog,
    CustomFormat,
    AuthSession,
    QuarantineRecord,
    RoleProfile,
    ScannerEngine,
    StorageDestination,
    SupportRequest,
    TransferFile,
    TransferSession,
    User,
    get_db,
)

router = APIRouter(prefix="/api/admin", tags=["admin"])


def _exported(admin: CurrentUser, request: Request, what: str) -> None:
    record_audit(action="admin.report_exported", actor=admin.username, resource_type="report", resource_id=what,
                 source_ip=client_ip(request), details={"query": str(request.url.query)[:500]})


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


def _notices() -> list[dict[str, Any]]:
    from backend.app.backups import load_state, ops_state
    from backend.app.system_router import certificate_status

    out: list[dict[str, Any]] = []
    last = load_state().get("last") or {}
    if last and not last.get("ok"):
        out.append({"code": "backup_failed", "at": last.get("at", ""), "reason": last.get("code") or last.get("error", "")[:200]})
    tls = certificate_status()
    if tls.get("days_left") is not None and not tls.get("self_signed") and tls["days_left"] < 30:
        out.append({"code": "certificate", "days": tls["days_left"], "until": tls.get("not_after", "")})
    for kind in ("restore", "upgrade"):
        doc = ops_state(kind)
        if doc.get("state") == "failed" and time.time() - int(doc.get("at") or 0) < 7 * 86400:
            out.append({"code": f"{kind}_failed", "at": int(doc.get("at") or 0), "reason": str(doc.get("message") or "")[:200]})
    return out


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
    transfers = db.query(TransferSession).filter(TransferSession.kind == "transfer")
    total_transfers = transfers.count()
    completed_transfers = transfers.filter(TransferSession.status == "completed").count()
    aborted_threats = (
        transfers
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
        # 2.3.3: engines held back only by an old signature database, for the overview's "update" banner
        "scanners_stale": [{"id": e.id, "name": e.name, "required": e.required} for e in engines
                           if e.enabled and e.last_health_status != "healthy"
                           and "database is stale" in (e.last_health_message or "")],
        "destinations_enabled": sum(1 for d in destinations if d.enabled and d.driver != "secure_storage"),
        "transfers_total": total_transfers,
        "transfers_completed": completed_transfers,
        "transfers_blocked_threats": aborted_threats,
        "checks_total": db.query(TransferSession).filter(TransferSession.kind == "check").count(),
        "quarantine_count": active_quarantine,
        "support_open": db.query(SupportRequest).filter(SupportRequest.status == "open").count(),
        "software_waiting": _software_waiting(db),
        "notices": _notices(),  # 2.17: a failed backup, a certificate that ends, a restore or upgrade that was undone
        "policy_mode": cfg.policy.malware_action,
        "media_capabilities": media_capabilities(),
    }


@router.get("/policy")
def api_get_policy(_admin: CurrentUser = Depends(require_admin)):
    cfg = get_config_manager().config
    return {
        "policy": cfg.policy.model_dump(),
        "siem": cfg.siem.model_dump(),
        "ui": cfg.ui.model_dump(),
    }


class SecurityPolicyUpdate(SecurityPolicyConfig):
    """Partial update: only the fields the client sends change (a form that shows a few settings must not
    reset the others to their defaults). Unknown keys are refused, notably the pre-2.1 global
    allowed_extensions: formats are set per role (/api/admin/roles)."""

    model_config = ConfigDict(extra="forbid")


@router.put("/policy")
def api_update_policy(
    payload: SecurityPolicyUpdate,
    admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    cm = get_config_manager()
    before = cm.config.policy.model_dump()
    try:
        cm.update_section("policy", payload.model_dump(exclude_unset=True))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    record_audit(
        action="admin.policy_updated",
        actor=admin.username,
        severity="WARNING",
        resource_type="security_policy",
        details={
            # 2.17: each changed setting with its value before and after
            "changes": changed_values(before, cm.config.policy.model_dump()),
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
    before = cm.config.siem.model_dump()
    try:  # partial: fields the client does not send keep their value
        cm.update_section("siem", payload.model_dump(exclude_unset=True))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    record_audit(
        action="admin.siem_updated",
        actor=admin.username,
        resource_type="siem",
        details={"changes": changed_values(before, cm.config.siem.model_dump())},
        db=db,
    )
    return {"ok": True, "siem": cm.config.siem.model_dump()}


@router.post("/siem/test")
def api_test_siem(payload: SiemConfig, admin: CurrentUser = Depends(require_admin)):
    """2.17: one test event with the settings on the page (saved or not), and what the collector answered."""
    cfg = get_config_manager().config.siem.model_copy(update=payload.model_dump(exclude_unset=True))
    if not cfg.host.strip():
        raise HTTPException(status_code=400, detail="نشانی سرور SIEM خالی است.")
    res = siem_test(cfg, admin.username)
    record_audit(action="admin.siem_tested", actor=admin.username, severity="INFO" if res["ok"] else "WARNING",
                 resource_type="siem", details={"host": cfg.host, "port": cfg.port, **res})
    return res


@router.put("/ui")
def api_update_ui(
    payload: UiConfig,
    admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    cm = get_config_manager()
    try:  # partial: fields the client does not send keep their value
        cm.update_section("ui", payload.model_dump(exclude_unset=True))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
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
    request: Request,
    response: Response,
    page: listing.Listing = Depends(),
    status: str = "",
    search: str = "",
    admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    q = page.period(db.query(QuarantineRecord), QuarantineRecord.created_at)
    if status:
        q = q.filter(QuarantineRecord.status == status)
    if search.strip():
        pat = listing.like(search)
        q = q.filter(or_(*[c.ilike(pat, escape="\\") for c in (
            QuarantineRecord.original_path, QuarantineRecord.username, QuarantineRecord.threat_name, QuarantineRecord.sha256,
            QuarantineRecord.detected_by, QuarantineRecord.session_id)]))
    q = q.order_by(QuarantineRecord.created_at.desc(), QuarantineRecord.id.desc())
    if page.csv:
        _exported(admin, request, "quarantine")
        return listing.csv_file(
            "kiosk-mav-quarantine.csv",
            ["time", "file", "size", "sha256", "kind", "threat", "detected_by", "user", "transfer", "usb", "status", "delete_after"],
            q.limit(listing.CSV_MAX),
            lambda r: [r.created_at, r.original_path, r.size_bytes, r.sha256, r.threat_type, r.threat_name, r.detected_by,
                       r.username, r.session_id, r.usb_serial, r.status, r.purge_after])
    rows = page.page(q, response)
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
            "encrypted": bool(r.encrypted),
            "purge_after": r.purge_after,
            "release": quarantine_release.state(r),
        }
        for r in rows
    ]


class QuarantineReleaseIn(BaseModel):
    action: Literal["approve", "withdraw", "again"]
    reason: str = Field(default="", max_length=500)


@router.post("/quarantine/{record_id}/release")
def api_quarantine_release(record_id: int, payload: QuarantineReleaseIn, admin: CurrentUser = Depends(require_admin),
                           db: Session = Depends(get_db)):
    """2.17: a false alarm: two administrators, then every check again, then to the transfer's destination."""
    try:
        if payload.action == "approve":
            out = quarantine_release.approve(db, record_id, admin.username, admin.provider, payload.reason)
        elif payload.action == "again":
            out = quarantine_release.again(db, record_id, admin.username)
        else:
            out = quarantine_release.withdraw(db, record_id, admin.username)
    except quarantine_release.ReleaseRefused as exc:
        raise HTTPException(status_code=exc.status, detail={"code": exc.code, "message": exc.message}) from exc
    return {"ok": True, "release": out}


@router.get("/quarantine/{record_id}/download")
def api_download_quarantine(
    record_id: int,
    request: Request,
    confirm: str = "",
    admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Streams decrypted evidence for analysis. Live malware: requires an explicit confirmation and is audited."""
    if confirm != "I-UNDERSTAND-THIS-IS-MALWARE":
        raise HTTPException(status_code=400, detail="Add ?confirm=I-UNDERSTAND-THIS-IS-MALWARE to download live malware")
    rec = db.query(QuarantineRecord).filter(QuarantineRecord.id == record_id).first()
    if not rec or rec.status != "quarantined" or not Path(rec.quarantine_path).is_file():
        raise HTTPException(status_code=404, detail="Quarantine evidence not available")
    record_audit(action="admin.quarantine_downloaded", actor=admin.username, severity="CRITICAL",
                 resource_type="quarantine_record", resource_id=str(record_id), source_ip=client_ip(request),
                 details={"sha256": rec.sha256, "threat_name": rec.threat_name})
    if rec.encrypted:
        from backend.app.quarantine import decrypt_stream

        body = decrypt_stream(Path(rec.quarantine_path), rec.wrapped_key)
    else:  # legacy v1 clear-text evidence
        def _legacy():
            with open(rec.quarantine_path, "rb") as fh:
                while chunk := fh.read(1024 * 1024):
                    yield chunk

        body = _legacy()
    return StreamingResponse(body, media_type="application/octet-stream", headers={
        "Content-Disposition": f'attachment; filename="{rec.sha256}.malware"',
        "X-Content-Type-Options": "nosniff",
    })


@router.get("/audit-verify")
def api_audit_verify(admin: CurrentUser = Depends(require_admin)):
    res = verify_audit_chain()
    record_audit(action="admin.audit_verified", actor=admin.username, severity="INFO" if res["ok"] else "CRITICAL",
                 resource_type="audit", details=res)
    return res


@router.get("/signing-key")
def api_signing_key(_admin: CurrentUser = Depends(require_admin)):
    """Public key that ``kiosk-mav-verify`` pins to check ``_SCAN_MANIFEST.json.sig``."""
    from backend.app import signing

    key = signing.load_private_key().public_key()
    return {"alg": "Ed25519", "key_id": signing.key_id(key), "public_key_pem": signing.public_key_pem()}


@router.get("/sessions")
def api_list_auth_sessions(_admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    now = datetime.now(timezone.utc)
    rows = (db.query(AuthSession).filter(AuthSession.revoked_at.is_(None), AuthSession.expires_at > now)
            .order_by(AuthSession.last_seen_at.desc()).limit(500).all())
    return [{"id": r.id, "username": r.username, "provider": r.provider, "role": r.role, "client_ip": r.client_ip,
             "user_agent": r.user_agent, "mfa_verified": r.mfa_verified, "created_at": r.created_at,
             "last_seen_at": r.last_seen_at, "expires_at": r.expires_at} for r in rows]


@router.post("/sessions/revoke-user/{username}")
def api_revoke_user_sessions(username: str, admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    n = revoke_sessions(db, username, reason="admin_revoked")
    record_audit(action="admin.sessions_revoked", actor=admin.username, severity="WARNING", resource_type="user",
                 resource_id=username, details={"count": n})
    return {"ok": True, "revoked": n}


@router.delete("/quarantine/{record_id}")
def api_purge_quarantine(
    record_id: int,
    admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    rec = db.query(QuarantineRecord).filter(QuarantineRecord.id == record_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Quarantine record not found")
    if quarantine_release.state(rec).get("running"):
        raise HTTPException(status_code=409, detail="همین الان دارد دوباره بررسی می‌شود؛ چند دقیقه دیگر پاک کنید.")
    qp = Path(rec.quarantine_path)
    if qp.exists():
        try:
            qp.chmod(0o600)
            qp.unlink()
        except OSError:
            pass
    rec.status = "purged"
    rec.wrapped_key = ""  # crypto-shredding: even a backup copy of the vault file is now undecryptable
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
    request: Request,
    response: Response,
    page: listing.Listing = Depends(),
    severity: str | None = None,
    search: str | None = None,
    actions: str = "",
    admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """``actions``: comma-separated action codes the page found for the typed words (their names are on the page)."""
    q = page.period(db.query(AuditLog), AuditLog.timestamp)
    if severity:
        q = q.filter(AuditLog.severity == severity.upper())
    if search and search.strip():
        pat = listing.like(search)
        found = [c.ilike(pat, escape="\\") for c in (AuditLog.actor, AuditLog.action, AuditLog.resource_id,
                                                     AuditLog.source_ip, AuditLog.details_json)]
        named = [a for a in actions.split(",") if a][:300]
        q = q.filter(or_(*found, AuditLog.action.in_(named)))
    q = q.order_by(AuditLog.timestamp.desc(), AuditLog.id.desc())
    if page.csv:
        _exported(admin, request, "events")
        return listing.csv_file("kiosk-mav-events.csv", ["id", "time", "severity", "actor", "action", "resource_type", "resource_id",
                                                         "source_ip", "details"], q.limit(listing.CSV_MAX),
                                lambda r: [r.id, r.timestamp, r.severity, r.actor, r.action, r.resource_type, r.resource_id,
                                           r.source_ip, r.details_json])
    rows = page.page(q, response)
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


@router.get("/scan-logs")
def api_list_file_scan_logs(
    request: Request,
    response: Response,
    page: listing.Listing = Depends(),
    status: str | None = None,
    search: str | None = None,
    session_id: str | None = None,
    admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Detailed per-file scan log across all sessions with every AV engine's verdict & timing."""
    q: Any = db.query(TransferFile, TransferSession).join(
        TransferSession, TransferFile.session_id == TransferSession.id
    )
    q = page.period(q, TransferFile.processed_at)
    if status:
        q = q.filter(TransferFile.status == status)
    if session_id:
        q = q.filter(TransferFile.session_id == session_id)
    if search and search.strip():
        pat = listing.like(search)
        q = q.filter(or_(*[c.ilike(pat, escape="\\") for c in (
            TransferFile.relative_path, TransferSession.username, TransferSession.project_name, TransferFile.reason,
            TransferFile.sha256, TransferFile.scan_results_json)]))
    q = q.order_by(TransferFile.processed_at.desc(), TransferFile.id.desc())
    if page.csv:
        _exported(admin, request, "file_checks")
        return listing.csv_file(
            "kiosk-mav-file-checks.csv",
            ["time", "file", "size", "sha256", "result", "reason", "engines", "user", "project", "destination", "transfer", "usb"],
            q.limit(listing.CSV_MAX),
            lambda r: [r[0].processed_at, r[0].relative_path, r[0].size_bytes, r[0].sha256, r[0].status, r[0].reason,
                       "; ".join(f"{x.get('engine_name')}: {x.get('verdict')} {x.get('threat_name') or ''}".strip()
                                 for x in json.loads(r[0].scan_results_json or "[]")),
                       r[1].username, r[1].project_name, r[1].destination_name, r[1].id, r[1].usb_serial])
    rows = page.page(q, response)
    out = []
    for tf, ts in rows:
        out.append(
            {
                "id": tf.id,
                "processed_at": tf.processed_at,
                "session_id": tf.session_id,
                "session_kind": ts.kind or "transfer",
                "session_status": ts.status,
                "username": ts.username,
                "project_name": ts.project_name,
                "destination_name": ts.destination_name,
                "usb_serial": ts.usb_serial,
                "relative_path": tf.relative_path,
                "size_bytes": tf.size_bytes,
                "sha256": tf.sha256,
                "detected_mime": tf.detected_mime,
                "status": tf.status,
                "reason": tf.reason,
                "scan_results": json.loads(tf.scan_results_json or "[]"),
            }
        )
    return out


# ---- Role Profiles (Per-Role File Types & Size Quotas) ----
class RoleProfileCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$")
    display_name: str = ""
    description: str = ""
    is_admin: bool = False
    max_file_size_mb: int = Field(default=0, ge=0, le=1048576)
    max_session_size_mb: int = Field(default=0, ge=0, le=10485760)
    max_files_per_session: int = Field(default=0, ge=0, le=1000000)
    allowed_extensions: list[str] | None = None  # None = the default media formats
    allowed_destination_ids: list[int] = Field(default_factory=list)
    active_content_action: Literal["block", "allow", "clean"] = "block"
    archive_action: Literal["extract", "block"] = "extract"
    software_action: Literal["block", "approved"] = "block"
    software_approvals: int = Field(default=1, ge=1, le=2)  # 2.15: administrators who must approve a held file


class RoleProfileUpdate(BaseModel):
    display_name: str | None = None
    description: str | None = None
    is_admin: bool | None = None
    max_file_size_mb: int | None = Field(default=None, ge=0, le=1048576)
    max_session_size_mb: int | None = Field(default=None, ge=0, le=10485760)
    max_files_per_session: int | None = Field(default=None, ge=0, le=1000000)
    allowed_extensions: list[str] | None = None
    allowed_destination_ids: list[int] | None = None
    active_content_action: Literal["block", "allow", "clean"] | None = None
    archive_action: Literal["extract", "block"] | None = None
    software_action: Literal["block", "approved"] | None = None
    software_approvals: int | None = Field(default=None, ge=1, le=2)


def _validated_role_extensions(raw: list[str], software_on: bool = False) -> list[str]:
    """2.1: a role's formats are the only whitelist. Each one must be a format the validator can verify,
    and a role needs at least one (an empty list would silently block every file)."""
    from backend.app.roles import normalize_extensions
    from backend.app.scanners.formats import supported_extensions

    exts = normalize_extensions(raw)
    outside = [e for e in exts if e not in supported_extensions()]
    if outside:
        raise HTTPException(
            status_code=400,
            detail=f"کیوسک محتوای این فرمت‌ها را نمی‌تواند بررسی کند، پس نمی‌شود آن‌ها را مجاز کرد:  {', '.join(outside)}",
        )
    if not exts:
        raise HTTPException(status_code=400, detail="برای نقش حداقل یک فرمت مجاز انتخاب کنید.")
    if not software_on:
        from backend.app.scanners.software import SOFTWARE_EXTS

        soft = [e for e in exts if e in SOFTWARE_EXTS]
        if soft:
            raise HTTPException(status_code=400, detail=(
                "این فرمت‌ها نرم‌افزار یا فایل اجرایی‌اند و فقط وقتی مجازند که در همین نقش «نرم‌افزار: فقط فایل‌های "
                f"تأییدشده» روشن باشد:  {', '.join(soft)}"))
    return exts


@router.get("/formats")
def api_format_catalog(_admin: CurrentUser = Depends(require_admin)):
    """Formats a role may allow, grouped for the role editor."""
    from backend.app.roles import default_role_extensions
    from backend.app.scanners.formats import format_catalog, role_presets

    return {"formats": format_catalog(), "defaults": default_role_extensions(), "presets": role_presets()}


def _audit_high_risk(db: Session, admin: CurrentUser, row: RoleProfile, before: list[str],
                     software_was: str = "block") -> None:
    """2.7: giving a role a high-risk format (macro documents, Access databases, key bundles…) is its own
    WARNING event, so it stands out in the events and the SIEM."""
    from backend.app.scanners.formats import high_risk

    added = high_risk(set(json.loads(row.allowed_extensions_json or "[]")) - set(before))
    if added or (row.software_action == "approved" and software_was != "approved"):
        record_audit(action="admin.role_high_risk_formats", actor=admin.username, severity="WARNING",
                     resource_type="role_profile", resource_id=row.name,
                     details={"added": added, "software_action": row.software_action}, db=db)


# ---- 2.2: custom formats (customer-specific file types) ----
_EXT_RE = r"^[a-z0-9][a-z0-9_+-]{0,30}$"


class SignatureIn(BaseModel):
    offset: int = Field(default=0, ge=0, le=1000)
    hex: str = Field(..., min_length=2, max_length=64)


class CustomFormatIn(BaseModel):
    ext: str = Field(..., min_length=1, max_length=32)
    label: str = Field(default="", max_length=128)
    kind: Literal["signature", "text"] = "signature"
    signatures: list[SignatureIn] = Field(default_factory=list, max_length=8)
    max_size_mb: int = Field(default=0, ge=0, le=10485760)


def _serialize_custom(r: CustomFormat) -> dict[str, Any]:
    return {"id": r.id, "ext": r.ext, "label": r.label, "kind": r.kind, "max_size_mb": r.max_size_mb,
            "signatures": json.loads(r.signatures_json or "[]"), "created_by": r.created_by, "created_at": r.created_at,
            "roles": []}


@router.get("/custom-formats")
def api_list_custom_formats(_admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    from backend.app.scanners.formats import builtin_extensions

    builtin = builtin_extensions()
    roles = db.query(RoleProfile).all()
    out = []
    for r in db.query(CustomFormat).order_by(CustomFormat.ext.asc()).all():
        item = _serialize_custom(r)
        item["roles"] = [x.display_name or x.name for x in roles if r.ext in json.loads(x.allowed_extensions_json or "[]")]
        # 2.7: a custom format whose extension is now built in is ignored; the built-in, fuller check applies.
        item["now_builtin"] = r.ext in builtin
        out.append(item)
    return out


@router.post("/custom-formats")
def api_create_custom_format(payload: CustomFormatIn, admin: CurrentUser = Depends(require_admin),
                             db: Session = Depends(get_db)):
    import re

    from backend.app.db import load_custom_formats
    from backend.app.scanners.formats import FORBIDDEN_CUSTOM_EXTS, builtin_extensions

    ext = payload.ext.strip().lower().lstrip(".")
    if not re.fullmatch(_EXT_RE, ext):
        raise HTTPException(status_code=400, detail="پسوند فقط می‌تواند حروف کوچک انگلیسی، عدد، - و _ داشته باشد (حداکثر ۳۱ حرف).")
    if ext in FORBIDDEN_CUSTOM_EXTS:
        raise HTTPException(status_code=400, detail=f"«.{ext}» برنامه اجرایی، اسکریپت یا فایل نصب است و هرگز نمی‌شود آن را مجاز کرد.")
    if ext in builtin_extensions():
        raise HTTPException(status_code=409, detail=f"«.{ext}» از قبل در فهرست هست و کیوسک آن را کامل بررسی می‌کند؛ فقط در نقش علامتش بزنید.")
    if db.query(CustomFormat).filter(CustomFormat.ext == ext).first():
        raise HTTPException(status_code=409, detail=f"«.{ext}» از قبل تعریف شده است.")
    sigs = []
    if payload.kind == "signature":
        for sig in payload.signatures:
            h = re.sub(r"[\s:]", "", sig.hex).lower()
            if not re.fullmatch(r"(?:[0-9a-f]{2}){2,32}", h):
                raise HTTPException(status_code=400, detail="بایت‌های شناسایی باید دست‌کم ۲ بایت هگز باشند، مثلاً 89 50 4E 47.")
            if sig.offset + len(h) // 2 > 1024:
                raise HTTPException(status_code=400, detail="بایت‌های شناسایی باید در ۱۰۲۴ بایت اول فایل باشند.")
            sigs.append({"offset": sig.offset, "hex": h})
        if not sigs:
            raise HTTPException(status_code=400, detail="دست‌کم یک ردیف بایت‌های شناسایی (بایت‌های اول فایل) لازم است.")
    row = CustomFormat(ext=ext, label=payload.label.strip(), kind=payload.kind, signatures_json=json.dumps(sigs),
                       max_size_mb=payload.max_size_mb, created_by=admin.username)
    db.add(row)
    db.commit()
    db.refresh(row)
    load_custom_formats()
    record_audit(action="admin.custom_format_added", actor=admin.username, severity="WARNING",
                 resource_type="custom_format", resource_id=ext, details=_serialize_custom(row), db=db)
    return _serialize_custom(row)


@router.delete("/custom-formats/{fmt_id}")
def api_delete_custom_format(fmt_id: int, admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    from backend.app.db import load_custom_formats

    row = db.query(CustomFormat).filter(CustomFormat.id == fmt_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Custom format not found")
    ext = row.ext
    from backend.app.central import shared

    shared.check_local("formats", ext, None)
    for role in db.query(RoleProfile).all():
        exts = json.loads(role.allowed_extensions_json or "[]")
        if ext in exts:
            role.allowed_extensions_json = json.dumps([e for e in exts if e != ext])
    db.delete(row)
    db.commit()
    load_custom_formats()
    record_audit(action="admin.custom_format_deleted", actor=admin.username, severity="WARNING",
                 resource_type="custom_format", resource_id=ext, db=db)
    return {"ok": True}


def _serialize_role(r: RoleProfile) -> dict[str, Any]:
    return {
        "id": r.id,
        "name": r.name,
        "display_name": r.display_name or r.name,
        "description": r.description,
        "is_admin": r.is_admin,
        "is_system": r.is_system,
        "max_file_size_mb": r.max_file_size_mb,
        "max_session_size_mb": r.max_session_size_mb,
        "max_files_per_session": r.max_files_per_session,
        "allowed_extensions": json.loads(r.allowed_extensions_json or "[]"),
        "allowed_destination_ids": json.loads(r.allowed_destination_ids_json or "[]"),
        "active_content_action": r.active_content_action or "block",
        "archive_action": r.archive_action or "extract",
        "software_action": r.software_action or "block",
        "software_approvals": 2 if (getattr(r, "software_approvals", 1) or 1) >= 2 else 1,
    }


@router.get("/roles")
def api_list_roles(_admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    rows = db.query(RoleProfile).order_by(RoleProfile.is_system.desc(), RoleProfile.id.asc()).all()
    return [_serialize_role(r) for r in rows]


@router.post("/roles")
def api_create_role(
    payload: RoleProfileCreate,
    admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    name = payload.name.strip().lower()
    if db.query(RoleProfile).filter(RoleProfile.name == name).first():
        raise HTTPException(status_code=409, detail="نقش با این نام از قبل وجود دارد")
    if payload.allowed_extensions is None:
        from backend.app.roles import default_role_extensions

        exts = default_role_extensions()
    else:
        exts = _validated_role_extensions(payload.allowed_extensions, payload.software_action == "approved")
    row = RoleProfile(
        name=name,
        display_name=payload.display_name.strip() or name,
        description=payload.description.strip(),
        is_admin=payload.is_admin,
        max_file_size_mb=payload.max_file_size_mb,
        max_session_size_mb=payload.max_session_size_mb,
        max_files_per_session=payload.max_files_per_session,
        allowed_extensions_json=json.dumps(exts),
        allowed_destination_ids_json=json.dumps(payload.allowed_destination_ids),
        active_content_action=payload.active_content_action,
        archive_action=payload.archive_action,
        software_action=payload.software_action,
        software_approvals=payload.software_approvals,
        is_system=False,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    record_audit(
        action="admin.role_created",
        actor=admin.username,
        resource_type="role_profile",
        resource_id=row.name,
        details=_serialize_role(row),
        db=db,
    )
    _audit_high_risk(db, admin, row, [])
    return _serialize_role(row)


@router.put("/roles/{role_id}")
def api_update_role(
    role_id: int,
    payload: RoleProfileUpdate,
    admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    row = db.query(RoleProfile).filter(RoleProfile.id == role_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Role not found")
    from backend.app.central import shared

    now = _serialize_role(row)
    shared.check_local("roles", row.name, [k for k, v in payload.model_dump(exclude_none=True, exclude={"is_admin"}).items()
                                           if (sorted(v) if isinstance(v, list) else v) != (sorted(now[k]) if isinstance(v, list) else now[k])])
    before_exts = json.loads(row.allowed_extensions_json or "[]")
    software_was = row.software_action or "block"
    if payload.display_name is not None:
        row.display_name = payload.display_name.strip()
    if payload.description is not None:
        row.description = payload.description.strip()
    if payload.is_admin is not None:
        if row.name == "admin" and not payload.is_admin:
            raise HTTPException(status_code=400, detail="Cannot remove admin privilege from system 'admin' role")
        row.is_admin = payload.is_admin
    if payload.max_file_size_mb is not None:
        row.max_file_size_mb = payload.max_file_size_mb
    if payload.max_session_size_mb is not None:
        row.max_session_size_mb = payload.max_session_size_mb
    if payload.max_files_per_session is not None:
        row.max_files_per_session = payload.max_files_per_session
    if payload.software_action is not None:
        row.software_action = payload.software_action
    if payload.software_approvals is not None:
        row.software_approvals = payload.software_approvals
    software_on = (row.software_action or "block") == "approved"
    if payload.allowed_extensions is not None:
        row.allowed_extensions_json = json.dumps(_validated_role_extensions(payload.allowed_extensions, software_on))
    elif not software_on:  # switching software off also unticks the software formats
        from backend.app.scanners.software import SOFTWARE_EXTS

        current = json.loads(row.allowed_extensions_json or "[]")
        row.allowed_extensions_json = json.dumps([e for e in current if e not in SOFTWARE_EXTS])
    if payload.allowed_destination_ids is not None:
        row.allowed_destination_ids_json = json.dumps(payload.allowed_destination_ids)
    if payload.active_content_action is not None:
        row.active_content_action = payload.active_content_action
    if payload.archive_action is not None:
        row.archive_action = payload.archive_action
    db.commit()
    db.refresh(row)
    record_audit(
        action="admin.role_updated",
        actor=admin.username,
        resource_type="role_profile",
        resource_id=row.name,
        details=_serialize_role(row),
        db=db,
    )
    _audit_high_risk(db, admin, row, before_exts, software_was)
    return _serialize_role(row)


def _refuse_role_if_used(db: Session, row: RoleProfile) -> None:
    """2.17: everything that names a role, so that nobody is left with one that is gone."""
    from backend.app.db import ApprovedSoftware, SoftwareRequest, TrustedPublisher
    from backend.app.pipeline.engine import ACTIVE_STATUSES

    why = []
    if used := db.query(User).filter(User.role == row.name).count():
        why.append(f"به {used} کاربر داده شده (اول نقش آن‌ها را عوض کنید)")
    auth = get_config_manager().config.auth
    for title, cfg in (("LDAP", auth.ldap), ("ورود یکپارچه (SSO)", auth.oidc)):
        groups = [g for g, role in cfg.group_role_map.items() if role == row.name]
        if groups:
            why.append(f"در {title} به گروه «{groups[0][:80]}» وصل است")
        if cfg.enabled and cfg.default_role == row.name:
            why.append(f"نقش پیش‌فرض {title} است")
    if db.query(TransferSession.id).filter(TransferSession.user_role == row.name,
                                           TransferSession.status.in_(list(ACTIVE_STATUSES))).first():
        why.append("یک انتقال با آن در جریان است")
    if n := db.query(SoftwareRequest).filter(SoftwareRequest.user_role == row.name,
                                             SoftwareRequest.status.in_(("waiting", "approved"))).count():
        why.append(f"{n} نرم‌افزار منتظر تأیید دارد (در «تأیید نرم‌افزار» تعیین تکلیف کنید)")
    if why:
        raise HTTPException(status_code=409, detail="این نقش هنوز لازم است: " + "؛ ".join(why) + ".")
    named: list[Any] = [*db.query(ApprovedSoftware).all(), *db.query(TrustedPublisher).all()]
    for sw in named:
        roles = json.loads(sw.roles_json or "[]")
        if row.name in roles:
            left = [r for r in roles if r != row.name]
            if left:
                sw.roles_json = json.dumps(left, ensure_ascii=False)
            else:  # an empty list would mean "every role"
                db.delete(sw)


@router.delete("/roles/{role_id}")
def api_delete_role(
    role_id: int,
    admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    row = db.query(RoleProfile).filter(RoleProfile.id == role_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Role not found")
    if row.is_system:
        raise HTTPException(status_code=400, detail="نقش‌های اصلی سیستم (admin و user) را نمی‌شود حذف کرد")
    from backend.app.central import shared

    shared.check_local("roles", row.name, None)
    _refuse_role_if_used(db, row)
    rname = row.name
    db.delete(row)
    db.commit()
    record_audit(
        action="admin.role_deleted",
        actor=admin.username,
        severity="WARNING",
        resource_type="role_profile",
        resource_id=rname,
        db=db,
    )
    return {"ok": True}


def _software_waiting(db: Session) -> int:
    from backend.app.db import ApprovedSoftware, SoftwareRequest

    return (db.query(SoftwareRequest).filter(SoftwareRequest.status == "waiting").count()
            + db.query(ApprovedSoftware).filter(ApprovedSoftware.status == "pending").count())


# ---- 2.15: software "hold and release" (software_gate / software_release) + the approved list ----
class SoftwareIn(BaseModel):
    sha256: str = Field(..., min_length=64, max_length=64)
    file_name: str = Field(default="", max_length=255)
    note: str = Field(default="", max_length=500)
    roles: list[str] = Field(default_factory=list, max_length=100)  # [] = every role with software on


class SoftwareDecision(BaseModel):
    note: str = Field(default="", max_length=500)


class SoftwareRequestDecision(BaseModel):
    scope: Literal["once", "role"] = "once"
    note: str = Field(default="", max_length=500)


def _software_roles(db: Session) -> list[RoleProfile]:
    return [x for x in db.query(RoleProfile).order_by(RoleProfile.id.asc()).all()
            if (x.software_action or "block") == "approved"]


def _serialize_software(r) -> dict[str, Any]:
    from backend.app.software_gate import roles_of

    return {"id": r.id, "sha256": r.sha256, "file_name": r.file_name, "size_bytes": r.size_bytes, "note": r.note,
            "status": r.status, "requested_by": r.requested_by, "request_count": r.request_count,
            "scan": json.loads(r.scan_json or "[]"), "proposed_by": r.proposed_by, "proposed_at": r.proposed_at,
            "approved_by": r.approved_by, "approved_at": r.approved_at, "closed_by": r.closed_by,
            "closed_at": r.closed_at, "created_at": r.created_at, "last_seen_at": r.last_seen_at,
            "roles": roles_of(r)}


def _list_needs(db: Session, roles: list[str]) -> int:
    """Approvals an entry of the approved list needs: the strictest of the roles it is for."""
    pool = [r for r in _software_roles(db) if not roles or r.name in roles]
    return max([2 if (getattr(r, "software_approvals", 1) or 1) >= 2 else 1 for r in pool] or [1])


@router.get("/software")
def api_list_software(admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    from backend.app.db import ApprovedSoftware, SoftwareRequest, TrustedPublisher
    from backend.app.software_release import admin_usernames, serialize

    order = {"pending": 0, "approved": 1, "rejected": 2, "revoked": 3, "requested": 4}
    rows = [r for r in db.query(ApprovedSoftware).all() if r.status != "requested"]
    rows.sort(key=lambda r: (order.get(r.status, 9), -(r.id or 0)))
    open_reqs = (db.query(SoftwareRequest).filter(SoftwareRequest.status.in_(("waiting", "approved")))
                 .order_by(SoftwareRequest.id.asc()).all())
    closed = (db.query(SoftwareRequest).filter(SoftwareRequest.status.notin_(("waiting", "approved")))
              .order_by(SoftwareRequest.id.desc()).limit(100).all())
    roles = _software_roles(db)
    return {
        "requests": [serialize(db, r) for r in open_reqs], "closed": [serialize(db, r) for r in closed],
        "items": [_serialize_software(r) for r in rows],
        "publishers": [_publisher_view(r) for r in db.query(TrustedPublisher).filter(TrustedPublisher.status != "revoked")
                       .order_by(TrustedPublisher.id.desc()).all()],
        "roles_with_software": [x.display_name or x.name for x in roles],
        "software_roles": [{"name": x.name, "label": x.display_name or x.name,
                            "approvals": 2 if (getattr(x, "software_approvals", 1) or 1) >= 2 else 1} for x in roles],
        "admins": len(admin_usernames(db)), "me": admin.username,
    }


def _release_call(fn, *args):
    from backend.app.software_release import ReleaseError

    try:
        return fn(*args)
    except ReleaseError as exc:
        raise HTTPException(status_code=exc.status, detail=exc.message) from exc


@router.post("/software/requests/{req_id}/approve")
def api_approve_software_request(req_id: int, payload: SoftwareRequestDecision,
                                 admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    from backend.app import software_release

    row = _release_call(software_release.approve, db, req_id, admin.username, payload.scope, payload.note,
                        admin.provider)
    return software_release.serialize(db, row)


@router.post("/software/requests/{req_id}/reject")
def api_reject_software_request(req_id: int, payload: SoftwareDecision,
                                admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    from backend.app import software_release

    row = _release_call(software_release.reject, db, req_id, admin.username, payload.note)
    return software_release.serialize(db, row)


@router.post("/software/requests/{req_id}/retry")
def api_retry_software_request(req_id: int, admin: CurrentUser = Depends(require_admin),
                               db: Session = Depends(get_db)):
    from backend.app import software_release

    row = _release_call(software_release.retry, db, req_id, admin.username)
    return software_release.serialize(db, row)


class PublisherIn(BaseModel):
    request_id: int
    roles: list[str] = Field(default_factory=list, max_length=100)  # [] = every role with software on


def _publisher_view(r: Any) -> dict[str, Any]:
    from backend.app.software_gate import roles_of

    return {"id": r.id, "publisher": r.publisher, "pin": json.loads(r.pin_json), "roles": roles_of(r), "status": r.status,
            "from_request": r.from_request, "proposed_by": r.proposed_by, "approved_by": r.approved_by, "approved_at": r.approved_at,
            "used_count": r.used_count, "last_used_at": r.last_used_at, "created_at": r.created_at}


@router.post("/software/publishers")
def api_trust_publisher(payload: PublisherIn, admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    """2.17: from a file that waits (or waited) for approval: from now on every program with a correct signature of the
    same publisher goes through for these roles. Needs as many administrators as the strictest of the roles."""
    from backend.app.db import SoftwareRequest, TrustedPublisher, utcnow
    from backend.app.scanners.authenticode import Signature

    req = db.get(SoftwareRequest, payload.request_id)
    if req is None:
        raise HTTPException(status_code=404, detail="Not found")
    check = ((json.loads(req.info_json or "{}").get("signature") or {}).get("check")) or {}
    if check.get("state") != "valid":
        raise HTTPException(status_code=400, detail={"code": "NO_SIGNATURE", "message": "این فایل امضای درستی ندارد؛ ناشرش را نمی‌شود مورد اعتماد کرد."})
    known = {r.name for r in _software_roles(db)}
    roles = list(dict.fromkeys(payload.roles))
    if unknown := [r for r in roles if r not in known]:
        raise HTTPException(status_code=400, detail="این نقش‌ها نرم‌افزار ندارند: " + "، ".join(unknown))
    pin = json.dumps(Signature(**check).pin, ensure_ascii=False, sort_keys=True)
    if any(r.pin_json == pin and json.loads(r.roles_json) == roles for r in
           db.query(TrustedPublisher).filter(TrustedPublisher.status.in_(("pending", "approved"))).all()):
        raise HTTPException(status_code=409, detail={"code": "EXISTS", "message": "این ناشر از قبل در فهرست هست."})
    one = _list_needs(db, roles) < 2
    row = TrustedPublisher(publisher=check["publisher"][:255], pin_json=pin, roles_json=json.dumps(roles, ensure_ascii=False),
                           status="approved" if one else "pending", from_request=req.code, proposed_by=admin.username,
                           proposed_provider=admin.provider, approved_by=admin.username if one else "", approved_at=utcnow() if one else None)
    db.add(row)
    db.commit()
    db.refresh(row)
    record_audit(action="admin.publisher_trusted" if one else "admin.publisher_proposed", actor=admin.username, severity="WARNING",
                 resource_type="trusted_publisher", resource_id=str(row.id), details=_publisher_view(row), db=db)
    return _publisher_view(row)


@router.post("/software/publishers/{pub_id}/approve")
def api_approve_publisher(pub_id: int, admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    from backend.app.db import TrustedPublisher, utcnow

    row = db.get(TrustedPublisher, pub_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Not found")
    if row.status != "pending":
        raise HTTPException(status_code=409, detail="این ناشر منتظر تأیید دوم نیست.")
    if (row.proposed_provider, row.proposed_by) == (admin.provider, admin.username):
        raise HTTPException(status_code=409, detail="شما این ناشر را اضافه کرده‌اید. تأیید دوم باید با حساب یک مدیر دیگر انجام شود.")
    row.status, row.approved_by, row.approved_at = "approved", admin.username, utcnow()
    db.commit()
    record_audit(action="admin.publisher_trusted", actor=admin.username, severity="WARNING", resource_type="trusted_publisher",
                 resource_id=str(row.id), details=_publisher_view(row), db=db)
    return _publisher_view(row)


@router.delete("/software/publishers/{pub_id}")
def api_revoke_publisher(pub_id: int, admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    from backend.app.db import TrustedPublisher

    row = db.get(TrustedPublisher, pub_id)
    if row is None or row.status == "revoked":
        raise HTTPException(status_code=404, detail="Not found")
    row.status, row.closed_by = "revoked", admin.username
    db.commit()
    record_audit(action="admin.publisher_revoked", actor=admin.username, severity="WARNING", resource_type="trusted_publisher",
                 resource_id=str(row.id), details=_publisher_view(row), db=db)
    return {"ok": True}


@router.post("/software")
def api_add_software(payload: SoftwareIn, admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    """Approve a file in advance by its SHA-256 (e.g. from the vendor's download page), for some roles or for all.
    It counts at once when those roles need one approval; with a role that needs two, another administrator
    confirms it."""
    import re

    from backend.app.db import ApprovedSoftware, utcnow

    h = payload.sha256.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", h):
        raise HTTPException(status_code=400, detail="کد فایل (SHA-256) باید دقیقاً ۶۴ نویسه از 0 تا 9 و a تا f باشد.")
    known = {r.name for r in _software_roles(db)}
    roles = [r for r in dict.fromkeys(x.strip() for x in payload.roles) if r]
    unknown = [r for r in roles if r not in known]
    if unknown:
        raise HTTPException(status_code=400, detail="این نقش‌ها نرم‌افزار ندارند: " + "، ".join(unknown))
    row = db.query(ApprovedSoftware).filter(ApprovedSoftware.sha256 == h).first()
    if row and row.status in ("pending", "approved"):
        raise HTTPException(status_code=409, detail="این فایل از قبل در فهرست هست.")
    if row is None:
        row = ApprovedSoftware(sha256=h)
        db.add(row)
    row.file_name = payload.file_name.strip() or row.file_name
    row.note = payload.note.strip() or row.note
    row.roles_json = json.dumps(roles, ensure_ascii=False)
    row.proposed_by, row.proposed_at = admin.username, utcnow()
    row.closed_by, row.closed_at = "", None
    if _list_needs(db, roles) >= 2:
        row.status, row.approved_by, row.approved_at = "pending", "", None
        action = "admin.software_proposed"
    else:
        row.status, row.approved_by, row.approved_at = "approved", admin.username, utcnow()
        action = "admin.software_approved"
    db.commit()
    db.refresh(row)
    record_audit(action=action, actor=admin.username, severity="WARNING",
                 resource_type="approved_software", resource_id=h, details=_serialize_software(row), db=db)
    return _serialize_software(row)


@router.post("/software/{item_id}/approve")
def api_approve_software(item_id: int, payload: SoftwareDecision, admin: CurrentUser = Depends(require_admin),
                         db: Session = Depends(get_db)):
    """Second approval of a file added in advance for a role that needs two administrators."""
    from backend.app.db import ApprovedSoftware, utcnow

    row = db.query(ApprovedSoftware).filter(ApprovedSoftware.id == item_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Not found")
    if row.status != "pending":
        raise HTTPException(status_code=409, detail="این فایل منتظر تأیید دوم نیست.")
    if row.proposed_by == admin.username:
        raise HTTPException(status_code=409, detail=(
            "شما این فایل را اضافه کرده‌اید. تأیید دوم باید با حساب یک مدیر دیگر انجام شود."))
    if payload.note.strip():
        row.note = payload.note.strip()
    row.status, row.approved_by, row.approved_at = "approved", admin.username, utcnow()
    db.commit()
    db.refresh(row)
    record_audit(action="admin.software_approved", actor=admin.username, severity="WARNING",
                 resource_type="approved_software", resource_id=row.sha256, details=_serialize_software(row), db=db)
    return _serialize_software(row)


@router.post("/software/{item_id}/reject")
def api_reject_software(item_id: int, payload: SoftwareDecision, admin: CurrentUser = Depends(require_admin),
                        db: Session = Depends(get_db)):
    """Turns down a proposal, or removes a file from the approved list (it is held for approval again from now on)."""
    from backend.app.db import ApprovedSoftware, utcnow

    row = db.query(ApprovedSoftware).filter(ApprovedSoftware.id == item_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Not found")
    was = row.status
    row.status = "revoked" if was == "approved" else "rejected"
    row.closed_by, row.closed_at = admin.username, utcnow()
    if payload.note.strip():
        row.note = payload.note.strip()
    db.commit()
    db.refresh(row)
    record_audit(action="admin.software_revoked" if was == "approved" else "admin.software_rejected",
                 actor=admin.username, severity="WARNING", resource_type="approved_software",
                 resource_id=row.sha256, details=_serialize_software(row), db=db)
    return _serialize_software(row)
