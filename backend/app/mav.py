"""2.5: web multi-antivirus scan service (installation role ``mav``), the base of the 2.6 MAV service.

A signed-in user uploads a file in the browser; every enabled antivirus engine scans it in parallel and the
page shows each engine's verdict and the overall decision, with the same fail-closed rules as the kiosk
(``scanners/verdict.py``): any detection = infected; an error of a required engine = not decided; fewer clean
verdicts than the policy asks = not enough coverage. The file itself is deleted right after the scan (the user
keeps their own copy); only its name, size, SHA-256 and the verdicts are kept, for ``mav.history_days``.

Before each scan the same fail-closed gate as a kiosk transfer runs (enough healthy engines, required engines
healthy, databases not stale); if it fails the scan is refused with the reason instead of returning a
"clean" that was never earned.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import secrets
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, Request, Response, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import or_
from sqlalchemy.orm import Session

from backend.app import listing
from backend.app.audit import record_audit
from backend.app.auth.security import CurrentUser, client_ip, get_current_user, require_admin
from backend.app.config import get_config_manager
from backend.app.db import MavScan, get_db, get_session_factory

log = logging.getLogger("kiosk_mav.mav")
router = APIRouter(prefix="/api/mav", tags=["mav"])
_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="mav-scan")
_SAFE_NAME = re.compile(r"[\x00-\x1f\x7f/\\]")
MAX_RUNNING_PER_USER = 3


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime | None) -> str:
    if dt is None:
        return ""
    dt = dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def require_mav() -> None:
    if get_config_manager().config.deployment.role != "mav":
        raise HTTPException(status_code=404, detail="Not found")


def work_dir() -> Path:
    d = Path(get_config_manager().config.paths.scratch_dir) / "mav"
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    return d


def view(row: MavScan, admin: bool = False) -> dict[str, Any]:
    out = {"id": row.id, "filename": row.filename, "size_bytes": row.size_bytes, "sha256": row.sha256,
           "status": row.status, "verdict": row.verdict, "reason": row.reason,
           "engines": json.loads(row.engines_json or "[]"), "created_at": _iso(row.created_at),
           "finished_at": _iso(row.finished_at), "duration_ms": row.duration_ms}
    if admin:
        out.update(username=row.username, source_ip=row.source_ip)
    return out


def _scan_job(scan_id: str, path: Path) -> None:
    from backend.app.scanners.registry import (
        check_fail_closed_gate,
        discount_unhealthy,
        get_active_scanners,
        scan_file_multi_engine,
    )
    from backend.app.scanners.verdict import evaluate_scan_results

    started = time.monotonic()
    db = get_session_factory()()
    try:
        row = db.get(MavScan, scan_id)
        if row is None:
            return
        try:
            ok, msg, snap = check_fail_closed_gate(db)
            if not ok:
                row.status, row.verdict, row.reason = "failed", "error", msg
                return
            results = scan_file_multi_engine(path, discount_unhealthy(get_active_scanners(db), snap))
            decision = evaluate_scan_results(results, get_config_manager().config.policy)
            row.engines_json = json.dumps([{
                "engine": r.engine_name, "type": r.engine_type, "verdict": r.verdict.value, "threat": r.threat_name,
                "details": (r.details or "")[:300], "db_version": r.db_version, "duration_ms": r.duration_ms,
                "required": r.required} for r in sorted(results, key=lambda x: x.engine_name.lower())],
                ensure_ascii=False)
            row.status, row.verdict, row.reason = "done", decision.verdict.value, decision.reason[:1000]
        except Exception as exc:  # never "clean" by accident
            log.exception("MAV scan %s failed", scan_id)
            row.status, row.verdict, row.reason = "failed", "error", f"scan failed: {exc.__class__.__name__}"
        finally:
            row.finished_at = _now()
            row.duration_ms = int((time.monotonic() - started) * 1000)
            db.commit()
    finally:
        db.close()
        path.unlink(missing_ok=True)
    record_audit(action="mav.scan_finished", actor=row.username, severity="CRITICAL" if row.verdict == "infected" else "INFO",
                 resource_type="mav_scan", resource_id=scan_id,
                 details={"sha256": row.sha256, "verdict": row.verdict, "size": row.size_bytes,
                          "detections": [e["engine"] + ":" + e["threat"] for e in json.loads(row.engines_json or "[]")
                                         if e["verdict"] == "infected"]})


@router.post("/scan")
def api_scan(request: Request, file: UploadFile = File(...), user: CurrentUser = Depends(get_current_user),
             db: Session = Depends(get_db)):
    require_mav()
    cfg = get_config_manager().config.mav
    running = db.query(MavScan).filter(MavScan.username == user.username, MavScan.status == "scanning").count()
    if running >= MAX_RUNNING_PER_USER:
        raise HTTPException(status_code=429, detail={"code": "BUSY", "message":
                            f"You already have {running} files being scanned; wait for one to finish"})
    name = _SAFE_NAME.sub("_", Path(file.filename or "file").name)[:255] or "file"
    scan_id = secrets.token_hex(12)
    path = work_dir() / f"{scan_id}.bin"
    limit = cfg.max_upload_mb * 1024 * 1024
    h = hashlib.sha256()
    total = 0
    try:
        with path.open("xb") as out:
            while chunk := file.file.read(1024 * 1024):
                total += len(chunk)
                if total > limit:
                    raise HTTPException(status_code=413, detail={"code": "TOO_BIG", "message":
                                        f"The file is larger than {cfg.max_upload_mb} MB"})
                h.update(chunk)
                out.write(chunk)
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    if total == 0:
        path.unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail={"code": "EMPTY", "message": "The file is empty"})
    row = MavScan(id=scan_id, username=user.username, filename=name, size_bytes=total, sha256=h.hexdigest(),
                  status="scanning", verdict="", source_ip=client_ip(request), created_at=_now())
    db.add(row)
    db.commit()
    _pool.submit(_scan_job, scan_id, path)
    return view(row, user.is_admin)


@router.get("/scans")
def api_scans(request: Request, response: Response, page: listing.Listing = Depends(), all_users: bool = False, q: str = "",
              verdict: str = "", user: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)):
    require_mav()
    everyone = all_users and user.is_admin
    query = page.period(db.query(MavScan), MavScan.created_at)
    if not everyone:
        query = query.filter(MavScan.username == user.username)
    if q.strip():
        like = listing.like(q[:100])
        query = query.filter(or_(MavScan.filename.ilike(like, escape="\\"), MavScan.username.ilike(like, escape="\\"),
                                 MavScan.sha256 == q.strip().lower()))
    if verdict == "scanning":
        query = query.filter(MavScan.status == "scanning")
    elif verdict:
        query = query.filter(MavScan.status != "scanning", MavScan.verdict == verdict)
    query = query.order_by(MavScan.created_at.desc(), MavScan.id.desc())
    if page.csv:
        record_audit(action="admin.report_exported" if user.is_admin else "mav.list_downloaded", actor=user.username,
                     resource_type="report", resource_id="checks", source_ip=client_ip(request),
                     details={"query": str(request.url.query)[:500]})
        return listing.csv_file("kiosk-mav-checks.csv", ["time", "file", "size", "sha256", "result", "reason", "user"],
                                query.limit(listing.CSV_MAX),
                                lambda r: [r.created_at, r.filename, r.size_bytes, r.sha256,
                                           r.verdict if r.status != "scanning" else r.status, r.reason, r.username])
    return [view(r, user.is_admin) for r in page.page(query, response)]


@router.get("/scans/{scan_id}")
def api_scan_detail(scan_id: str, user: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)):
    require_mav()
    row = db.get(MavScan, scan_id)
    if row is None or (row.username != user.username and not user.is_admin):
        raise HTTPException(status_code=404, detail="Not found")
    return view(row, user.is_admin)


@router.get("/summary")
def api_summary(user: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)):
    """Counts for the admin overview of a MAV server (last 24 hours)."""
    require_mav()
    if not user.is_admin:
        raise HTTPException(status_code=403, detail="Admin privileges required")
    since = _now() - timedelta(hours=24)
    rows = db.query(MavScan).filter(MavScan.created_at >= since).all()
    by: dict[str, int] = {}
    for r in rows:
        by[r.verdict or r.status] = by.get(r.verdict or r.status, 0) + 1
    return {"scans_24h": len(rows), "by_verdict": by,
            "max_upload_mb": get_config_manager().config.mav.max_upload_mb}


def purge_old(db: Session) -> int:
    days = get_config_manager().config.mav.history_days
    n = db.query(MavScan).filter(MavScan.created_at < _now() - timedelta(days=days)).delete()
    db.commit()
    return int(n)


_lock = threading.Lock()


def recover_interrupted() -> int:
    """At start: scans cut by a restart are marked failed (their files are gone with the scratch folder)."""
    with _lock:
        db = get_session_factory()()
        try:
            rows = db.query(MavScan).filter(MavScan.status == "scanning").all()
            for r in rows:
                r.status, r.verdict, r.reason, r.finished_at = "failed", "error", "interrupted by a restart", _now()
            db.commit()
            for p in work_dir().glob("*.bin"):
                p.unlink(missing_ok=True)
            return len(rows)
        finally:
            db.close()


class MavSettingsIn(BaseModel):
    max_upload_mb: int | None = Field(default=None, ge=1, le=3072)
    history_days: int | None = Field(default=None, ge=1, le=3650)


@router.get("/settings")
def api_get_settings(_admin: CurrentUser = Depends(require_admin)):
    require_mav()
    return get_config_manager().config.mav.model_dump()


@router.put("/settings")
def api_put_settings(payload: MavSettingsIn, request: Request, admin: CurrentUser = Depends(require_admin)):
    require_mav()
    vals = payload.model_dump(exclude_none=True)
    try:
        get_config_manager().update_section("mav", vals)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    record_audit(action="mav.settings_updated", actor=admin.username, resource_type="mav", source_ip=client_ip(request),
                 details=vals)
    return get_config_manager().config.mav.model_dump()
