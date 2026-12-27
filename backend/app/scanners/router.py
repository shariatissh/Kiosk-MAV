"""No-Code Admin API Router for Dynamic Antivirus Engine Management."""

from __future__ import annotations

import hashlib
import json
from typing import Any, Literal

import secrets

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.app.audit import changed_values, record_audit
from backend.app.auth.security import CurrentUser, get_current_user, require_admin
from backend.app.config import get_config_manager
from backend.app.db import ScannerEngine, get_db
from backend.app.scanners import updates
from backend.app.scanners.presets import ENGINE_PRESETS, list_presets
from backend.app.scanners.registry import (
    check_fail_closed_gate,
    refresh_engine_health,
    run_engine_db_update,
    run_live_eicar_selftest,
)

router = APIRouter(prefix="/api/scanners", tags=["scanners"])


class ScannerCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=128)
    engine_type: str = Field(..., min_length=2, max_length=64)
    enabled: bool = True
    required: bool = True
    priority: int = Field(default=10, ge=1, le=1000)
    max_file_size_mb: int = Field(default=0, ge=0, le=1048576)
    oversize_policy: Literal["skip_with_log", "block"] = "skip_with_log"
    timeout_seconds: int = Field(default=300, ge=5, le=7200)
    max_db_age_hours: int = Field(default=72, ge=0, le=8760)
    config: dict[str, Any] = Field(default_factory=dict)


class ScannerUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=128)
    enabled: bool | None = None
    required: bool | None = None
    priority: int | None = Field(default=None, ge=1, le=1000)
    max_file_size_mb: int | None = Field(default=None, ge=0, le=1048576)
    oversize_policy: Literal["skip_with_log", "block"] | None = None
    timeout_seconds: int | None = Field(default=None, ge=5, le=7200)
    max_db_age_hours: int | None = Field(default=None, ge=0, le=8760)
    config: dict[str, Any] | None = None


def _bool_cfg(v: Any, default: bool) -> bool:
    if v is None:
        return default
    if isinstance(v, str):
        return v.strip().lower() in ("1", "true", "yes", "on")
    return bool(v)


def _secret_keys(engine_type: str) -> set[str]:
    """The password fields of an engine type (presets.py)."""
    from backend.app.scanners.presets import ENGINE_PRESETS

    return {str(f["key"]) for p in [ENGINE_PRESETS.get(engine_type, {})]
            for f in p.get("fields") or [] if f.get("type") == "password"}


def _with_secrets(engine_type: str, new: dict[str, Any], old_json: str) -> dict[str, Any]:
    """2.17: a password that is not in the request stays as it is; an empty one deletes it."""
    old = json.loads(old_json or "{}")
    out = dict(new)
    for k in _secret_keys(engine_type):
        if out.get(k) is None and old.get(k):
            out[k] = old[k]
    return out


def _serialize_engine(row: ScannerEngine) -> dict[str, Any]:
    try:
        cfg = json.loads(row.config_json or "{}")
    except Exception:
        cfg = {}
    return {
        "id": row.id,
        "name": row.name,
        "engine_type": row.engine_type,
        "enabled": row.enabled,
        "required": row.required,
        "priority": row.priority,
        "max_file_size_mb": row.max_file_size_mb,
        "oversize_policy": row.oversize_policy,
        "timeout_seconds": row.timeout_seconds,
        "max_db_age_hours": row.max_db_age_hours,
        # 2.17: a stored key or password never goes back to the browser, only that there is one
        "config": {k: v for k, v in cfg.items() if k not in _secret_keys(row.engine_type)},
        "has_secret": [k for k in _secret_keys(row.engine_type) if cfg.get(k)],
        "last_health_status": row.last_health_status,
        "last_health_message": row.last_health_message,
        "last_db_version": row.last_db_version,
        "last_db_updated_at": row.last_db_updated_at,
        "last_tested_at": row.last_tested_at,
        "update": _update_view(row),
        # 2.6: where the engine runs and which build scans (admin only)
        "runtime": _runtime_view(row),
    }


_AUDITED = ("name", "enabled", "required", "priority", "max_file_size_mb", "oversize_policy", "timeout_seconds",
            "max_db_age_hours")


def _audited_settings(row: ScannerEngine) -> dict[str, Any]:
    """The settings of an engine as the event log shows them (a password or API key only as "changed")."""
    out = {k: getattr(row, k) for k in _AUDITED}
    for k, v in json.loads(row.config_json or "{}").items():
        secret = any(w in k.lower() for w in ("password", "secret", "token", "api_key", "apikey"))
        out[f"config.{k}"] = "#" + hashlib.sha256(str(v).encode()).hexdigest()[:6] if secret and v else v
    return out


def _weaker(old: dict[str, Any], new: dict[str, Any]) -> bool:
    return bool((old["enabled"] and not new["enabled"]) or (old["required"] and not new["required"])
                or (old["max_db_age_hours"] and (not new["max_db_age_hours"]
                                                 or new["max_db_age_hours"] > old["max_db_age_hours"]))
                or (new["max_file_size_mb"] and (not old["max_file_size_mb"]
                                                 or new["max_file_size_mb"] < old["max_file_size_mb"]))
                or (old["oversize_policy"] == "block" and new["oversize_policy"] != "block"))


def _runtime_view(row: ScannerEngine) -> dict[str, Any]:
    from backend.app.enginepack.runtime import describe_json

    try:
        info = describe_json(row.engine_type, row.config_json)
    except Exception as exc:  # the page must still load
        info = {"runtime": "host", "source": "unknown", "version": "", "digest": "", "message": str(exc)[:200]}
    if row.engine_type == "clamav":
        info["db_slots"] = updates.clamav_slots_view(row)
    return info


def _pack_memory(rows: list[ScannerEngine]) -> dict[int, int]:
    from backend.app.enginepack.contract import load_installed

    out: dict[int, int] = {}
    for r in rows:
        if r.engine_type == "pack":
            try:
                inst = load_installed(str(json.loads(r.config_json or "{}").get("pack_id") or ""))
            except ValueError:
                continue
            if inst.verified and inst.manifest:
                out[r.id] = inst.manifest.memory_mb
    return out


def _check_pack(db: Session, engine_type: str, config: dict[str, Any], enabled: bool, exclude_id: int | None = None) -> None:
    """2.6: an Engine Pack must be installed, signed by a trusted key, allow the chosen runtime and fit in RAM."""
    if engine_type != "pack":
        return
    from backend.app.enginepack.contract import load_installed
    from backend.app.enginepack.resources import fits

    inst = load_installed(str(config.get("pack_id") or ""))
    if not inst.verified or not inst.manifest:
        raise HTTPException(status_code=400, detail=f"بسته آنتی‌ویروس «{str(config.get('pack_id') or '')[:40]}» قابل استفاده نیست: {inst.message}")
    runtime = str(config.get("runtime") or inst.manifest.runtimes[0])
    if runtime not in inst.manifest.runtimes:
        raise HTTPException(status_code=400, detail=f"این بسته اجازه اجرا در «{runtime}» را نمی‌دهد (مجاز: {', '.join(inst.manifest.runtimes)}).")
    if not enabled:
        return
    rows = db.query(ScannerEngine).filter(ScannerEngine.enabled.is_(True)).all()
    ok, b = fits(rows, "pack", config, exclude_id=exclude_id, pack_memory_mb=inst.manifest.memory_mb)
    if not ok:
        raise HTTPException(status_code=409, detail=(
            f"رم این کیوسک کافی نیست: آنتی‌ویروس‌های روشن {b['engines_mb']} مگابایت لازم دارند و این بسته {b['need_mb']} مگابایت می‌خواهد، "
            f"ولی از {b['total_mb']} مگابایت رم فقط {b['available_mb']} مگابایت برای آنتی‌ویروس‌ها می‌ماند. یک آنتی‌ویروس دیگر را خاموش کنید."))


def _update_view(row: ScannerEngine) -> dict[str, Any]:
    s = updates.load_settings(row.update_json)
    return {
        "source": s.get("source", "vendor"),
        "mirror_url": s.get("mirror_url", ""),
        "interval_hours": s.get("interval_hours", updates.DEFAULT_INTERVAL_HOURS),
        "sources": list(updates.ENGINE_SOURCES.get(row.engine_type, ("vendor",))),
        "last_pack": s.get("last_pack"),
        "last_result": s.get("last_result"),
        "last_cvd": s.get("last_cvd"),
        "accepts_cvd": row.engine_type == "clamav",
        "central_url": updates.central_pack_url(row.engine_type) if updates.supports_sources(row.engine_type) else "",
        "trusted_keys": len(updates._trusted_keys()),
        # 2.5: connected to a central console: "central" means that console (no URL or key to set)
        "central_console": get_config_manager().config.agent.central_url if get_config_manager().config.agent.enrolled else "",
    }


class UpdateSettings(BaseModel):
    source: Literal["vendor", "mirror", "console", "offline", "central"] = "vendor"
    mirror_url: str = Field(default="", max_length=512)
    interval_hours: int = Field(default=updates.DEFAULT_INTERVAL_HOURS, ge=0, le=168)


@router.get("/presets")
def api_list_presets(_admin: CurrentUser = Depends(require_admin)):
    return list_presets()


@router.get("")
def api_list_scanners(
    user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rows = db.query(ScannerEngine).order_by(ScannerEngine.priority.asc(), ScannerEngine.id.asc()).all()
    if user.is_admin:  # 2.17: by right, not by the role's name (an organisation may name its own administrator role)
        return [_serialize_engine(r) for r in rows]
    # everybody else sees what the scan screens need: which engines are on and whether they are ready
    return [{"id": r.id, "name": r.name, "engine_type": r.engine_type, "enabled": r.enabled, "required": r.required,
             "last_health_status": r.last_health_status} for r in rows]


@router.post("")
def api_create_scanner(
    payload: ScannerCreate,
    admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    if payload.engine_type not in ENGINE_PRESETS:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported engine_type '{payload.engine_type}'. Allowed: {list(ENGINE_PRESETS.keys())}",
        )
    existing = db.query(ScannerEngine).filter(ScannerEngine.name == payload.name.strip()).first()
    if existing:
        raise HTTPException(status_code=409, detail="An AV engine with this name already exists")
    _check_pack(db, payload.engine_type, payload.config, payload.enabled)

    row = ScannerEngine(
        name=payload.name.strip(),
        engine_type=payload.engine_type,
        enabled=payload.enabled,
        required=payload.required,
        priority=payload.priority,
        max_file_size_mb=payload.max_file_size_mb,
        oversize_policy=payload.oversize_policy,
        timeout_seconds=payload.timeout_seconds,
        max_db_age_hours=payload.max_db_age_hours,
        config_json=json.dumps(payload.config, ensure_ascii=False),
    )
    db.add(row)
    db.commit()
    db.refresh(row)

    # 2.8.2: adding ESET also excludes the kiosk work area from ESET real-time protection (best effort; the
    # health check says so when it could not be done, and the engine menu has the same action)
    if row.engine_type == "eset" and _bool_cfg(payload.config.get("require_rtp_exclusions"), True):
        try:
            from backend.app.scanners.eset_scanner import apply_exclusions

            ex = apply_exclusions("apply")
            record_audit(action="admin.eset_exclusions", actor=admin.username,
                         severity="INFO" if ex.get("ok") else "WARNING", resource_type="scanner_engine",
                         resource_id=str(row.id), details={"engine": row.name, "action": "apply", "ok": bool(ex.get("ok")),
                                                           "paths": (ex.get("exclusions") or {}).get("wanted"),
                                                           "message": ex.get("message", ""), "on": "engine added"}, db=db)
        except Exception:  # no helper (development) or ESET refused: the health check reports it
            pass

    # Immediate health probe (non-blocking if offline)
    try:
        refresh_engine_health(row.id, db=db)
        db.refresh(row)
    except Exception:
        pass

    record_audit(
        action="admin.scanner_added",
        actor=admin.username,
        resource_type="scanner_engine",
        resource_id=str(row.id),
        details={"name": row.name, "engine_type": row.engine_type, "enabled": row.enabled},
        db=db,
    )
    return _serialize_engine(row)


@router.put("/{engine_id}")
def api_update_scanner(
    engine_id: int,
    payload: ScannerUpdate,
    admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    row = db.query(ScannerEngine).filter(ScannerEngine.id == engine_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Scanner engine not found")

    from backend.app.central import shared

    pack = str(json.loads(row.config_json or "{}").get("pack_id") or "") if row.engine_type == "pack" else ""
    shared.check_local("engines", f"{row.engine_type}:{pack}",
                       [k for k in shared.ENGINE_FIELDS if getattr(payload, k) is not None and getattr(payload, k) != getattr(row, k)])

    # Enforce Min Required Engines Safeguard when disabling
    if payload.enabled is False and row.enabled:
        min_req = get_config_manager().config.policy.min_required_engines
        active_count = db.query(ScannerEngine).filter(ScannerEngine.enabled.is_(True)).count()
        if active_count - 1 < min_req:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Cannot disable '{row.name}': Security policy requires at least "
                    f"{min_req} active AV engine(s). Add/enable another engine first or adjust policy."
                ),
            )

    if row.engine_type == "pack" and (payload.config is not None or payload.enabled):
        cfg = payload.config if payload.config is not None else json.loads(row.config_json or "{}")
        _check_pack(db, row.engine_type, cfg, payload.enabled if payload.enabled is not None else row.enabled, exclude_id=row.id)

    before = _audited_settings(row)
    if payload.name is not None:
        row.name = payload.name.strip()
    if payload.enabled is not None:
        row.enabled = payload.enabled
    if payload.required is not None:
        row.required = payload.required
    if payload.priority is not None:
        row.priority = payload.priority
    if payload.max_file_size_mb is not None:
        row.max_file_size_mb = payload.max_file_size_mb
    if payload.oversize_policy is not None:
        row.oversize_policy = payload.oversize_policy
    if payload.timeout_seconds is not None:
        row.timeout_seconds = payload.timeout_seconds
    if payload.max_db_age_hours is not None:
        row.max_db_age_hours = payload.max_db_age_hours
    if payload.config is not None:
        row.config_json = json.dumps(_with_secrets(row.engine_type, payload.config, row.config_json), ensure_ascii=False)

    db.commit()
    db.refresh(row)

    record_audit(
        action="admin.scanner_updated",
        actor=admin.username,
        # 2.17: loosening an engine (off, optional, larger limits, older database allowed) is worth a second look
        severity="WARNING" if _weaker(before, _audited_settings(row)) else "INFO",
        resource_type="scanner_engine",
        resource_id=str(row.id),
        details={"name": row.name, "enabled": row.enabled, "required": row.required,
                 "changes": changed_values(before, _audited_settings(row))},
        db=db,
    )
    return _serialize_engine(row)


@router.delete("/{engine_id}")
def api_delete_scanner(
    engine_id: int,
    admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    row = db.query(ScannerEngine).filter(ScannerEngine.id == engine_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Scanner engine not found")

    if row.enabled:
        min_req = get_config_manager().config.policy.min_required_engines
        active_count = db.query(ScannerEngine).filter(ScannerEngine.enabled.is_(True)).count()
        if active_count - 1 < min_req:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Cannot delete active engine '{row.name}': Security policy requires at least "
                    f"{min_req} active AV engine(s)."
                ),
            )

    name = row.name
    db.delete(row)
    db.commit()
    record_audit(
        action="admin.scanner_deleted",
        actor=admin.username,
        severity="WARNING",
        resource_type="scanner_engine",
        resource_id=str(engine_id),
        details={"name": name},
        db=db,
    )
    return {"ok": True}


@router.post("/{engine_id}/health")
def api_check_engine_health(
    engine_id: int,
    _admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    try:
        health = refresh_engine_health(engine_id, db=db)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    return health.to_dict()


@router.put("/{engine_id}/update-settings")
def api_update_settings(
    engine_id: int,
    payload: UpdateSettings,
    admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """2.2: where this engine gets its signature updates from."""
    row = db.get(ScannerEngine, engine_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Engine not found")
    try:
        clean = updates.validate_settings(row.engine_type, payload.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    s = updates.load_settings(row.update_json)
    old = s.get("source")
    s.update(clean)
    row.update_json = json.dumps(s)
    db.commit()
    record_audit(action="admin.scanner_update_source", actor=admin.username, resource_type="scanner_engine",
                 resource_id=str(row.id), details={"engine": row.name, "from": old, **clean}, db=db)
    return _update_view(row)


@router.post("/{engine_id}/update-pack")
def api_upload_update_pack(
    engine_id: int,
    file: UploadFile = File(...),
    admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """2.2: applies a signed offline update package (built with kiosk-mav-avpack) to this engine."""
    row = db.get(ScannerEngine, engine_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Engine not found")
    if not updates.supports_sources(row.engine_type):
        raise HTTPException(status_code=400, detail="این آنتی‌ویروس بسته به‌روزرسانی آفلاین را پشتیبانی نمی‌کند.")
    root = updates.pack_root()
    root.mkdir(parents=True, exist_ok=True)
    tmp = root / f".upload-{secrets.token_hex(6)}{updates.PACK_SUFFIX}"
    total = 0
    try:
        with tmp.open("wb") as out:
            while chunk := file.file.read(1024 * 1024):
                total += len(chunk)
                if total > updates.MAX_PACK_BYTES:
                    raise HTTPException(status_code=413, detail="بسته بزرگ‌تر از حد مجاز است.")
                out.write(chunk)
        try:
            res = updates.apply_pack_file(row, tmp, admin.username)
        except updates.PackRejected as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        db.commit()
    finally:
        tmp.unlink(missing_ok=True)
    health = refresh_engine_health(engine_id, db=db)
    if not res["ok"]:
        raise HTTPException(status_code=422, detail=f"بسته معتبر بود ولی نصب نشد: {res['output'][-300:]}")
    return {"ok": health.healthy, "pack": res["pack"], "health": health.to_dict(), "update": _update_view(row)}


@router.post("/{engine_id}/update-cvd")
def api_upload_cvd_files(
    engine_id: int,
    files: list[UploadFile] = File(...),
    admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """2.3.3: installs the official ClamAV database files (main.cvd, daily.cvd, bytecode.cvd) as they are, for a
    kiosk that cannot reach the ClamAV CDN. Talos' own signature on each file is checked by the root helper."""
    row = db.get(ScannerEngine, engine_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Engine not found")
    if row.engine_type != "clamav":
        raise HTTPException(status_code=400, detail="فایل‌های .cvd فقط برای ClamAV است.")
    if len(files) > updates.MAX_CVD_FILES:
        raise HTTPException(status_code=400, detail=f"حداکثر {updates.MAX_CVD_FILES} فایل در هر بار.")
    root = updates.pack_root()
    root.mkdir(parents=True, exist_ok=True)
    tmpdir = root / f".cvd-upload-{secrets.token_hex(6)}"
    tmpdir.mkdir(mode=0o750)
    saved: list[tuple[str, Any]] = []
    try:
        for i, up in enumerate(files):
            dest = tmpdir / f"{i}.bin"
            total = 0
            with dest.open("wb") as out:
                while chunk := up.file.read(1024 * 1024):
                    total += len(chunk)
                    if total > updates.MAX_CVD_BYTES:
                        raise HTTPException(status_code=413, detail=f"«{up.filename}» بزرگ‌تر از حد مجاز است.")
                    out.write(chunk)
            saved.append((up.filename or "", dest))
        try:
            res = updates.apply_cvd_files(row, saved, admin.username)
        except updates.PackRejected as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        db.commit()
    finally:
        import shutil

        shutil.rmtree(tmpdir, ignore_errors=True)
    health = refresh_engine_health(engine_id, db=db)
    if not res["ok"]:
        raise HTTPException(status_code=422, detail=f"فایل‌ها نصب نشدند: {res['output'][-300:]}")
    return {"ok": health.healthy, "files": res["files"], "health": health.to_dict(), "update": _update_view(row)}


@router.post("/{engine_id}/update-db")
def api_update_engine_db(
    engine_id: int,
    admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    try:
        result = run_engine_db_update(engine_id, db=db, actor=admin.username)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    record_audit(
        action="admin.scanner_db_updated",
        actor=admin.username,
        severity="INFO" if result.get("ok") else "WARNING",
        resource_type="scanner_engine",
        resource_id=str(engine_id),
        details={
            "engine_name": result.get("engine_name"),
            "ok": result.get("ok"),
            "db_version": result.get("last_db_version"),
            "message": result.get("message"),
        },
        db=db,
    )
    return result


@router.post("/{engine_id}/selftest")
def api_eicar_selftest(
    engine_id: int,
    admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    try:
        result = run_live_eicar_selftest(engine_id, db=db)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    record_audit(
        action="admin.scanner_selftest",
        actor=admin.username,
        severity="INFO" if result["passed"] else "WARNING",
        resource_type="scanner_engine",
        resource_id=str(engine_id),
        details={"passed": result["passed"], "engine_name": result["engine_name"]},
        db=db,
    )
    return result


class EsetExclusions(BaseModel):
    action: Literal["apply", "remove"] = "apply"


@router.post("/{engine_id}/eset-exclusions")
def api_eset_exclusions(
    engine_id: int,
    payload: EsetExclusions | None = None,
    admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """2.8.2: excludes the kiosk work area (scratch, staging, USB mounts) from ESET real-time protection, so ESET
    no longer deletes files before Kiosk-MAV scans, quarantines and reports them. The files there are still
    scanned on demand by ESET (cls ignores these exclusions) and by every other engine. Every other ESET setting
    is kept; ESET's configuration before the first change is saved under /var/backups/kiosk-mav/."""
    from backend.app.privileged import HelperUnavailable
    from backend.app.scanners.eset_scanner import apply_exclusions

    row = db.query(ScannerEngine).filter(ScannerEngine.id == engine_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Scanner engine not found")
    if row.engine_type != "eset":
        raise HTTPException(status_code=400, detail="این کار فقط برای آنتی‌ویروس ESET است.")
    action = payload.action if payload else "apply"
    try:
        result = apply_exclusions(action)
    except HelperUnavailable as exc:
        raise HTTPException(status_code=424, detail=f"ابزار دسترسی ریشه (kiosk-mav-helperd) در دسترس نیست: {exc}") from None
    except Exception as exc:
        result = {"ok": False, "message": str(exc)[:400]}
    record_audit(
        action="admin.eset_exclusions",
        actor=admin.username,
        severity="INFO" if result.get("ok") else "WARNING",
        resource_type="scanner_engine",
        resource_id=str(engine_id),
        details={"engine": row.name, "action": action, "ok": bool(result.get("ok")),
                 "paths": (result.get("exclusions") or {}).get("wanted"), "message": result.get("message", "")},
        db=db,
    )
    try:
        result["health"] = refresh_engine_health(engine_id, db=db).to_dict()
    except Exception as exc:
        result["health"] = {"status": "error", "message": str(exc)[:200]}
    return result


@router.get("/gate-status")
def api_gate_status(
    user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    from backend.app.central import upgrade

    ok, message, snapshots = check_fail_closed_gate(db=db)
    if not user.is_admin:  # 2.17: paths, addresses and versions are for administrators
        message = "" if ok else "Fail-Closed: antivirus not ready"
        snapshots = [{k: s[k] for k in ("id", "name", "engine_type", "required", "healthy", "status")} for s in snapshots]
    return {"ok": ok, "message": message, "engines": snapshots, "upgrading": upgrade.in_progress(), "check_only": get_config_manager().config.policy.allow_check_only}


@router.get("/resources")
def api_engine_resources(_admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    """2.6: memory the enabled engines need against this kiosk's RAM, and how many scan a file at once."""
    from backend.app.enginepack.resources import budget

    rows = db.query(ScannerEngine).all()
    return budget(rows, pack_memory=_pack_memory(rows))


@router.get("/packs")
def api_engine_packs(_admin: CurrentUser = Depends(require_admin)):
    """2.6: Engine Packs installed on this kiosk, each with its signature check."""
    from backend.app.enginepack.contract import list_installed

    return [p.to_dict() for p in list_installed()]


# ------------------------------------------------------------------------------- 2.10: engine containers
@router.get("/containers")
def api_engine_containers(_admin: CurrentUser = Depends(require_admin)):
    """2.10: antivirus engine containers (Incus) on this kiosk: each pack, its running and previous container."""
    from backend.app.enginepack import containers

    return containers.status()


async def _engine_bundle_upload(request: Request, _admin: CurrentUser = Depends(require_admin)) -> UploadFile:
    """2.17: the rights and the free disk space are checked before the body is read (it may be 8 GB)."""
    from starlette.datastructures import UploadFile as StarletteUpload

    from backend.app.enginepack import containers

    size = int(request.headers.get("content-length") or 0)
    if size > containers.MAX_BUNDLE + 1024 * 1024:
        raise HTTPException(status_code=413, detail="بسته آنتی‌ویروس بزرگ‌تر از حد مجاز است.")
    try:
        containers.check_space(size * 8 // containers.SPACE_FACTOR)  # the upload and its working copy too
    except containers.BundleRejected as exc:
        raise HTTPException(status_code=400, detail=f"بسته آنتی‌ویروس پذیرفته نشد: {exc}") from None
    form = await request.form(max_files=1, max_fields=5)
    file = form.get("file")
    if not isinstance(file, StarletteUpload):
        raise HTTPException(status_code=422, detail="file is missing")
    return file  # type: ignore[return-value]


@router.post("/containers/upload")
def api_engine_container_upload(file: UploadFile = Depends(_engine_bundle_upload),
                                admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    """2.10: installs a signed engine bundle (.kmavengine) by hand, for kiosks without a central console."""
    from backend.app.enginepack import containers

    inc = containers.incoming_root()
    inc.mkdir(parents=True, exist_ok=True, mode=0o750)
    tmp = inc / f".upload-{secrets.token_hex(6)}{containers.BUNDLE_SUFFIX}"
    total = 0
    try:
        with tmp.open("wb") as out:
            while chunk := file.file.read(1024 * 1024):
                total += len(chunk)
                if total > containers.MAX_BUNDLE:
                    raise HTTPException(status_code=413, detail="بسته آنتی‌ویروس بزرگ‌تر از حد مجاز است.")
                out.write(chunk)
        try:
            res = containers.install_bundle(tmp, admin.username)
        except containers.BundleRejected as exc:
            raise HTTPException(status_code=400, detail=f"بسته آنتی‌ویروس پذیرفته نشد: {exc}") from None
    finally:
        tmp.unlink(missing_ok=True)
    if res.get("engine_id"):
        try:
            res["health"] = refresh_engine_health(res["engine_id"], db=db).to_dict()
        except Exception as exc:
            res["health"] = {"status": "error", "message": str(exc)[:200]}
    return res


class EngineAdminSettings(BaseModel):
    diag: list[str] | None = None
    web: dict[str, Any] | None = None


@router.get("/containers/{pack_id}/diag")
def api_engine_container_diag(pack_id: str, admin: CurrentUser = Depends(require_admin)):
    """2.10.1: troubleshooting one engine container: resources, its service and log, its own status commands."""
    from backend.app.enginepack import containers

    try:
        return containers.diagnose(pack_id, admin.username)
    except containers.BundleRejected as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None


@router.get("/containers/{pack_id}/settings")
def api_engine_container_settings(pack_id: str, _admin: CurrentUser = Depends(require_admin)):
    from backend.app.enginepack import containers

    return containers.admin_settings(pack_id)


@router.put("/containers/{pack_id}/settings")
def api_engine_container_settings_save(pack_id: str, payload: EngineAdminSettings, admin: CurrentUser = Depends(require_admin)):
    """2.10.1: the administrator's own status commands and vendor web UI for one engine (``null`` = as declared)."""
    from backend.app.enginepack import containers

    try:
        return containers.save_admin_settings(pack_id, payload.diag, payload.web, admin.username)
    except containers.BundleRejected as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None


@router.post("/containers/{pack_id}/{op}")
def api_engine_container_action(pack_id: str, op: Literal["start", "stop", "restart", "selftest", "rollback", "remove"],
                                admin: CurrentUser = Depends(require_admin)):
    """2.10: start / stop / restart / self-test / back to the previous container / remove one engine container."""
    from backend.app.enginepack import containers

    try:
        return containers.action(pack_id, op, admin.username)
    except containers.BundleRejected as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None


@router.post("/{engine_id}/rollback-db")
def api_rollback_db(engine_id: int, admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    """2.6: ClamAV back to the previous database (the other A/B slot), with the same live test as an update."""
    from backend.app.scanners.registry import refresh_engine_health

    row = db.query(ScannerEngine).filter(ScannerEngine.id == engine_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Scanner engine not found")
    try:
        result = updates.rollback_clamav_db(row, admin.username)
    except updates.PackRejected as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    try:
        result["health"] = refresh_engine_health(row.id, db=db).to_dict()
    except Exception as exc:
        result["health"] = {"status": "error", "message": str(exc)[:200]}
    return result
