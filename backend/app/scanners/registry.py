"""Dynamic No-Code AV Scanner Registry with Hot-Reload, Fail-Closed Gate, and Live EICAR Self-Test."""

from __future__ import annotations

import json
import os
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from backend.app.config import get_config_manager
from backend.app.db import ScannerEngine, get_session_factory
from backend.app.scanners.base import (
    EICAR_TEST_STRING,
    BaseScanner,
    EngineHealth,
    ScanResult,
    ScanVerdict,
)
from backend.app.scanners.clamav_scanner import ClamAvScanner
from backend.app.scanners.cli_scanner import CustomCliScanner
from backend.app.scanners.eset_scanner import EsetScanner
from backend.app.scanners.icap_scanner import IcapScanner
from backend.app.scanners.kesl_scanner import KeslScanner
from backend.app.scanners.pack_scanner import PackScanner
from backend.app.scanners.presets import ENGINE_PRESETS
from backend.app.scanners.rest_scanner import RestApiScanner
from backend.app.scanners.yara_scanner import YaraScanner


def build_scanner_instance(row: ScannerEngine) -> BaseScanner:
    """Instantiates the appropriate scanner adapter from a DB row (No-Code)."""
    try:
        cfg = json.loads(row.config_json or "{}")
    except Exception:
        cfg = {}

    # Merge preset defaults for preset_cli engines so minimal config works out of the box
    preset = ENGINE_PRESETS.get(row.engine_type)
    if preset and preset.get("category") == "preset_cli":
        merged = dict(preset["defaults"].get("config", {}))
        merged.update(cfg)
        cfg = merged

    common = dict(
        engine_id=row.id,
        name=row.name,
        engine_type=row.engine_type,
        config=cfg,
        required=row.required,
        max_file_size_mb=row.max_file_size_mb,
        oversize_policy=row.oversize_policy,
        timeout_seconds=row.timeout_seconds,
        max_db_age_hours=row.max_db_age_hours,
    )

    if row.engine_type == "kesl":
        return KeslScanner(**common)
    if row.engine_type == "clamav":
        return ClamAvScanner(**common)
    if row.engine_type == "yara":
        return YaraScanner(**common)
    if row.engine_type == "icap":
        return IcapScanner(**common)
    if row.engine_type == "rest":
        return RestApiScanner(**common)
    if row.engine_type == "pack":  # 2.6: an Engine Pack behind the kmav-shim/1 socket (host or container)
        return PackScanner(**common)
    if row.engine_type == "eset":  # 2.8.2: native ESET for Linux driver (cls, report-only)
        return EsetScanner(**common)
    # mdatp, sophos, bitdefender, custom_cli all run safely via CustomCliScanner
    return CustomCliScanner(**common)


def get_active_scanners(db: Session | None = None) -> list[BaseScanner]:
    """Loads current enabled scanners dynamically from DB (Hot-Reload for every new transfer)."""
    own = db is None
    session = db or get_session_factory()()
    try:
        rows = (
            session.query(ScannerEngine)
            .filter(ScannerEngine.enabled.is_(True))
            .order_by(ScannerEngine.priority.asc(), ScannerEngine.id.asc())
            .all()
        )
        return [build_scanner_instance(r) for r in rows]
    finally:
        if own:
            session.close()


def discount_unhealthy(scanners: list[BaseScanner], snapshots: list[dict[str, Any]]) -> list[BaseScanner]:
    """2.17: an engine the gate just found unhealthy (old database, broken) still scans, because its "infected" is
    worth hearing, but its "clean" is not a vote. The admin page has always said so; the count did not follow."""
    sick = {s["id"] for s in snapshots if not s.get("healthy")}
    for sc in scanners:
        sc.counted = sc.engine_id not in sick
    return scanners


def _mark(results: list[ScanResult], scanner: BaseScanner) -> list[ScanResult]:
    for r in results:
        r.counted = scanner.counted
    return results


def refresh_engine_health(engine_id: int, db: Session | None = None) -> EngineHealth:
    own = db is None
    session = db or get_session_factory()()
    try:
        row = session.query(ScannerEngine).filter(ScannerEngine.id == engine_id).first()
        if not row:
            raise ValueError(f"Engine id={engine_id} not found")
        scanner = build_scanner_instance(row)
        health = scanner.check_health()
        row.last_health_status = health.status
        row.last_health_message = health.message
        if health.db_version:
            row.last_db_version = health.db_version
        if health.db_updated_at:
            row.last_db_updated_at = health.db_updated_at
        row.last_tested_at = datetime.now(timezone.utc)
        session.commit()
        return health
    finally:
        if own:
            session.close()


def run_engine_db_update(engine_id: int, db: Session | None = None, actor: str = "system") -> dict[str, Any]:
    """Triggers an AV signature DB update from the engine's chosen source (2.2) and persists version & time."""
    own = db is None
    session = db or get_session_factory()()
    try:
        row = session.query(ScannerEngine).filter(ScannerEngine.id == engine_id).first()
        if not row:
            raise ValueError(f"Engine id={engine_id} not found")
        scanner = build_scanner_instance(row)
        from backend.app.scanners import updates

        if updates.supports_sources(row.engine_type):
            import time as _time

            t0 = _time.monotonic()
            ok, out = updates.run_source_update(row, actor=actor)
            if row.engine_type == "eset":  # 2.9.2: ESET's module versions are cached for the health check
                from backend.app.scanners.eset_scanner import clear_info_cache

                clear_info_cache()
            h = scanner.check_health()
            src = updates.load_settings(row.update_json).get("source", "vendor")
            known = updates.classify_output(row.engine_type, ok, out)
            if known:
                ok = False
            # 2.3.3: the message says what happened in this order: a known refusal (CDN block), a failed run,
            # a run that worked but left the engine unhealthy (e.g. the source itself has an old database).
            if known:
                message = known["message"]
            elif not ok:
                message = out[:300] or "به‌روزرسانی انجام نشد."
            elif not h.healthy:
                message = f"به‌روزرسانی انجام شد ولی آنتی‌ویروس هنوز آماده نیست: {h.message}"
            else:
                message = f"بانک ویروس {row.name} به‌روز شد."
            result = {"ok": ok and h.healthy, "ran": ok, "supported": True, "source": src,
                      "code": known.get("code", "") if known else "", "cooldown_until": known.get("until", "") if known else "",
                      "duration_ms": int((_time.monotonic() - t0) * 1000),
                      "message": message,
                      "output": out[-4000:] if len(out) > 4000 else out, "health": h.to_dict()}
            s = updates.load_settings(row.update_json)
            s["last_result"] = {"ok": result["ok"], "at": datetime.now(timezone.utc).isoformat(), "message": result["message"][:400],
                                "code": result["code"], "until": result["cooldown_until"]}
            row.update_json = json.dumps(s)
        else:
            result = scanner.update_database()
        health = result.get("health") or {}
        if health:
            row.last_health_status = health.get("status", row.last_health_status)
            row.last_health_message = health.get("message", row.last_health_message)
            if health.get("db_version"):
                row.last_db_version = health["db_version"]
            if health.get("db_updated_at"):
                try:
                    row.last_db_updated_at = datetime.fromisoformat(health["db_updated_at"])
                except Exception:
                    pass
        if result.get("ok") and not row.last_db_updated_at:
            row.last_db_updated_at = datetime.now(timezone.utc)
        row.last_tested_at = datetime.now(timezone.utc)
        session.commit()
        result["engine_id"] = row.id
        result["engine_name"] = row.name
        result["last_db_version"] = row.last_db_version
        result["last_db_updated_at"] = row.last_db_updated_at.isoformat() if row.last_db_updated_at else None
        return result
    finally:
        if own:
            session.close()


def run_live_eicar_selftest(engine_id: int, db: Session | None = None) -> dict[str, Any]:
    """1-Click Admin Self-Test: verifies clean file -> CLEAN and EICAR test file -> INFECTED."""
    own = db is None
    session = db or get_session_factory()()
    try:
        row = session.query(ScannerEngine).filter(ScannerEngine.id == engine_id).first()
        if not row:
            raise ValueError(f"Engine id={engine_id} not found")
        scanner = build_scanner_instance(row)
        health = scanner.check_health()

        scratch_dir = Path(get_config_manager().config.paths.scratch_dir)
        scratch_dir.mkdir(parents=True, exist_ok=True)

        clean_fd, clean_path_str = tempfile.mkstemp(dir=str(scratch_dir), prefix="selftest_clean_", suffix=".txt")
        eicar_fd, eicar_path_str = tempfile.mkstemp(dir=str(scratch_dir), prefix="selftest_eicar_", suffix=".com")
        clean_path = Path(clean_path_str)
        eicar_path = Path(eicar_path_str)
        try:
            with os.fdopen(clean_fd, "w", encoding="utf-8") as f:
                f.write("Kiosk-MAV clean self-test payload.\n")
            with os.fdopen(eicar_fd, "w", encoding="ascii") as f:
                f.write(EICAR_TEST_STRING)
            os.chmod(clean_path, 0o644)
            os.chmod(eicar_path, 0o644)

            t0 = time.monotonic()
            clean_res = scanner.scan_file(clean_path)
            eicar_res = scanner.scan_file(eicar_path)
            total_ms = int((time.monotonic() - t0) * 1000)
        finally:
            clean_path.unlink(missing_ok=True)
            eicar_path.unlink(missing_ok=True)

        # Note: YARA may not have an EICAR rule unless configured; report clearly
        clean_ok = clean_res.verdict == ScanVerdict.CLEAN
        eicar_ok = eicar_res.verdict == ScanVerdict.INFECTED
        passed = health.healthy and clean_ok and (eicar_ok or row.engine_type == "yara")

        row.last_health_status = "healthy" if passed else ("degraded" if health.healthy else "error")
        row.last_health_message = (
            f"EICAR Self-Test PASSED ({eicar_res.threat_name or 'OK'})"
            if passed
            else f"Self-Test FAILED: health={health.status}, clean={clean_res.verdict.value}, eicar={eicar_res.verdict.value}"
        )
        if health.db_version:
            row.last_db_version = health.db_version
        if health.db_updated_at:
            row.last_db_updated_at = health.db_updated_at
        row.last_tested_at = datetime.now(timezone.utc)
        session.commit()

        return {
            "engine_id": row.id,
            "engine_name": row.name,
            "engine_type": row.engine_type,
            "passed": passed,
            "total_duration_ms": total_ms,
            "health": health.to_dict(),
            "clean_test": clean_res.to_dict(),
            "eicar_test": eicar_res.to_dict(),
        }
    finally:
        if own:
            session.close()


def check_fail_closed_gate(db: Session | None = None) -> tuple[bool, str, list[dict[str, Any]]]:
    """Pre-transfer enterprise security gate (fail-closed).

    Blocks the transfer unless:
      1. At least ``policy.min_required_engines`` enabled engines are *healthy* right now
         (a disabled, broken or stale engine never counts), and the number of healthy engines can
         satisfy ``policy.min_clean_verdicts_per_file``;
      2. Every engine marked ``required`` is healthy. A stale DB / error is only tolerated for a required
         engine when the corresponding fail_closed_* switch is explicitly off (production-locked to on).
    """
    from backend.app.central import upgrade

    if upgrade.in_progress():  # 2.17: the service restarts in a moment; a transfer started now would be cut off
        return False, "UPGRADING: this kiosk is being upgraded; try again in a few minutes", []
    policy = get_config_manager().config.policy
    own = db is None
    session = db or get_session_factory()()
    try:
        rows = (
            session.query(ScannerEngine)
            .filter(ScannerEngine.enabled.is_(True))
            .order_by(ScannerEngine.priority.asc(), ScannerEngine.id.asc())
            .all()
        )
        if policy.verify_ffprobe_media and policy.require_deep_validation:
            from backend.app.scanners.validator import deep_validation_available

            dv_ok, dv_msg = deep_validation_available()
            if not dv_ok:
                return False, f"Fail-Closed: {dv_msg}", []

        from backend.app.sandbox import sandbox_problem

        if problem := sandbox_problem():
            return False, f"Fail-Closed: {problem}", []

        min_engines = max(1, int(policy.min_required_engines))
        if len(rows) < min_engines:
            return (
                False,
                f"Fail-Closed: Only {len(rows)} AV engine(s) active; minimum required is {min_engines}",
                [],
            )

        snapshots: list[dict[str, Any]] = []
        failures: list[str] = []
        healthy_count = 0

        for row in rows:
            scanner = build_scanner_instance(row)
            try:
                health = scanner.check_health()
            except Exception as exc:  # a crashing health check is an unhealthy engine, never a pass
                health = EngineHealth(healthy=False, status="error", message=f"Health check crashed: {exc}")
            row.last_health_status = health.status
            row.last_health_message = health.message
            if health.db_version:
                row.last_db_version = health.db_version
            if health.db_updated_at:
                row.last_db_updated_at = health.db_updated_at
            row.last_tested_at = datetime.now(timezone.utc)
            if health.healthy:
                healthy_count += 1

            snapshots.append(
                {
                    "id": row.id,
                    "name": row.name,
                    "engine_type": row.engine_type,
                    "required": row.required,
                    "healthy": health.healthy,
                    "status": health.status,
                    "db_version": health.db_version,
                    "message": health.message,
                }
            )

            if row.required and not health.healthy:
                if health.status == "degraded" and not policy.fail_closed_on_stale_db:
                    continue
                if health.status == "error" and not policy.fail_closed_on_av_error:
                    continue
                failures.append(f"{row.name}: {health.message}")

        session.commit()

        if failures:
            return False, "Fail-Closed Gate Blocked Transfer: " + " ; ".join(failures), snapshots
        needed = max(min_engines, int(policy.min_clean_verdicts_per_file))
        if healthy_count < needed:
            return (
                False,
                f"Fail-Closed: only {healthy_count} healthy AV engine(s); policy requires {needed}",
                snapshots,
            )
        return True, f"{healthy_count}/{len(rows)} active AV engine(s) healthy; gate passed", snapshots
    finally:
        if own:
            session.close()


def scan_file_multi_engine(file_path: Path, scanners: list[BaseScanner]) -> list[ScanResult]:
    """Scans a file in parallel across all active snapshot scanners.

    2.6: no more engines at once than the kiosk's RAM allows (2 on 4 GB, 3 on 8 GB, up to 6 above); the
    others wait for a free slot, they are never skipped."""
    from backend.app.enginepack.resources import max_parallel

    if not scanners:
        return []
    if len(scanners) == 1:
        return _mark([scanners[0].scan_with_limits(file_path)], scanners[0])

    results: list[ScanResult] = []
    with ThreadPoolExecutor(max_workers=max_parallel(len(scanners))) as pool:
        future_map = {pool.submit(s.scan_with_limits, file_path): s for s in scanners}
        for fut in as_completed(future_map):
            scanner = future_map[fut]
            try:
                results.extend(_mark([fut.result()], scanner))
            except Exception as exc:
                results.append(
                    ScanResult(
                        engine_id=scanner.engine_id,
                        engine_name=scanner.name,
                        engine_type=scanner.engine_type,
                        verdict=ScanVerdict.ERROR,
                        details=f"Unhandled scanner exception: {exc}",
                        required=scanner.required,
                    )
                )
    results.sort(key=lambda r: r.engine_id)
    return results


def scan_files_multi_engine(paths: list[Path], scanners: list[BaseScanner]) -> list[list[ScanResult]]:
    """2.11.1: many files at once. Every engine gets the whole group (``scan_many``: an Engine Pack checks them
    with one engine start), the engines run side by side within the RAM limit as in ``scan_file_multi_engine``.
    Returns, for each path in order, the results of every engine sorted by engine id."""
    from backend.app.enginepack.resources import max_parallel

    if not paths:
        return []
    if not scanners:
        return [[] for _ in paths]

    def one(scanner: BaseScanner) -> list[ScanResult]:
        try:
            got = scanner.scan_many(paths)
            if len(got) == len(paths):
                return _mark(got, scanner)
            why = "the engine returned a wrong number of results"
        except Exception as exc:
            why = f"Unhandled scanner exception: {exc}"
        return [ScanResult(engine_id=scanner.engine_id, engine_name=scanner.name, engine_type=scanner.engine_type,
                           verdict=ScanVerdict.ERROR, details=why, required=scanner.required) for _ in paths]

    per_engine: list[list[ScanResult]] = []
    if len(scanners) == 1:
        per_engine = [one(scanners[0])]
    else:
        with ThreadPoolExecutor(max_workers=max_parallel(len(scanners))) as pool:
            per_engine = list(pool.map(one, scanners))
    return [sorted((res[i] for res in per_engine), key=lambda r: r.engine_id) for i in range(len(paths))]
