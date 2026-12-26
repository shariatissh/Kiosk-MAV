"""Kiosk-MAV FastAPI application entrypoint (v2).

* lifespan: config load -> DB migration -> crash recovery of interrupted transfers -> janitor thread;
* security headers on every response (strict CSP: no inline script, no third-party origins);
* ``/api/health`` – unauthenticated liveness/readiness (no internals), ``/api/admin/health`` – full detail;
* ``/metrics`` – Prometheus text format, only from loopback or ``admin_allowed_networks``;
* structured JSON logging to stdout/journald (``KIOSK_MAV_LOG_FORMAT=text`` for humans).
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import sys
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles

from backend.app import __version__
from backend.app.admin_router import router as admin_router
from backend.app.filetest import router as filetest_router
from backend.app.auth.router import router as auth_router
from backend.app.auth.security import CurrentUser, client_ip, ip_in_networks, is_local_kiosk_client, require_admin
from backend.app.config import get_config_manager, is_dev_mode
from backend.app.db import ScannerEngine, TransferSession, get_session_factory, init_db
from backend.app.period_report import router as reports_router
from backend.app.pipeline.router import router as transfers_router
from backend.app.scanners.router import router as scanners_router
from backend.app.storage.router import router as storage_router
from backend.app.storage.secure_router import router as secure_storage_router
from backend.app.branding import router as branding_router
from backend.app.central.agent import router as agent_admin_router
from backend.app.central.console import agent_router as central_agent_router
from backend.app.central.console import router as central_router
from backend.app.central.rollouts import agent_router as rollout_agent_router
from backend.app.central.rollouts import router as rollout_router
from backend.app.mav import router as mav_router
from backend.app.request_guard import RequestGuard
from backend.app.setup import router as setup_router
from backend.app.support import router as support_router
from backend.app.backups import router as backups_router
from backend.app.system_router import router as system_router
from backend.app.usb.router import router as usb_router

FRONTEND_DIR = Path(__file__).resolve().parents[2] / "frontend"
# The administrators' part of the in-app guide. Deliberately outside FRONTEND_DIR so /static never serves it:
# only GET /api/guide/admin.js does, behind require_admin (a user must not learn which setting to change).
ADMIN_GUIDE = Path(__file__).resolve().parent / "admin_guide.js"
# 2.6: screenshots in the guide. Users' pictures are public (frontend/guide-img, /static/guide-img/); pictures of
# admin screens live here and are served only by GET /api/guide/img/<name>, behind require_admin, for the same
# reason as admin_guide.js. Names: admin-<page>-<fa|en>.webp (docs/GUIDE.md).
ADMIN_GUIDE_IMG = Path(__file__).resolve().parent / "guide_img"
_ADMIN_IMG_NAME = re.compile(r"^admin-[a-z0-9-]{1,60}-(fa|en)\.webp$")
_STARTED = time.time()

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
    "font-src 'self'; connect-src 'self' ws: wss:; object-src 'none'; base-uri 'none'; "
    "form-action 'self'; frame-ancestors 'none'"
)
SECURITY_HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), usb=(), serial=(), hid=(), bluetooth=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


class _JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        doc: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "level": record.levelname, "logger": record.name, "msg": record.getMessage(),
        }
        if record.exc_info:
            doc["exc"] = self.formatException(record.exc_info)
        return json.dumps(doc, ensure_ascii=False)


def configure_logging() -> None:
    root = logging.getLogger()
    if any(getattr(h, "_kiosk_mav", False) for h in root.handlers):
        return
    handler = logging.StreamHandler(sys.stdout)
    handler._kiosk_mav = True  # type: ignore[attr-defined]
    if os.environ.get("KIOSK_MAV_LOG_FORMAT", "json") == "text":
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    else:
        handler.setFormatter(_JsonFormatter())
    root.addHandler(handler)
    root.setLevel(os.environ.get("KIOSK_MAV_LOG_LEVEL", "INFO").upper())


@asynccontextmanager
async def lifespan(_app: FastAPI):
    from backend.app.pipeline.worker import janitor, recover_interrupted_sessions, shutdown_pool

    configure_logging()
    log = logging.getLogger("kiosk_mav")
    get_config_manager().load()
    init_db()
    from backend.app.sandbox import decide_default

    decide_default()
    recovered = recover_interrupted_sessions()
    from backend.app.filetest import cleanup_leftovers

    if cleanup_leftovers():  # 2.13: a file test cut off by a restart leaves nothing behind
        log.warning("removed the files of a file test interrupted by the restart")
    if recovered:
        log.warning("recovered %d interrupted transfer(s): %s", len(recovered), ", ".join(recovered))
    if get_config_manager().config.deployment.role == "kiosk":  # 2.17: approved software the restart held up
        from backend.app.db import get_session_factory
        from backend.app.software_release import resume

        with get_session_factory()() as db:
            resume(db)
    from backend.app.backups import backup_loop

    if os.environ.get("KIOSK_MAV_DISABLE_JANITOR") != "1":
        janitor.start()
        backup_loop.start()
    from backend.app.fleet import fleet_agent

    if get_config_manager().config.fleet.enabled and os.environ.get("KIOSK_MAV_DISABLE_FLEET") != "1":
        fleet_agent.start()
    from backend.app.scanners.updates import av_update_scheduler

    if os.environ.get("KIOSK_MAV_DISABLE_AV_SCHEDULER") != "1":
        av_update_scheduler.start()
    # 2.5: the central console watches its devices; a managed kiosk / MAV server checks in with its console
    from backend.app.central.agent import agent_loop
    from backend.app.central.monitor import monitor

    cfg = get_config_manager().config
    if cfg.deployment.role == "central" and os.environ.get("KIOSK_MAV_DISABLE_CENTRAL_MONITOR") != "1":
        monitor.start()
    if cfg.agent.enrolled:
        agent_loop.start()
    if cfg.deployment.role == "mav":
        from backend.app.mav import recover_interrupted

        n = recover_interrupted()
        if n:
            log.warning("%d web MAV scan(s) were interrupted by the restart", n)
    log.info("Kiosk-MAV %s (%s) started%s", __version__, cfg.deployment.role, " (DEV MODE)" if is_dev_mode() else "")
    try:
        yield
    finally:
        janitor.stop()
        backup_loop.stop()
        fleet_agent.stop()
        agent_loop.stop()
        monitor.stop()
        av_update_scheduler.stop()
        shutdown_pool(wait=False)


def _disk(path: str) -> dict[str, Any]:
    try:
        u = shutil.disk_usage(path)
        return {"path": path, "free_bytes": u.free, "used_percent": round(u.used * 100 / u.total, 1)}
    except OSError as exc:
        return {"path": path, "error": exc.__class__.__name__}


def collect_health() -> dict[str, Any]:
    """Detailed readiness, built from cached state only (never runs a scan or a network probe)."""
    from backend.app.audit import siem
    from backend.app.pipeline.worker import _WorkerPool, janitor
    from backend.app.privileged import HELPER_SOCKET
    from backend.app.sandbox import sandbox_problem, sandbox_status
    from backend.app.scanners.validator import deep_validation_available

    cm = get_config_manager()
    cfg = cm.config
    checks: dict[str, Any] = {}
    problems: list[str] = []

    db = get_session_factory()()
    try:
        engines = db.query(ScannerEngine).filter(ScannerEngine.enabled.is_(True)).all()
        healthy = [e.name for e in engines if e.last_health_status == "healthy"]
        active = db.query(TransferSession).filter(TransferSession.status.in_(["queued", "running"])).count()
        checks["database"] = {"ok": True}
    except Exception as exc:
        engines, healthy, active = [], [], 0
        checks["database"] = {"ok": False, "error": exc.__class__.__name__}
        problems.append("database")
    finally:
        db.close()

    role = cfg.deployment.role  # 2.5: a central console scans nothing; a web MAV server has no USB port in use
    need = max(cfg.policy.min_required_engines, cfg.policy.min_clean_verdicts_per_file)
    if role == "central":
        checks["engines"] = {"ok": True, "enabled": len(engines), "healthy": healthy, "required": 0}
    else:
        checks["engines"] = {"ok": len(healthy) >= need, "enabled": len(engines), "healthy": healthy, "required": need}
        if len(healthy) < need:
            problems.append("engines")

    scratch = _disk(cfg.paths.scratch_dir)
    scratch_ok = "error" not in scratch and scratch["used_percent"] < cfg.policy.scratch_max_usage_percent
    checks["scratch_disk"] = {"ok": scratch_ok, **scratch}
    if not scratch_ok:
        problems.append("scratch_disk")

    deep = deep_validation_available()[0]  # (available, why not)
    checks["deep_validation"] = {"ok": deep or not (cfg.policy.require_deep_validation and cfg.policy.verify_ffprobe_media) or role == "central",
                                 "available": deep}
    if not checks["deep_validation"]["ok"]:
        problems.append("deep_validation")

    sb = sandbox_status()
    checks["sandbox"] = {"ok": bool(sb.get("available")) or is_dev_mode() or role == "central", "detail": sb.get("detail")}
    checks["privileged_helper"] = {"ok": os.path.exists(HELPER_SOCKET) or is_dev_mode(), "socket": HELPER_SOCKET}
    checks["secrets_encryption"] = {"ok": bool(cm.secrets_encrypted) or is_dev_mode()}
    checks["siem"] = {"enabled": cfg.siem.enabled, "sent": siem.sent, "dropped": siem.dropped, "failures": siem.failures}
    checks["workers"] = {"active_transfers": active, "running_in_pool": _WorkerPool.active_count(),
                         "max_concurrent": cfg.policy.max_concurrent_workers}
    checks["janitor"] = {"last_run": janitor.last_run.isoformat() if janitor.last_run else None,
                         "last_report": janitor.last_report}
    from backend.app.hostsec import kernel_usb_cve_status

    checks["kernel_usb_cves"] = kernel_usb_cve_status()
    if role != "kiosk":  # plug-time USB attacks need a USB port that takes drives: only a kiosk has one
        checks["kernel_usb_cves"] = {**checks["kernel_usb_cves"], "ok": True, "not_applicable": True}
    if not checks["kernel_usb_cves"]["ok"]:
        problems.append("kernel_usb_cves")
    # 2.5.3: host hardening baseline (hardening.py); a failed critical baseline check is a problem (not a blocker)
    try:
        from backend.app import hardening

        hres = hardening.cached_checks()
        hsum = hardening.summary(hres)
        checks["hardening"] = {"ok": hsum["critical"] == 0, **hsum,
                               "failed_ids": [r["id"] for r in hres if r["state"] == "fail"]}
        if not checks["hardening"]["ok"]:
            problems.append("hardening")
    except Exception:
        logging.getLogger("kiosk_mav").exception("hardening checks failed")
    for name in ("sandbox", "privileged_helper"):
        if not checks[name]["ok"]:
            problems.append(name)

    return {
        "status": "ok" if not problems else "degraded",
        "ready": not any(p in problems for p in ("database", "engines", "scratch_disk", "deep_validation"))
        and not (role != "central" and sandbox_problem()),
        "problems": problems,
        "version": __version__,
        "role": role,
        "uptime_seconds": int(time.time() - _STARTED),
        "dev_mode": is_dev_mode(),
        "checks": checks,
    }


def _metrics_text(h: dict[str, Any]) -> str:
    c = h["checks"]
    lines = [
        "# HELP kiosk_mav_up 1 if the service answers.", "# TYPE kiosk_mav_up gauge", "kiosk_mav_up 1",
        "# TYPE kiosk_mav_ready gauge", f"kiosk_mav_ready {1 if h['ready'] else 0}",
        "# TYPE kiosk_mav_engines_healthy gauge", f"kiosk_mav_engines_healthy {len(c['engines']['healthy'])}",
        "# TYPE kiosk_mav_engines_required gauge", f"kiosk_mav_engines_required {c['engines']['required']}",
        "# TYPE kiosk_mav_active_transfers gauge", f"kiosk_mav_active_transfers {c['workers']['active_transfers']}",
        "# TYPE kiosk_mav_scratch_used_percent gauge",
        f"kiosk_mav_scratch_used_percent {c['scratch_disk'].get('used_percent', -1)}",
        "# TYPE kiosk_mav_siem_sent_total counter", f"kiosk_mav_siem_sent_total {c['siem']['sent']}",
        "# TYPE kiosk_mav_siem_dropped_total counter", f"kiosk_mav_siem_dropped_total {c['siem']['dropped']}",
        "# TYPE kiosk_mav_uptime_seconds gauge", f"kiosk_mav_uptime_seconds {h['uptime_seconds']}",
    ]
    for name, chk in c.items():
        if isinstance(chk, dict) and "ok" in chk:
            lines.append(f'kiosk_mav_check_ok{{check="{name}"}} {1 if chk["ok"] else 0}')
    lines.append(f'kiosk_mav_build_info{{version="{__version__}"}} 1')
    return "\n".join(lines) + "\n"


def create_app() -> FastAPI:
    app = FastAPI(
        title="Kiosk-MAV — Enterprise Multi-AV Media Sanitization Kiosk",
        version=__version__,
        lifespan=lifespan,
        docs_url="/api/docs" if is_dev_mode() else None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if is_dev_mode() else None,
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    app.add_middleware(RequestGuard)  # 2.17: outermost: before any body is read

    app.include_router(auth_router)
    app.include_router(setup_router)
    app.include_router(scanners_router)
    app.include_router(storage_router)
    app.include_router(secure_storage_router)
    app.include_router(support_router)
    app.include_router(system_router)
    app.include_router(backups_router)
    app.include_router(branding_router)
    app.include_router(usb_router)
    app.include_router(transfers_router)
    app.include_router(admin_router)
    app.include_router(reports_router)  # 2.17: the report of a month
    app.include_router(filetest_router)  # 2.13: File protection › File test
    app.include_router(central_router)
    app.include_router(central_agent_router)
    app.include_router(rollout_router)  # 2.17: upgrades of the devices
    app.include_router(rollout_agent_router)
    app.include_router(agent_admin_router)
    app.include_router(mav_router)

    @app.get("/api/health")
    def health(request: Request):
        h = collect_health()
        body: dict[str, Any] = {"status": h["status"], "ready": h["ready"]}
        if is_local_kiosk_client(request):  # 2.2: product name and version only for the appliance itself
            body.update(service="kiosk-mav", version=__version__)
        return JSONResponse(body, status_code=200 if h["checks"]["database"]["ok"] else 503)

    @app.get("/api/admin/health")
    def admin_health(_admin: CurrentUser = Depends(require_admin)):
        return collect_health()

    @app.get("/api/admin/hardening")
    def admin_hardening(_admin: CurrentUser = Depends(require_admin)):
        """2.5.3: this device's hardening baseline (the same checks the central console shows), fresh."""
        from backend.app import hardening

        res = hardening.run_checks()
        return {"checks": res, "summary": hardening.summary(res)}

    @app.get("/api/guide/admin.js")
    def admin_guide(_admin: CurrentUser = Depends(require_admin)):
        # no-store/private: a shared kiosk's browser must not keep it for the next (non-admin) user
        return Response(ADMIN_GUIDE.read_bytes(), media_type="text/javascript; charset=utf-8",
                        headers={"Cache-Control": "no-store, private", "Vary": "Cookie"})

    @app.get("/api/guide/img/{name}")
    def admin_guide_img(name: str, _admin: CurrentUser = Depends(require_admin)):
        f = ADMIN_GUIDE_IMG / name
        if not _ADMIN_IMG_NAME.match(name) or not f.is_file():
            raise HTTPException(status_code=404, detail="Not found")
        return Response(f.read_bytes(), media_type="image/webp", headers={"Cache-Control": "no-store, private", "Vary": "Cookie"})

    @app.get("/metrics")
    def metrics(request: Request):
        nets = get_config_manager().config.auth.admin_allowed_networks
        if not (is_local_kiosk_client(request) or ip_in_networks(client_ip(request), nets)):
            raise HTTPException(status_code=403, detail="Forbidden")
        return PlainTextResponse(_metrics_text(collect_health()), media_type="text/plain; version=0.0.4")

    if FRONTEND_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")

        @app.get("/")
        def index():
            # 2.2: the browser title shows the organisation's public name from the first paint
            from html import escape

            from backend.app.branding import public_brand

            page = (FRONTEND_DIR / "index.html").read_text(encoding="utf-8")
            page = page.replace("<title>Kiosk-MAV</title>", f"<title>{escape(public_brand()['name'])}</title>", 1)
            return Response(page, media_type="text/html; charset=utf-8", headers={"Cache-Control": "no-cache"})

    return app


app = create_app()
