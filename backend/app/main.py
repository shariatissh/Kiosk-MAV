"""Kiosk-MAV FastAPI Application Entrypoint."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from backend.app import __version__
from backend.app.admin_router import router as admin_router
from backend.app.auth.router import router as auth_router
from backend.app.config import get_config_manager
from backend.app.db import init_db
from backend.app.pipeline.router import router as transfers_router
from backend.app.scanners.router import router as scanners_router
from backend.app.storage.router import router as storage_router
from backend.app.usb.router import router as usb_router

FRONTEND_DIR = Path(__file__).resolve().parents[2] / "frontend"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    get_config_manager().load()
    init_db()
    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title="Kiosk-MAV — Enterprise Multi-AV Media Sanitization Kiosk",
        version=__version__,
        lifespan=lifespan,
    )

    app.include_router(auth_router)
    app.include_router(scanners_router)
    app.include_router(storage_router)
    app.include_router(usb_router)
    app.include_router(transfers_router)
    app.include_router(admin_router)

    @app.get("/api/health")
    def health():
        return JSONResponse({"status": "ok", "service": "kiosk-mav", "version": __version__})

    if FRONTEND_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")

        @app.get("/")
        def index():
            return FileResponse(str(FRONTEND_DIR / "index.html"))

    return app


app = create_app()
