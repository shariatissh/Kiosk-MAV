"""2.17: backups of this installation from the admin panel: on a schedule, on demand, to a destination, and back.

Root makes and keeps the backups (``system/bin/kiosk-mav-backup`` through the helper daemon): they open every stored
password, so the web service sees only their names. What it can hand out, to a browser or to a storage destination, is
a copy encrypted with the passphrase the administrator chose; root encrypts it.

Restoring asks for the administrator's password again, works on root's own copy, and is undone by root when the
service does not start afterwards. Files only root decides about (trusted keys, ``allow-*`` switches) are never taken
from a backup restored here.
"""

from __future__ import annotations

import json
import logging
import re
import secrets
import shutil
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from backend.app.audit import record_audit
from backend.app.auth.security import CurrentUser, client_ip, require_admin
from backend.app.config import BackupConfig, get_config_manager
from backend.app.db import StorageDestination, TransferSession, get_db, get_session_factory

log = logging.getLogger("kiosk_mav.backup")
router = APIRouter(prefix="/api/admin/backups", tags=["backups"])

PASSPHRASE = "backup_passphrase"
OPS_DIR = Path("/var/lib/kiosk-mav-ops")
MAX_UPLOAD = 4 * 1024 ** 3
NAME = re.compile(r"^kmav-[A-Za-z0-9-]{1,40}-\d{8}-\d{6}\.tar\.gz$")
_running = threading.Lock()


class BackupError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code, self.message = code, message


def _data(name: str) -> Path:
    return Path(get_config_manager().config.paths.data_dir) / name


def _state_file() -> Path:
    return _data("backup_state.json")


def load_state() -> dict[str, Any]:
    try:
        doc = json.loads(_state_file().read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_state(**kw: Any) -> None:
    p = _state_file()
    doc = {**load_state(), **kw}
    tmp = p.with_name(f".{p.name}.{secrets.token_hex(3)}")
    tmp.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    tmp.replace(p)


def _call(op: str, args: list[str] | None = None, timeout: float = 60, stdin: str | None = None) -> str:
    from backend.app import privileged

    try:
        res = privileged.run_privileged(op, args or [], timeout=timeout, stdin=stdin)
    except privileged.HelperUnavailable as exc:
        raise BackupError("NO_HELPER", "the system helper (kiosk-mav-helperd) does not answer") from exc
    if not res.ok:
        text = (res.stderr or res.stdout or "").strip().splitlines()
        msg = (text[-1] if text else "failed").replace("kiosk-mav-backup: ", "")[:300]
        code, _, rest = msg.partition(": ")
        raise BackupError(code if re.fullmatch(r"[A-Z_]{3,30}", code) else "FAILED", rest if re.fullmatch(r"[A-Z_]{3,30}", code) else msg)
    return res.stdout


def status() -> dict[str, Any]:
    out: dict[str, Any] = {"backups": [], "restore": {}, "helper": True}
    try:
        out.update(json.loads(_call("backup.status") or "{}"))
    except (BackupError, ValueError):
        out["helper"] = False
    return out


# ------------------------------------------------------------------------------------------------ making one
def _copy_to_destination(name: str, dest_id: int) -> None:
    """An encrypted copy in ``kiosk-mav-backups/<this computer>/<backup>/`` on a storage destination."""
    import socket

    from backend.app.storage.base import compute_sha256, sanitize_segment
    from backend.app.storage.factory import build_driver_from_row

    pw = get_config_manager().get_secret(PASSPHRASE)
    if not pw:
        raise BackupError("NO_PASSPHRASE", "no passphrase is set for copies")
    with get_session_factory()() as db:
        row = db.get(StorageDestination, dest_id)
        if row is None:
            raise BackupError("DEST_GONE", "the destination for copies no longer exists")
        driver = build_driver_from_row(row)
    src = Path(_call("backup.export", [name], timeout=1800, stdin=pw).strip())
    sid = "bk" + secrets.token_hex(5)
    try:
        driver.begin_session(sid, f"kiosk-mav-backups/{sanitize_segment(socket.gethostname(), 'device')}/{name.removesuffix('.tar.gz')}")
        try:
            driver.upload_file(src, src.name, compute_sha256(src))
            driver.commit_session(None)
        except BaseException:
            driver.abort_session()
            raise
    finally:
        driver.close()


def run_backup(actor: str) -> dict[str, Any]:
    """Makes a backup and, when set, its copy. The result (or the reason it failed) is kept for the panel."""
    if not _running.acquire(blocking=False):
        raise BackupError("BUSY", "a backup is already being made")
    cfg = get_config_manager().config.backup
    now = datetime.now().astimezone().isoformat(timespec="seconds")
    try:
        res = json.loads(_call("backup.create", [str(cfg.keep)], timeout=1800))
        doc: dict[str, Any] = {"ok": True, "at": now, "name": res["name"], "size": res["size"], "copy": "", "error": "", "code": ""}
        if cfg.destination_id:
            try:
                _copy_to_destination(res["name"], cfg.destination_id)
                doc["copy"] = "ok"
            except Exception as exc:  # the local backup exists; the copy's problem is reported on its own
                log.warning("backup copy failed: %s", exc)
                doc.update(ok=False, copy="failed", code=getattr(exc, "code", "COPY_FAILED"), error=str(exc)[:300])
    except BackupError as exc:
        doc = {"ok": False, "at": now, "name": "", "size": 0, "copy": "", "error": exc.message, "code": exc.code}
    finally:
        _running.release()
    _save_state(last=doc)
    record_audit(action="admin.backup_made" if doc["name"] else "admin.backup_failed", actor=actor,
                 severity="INFO" if doc["ok"] else "ERROR", resource_type="backup", resource_id=doc["name"],
                 details={k: doc[k] for k in ("size", "copy", "code", "error")})
    _alert(doc)
    return doc


def _alert(doc: dict[str, Any]) -> None:
    if get_config_manager().config.deployment.role != "central":
        return
    from backend.app.central import monitor

    with get_session_factory()() as db:
        if doc["ok"]:
            monitor.resolve_console(db, {"backup_failed"})
        else:
            monitor.open_alert(db, None, "backup_failed", {"reason": doc["code"] or doc["error"][:100]})
        monitor.commit(db)


def due(cfg: BackupConfig, last_run: str, now: datetime) -> bool:
    """The latest planned time has passed and nothing ran since. A computer that was off at that hour catches up."""
    if not cfg.enabled:
        return False
    slot = now.replace(hour=cfg.hour, minute=cfg.minute, second=0, microsecond=0)
    if cfg.every == "week":
        slot -= timedelta(days=(slot.weekday() - cfg.weekday) % 7)
    if slot > now:
        slot -= timedelta(days=7 if cfg.every == "week" else 1)
    try:
        return datetime.fromisoformat(last_run) < slot
    except (TypeError, ValueError):
        return True


class BackupLoop:
    def __init__(self) -> None:
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="backups", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        self._stop.wait(20)
        while not self._stop.is_set():
            try:
                note_finished()
                self.run_once()
            except Exception:
                log.exception("backup check failed")
            self._stop.wait(60)

    def run_once(self, now: datetime | None = None) -> bool:
        now = now or datetime.now().astimezone()
        st = load_state()
        if "last_run" not in st:  # first start with this version: from the next planned time on, not at once
            _save_state(last_run=now.isoformat())
            return False
        if not due(get_config_manager().config.backup, st["last_run"], now):
            return False
        with get_session_factory()() as db:
            if db.query(TransferSession).filter(TransferSession.status.in_(["queued", "running"])).count():
                return False  # not while a transfer writes; the next minute asks again
        _save_state(last_run=now.isoformat())
        run_backup("schedule")
        try:  # a certificate this computer signed itself is renewed in time
            if _call("tls.refresh", timeout=120).strip() == "renewed":
                record_audit(action="system.certificate_renewed", actor="schedule", resource_type="tls", details={"self_signed": True})
        except BackupError:
            pass
        return True


backup_loop = BackupLoop()


def ops_state(name: str) -> dict[str, Any]:
    """What root left about the last restore or upgrade."""
    try:
        doc = json.loads((OPS_DIR / f"{name}.json").read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) else {}
    except (OSError, ValueError):
        return {}


def note_finished() -> None:
    """A restore or an upgrade from the console ends while this service is stopped: its result goes into the event log
    once, at the next start."""
    seen = load_state().get("noted") or {}
    for kind in ("restore", "upgrade"):
        doc = ops_state(kind)
        if doc.get("state") not in ("done", "failed") or not doc.get("id") or seen.get(kind) == doc["id"]:
            continue
        seen[kind] = doc["id"]
        _save_state(noted=seen)
        ok = doc["state"] == "done"
        record_audit(action=f"system.{kind}_{'done' if ok else 'failed'}", actor="root", severity="WARNING" if ok else "ERROR",
                     resource_type="system", resource_id=str(doc.get("version") or doc.get("source") or ""),
                     details={k: doc[k] for k in ("step", "message", "source", "version", "before") if doc.get(k)})


# ------------------------------------------------------------------------------------------------ API
def _http(exc: BackupError) -> HTTPException:
    status_code = {"NO_HELPER": 424, "BUSY": 409}.get(exc.code, 400)
    return HTTPException(status_code=status_code, detail={"code": exc.code, "message": exc.message})


class BackupSettings(BaseModel):
    enabled: bool | None = None
    every: Literal["day", "week"] | None = None
    weekday: int | None = Field(default=None, ge=0, le=6)
    hour: int | None = Field(default=None, ge=0, le=23)
    minute: int | None = Field(default=None, ge=0, le=59)
    keep: int | None = Field(default=None, ge=1, le=100)
    destination_id: int | None = Field(default=None, ge=0)
    passphrase: str | None = Field(default=None, max_length=200)  # "" removes it


class PassphraseIn(BaseModel):
    passphrase: str = Field(..., min_length=8, max_length=200)


def _plain(pw: str) -> str:
    if len(pw) < 8 or any(ord(c) < 32 for c in pw):
        raise HTTPException(status_code=400, detail={"code": "WEAK_PASSPHRASE", "message": "at least 8 characters"})
    return pw


@router.get("")
def api_backups(_admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    cm = get_config_manager()
    st = load_state()
    return {**status(), "settings": cm.config.backup.model_dump(), "has_passphrase": bool(cm.get_secret(PASSPHRASE)),
            "last": st.get("last"), "running": _running.locked(),
            "destinations": [{"id": d.id, "name": d.name, "driver": d.driver} for d in
                             db.query(StorageDestination).filter(StorageDestination.driver != "secure_storage").order_by(StorageDestination.name).all()]}


@router.put("/settings")
def api_settings(payload: BackupSettings, admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    cm = get_config_manager()
    vals = payload.model_dump(exclude_none=True, exclude={"passphrase"})
    if vals.get("destination_id") and db.get(StorageDestination, vals["destination_id"]) is None:
        raise HTTPException(status_code=400, detail={"code": "DEST_GONE", "message": "no such destination"})
    will_have = bool(cm.get_secret(PASSPHRASE)) if payload.passphrase is None else bool(payload.passphrase)
    if vals.get("destination_id", cm.config.backup.destination_id) and not will_have:
        raise HTTPException(status_code=400, detail={"code": "NO_PASSPHRASE", "message": "copies need a passphrase"})
    if payload.passphrase:
        cm.set_secret(PASSPHRASE, _plain(payload.passphrase))
    elif payload.passphrase == "":
        cm.delete_secret(PASSPHRASE)
    before = cm.config.backup.model_dump()
    cm.update_section("backup", vals)
    from backend.app.audit import changed_values

    record_audit(action="admin.backup_settings_updated", actor=admin.username, resource_type="config", resource_id="backup",
                 details={"changes": changed_values(before, cm.config.backup.model_dump()),
                          "passphrase": None if payload.passphrase is None else "set" if payload.passphrase else "removed"})
    return {"ok": True, "settings": cm.config.backup.model_dump(), "has_passphrase": bool(cm.get_secret(PASSPHRASE))}


@router.post("")
def api_backup_now(admin: CurrentUser = Depends(require_admin)):
    try:
        return run_backup(admin.username)
    except BackupError as exc:
        raise _http(exc) from exc


@router.delete("/{name}")
def api_delete(name: str, admin: CurrentUser = Depends(require_admin)):
    if not NAME.match(name):
        raise HTTPException(status_code=404, detail="no such backup")
    try:
        _call("backup.delete", [name])
    except BackupError as exc:
        raise _http(exc) from exc
    record_audit(action="admin.backup_deleted", actor=admin.username, severity="WARNING", resource_type="backup", resource_id=name, details={})
    return {"ok": True}


@router.post("/{name}/download")
def api_download(name: str, payload: PassphraseIn, admin: CurrentUser = Depends(require_admin)):
    """An encrypted copy. POST, so that the passphrase is in no address, history or log."""
    if not NAME.match(name):
        raise HTTPException(status_code=404, detail="no such backup")
    try:
        path = Path(_call("backup.export", [name], timeout=1800, stdin=_plain(payload.passphrase)).strip())
    except BackupError as exc:
        raise _http(exc) from exc
    record_audit(action="admin.backup_downloaded", actor=admin.username, severity="WARNING", resource_type="backup",
                 resource_id=name, details={"size": path.stat().st_size})
    return FileResponse(path, media_type="application/octet-stream", filename=path.name, headers={"Cache-Control": "no-store"})


class RestoreIn(BaseModel):
    source: str = Field(..., max_length=200)  # a backup of this computer, or the id of an uploaded file
    passphrase: str = Field(default="", max_length=200)
    password: str = Field(..., min_length=1, max_length=256)
    otp: str | None = Field(default=None, max_length=20)


def _in_dir() -> Path:
    d = _data("restore-in")
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    for p in d.iterdir():
        if time.time() - p.stat().st_mtime > 3600:
            p.unlink(missing_ok=True)
    return d


@router.post("/upload")
async def api_upload(request: Request, admin: CurrentUser = Depends(require_admin)):
    """The raw file as the body (no form: nothing is written before the size and the free space are known)."""
    d = await run_in_threadpool(_in_dir)
    size = int(request.headers.get("content-length") or 0)
    if not 0 < size <= MAX_UPLOAD:
        raise HTTPException(status_code=413, detail={"code": "TOO_LARGE", "message": "the file is empty or too large"})
    if shutil.disk_usage(d).free < size * 4 + 512 * 1024 ** 2:
        raise HTTPException(status_code=400, detail={"code": "NO_SPACE", "message": "not enough free disk space"})
    fid = secrets.token_hex(12)
    path = d / f"{fid}.kmavbak"
    got = 0
    try:
        with path.open("xb") as fh:
            async for chunk in request.stream():
                got += len(chunk)
                if got > size:
                    raise HTTPException(status_code=413, detail={"code": "TOO_LARGE", "message": "the file is too large"})
                await run_in_threadpool(fh.write, chunk)
        if got != size:
            raise HTTPException(status_code=400, detail={"code": "BAD_FILE", "message": "the upload was cut off"})
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    with path.open("rb") as fh:
        head = fh.read(8)
    if head != b"KMAVBAK1" and head[:2] != b"\x1f\x8b":
        path.unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail={"code": "BAD_FILE", "message": "this is not a Kiosk-MAV backup"})
    record_audit(action="admin.backup_uploaded", actor=admin.username, resource_type="backup", details={"size": got})
    return {"id": fid, "encrypted": head == b"KMAVBAK1", "size": got}


@router.post("/restore")
def api_restore(payload: RestoreIn, request: Request, admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    from backend.app.system_router import Reauth, _active_transfers, _reauth

    ip = client_ip(request)
    _reauth(db, admin, Reauth(password=payload.password, otp=payload.otp), ip)
    if n := _active_transfers(db):
        raise HTTPException(status_code=409, detail={"code": "TRANSFERS_RUNNING", "active": n, "message": f"{n} transfer(s) are running"})
    if NAME.match(payload.source):
        source = payload.source
    elif re.fullmatch(r"[0-9a-f]{24}", payload.source) and (up := _in_dir() / f"{payload.source}.kmavbak").is_file():
        source = str(up)
    else:
        raise HTTPException(status_code=404, detail="no such backup")
    record_audit(action="admin.backup_restore_started", actor=admin.username, severity="CRITICAL", source_ip=ip,
                 resource_type="backup", resource_id=Path(source).name, details={"uploaded": source.startswith("/")})
    try:
        _call("backup.restore", [source], timeout=1800, stdin=payload.passphrase or "-")
    except BackupError as exc:
        record_audit(action="admin.backup_restore_refused", actor=admin.username, severity="WARNING", source_ip=ip,
                     resource_type="backup", resource_id=Path(source).name, details={"code": exc.code, "error": exc.message})
        raise _http(exc) from exc
    return {"ok": True, "started": True}

