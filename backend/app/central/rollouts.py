"""2.17: upgrading the kiosks and MAV servers from the console, a few at a time.

The administrator uploads one release (``kiosk-mav-X.Y.Z.tar.gz``). The console checks its signature and hands it
out in waves: first the trial devices, then, after they have worked for a while, the others in batches. A device
asks for it at its check-in, waits for a running transfer and for the allowed hours, downloads it over mutual TLS and
gives it to root's own tool, which checks the signature *again* against the keys on that device, makes a backup and
goes back by itself when the new version does not start. So a console somebody took over still cannot install
anything that was not released with the release key.

One failed device stops the rollout: nothing more is handed out until an administrator looks at it (alert
``rollout_stopped``). State: ``<data_dir>/central/release/`` (``release.tar.gz``, ``release.json``, ``rollout.json``).
"""

from __future__ import annotations

import json
import logging
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from backend.app.audit import record_audit
from backend.app.auth.security import CurrentUser
from backend.app.central import monitor
from backend.app.central.console import agent_device, central_admin
from backend.app.config import get_config_manager
from backend.app.db import CentralDevice, get_db

log = logging.getLogger("kiosk_mav.central")
router = APIRouter(prefix="/api/central/rollout", tags=["central-console"])
agent_router = APIRouter(prefix="/api/agent/v1", tags=["central-agent-api"])

MAX_RELEASE = 3 * 1024 ** 3
BUSY = ("offered", "waiting", "downloading", "installing")
INSTALL_LIMIT = timedelta(minutes=90)     # from "installing" to running the new version
PICKUP_LIMIT = timedelta(hours=48)        # a device that never gets to it (busy, or its hours never come)
READY_LIMIT = timedelta(minutes=30)       # runs the new version but is not ready for work
MIN_VERSION = (2, 17)
TOOL = Path(__file__).resolve().parents[3] / "system" / "bin" / "kiosk-mav-release"
_lock = threading.RLock()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _since(ts: str) -> timedelta:
    try:
        return _now() - datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return timedelta(0)


def version(text: Any) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", str(text or ""))[:3])


def _dir() -> Path:
    return Path(get_config_manager().config.paths.data_dir) / "central" / "release"


def release_file() -> Path:
    return _dir() / "release.tar.gz"


def _load(name: str) -> dict[str, Any]:
    try:
        doc = json.loads((_dir() / name).read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) else {}
    except (OSError, ValueError):
        return {}


def _save(name: str, doc: dict[str, Any]) -> None:
    _dir().mkdir(parents=True, exist_ok=True, mode=0o750)
    tmp = _dir() / f".{name}.{secrets.token_hex(3)}"
    tmp.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    tmp.replace(_dir() / name)


# ------------------------------------------------------------------------------------------------ the release
class ReleaseRejected(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def verify_release(path: Path, work: Path) -> str:
    """The version of a release signed by a key this console trusts (the tool root uses, without root)."""
    keys = Path(os.environ.get("KIOSK_MAV_RELEASE_KEYS", "/etc/kiosk-mav/release-keys"))
    try:
        if not keys.read_text(encoding="utf-8").strip():
            raise OSError
    except OSError:
        raise ReleaseRejected("NO_KEY_RELEASE", "this console has no release key yet; install one signed release on it by hand") from None
    p = subprocess.run([sys.executable, "-I", str(TOOL), "verify", str(path), "--extract", str(work)], capture_output=True, text=True,
                       timeout=600, check=False)
    if p.returncode != 0:
        why = (p.stderr or "").strip().splitlines()
        text = (why[-1] if why else "unreadable").replace("kiosk-mav-release: ", "")[:300]
        raise ReleaseRejected("NOT_SIGNED" if "sign" in text or "key" in text else "BAD_RELEASE", text)
    root = Path(p.stdout.strip().splitlines()[-1])
    m = re.search(r'^__version__ = "(\d+\.\d+\.\d+)"', (root / "backend/app/__init__.py").read_text(encoding="utf-8"), re.M)
    if not m:
        raise ReleaseRejected("BAD_RELEASE", "the release has no version")
    return m.group(1)


def take_release(tmp: Path, sha256: str, actor: str) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(dir=_dir(), prefix=".check-") as work:
        ver = verify_release(tmp, Path(work))
    with _lock:
        if _load("rollout.json").get("state") in ("running", "stopped"):
            raise ReleaseRejected("RUNNING", "an upgrade of the devices is going on; end it first")
        os.replace(tmp, release_file())
        doc = {"version": ver, "sha256": sha256, "size": release_file().stat().st_size, "uploaded_at": _iso(_now()), "uploaded_by": actor}
        _save("release.json", doc)
    return doc


# ------------------------------------------------------------------------------------------------ waves
def _event(ro: dict[str, Any], text: str, **kw: Any) -> None:
    ro["log"] = [*(ro.get("log") or [])[-199:], {"at": _iso(_now()), "what": text, **kw}]


def _set(ro: dict[str, Any], pk: str, state: str, **kw: Any) -> None:
    d = ro["devices"][pk]
    if d["state"] != state:
        d.update(state=state, at=_iso(_now()))
        _event(ro, state, device=int(pk), **({"error": kw["error"]} if kw.get("error") else {}))
    d.update(kw)


def _stop(db: Session, ro: dict[str, Any], pk: str) -> None:
    if ro["state"] != "running":
        return
    ro["state"] = "stopped"
    _event(ro, "stopped")
    dev = db.get(CentralDevice, int(pk))
    monitor.open_alert(db, None, "rollout_stopped", {"version": ro["version"], "device": dev.name if dev else "",
                                                     "reason": str(ro["devices"][pk].get("error") or "")[:200]})


def _fail(db: Session, ro: dict[str, Any], pk: str, error: str) -> None:
    _set(ro, pk, "failed", error=error[:300])
    _stop(db, ro, pk)


def _advance(db: Session, ro: dict[str, Any]) -> None:
    """Hands the release to the next devices when the ones before them work."""
    if ro["state"] != "running":
        return
    devs = ro["devices"]
    for pk, d in devs.items():
        limit = {"installing": INSTALL_LIMIT, "offered": PICKUP_LIMIT, "waiting": PICKUP_LIMIT, "downloading": PICKUP_LIMIT}.get(d["state"])
        if limit and _since(d["at"]) > limit:
            _fail(db, ro, pk, "TIMEOUT")
            return
    if any(d["state"] in BUSY for d in devs.values()):
        return
    pending = [pk for pk in ro["order"] if devs[pk]["state"] == "pending"]
    if not pending:
        ro["state"] = "done"
        ro["finished_at"] = _iso(_now())
        _event(ro, "done")
        monitor.resolve_console(db, {"rollout_stopped"})
        return
    finished = [d["at"] for d in devs.values() if d["state"] in ("done", "skipped")]
    if finished and _since(max(finished)) < timedelta(minutes=ro["soak_minutes"]):
        return
    rows = {str(d.id): d for d in db.query(CentralDevice).filter(CentralDevice.id.in_([int(p) for p in pending])).all()}
    for pk in list(pending):
        dev = rows.get(pk)
        if dev is None or dev.status != "active":
            _set(ro, pk, "skipped", error="REMOVED")
            pending.remove(pk)
    online = [pk for pk in pending if monitor.device_state(rows[pk]) == "online"]
    size = ro["batch"] if any(d["state"] == "done" for d in devs.values()) else ro["canary"]
    for pk in online[:size]:
        _set(ro, pk, "offered", attempt=devs[pk].get("attempt", 0) + 1, error="",
             ready_before=bool(json.loads(rows[pk].facts_json or "{}").get("ready", True)))


def checkin(db: Session, dev: CentralDevice, facts: dict[str, Any]) -> dict[str, Any] | None:
    """Called for every check-in: takes the device's report and returns the offer for it, if there is one."""
    with _lock:
        ro = _load("rollout.json")
        pk = str(dev.id)
        d = (ro.get("devices") or {}).get(pk)
        # after "cancel" a device that is already installing still finishes: its row must not say "installing" for ever
        if not d or not (ro.get("state") in ("running", "stopped") or (ro.get("state") == "cancelled" and d["state"] == "installing")):
            return None
        before = json.dumps(ro, sort_keys=True)
        raw = facts.get("upgrade")
        rep: dict[str, Any] = raw if isinstance(raw, dict) else {}
        mine = rep.get("id") == f"{ro['id']}-{d.get('attempt', 0)}"
        have = version(facts.get("version"))
        if d["state"] in (*BUSY, "pending", "failed") and have >= version(ro["version"]):
            if mine and rep.get("state") == "installing":
                pass  # root's part is still finishing
            elif facts.get("ready", True) or d.get("ready_before") is False:
                _set(ro, pk, "done", error="")
            elif d["state"] in BUSY:
                d.setdefault("up_at", _iso(_now()))
                if _since(d["up_at"]) > READY_LIMIT:
                    _fail(db, ro, pk, "NOT_READY: " + ", ".join(str(x) for x in facts.get("problems") or [])[:200])
        elif d["state"] in BUSY and mine:
            if rep.get("state") == "failed":
                _fail(db, ro, pk, str(rep.get("error") or "FAILED"))
            elif rep.get("state") in ("waiting", "downloading", "installing"):
                _set(ro, pk, str(rep["state"]), why=str(rep.get("why") or "")[:32])
        if ro["state"] == "running":
            _advance(db, ro)
        if json.dumps(ro, sort_keys=True) != before:
            _save("rollout.json", ro)
        d = ro["devices"][pk]
        if d["state"] not in ("offered", "waiting", "downloading") or (ro["state"] == "stopped" and d["state"] == "offered"):
            return None
        rel = _load("release.json")
        if rel.get("version") != ro["version"]:
            return None
        return {"id": f"{ro['id']}-{d['attempt']}", "version": ro["version"], "sha256": rel["sha256"], "size": rel["size"], "hours": ro.get("hours")}


def tick(db: Session) -> None:
    with _lock:
        ro = _load("rollout.json")
        if ro.get("state") != "running":
            return
        before = json.dumps(ro, sort_keys=True)
        _advance(db, ro)
        if json.dumps(ro, sort_keys=True) != before:
            _save("rollout.json", ro)
        monitor.commit(db)


# ------------------------------------------------------------------------------------------------ API
@agent_router.get("/release")
def agent_release(dev: CentralDevice = Depends(agent_device)):
    d = (_load("rollout.json").get("devices") or {}).get(str(dev.id)) or {}
    if d.get("state") not in BUSY or not release_file().exists():
        raise HTTPException(status_code=404, detail="no release for this device")
    return FileResponse(str(release_file()), media_type="application/octet-stream")


def _candidates(db: Session, target: str) -> list[dict[str, Any]]:
    out = []
    for dev in db.query(CentralDevice).filter(CentralDevice.status == "active").order_by(CentralDevice.name).all():
        f = json.loads(dev.facts_json or "{}")
        have = version(f.get("version"))
        why = ("current" if target and have >= version(target) else "too_old" if have < MIN_VERSION else
               "no_key" if not f.get("can_upgrade") else "")
        out.append({"id": dev.id, "name": dev.name, "role": dev.role, "group_id": dev.group_id, "version": f.get("version", ""),
                    "state": monitor.device_state(dev), "why_not": why})
    return out


def view(db: Session) -> dict[str, Any]:
    rel, ro = _load("release.json"), _load("rollout.json")
    if rel and not release_file().exists():
        rel = {}
    names = {str(d.id): d for d in db.query(CentralDevice).all()}
    if ro:
        ro = {**ro, "devices": [{"id": int(pk), "name": names[pk].name if pk in names else "?",
                                 "online": pk in names and monitor.device_state(names[pk]) == "online",
                                 "version": json.loads(names[pk].facts_json or "{}").get("version", "") if pk in names else "",
                                 **ro["devices"][pk]} for pk in ro["order"]]}
    return {"release": rel or None, "rollout": ro or None, "candidates": _candidates(db, rel.get("version", ""))}


@router.get("")
def api_rollout(_admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    return view(db)


@router.post("/release")
async def api_upload(request: Request, admin: CurrentUser = Depends(central_admin)):
    """The raw file as the body; space and size are known before anything is written."""
    import hashlib

    size = int(request.headers.get("content-length") or 0)
    if not 0 < size <= MAX_RELEASE:
        raise HTTPException(status_code=413, detail={"code": "TOO_LARGE", "message": "the file is empty or too large"})
    _dir().mkdir(parents=True, exist_ok=True, mode=0o750)
    if shutil.disk_usage(_dir()).free < size * 3 + 512 * 1024 ** 2:
        raise HTTPException(status_code=400, detail={"code": "NO_SPACE", "message": "not enough free disk space"})
    for old in _dir().glob(".upload-*"):
        if _now().timestamp() - old.stat().st_mtime > 3600:
            old.unlink(missing_ok=True)
    tmp, h, got = _dir() / f".upload-{secrets.token_hex(6)}.tar.gz", hashlib.sha256(), 0
    try:
        with tmp.open("xb") as fh:
            async for chunk in request.stream():
                got += len(chunk)
                if got > size:
                    break
                h.update(chunk)
                await run_in_threadpool(fh.write, chunk)
        if got != size:
            raise ReleaseRejected("BAD_RELEASE", "the upload was cut off")
        doc = await run_in_threadpool(take_release, tmp, h.hexdigest(), admin.username)
    except ReleaseRejected as exc:
        record_audit(action="central.release_refused", actor=admin.username, severity="WARNING", resource_type="release",
                     details={"code": exc.code, "error": str(exc)})
        raise HTTPException(status_code=400, detail={"code": exc.code, "message": str(exc)}) from exc
    finally:
        tmp.unlink(missing_ok=True)
    record_audit(action="central.release_uploaded", actor=admin.username, severity="WARNING", resource_type="release",
                 resource_id=doc["version"], details={"sha256": doc["sha256"], "size": doc["size"]})
    return doc


class StartIn(BaseModel):
    devices: list[int] = Field(..., min_length=1, max_length=5000)
    canary: list[int] = Field(default_factory=list, max_length=50)  # who goes first; empty = the first one online
    batch: int = Field(default=5, ge=1, le=100)
    soak_minutes: int = Field(default=30, ge=0, le=10080)
    hours: tuple[int, int] | None = None  # [from, to) on the device's own clock


@router.post("/start")
def api_start(payload: StartIn, admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    if payload.hours and not (0 <= payload.hours[0] <= 23 and 0 <= payload.hours[1] <= 24 and payload.hours[0] != payload.hours[1]):
        raise HTTPException(status_code=400, detail={"code": "BAD_HOURS", "message": "hours must be between 0 and 24"})
    with _lock:
        rel, ro = _load("release.json"), _load("rollout.json")
        if not rel or not release_file().exists():
            raise HTTPException(status_code=400, detail={"code": "NO_RELEASE", "message": "upload a release first"})
        if ro.get("state") in ("running", "stopped"):
            raise HTTPException(status_code=409, detail={"code": "RUNNING", "message": "an upgrade is already going on"})
        able = {c["id"]: c for c in _candidates(db, rel["version"]) if not c["why_not"]}
        wanted = [i for i in dict.fromkeys(payload.devices) if i in able]
        if not wanted:
            raise HTTPException(status_code=400, detail={"code": "NO_DEVICES", "message": "none of these devices can be upgraded from here"})
        first = [i for i in dict.fromkeys(payload.canary) if i in wanted]
        order = [*first, *[i for i in wanted if i not in first]]
        ro = {"id": secrets.token_hex(5), "version": rel["version"], "state": "running", "started_at": _iso(_now()), "started_by": admin.username,
              "canary": max(1, len(first)), "batch": payload.batch, "soak_minutes": payload.soak_minutes,
              "hours": list(payload.hours) if payload.hours else None, "order": [str(i) for i in order],
              "devices": {str(i): {"state": "pending", "at": _iso(_now()), "from": able[i]["version"], "attempt": 0, "error": ""} for i in order}, "log": []}
        _advance(db, ro)
        _save("rollout.json", ro)
        monitor.commit(db)
    record_audit(action="central.rollout_started", actor=admin.username, severity="CRITICAL", resource_type="release",
                 resource_id=rel["version"], details={"devices": len(order), "canary": [able[i]["name"] for i in first], "batch": payload.batch,
                                                      "soak_minutes": payload.soak_minutes, "hours": payload.hours})
    return view(db)


class ActionIn(BaseModel):
    action: str = Field(..., pattern="^(pause|continue|retry|skip|cancel)$")


@router.post("/action")
def api_action(payload: ActionIn, admin: CurrentUser = Depends(central_admin), db: Session = Depends(get_db)):
    """pause / continue; retry or skip the failed devices and go on; cancel (a device that is installing finishes)."""
    with _lock:
        ro = _load("rollout.json")
        if ro.get("state") not in ("running", "stopped"):
            raise HTTPException(status_code=409, detail={"code": "NOT_RUNNING", "message": "no upgrade is going on"})
        failed = [pk for pk, d in ro["devices"].items() if d["state"] == "failed"]
        if payload.action == "continue" and failed:
            raise HTTPException(status_code=409, detail={"code": "FAILED_FIRST", "message": "decide about the failed devices first"})
        if payload.action == "cancel":
            ro["state"], ro["finished_at"] = "cancelled", _iso(_now())
            for pk, d in ro["devices"].items():
                if d["state"] in ("pending", "offered", "waiting", "downloading"):
                    _set(ro, pk, "skipped", error="CANCELLED")
        elif payload.action == "pause":
            ro["state"] = "stopped"
        else:
            for pk in failed:
                _set(ro, pk, "pending" if payload.action == "retry" else "skipped")
                ro["devices"][pk].pop("up_at", None)
            ro["state"] = "running"
        _event(ro, payload.action, by=admin.username)
        if payload.action != "pause":
            monitor.resolve_console(db, {"rollout_stopped"})
        _advance(db, ro)
        _save("rollout.json", ro)
        monitor.commit(db)
    record_audit(action="central.rollout_" + payload.action, actor=admin.username, severity="WARNING", resource_type="release",
                 resource_id=ro["version"], details={"failed": len(failed)})
    return view(db)
