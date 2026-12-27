"""2.17: the device's side of an upgrade from the console (rollouts.py).

The web service only downloads the release and asks root's helper to install it. What may be installed is decided there
(system/bin/kiosk-mav-release: signed by a key of this device, newer than the running version); this module decides
*when*: never during a transfer, a scan or a file test, and only in the hours the console gave.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any

log = logging.getLogger("kiosk_mav.agent")
_work = threading.Lock()
_VERSION = re.compile(r"^\d+\.\d+\.\d+$")
INSTALL_LIMIT = 2 * 3600


def _dir() -> Path:
    from backend.app.config import get_config_manager

    return Path(get_config_manager().config.paths.data_dir) / "upgrade-in"


def _state(**kw: Any) -> dict[str, Any]:
    from backend.app.central import agent as ag

    s = ag.load_state()
    doc = dict(s.get("upgrade") or {})
    if kw:
        doc.update(kw, at=int(time.time()))
        s["upgrade"] = doc
        ag.save_state(s)
    return doc


def in_progress() -> bool:
    """Between "root was asked" and the result: no new transfer starts, because the service is about to restart."""
    doc = _state()
    return doc.get("state") == "installing" and time.time() - int(doc.get("at") or 0) < INSTALL_LIMIT


def facts() -> dict[str, Any]:
    """What the console is told: how the last offered upgrade stands."""
    from backend.app.backups import ops_state

    doc = _state()
    if doc.get("state") == "installing":
        ops = ops_state("upgrade")
        if ops.get("id") and ops["id"] == doc.get("ops") and ops.get("state") in ("done", "failed"):
            doc = _state(state=ops["state"], error=str(ops.get("message") or "")[:300])
        elif time.time() - int(doc.get("at") or 0) > INSTALL_LIMIT:
            doc = _state(state="failed", error="TIMEOUT")
    return {k: doc.get(k, "") for k in ("id", "state", "why", "version", "error")} if doc else {}


def able() -> bool:
    """This device can take a release from the console: it has a release key and root's helper."""
    from backend.app import privileged

    try:
        keys = Path(os.environ.get("KIOSK_MAV_RELEASE_KEYS", "/etc/kiosk-mav/release-keys")).read_text(encoding="utf-8")
    except OSError:
        return False
    return bool(keys.strip()) and privileged.helper_daemon_available()


def _busy() -> bool:
    from backend.app import filetest
    from backend.app.db import MavScan, TransferSession, get_session_factory
    from backend.app.pipeline.engine import ACTIVE_STATUSES

    with get_session_factory()() as db:
        if db.query(TransferSession.id).filter(TransferSession.status.in_(list(ACTIVE_STATUSES))).first():
            return True
        if db.query(MavScan.id).filter(MavScan.status == "scanning").first():
            return True
    return filetest.busy()


def in_hours(hours: Any, now: datetime | None = None) -> bool:
    if not (isinstance(hours, list) and len(hours) == 2):
        return True
    h, a, b = (now or datetime.now()).hour, int(hours[0]), int(hours[1])
    return a <= h < b if a < b else h >= a or h < b


def handle(offer: Any) -> None:
    """An offer from the console's check-in answer; the work goes on in a thread of its own."""
    if not isinstance(offer, dict) or not _VERSION.match(str(offer.get("version") or "")) \
            or not re.match(r"^[0-9a-f]{64}$", str(offer.get("sha256") or "")) or not re.match(r"^[A-Za-z0-9-]{4,40}$", str(offer.get("id") or "")):
        return
    cur = _state()
    if cur.get("id") == offer["id"] and cur.get("state") in ("installing", "failed", "done"):
        return
    if not _work.locked():
        threading.Thread(target=run, args=(offer,), name="upgrade", daemon=True).start()


def run(offer: dict[str, Any]) -> str:
    """Returns the state it ended in (for the tests)."""
    if not _work.acquire(blocking=False):
        return "busy"
    base = {"id": offer["id"], "version": offer["version"], "error": "", "why": ""}
    try:
        return _run(offer, base)
    except Exception as exc:
        log.exception("upgrade from the console failed")
        _state(**{**base, "state": "failed", "error": f"{getattr(exc, 'code', exc.__class__.__name__)}: {exc}"[:300]})
        return "failed"
    finally:
        _work.release()


def _run(offer: dict[str, Any], base: dict[str, Any]) -> str:
    from backend.app import privileged
    from backend.app.audit import record_audit
    from backend.app.backups import ops_state
    from backend.app.central import agent as ag

    path = _dir() / f"kiosk-mav-{offer['version']}.tar.gz"
    if not (path.is_file() and _sha(path) == offer["sha256"]):
        _dir().mkdir(parents=True, exist_ok=True, mode=0o750)
        for old in _dir().iterdir():
            old.unlink()
        size = int(offer.get("size") or 0)
        if shutil.disk_usage(_dir()).free < size * 7 + 1024 ** 3:
            raise UpgradeError("NO_SPACE", "not enough free disk space for the upgrade")
        _state(**base, state="downloading")
        code, _ = ag._call("GET", "/api/agent/v1/release", stream_to=path, max_bytes=size, timeout=3600)
        if code != 200 or _sha(path) != offer["sha256"]:
            path.unlink(missing_ok=True)
            raise UpgradeError("DOWNLOAD", f"the console answered {code}" if code != 200 else "the file did not arrive whole")
    why = "" if in_hours(offer.get("hours")) else "hours"
    if not why and _busy():
        why = "busy"
    if why:
        _state(**{**base, "why": why}, state="waiting")
        return "waiting"
    _state(**base, state="installing", ops="")
    if _busy():  # one that began in the last moment; from here on the gate lets none start
        _state(**{**base, "why": "busy"}, state="waiting")
        return "waiting"
    record_audit(action="agent.upgrade_started", actor="central", severity="CRITICAL", resource_type="system", resource_id=offer["version"],
                 details={"sha256": offer["sha256"]})
    res = privileged.run_privileged("sys.upgrade", [str(path)], timeout=900)
    path.unlink(missing_ok=True)
    if not res.ok:
        text = (res.stderr or res.stdout or "").strip().splitlines()
        raise UpgradeError("REFUSED", (text[-1] if text else "refused").replace("kiosk-mav-release: ", "")[:250])
    try:
        ops = str(json.loads(res.stdout).get("id") or "")
    except (ValueError, AttributeError):
        ops = str(ops_state("upgrade").get("id") or "")
    _state(ops=ops)
    return "installing"


class UpgradeError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _sha(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()
