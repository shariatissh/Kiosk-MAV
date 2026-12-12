"""2.8.8: power and availability events of a managed device, reported to its central console.

A device cannot report a power cut while it happens, so it is worked out at the next start, the same way Windows
records "the previous system shutdown was unexpected" (event 6008):

* every minute the agent writes ``alive.json`` (this boot's id and the time);
* when the service stops it writes ``shutdown.json`` with how it stops: ``reboot`` or ``poweroff`` (systemd has
  queued ``reboot.target`` / ``poweroff.target``), ``shutdown`` (the system is stopping, kind unknown) or
  ``service_stop`` (only the Kiosk-MAV service stopped), and tells the console right away (a few seconds at most);
* at the next start the kernel's boot id says whether the machine itself restarted. A new boot without a
  ``shutdown.json`` of the previous boot means the machine went down without shutting down: a power cut, a hard
  reset, a frozen system or a kernel crash. The down time is the gap between the last ``alive.json`` and the boot.

Events wait in the agent state (``pending_events``, at most ``MAX_PENDING``) until the console has them, so
nothing is lost while the console cannot be reached; each has a unique id and the console ignores repeats.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

log = logging.getLogger("kiosk_mav.agent")

MAX_PENDING = 100
BOOT_ID_FILE = Path("/proc/sys/kernel/random/boot_id")
UPTIME_FILE = Path("/proc/uptime")
_started = {"done": False}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime | None) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if dt else ""


def _parse(ts: Any) -> datetime | None:
    try:
        d = datetime.fromisoformat(str(ts).replace("Z", "+00:00")) if ts else None
    except ValueError:
        return None
    return d if d is None or d.tzinfo else d.replace(tzinfo=timezone.utc)


def boot_id() -> str:
    try:
        return BOOT_ID_FILE.read_text(encoding="ascii").strip()
    except OSError:
        return ""


def boot_time() -> datetime | None:
    try:
        up = float(UPTIME_FILE.read_text(encoding="ascii").split()[0])
    except (OSError, ValueError, IndexError):
        return None
    return _now() - timedelta(seconds=up)


def _dir() -> Path:
    from backend.app.central.agent import agent_dir

    return agent_dir()


def _read(name: str) -> dict[str, Any]:
    try:
        doc = json.loads((_dir() / name).read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) else {}
    except (OSError, ValueError):
        return {}


def _write(name: str, doc: dict[str, Any]) -> None:
    d = _dir()
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = d / f".{name}-{secrets.token_hex(3)}"
    tmp.write_text(json.dumps(doc), encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(d / name)


def _remove(name: str) -> None:
    try:
        (_dir() / name).unlink()
    except OSError:
        pass


def queue(kind: str, at: datetime | None = None, **detail: Any) -> dict[str, Any]:
    """Adds one event for the console. Oldest events are dropped beyond MAX_PENDING."""
    from backend.app.central import agent as ag

    ev = {"uid": secrets.token_hex(8), "kind": kind, "at": _iso(at or _now()), **detail}
    with ag._lock:
        s = ag.load_state()
        pend = list(s.get("pending_events") or [])
        pend.append(ev)
        s["pending_events"] = pend[-MAX_PENDING:]
        ag.save_state(s)
    return ev


def heartbeat() -> None:
    try:
        _write("alive.json", {"boot_id": boot_id(), "at": _iso(_now())})
    except OSError as exc:
        log.warning("alive marker not written: %s", exc.__class__.__name__)


def _shutdown_kind() -> str:
    """How the service is stopping. Asked from systemd; a plain ``systemctl stop`` leaves no shutdown job."""
    try:
        out = subprocess.run(["systemctl", "list-jobs", "--no-legend", "--no-pager"], capture_output=True,
                             text=True, timeout=3).stdout
    except (OSError, subprocess.SubprocessError):
        out = ""
    if "reboot.target" in out or "kexec.target" in out:
        return "reboot"
    if "poweroff.target" in out or "halt.target" in out:
        return "poweroff"
    try:
        state = subprocess.run(["systemctl", "is-system-running"], capture_output=True, text=True, timeout=3).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        state = ""
    if state == "stopping" or "shutdown.target" in out:
        return "shutdown"
    return "service_stop"


def on_startup() -> list[dict[str, Any]]:
    """Once per process: works out how the previous run ended and queues what the console should know."""
    if _started["done"]:
        return []
    _started["done"] = True
    cur = boot_id()
    alive, down = _read("alive.json"), _read("shutdown.json")
    out: list[dict[str, Any]] = []
    bt = boot_time()
    if alive:
        last = _parse(alive.get("at"))
        same_boot = bool(cur) and alive.get("boot_id") == cur
        clean = down.get("boot_id") == alive.get("boot_id") and down.get("how")
        if same_boot:
            # only the service restarted; "clean" when it was stopped (upgrade, systemctl restart), else it crashed or
            # was killed
            gone = _parse(down.get("at")) if clean else last
            out.append(queue("service_start", previous="service_stop" if clean else "service_crash",
                             down_from=_iso(gone), down_seconds=_secs(gone, _now())))
        else:
            how = str(down.get("how")) if clean else "unexpected"
            gone = _parse(down.get("at")) if clean else last
            out.append(queue("startup", previous=how, boot_time=_iso(bt), down_from=_iso(gone),
                             down_seconds=_secs(gone, bt or _now())))
    _remove("shutdown.json")
    heartbeat()
    return out


def _secs(a: datetime | None, b: datetime | None) -> int | None:
    return max(0, int((b - a).total_seconds())) if a and b else None


def on_shutdown(notify: bool = True) -> dict[str, Any]:
    """Records how the service stops and tells the console straight away (best effort, a few seconds)."""
    how = _shutdown_kind()
    now = _now()
    try:
        _write("shutdown.json", {"boot_id": boot_id(), "at": _iso(now), "how": how})
    except OSError as exc:
        log.warning("shutdown marker not written: %s", exc.__class__.__name__)
    ev = queue("shutdown", at=now, how=how)
    if notify:
        try:
            flush(timeout=4.0)
        except Exception as exc:  # the console hears it at the next start instead
            log.info("shutdown not reported now: %s", exc.__class__.__name__)
    return ev


def flush(timeout: float | None = None) -> int:
    """Sends the waiting events. Returns how many the console took. An older console (404) keeps them waiting."""
    from backend.app.central import agent as ag

    pend = list(ag.load_state().get("pending_events") or [])
    if not pend:
        return 0
    t = ag.transport
    old = getattr(t, "timeout", None)
    if timeout is not None and old is not None:
        t.timeout = timeout
    try:
        code, body = ag._call("POST", "/api/agent/v1/events", {"events": pend[:MAX_PENDING]})
    finally:
        if timeout is not None and old is not None:
            t.timeout = old
    if code != 200 or not isinstance(body, dict):
        return 0
    took = set(body.get("accepted") or [])
    with ag._lock:
        s = ag.load_state()
        s["pending_events"] = [e for e in (s.get("pending_events") or []) if e.get("uid") not in took]
        ag.save_state(s)
    return len(took)


def reset_for_tests() -> None:
    _started["done"] = False
