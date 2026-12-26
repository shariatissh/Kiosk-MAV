"""2.8.9: the fast command channel and support requests of a managed device.

The console never connects to a device. A connected device keeps one HTTPS request open to the console's agent port
(``GET /api/agent/v1/commands?wait=25``, mutual TLS like every agent call); the console answers it as soon as an
administrator asks for something, so a command reaches the device within a second or two instead of at the next
check-in. The device runs the command and posts the result (``POST /api/agent/v1/commands/{id}``).

Commands (``KINDS``), each checked again on the device:

* ``checkin``: check in now (take new settings straight away);
* ``support.handle``: mark a support request handled ("Done" on the console);
* ``remote.start`` / ``remote.stop``: a remote session (support.py), only if root turned remote support on on this
  device (``kiosk-mav-ctl remote-support on``), only for the address of the administrator's computer, time-limited,
  with the banner on the kiosk screen as always;
* ``setup.export`` (2.17): send this device's roles, destinations, formats and antivirus choices, to be taken over
  into its group (shared.py). The storage passwords go along only when the console's administrator asked for them.

Support requests are pushed to the console right after somebody taps "Request support" (``push_support``) and after
every check-in, so the console can alert at once.
"""

from __future__ import annotations

import json
import logging
import threading
from datetime import datetime, timedelta, timezone
from typing import Any

log = logging.getLogger("kiosk_mav.agent")

KINDS = ("checkin", "support.handle", "remote.start", "remote.stop", "setup.export")
WAIT_SECONDS = 25
SUPPORT_DAYS = 7


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime | None) -> str:
    if dt is None:
        return ""
    dt = dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------------------------------------ support requests
def support_rows() -> list[dict[str, Any]]:
    """Open requests and those that changed in the last days (the console keeps its own copy, by id)."""
    from backend.app.db import SupportRequest, get_session_factory

    since = _now() - timedelta(days=SUPPORT_DAYS)
    db = get_session_factory()()
    try:
        rows = (db.query(SupportRequest).filter((SupportRequest.status == "open") | (SupportRequest.created_at >= since))
                .order_by(SupportRequest.id.desc()).limit(50).all())
        out = []
        for r in rows:
            try:
                ctx = json.loads(r.context_json or "{}")
            except ValueError:
                ctx = {}
            out.append({"uid": r.id, "status": r.status, "user": r.username, "display_name": r.display_name,
                        "kiosk": r.kiosk_name, "address": r.client_ip, "message": r.message, "context": ctx,
                        "created_at": _iso(r.created_at), "handled_by": r.handled_by, "handled_at": _iso(r.handled_at)})
        return out
    finally:
        db.close()


def push_support() -> bool:
    from backend.app.central import agent as ag

    if not ag.is_enrolled():
        return False
    try:
        code, _ = ag._call("POST", "/api/agent/v1/support", {"requests": support_rows(), "remote": remote_facts()})
    except Exception as exc:
        log.info("support requests not sent: %s", exc.__class__.__name__)
        return False
    return code == 200


def push_support_soon() -> None:
    """Called when someone taps "Request support": sent in the background, the kiosk screen does not wait."""
    from backend.app.central import agent as ag

    if ag.is_enrolled():
        threading.Thread(target=push_support, name="support-push", daemon=True).start()


def remote_facts() -> dict[str, Any]:
    from backend.app import support

    st = support.current_session()
    return {"enabled": support.remote_enabled(), "session": bool(st),
            "session_until": (st or {}).get("expires_at", ""), "session_by": (st or {}).get("admin", "")}


# ------------------------------------------------------------------------------------------------ commands
def run_command(cmd: dict[str, Any]) -> dict[str, Any]:
    """Runs one command from the console. Returns {"ok": bool, "result": {...}, "error": "..."}."""
    from backend.app.audit import record_audit
    from backend.app.central import agent as ag

    kind, args = str(cmd.get("kind") or ""), cmd.get("args") or {}
    by = str(cmd.get("by") or "console")[:128]
    if kind not in KINDS or not isinstance(args, dict):
        return {"ok": False, "error": "unknown command"}
    record_audit(action="agent.command", actor=f"central:{by}", severity="WARNING" if kind.startswith("remote") else "INFO",
                 resource_type="agent", resource_id=str(cmd.get("id", "")), details={"kind": kind})
    try:
        if kind == "checkin":
            return {"ok": True, "result": ag.run_once(background=True)}
        if kind == "support.handle":
            return _handle(int(args.get("id") or 0), by)
        if kind == "setup.export":
            from backend.app.central import shared

            parts = [p for p in shared.PARTS if p in (args.get("parts") or [])]
            passwords = bool(args.get("passwords"))
            doc = shared.export(parts, passwords)
            code, body = ag._call("POST", "/api/agent/v1/setup", {"command": int(cmd.get("id") or 0), "setup": doc})
            if code != 200:
                raise RuntimeError(f"console answered {code}: {str(body)[:120]}")
            record_audit(action="agent.setup_sent", actor=f"central:{by}", severity="WARNING", resource_type="agent",
                         details={"objects": shared.managed_names(doc), "passwords": passwords})
            return {"ok": True, "result": {p: len(doc.get(p) or []) for p in parts}}
        if kind == "remote.stop":
            from backend.app import support

            return {"ok": True, "result": {"ended": support.end_session(f"central:{by}", "ended from the central console")}}
        return _remote_start(args, by)
    except Exception as exc:  # reported to the console, never fatal for the loop
        log.exception("command %s failed", kind)
        return {"ok": False, "error": f"{exc.__class__.__name__}: {str(exc)[:200]}"}


def _handle(req_id: int, by: str) -> dict[str, Any]:
    from backend.app.audit import record_audit
    from backend.app.db import SupportRequest, get_session_factory

    db = get_session_factory()()
    try:
        row = db.get(SupportRequest, req_id)
        if row is None:
            return {"ok": False, "error": "no such request"}
        if row.status == "open":
            row.status, row.handled_by, row.handled_at = "handled", f"central:{by}"[:128], _now()
            db.commit()
            record_audit(action="support.handled", actor=f"central:{by}", resource_type="support_request",
                         resource_id=str(row.id), details={"user": row.username, "from": "central"})
        return {"ok": True, "result": {"status": row.status}}
    finally:
        db.close()
        push_support_soon()


def _remote_start(args: dict[str, Any], by: str) -> dict[str, Any]:
    """The same checks as starting a session in the device's own panel, for the administrator's own computer."""
    import ipaddress
    import secrets

    from backend.app import support
    from backend.app.audit import record_audit
    from backend.app.config import get_config_manager
    from backend.app.privileged import HelperUnavailable, run_privileged

    if not support.remote_enabled():
        return {"ok": False, "error": "REMOTE_OFF"}
    try:
        ip = str(ipaddress.ip_address(str(args.get("admin_ip") or "")))
    except ValueError:
        return {"ok": False, "error": "bad administrator address"}
    cfg = get_config_manager().config.remote_support
    minutes = max(1, min(int(args.get("minutes") or cfg.default_minutes), cfg.max_minutes))
    view_only = bool(args.get("view_only", True))
    viewer = "app" if args.get("viewer") == "app" else "web"
    if support.current_session() is not None:
        return {"ok": False, "error": "SESSION_RUNNING"}
    password = "".join(secrets.choice(support._PW_ALPHABET) for _ in range(8))
    try:
        res = run_privileged("remote.start", [str(minutes), "1" if view_only else "0", ip, *(["web"] if viewer == "web" else [])],
                             timeout=60, stdin=password)
    except HelperUnavailable:
        return {"ok": False, "error": "REMOTE_TOOLS_MISSING"}
    if not res.ok:
        msg = (res.stderr or res.stdout or "").replace("kiosk-mav-remote: ", "").strip()[:300]
        record_audit(action="remote.session_failed", actor=f"central:{by}", severity="WARNING", source_ip=ip,
                     resource_type="remote_session", details={"error": msg, "from": "central"})
        return {"ok": False, "error": msg or "remote session did not start"}
    out = dict(line.split("=", 1) for line in (res.stdout or "").splitlines() if "=" in line)
    now = _now()
    st = {"id": secrets.token_hex(6), "admin": f"central:{by}", "admin_display": by, "admin_ip": ip,
          "view_only": view_only, "started_at": now.isoformat(), "expires_at": (now + timedelta(minutes=minutes)).isoformat(),
          "port": int(out.get("port", 5900) or 5900), "fingerprint": out.get("fingerprint", ""),
          "backend": out.get("backend", ""), "request_id": args.get("request_id"), "viewer": viewer,
          # 2.8.9: started from the console: the browser viewer is open to an administrator of this device who signs
          # in from that same address (the console's administrator is not a user of this device)
          "by_console": True}
    with support._lock:
        support._write_state(st)
    record_audit(action="remote.session_started", actor=f"central:{by}", severity="WARNING", source_ip=ip,
                 resource_type="remote_session", resource_id=str(st["id"]),
                 details={"admin_ip": ip, "minutes": minutes, "view_only": view_only, "viewer": viewer, "from": "central",
                          "request_id": args.get("request_id")})
    push_support_soon()
    return {"ok": True, "result": {"port": st["port"], "fingerprint": st["fingerprint"], "viewer": viewer,
                                   "password": password if viewer == "app" else "", "expires_at": st["expires_at"],
                                   "view_only": view_only, "admin_ip": ip}}


class CommandLoop:
    """One long poll at a time. Backs off when the console is unreachable or too old to know commands."""

    def __init__(self) -> None:
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        import os

        if os.environ.get("KIOSK_MAV_DISABLE_AGENT") == "1":
            return
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="central-commands", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        from backend.app.central import agent as ag

        pause = 5.0
        while not self._stop.wait(pause):
            if not ag.is_enrolled():
                pause = 30.0
                continue
            try:
                n = poll_once(WAIT_SECONDS)
                pause = 0.2 if n >= 0 else 600.0  # -1: the console does not know commands (older than 2.8.9)
            except Exception as exc:
                log.debug("command poll failed: %s", exc.__class__.__name__)
                pause = min(120.0, max(10.0, pause * 2))


def poll_once(wait: int = WAIT_SECONDS) -> int:
    """One long poll; runs what came. Returns the number of commands, or -1 when the console has no channel."""
    from backend.app.central import agent as ag

    code, body = ag._call("GET", f"/api/agent/v1/commands?wait={int(wait)}", timeout=wait + 15.0)
    if code == 404:
        return -1
    if code != 200 or not isinstance(body, dict):
        raise RuntimeError(f"console answered {code}")
    cmds = [c for c in body.get("commands") or [] if isinstance(c, dict)]
    for c in cmds:
        res = run_command(c)
        try:
            ag._call("POST", f"/api/agent/v1/commands/{int(c.get('id') or 0)}", res)
        except Exception as exc:
            log.warning("command result not sent: %s", exc.__class__.__name__)
    return len(cmds)


command_loop = CommandLoop()
