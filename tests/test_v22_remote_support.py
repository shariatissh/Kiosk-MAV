"""2.2: remote support phase 1. "Request support" reaches the admin with kiosk, address, user, time and screen;
a remote session is off unless root allows it, TLS + one-time password, only the admin's own computer, time
limited, view-only by default, shown on the kiosk and endable there, and audited."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app import privileged, support
from backend.app.main import create_app
from backend.app.privileged import HelperResult
from tests.test_kiosk_mav import _login

ROOT = Path(__file__).resolve().parents[1]


def _audit(client, admin, action):
    return [e for e in client.get("/api/admin/audit-logs", headers=admin).json() if e["action"] == action]


def _remote_admin(env_ctx) -> tuple[TestClient, dict]:
    env_ctx["cm"].update_section("auth", {"admin_allowed_networks": ["127.0.0.0/8", "10.20.0.0/16"]})
    c = TestClient(create_app(), client=("10.20.0.7", 50000))
    return c, _login(c, "admin", "AdminPass123!")


@pytest.fixture
def helper_calls(monkeypatch):
    calls = []

    def fake(op, args, timeout=60, stdin=None):
        calls.append((op, list(args), stdin))
        if op == "remote.start":
            return HelperResult(0, "port=5900\nfingerprint=AA:BB:CC\nbackend=wayvnc\n", "")
        if op == "remote.status":
            return HelperResult(0, "enabled=1\nactive=0\nservers=wayvnc\nnft=1\nfingerprint=AA:BB:CC\n", "")
        return HelperResult(0, "stopped\n", "")

    monkeypatch.setattr(privileged, "run_privileged", fake)
    return calls


def test_request_support_reaches_the_admin(env_ctx):
    client: TestClient = env_ctx["client"]
    oper = _login(client, "operator", "OperPass123!")
    r = client.post("/api/support/request", headers=oper, json={
        "message": "فایل‌هایم دیده نمی‌شوند", "context": {"view": "kiosk", "step": 2, "step_name": "Files",
                                                     "error": "Drive locked", "secret": "x" * 5}})
    assert r.status_code == 200, r.text
    req = r.json()
    assert req["username"] == "operator" and req["status"] == "open" and req["already"] is False
    assert req["context"] == {"view": "kiosk", "step": "2", "step_name": "Files", "error": "Drive locked"}
    # pressing again does not create a second request
    again = client.post("/api/support/request", headers=oper, json={}).json()
    assert again["id"] == req["id"] and again["already"] is True
    assert client.get("/api/support/mine", headers=oper).json()["id"] == req["id"]

    admin = _login(client, "admin", "AdminPass123!")
    ov = client.get("/api/admin/support", headers=admin).json()
    assert ov["open_count"] == 1 and ov["requests"][0]["kiosk_name"] and ov["requests"][0]["client_ip"]
    assert client.get("/api/admin/overview", headers=admin).json()["support_open"] == 1
    ev = _audit(client, admin, "support.requested")
    assert ev and ev[0]["severity"] == "WARNING"
    details = ev[0]["details"] if isinstance(ev[0]["details"], dict) else json.loads(ev[0]["details"])
    assert details["user"] == "operator" and details["screen"]["step_name"] == "Files" and details["kiosk"]

    assert client.post(f"/api/admin/support/{req['id']}/handle", headers=admin).status_code == 200
    assert client.get("/api/admin/support", headers=admin).json()["open_count"] == 0
    assert client.get("/api/support/mine", headers=oper).json() is None


def test_request_from_sign_in_screen_cancel_and_rate_limit(env_ctx):
    client: TestClient = env_ctx["client"]  # the local kiosk screen (no session)
    env_ctx["cm"].update_section("remote_support", {"support_requests_per_hour": 2})
    r = client.post("/api/support/request", json={"context": {"view": "login"}})
    assert r.status_code == 200 and r.json()["username"] == ""
    assert client.post(f"/api/support/{r.json()['id']}/cancel").status_code == 200
    assert client.post("/api/support/request", json={}).status_code == 200
    oper = _login(client, "operator", "OperPass123!")
    assert client.post("/api/support/request", headers=oper, json={}).status_code == 429
    # a remote browser without a session cannot send requests
    remote = TestClient(create_app(), client=("10.9.9.9", 1))
    assert remote.post("/api/support/request", json={}).status_code == 401
    assert remote.get("/api/support/remote-status").status_code == 401


def test_remote_session_is_off_until_root_allows_it(env_ctx, tmp_path, monkeypatch, helper_calls):
    monkeypatch.setenv("KIOSK_MAV_REMOTE_FLAG", str(tmp_path / "allow-remote-support"))
    c, admin = _remote_admin(env_ctx)
    r = c.post("/api/admin/remote/start", headers=admin, json={"minutes": 15})
    assert r.status_code == 409 and r.json()["detail"]["code"] == "REMOTE_OFF"
    assert not [x for x in helper_calls if x[0] == "remote.start"]
    assert c.get("/api/admin/support", headers=admin).json()["remote"]["enabled"] is False


def test_remote_session_start_banner_and_end_at_kiosk(env_ctx, tmp_path, monkeypatch, helper_calls):
    flag = tmp_path / "allow-remote-support"
    flag.touch()
    monkeypatch.setenv("KIOSK_MAV_REMOTE_FLAG", str(flag))
    kiosk: TestClient = env_ctx["client"]
    # from the kiosk itself: refused, a remote session is for another computer
    local_admin = _login(kiosk, "admin", "AdminPass123!")
    assert kiosk.post("/api/admin/remote/start", headers=local_admin, json={}).status_code == 400

    c, admin = _remote_admin(env_ctx)
    assert c.post("/api/admin/remote/start", headers=admin, json={"minutes": 121}).status_code == 422
    assert c.post("/api/admin/remote/start", headers=admin, json={"minutes": 90}).status_code == 400  # > max 60
    r = c.post("/api/admin/remote/start", headers=admin, json={"minutes": 15, "viewer": "app"})
    assert r.status_code == 200, r.text
    s = r.json()
    assert s["port"] == 5900 and s["fingerprint"] == "AA:BB:CC" and s["view_only"] is True and s["admin_ip"] == "10.20.0.7"
    op, args, stdin = next(x for x in helper_calls if x[0] == "remote.start")
    assert args == ["15", "1", "10.20.0.7"] and stdin == s["password"] and len(stdin) == 8
    assert s["password"] not in json.dumps(args)
    assert c.post("/api/admin/remote/start", headers=admin, json={}).status_code == 409  # one at a time

    # the kiosk screen (also the sign-in screen) shows the banner
    st = kiosk.get("/api/support/remote-status").json()
    assert st["active"] and st["view_only"] and st["admin"]
    assert "password" not in json.dumps(st)
    state = json.loads((Path(env_ctx["cm"].config.paths.data_dir) / "remote-session.json").read_text())
    assert "password" not in json.dumps(state)

    # the person at the kiosk can end it
    assert kiosk.post("/api/support/remote/stop").json()["ended"] is True
    assert kiosk.get("/api/support/remote-status").json() == {"active": False}
    assert ("remote.stop", [], None) in helper_calls
    assert _audit(c, admin, "remote.session_started") and _audit(c, admin, "remote.session_ended")


def test_remote_session_expires(env_ctx, tmp_path, monkeypatch, helper_calls):
    flag = tmp_path / "allow"
    flag.touch()
    monkeypatch.setenv("KIOSK_MAV_REMOTE_FLAG", str(flag))
    c, admin = _remote_admin(env_ctx)
    assert c.post("/api/admin/remote/start", headers=admin, json={"minutes": 5, "view_only": False}).status_code == 200
    assert next(x for x in helper_calls if x[0] == "remote.start")[1][1] == "0"
    p = Path(env_ctx["cm"].config.paths.data_dir) / "remote-session.json"
    st = json.loads(p.read_text())
    st["expires_at"] = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
    p.write_text(json.dumps(st))
    assert support.current_session() is None
    assert not p.exists() and _audit(c, admin, "remote.session_expired")


def test_helper_accepts_remote_ops_only_with_the_right_shape():
    sys.dont_write_bytecode = True
    loader = importlib.machinery.SourceFileLoader("kmav_helperd", str(ROOT / "system" / "bin" / "kiosk-mav-helperd"))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    helperd = importlib.util.module_from_spec(spec)
    loader.exec_module(helperd)
    assert helperd.check_request("remote.start", ["15", "1", "10.0.0.5"], "Abcd2345") is None
    assert helperd.check_request("remote.start", ["15", "1", "10.0.0.5"], None)  # password must come on stdin
    assert helperd.check_request("remote.start", ["15", "1"], "Abcd2345")
    assert helperd.check_request("remote.stop", [], None) is None
    assert helperd.check_request("remote.stop", [], "x")  # no stdin for stop


def test_remote_script_validates_its_arguments():
    script = ROOT / "system" / "bin" / "kiosk-mav-remote"
    assert subprocess.run(["bash", "-n", str(script)]).returncode == 0
    body = script.read_text()
    for needle in ("RuntimeMaxSec", "--disable-input", "-viewonly", "enable_auth=true", "certificate_file",
                   "saddr", "allow-remote-support", "IFS= read -r password"):
        assert needle in body, needle


def test_browser_viewer_bridges_only_for_the_admin_who_started_it(env_ctx, tmp_path, monkeypatch):
    """noVNC mode: the helper gets "web"; the WebSocket is a byte bridge to the VNC port on loopback, and only
    the administrator who started the session, from the same address, can use it."""
    import asyncio
    import threading

    from starlette.websockets import WebSocketDisconnect

    flag = tmp_path / "allow-remote-support"
    flag.touch()
    monkeypatch.setenv("KIOSK_MAV_REMOTE_FLAG", str(flag))

    # a fake VNC server on loopback: sends a banner, echoes what it gets
    ready = threading.Event()
    box: dict = {}

    def serve():
        async def handle(reader, writer):
            writer.write(b"RFB 003.008\n")
            await writer.drain()
            data = await reader.read(100)
            writer.write(b"echo:" + data)
            await writer.drain()
            writer.close()

        async def main():
            srv = await asyncio.start_server(handle, "127.0.0.1", 0)
            box["port"] = srv.sockets[0].getsockname()[1]
            box["loop"], box["srv"] = asyncio.get_running_loop(), srv
            ready.set()
            async with srv:
                await srv.serve_forever()

        try:
            asyncio.run(main())
        except asyncio.CancelledError:
            pass

    threading.Thread(target=serve, daemon=True).start()
    assert ready.wait(5)
    calls = []

    def fake(op, args, timeout=60, stdin=None):
        calls.append((op, list(args)))
        if op == "remote.start":
            return HelperResult(0, f"port={box['port']}\nfingerprint=AA\nbackend=wayvnc\nmode=web\n", "")
        return HelperResult(0, "stopped\n", "")

    monkeypatch.setattr(privileged, "run_privileged", fake)
    c, admin = _remote_admin(env_ctx)
    # no session yet: the viewer socket is refused
    with pytest.raises(WebSocketDisconnect), c.websocket_connect("/api/admin/remote/ws", headers=admin):
        pass
    r = c.post("/api/admin/remote/start", headers=admin, json={"minutes": 5})
    assert r.status_code == 200, r.text
    res = r.json()
    assert res["viewer"] == "web" and res["password"] == ""
    assert ("remote.start", ["5", "1", "10.20.0.7", "web"]) in calls
    assert c.get("/api/admin/support", headers=admin).json()["remote"]["session"]["mine"] is True

    with c.websocket_connect("/api/admin/remote/ws", headers=admin) as ws:
        assert ws.receive_bytes() == b"RFB 003.008\n"
        ws.send_bytes(b"hello")
        assert ws.receive_bytes() == b"echo:hello"
    assert _audit(c, admin, "remote.viewer_connected")

    # another admin, a foreign Origin, or another address get nothing
    env_ctx["cm"].update_section("auth", {"admin_allowed_networks": ["127.0.0.0/8", "10.20.0.0/16", "10.30.0.0/16"]})
    other = TestClient(create_app(), client=("10.30.0.9", 50000))
    other_admin = _login(other, "admin", "AdminPass123!")
    with pytest.raises(WebSocketDisconnect), other.websocket_connect("/api/admin/remote/ws", headers=other_admin):
        pass
    with pytest.raises(WebSocketDisconnect), c.websocket_connect(
            "/api/admin/remote/ws", headers={**admin, "Origin": "https://evil.example", "Host": "kiosk"}):
        pass
    box["loop"].call_soon_threadsafe(box["srv"].close)


def test_helper_daemon_accepts_exactly_the_calls_the_backend_makes():
    from tests.test_v22_drives import _load_helperd

    h = _load_helperd()
    pw = "Abcdefgh"
    assert h.check_request("remote.start", ["15", "1", "10.20.0.7"], pw) is None  # VNC app
    assert h.check_request("remote.start", ["15", "0", "10.20.0.7", "web"], pw) is None  # browser (noVNC)
    assert h.check_request("remote.start", ["15", "1", "10.20.0.7", "evil"], pw)
    assert h.check_request("remote.start", ["15", "1", "10.20.0.7", "web", "x"], pw)
    assert h.check_request("remote.start", ["15", "1"], pw)
