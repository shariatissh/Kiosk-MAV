"""2.8.9: support requests from devices on the central console, and the fast command channel (long poll)."""

from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from backend.app.central import agent as ag
from backend.app.central import commands
from tests.central_support import Central, HeaderTransport, free_port
from tests.test_kiosk_mav import _login
from tests.test_v25_central import _connect, _group

ROOT = Path(__file__).resolve().parents[1]


def _central_db(env_ctx):
    from backend.app.config import get_config_manager
    from backend.app.db import CentralDevice, get_session_factory

    get_config_manager().update_section("deployment", {"role": "central"})
    db = get_session_factory()()
    dev = CentralDevice(device_id="dev-289-a", name="Lobby", role="kiosk", status="active", cert_fingerprint="x",
                        last_seen_at=datetime.now(timezone.utc), enrolled_at=datetime.now(timezone.utc))
    db.add(dev)
    db.commit()
    return db, dev


def test_console_keeps_support_requests_and_alerts(env_ctx):
    from backend.app.central import console, monitor
    from backend.app.db import CentralAlert, CentralCommand, CentralSupport

    db, dev = _central_db(env_ctx)
    req = {"uid": 7, "status": "open", "user": "sara", "display_name": "Sara K", "kiosk": "Lobby (k1)",
           "address": "10.0.0.5", "message": "it does not see my drive", "context": {"step": "2", "step_name": "Files"},
           "created_at": "2026-12-12T10:02:00Z"}
    r = console.agent_support(console.SupportIn(requests=[req, req, {"uid": "x"}, {"uid": 9, "status": "weird"}],
                                                remote={"enabled": True, "session": False}), dev=dev, db=db)
    assert r["open"] == 1
    assert db.query(CentralSupport).count() == 1  # the repeat and the bad ones are ignored
    a = db.query(CentralAlert).filter(CentralAlert.kind == "support_waiting", CentralAlert.status == "open").one()
    d = json.loads(a.detail_json)
    assert d["user"] == "Sara K" and d["message"] == "it does not see my drive" and d["count"] == 1
    assert json.loads(dev.facts_json)["remote_support"]["enabled"] is True
    rows = console.api_support(scope="open", device=None, _admin=None, db=db)
    assert rows[0]["display_name"] == "Sara K" and rows[0]["context"]["step_name"] == "Files" and rows[0]["device"] == "Lobby"
    # handled on the console: closed here, the alert resolves, the device is told
    console.api_support_handle(rows[0]["id"], admin=SimpleNamespace(username="reza"), db=db)
    assert db.query(CentralSupport).one().status == "handled"
    assert db.query(CentralAlert).filter(CentralAlert.kind == "support_waiting").one().status == "resolved"
    cmd = db.query(CentralCommand).one()
    assert cmd.kind == "support.handle" and json.loads(cmd.args_json) == {"id": 7}
    # the device still says "open" until it has heard: the console keeps "handled"
    console.agent_support(console.SupportIn(requests=[req]), dev=dev, db=db)
    assert db.query(CentralSupport).one().status == "handled"
    facts = json.loads(dev.facts_json)
    facts["support_open"] = 1  # the device's facts lag behind, but its requests are known: no alert again
    monitor.evaluate(db, dev, facts, {})
    monitor.commit(db)
    assert not db.query(CentralAlert).filter(CentralAlert.kind == "support_waiting", CentralAlert.status == "open").count()
    db.close()


def test_commands_expire(env_ctx):
    from backend.app.central import monitor
    from backend.app.db import CentralCommand

    db, dev = _central_db(env_ctx)
    old = datetime.now(timezone.utc) - timedelta(minutes=5)
    db.add(CentralCommand(device_pk=dev.id, kind="checkin", status="queued", created_at=old))
    db.add(CentralCommand(device_pk=dev.id, kind="checkin", status="sent", created_at=old, sent_at=old))
    db.add(CentralCommand(device_pk=dev.id, kind="checkin", status="queued", created_at=datetime.now(timezone.utc)))
    db.commit()
    assert monitor.expire_commands(db) == 2
    db.commit()
    assert sorted(c.status for c in db.query(CentralCommand).all()) == ["expired", "expired", "queued"]
    db.close()


def test_device_runs_remote_start_with_its_own_rules(env_ctx, monkeypatch, tmp_path):
    from backend.app import privileged, support

    calls = []
    monkeypatch.setattr(commands, "push_support_soon", lambda: None)
    monkeypatch.setattr(support, "remote_enabled", lambda: False)
    c = {"id": 3, "kind": "remote.start", "by": "reza", "args": {"admin_ip": "10.1.2.3", "minutes": 500}}
    assert commands.run_command(c) == {"ok": False, "error": "REMOTE_OFF"}  # root's switch decides
    monkeypatch.setattr(support, "remote_enabled", lambda: True)
    assert commands.run_command({**c, "args": {"admin_ip": "not an ip"}})["error"] == "bad administrator address"

    def fake(action, args, timeout=0, stdin=None):
        calls.append((action, args, stdin))
        return SimpleNamespace(ok=True, stdout="port=5901\nfingerprint=AB:CD\nbackend=wayvnc\n", stderr="")

    monkeypatch.setattr(privileged, "run_privileged", fake)
    r = commands.run_command(c)
    assert r["ok"], r
    action, args, pw = calls[0]
    max_m = __import__("backend.app.config", fromlist=["x"]).get_config_manager().config.remote_support.max_minutes
    assert action == "remote.start" and args[0] == str(max_m) and args[1] == "1" and args[2] == "10.1.2.3" and args[3] == "web"
    assert r["result"]["password"] == "" and pw and len(pw) == 8  # browser viewer: no password handed out
    st = support.current_session()
    assert st["by_console"] and st["admin"] == "central:reza" and st["admin_ip"] == "10.1.2.3"
    me = SimpleNamespace(username="localadmin")
    assert support._mine(st, me, "10.1.2.3") and not support._mine(st, me, "10.9.9.9")
    assert commands.run_command(c) == {"ok": False, "error": "SESSION_RUNNING"}
    assert commands.run_command({"id": 4, "kind": "remote.stop", "by": "reza"})["result"]["ended"] is True
    assert support.current_session() is None
    assert commands.run_command({"id": 5, "kind": "rm -rf /"})["ok"] is False


# ------------------------------------------------------------------------------------------------ end to end
@pytest.fixture(scope="module")
def central(tmp_path_factory):
    c = Central(tmp_path_factory.mktemp("central289"), free_port())
    yield c
    c.stop()


@pytest.fixture()
def kiosk(env_ctx, central, monkeypatch):
    t = HeaderTransport(central)
    monkeypatch.setattr(ag, "transport", t)
    monkeypatch.setenv("KIOSK_MAV_DISABLE_AGENT", "1")
    monkeypatch.setattr(commands, "push_support_soon", lambda: None)  # the test sends them itself, no thread
    env_ctx["transport"] = t
    env_ctx["headers"] = _login(env_ctx["client"], "admin", "AdminPass123!")
    yield env_ctx
    for d in central.ok("GET", "/api/central/devices"):
        central.ok("POST", f"/api/central/devices/{d['id']}/remove")


def test_end_to_end_support_and_commands(central, kiosk):
    g = _group(central, "Support group", settings={})
    res = _connect(central, kiosk, g["id"], "Floor 3 kiosk")
    pk = next(d["id"] for d in central.ok("GET", "/api/central/devices") if d["device_id"] == res["device_id"])
    c = kiosk["client"]
    r = c.post("/api/support/request", json={"message": "my drive is not seen", "context": {"step": 2, "step_name": "Files"}},
               headers=kiosk["headers"])
    assert r.status_code == 200, r.text
    assert commands.push_support()
    [q] = central.ok("GET", "/api/central/support")
    assert q["message"] == "my drive is not seen" and q["device"] == "Floor 3 kiosk" and q["status"] == "open"
    alerts = [a for a in central.ok("GET", "/api/central/alerts") if a["kind"] == "support_waiting" and a["device"] == "Floor 3 kiosk"]
    assert alerts and alerts[0]["detail"]["message"] == "my drive is not seen"
    # a check-in also sends them (the console asks for them)
    assert ag.run_once().get("support_sent") is True

    # the long poll returns as soon as a command is queued (not after 25 s)
    out: dict = {}

    def poll():
        t0 = time.monotonic()
        out["n"] = commands.poll_once(wait=20)
        out["took"] = time.monotonic() - t0

    th = threading.Thread(target=poll)
    th.start()
    time.sleep(1.0)
    cid = central.ok("POST", f"/api/central/devices/{pk}/commands", json={"kind": "checkin"})["id"]
    th.join(25)
    assert out["n"] == 1 and out["took"] < 8, out
    s = central.ok("GET", f"/api/central/commands/{cid}")
    assert s["status"] == "done" and s["result"].get("status") == "ok" and s["device"]["name"] == "Floor 3 kiosk"
    assert commands.poll_once(wait=1) == 0  # nothing more

    # "Done" on the console closes the request on the kiosk
    central.ok("POST", f"/api/central/support/{q['id']}/handle")
    assert commands.poll_once(wait=2) == 1
    mine = c.get("/api/support/mine", headers=kiosk["headers"]).json()
    assert mine is None
    assert central.ok("GET", "/api/central/support") == []
    hist = central.ok("GET", "/api/central/support?scope=history")
    assert hist[0]["status"] == "handled" and hist[0]["handled_by"]

    # a remote session opens for the computer that asks: never for the console server itself
    r = central.api("POST", f"/api/central/devices/{pk}/commands", json={"kind": "remote.start"})
    assert r.status_code == 400 and r.json()["detail"]["code"] == "LOCAL_BROWSER"


def test_migration_panel_and_guide(env_ctx, tmp_path):
    import sqlalchemy as sa

    from backend.app.migrations.runner import upgrade_to_head

    eng = sa.create_engine(f"sqlite:///{tmp_path / 'm.db'}")
    upgrade_to_head(eng)
    assert {"central_support", "central_commands"} <= set(sa.inspect(eng).get_table_names())
    app = (ROOT / "frontend" / "app.js").read_text(encoding="utf-8")
    for needle in ("PAGES.csupport = async", '["csupport", "lifebuoy"', "function consoleRemoteSheet", "async function runDeviceCommand",
                   "deviceSupportBlock", 'location.hash === "#support"', "/api/central/support?scope=", "sess.by_console"):
        assert needle in app, needle
    guide = (ROOT / "backend" / "app" / "admin_guide.js").read_text(encoding="utf-8")
    for needle in ('id: "central-support"', '"central:device:support"', "**درخواست‌های پشتیبانی**", "**Help this device**",
                   "[[central-support]]"):
        assert needle in guide, needle
    nginx = (ROOT / "system" / "nginx" / "kiosk-mav-agent.conf").read_text(encoding="utf-8")
    assert "proxy_read_timeout 1200s" in nginx  # the long poll (25 s) fits in the agent location's timeout
