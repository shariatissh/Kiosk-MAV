"""2.8.8: power/availability events and transfer reports from devices, and the console's monitoring dashboard."""

from __future__ import annotations

import json
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from backend.app.central import agent as ag
from backend.app.central import power
from backend.app.config import get_config_manager
from tests.central_support import Central, HeaderTransport, free_port
from tests.test_kiosk_mav import _login
from tests.test_v25_central import _connect, _group

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.fixture()
def boot(env_ctx, tmp_path, monkeypatch):
    """A fake kernel boot id and uptime."""
    bid, up = tmp_path / "boot_id", tmp_path / "uptime"
    bid.write_text("boot-B\n")
    up.write_text("120.0 100.0\n")
    monkeypatch.setattr(power, "BOOT_ID_FILE", bid)
    monkeypatch.setattr(power, "UPTIME_FILE", up)
    power.reset_for_tests()
    ag.agent_dir().mkdir(parents=True, exist_ok=True)
    yield SimpleNamespace(set=lambda v: bid.write_text(v + "\n"))
    power.reset_for_tests()


def _pending():
    return ag.load_state().get("pending_events") or []


# ------------------------------------------------------------------------------------------------ device side
def test_first_start_reports_nothing(boot):
    assert power.on_startup() == []
    assert json.loads((ag.agent_dir() / "alive.json").read_text())["boot_id"] == "boot-B"


def test_power_cut_is_found_at_the_next_start(boot):
    # the clock now, not the module's NOW: the full suite reaches this test minutes after the import, and the boot
    # time is computed from the real clock minus the fake uptime
    now = datetime.now(timezone.utc)
    (ag.agent_dir() / "alive.json").write_text(json.dumps({"boot_id": "boot-A", "at": _iso(now - timedelta(minutes=42))}))
    [ev] = power.on_startup()
    assert ev["kind"] == "startup" and ev["previous"] == "unexpected"
    assert 40 * 60 <= ev["down_seconds"] <= 42 * 60  # last sign of life to boot (uptime 2 min)
    assert _pending()[-1]["uid"] == ev["uid"]
    assert power.on_startup() == []  # once per process


def test_clean_reboot_and_service_restart_and_crash(boot, monkeypatch):
    d = ag.agent_dir()
    d.joinpath("alive.json").write_text(json.dumps({"boot_id": "boot-A", "at": _iso(NOW - timedelta(minutes=3))}))
    d.joinpath("shutdown.json").write_text(json.dumps({"boot_id": "boot-A", "at": _iso(NOW - timedelta(minutes=3)), "how": "reboot"}))
    [ev] = power.on_startup()
    assert ev["kind"] == "startup" and ev["previous"] == "reboot" and not d.joinpath("shutdown.json").exists()
    # the service alone stopped (upgrade / systemctl restart): same boot
    power.reset_for_tests()
    d.joinpath("shutdown.json").write_text(json.dumps({"boot_id": "boot-B", "at": _iso(NOW - timedelta(seconds=20)), "how": "service_stop"}))
    [ev] = power.on_startup()
    assert ev["kind"] == "service_start" and ev["previous"] == "service_stop"
    # same boot and no shutdown marker: the service crashed or was killed
    power.reset_for_tests()
    [ev] = power.on_startup()
    assert ev["kind"] == "service_start" and ev["previous"] == "service_crash"


def test_shutdown_kind_from_systemd(boot, monkeypatch):
    def fake(out_jobs, state="running"):
        def run(cmd, **kw):
            return SimpleNamespace(stdout=out_jobs if "list-jobs" in cmd else state)
        return run

    monkeypatch.setattr(subprocess, "run", fake("1 reboot.target start waiting\n"))
    assert power._shutdown_kind() == "reboot"
    monkeypatch.setattr(subprocess, "run", fake("2 poweroff.target start waiting\n"))
    assert power._shutdown_kind() == "poweroff"
    monkeypatch.setattr(subprocess, "run", fake("", "stopping"))
    assert power._shutdown_kind() == "shutdown"
    monkeypatch.setattr(subprocess, "run", fake(""))
    assert power._shutdown_kind() == "service_stop"
    ev = power.on_shutdown(notify=False)
    assert ev["how"] == "service_stop" and json.loads((ag.agent_dir() / "shutdown.json").read_text())["how"] == "service_stop"


def test_pending_events_are_capped(boot):
    for i in range(power.MAX_PENDING + 15):
        power.queue("console_unreachable", seconds=i)
    p = _pending()
    assert len(p) == power.MAX_PENDING and p[-1]["seconds"] == power.MAX_PENDING + 14


# ------------------------------------------------------------------------------------------------ console side
def _central_db(env_ctx):
    from backend.app.db import CentralDevice, get_session_factory

    get_config_manager().update_section("deployment", {"role": "central"})
    db = get_session_factory()()
    dev = CentralDevice(device_id="kmav-0000bbbb", name="Lobby", status="active", role="kiosk",
                        last_seen_at=NOW - timedelta(minutes=1), enrolled_at=NOW - timedelta(days=2))
    db.add(dev)
    db.commit()
    return db, dev


def test_console_events_alerts_and_states(env_ctx):
    from backend.app.central import console, monitor
    from backend.app.db import CentralAlert, CentralEvent

    db, dev = _central_db(env_ctx)
    ev = [{"uid": "aaaa0001", "kind": "startup", "at": _iso(NOW), "previous": "unexpected", "down_seconds": 2400,
           "down_from": _iso(NOW - timedelta(minutes=42)), "boot_time": _iso(NOW - timedelta(minutes=2))},
          {"uid": "bad uid!", "kind": "startup"}, {"uid": "aaaa0002", "kind": "rm -rf"}]
    r = console.agent_events(console.EventsIn(events=ev), dev=dev, db=db)
    assert r["accepted"] == ["aaaa0001"]
    assert console.agent_events(console.EventsIn(events=ev[:1]), dev=dev, db=db)["accepted"] == ["aaaa0001"]  # repeat
    assert db.query(CentralEvent).filter(CentralEvent.device_pk == dev.id).count() == 1
    a = db.query(CentralAlert).filter(CentralAlert.kind == "unexpected_shutdown").one()
    assert a.severity == "warning" and a.status == "open" and json.loads(a.detail_json)["down_seconds"] == 2400
    # a device that said it powers off is "shut down" (info), not "offline" (critical)
    console.agent_events(console.EventsIn(events=[{"uid": "aaaa0003", "kind": "shutdown", "at": _iso(NOW), "how": "poweroff"}]), dev=dev, db=db)
    dev.last_seen_at = NOW - timedelta(hours=2)
    db.commit()
    assert monitor.device_state(dev) == "off"
    monitor.sweep(db)
    kinds = {(x.kind, x.severity) for x in db.query(CentralAlert).filter(CentralAlert.status == "open").all()}
    assert ("powered_off", "info") in kinds and not any(k == "offline" for k, _ in kinds)
    assert db.query(CentralEvent).filter(CentralEvent.kind == "powered_off").count() == 1
    monitor.sweep(db)
    assert db.query(CentralEvent).filter(CentralEvent.kind == "powered_off").count() == 1  # once, not every minute
    # it comes back: "back online", alert resolved, power state cleared
    dev.last_seen_at = NOW
    monitor.came_back(db, dev)
    monitor.commit(db)
    assert db.query(CentralEvent).filter(CentralEvent.kind == "online").count() == 1 and dev.power_json == "{}"
    assert db.query(CentralAlert).filter(CentralAlert.kind == "powered_off").one().status == "resolved"
    # a reboot that does not come back is offline (critical)
    console.agent_events(console.EventsIn(events=[{"uid": "aaaa0004", "kind": "shutdown", "at": _iso(NOW + timedelta(seconds=1)), "how": "reboot"}]), dev=dev, db=db)
    dev.last_seen_at = NOW - timedelta(hours=1)
    db.commit()
    assert monitor.device_state(dev) == "offline"
    db.close()


def test_console_transfers_respect_the_report_level(env_ctx):
    from backend.app.central import console
    from backend.app.db import CentralTransfer

    db, dev = _central_db(env_ctx)
    t = {"uid": "s1", "status": "aborted_malware", "finished_at": _iso(NOW), "started_at": _iso(NOW - timedelta(minutes=2)),
         "user": "sara", "project": "Q4 audit", "destination": "Share A", "usb": "SanDisk Ultra", "total_files": 3,
         "clean_files": 2, "infected_files": 1, "total_bytes": 300, "transferred_bytes": 200,
         "stopped": [{"status": "infected", "path": "docs/x.exe", "threats": ["Eicar-Test"], "engines": ["ClamAV"], "size": 68}]}
    assert console.agent_transfers(console.TransfersIn(transfers=[t, t]), dev=dev, db=db)["stored"] == 1
    row = db.query(CentralTransfer).one()
    assert row.username == "sara" and json.loads(row.stopped_json)[0]["path"] == "docs/x.exe"
    # anonymous: the console drops names and paths, whatever the device sends
    get_config_manager().update_section("central", {"transfer_reports": "anonymous"})
    console.agent_transfers(console.TransfersIn(transfers=[{**t, "uid": "s2"}]), dev=dev, db=db)
    row = db.query(CentralTransfer).filter(CentralTransfer.uid == "s2").one()
    assert row.username == "" and row.project == "" and "path" not in json.loads(row.stopped_json)[0]
    assert json.loads(row.stopped_json)[0]["threats"] == ["Eicar-Test"] and row.level == "anonymous"
    get_config_manager().update_section("central", {"transfer_reports": "off"})
    assert console.agent_transfers(console.TransfersIn(transfers=[{**t, "uid": "s3"}]), dev=dev, db=db)["stored"] == 0
    get_config_manager().update_section("central", {"transfer_reports": "full"})
    # the dashboard and the lists
    m = console.api_monitoring(tz=-210, _admin=None, db=db)  # 2.9.1: central/dashboard.py
    tr = m["summary"]["transfers"]
    assert tr["count"] == 2 and tr["infected"] == 2 and tr["threats"] == 2 and len(m["chart"]) == 24
    assert m["rows"][0]["name"] == "Lobby" and m["rows"][0]["threats"] == 2
    from types import SimpleNamespace

    from fastapi import Request, Response

    from backend.app.listing import Listing

    def transfers(fmt, **kw):  # 2.17: dates and pages as in every other list
        req = Request({"type": "http", "method": "GET", "path": "/", "headers": [], "query_string": b"", "client": ("127.0.0.1", 1)})
        page = Listing(limit=100, offset=0, since=_iso(NOW - timedelta(days=30)), until=None, format=fmt)
        return console.api_transfers(req, Response(), page=page, **{"device": None, "status": "", "q": "", **kw},
                                     admin=SimpleNamespace(username="admin"), db=db)

    r = transfers("json", status="threats", q="eicar")
    assert r["total"] == 2
    csv = transfers("csv", device=dev.id)
    body = csv.body.decode("utf-8")
    assert body.startswith("﻿finished_at") and "Eicar-Test" in body and "sara" in body
    one = console.api_transfer(row.id, _admin=None, db=db)
    assert one["stopped"][0]["engines"] == ["ClamAV"]
    db.close()


# ------------------------------------------------------------------------------------------------ end to end
@pytest.fixture(scope="module")
def central(tmp_path_factory):
    c = Central(tmp_path_factory.mktemp("central288"), free_port())
    yield c
    c.stop()


@pytest.fixture()
def kiosk(env_ctx, central, monkeypatch):
    t = HeaderTransport(central)
    monkeypatch.setattr(ag, "transport", t)
    monkeypatch.setenv("KIOSK_MAV_DISABLE_AGENT", "1")
    env_ctx["transport"] = t
    env_ctx["headers"] = _login(env_ctx["client"], "admin", "AdminPass123!")
    yield env_ctx
    for d in central.ok("GET", "/api/central/devices"):
        central.ok("POST", f"/api/central/devices/{d['id']}/remove")


def test_end_to_end_events_and_transfer_reports(central, kiosk):
    from backend.app.db import TransferFile, TransferSession, get_session_factory

    g = _group(central, "Monitoring group", settings={})
    res = _connect(central, kiosk, g["id"], "Reception kiosk")
    pk = next(d["id"] for d in central.ok("GET", "/api/central/devices") if d["device_id"] == res["device_id"])
    db = get_session_factory()()
    db.add(TransferSession(id="sess-288", username="reza", project_name="Monthly", destination_name="Archive",
                           usb_vendor="Kingston", usb_model="DT", status="aborted_malware", total_files=2, clean_files=1,
                           infected_files=1, total_bytes=1000, transferred_bytes=500,
                           started_at=datetime.now(timezone.utc) - timedelta(minutes=5), finished_at=datetime.now(timezone.utc)))
    db.add(TransferFile(session_id="sess-288", relative_path="in/bad.doc", size_bytes=68, status="infected",
                        scan_results_json=json.dumps([{"engine_name": "ClamAV", "verdict": "infected", "threat_name": "Win.Test"}])))
    db.commit()
    db.close()
    power.queue("startup", previous="unexpected", down_seconds=600, down_from=_iso(NOW - timedelta(minutes=12)))
    s = ag.load_state()
    s["unreachable_since"] = _iso(NOW - timedelta(minutes=30))
    s["unreachable_tries"] = 6
    ag.save_state(s)
    r = ag.run_once()
    assert r["events_sent"] == 2 and r["transfers_sent"] == 1, r  # startup + console_unreachable
    assert not ag.load_state().get("pending_events") and not ag.load_state().get("unreachable_since")
    kinds = [e["kind"] for e in central.ok("GET", f"/api/central/events?device={pk}")]
    assert "startup" in kinds and "console_unreachable" in kinds
    alerts = {a["kind"] for a in central.ok("GET", "/api/central/alerts") if a["device"] == "Reception kiosk"}
    assert "unexpected_shutdown" in alerts
    tr = central.ok("GET", f"/api/central/transfers?device={pk}")
    assert tr["total"] == 1 and tr["rows"][0]["user"] == "reza" and tr["rows"][0]["threat"]
    one = central.ok("GET", f"/api/central/transfers/{tr['rows'][0]['id']}")
    assert one["stopped"][0]["path"] == "in/bad.doc" and one["stopped"][0]["threats"] == ["Win.Test"]
    assert ag.run_once().get("transfers_sent", 0) == 0  # nothing new: the cursor moved on
    st = kiosk["client"].get("/api/admin/agent", headers=kiosk["headers"]).json()
    assert st["transfer_reports"] == "full" and st["pending_events"] == 0
    m = central.ok("GET", "/api/central/monitoring?range=7d&tz=-210")
    assert m["summary"]["unexpected"] >= 1 and m["states"]["online"] + m["states"]["degraded"] >= 1


def test_migration_panel_and_guide(env_ctx, tmp_path):
    import sqlalchemy as sa

    from backend.app.migrations.runner import upgrade_to_head

    eng = sa.create_engine(f"sqlite:///{tmp_path / 'm.db'}")
    upgrade_to_head(eng)
    names = set(sa.inspect(eng).get_table_names())
    assert {"central_events", "central_transfers"} <= names
    assert "power_json" in {c["name"] for c in sa.inspect(eng).get_columns("central_devices")}
    app = (ROOT / "frontend" / "app.js").read_text(encoding="utf-8")
    for needle in ("PAGES.monitoring = async", '["monitoring", "activity"', "function eventText", "unexpected_shutdown:",
                   "/api/central/transfers/${id}", "transfer_reports: val(\"cs-trep\")", 'off: ["off", L("خاموش", "Shut down")]',
                   "خاموشی ناگهانی"):
        assert needle in app, needle
    guide = (ROOT / "backend" / "app" / "admin_guide.js").read_text(encoding="utf-8")
    for needle in ('id: "central-monitoring"', '"central:monitoring:transfers"', "**گزارش انتقال‌ها از کیوسک‌ها**",
                   "**Transfer reports to the console**", "Windows event 6008"):
        assert needle in guide, needle
