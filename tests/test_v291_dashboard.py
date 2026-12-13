"""2.9.1: the monitoring dashboard of the central console (central/dashboard.py, Monitoring › Dashboard)."""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

from backend.app.central import dashboard
from backend.app.config import get_config_manager

ROOT = Path(__file__).resolve().parents[1]


def _ev(kind, at, **detail):
    return SimpleNamespace(kind=kind, at=at, detail_json=json.dumps(detail))


def test_planned_off_and_slice_state():
    t0 = datetime(2026, 12, 1, tzinfo=timezone.utc)
    s = t0.timestamp()
    evs = [_ev("shutdown", t0 + timedelta(hours=1), how="poweroff"), _ev("startup", t0 + timedelta(hours=3)),
           _ev("shutdown", t0 + timedelta(hours=5), how="reboot"), _ev("startup", t0 + timedelta(hours=7)),
           _ev("shutdown", t0 + timedelta(hours=9), how="service_stop")]
    off = dashboard.planned_off(evs, s, s + 12 * 3600, grace=1200)
    # a power-off is planned until the start; a restart or service stop only for the grace (then it is an outage)
    assert off == [(s + 3600, s + 3 * 3600), (s + 5 * 3600, s + 5 * 3600 + 1200), (s + 9 * 3600, s + 9 * 3600 + 1200)]
    assert dashboard.planned_off([_ev("shutdown", t0, how="shutdown")], s, s + 600, 1200) == [(s, s + 600)]
    st = dashboard.slice_state
    assert st(3600, 0, 3600, 3600, 12, 0) == "up"
    assert st(3600, 0, 3600, 3600, 12, 9) == "degraded"
    assert st(3600, 0, 3600, 1800, 6, 0) == "partial"
    assert st(3600, 0, 3600, 0, 0, 0) == "down"
    assert st(600, 3000, 3600, 600, 2, 0) == "off"
    assert st(0, 0, 0, 0, 0, 0) == "none"


def test_window_follows_the_viewer_clock():
    now = datetime(2026, 12, 12, 10, 40, tzinfo=timezone.utc)  # 14:10 in Tehran (UTC+3:30)
    start, n, size, bars, bar = dashboard.window("24h", -210, now)
    assert (n, size, bars, bar) == (24, 3600, 24, 3600)
    end_local = datetime.fromtimestamp(start + n * size, timezone.utc) + timedelta(minutes=210)
    assert end_local.minute == 0 and end_local.hour == 15  # the last slice is 14:00-15:00 Tehran time
    start, n, size, *_ = dashboard.window("30d", -210, now)
    first_local = datetime.fromtimestamp(start, timezone.utc) + timedelta(minutes=210)
    assert n == 30 and size == 86400 and (first_local.hour, first_local.minute) == (0, 0)


def _db(env_ctx):
    from backend.app.db import get_session_factory

    get_config_manager().update_section("deployment", {"role": "central"})
    return get_session_factory()()


def _device(db, name, group=None, ready=True, seen=None):
    from backend.app.db import CentralDevice

    now = datetime.now(timezone.utc)
    d = CentralDevice(device_id=f"kmav-{name.lower()}", name=name, status="active", role="kiosk", group_id=group,
                      last_seen_at=seen or now, enrolled_at=now - timedelta(days=3), facts_json=json.dumps({"ready": ready}))
    db.add(d)
    db.commit()
    return d


def test_availability_counts_outages_but_not_planned_shutdowns(env_ctx):
    from backend.app.db import CentralCheckin, CentralEvent

    db = _db(env_ctx)
    dev = _device(db, "Lobby")
    now = datetime.now(timezone.utc)
    gap = (now - timedelta(hours=10), now - timedelta(hours=8))   # out of contact: counts
    off = (now - timedelta(hours=6), now - timedelta(hours=4))    # shut down on purpose: does not count
    t = now - timedelta(hours=30)
    while t <= now:
        if not (gap[0] <= t < gap[1] or off[0] <= t < off[1]):
            db.add(CentralCheckin(device_pk=dev.id, at=t, ready=True, status="ok"))
        t += timedelta(minutes=5)
    db.add(CentralEvent(device_pk=dev.id, uid="e1", kind="shutdown", at=off[0], detail_json=json.dumps({"how": "poweroff"})))
    db.add(CentralEvent(device_pk=dev.id, uid="e2", kind="startup", at=off[1], detail_json=json.dumps({"previous": "poweroff"})))
    db.add(CentralEvent(device_pk=dev.id, uid="e3", kind="offline", at=gap[0] + timedelta(minutes=20), source="console"))
    db.commit()
    m = dashboard.build(db, "24h", 0, -210, now=now)
    r = m["rows"][0]
    states = [s["s"] for s in r["slices"]]
    assert len(states) == 24 and "off" in states and "down" in states and states.count("up") >= 15
    # about 2 h out of contact in about 21-22 h the device was meant to be on
    assert 88.0 <= r["availability"] <= 93.0, r["availability"]
    assert 100 * 60 <= r["downtime_seconds"] <= 140 * 60
    assert r["outages"] == 1 and m["summary"]["outages"] == 1
    assert m["states"]["online"] == 1 and m["devices"] == 1
    assert len(m["slices"]) == 24 and len(m["chart"]) == 24
    assert m["summary"]["availability"] == r["availability"]
    # the period before (30-54 h ago) has only the last 6 hours of check-ins of the 30 hours made above
    assert m["summary"]["availability_prev"] is None or m["summary"]["availability_prev"] < 50
    db.close()


def test_groups_ranges_states_and_order(env_ctx):
    from backend.app.db import CentralGroup

    db = _db(env_ctx)
    g = CentralGroup(name="West")
    db.add(g)
    db.commit()
    _device(db, "Alpha", group=g.id)
    _device(db, "Beta", ready=False)
    _device(db, "Gamma", seen=datetime.now(timezone.utc) - timedelta(hours=3))
    m = dashboard.build(db, "7d", 0, 0)
    assert len(m["slices"]) == 42 and len(m["chart"]) == 7 and m["slice_seconds"] == 4 * 3600
    assert m["states"] == {"online": 1, "degraded": 1, "offline": 1, "off": 0, "never": 0}
    assert [r["name"] for r in m["rows"]][:2] == ["Gamma", "Beta"]  # offline first, then not ready
    assert [r["name"] for r in dashboard.build(db, "24h", g.id, 0)["rows"]] == ["Alpha"]
    assert {r["name"] for r in dashboard.build(db, "24h", -1, 0)["rows"]} == {"Beta", "Gamma"}
    assert dashboard.build(db, "1y", 0, 0)["range"] == "24h"
    # 30 days: the period before is beyond the check-in history (central.history_days = 30), so no comparison
    assert dashboard.build(db, "30d", 0, 0)["summary"]["availability_prev"] is None
    db.close()


def test_api_ui_guide_and_docs(env_ctx):
    from backend.app.central import console

    db = _db(env_ctx)
    _device(db, "Solo")
    m = console.api_monitoring(range_="30d", group=0, tz=-210, _admin=None, db=db)
    assert m["range"] == "30d" and len(m["slices"]) == 30
    db.close()
    app = (ROOT / "frontend" / "app.js").read_text(encoding="utf-8")
    for needle in ("async function monitoringDashboard", "/api/central/monitoring?range=", "const MON_SLICE", "function monChart",
                   "تاریخچه وضعیت دستگاه‌ها", "Device status history", '["monitoring", "dashboard", L("داشبورد پایش"'):
        assert needle in app, needle
    css = (ROOT / "frontend" / "styles.css").read_text(encoding="utf-8")
    assert ".mon-strip" in css and ".mon-tip" in css and ".bars {" not in css
    guide = (ROOT / "backend" / "app" / "admin_guide.js").read_text(encoding="utf-8")
    for needle in ("**تاریخچه وضعیت دستگاه‌ها**", "**Device status history**", "**وضعیت الان**", "**Right now**", "هاشورخورده"):
        assert needle in guide, needle
    assert "range=24h|7d|30d" in (ROOT / "docs" / "CENTRAL.md").read_text(encoding="utf-8")


def test_no_merge_conflict_markers():
    """A conflict marker left in styles.css (2.8.0 to 2.9.0) silently dropped three CSS rules, among them the old chart."""
    bad = re.compile(r"^(<{7} |={7}$|>{7} )", re.M)
    found = []
    for base in ("frontend", "backend", "system", "docs", "scripts"):
        for f in (ROOT / base).rglob("*"):
            if f.is_file() and f.suffix in {".js", ".css", ".html", ".py", ".md", ".sh", ".conf", ".yaml", ""}:
                try:
                    if bad.search(f.read_text(encoding="utf-8")):
                        found.append(str(f.relative_to(ROOT)))
                except (UnicodeDecodeError, OSError):
                    pass
    assert not found, found
