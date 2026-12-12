"""2.8.6: connect codes: codes that still work and the history are separate; a used code names its device; a code
that is tried after it closed is counted; cancel and cancel-all record who did it."""

from __future__ import annotations

from pathlib import Path

import pytest

from backend.app.central import agent as ag
from tests.central_support import Central, HeaderTransport, free_port
from tests.test_kiosk_mav import _login
from tests.test_v25_central import _connect

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def central(tmp_path_factory):
    c = Central(tmp_path_factory.mktemp("central286"), free_port())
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


def _codes(central, scope):
    return central.ok("GET", f"/api/central/connect-codes?scope={scope}")


def test_used_code_moves_to_history_with_its_device(central, kiosk):
    res = _connect(central, kiosk, None, "History kiosk")
    assert not [c for c in _codes(central, "active") if c["device"] == res["device_id"]]
    used = [c for c in _codes(central, "history") if c["device"] == res["device_id"]]
    assert len(used) == 1
    u = used[0]
    assert u["status"] == "used" and u["device_name"] == "History kiosk" and u["device_pk"]
    assert u["device_state"] == "online" and u["used_at"] and u["late_tries"] == 0
    # the 2.5 list (scope=all) still has it, for older scripts
    assert any(c["id"] == u["id"] for c in central.ok("GET", "/api/central/connect-codes"))


def test_a_used_code_tried_again_is_counted(central, kiosk):
    code = central.ok("POST", "/api/central/connect-codes", json={"name": "Twice"})["connect_code"]
    c, h = kiosk["client"], kiosk["headers"]
    assert c.post("/api/admin/agent/connect", json={"connect_code": code}, headers=h).status_code == 200
    ag._release("test", "test")
    r = c.post("/api/admin/agent/connect", json={"connect_code": code}, headers=h)
    assert r.status_code == 400 and r.json()["detail"]["code"] == "REFUSED"
    row = next(x for x in _codes(central, "history") if x["name"] == "Twice")
    assert row["status"] == "used" and row["late_tries"] == 1 and row["last_try_at"] and row["last_try_ip"]


def test_waiting_codes_cancel_and_cancel_all(central, kiosk):
    made = [central.ok("POST", "/api/central/connect-codes", json={"name": f"Wait {i}", "hours": 2}) for i in range(3)]
    active = {c["id"]: c for c in _codes(central, "active")}
    for m in made:
        assert m["id"] in active and active[m["id"]]["status"] == "open"
        assert 7000 < active[m["id"]]["seconds_left"] <= 7200
    # one by hand
    assert central.ok("DELETE", f"/api/central/connect-codes/{made[0]['id']}")["status"] == "cancelled"
    hist = {c["id"]: c for c in _codes(central, "history")}
    assert hist[made[0]["id"]]["status"] == "cancelled" and hist[made[0]["id"]]["closed_by"] and hist[made[0]["id"]]["closed_at"]
    # the rest at once
    r = central.ok("POST", "/api/central/connect-codes/cancel-open")
    assert r["cancelled"] >= 2
    assert _codes(central, "active") == []
    hist = {c["id"]: c for c in _codes(central, "history")}
    assert all(hist[m["id"]]["status"] == "cancelled" for m in made)
    # a cancelled code is refused and the try is counted
    code = central.ok("POST", "/api/central/connect-codes", json={"name": "Cancelled then tried"})
    central.ok("DELETE", f"/api/central/connect-codes/{code['id']}")
    r = kiosk["client"].post("/api/admin/agent/connect", json={"connect_code": code["connect_code"]}, headers=kiosk["headers"])
    assert r.status_code == 400
    row = next(x for x in _codes(central, "history") if x["id"] == code["id"])
    assert row["status"] == "cancelled" and row["late_tries"] == 1


def test_scope_is_checked(central):
    assert central.api("GET", "/api/central/connect-codes?scope=nope").status_code == 400


def test_migration_adds_the_history_columns(env_ctx, tmp_path):
    import sqlalchemy as sa

    from backend.app.migrations.runner import head_revision, upgrade_to_head

    eng = sa.create_engine(f"sqlite:///{tmp_path / 'm.db'}")
    upgrade_to_head(eng)
    assert head_revision() >= "0008_v286"
    cols = {c["name"] for c in sa.inspect(eng).get_columns("central_connect_codes")}
    assert {"closed_by", "closed_at", "late_tries", "last_try_at", "last_try_ip"} <= cols


def test_panel_and_guide_describe_the_history():
    app = (ROOT / "frontend" / "app.js").read_text(encoding="utf-8")
    for needle in ("scope=active", "scope=history", "cc-cancel-all", "connect-codes/cancel-open", "data-code-dev", "منتظر استفاده"):
        assert needle in app, needle
    assert 'L("آماده استفاده", "Ready")' not in app  # the 2.5 label that made a code look reusable
    guide = (ROOT / "backend" / "app" / "admin_guide.js").read_text(encoding="utf-8")
    for needle in ("**کدهای منتظر استفاده**", "**Codes waiting to be used**", "**تاریخچه کدها**", "**Code history**",
                   "**لغو همه کدهای منتظر**", "central.connect_refused"):
        assert needle in guide, needle
