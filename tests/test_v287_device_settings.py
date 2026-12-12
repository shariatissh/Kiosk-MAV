"""2.8.7: one page per device and per-setting inheritance from the group (value / local / inherit), end to end."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from backend.app.central import agent as ag
from backend.app.central import inherit
from backend.app.central import state as st
from backend.app.config import get_config_manager
from tests.central_support import Central, HeaderTransport, free_port
from tests.test_kiosk_mav import _login
from tests.test_v25_central import _connect, _group

ROOT = Path(__file__).resolve().parents[1]
PROFILE = {"ui": {"default_language": "en"}, "auth": {"lockout_minutes": 33, "max_failed_logins": 7}}


@pytest.fixture(scope="module")
def central(tmp_path_factory):
    c = Central(tmp_path_factory.mktemp("central287"), free_port())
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


# ------------------------------------------------------------------------------------------------ unit
def _g(settings=None, lockdown="normal", auto=False):
    return SimpleNamespace(name="G", profile_json=json.dumps(settings if settings is not None else PROFILE),
                           lockdown=lockdown, auto_remediate=auto, exception_users_json="[]", av_central_updates=False)


def test_apply_value_local_and_mgmt():
    ovr = {"auth.lockout_minutes": inherit.clean("auth.lockout_minutes", "value", 44),
           "ui.default_language": inherit.clean("ui.default_language", "local"),
           "policy.cdr_images": inherit.clean("policy.cdr_images", "value", True),
           "mgmt.lockdown": inherit.clean("mgmt.lockdown", "value", "off")}
    eff = inherit.effective(_g(), ovr)
    assert eff["settings"] == {"auth": {"lockout_minutes": 44, "max_failed_logins": 7}, "policy": {"cdr_images": True}}
    assert eff["lockdown"] == "off" and eff["auto_remediate"] is False
    # no group: only the device's own values
    assert inherit.effective(None, ovr)["settings"] == {"auth": {"lockout_minutes": 44}, "policy": {"cdr_images": True}}


def test_clean_uses_the_group_allow_list():
    with pytest.raises(inherit.OverrideError):
        inherit.clean("ldap.server", "value", "x")  # never manageable centrally
    with pytest.raises(inherit.OverrideError):
        inherit.clean("auth.lockout_minutes", "value", 0)  # out of range like in a group profile
    with pytest.raises(inherit.OverrideError):
        inherit.clean("mgmt.lockdown", "local")
    with pytest.raises(inherit.OverrideError):
        inherit.clean("mgmt.lockdown", "value", "open")
    # a stored override that is no longer valid is dropped, not fatal
    assert inherit.load('{"auth.lockout_minutes": {"mode": "value", "value": 99999}, "x.y": {"mode": "local"}}') == {}
    assert inherit.load("not json") == {}


def test_view_sources():
    ovr = {"auth.lockout_minutes": {"mode": "value", "value": 44}, "ui.default_language": {"mode": "local"}}
    v = inherit.view(_g(), ovr)
    rows = {r["id"]: r for r in v["rows"]}
    assert rows["auth.lockout_minutes"]["source"] == "device" and rows["auth.lockout_minutes"]["group_value"] == 33
    assert rows["ui.default_language"]["source"] == "local" and rows["ui.default_language"]["group_manages"]
    assert rows["auth.max_failed_logins"]["source"] == "group" and rows["auth.max_failed_logins"]["value"] == 7
    assert rows["policy.cdr_images"]["source"] == "none"
    assert rows["mgmt.lockdown"]["source"] == "group" and rows["mgmt.lockdown"]["value"] == "normal"
    assert v["counts"]["device"] == 1 and v["counts"]["local"] == 1 and v["group"] == "G"


def test_state_carries_the_effective_settings():
    ovr = {"auth.lockout_minutes": {"mode": "value", "value": 44}, "mgmt.auto_remediate": {"mode": "value", "value": True}}
    doc = json.loads(st.build("kmav-x", 5, _g(), 5, ovr))
    assert doc["settings"]["auth"]["lockout_minutes"] == 44 and doc["auto_remediate"] is True and doc["group"] == "G"
    assert json.loads(st.build("kmav-x", 5, _g(), 5))["settings"]["auth"]["lockout_minutes"] == 33  # no overrides: as 2.5


# ------------------------------------------------------------------------------------------------ end to end
def _settings(central, dev_pk):
    return central.ok("GET", f"/api/central/devices/{dev_pk}/settings")


def _pk(central, device_id):
    return next(d["id"] for d in central.ok("GET", "/api/central/devices") if d["device_id"] == device_id)


def test_override_reaches_the_device_and_reverts(central, kiosk):
    g = _group(central, "Inherit group", settings=PROFILE)
    res = _connect(central, kiosk, g["id"], "Lobby kiosk")
    pk = _pk(central, res["device_id"])
    assert get_config_manager().config.auth.lockout_minutes == 33
    v = _settings(central, pk)
    assert v["group"] == "Inherit group" and v["counts"]["device"] == 0
    # own value on this device
    r = central.ok("PUT", f"/api/central/devices/{pk}/settings", json={"key": "auth.lockout_minutes", "mode": "value", "value": 44})
    assert r["changed"]
    # local: the group manages the language, this device does not
    central.ok("PUT", f"/api/central/devices/{pk}/settings", json={"key": "ui.default_language", "mode": "local"})
    assert ag.run_once()["status"] in ("ok", "applied")
    cfg = get_config_manager().config
    assert cfg.auth.lockout_minutes == 44 and cfg.auth.max_failed_logins == 7
    managed = kiosk["client"].get("/api/admin/agent", headers=kiosk["headers"]).json()["managed"]
    assert "auth.lockout_minutes" in managed and "ui.default_language" not in managed
    dev = central.ok("GET", f"/api/central/devices/{pk}")
    assert dev["overrides"] == 2 and dev["in_sync"]
    groups = {x["name"]: x for x in central.ok("GET", "/api/central/groups")}
    assert groups["Inherit group"]["devices_with_own_settings"] == ["Lobby kiosk"]
    # a group change does not reach the overridden setting, and does reach the rest
    _group(central, "Inherit group", settings={"ui": {"default_language": "en"}, "auth": {"lockout_minutes": 20, "max_failed_logins": 9}})
    ag.run_once()
    cfg = get_config_manager().config
    assert cfg.auth.lockout_minutes == 44 and cfg.auth.max_failed_logins == 9
    # back to the group
    central.ok("PUT", f"/api/central/devices/{pk}/settings", json={"key": "auth.lockout_minutes", "mode": "inherit"})
    ag.run_once()
    assert get_config_manager().config.auth.lockout_minutes == 20
    r = central.ok("POST", f"/api/central/devices/{pk}/settings/reset")
    assert r["removed"] == 1 and _settings(central, pk)["counts"]["local"] == 0
    # bad values are refused with the same rules as a group profile
    bad = central.api("PUT", f"/api/central/devices/{pk}/settings", json={"key": "auth.lockout_minutes", "mode": "value", "value": -1})
    assert bad.status_code == 400 and bad.json()["detail"]["code"] == "BAD_VALUE"
    bad = central.api("PUT", f"/api/central/devices/{pk}/settings", json={"key": "ldap.server", "mode": "inherit"})
    assert bad.status_code == 400


def test_device_lockdown_override_and_no_group(central, kiosk):
    g = _group(central, "Strict-ish", settings={}, lockdown="normal")
    res = _connect(central, kiosk, g["id"], "Test bench")
    pk = _pk(central, res["device_id"])
    central.ok("PUT", f"/api/central/devices/{pk}/settings", json={"key": "mgmt.lockdown", "mode": "value", "value": "off"})
    assert central.ok("GET", f"/api/central/devices/{pk}")["lockdown"] == "off"
    ag.run_once()
    assert kiosk["client"].get("/api/admin/agent", headers=kiosk["headers"]).json()["lockdown_in_force"] == "off"
    # a device with no group can still have its own settings
    central.ok("PUT", f"/api/central/devices/{pk}", json={"clear_group": True})
    central.ok("PUT", f"/api/central/devices/{pk}/settings", json={"key": "auth.max_failed_logins", "mode": "value", "value": 12})
    ag.run_once()
    assert get_config_manager().config.auth.max_failed_logins == 12
    v = _settings(central, pk)
    assert v["group"] == "" and {r["id"]: r for r in v["rows"]}["auth.max_failed_logins"]["source"] == "device"


def test_migration_and_panel_and_guide(env_ctx, tmp_path):
    import sqlalchemy as sa

    from backend.app.migrations.runner import upgrade_to_head

    eng = sa.create_engine(f"sqlite:///{tmp_path / 'm.db'}")
    upgrade_to_head(eng)
    assert "overrides_json" in {c["name"] for c in sa.inspect(eng).get_columns("central_devices")}
    app = (ROOT / "frontend" / "app.js").read_text(encoding="utf-8")
    for needle in ("PAGES.device = async", "function deviceSettingsHtml", "/settings/reset", "data-ds-inherit",
                   "فقط برای همین دستگاه", "devices_with_own_settings", 'S.admin === "device" ? "devices"'):
        assert needle in app, needle
    guide = (ROOT / "backend" / "app" / "admin_guide.js").read_text(encoding="utf-8")
    for needle in ('id: "central-device-settings"', '"central:device:settings"', "**برگشت به مقدار گروه**",
                   "**Use the group's value**", "central.device_setting"):
        assert needle in guide, needle
