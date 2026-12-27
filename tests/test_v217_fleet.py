"""2.17 review items 88 and 99: upgrading devices from the console in waves, and a group's roles, destinations and
antivirus choices."""

from __future__ import annotations

import datetime as dt
import json
import shutil
from types import SimpleNamespace

import pytest

from backend.app import backups, privileged
from backend.app.central import agent as ag
from backend.app.central import monitor, rollouts, shared, upgrade
from backend.app.config import get_config_manager
from backend.app.db import (
    AuditLog, CentralDevice, RoleProfile, ScannerEngine, StorageDestination, TransferSession, get_session_factory)
from backend.app.privileged import HelperResult
from backend.app.scanners.registry import check_fail_closed_gate
from tests.test_v25_central import _connect, _device, _group, central, kiosk  # noqa: F401 (fixtures)
from tests.test_v217_deploy import release  # noqa: F401 (fixture)


# ================================================================================================ 88: waves
@pytest.fixture
def fleet(env_ctx, monkeypatch):
    """Six connected devices, only on paper, and a release on the console."""
    rollouts._save("release.json", {"version": "9.0.0", "sha256": "a" * 64, "size": 10, "uploaded_at": "", "uploaded_by": "x"})
    rollouts.release_file().write_bytes(b"0123456789")
    ids = []
    with get_session_factory()() as db:
        for n in range(6):
            d = CentralDevice(device_id=f"kmav-dev{n:05d}", name=f"K{n}", role="kiosk", status="active", last_seen_at=rollouts._now(),
                              facts_json=json.dumps({"version": "2.17.0", "ready": True, "can_upgrade": n != 5}))
            db.add(d)
            db.flush()
            ids.append(d.id)
        db.commit()

    def report(n: int, **facts):
        f = {"version": "2.17.0", "ready": True, "can_upgrade": True, **facts}
        with get_session_factory()() as db:
            d = db.get(CentralDevice, ids[n])
            d.facts_json, d.last_seen_at = json.dumps(f), rollouts._now()
            out = rollouts.checkin(db, d, f)
            monitor.commit(db)
            return out

    def start(**kw):
        with get_session_factory()() as db:
            return rollouts.api_start(rollouts.StartIn(**{"devices": ids, "canary": [ids[2]], "batch": 2, "soak_minutes": 30, **kw}),
                                      SimpleNamespace(username="admin"), db)

    def act(a):
        with get_session_factory()() as db:
            return rollouts.api_action(rollouts.ActionIn(action=a), SimpleNamespace(username="admin"), db)

    def states():
        ro = rollouts._load("rollout.json")
        return "".join({"pending": "p", "offered": "o", "waiting": "w", "downloading": "l", "installing": "i", "done": "D", "failed": "F",
                        "skipped": "s"}[ro["devices"][str(i)]["state"]] if str(i) in ro["devices"] else "-" for i in ids)

    def later(minutes: int):
        real = dt.datetime.now(dt.timezone.utc)
        monkeypatch.setattr(rollouts, "_now", lambda: real + dt.timedelta(minutes=minutes))
        with get_session_factory()() as db:
            for d in db.query(CentralDevice).all():
                d.last_seen_at = real
            db.commit()
            rollouts.tick(db)

    return SimpleNamespace(ids=ids, report=report, start=start, act=act, states=states, later=later)


def _ops(offer, state, **kw):
    return {"upgrade": {"id": offer["id"], "state": state, **kw}}


def test_the_trial_device_first_then_batches(fleet):
    v = fleet.start()
    assert [c["why_not"] for c in v["candidates"]] == ["", "", "", "", "", "no_key"]
    assert fleet.states() == "ppopp-"
    assert fleet.report(0) is None, "not its turn"
    offer = fleet.report(2)
    assert offer["version"] == "9.0.0" and offer["sha256"] == "a" * 64
    fleet.report(2, **_ops(offer, "installing"))
    assert fleet.states() == "ppipp-"
    fleet.report(2, version="9.0.0", **_ops(offer, "installing"))
    assert fleet.states() == "ppipp-", "runs the new version, but root is not finished"
    fleet.report(2, version="9.0.0", **_ops(offer, "done"))
    assert fleet.states() == "ppDpp-", "the others wait until it has worked for a while"
    fleet.later(31)
    assert fleet.states() == "ooDpp-"
    for n in (0, 1):
        fleet.report(n, version="9.0.0")
    fleet.later(70)
    assert fleet.states() == "DDDoo-"
    for n in (3, 4):
        fleet.report(n, version="9.0.0")
    fleet.later(80)
    assert rollouts._load("rollout.json")["state"] == "done"


def test_a_failed_device_stops_everything(fleet):
    fleet.start()
    offer = fleet.report(2)
    fleet.report(2, **_ops(offer, "failed", error="REFUSED: no space"))
    ro = rollouts._load("rollout.json")
    assert ro["state"] == "stopped" and fleet.states() == "ppFpp-"
    with get_session_factory()() as db:
        a = db.query(monitor.CentralAlert).filter_by(kind="rollout_stopped", status="open").one()
        assert json.loads(a.detail_json)["device"] == "K2"
    fleet.later(500)
    assert fleet.states() == "ppFpp-"
    with pytest.raises(rollouts.HTTPException):
        fleet.act("continue")
    fleet.act("retry")
    fleet.later(600)
    again = fleet.report(2)
    assert again and again["id"] != offer["id"], "a new try, so the device does not answer with the old failure"
    fleet.report(2, **_ops(offer, "failed", error="old"))
    assert fleet.states()[2] == "o"
    with get_session_factory()() as db:
        assert not db.query(monitor.CentralAlert).filter_by(kind="rollout_stopped", status="open").count()
    fleet.act("cancel")
    assert set(fleet.states()) == {"s", "-"} and rollouts._load("rollout.json")["state"] == "cancelled"


def test_a_device_that_is_installing_still_finishes_after_cancel(fleet):
    fleet.start()
    fleet.report(2, **_ops(fleet.report(2), "installing"))
    fleet.act("cancel")
    assert fleet.states()[2] == "i"
    assert fleet.report(2, version="9.0.0") is None
    assert fleet.states()[2] == "D" and rollouts._load("rollout.json")["state"] == "cancelled"


def test_silence_and_not_ready_count_as_failures(fleet):
    fleet.start()
    offer = fleet.report(2)
    fleet.report(2, **_ops(offer, "installing"))
    fleet.later(91)
    assert fleet.states() == "ppFpp-" and "TIMEOUT" in rollouts._load("rollout.json")["devices"][str(fleet.ids[2])]["error"]
    fleet.act("retry")
    fleet.report(2, version="9.0.0", ready=False, problems=["no_engine"])
    assert rollouts._load("rollout.json")["state"] == "running"
    fleet.later(200)
    fleet.report(2, version="9.0.0", ready=False, problems=["no_engine"])
    assert "NOT_READY: no_engine" in rollouts._load("rollout.json")["devices"][str(fleet.ids[2])]["error"]
    fleet.report(2, version="9.0.0", ready=True)
    assert fleet.states()[2] == "D", "it recovered"
    fleet.act("continue")


def test_offline_devices_wait_for_their_turn(fleet):
    with get_session_factory()() as db:
        db.get(CentralDevice, fleet.ids[2]).last_seen_at = rollouts._now() - dt.timedelta(days=3)
        db.commit()
    fleet.start()
    assert fleet.states() == "opppp-", "the trial device is off: the next one online tries it"


# ------------------------------------------------------------------------------------- the device's side
@pytest.fixture
def device(central, kiosk, monkeypatch, tmp_path):  # noqa: F811
    import hashlib

    blob = b"release" * 1000
    d = _connect(central, kiosk, None, "Upgrader")
    dev = _device(central, d["device_id"])
    there = central.central_dir / "release"  # the console is a process of its own
    shutil.rmtree(there, ignore_errors=True)
    there.mkdir()
    (there / "release.json").write_text(json.dumps({"version": "9.0.0", "sha256": hashlib.sha256(blob).hexdigest(), "size": len(blob)}))
    (there / "release.tar.gz").write_bytes(blob)
    monkeypatch.setattr(upgrade, "able", lambda: True)
    monkeypatch.setattr(backups, "OPS_DIR", tmp_path / "ops")
    (tmp_path / "ops").mkdir()
    calls: list = []
    answer = {"res": HelperResult(0, json.dumps({"id": "op1", "state": "running"}), "")}

    def helper(op, args, timeout=60, stdin=None):
        if op != "sys.upgrade":
            return HelperResult(0, "{}", "")
        from pathlib import Path

        calls.append((args, Path(args[0]).read_bytes() == blob))
        return answer["res"]

    monkeypatch.setattr(privileged, "run_privileged", helper)
    ran: list = []
    monkeypatch.setattr(upgrade, "handle", lambda offer: ran.append(upgrade.run(offer)) if offer else None)
    ag.run_once()  # reports can_upgrade
    ro = central.ok("POST", "/api/central/rollout/start", json={"devices": [dev["id"]], "soak_minutes": 0})
    assert ro["rollout"]["state"] == "running"
    return SimpleNamespace(central=central, calls=calls, answer=answer, ran=ran, ops=tmp_path / "ops/upgrade.json")


def _state(device) -> dict:
    return device.central.ok("GET", "/api/central/rollout")["rollout"]["devices"][0]


def test_a_device_downloads_installs_and_reports(device):
    ag.run_once()
    assert device.ran == ["installing"] and device.calls[0][1] is True
    assert not list(upgrade._dir().iterdir()), "the download does not stay"
    ok, why, _ = check_fail_closed_gate()
    assert not ok and why.startswith("UPGRADING")
    ag.run_once()
    assert _state(device)["state"] == "installing"
    device.ops.write_text(json.dumps({"id": "op1", "state": "failed", "message": "[ERROR] rolled back"}))
    ag.run_once()
    assert _state(device)["state"] == "failed" and "rolled back" in _state(device)["error"]
    assert not upgrade.in_progress()
    assert device.ran == ["installing"], "not again by itself"
    kinds = [a["kind"] for a in device.central.ok("GET", "/api/central/alerts")]
    assert "rollout_stopped" in kinds


def test_a_device_waits_for_a_running_transfer(device):
    with get_session_factory()() as db:
        db.add(TransferSession(id="s-busy", username="u", project_name="p", status="running"))
        db.commit()
    ag.run_once()
    assert device.ran == ["waiting"] and not device.calls
    ag.run_once()
    assert _state(device)["state"] == "waiting" and _state(device)["why"] == "busy"
    with get_session_factory()() as db:
        db.query(TransferSession).filter_by(id="s-busy").delete()
        db.commit()
    ag.run_once()
    assert device.calls


def test_a_refused_release_is_reported(device):
    device.answer["res"] = HelperResult(2, "", "refused: NO_KEY: this device has no release key yet")
    ag.run_once()
    ag.run_once()
    assert _state(device)["state"] == "failed" and "NO_KEY" in _state(device)["error"]


@pytest.mark.parametrize("hours,hour,want", [(None, 12, True), ([22, 5], 23, True), ([22, 5], 4, True), ([22, 5], 5, False), ([1, 3], 2, True), ([1, 3], 3, False)])
def test_hours(hours, hour, want):
    assert upgrade.in_hours(hours, dt.datetime(2026, 12, 26, hour, 30)) is want


def test_bad_offers_are_ignored(env_ctx, monkeypatch):
    monkeypatch.setattr(upgrade.threading, "Thread", lambda **k: pytest.fail("started"))
    for o in (None, [], {"id": "x-1", "version": "../9", "sha256": "a" * 64}, {"id": "x-1", "version": "9.0.0", "sha256": "zz"}):
        upgrade.handle(o)


def test_only_a_signed_release_is_taken(env_ctx, release, monkeypatch):  # noqa: F811
    from tests.test_v217_deploy import BIN, _pack, _tool

    monkeypatch.setenv("KIOSK_MAV_RELEASE_KEYS", str(release["keys"]))
    rollouts._dir().mkdir(parents=True)

    def take(name: str) -> str:
        try:
            return str(rollouts.take_release(_pack(release["root"], rollouts._dir() / name), "f" * 64, "admin")["version"])
        except rollouts.ReleaseRejected as exc:
            return exc.code

    assert take("u1.tar.gz") == "NO_KEY_RELEASE"
    release["sign"]()
    _tool(BIN / "kiosk-mav-release", "trust", str(release["root"]), env=release["env"])
    assert take("s.tar.gz") == "9.0.0"
    (release["root"] / "RELEASE.sig").unlink()
    assert take("u2.tar.gz") == "NOT_SIGNED"
    assert not [p for p in rollouts._dir().iterdir() if p.name.startswith(".")]


def test_the_release_is_only_for_devices(central):  # noqa: F811
    assert central.api("GET", "/api/agent/v1/release").status_code in (401, 403, 404)
    r = central.api("POST", "/api/central/rollout/release", content=b"x" * 100)
    assert r.status_code == 400 and r.json()["detail"]["code"] in ("NO_KEY_RELEASE", "BAD_RELEASE")


# ================================================================================================ 99: shared objects
def _setup_objects():
    with get_session_factory()() as db:
        cm = get_config_manager()
        cm.set_secret("dest_pw_x", "s3cret-smb")
        db.query(StorageDestination).delete()
        d = StorageDestination(name="Archive", driver="smb", enabled=True, is_default=True, path_template="{date}/{username}",
                               config_json=json.dumps({"host": "nas", "share": "in", "username": "svc", "password_secret_ref": "dest_pw_x"}))
        db.add(d)
        db.flush()
        db.add(RoleProfile(name="graphic", display_name="گرافیک", max_file_size_mb=900, allowed_extensions_json='["psd","jpg"]',
                           allowed_destination_ids_json=json.dumps([d.id])))
        db.query(ScannerEngine).delete()
        db.add(ScannerEngine(name="Clam", engine_type="clamav", enabled=True, required=True, max_db_age_hours=48))
        db.commit()


def _take(central, kiosk, monkeypatch, **kw):  # noqa: F811
    from backend.app.central import commands

    g = _group(central, "Shared", **kw)
    d = _connect(central, kiosk, g["id"], "Master")
    dev = _device(central, d["device_id"])
    cid = central.ok("POST", f"/api/central/groups/{g['id']}/setup/take",
                     json={"device": dev["id"], "parts": ["destinations", "roles", "engines"], "passwords": True})["id"]
    assert commands.poll_once(0) == 1
    c = central.ok("GET", f"/api/central/commands/{cid}")
    assert c["status"] == "done", c
    g = next(x for x in central.ok("GET", "/api/central/groups") if x["id"] == g["id"])
    return g, dev


def test_a_group_takes_the_setup_of_a_device_and_gives_it_to_others(central, kiosk, monkeypatch):  # noqa: F811
    _setup_objects()
    g, dev = _take(central, kiosk, monkeypatch, auto_remediate=True)
    draft = g["shared_draft"]
    assert not g["shared"] and draft["destinations"][0]["has_password"] and "s3cret" not in json.dumps(g)
    role = next(r for r in draft["roles"] if r["name"] == "graphic")
    assert role["destinations"] == ["Archive"] and "is_admin" not in role
    assert b"s3cret" not in next(central.base.rglob("*.db")).read_bytes()
    draft["roles"] = [role]
    r = central.ok("PUT", f"/api/central/groups/{g['id']}/setup", json={"setup": draft})
    assert r["shared"]["destinations"][0]["has_password"] and not r["shared_draft"]
    # "another device": the same database with other values
    with get_session_factory()() as db:
        ro = db.query(RoleProfile).filter_by(name="graphic").one()
        ro.max_file_size_mb, ro.allowed_destination_ids_json = 5, "[]"
        db.query(StorageDestination).filter_by(name="Archive").delete()
        db.query(ScannerEngine).filter_by(name="Clam").one().max_db_age_hours = 900
        db.commit()
    assert ag.run_once()["status"] == "applied"
    with get_session_factory()() as db:
        ro = db.query(RoleProfile).filter_by(name="graphic").one()
        de = db.query(StorageDestination).filter_by(name="Archive").one()
        assert ro.max_file_size_mb == 900 and json.loads(ro.allowed_destination_ids_json) == [de.id]
        assert get_config_manager().get_secret(json.loads(de.config_json)["password_secret_ref"]) == "s3cret-smb"
        assert db.query(ScannerEngine).filter_by(name="Clam").one().max_db_age_hours == 48
        assert "s3cret" not in "".join(a.details_json or "" for a in db.query(AuditLog).all())
    assert ag.compliance() == [] and "s3cret" not in (ag.agent_dir() / "state.json").read_text()
    # a local change is a difference, and is put back because the group says so
    with get_session_factory()() as db:
        db.query(RoleProfile).filter_by(name="graphic").one().max_file_size_mb = 7
        db.commit()
    assert ag.compliance() == [{"key": "shared.roles.graphic.max_file_size_mb", "profile": 900, "device": 7}]
    ag.run_once()
    assert ag.compliance() == []


def test_lockdown_protects_the_groups_objects(central, kiosk, monkeypatch):  # noqa: F811
    _setup_objects()
    g, _dev = _take(central, kiosk, monkeypatch, lockdown="normal")
    central.ok("PUT", f"/api/central/groups/{g['id']}/setup", json={"setup": g["shared_draft"]})
    assert ag.run_once()["status"] == "applied"
    with get_session_factory()() as db:
        rid = db.query(RoleProfile).filter_by(name="graphic").one().id
        did = db.query(StorageDestination).filter_by(name="Archive").one().id
    c, h = kiosk["client"], kiosk["headers"]
    monkeypatch.setattr(ag, "admin_lockdown_denial", lambda *_a: None)
    for method, url, body in (("PUT", f"/api/admin/roles/{rid}", {"max_file_size_mb": 1}), ("DELETE", f"/api/admin/roles/{rid}", None),
                              ("PUT", f"/api/destinations/{did}", {"enabled": False}), ("DELETE", f"/api/destinations/{did}", None)):
        r = c.request(method, url, json=body, headers=h)
        assert r.status_code == 409 and r.json()["detail"]["code"] == "CENTRALLY_MANAGED", (method, url, r.text)
    r = c.put(f"/api/admin/roles/{rid}", json={"max_file_size_mb": 900}, headers=h)
    assert r.status_code == 200, "the same value again is not a change"


def test_what_a_device_cannot_take_is_reported_once(central, kiosk, monkeypatch):  # noqa: F811
    _setup_objects()
    g, dev = _take(central, kiosk, monkeypatch, auto_remediate=True)
    central.ok("PUT", f"/api/central/groups/{g['id']}/setup", json={"setup": g["shared_draft"]})
    with get_session_factory()() as db:
        db.query(ScannerEngine).delete()
        db.commit()
    assert ag.run_once()["status"] == "applied"
    for _ in range(2):
        ag.run_once()
    d = _device(central, dev["device_id"])
    assert [x["key"] for x in d["compliance"]] == ["shared.engines.Clam"]
    with get_session_factory()() as db:
        assert not db.query(AuditLog).filter_by(action="agent.drift_corrected").count()


def test_bad_setups_are_refused():
    ok = {"roles": [{"name": "a", "destinations": ["X"]}], "destinations": [{"name": "Xy", "driver": "local"}]}
    for bad in (ok, {"roles": [{"name": "../x"}]}, {"roles": [{"name": "a"}, {"name": "a"}]}, {"destinations": [{"name": "Xy", "driver": "ftp"}]},
                {"engines": [{"engine_type": "clamav", "priority": 0}]}, [1]):
        with pytest.raises(shared.SharedError):
            shared.clean(bad)
    doc = shared.clean({"destinations": [{"name": "Xy", "driver": "smb", "config": {"host": "h", "password": "p", "password_secret_ref": "r", "x": {}}}],
                        "roles": [{"name": "a", "is_admin": True}]})
    assert doc["destinations"][0]["config"] == {"host": "h"} and "is_admin" not in doc["roles"][0]


def test_an_answer_nobody_asked_for_is_refused(central, kiosk):  # noqa: F811
    _connect(central, kiosk, None, "Liar")
    code, _ = ag._call("POST", "/api/agent/v1/setup", {"command": 12345, "setup": {}})
    assert code == 404
