"""2.14.0: engine licences and installers on the central console need nothing handed over again: input slots,
refresh builds from the last published image, cancel, licence status and alerts, next licence, installer download
with progress and cancel, helper operations, recipes, UI, guide and docs."""

from __future__ import annotations

import hashlib
import http.server
import importlib.machinery
import importlib.util
import json
import threading
import time
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

ESET_LIC = ["Status: Activated", "Public Id: 3AB-123-XYZ", "License Id: 1234", "Validity: 2027-01-05",
            "Seat name: kmav"]
KESL_LIC = ["Active key information:", "Key: 1A2B3C", "Expiration date: 2027-03-31", "Key status: Valid",
            "Reserve key information:", "Key: 9Z8Y7X", "Expiration date: 2028-03-31"]


def _load(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


@pytest.fixture()
def keyfile(tmp_path, monkeypatch):
    monkeypatch.setenv("KIOSK_MAV_MANIFEST_KEY_FILE", str(tmp_path / "signing.key"))


def _fake_helper(calls, licence=None, fail=None):
    from backend.app import privileged

    def fake(op, args, timeout=60, stdin=None):
        calls.append((op, list(args), sorted(p.name for p in Path(args[-1]).iterdir()) if op in ("engine.build", "engine.refresh") and Path(args[-1]).is_dir() else None))
        if op in ("engine.build", "engine.refresh"):
            if fail:
                return privileged.HelperResult(1, f"KMAV-ENGINE-ERROR {fail}\n", "")
            out = Path(args[1])
            out.mkdir(parents=True)
            blob = f"img-{len(calls)}".encode()
            (out / "image.tar.gz").write_bytes(blob)
            (out / "build.json").write_text(json.dumps({
                "engine": {"name": "ESET Server Security", "vendor": "ESET", "version": "13.2.53.0"},
                "db": {"version": "34354", "built_at": "2026-12-19T00:00:00+00:00"},
                "image": {"ref": "kmav-engine-eset-x", "digest": "sha256:" + hashlib.sha256(blob).hexdigest()},
                "resources": {"memory_mb": 2048}, "licence_status": licence or []}))
            return privileged.HelperResult(0, "KMAV-BUILD {}\n", "")
        if op == "engine.cancel-build":
            return privileged.HelperResult(0, "{}", "")
        return privileged.HelperResult(1, "", "unexpected " + op)

    return fake


def _publish(engines, pack="eset", licence=None):
    from backend.app.enginepack import containers  # noqa: F401

    img = engines.root() / "img.tar.gz"
    engines.root().mkdir(parents=True, exist_ok=True)
    img.write_bytes(b"first image")
    built = {"engine": {"name": "ESET Server Security", "vendor": "ESET", "version": "13.2.53.0"},
             "db": {"version": "34350"},
             "image": {"ref": "x", "digest": "sha256:" + hashlib.sha256(b"first image").hexdigest()},
             "resources": {"memory_mb": 2048}, "licence_status": licence or []}
    return engines.publish(pack, built, img, "admin")


def _file(tmp_path, name, data=b"x"):
    f = tmp_path / name
    f.write_bytes(data)
    return f


# ------------------------------------------------------------------------------------------ slots
def test_upload_replaces_only_its_own_slot(env_ctx, tmp_path):
    from backend.app.central import engines

    engines.save_inputs("eset", [("efs.x86_64.bin", _file(tmp_path, "a")), ("license_product.lf", _file(tmp_path, "b")),
                                 ("modules.tgz", _file(tmp_path, "c"))])
    assert engines.kept_inputs("eset") == ["efs.x86_64.bin", "license_product.lf", "modules.tgz"]
    d = engines.save_inputs("eset", [("key.txt", _file(tmp_path, "k", b"AAAA-BBBB-CCCC-DDDD-EEEE"))])
    # the licence slot (*.lf, key.txt) is replaced; the installer and the seed stay; the build gets all of them
    assert engines.kept_inputs("eset") == ["efs.x86_64.bin", "key.txt", "modules.tgz"]
    assert sorted(p.name for p in d.iterdir()) == ["efs.x86_64.bin", "key.txt", "modules.tgz"]
    assert engines.inputs_by_slot("eset") == {"installer": ["efs.x86_64.bin"], "licence": ["key.txt"], "seed": ["modules.tgz"]}
    assert engines.missing_slots("eset") == []
    engines.save_inputs("eset", [("efs.x86_64-13.3.bin", _file(tmp_path, "n"))])
    assert engines.kept_inputs("eset") == ["efs.x86_64-13.3.bin", "key.txt", "modules.tgz"]
    for bad in ("reserve-x.lf", "reserve.txt", "a b"):
        with pytest.raises(engines.BuildRejected):
            engines.save_inputs("eset", [(bad, _file(tmp_path, "z"))])


def test_every_licensed_recipe_declares_slots_and_refresh():
    for pack in ("eset", "kesl", "mdatp"):
        r = json.loads((ROOT / "system/engines" / pack / "recipe.json").read_text(encoding="utf-8"))
        assert {"installer", "licence"} <= set(r["inputs"]), pack
        assert "installer_download" in r and "magic" in r["installer_download"], pack
    eset = json.loads((ROOT / "system/engines/eset/recipe.json").read_text(encoding="utf-8"))
    assert eset["reserve"] == "console" and eset["installer_download"]["url"].startswith("https://download.eset.com/")
    kesl = json.loads((ROOT / "system/engines/kesl/recipe.json").read_text(encoding="utf-8"))
    assert kesl["reserve"] == "vendor" and kesl["installer_download"]["url"] == ""
    for pack in ("eset", "kesl"):
        sh = (ROOT / "system/engines" / pack / "refresh.sh").read_text(encoding="utf-8")
        assert sh.startswith("#!/bin/bash") and "set -euo pipefail" in sh and "\r\n" not in sh
        assert "KMAV-ENGINE-VERSION" in sh and "KMAV-LICENCE " in sh and "KMAV-STEP " in sh
        assert "KMAV-LICENCE " in (ROOT / "system/engines" / pack / "build.sh").read_text(encoding="utf-8")
    k = (ROOT / "system/engines/kesl/refresh.sh").read_text(encoding="utf-8")
    assert "--add-reserve-key" in k and "--add-active-key" in k and "--start-task 6" in k
    assert "--add-reserve-key" in (ROOT / "system/engines/kesl/build.sh").read_text(encoding="utf-8")
    e = (ROOT / "system/engines/eset/refresh.sh").read_text(encoding="utf-8")
    assert "upd --update" in e and "lic -f" in e and "lic -k" in e and "efs*.bin" not in e  # nothing is installed


# ------------------------------------------------------------------------------------------ licence parsing
def test_parse_eset_and_kesl_licences():
    from backend.app.central import licences

    e = licences.parse("eset", ESET_LIC)
    assert e["status"] == "Activated" and e["active"] is True and e["expires"] == "2027-01-05"
    assert licences.parse("eset", ["Status: Not activated"])["active"] is False
    k = licences.parse("kesl", KESL_LIC)
    assert k["expires"] == "2027-03-31" and k["active"] is True and k["reserve"] == {"expires": "2028-03-31"}
    k2 = licences.parse("kesl", ["Active key information:", "Expiration date: 31.03.2027", "Reserve key information: none"])
    assert k2["expires"] == "2027-03-31" and k2["reserve"] is None
    assert licences.parse("kesl", []) == {} and licences.parse("eset", ["garbage"]) == {}
    assert licences.days_left({"expires": "2027-01-05"}, date(2026, 12, 20)) == 16
    assert [licences.stage(d) for d in (40, 30, 20, 14, 8, 7, 2, 1, 0, -3)] == [-1, 30, 30, 14, 14, 7, 7, 1, 0, 0]


def test_publish_keeps_the_licence_with_the_engine(env_ctx, keyfile):
    from backend.app.central import engines, licences

    m = _publish(engines, licence=ESET_LIC)
    assert m["licence"]["expires"] == "2027-01-05" and m["licence"]["raw"][0] == "Status: Activated"
    v = licences.view(engines.info("eset"))
    assert v["expires"] == "2027-01-05" and isinstance(v["days_left"], int)
    m2 = _publish(engines)  # a build that reported nothing keeps what is known
    assert m2["licence"]["expires"] == "2027-01-05"
    st = {e["pack_id"]: e for e in engines.status()}["eset"]
    assert st["licence"]["expires"] == "2027-01-05" and st["licensed"] and st["can_refresh"] and st["reserve"] == "console"
    assert st["installer"]["url"].startswith("https://download.eset.com/") and st["slots"] == ["installer", "licence", "seed"]


# ------------------------------------------------------------------------------------------ refresh / cancel
def test_refresh_starts_from_the_published_image_without_installer(env_ctx, keyfile, monkeypatch):
    from backend.app import privileged
    from backend.app.central import engines

    with pytest.raises(engines.BuildRejected, match="from scratch once"):
        engines.start_build("eset", None, "kept", "admin", mode="refresh")
    _publish(engines)
    calls: list = []
    monkeypatch.setattr(privileged, "run_privileged", _fake_helper(calls, licence=ESET_LIC))
    engines.start_build("eset", None, "kept", "admin", mode="refresh")
    engines._running["eset"].join(30)
    op, args, given = calls[0]
    assert op == "engine.refresh" and args[0] == "eset" and given == []  # no installer, no licence handed over
    assert "/.base-eset-" in args[2]
    st = {e["pack_id"]: e for e in engines.status()}["eset"]
    assert st["build"]["state"] == "done" and st["build"]["mode"] == "refresh" and st["published"]["serial"] == 2
    assert st["published"]["mode"] == "refresh" and st["published"]["licence"]["expires"] == "2027-01-05"
    assert not list(engines.root().glob(".base-*")) and not list(engines.root().glob(".in-*"))


def test_scheduled_refresh_failure_falls_back_to_a_full_build(env_ctx, keyfile, monkeypatch, tmp_path):
    from backend.app import privileged
    from backend.app.central import engines

    _publish(engines)
    engines.save_inputs("eset", [("efs.x86_64.bin", _file(tmp_path, "a")), ("key.txt", _file(tmp_path, "k"))])
    calls: list = []
    state = {"n": 0}
    ok = _fake_helper(calls)
    bad = _fake_helper(calls, fail="ESET update server unreachable")

    def fake(op, args, timeout=60, stdin=None):
        state["n"] += 1
        return (bad if op == "engine.refresh" else ok)(op, args, timeout, stdin)

    monkeypatch.setattr(privileged, "run_privileged", fake)
    engines.start_build("eset", None, "kept", "schedule", mode="refresh")
    for _ in range(100):
        t = engines._running.get("eset")
        if t:
            t.join(5)
        if [c[0] for c in calls] == ["engine.refresh", "engine.build"] and "eset" not in engines._running:
            break
        time.sleep(0.05)
    assert [c[0] for c in calls] == ["engine.refresh", "engine.build"]
    assert calls[1][2] == ["efs.x86_64.bin", "key.txt"]
    assert {e["pack_id"]: e for e in engines.status()}["eset"]["build"]["state"] == "done"


def test_cancel_build_deletes_the_build_container(env_ctx, keyfile, monkeypatch):
    from backend.app import privileged
    from backend.app.central import engines

    _publish(engines)
    gate = threading.Event()
    calls: list = []

    def fake(op, args, timeout=60, stdin=None):
        calls.append(op)
        if op == "engine.refresh":
            gate.wait(10)
            return privileged.HelperResult(1, "KMAV-ENGINE-ERROR incus exec: instance not found\n", "")
        if op == "engine.cancel-build":
            gate.set()
            return privileged.HelperResult(0, "{}", "")
        raise AssertionError(op)

    monkeypatch.setattr(privileged, "run_privileged", fake)
    assert engines.cancel_build("eset", "admin") is False  # nothing runs
    engines.start_build("eset", None, "kept", "admin", mode="refresh")
    time.sleep(0.1)
    assert engines.cancel_build("eset", "admin") is True
    engines._running.get("eset") and engines._running["eset"].join(10)
    job = {e["pack_id"]: e for e in engines.status()}["eset"]["build"]
    assert job["state"] == "cancelled" and "nothing was published" in job["message"]
    assert engines.info("eset")["serial"] == 1 and "engine.cancel-build" in calls


def test_tick_refreshes_or_downloads_first(env_ctx, keyfile, monkeypatch):
    from backend.app.central import engines, vendorfetch

    _publish(engines)
    engines.set_schedule("eset", True, 3, 1, "kept")  # allowed: a published image can be refreshed
    at3 = datetime(2026, 12, 14, 3, 5, tzinfo=timezone.utc)
    seen = []
    monkeypatch.setattr(vendorfetch, "start", lambda pid, by, force=False, then_build=False: seen.append(("dl", pid, by, then_build)))
    monkeypatch.setattr(engines, "start_build", lambda pid, inp, src, actor, mode="full": seen.append(("build", pid, inp, mode)))
    assert engines.tick(at3) == ["eset"] and seen == [("dl", "eset", "schedule", True)]
    seen.clear()
    vendorfetch.set_source("eset", "", True)
    assert engines.tick(at3 + timedelta(days=1)) == ["eset"] and seen == [("build", "eset", None, "refresh")]


# ------------------------------------------------------------------------------------------ licences from the admin
def test_new_current_licence_is_activated_at_once_without_installer(env_ctx, keyfile, monkeypatch, tmp_path):
    from backend.app import privileged
    from backend.app.central import engines, licences

    _publish(engines)
    engines.save_inputs("eset", [("efs.x86_64.bin", _file(tmp_path, "a")), ("license_product.lf", _file(tmp_path, "b"))])
    calls: list = []
    monkeypatch.setattr(privileged, "run_privileged", _fake_helper(calls, licence=ESET_LIC))
    with pytest.raises(licences.LicenceRejected):
        licences.set_current("eset", [], "bad key!", "admin")
    with pytest.raises(licences.LicenceRejected):
        licences.set_current("eset", [("efs.bin", _file(tmp_path, "x"))], "", "admin")
    with pytest.raises(licences.LicenceRejected):
        licences.set_current("yara", [], "AAAA-BBBB-CCCC", "admin")
    r = licences.set_current("eset", [], "AAAA-BBBB-CCCC-DDDD-EEEE", "admin")
    assert r == {"which": "current", "build": "refresh"}
    engines._running["eset"].join(30)
    assert calls[0][0] == "engine.refresh" and calls[0][2] == ["key.txt"]  # only the licence goes into the refresh
    assert engines.kept_inputs("eset") == ["efs.x86_64.bin", "key.txt"]  # the .lf was replaced, the installer kept
    assert (engines.kept_inputs_dir("eset") / "key.txt").read_text().strip() == "AAAA-BBBB-CCCC-DDDD-EEEE"


def test_next_licence_eset_kept_kesl_reserve_key(env_ctx, keyfile, monkeypatch, tmp_path):
    from backend.app import privileged
    from backend.app.central import engines, licences

    calls: list = []
    monkeypatch.setattr(privileged, "run_privileged", _fake_helper(calls, licence=KESL_LIC))
    _publish(engines)
    assert licences.set_next("eset", [("next.lf", _file(tmp_path, "n"))], "", "admin")["build"] == "stored"
    assert engines.next_licence("eset") == ["next.lf"] and calls == []
    _publish(engines, "kesl")
    assert licences.set_next("kesl", [("next.key", _file(tmp_path, "k"))], "", "admin")["build"] == "refresh"
    engines._running["kesl"].join(30)
    assert calls[0][0] == "engine.refresh" and calls[0][2] == ["reserve-next.key"]
    # a full build of KESL also gets the next licence as its reserve key
    engines.save_inputs("kesl", [("kesl_12.deb", _file(tmp_path, "d")), ("a.key", _file(tmp_path, "a"))])
    assert sorted(p.name for p in engines.kept_copy("kesl").iterdir()) == ["a.key", "kesl_12.deb", "reserve-next.key"]
    licences.clear_next("kesl", "admin")
    assert engines.next_licence("kesl") == []


def test_kesl_switch_to_reserve_moves_next_to_current(env_ctx, keyfile):
    from backend.app.central import engines, licences

    _publish(engines, "kesl", licence=KESL_LIC)
    d = engines.next_licence_dir("kesl")
    d.mkdir(parents=True)
    (d / "next.key").write_text("k")
    prev = engines.info("kesl")
    meta = dict(prev, licence=licences.parse("kesl", ["Active key information:", "Expiration date: 2028-03-31",
                                                      "Reserve key information: none"]))
    licences.after_publish("kesl", prev, meta)
    assert engines.next_licence("kesl") == [] and "next.key" in engines.kept_inputs("kesl")


# ------------------------------------------------------------------------------------------ alerts and automatic steps
def _alert(db):
    from backend.app.db import CentralAlert

    return db.query(CentralAlert).filter(CentralAlert.kind == "engine_licence").order_by(CentralAlert.id.desc()).first()


def test_licence_alert_steps_and_eset_switch_to_next(env_ctx, keyfile, monkeypatch, tmp_path):
    from backend.app.central import engines, licences
    from backend.app.db import get_session_factory

    _publish(engines, licence=ESET_LIC)  # expires 2027-01-05
    db = get_session_factory()()
    try:
        started = []
        monkeypatch.setattr(engines, "start_build", lambda pid, inp, src, actor, mode="full": started.append((pid, mode, actor, sorted(p.name for p in inp.iterdir()) if inp else None)))
        res = licences.tick(db, datetime(2026, 11, 1, tzinfo=timezone.utc), force=True)
        assert res["alerts"] == [] and _alert(db) is None  # 65 days left: nothing
        licences.tick(db, datetime(2026, 12, 20, tzinfo=timezone.utc), force=True)
        a = _alert(db)
        assert a.status == "open" and a.severity == "warning" and json.loads(a.detail_json)["stage"] == 30
        assert json.loads(a.detail_json)["engines"][0]["days_left"] == 16
        a.status = "acknowledged"
        db.commit()
        licences.tick(db, datetime(2026, 12, 21, tzinfo=timezone.utc), force=True)
        assert _alert(db).status == "acknowledged"  # same step: stays quiet
        licences.tick(db, datetime(2026, 12, 23, tzinfo=timezone.utc), force=True)
        a = _alert(db)
        assert a.status == "open" and json.loads(a.detail_json)["stage"] == 14  # next step asks again
        licences.tick(db, datetime(2026, 12, 30, tzinfo=timezone.utc), force=True)
        assert _alert(db).severity == "critical"
        assert started == []
        # a day before the end: the next licence becomes the current one and is activated in a refresh
        d = engines.next_licence_dir("eset")
        d.mkdir(parents=True)
        (d / "renewed.lf").write_text("lf")
        res = licences.tick(db, datetime(2027, 1, 4, 6, tzinfo=timezone.utc), force=True)
        assert res["actions"] == {"eset": "refresh"} and started == [("eset", "refresh", "licence", ["renewed.lf"])]
        assert engines.next_licence("eset") == [] and "renewed.lf" in engines.kept_inputs("eset")
        # without a next licence, a day before the end a refresh reads a renewal made under the same key
        started.clear()
        res = licences.tick(db, datetime(2027, 1, 4, 20, tzinfo=timezone.utc), force=True)
        assert started == [("eset", "refresh", "licence", None)]
        # the renewal arrives: the alert clears by itself
        m = engines.info("eset")
        m["licence"]["expires"] = "2028-01-05"
        engines._write(engines._meta_file("eset"), m)
        licences.tick(db, datetime(2027, 1, 5, tzinfo=timezone.utc), force=True)
        assert _alert(db).status == "resolved"
        assert licences.tick(db, datetime(2027, 1, 5, 0, 30, tzinfo=timezone.utc)) == {}  # once an hour
    finally:
        db.close()


# ------------------------------------------------------------------------------------------ installer download
class _Handler(http.server.BaseHTTPRequestHandler):
    body = b"#!/bin/sh\n" + b"x" * (3 * 1024 * 1024)
    etag = "v1"
    delay = 0.0

    def log_message(self, *a):  # quiet
        pass

    def _head(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(self.body)))
        self.send_header("ETag", f'"{self.etag}"')
        self.end_headers()

    def do_HEAD(self):
        self._head()

    def do_GET(self):
        self._head()
        for i in range(0, len(self.body), 256 * 1024):
            try:
                self.wfile.write(self.body[i:i + 256 * 1024])
            except (BrokenPipeError, ConnectionResetError):
                return
            time.sleep(self.delay)


@pytest.fixture()
def server(monkeypatch):
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("NO_PROXY", "*")
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/efs.x86_64.bin"
    srv.shutdown()


def _wait(vendorfetch, pid="eset"):
    for _ in range(200):
        if not vendorfetch.running(pid):
            return vendorfetch.job_view(pid)
        time.sleep(0.05)
    raise AssertionError("still running")


def test_installer_download_progress_unchanged_magic_and_cancel(env_ctx, server, monkeypatch):
    from backend.app.central import engines, vendorfetch

    monkeypatch.setattr(_Handler, "delay", 0.0)
    orig = vendorfetch._spec
    monkeypatch.setattr(vendorfetch, "_spec", lambda pid: dict(orig(pid), min_mb=1))
    vendorfetch.set_source("eset", server, True)
    with pytest.raises(vendorfetch.FetchError):
        vendorfetch.set_source("eset", "ftp://x", True)
    v = vendorfetch.check("eset")
    assert v["available"] is True and v["check_error"] == ""
    vendorfetch.start("eset", "admin")
    j = _wait(vendorfetch)
    assert j["state"] == "done" and not j["unchanged"] and j["bytes"] == len(_Handler.body), j
    assert engines.kept_inputs("eset") == ["efs.x86_64.bin"]
    assert vendorfetch.view("eset")["sha256"] == hashlib.sha256(_Handler.body).hexdigest()
    assert vendorfetch.check("eset")["available"] is False
    vendorfetch.start("eset", "admin")
    assert _wait(vendorfetch)["unchanged"] is True  # same ETag: not downloaded again
    # not an installer (an HTML page): refused, the kept installer stays
    monkeypatch.setattr(_Handler, "body", b"<html>sign in</html>" + b" " * (3 * 1024 * 1024))
    monkeypatch.setattr(_Handler, "etag", "v2")
    vendorfetch.start("eset", "admin")
    j = _wait(vendorfetch)
    assert j["state"] == "failed" and "not this engine's installer" in j["error"]
    assert (engines.kept_inputs_dir("eset") / "efs.x86_64.bin").read_bytes().startswith(b"#!/bin/sh")
    # cancel while it downloads: the partial file is deleted, the kept installer stays
    monkeypatch.setattr(_Handler, "body", b"#!/bin/sh\n" + b"y" * (8 * 1024 * 1024))
    monkeypatch.setattr(_Handler, "etag", "v3")
    monkeypatch.setattr(_Handler, "delay", 0.05)
    vendorfetch.start("eset", "admin")
    for _ in range(100):
        if vendorfetch.job_view("eset").get("stage") == "downloading":
            break
        time.sleep(0.02)
    with pytest.raises(vendorfetch.FetchError):
        vendorfetch.start("eset", "admin")  # one at a time
    assert vendorfetch.cancel("eset") is True
    assert _wait(vendorfetch)["state"] == "cancelled"
    assert (engines.kept_inputs_dir("eset") / "efs.x86_64.bin").read_bytes() == b"#!/bin/sh\n" + b"x" * (3 * 1024 * 1024)
    assert not list(engines.root().glob(".installer-*"))
    assert vendorfetch.cancel("eset") is False


def test_installer_download_then_builds(env_ctx, server, monkeypatch, tmp_path):
    from backend.app.central import engines, vendorfetch

    monkeypatch.setattr(_Handler, "delay", 0.0)
    monkeypatch.setattr(_Handler, "body", b"#!/bin/sh\n" + b"x" * (3 * 1024 * 1024))
    orig = vendorfetch._spec
    monkeypatch.setattr(vendorfetch, "_spec", lambda pid: dict(orig(pid), min_mb=1))
    vendorfetch.set_source("eset", server, True)
    seen = []
    monkeypatch.setattr(engines, "start_build", lambda pid, inp, src, actor, mode="full": seen.append((mode, sorted(p.name for p in inp.iterdir()) if inp else None)))
    vendorfetch.start("eset", "schedule", then_build=True)
    _wait(vendorfetch)
    assert vendorfetch.job_view("eset")["build"].startswith("missing:licence") and seen == []
    engines.save_inputs("eset", [("key.txt", _file(tmp_path, "k"))])
    vendorfetch.start("eset", "schedule", force=True, then_build=True)
    _wait(vendorfetch)
    assert seen == [("full", ["efs.x86_64.bin", "key.txt"])]


# ------------------------------------------------------------------------------------------ helper, tool, routes, UI
def test_helper_and_tool_know_refresh_and_cancel(tmp_path):
    helperd = _load("kmav_helperd214", ROOT / "system/bin/kiosk-mav-helperd")
    ok = "/var/lib/kiosk-mav/central/engines/"
    assert helperd.check_request("engine.refresh", ["eset", ok + ".build-1", ok + ".base-1", ok + ".in-1"], None) is None
    assert helperd.check_request("engine.refresh", ["eset", "/tmp/x", ok + ".base-1"], None) is not None
    assert helperd.check_request("engine.refresh", ["ESET!", ok + "a", ok + "b"], None) is not None
    assert helperd.check_request("engine.cancel-build", ["kesl"], None) is None
    assert helperd.check_request("engine.cancel-build", ["../x"], None) is not None
    tool = (ROOT / "system/libexec/kiosk-mav-engine").read_text(encoding="utf-8")
    for needle in ("def cmd_refresh", "def cmd_cancel_build", "refresh.sh", 'LICENCE_LINE', '"licence_status": licence',
                   'incus("image", "delete", alias, check=False)', 'f"^kmav-build-{re.escape(rid)}-"'):
        assert needle in tool, needle


def test_routes_alert_and_monitor():
    from backend.app.central.console import router

    paths = {getattr(r, "path", "") for r in router.routes}
    for p in ("/api/central/engines/{pack_id}/refresh", "/api/central/engines/{pack_id}/rebuild",
              "/api/central/engines/{pack_id}/cancel", "/api/central/engines/{pack_id}/licence",
              "/api/central/engines/{pack_id}/licence/next", "/api/central/engines/{pack_id}/installer",
              "/api/central/engines/{pack_id}/installer/check", "/api/central/engines/{pack_id}/installer/download"):
        assert p in paths, p
    from backend.app.central import monitor

    assert monitor.SEVERITY["engine_licence"] == "warning"
    assert "licences.tick(db)" in (ROOT / "backend/app/central/monitor.py").read_text(encoding="utf-8")


def test_ui_guide_and_docs():
    app = (ROOT / "frontend/app.js").read_text(encoding="utf-8")
    for needle in ("function licenceBlock", "function installerBlock", "function installerJobHtml", "function licenceSheet",
                   "function installerSourceSheet", "data-ecancel", "data-icancel", "data-eref", "engine_licence:",
                   "/licence`", "/installer/download`", "/refresh`", "لایسنس بعدی", "Next licence", "لغو دانلود",
                   "start from the last published image", "inputsLine(e)"):
        assert needle in app, needle
    g = (ROOT / "backend/app/admin_guide.js").read_text(encoding="utf-8")
    for needle in ('id: "engine-licences"', "لایسنس بعدی", "Next licence", "به‌روزرسانی الان", "Update now",
                   "فایل نصب از سایت سازنده", "Installer from the vendor's site", "لغو دانلود", "engine_licence",
                   "p-engine-licence"):
        assert needle in g, needle
    doc = (ROOT / "docs/ENGINE-CONTAINERS.md").read_text(encoding="utf-8")
    assert "refresh.sh" in doc and "next licence" in doc.lower() and "engine_licence" in doc
    assert "## 2.14.0" in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    from backend.app import __version__

    assert __version__ == "2.14.0"
