"""2.10.0: antivirus engine containers (Incus): engine bundles, the root tool, helper operations, the console
builder, check-in offers, the kiosk sync, the shim changes, recipes, UI, guide, docs and deployment."""

from __future__ import annotations

import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import re
import socket
import tarfile
import threading
from pathlib import Path
from typing import Any

import pytest

from backend.app.enginepack import containers, contract, protocol as P

ROOT = Path(__file__).resolve().parents[1]
HAS_UNIX = hasattr(socket, "AF_UNIX")


def _load(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def tool():
    return _load("kmav_engine_tool", ROOT / "system" / "libexec" / "kiosk-mav-engine")


@pytest.fixture(scope="module")
def helperd():
    return _load("kmav_helperd210", ROOT / "system" / "bin" / "kiosk-mav-helperd")


@pytest.fixture()
def keyfile(tmp_path, monkeypatch):
    monkeypatch.setenv("KIOSK_MAV_MANIFEST_KEY_FILE", str(tmp_path / "signing.key"))
    from backend.app.signing import load_private_key, public_key_raw

    return public_key_raw(load_private_key().public_key())


def _manifest(blob: bytes, **over: Any) -> dict[str, Any]:
    m = {"schema": contract.SCHEMA, "api": P.API, "pack_id": "clamav", "serial": 2,
         "created_at": "2026-12-13T08:00:00+00:00",
         "engine": {"name": "ClamAV", "vendor": "Cisco Talos", "version": "1.5.5"},
         "db": {"version": "28203", "built_at": "2026-12-06T06:28:00+00:00"},
         "image": {"ref": "kmav-engine-clamav-1", "digest": "sha256:" + hashlib.sha256(blob).hexdigest()},
         "runtimes": ["container"],
         "resources": {"memory_mb": 2560, "cpus": 1.0, "tmpfs_mb": 64, "max_scan_mb": 4000, "concurrency": 2}}
    m.update(over)
    return m


def _bundle(path: Path, files: dict[str, bytes], extra: list[tarfile.TarInfo] | None = None) -> Path:
    with tarfile.open(path, "w") as tf:
        for name, blob in files.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(blob)
            tf.addfile(ti, io.BytesIO(blob))
        for ti in extra or []:
            tf.addfile(ti)
    return path


def _signed(blob: bytes, **over: Any) -> dict[str, bytes]:
    data = json.dumps(_manifest(blob, **over)).encode()
    return {"manifest.json": data, "manifest.sig": json.dumps(contract.sign_manifest(data)).encode(), "image.tar.gz": blob}


# ------------------------------------------------------------------------------------------ bundles
def test_unpack_takes_exactly_three_regular_files(tmp_path, keyfile):
    img = b"image-bytes"
    b = _bundle(tmp_path / "ok.kmavengine", _signed(img))
    out = tmp_path / "out"
    out.mkdir()
    containers.unpack(b, out)
    assert sorted(p.name for p in out.iterdir()) == ["image.tar.gz", "manifest.json", "manifest.sig"]


@pytest.mark.parametrize("case", ["extra", "missing", "symlink", "traversal", "notar"])
def test_unpack_refuses_bad_bundles(tmp_path, keyfile, case):
    files = _signed(b"img")
    extra = None
    if case == "extra":
        files["evil.sh"] = b"x"
    elif case == "missing":
        files.pop("manifest.sig")
    elif case == "symlink":
        files.pop("image.tar.gz")
        ti = tarfile.TarInfo("image.tar.gz")
        ti.type, ti.linkname = tarfile.SYMTYPE, "/etc/shadow"
        extra = [ti]
    elif case == "traversal":
        files["../manifest.json"] = b"{}"
    out = tmp_path / "out"
    out.mkdir()
    if case == "notar":
        (tmp_path / "b").write_bytes(b"not a tar at all" * 100)
        b = tmp_path / "b"
    else:
        b = _bundle(tmp_path / "b.kmavengine", files, extra)
    with pytest.raises(containers.BundleRejected):
        containers.unpack(b, out)


def test_verify_dir_checks_signature_runtime_serial_and_digest(tmp_path, keyfile):
    img = b"the image"
    d = tmp_path / "d"
    d.mkdir()

    def put(files):
        for k, v in files.items():
            (d / k).write_bytes(v)

    put(_signed(img))
    man, kid = containers.verify_dir(d, keys=[keyfile], installed_serial=None)
    assert man.pack_id == "clamav" and man.serial == 2 and kid
    with pytest.raises(containers.BundleRejected, match="not newer"):
        containers.verify_dir(d, keys=[keyfile], installed_serial=2)
    with pytest.raises(containers.BundleRejected, match="signature|key"):
        containers.verify_dir(d, keys=[b"\x01" * 32], installed_serial=None)
    (d / "image.tar.gz").write_bytes(b"swapped image")
    with pytest.raises(containers.BundleRejected, match="digest"):
        containers.verify_dir(d, keys=[keyfile], installed_serial=None)
    put(_signed(img, runtimes=["host"], image={}))
    with pytest.raises(containers.BundleRejected, match="container"):
        containers.verify_dir(d, keys=[keyfile], installed_serial=None)


def test_parse_output_reads_tool_lines():
    out = containers.parse_output("KMAV-STEP verify\nnoise\nKMAV-STEP create x\nKMAV-ENGINE-INSTALLED clamav serial 3\n")
    assert out["steps"] == ["verify", "create x"] and out["engine_installed"] == "clamav serial 3"
    assert containers.parse_output("KMAV-ENGINE-FAILED self-test failed\nKMAV-ENGINE-KEPT back")["engine_failed"] == "self-test failed"


# ------------------------------------------------------------------------------------------ root tool
def test_tool_path_guard(tool, tmp_path):
    root = tmp_path / "root"
    (root / "a").mkdir(parents=True)
    assert tool._under(str(root / "a" / "b"), root) == root / "a" / "b"
    for bad in (str(tmp_path / "elsewhere"), "relative/x", str(root / ".." / "x")):
        with pytest.raises(tool.EngineError):
            tool._under(bad, root)
    if hasattr(os, "symlink"):
        try:
            os.symlink(tmp_path, root / "link")
        except OSError:
            return
        with pytest.raises(tool.EngineError, match="symbolic"):
            tool._under(str(root / "link" / "x"), root)


def test_tool_refuses_non_root_and_unknown_commands(tool, monkeypatch):
    if hasattr(os, "geteuid"):
        monkeypatch.setattr(os, "geteuid", lambda: 1000)
        assert tool.main(["status"]) == 77
        monkeypatch.setattr(os, "geteuid", lambda: 0)
        assert tool.main(["frobnicate"]) == 64
        assert tool.main(["start", "Bad_Pack"]) == 64


def test_tool_container_model(tool):
    src = (ROOT / "system" / "libexec" / "kiosk-mav-engine").read_text(encoding="utf-8")
    # no network for engines: no profile (no NIC), unprivileged, hard memory limit, one socket disk device
    for needle in ('"--no-profiles"', "limits.memory.enforce=hard", "limits.memory.swap=false", "security.privileged=false",
                   "security.nesting=false", "limits.processes=1024", "path=/kmav/sock", "shift=true",
                   "volatile.base_image", "KMAV_IMAGE_DIGEST=sha256:", "O_NOFOLLOW", "contract.verify_manifest",
                   "contract.check_newer", "DOCKER-USER", "boot.autostart", "_give_to_service(out)"):
        assert needle in src, needle
    assert "--socket-mode\", \"0666\"" in tool.SHIM_LAUNCHER
    assert "ExecStart=/usr/bin/python3 -I /opt/kmav-shim/kmav-shim.py" in tool.SHIM_UNIT
    assert tool.EICAR.endswith(b"$H+H*") and b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in tool.EICAR


def test_tool_install_switches_only_after_selftest(tool, monkeypatch, tmp_path):
    """The candidate replaces the current container only after health + self-test; otherwise current starts again."""
    calls: list[tuple[str, ...]] = []
    monkeypatch.setattr(tool, "incus", lambda *a, **k: calls.append(a) or "")
    monkeypatch.setattr(tool, "SOCK_ROOT", tmp_path)
    monkeypatch.setattr(tool, "wait_healthy", lambda pack, seconds=240: {"healthy": True})
    monkeypatch.setattr(tool, "selftest", lambda pack: {"ok": False, "clean": {"verdict": "clean"}, "eicar": {"verdict": "clean"}})
    with pytest.raises(tool.EngineError, match="self-test"):
        tool._switch_to("clamav", "kmav-clamav-4-aaaa", "kmav-clamav-3-bbbb")
    assert ("stop", "-f", "kmav-clamav-3-bbbb") in calls and ("start", "kmav-clamav-3-bbbb") in calls
    assert calls.index(("stop", "-f", "kmav-clamav-4-aaaa")) < calls.index(("start", "kmav-clamav-3-bbbb"))


# ------------------------------------------------------------------------------------------ helper
def test_helper_engine_operations(helperd):
    ok = helperd.check_request
    assert ok("engine.status", [], None) is None
    assert ok("engine.install", ["/var/lib/kiosk-mav/engine-packs/.incoming/ab12cd"], None) is None
    assert ok("engine.rollback", ["clamav"], None) is None
    assert ok("engine.ctl", ["selftest", "yara"], None) is None
    assert ok("engine.build", ["clamav", "/var/lib/kiosk-mav/central/engines/.build-x", "/var/lib/kiosk-mav/central/engines/.in-x"], None) is None
    assert ok("engine.fetch-clamav", ["/var/lib/kiosk-mav/central/engines/.in-x"], None) is None
    for op, args in (("engine.install", ["/etc"]), ("engine.install", ["/var/lib/kiosk-mav/engine-packs/.incoming/../../x"]),
                     ("engine.ctl", ["format", "clamav"]), ("engine.ctl", ["start", "Bad_Id"]),
                     ("engine.rollback", ["../x"]), ("engine.build", ["clamav", "/tmp/out"]),
                     ("engine.fetch-clamav", ["/root"]), ("engine.status", ["x"])):
        assert ok(op, args, None) is not None, (op, args)
    assert helperd.OPS["engine.install"][0] == [helperd.ENGINE_TOOL, "install"]


# ------------------------------------------------------------------------------------------ shim
@pytest.mark.skipif(not HAS_UNIX, reason="needs Unix sockets")
def test_shim_socket_mode(tmp_path):
    from backend.app.enginepack.shim import Driver, Shim, make_server

    class D(Driver):
        def scan_stream(self, chunks, size):
            for _ in chunks:
                pass
            return {"verdict": "clean"}

        def health(self):
            return {"healthy": True, "status": "healthy"}

    for mode in (0o660, 0o666):
        path = str(tmp_path / f"s{mode:o}.sock")
        srv = make_server(path, Shim(D()), mode)
        assert os.stat(path).st_mode & 0o777 == mode
        srv.server_close()


@pytest.mark.skipif(not HAS_UNIX, reason="needs Unix sockets")
def test_clamd_driver_falls_back_to_ping(tmp_path):
    from backend.app.enginepack.shim import ClamdDriver

    path = str(tmp_path / "clamd.sock")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(4)

    def serve():
        for _ in range(2):
            c, _ = srv.accept()
            cmd = c.recv(100)
            c.sendall(b"COMMAND UNAVAILABLE\0" if b"VERSION" in cmd else b"PONG\0")
            c.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    h = ClamdDriver(path, timeout=5).health()
    t.join(5)
    srv.close()
    assert h["healthy"] is True and "VERSION is disabled" in h["message"]


def test_shim_accepts_socket_mode_argument():
    from backend.app.enginepack import shim

    src = Path(shim.__file__).read_text(encoding="utf-8")
    assert '"--socket-mode", default="0660", choices=("0660", "0666")' in src


# ------------------------------------------------------------------------------------------ recipes
@pytest.mark.parametrize("pack", ["clamav", "yara", "eset", "kesl", "mdatp"])
def test_recipes_are_complete(pack):
    d = ROOT / "system" / "engines" / pack
    r = json.loads((d / "recipe.json").read_text(encoding="utf-8"))
    assert r["pack_id"] == pack and r["engine"]["name"]
    build = (d / "build.sh").read_text(encoding="utf-8")
    assert build.startswith("#!/bin/bash") and "set -euo pipefail" in build and "KMAV-ENGINE-VERSION" in build
    assert "\r\n" not in build
    res = r["resources"]
    contract.parse_manifest(json.dumps(_manifest(b"x", pack_id=pack, resources=res)).encode())  # limits are valid
    # the shim accepts the recipe's arguments
    from backend.app.enginepack.shim import build_driver
    import argparse

    ap = argparse.ArgumentParser()
    for a, dflt in (("--driver", None), ("--clamd-socket", "/run/clamav/clamd.ctl"), ("--command", "[]"),
                    ("--version-command", ""), ("--clean-codes", "0"), ("--infected-codes", "1"), ("--threat-regex", ""),
                    ("--scratch", "/tmp"), ("--timeout", "300"), ("--batch-command", "")):
        ap.add_argument(a, default=dflt)
    args = ap.parse_args(r["shim_args"])
    args.timeout = float(args.timeout)
    drv = build_driver(args)
    if args.driver == "command":
        assert "{path}" in drv.argv and drv.clean_codes == {0} and 1 in drv.infected_codes
        re.compile(args.threat_regex)


def test_recipes_turn_realtime_off():
    eng = ROOT / "system" / "engines"
    assert "systemctl mask clamav-freshclam.service" in (eng / "clamav" / "build.sh").read_text(encoding="utf-8")
    assert "EnableVersionCommand true" in (eng / "clamav" / "build.sh").read_text(encoding="utf-8")
    kesl = (eng / "kesl" / "build.sh").read_text(encoding="utf-8")
    assert "USE_KSN=no" in kesl and "--stop-task 1" in kesl and "fanotify-checker.orig $B/fanotify-checker" in kesl
    mde = (eng / "mdatp" / "build.sh").read_text(encoding="utf-8")
    assert '"enforcementLevel": "passive"' in mde and "ebpf-supplementary-event-provider --value disabled" in mde
    eset = (eng / "eset" / "build.sh").read_text(encoding="utf-8")
    assert "--clean-mode=none" in eset and "--no-quarantine" in eset
    yara = (eng / "yara" / "build.sh").read_text(encoding="utf-8")
    assert "KMAV_EICAR_Test_File" in yara and "yarac" in yara


# ------------------------------------------------------------------------------------------ console builder
def test_console_publish_signs_bundle_and_serials_only_grow(env_ctx, keyfile, tmp_path):
    from backend.app.central import engines

    img = tmp_path / "image.tar.gz"
    img.write_bytes(b"incus unified tarball")
    built = {"pack_id": "clamav", "engine": {"name": "ClamAV", "vendor": "Cisco Talos", "version": "1.5.5"},
             "db": {"version": "28203", "built_at": "2026-12-06T06:28:00+00:00"},
             "image": {"ref": "kmav-engine-clamav-x", "digest": "sha256:" + hashlib.sha256(img.read_bytes()).hexdigest()},
             "resources": {"memory_mb": 2560, "cpus": 1.0, "tmpfs_mb": 64, "max_scan_mb": 4000, "concurrency": 2}}
    m1 = engines.publish("clamav", built, img, "admin")
    assert m1["serial"] == 1 and m1["auto_install"] is False
    out = tmp_path / "u"
    out.mkdir()
    containers.unpack(engines.bundle_file("clamav"), out)
    man, _ = containers.verify_dir(out, keys=[keyfile], installed_serial=None)
    assert man.serial == 1 and man.image_digest == built["image"]["digest"]
    engines.set_auto_install("clamav", True)
    assert engines.publish("clamav", built, img, "admin")["auto_install"] is True
    engines.remove("clamav")
    assert engines.offers() == [] and engines.publish("clamav", built, img, "admin")["serial"] == 3
    off = engines.offers()
    assert off == [{"pack_id": "clamav", "serial": 3, "sha256": hashlib.sha256(engines.bundle_file("clamav").read_bytes()).hexdigest(),
                    "size": engines.bundle_file("clamav").stat().st_size, "auto_install": False}]
    bad = dict(built, image={"ref": "x", "digest": "sha256:" + "0" * 64})
    with pytest.raises(engines.BuildRejected, match="digest"):
        engines.publish("clamav", bad, img, "admin")


def test_console_recipes_and_inputs(env_ctx, tmp_path):
    from backend.app.central import engines

    ids = [r["pack_id"] for r in engines.recipes()]
    assert ids == ["clamav", "eset", "kesl", "mdatp", "yara"]
    f = tmp_path / "rules.yar"
    f.write_text("rule a { condition: true }")
    d = engines.save_inputs("yara", [("rules.yar", f)])
    assert (d / "rules.yar").exists()
    g = tmp_path / "x"
    g.write_text("x")
    with pytest.raises(engines.BuildRejected):
        engines.save_inputs("yara", [("../../etc/passwd x", g)])
    with pytest.raises(engines.BuildRejected):
        engines.recipe("unknown")


def test_console_build_runs_in_background_and_reports(env_ctx, keyfile, monkeypatch):
    from backend.app import privileged
    from backend.app.central import engines

    def fake(op, args, timeout=60, stdin=None):
        if op == "engine.build":
            out = Path(args[1])
            out.mkdir(parents=True)
            (out / "image.tar.gz").write_bytes(b"img")
            (out / "build.json").write_text(json.dumps({
                "engine": {"name": "YARA", "vendor": "VirusTotal", "version": "4.5.0"}, "db": {"version": "rules-1"},
                "image": {"ref": "kmav-engine-yara-x", "digest": "sha256:" + hashlib.sha256(b"img").hexdigest()},
                "resources": {"memory_mb": 512}}))
            return privileged.HelperResult(0, "KMAV-STEP run\nKMAV-BUILD {}\n", "")
        return privileged.HelperResult(1, "", "unexpected")

    monkeypatch.setattr(privileged, "run_privileged", fake)
    engines.start_build("yara", None, "upload", "admin")
    engines._running["yara"].join(30)
    st = {e["pack_id"]: e for e in engines.status()}["yara"]
    assert st["build"]["state"] == "done" and st["published"]["serial"] == 1
    with pytest.raises(engines.BuildRejected):
        engines.start_build("nope", None, "upload", "admin")


# ------------------------------------------------------------------------------------------ device side
def test_sync_installs_only_newer_and_wanted(env_ctx, monkeypatch, tmp_path):
    from backend.app.central import agent

    got: list[str] = []
    monkeypatch.setattr(agent, "download_engine", lambda pid, dest, mx: (got.append(pid), dest.write_bytes(b"x"), 200)[2])
    monkeypatch.setattr(containers, "install_bundle", lambda p, actor: {"ok": True, "serial": 5, "message": "ok"})
    monkeypatch.setattr(containers.contract, "load_installed",
                        lambda pid, root=None, keys=None: contract.InstalledPack(pid, tmp_path, None, False, "not installed"))
    res = containers.sync_from_console([
        {"pack_id": "clamav", "serial": 5, "sha256": "", "auto_install": False},   # not installed, not wanted
        {"pack_id": "yara", "serial": 5, "sha256": "", "auto_install": True},      # wanted everywhere
        {"pack_id": "Bad!", "serial": 9, "auto_install": True},                     # ignored
    ])
    assert got == ["yara"] and res == [{"pack_id": "yara", "ok": True, "serial": 5, "message": "ok"}]


def test_failed_bundle_is_not_downloaded_at_every_check_in(env_ctx, monkeypatch, tmp_path):
    from backend.app.central import agent

    got: list[str] = []
    monkeypatch.setattr(agent, "download_engine", lambda pid, dest, mx: (got.append(pid), dest.write_bytes(b"x"), 200)[2])
    monkeypatch.setattr(containers, "install_bundle", lambda p, actor: {"ok": False, "serial": 2, "message": "self-test failed"})
    monkeypatch.setattr(containers.contract, "load_installed",
                        lambda pid, root=None, keys=None: contract.InstalledPack(pid, tmp_path, None, False, "not installed"))
    offer = [{"pack_id": "kesl", "serial": 2, "sha256": "", "auto_install": True}]
    containers.sync_from_console(offer)
    containers.sync_from_console(offer)
    assert got == ["kesl"]                       # the same failed bundle is not fetched again
    containers.sync_from_console([dict(offer[0], serial=3)])
    assert got == ["kesl", "kesl"]               # a new build is
    d = json.loads(containers._failed_file().read_text())
    d["kesl"]["app"] = "0.0.0"                   # this kiosk was upgraded since
    containers._failed_file().write_text(json.dumps(d))
    containers.sync_from_console([dict(offer[0], serial=3)])
    assert got == ["kesl", "kesl", "kesl"]


def test_ptrace_read_only_for_packs_that_ask(env_ctx):
    tool = (ROOT / "system/libexec/kiosk-mav-engine").read_text(encoding="utf-8")
    assert '(m.get("container") or {}).get("ptrace_read") is True' in tool and 'raw.append("ptrace (read),")' in tool
    assert 'raw = ["signal (send) set=(exists),"]' in tool
    assert json.loads((ROOT / "system/engines/kesl/recipe.json").read_text())["container"] == {"ptrace_read": True}
    for other in ("clamav", "eset", "yara", "mdatp"):
        assert "container" not in json.loads((ROOT / f"system/engines/{other}/recipe.json").read_text())
    src = (ROOT / "backend/app/central/engines.py").read_text(encoding="utf-8")
    assert 'manifest["container"] = {"ptrace_read": True}' in src


def test_engine_row_created_once(env_ctx):
    from backend.app.db import ScannerEngine, get_session_factory

    man = contract.parse_manifest(json.dumps(_manifest(b"x", pack_id="yara",
                                                       engine={"name": "YARA", "vendor": "V", "version": "4.5"})).encode())
    a = containers.ensure_engine_row(man)
    b = containers.ensure_engine_row(man)
    assert a == b
    db = get_session_factory()()
    row = db.get(ScannerEngine, a)
    assert row.engine_type == "pack" and json.loads(row.config_json) == {"pack_id": "yara", "runtime": "container"}
    assert row.max_db_age_hours == 0
    db.close()
    containers.remove_engine_rows("yara")
    db = get_session_factory()()
    assert db.get(ScannerEngine, a) is None
    db.close()


# ------------------------------------------------------------------------------------------ API, UI, guide, docs, deploy
def test_routes_exist():
    from backend.app.central.console import agent_router, router as crouter
    from backend.app.scanners.router import router

    paths = {r.path for r in router.routes}
    assert {"/api/scanners/containers", "/api/scanners/containers/upload", "/api/scanners/containers/{pack_id}/{op}"} <= paths
    cpaths = {r.path for r in crouter.routes}
    assert {"/api/central/engines", "/api/central/engines/{pack_id}/build", "/api/central/engines/{pack_id}/download",
            "/api/central/engines/{pack_id}/auto-install", "/api/central/engines/{pack_id}"} <= cpaths
    assert "/api/agent/v1/engines/{pack_id}" in {r.path for r in agent_router.routes}


def test_ui_and_nginx():
    app = (ROOT / "frontend" / "app.js").read_text(encoding="utf-8")
    for needle in ("function engineRow", "function enginePackOf", "containerMenuItems(p)", "/api/scanners/containers/upload", "PAGES.enginectr", '"enginectr", "server"',
                   "/api/central/engines/", "auto-install", "آنتی‌ویروس‌های کانتینری", "Engine containers"):
        assert needle in app, needle
    ngx = (ROOT / "system" / "nginx" / "kiosk-mav.conf").read_text(encoding="utf-8")
    assert "/api/scanners/containers/upload" in ngx and "/api/central/engines/[a-z0-9-]+/build" in ngx


def test_guide_topics_fa_en():
    g = (ROOT / "backend" / "app" / "admin_guide.js").read_text(encoding="utf-8")
    for tid in ("engine-containers", "central-engines", "p-engine-container"):
        assert f'id: "{tid}"' in g and f"[[{tid}]]" in g, tid
    assert "Building engine containers" in g and "ساختن آنتی‌ویروس‌های کانتینری" in g
    assert "Podman 4.9" not in g  # the old plan is gone from the guide


def test_docs_and_deploy():
    doc = (ROOT / "docs" / "ENGINE-CONTAINERS.md").read_text(encoding="utf-8")
    assert "Incus" in doc and ".kmavengine" in doc and "Zabbly" in doc
    inst = (ROOT / "system" / "deploy" / "install-system.sh").read_text(encoding="utf-8")
    assert '"$REL/system/libexec/kiosk-mav-engine" /usr/local/libexec/kiosk-mav/kiosk-mav-engine' in inst
    assert "apt_try incus" in inst and "/var/lib/kiosk-mav/engine-packs/.incoming" in inst
    un = (ROOT / "uninstall.sh").read_text(encoding="utf-8")
    assert "kiosk-mav-engine remove" in un
    ctl = (ROOT / "system" / "bin" / "kiosk-mav-ctl").read_text(encoding="utf-8")
    assert "/usr/local/libexec/kiosk-mav/kiosk-mav-engine" in ctl
    from backend.app import __version__

    assert tuple(int(x) for x in __version__.split(".")[:2]) >= (2, 10)
    assert "## 2.10.0" in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")

# ------------------------------------------------------------------------------------------ 2.10.1: troubleshooting
def test_helper_engine_diag_and_engine_shell(helperd, tmp_path, monkeypatch):
    ok = helperd.check_request
    assert ok("engine.diag", ["clamav"], None) is None
    assert ok("engine.diag", ["eset", json.dumps({"commands": ["/opt/eset/efs/sbin/lic -s"]})], None) is None
    for args in (["Bad!"], ["clamav", "not json"], ["clamav", json.dumps({"commands": ["x"] * 13})],
                 ["clamav", json.dumps({"commands": ["a" * 401]})], ["clamav", json.dumps(["ls"])]):
        assert ok("engine.diag", args, None) is not None, args
    flag = tmp_path / "flag"
    flag.write_text("on")
    monkeypatch.setattr(helperd, "SHELL_FLAG", str(flag))
    monkeypatch.setattr(helperd, "LOGIN_BIN", "/bin/sh")
    assert helperd.check_console(["30", "100"]) is None
    assert helperd.check_console(["30", "100", "clamav"]) is None
    assert helperd.check_console(["30", "100", "../x"]) is not None
    assert helperd.check_console(["30", "100", "clamav", "x"]) is not None


def test_engine_admin_settings_validation_and_roundtrip(env_ctx):
    from backend.app.db import ScannerEngine, get_session_factory

    clean = containers.clean_admin_settings([" lic -s ", ""], {"port": "9443", "scheme": "https", "path": "/"})
    assert clean == {"diag": ["lic -s"], "web": {"enabled": True, "port": 9443, "scheme": "https", "path": "/"}}
    for diag, web in ((["x"] * 13, None), (["a\nb"], None), (None, {"port": 0}), (None, {"port": 80, "scheme": "ftp"}),
                      (None, {"port": 80, "path": "no-slash"}), (None, {"port": 80, "path": "/a b"})):
        with pytest.raises(containers.BundleRejected):
            containers.clean_admin_settings(diag, web)
    with pytest.raises(containers.BundleRejected, match="not installed"):
        containers.save_admin_settings("eset", ["lic -s"], None, "admin")
    man = contract.parse_manifest(json.dumps(_manifest(b"x", pack_id="eset", engine={"name": "ESET", "version": "13"})).encode())
    rid = containers.ensure_engine_row(man)
    assert containers.admin_settings("eset") == {"diag": None, "web": None}
    containers.save_admin_settings("eset", ["lic -s"], {"port": 9443, "scheme": "https", "path": "/", "enabled": False}, "admin")
    got = containers.admin_settings("eset")
    assert got["diag"] == ["lic -s"] and got["web"]["enabled"] is False
    db = get_session_factory()()
    cfg = json.loads(db.get(ScannerEngine, rid).config_json)
    db.close()
    assert cfg["pack_id"] == "eset" and cfg["runtime"] == "container"  # the scan settings stay as they were


def test_engine_diag_uses_own_commands(env_ctx, monkeypatch):
    from backend.app import privileged

    calls: list[list[str]] = []

    def fake(op, args, timeout=60, stdin=None):
        calls.append([op, *args])
        return privileged.HelperResult(0, json.dumps({"name": "kmav-yara-1-aaaa", "commands": []}) + "\n", "")

    monkeypatch.setattr(privileged, "run_privileged", fake)
    assert containers.diagnose("yara", "admin")["own_commands"] is False
    assert calls[-1] == ["engine.diag", "yara"]
    man = contract.parse_manifest(json.dumps(_manifest(b"x", pack_id="yara", engine={"name": "YARA", "version": "4"})).encode())
    containers.ensure_engine_row(man)
    containers.save_admin_settings("yara", ["yara --version"], None, "admin")
    assert containers.diagnose("yara", "admin")["own_commands"] is True
    assert calls[-1] == ["engine.diag", "yara", json.dumps({"commands": ["yara --version"]})]


def test_recipes_declare_diag_and_optional_web():
    for pack in ("clamav", "yara", "eset", "kesl", "mdatp"):
        r = json.loads((ROOT / "system" / "engines" / pack / "recipe.json").read_text(encoding="utf-8"))
        assert 1 <= len(r["diag"]) <= 12 and all(isinstance(c, str) and len(c) <= 400 for c in r["diag"])
        if "web" in r:
            assert containers.clean_admin_settings(None, r["web"])["web"]["port"] == r["web"]["port"]
    tool = (ROOT / "system" / "libexec" / "kiosk-mav-engine").read_text(encoding="utf-8")
    assert "/etc/kmav/engine.json" in tool and "def cmd_diag" in tool and '"--", "/bin/bash", "-l"' in (ROOT / "system" / "bin" / "kiosk-mav-helperd").read_text(encoding="utf-8")


def test_engine_troubleshooting_routes_and_ui():
    from backend.app.scanners.router import router

    paths = {(r.path, tuple(sorted(r.methods))) for r in router.routes if hasattr(r, "methods")}
    assert ("/api/scanners/containers/{pack_id}/diag", ("GET",)) in paths
    assert ("/api/scanners/containers/{pack_id}/settings", ("PUT",)) in paths
    app = (ROOT / "frontend" / "app.js").read_text(encoding="utf-8")
    for needle in ("function engineDiagSheet", "function engineAdminSettingsSheet", "shellReauthSheet(p.pack_id)", "&engine=${encodeURIComponent(engine)}"):
        assert needle in app, needle
    sr = (ROOT / "backend" / "app" / "system_router.py").read_text(encoding="utf-8")
    assert "privileged.open_console(rows, cols, engine=engine) if engine" in sr
    g = (ROOT / "backend" / "app" / "admin_guide.js").read_text(encoding="utf-8")
    assert "Container details and troubleshooting" in g and "جزئیات و عیب‌یابی" in g and "Terminal inside the container" in g

# ------------------------------------------------------------------------------------------ 2.10.1: build progress, schedule
def test_build_progress_is_read_live(env_ctx, tmp_path):
    from backend.app.central import engines

    work = tmp_path / "w"
    work.mkdir()
    (work / ".progress.log").write_text("10:00:01 KMAV-STEP launch kmav-build-x from images:ubuntu/24.04\n"
                                        "10:00:09 KMAV-STEP run the recipe\n10:00:10 KMAV-STEP install ESET Server Security\n"
                                        "10:01:00 Setting up efs (13.2.53.0) ...\n10:02:00 Activation completed successfully.\n")
    pr = engines._progress({"work": str(work), "input": ""})
    assert [s["text"] for s in pr["steps"]][-1] == "install ESET Server Security"
    assert pr["tail"][-1].endswith("Activation completed successfully.") and pr["last_line_at"] == "10:02:00"
    tool = (ROOT / "system" / "libexec" / "kiosk-mav-engine").read_text(encoding="utf-8")
    assert "def run_streamed" in tool and '.progress.log' in tool and 'not f.name.startswith(".")' in tool
    for pack in ("clamav", "yara", "eset", "kesl", "mdatp"):
        assert "KMAV-STEP " in (ROOT / "system" / "engines" / pack / "build.sh").read_text(encoding="utf-8"), pack


def test_build_schedule_and_kept_inputs(env_ctx, tmp_path, monkeypatch):
    from datetime import datetime, timedelta, timezone

    from backend.app.central import engines

    with pytest.raises(engines.BuildRejected, match="once by hand"):
        engines.set_schedule("eset", True, 3, 1, "kept")
    f = tmp_path / "efs.x86_64.bin"
    f.write_bytes(b"x")
    d = engines.save_inputs("eset", [("efs.x86_64.bin", f)])
    assert engines.kept_inputs("eset") == ["efs.x86_64.bin"] and (d / "efs.x86_64.bin").exists()
    s = engines.set_schedule("eset", True, 3, 2, "x")
    assert s["enabled"] and s["every_days"] == 2 and s["source"] == "kept"
    for bad in ((24, 1), (3, 0), (3, 31)):
        with pytest.raises(engines.BuildRejected):
            engines.set_schedule("eset", True, *bad, "kept")
    with pytest.raises(engines.BuildRejected):
        engines.set_schedule("clamav", True, 3, 1, "upload")
    tz = timezone.utc
    at3 = datetime(2026, 12, 14, 3, 5, tzinfo=tz)
    assert engines._due(engines.schedule("eset"), at3) and not engines._due(engines.schedule("eset"), at3.replace(hour=4))
    started = []
    from backend.app.central import vendorfetch

    vendorfetch.set_source("eset", "", True)  # 2.14: no installer download here (tested in test_v214_licences)
    monkeypatch.setattr(engines, "start_build", lambda pid, inp, src, actor, mode="full": started.append((pid, sorted(p.name for p in inp.iterdir()) if inp else None, src, actor)))
    assert engines.tick(at3) == ["eset"]
    assert started == [("eset", ["efs.x86_64.bin"], "kept", "schedule")]
    assert engines.tick(at3 + timedelta(minutes=1)) == []           # once per run
    assert engines.tick(at3 + timedelta(days=1)) == []              # every 2 days
    assert engines.tick(at3 + timedelta(days=2)) == ["eset"]
    engines.remove("eset")
    assert engines.kept_inputs("eset") == [] and not engines.schedule("eset")["enabled"]


def test_scheduled_clamav_without_new_database_publishes_nothing(env_ctx, monkeypatch):
    from backend.app import privileged
    from backend.app.central import engines

    def fake(op, args, timeout=60, stdin=None):
        if op == "engine.fetch-clamav":
            for n in ("main", "daily", "bytecode"):
                (Path(args[0]) / f"{n}.cvd").write_bytes(b"ClamAV-VDB:13 Dec 2026 04-15 +0000:27850:2000000:90:sig:x:" + b"\0" * 600)
            return privileged.HelperResult(0, "", "")
        raise AssertionError(op)

    monkeypatch.setattr(privileged, "run_privileged", fake)
    engines.root().mkdir(parents=True, exist_ok=True)
    (engines.root() / "clamav.json").write_text(json.dumps({"pack_id": "clamav", "serial": 4, "db": {"version": "27850"}}))
    engines.start_build("clamav", None, "official", "schedule")
    engines._running["clamav"].join(30)
    job = {e["pack_id"]: e for e in engines.status()}["clamav"]["build"]
    assert job["state"] == "done" and job.get("unchanged") and "nothing to publish" in job["message"]
    assert "input" not in job and "work" not in job


def test_build_progress_and_schedule_ui_and_guide():
    from backend.app.central.console import router

    assert any(getattr(r, "path", "") == "/api/central/engines/{pack_id}/schedule" for r in router.routes)
    app = (ROOT / "frontend" / "app.js").read_text(encoding="utf-8")
    for needle in ("function buildProgress", "function scheduleLine", "data-es-on", "/schedule`", "data-bprog"):
        assert needle in app, needle
    g = (ROOT / "backend" / "app" / "admin_guide.js").read_text(encoding="utf-8")
    assert "مراحل ساخت" in g and "Build steps" in g and "ساخت خودکار" in g and "Automatic build" in g
    mon = (ROOT / "backend" / "app" / "central" / "monitor.py").read_text(encoding="utf-8")
    assert "engines.tick()" in mon


def test_schedule_hour_shows_console_time_zone():
    ui = (ROOT / "frontend/app.js").read_text(encoding="utf-8")
    assert "function scheduleLine(e, tz)" in ui and "scheduleLine(e, d.tz)" in ui
    src = (ROOT / "backend/app/central/console.py").read_text(encoding="utf-8")
    assert '"tz": _dt.now().astimezone().strftime("%Z (UTC%z)")' in src
    guide = (ROOT / "backend/app/admin_guide.js").read_text(encoding="utf-8")
    assert "its time zone is shown next to the hour" in guide and "منطقه زمانی کنسول کنار ساعت" in guide


def test_sheet_blocks_do_not_shrink():
    css = (ROOT / "frontend/styles.css").read_text(encoding="utf-8")
    assert ".sheet-body > * { flex-shrink: 0; }" in css
