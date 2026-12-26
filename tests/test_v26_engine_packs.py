"""2.6.0: Engine Packs – the signed manifest contract, the kmav-shim/1 protocol (shim + client), the
PackScanner adapter, the host/container runtime abstraction and the RAM budget (4 / 8 GB kiosks)."""

from __future__ import annotations

import base64
import json
import os
import socket
import tempfile
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from backend.app.enginepack import contract, protocol as P, resources, runtime
from backend.app.enginepack.client import ShimClient
from backend.app.enginepack.shim import Driver, Shim, make_server
from backend.app.scanners.base import EICAR_TEST_STRING, ScanVerdict
from backend.app.scanners.pack_scanner import PackScanner
from tests.test_kiosk_mav import _login

DIGEST = "sha256:" + "ab" * 32


def manifest(**over: Any) -> dict[str, Any]:
    m = {"schema": contract.SCHEMA, "api": P.API, "pack_id": "fake-av", "serial": 3,
         "created_at": "2026-12-06T08:00:00+00:00",
         "engine": {"name": "Fake AV", "vendor": "Tests", "version": "1.0"},
         "db": {"version": "42", "built_at": "2026-12-06T04:00:00+00:00"},
         "image": {"ref": "localhost/kiosk-mav/engine-fake:42", "digest": DIGEST},
         "runtimes": ["container", "host"],
         "resources": {"memory_mb": 512, "cpus": 1.0, "tmpfs_mb": 64, "max_scan_mb": 1, "concurrency": 2}}
    m.update(over)
    return m


def _bytes(m: dict[str, Any]) -> bytes:
    return json.dumps(m, sort_keys=True).encode()


@pytest.fixture()
def signer(tmp_path, monkeypatch):
    monkeypatch.setenv("KIOSK_MAV_MANIFEST_KEY_FILE", str(tmp_path / "pack-signing.key"))

    def sign(data: bytes, purpose: str = contract.PURPOSE) -> tuple[dict[str, Any], bytes]:
        from backend.app.signing import sign_bytes

        doc = sign_bytes(data, purpose=purpose)
        return doc, base64.b64decode(doc["public_key"])

    return sign


# ------------------------------------------------------------------------------------------ contract
def test_valid_manifest_parses():
    m = contract.parse_manifest(_bytes(manifest()))
    assert (m.pack_id, m.serial, m.image_digest, m.memory_mb, m.concurrency) == ("fake-av", 3, DIGEST, 512, 2)
    assert m.to_dict()["engine"]["name"] == "Fake AV"


@pytest.mark.parametrize("over, why", [
    ({"schema": "other/1"}, "unsupported schema"),
    ({"api": "kmav-shim/2"}, "unsupported shim api"),
    ({"pack_id": "Bad_ID"}, "invalid pack_id"),
    ({"serial": 0}, "serial"),
    ({"serial": True}, "serial"),
    ({"runtimes": ["vm"]}, "runtimes"),
    ({"runtimes": []}, "runtimes"),
    ({"image": {"ref": "x", "digest": "sha256:short"}}, "image.digest"),
    ({"image": {}}, "image.ref"),
    ({"resources": {"memory_mb": 99999}}, "memory_mb"),
    ({"resources": {"concurrency": 50}}, "concurrency"),
    ({"created_at": "2026-12-06T08:00:00"}, "time zone"),
    ({"engine": {"name": "", "version": "1"}}, "'name'"),
])
def test_bad_manifests_are_refused(over, why):
    with pytest.raises(contract.ManifestError, match=why):
        contract.parse_manifest(_bytes(manifest(**over)))


def test_host_only_pack_needs_no_image():
    m = contract.parse_manifest(_bytes(manifest(runtimes=["host"], image={})))
    assert m.image_digest == "" and m.runtimes == ("host",)


def test_signature_purpose_key_and_rollback(signer):
    data = _bytes(manifest())
    doc, pub = signer(data)
    m, kid = contract.verify_manifest(data, doc, [pub])
    assert m.pack_id == "fake-av" and kid == doc["key_id"]
    # untrusted key
    with pytest.raises(contract.ManifestError, match="untrusted key"):
        contract.verify_manifest(data, doc, [b"\x01" * 32])
    # no key at all: nothing can be verified
    with pytest.raises(contract.ManifestError, match="no trusted public key"):
        contract.verify_manifest(data, doc, [])
    # a signature made for antivirus update packages is not a pack signature (domain separation)
    other, _ = signer(data, purpose="kiosk-mav-avpack-v1")
    with pytest.raises(contract.ManifestError, match="purpose"):
        contract.verify_manifest(data, other, [pub])
    # one changed byte
    with pytest.raises(contract.ManifestError, match="signature rejected"):
        contract.verify_manifest(data.replace(b'"42"', b'"43"'), doc, [pub])
    # anti-rollback
    contract.check_newer(m, 2)
    contract.check_newer(m, None)
    with pytest.raises(contract.ManifestError, match="not newer"):
        contract.check_newer(m, 3)


def test_installed_packs_are_verified(tmp_path, signer):
    root = tmp_path / "engine-packs"
    d = root / "fake-av"
    d.mkdir(parents=True)
    data = _bytes(manifest())
    doc, pub = signer(data)
    (d / "manifest.json").write_bytes(data)
    (d / "manifest.sig").write_text(json.dumps(doc))
    (root / "other").mkdir()
    packs = {p.pack_id: p for p in contract.list_installed(root, [pub])}
    assert packs["fake-av"].verified and packs["fake-av"].manifest.serial == 3
    assert not packs["other"].verified and "missing manifest.json" in packs["other"].message
    assert not contract.load_installed("fake-av", root, [b"\x02" * 32]).verified
    assert not contract.load_installed("../etc", root, [pub]).verified


# ------------------------------------------------------------------------------- shim + client
class FakeDriver(Driver):
    """Test-only engine: infected when the EICAR string is in the stream."""

    engine_version = "fake 1.0"

    def __init__(self, mode: str = "ok") -> None:
        self.mode = mode

    def scan_stream(self, chunks: Iterator[bytes], size: int) -> dict[str, Any]:
        data = b"".join(chunks)
        if self.mode == "raise":
            raise RuntimeError("engine segfault")
        if self.mode == "bogus":
            return {"verdict": "probably-fine"}
        if EICAR_TEST_STRING.encode() in data:
            return {"verdict": "infected", "threat": "Eicar-Test-Signature", "db_version": "42"}
        return {"verdict": "clean", "db_version": "42"}

    def health(self) -> dict[str, Any]:
        return {"healthy": self.mode != "sick", "status": "healthy" if self.mode != "sick" else "error",
                "message": "ok" if self.mode != "sick" else "engine not loaded", "db_version": "42",
                "db_built_at": "2026-12-06T04:00:00+00:00"}


@pytest.fixture()
def shim_socket():
    servers = []

    def start(driver: Driver, man: dict[str, Any] | None = None, digest: str = DIGEST) -> str:
        d = tempfile.mkdtemp(prefix="kmav-", dir="/tmp")
        path = os.path.join(d, "engine.sock")
        srv = make_server(path, Shim(driver, man if man is not None else manifest(), image_digest=digest))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        return path

    yield start
    for s in servers:
        s.shutdown()
        s.server_close()


def _file(tmp_path: Path, name: str, data: bytes) -> Path:
    p = tmp_path / name
    p.write_bytes(data)
    return p


def test_shim_roundtrip_clean_infected_version_health(tmp_path, shim_socket):
    sock = shim_socket(FakeDriver())
    assert oct(os.stat(sock).st_mode & 0o777) == "0o660"
    c = ShimClient(sock, timeout=10)
    assert c.scan(_file(tmp_path, "a.txt", b"hello"))["verdict"] == "clean"
    r = c.scan(_file(tmp_path, "e.com", EICAR_TEST_STRING.encode()))
    assert r["verdict"] == "infected" and r["threat"] == "Eicar-Test-Signature"
    assert c.scan(_file(tmp_path, "empty", b""))["verdict"] == "clean"
    v = c.call("version")
    assert v["api"] == P.API and v["pack_id"] == "fake-av" and v["image_digest"] == DIGEST and v["engine_version"] == "fake 1.0"
    assert c.call("health")["healthy"] is True


def test_shim_enforces_the_pack_size_limit(tmp_path, shim_socket):
    sock = shim_socket(FakeDriver())  # max_scan_mb = 1
    r = ShimClient(sock, timeout=10).scan(_file(tmp_path, "big.bin", b"x" * (1024 * 1024 + 1)))
    assert r["verdict"] == "error" and "limit" in r["details"]


@pytest.mark.parametrize("mode", ["raise", "bogus"])
def test_engine_failure_is_an_error_never_clean(tmp_path, shim_socket, mode):
    r = ShimClient(shim_socket(FakeDriver(mode)), timeout=10).scan(_file(tmp_path, "a.txt", b"hello"))
    assert r["verdict"] == "error"


def _raw_server(behaviour) -> str:
    d = tempfile.mkdtemp(prefix="kmav-", dir="/tmp")
    path = os.path.join(d, "engine.sock")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)

    def run():
        conn, _ = srv.accept()
        try:
            behaviour(conn)
        finally:
            conn.close()
            srv.close()

    threading.Thread(target=run, daemon=True).start()
    return path


def test_crash_mid_scan_is_a_protocol_error(tmp_path):
    def crash(conn):  # reads the header and one chunk, then the "engine" dies
        P.recv_json(conn, P.MAX_HEADER)
        P.recv_chunk(conn)

    with pytest.raises((P.ProtocolError, OSError)):
        ShimClient(_raw_server(crash), timeout=5).scan(_file(tmp_path, "a.bin", b"y" * 600_000))


@pytest.mark.parametrize("reply", [b"not json\n", b'{"ok": true, "verdict": "fine"}\n', b'{"ok": false, "verdict": "clean"}\n',
                                   b'{"ok": true, "verdict": "clean"'])
def test_malformed_replies_are_protocol_errors(tmp_path, reply):
    def answer(conn):
        P.recv_json(conn, P.MAX_HEADER)
        while P.recv_chunk(conn):
            pass
        conn.sendall(reply)

    with pytest.raises(P.ProtocolError):
        ShimClient(_raw_server(answer), timeout=5).scan(_file(tmp_path, "a.txt", b"hi"))


def test_infected_without_a_name_still_counts_as_infected(tmp_path):
    def answer(conn):
        P.recv_json(conn, P.MAX_HEADER)
        while P.recv_chunk(conn):
            pass
        conn.sendall(b'{"ok": true, "verdict": "infected", "threat": ""}\n')

    r = ShimClient(_raw_server(answer), timeout=5).scan(_file(tmp_path, "a.txt", b"hi"))
    assert r["verdict"] == "infected" and r["threat"]


def test_no_shim_listening_is_an_os_error(tmp_path):
    with pytest.raises(OSError):
        ShimClient("/tmp/kmav-does-not-exist.sock", timeout=2).scan(_file(tmp_path, "a.txt", b"hi"))


def test_command_driver_maps_exit_codes(tmp_path):
    from backend.app.enginepack.shim import CommandDriver

    script = tmp_path / "scan.sh"
    script.write_text("#!/bin/sh\ngrep -q EICAR \"$1\" && { echo 'FOUND: Test.Virus'; exit 1; }\ngrep -q BROKEN \"$1\" && exit 7\nexit 0\n")
    script.chmod(0o755)
    drv = CommandDriver([str(script), "{path}"], {0}, {1}, str(tmp_path), threat_regex=r"FOUND: (\S+)")
    assert drv.scan_stream(iter([b"clean"]), 5)["verdict"] == "clean"
    r = drv.scan_stream(iter([EICAR_TEST_STRING.encode()]), 68)
    assert r["verdict"] == "infected" and r["threat"] == "Test.Virus"
    assert drv.scan_stream(iter([b"BROKEN"]), 6)["verdict"] == "error"
    assert not list(tmp_path.glob("scan-*")), "the scratch copy is removed"
    with pytest.raises(ValueError):
        CommandDriver([str(script)], {0}, {1}, str(tmp_path))


# ------------------------------------------------------------------------------ PackScanner + runtime


@pytest.fixture()
def pack_env(tmp_path, monkeypatch, signer):
    """A signed fake pack installed under a temporary root, and a temporary engine socket folder."""
    root = tmp_path / "engine-packs"
    sockdir = tempfile.mkdtemp(prefix="kmav-eng-", dir="/tmp")
    monkeypatch.setattr(runtime, "ENGINE_SOCKET_DIR", sockdir)
    keys: list[bytes] = []
    monkeypatch.setattr(contract, "packs_root", lambda: root)
    monkeypatch.setattr(contract, "trusted_keys", lambda: keys)

    def install(**over: Any) -> dict[str, Any]:
        m = manifest(**over)
        d = root / m["pack_id"]
        d.mkdir(parents=True, exist_ok=True)
        data = _bytes(m)
        doc, pub = signer(data)
        (d / "manifest.json").write_bytes(data)
        (d / "manifest.sig").write_text(json.dumps(doc))
        if pub not in keys:
            keys.append(pub)
        return m

    return {"install": install, "sockdir": sockdir, "root": root, "keys": keys}


def _scanner(runtime_kind: str = "host", max_age: int = 0, pack_id: str = "fake-av") -> PackScanner:
    return PackScanner(engine_id=7, name="Fake pack", engine_type="pack", config={"pack_id": pack_id, "runtime": runtime_kind},
                       timeout_seconds=10, max_db_age_hours=max_age)


def _serve_at(path: str, driver: Driver, man: dict[str, Any], digest: str = DIGEST):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    srv = make_server(path, Shim(driver, man, image_digest=digest))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_pack_scanner_host_runtime_scans_and_is_healthy(tmp_path, pack_env):
    m = pack_env["install"]()
    srv = _serve_at(os.path.join(pack_env["sockdir"], "fake-av.sock"), FakeDriver(), m, digest="")
    try:
        s = _scanner("host")
        assert s.scan_file(_file(tmp_path, "a.txt", b"hello")).verdict == ScanVerdict.CLEAN
        r = s.scan_file(_file(tmp_path, "e.com", EICAR_TEST_STRING.encode()))
        assert r.verdict == ScanVerdict.INFECTED and r.threat_name == "Eicar-Test-Signature" and r.db_version == "42"
        h = s.check_health()
        assert h.healthy and h.extra["runtime"] == "host" and h.db_version == "42"
        # a database older than the engine's limit is "degraded", exactly like the built-in engines
        stale = _scanner("host", max_age=1).check_health()
        assert not stale.healthy and stale.status == "degraded" and "stale" in stale.message
    finally:
        srv.shutdown()
        srv.server_close()


def test_pack_scanner_container_checks_the_signed_image_digest(tmp_path, pack_env):
    m = pack_env["install"]()
    sock = os.path.join(pack_env["sockdir"], "fake-av", "engine.sock")
    srv = _serve_at(sock, FakeDriver(), m, digest="sha256:" + "cd" * 32)
    try:
        h = _scanner("container").check_health()
        assert not h.healthy and "digest mismatch" in h.message
    finally:
        srv.shutdown()
        srv.server_close()
    srv = _serve_at(sock, FakeDriver(), m, digest=DIGEST)
    try:
        assert _scanner("container").check_health().healthy
    finally:
        srv.shutdown()
        srv.server_close()


def test_pack_scanner_is_fail_closed(tmp_path, pack_env):
    f = _file(tmp_path, "a.txt", b"hello")
    # not installed
    assert _scanner(pack_id="nope").scan_file(f).verdict == ScanVerdict.ERROR
    # installed but the shim is not running (stopped / crashed container)
    pack_env["install"]()
    r = _scanner("host").scan_file(f)
    assert r.verdict == ScanVerdict.ERROR and "fake-av" in r.details
    assert not _scanner("host").check_health().healthy
    # a runtime the signed manifest does not allow
    pack_env["install"](pack_id="host-only", runtimes=["host"], image={})
    h = _scanner("container", pack_id="host-only").check_health()
    assert not h.healthy and "does not allow the container runtime" in h.message
    # signature no longer trusted (key removed)
    pack_env["keys"].clear()
    assert "cannot be used" in _scanner("host").scan_file(f).details
    # an engine that crashes while scanning
    pack_env["install"]()
    srv = _serve_at(os.path.join(pack_env["sockdir"], "fake-av.sock"), FakeDriver("raise"), manifest(), digest="")
    try:
        assert _scanner("host").scan_file(f).verdict == ScanVerdict.ERROR
    finally:
        srv.shutdown()
        srv.server_close()


def test_pack_on_another_socket_is_refused(tmp_path, pack_env):
    pack_env["install"]()
    other = pack_env["install"](pack_id="other-av")
    srv = _serve_at(os.path.join(pack_env["sockdir"], "fake-av.sock"), FakeDriver(), other, digest="")
    try:
        h = _scanner("host").check_health()
        assert not h.healthy and "not 'fake-av'" in h.message
    finally:
        srv.shutdown()
        srv.server_close()


def test_registry_builds_pack_scanner_and_limits_parallel_engines(monkeypatch, tmp_path):
    from backend.app.db import ScannerEngine
    from backend.app.scanners import registry

    row = ScannerEngine(id=1, name="P", engine_type="pack", config_json='{"pack_id": "x"}', required=True, max_file_size_mb=0,
                        oversize_policy="skip_with_log", timeout_seconds=5, max_db_age_hours=0)
    assert isinstance(registry.build_scanner_instance(row), PackScanner)

    seen = {}

    class Pool:
        def __init__(self, max_workers):
            seen["workers"] = max_workers
            raise RuntimeError("stop")

    monkeypatch.setattr(registry, "ThreadPoolExecutor", Pool)
    monkeypatch.setattr(resources, "mem_total_mb", lambda meminfo="/proc/meminfo": 3900)
    with pytest.raises(RuntimeError):
        registry.scan_file_multi_engine(tmp_path, [registry.build_scanner_instance(row)] * 4)
    assert seen["workers"] == 2


def test_memory_budget_for_4_and_8_gb_kiosks():
    assert [resources.max_parallel(5, t) for t in (3900, 7900, 16000)] == [2, 3, 5]
    assert resources.max_parallel(1, 3900) == 1 and resources.max_parallel(0, 3900) == 0

    class R:
        def __init__(self, i, t, cfg="{}", enabled=True):
            self.id, self.name, self.engine_type, self.config_json, self.enabled = i, t, t, cfg, enabled

    rows = [R(1, "clamav"), R(2, "kesl"), R(3, "icap"), R(4, "yara", enabled=False)]
    b = resources.budget(rows, total_mb=3900)
    assert b["engines_mb"] == 1300 + 900 and b["available_mb"] == 3900 - 1536 and not b["over"]
    ok, info = resources.fits(rows, "pack", {"memory_mb": 1024}, total_mb=3900)
    assert not ok and info["need_mb"] == 1024
    assert resources.fits(rows, "pack", {"memory_mb": 1024}, total_mb=7900)[0]
    assert resources.fits(rows, "pack", {}, total_mb=0)[0]  # unknown RAM: nothing to compare with
    remote = R(5, "clamav", json.dumps({"mode": "tcp", "tcp_host": "10.0.0.9"}))
    assert resources.budget([remote], total_mb=3900)["engines_mb"] == 0
    meminfo = tempfile.NamedTemporaryFile("w", delete=False)
    meminfo.write("MemTotal:        8040000 kB\nMemFree: 1 kB\n")
    meminfo.close()
    assert resources.mem_total_mb(meminfo.name) == 8040000 // 1024


def test_quadlet_unit_is_locked_down_and_pinned():
    m = contract.parse_manifest(_bytes(manifest()))
    q = runtime.render_quadlet(m)
    for line in ("Network=none", "ReadOnly=true", "NoNewPrivileges=true", "DropCapability=all",
                 f"Image=localhost/kiosk-mav/engine-fake:42@{DIGEST}", "--memory=512m --memory-swap=512m",
                 "MemoryMax=576M", "Tmpfs=/tmp:rw,size=64m", f"Environment=KMAV_IMAGE_DIGEST={DIGEST}"):
        assert line in q, line
    assert "Volume=" in q and ":/run/kmav:" in q
    host = contract.parse_manifest(_bytes(manifest(runtimes=["host"], image={})))
    with pytest.raises(ValueError):
        runtime.runtime_for_pack({"runtime": "host"}, host).quadlet()


def test_describe_every_kind_of_engine(monkeypatch):
    monkeypatch.setattr(runtime, "package_version", lambda pkg: "1:1.4.1+dfsg-1" if pkg == "clamav-daemon" else "")
    monkeypatch.setattr(runtime, "file_digest", lambda path: "sha256:" + "11" * 32)
    c = runtime.describe("clamav", {"mode": "socket"})
    assert c["runtime"] == "host" and c["source"] == "os_package" and c["source_detail"] == "clamav-daemon" and c["version"].startswith("1:1.4")
    assert runtime.describe("clamav", {"mode": "tcp", "tcp_host": "10.1.1.1"})["runtime"] == "network"
    assert runtime.describe("icap", {"host": "kwts", "port": 1344})["source_detail"] == "kwts:1344"
    y = runtime.describe("custom_cli", {"binary_path": "/opt/x/scan"})
    assert y["source"] == "program" and y["source_detail"] == "/opt/x/scan"
    m = contract.parse_manifest(_bytes(manifest()))
    p = runtime.describe("pack", {"pack_id": "fake-av", "runtime": "container"}, m)
    assert (p["runtime"], p["source"], p["digest"], p["serial"], p["verified"]) == ("container", "pack", DIGEST, 3, True)
    assert runtime.describe("pack", {"pack_id": "gone"}, None, "pack is not installed")["verified"] is False


def test_real_file_digest_and_cache(tmp_path):
    f = tmp_path / "prog"
    f.write_bytes(b"abc")
    runtime.clear_cache()
    assert runtime.file_digest(str(f)) == "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert runtime.file_digest(str(tmp_path / "missing")) == ""


# ----------------------------------------------------------------------------------------------- API


def test_api_pack_engine_needs_a_signed_pack_and_enough_ram(env_ctx, pack_env, monkeypatch):
    client = env_ctx["client"]
    hdr = _login(client, "admin", "AdminPass123!")
    # no pack installed: the choice is not offered and cannot be forced
    assert "pack" not in [p["engine_type"] for p in client.get("/api/scanners/presets", headers=hdr).json()]
    body = {"name": "Pack AV", "engine_type": "pack", "config": {"pack_id": "fake-av", "runtime": "container"}}
    r = client.post("/api/scanners", json=body, headers=hdr)
    assert r.status_code == 400 and "fake-av" in r.json()["detail"]
    pack_env["install"]()
    preset = next(p for p in client.get("/api/scanners/presets", headers=hdr).json() if p["engine_type"] == "pack")
    assert next(f for f in preset["fields"] if f["key"] == "pack_id")["options"] == ["fake-av"]
    assert client.get("/api/scanners/packs", headers=hdr).json()[0]["verified"] is True
    # a runtime the manifest does not allow
    pack_env["install"](pack_id="host-only", runtimes=["host"], image={})
    r = client.post("/api/scanners", json={**body, "config": {"pack_id": "host-only", "runtime": "container"}}, headers=hdr)
    assert r.status_code == 400
    # not enough RAM on a small kiosk (the test kiosk already has its mock engine)
    monkeypatch.setattr(resources, "mem_total_mb", lambda meminfo="/proc/meminfo": 1900)
    r = client.post("/api/scanners", json=body, headers=hdr)
    assert r.status_code == 409 and "رم" in r.json()["detail"]
    monkeypatch.setattr(resources, "mem_total_mb", lambda meminfo="/proc/meminfo": 7900)
    r = client.post("/api/scanners", json=body, headers=hdr)
    assert r.status_code == 200, r.text
    eng = r.json()
    assert eng["runtime"]["runtime"] == "container" and eng["runtime"]["digest"] == DIGEST and eng["runtime"]["serial"] == 3
    res = client.get("/api/scanners/resources", headers=hdr).json()
    assert res["total_mb"] == 7900 and any(e["memory_mb"] == 512 for e in res["engines"]) and res["parallel"] >= 1
    # a standard user sees no runtime details
    uhdr = _login(client, "operator", "OperPass123!")
    assert all(e.get("runtime") is None for e in client.get("/api/scanners", headers=uhdr).json())
    assert client.get("/api/scanners/resources", headers=uhdr).status_code == 403


# ------------------------------------------------------------------------- engines page, upgrade, OS
ROOT = Path(__file__).resolve().parents[1]


def test_engines_page_shows_runtime_slots_memory_and_rollback():
    js = (ROOT / "frontend/app.js").read_text()
    for needle in ("engineRuntimeLine(e)", "/api/scanners/resources", "/rollback-db", "db_slots", "memoryBanner(res)",
                   'r.code === "rolled_back"', "shortDigest(", "RUNTIME_LABEL()[e.runtime]"):
        assert needle in js, needle
    assert "max-width:920px" not in js  # settings pages stay full width


def test_central_console_gets_runtime_facts(env_ctx, monkeypatch):
    from backend.app.central import agent

    client = env_ctx["client"]
    hdr = _login(client, "admin", "AdminPass123!")
    r = client.post("/api/scanners", headers=hdr, json={"name": "YARA", "engine_type": "yara", "required": False, "config": {}})
    assert r.status_code == 200, r.text
    monkeypatch.setattr(runtime, "describe_json", lambda t, c: {"runtime": "host", "version": "9.9", "digest": DIGEST})
    eng = agent.collect_facts()["engines"]
    assert eng and eng[0]["runtime"] == "host" and eng[0]["engine_version"] == "9.9" and eng[0]["digest"] == DIGEST


def test_install_needs_ubuntu_24_04_and_upgrade_warns():
    inst = (ROOT / "install.sh").read_text()
    assert "24.04" in inst and "--allow-unsupported-os" in inst and "22.04 / 24.04" not in inst
    up = (ROOT / "system/deploy/upgrade.sh").read_text()
    assert "no longer supported" in up
    assert "/run/kiosk-mav-engines" in (ROOT / "system/tmpfiles/kiosk-mav.conf").read_text()
