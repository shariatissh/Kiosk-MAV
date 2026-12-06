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

from backend.app.enginepack import contract, protocol as P
from backend.app.enginepack.client import ShimClient
from backend.app.enginepack.shim import Driver, Shim, make_server
from backend.app.scanners.base import EICAR_TEST_STRING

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
