"""2.7: software files (programs, scripts, disk images, firmware) only with strict guards (Saeed, 2026-12-07)."""

from __future__ import annotations

import hashlib
import struct
import time
from pathlib import Path

from fastapi.testclient import TestClient

from backend.app.scanners.base import EICAR_TEST_STRING
from backend.app.scanners.formats import check_header, role_presets
from backend.app.scanners.validator import ValidationStatus
from tests.test_kiosk_mav import _login
from tests.test_v22_formats import check, policy


def make_exe(payload: bytes = b"") -> bytes:
    head = bytearray(b"MZ" + b"\x00" * 62)
    head[60:64] = struct.pack("<I", 64)
    return bytes(head) + b"PE\x00\x00" + b"\x00" * 200 + payload


def test_software_formats_have_content_checks(tmp_path: Path):
    assert check_header("exe", make_exe())[0]
    assert not check_header("exe", b"%PDF-1.7" + b"\x00" * 100)[0]
    assert check_header("msi", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 100)[0]
    assert check_header("deb", b"!<arch>\ndebian-binary   " + b"\x00" * 50)[0]
    assert not check_header("ps1", b"\x00\x01\x02binary")[0]
    # a program renamed to .ps1 is caught (binary in a script)
    pre, _ = check(tmp_path, "run.ps1", make_exe(), policy(["ps1"]))
    assert pre.status != ValidationStatus.VALID
    # the genuine program passes the content check (it is released later only by an approved SHA-256)
    pre, deep = check(tmp_path, "setup.exe", make_exe(), policy(["exe"]))
    assert pre.status == ValidationStatus.VALID and deep.status == ValidationStatus.VALID
    iso = b"\x00" * 0x8001 + b"CD001" + b"\x00" * 100
    _, deep = check(tmp_path, "disk.iso", iso, policy(["iso"]))
    assert deep.status == ValidationStatus.VALID
    _, deep = check(tmp_path, "fake.iso", b"\x00" * 0x9000, policy(["iso"]))
    assert deep.status == ValidationStatus.BLOCKED_POLICY and deep.verdict == "damaged"  # 2.12: empty sectors


def test_templates_never_contain_software():
    from backend.app.scanners.software import SOFTWARE_EXTS

    for p in role_presets():
        assert not set(p["formats"]) & SOFTWARE_EXTS


def _setup(env_ctx) -> tuple[TestClient, dict, dict, int]:
    client: TestClient = env_ctx["client"]
    hdr = _login(client, "admin", "AdminPass123!")
    eng = client.post("/api/scanners", headers=hdr, json={
        "name": "AV", "engine_type": "custom_cli", "enabled": True, "required": True,
        "config": {"binary_path": str(env_ctx["mock_av"]), "args": ["{file_path}"], "clean_exit_codes": [0],
                   "infected_exit_codes": [1], "health_args": ["--version"]}})
    client.post(f"/api/scanners/{eng.json()['id']}/health", headers=hdr)
    # software formats need the role switch
    bad = client.post("/api/admin/roles", headers=hdr, json={"name": "it", "allowed_extensions": ["exe", "pdf"]})
    assert bad.status_code == 400
    r = client.post("/api/admin/roles", headers=hdr, json={
        "name": "it", "display_name": "IT", "allowed_extensions": ["exe", "pdf"], "software_action": "approved"})
    assert r.status_code == 200, r.text
    assert client.post("/api/auth/users", headers=hdr, json={
        "username": "tech", "password": "Sx7-paper-Trail!", "display_name": "Tech", "role": "it"}).status_code == 200
    assert client.post("/api/auth/users", headers=hdr, json={
        "username": "admin2", "password": "Sx7-second-Admin!", "display_name": "Second", "role": "admin"}).status_code == 200
    return client, hdr, _login(client, "tech", "Sx7-paper-Trail!"), r.json()["id"]


def _transfer(client, env_ctx, who, paths):
    tx = client.post("/api/transfers/start", headers=who, json={
        "device_id": "mock_usb0", "destination_id": env_ctx["dest_id"], "project_name": "Tools", "selected_paths": paths})
    assert tx.status_code == 200, tx.text
    for _ in range(80):
        st = client.get(f"/api/transfers/{tx.json()['id']}", headers=who).json()
        if st["status"] not in ("queued", "pending", "running"):
            return st
        time.sleep(0.2)
    return st


def test_infected_or_other_software_is_not_released(env_ctx):
    client, hdr, tech, _ = _setup(env_ctx)
    mock_usb: Path = env_ctx["mock_usb"]
    bad = make_exe(EICAR_TEST_STRING.encode("ascii"))
    (mock_usb / "bad.exe").write_bytes(bad)
    sha = hashlib.sha256(bad).hexdigest()
    r = client.post("/api/admin/software", headers=hdr, json={"sha256": sha, "file_name": "bad.exe"})
    assert r.json()["status"] == "approved"  # 2.15: the role needs one approval
    _transfer(client, env_ctx, tech, ["bad.exe"])
    assert not list(env_ctx["staging_dir"].rglob("bad.exe"))  # approved hash, but an antivirus found malware
    assert not client.get("/api/admin/software", headers=hdr).json()["requests"]  # and nothing is held


def test_switching_software_off_unticks_and_disables(env_ctx):
    client, hdr, tech, role_id = _setup(env_ctx)
    r = client.put(f"/api/admin/roles/{role_id}", headers=hdr, json={"software_action": "block"})
    assert r.status_code == 200 and "exe" not in r.json()["allowed_extensions"]
    from backend.app.roles import get_effective_role_policy

    assert "exe" not in get_effective_role_policy("it").allowed_extensions
