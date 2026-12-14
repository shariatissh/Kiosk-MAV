"""Comprehensive Automated Test Suite for Kiosk-MAV Enterprise Sanitization Kiosk."""

from __future__ import annotations

import hashlib
import json
import socket
import stat
import subprocess
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app.auth.local_auth import ensure_local_user
from backend.app.config import get_config_manager, reset_config_manager
from backend.app.db import QuarantineRecord, StorageDestination, TransferSession, get_session_factory, init_db, reset_db_engine
from backend.app.main import create_app
from backend.app.pipeline.engine import run_transfer_pipeline
from backend.app.scanners.base import EICAR_TEST_STRING, ScanVerdict
from backend.app.scanners.icap_scanner import IcapScanner
from backend.app.scanners.validator import ValidationStatus, validate_media_file


def _create_fake_av_script(bin_dir: Path, name: str = "mock_av.py") -> Path:
    """Creates a realistic CLI AV binary that flags EICAR with exit code 1 and clean files with exit code 0."""
    script = bin_dir / name
    script.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "if '--version' in sys.argv:\n"
        "    print('MockEnterpriseAV 2026.12 DB-9981')\n"
        "    sys.exit(0)\n"
        "path = sys.argv[-1]\n"
        "data = open(path, 'rb').read()\n"
        "if b'EICAR-STANDARD-ANTIVIRUS-TEST-FILE' in data:\n"
        "    print('FOUND: EICAR.Test.Signature')\n"
        "    sys.exit(1)\n"
        "print('CLEAN')\n"
        "sys.exit(0)\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return script


def _generate_valid_jpeg_bytes(comment: bytes = b"") -> bytes:
    """A real, structurally valid JPEG (Pillow). ``comment`` is embedded in a COM segment."""
    import io

    from PIL import Image

    buf = io.BytesIO()
    Image.new("RGB", (16, 16), (200, 30, 30)).save(buf, format="JPEG", quality=80)
    data = buf.getvalue()
    if comment:
        com = b"\xff\xfe" + (len(comment) + 2).to_bytes(2, "big") + comment
        data = data[:2] + com + data[2:]
    return data


def _generate_valid_mp4(dest: Path) -> bool:
    """Uses ffmpeg (if available) to generate a real 1-second test MP4 video."""
    try:
        proc = subprocess.run(
            [
                "ffmpeg", "-y", "-f", "lavfi", "-i", "color=c=blue:s=64x64:d=0.5",
                "-c:v", "libx264", "-pix_fmt", "yuv420p", str(dest),
            ],
            capture_output=True,
            timeout=15,
        )
        return proc.returncode == 0 and dest.exists()
    except Exception:
        return False


@pytest.fixture()
def env_ctx(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    reset_config_manager()
    reset_db_engine()

    bin_dir = tmp_path / "mock_bins"
    bin_dir.mkdir()
    mock_av = _create_fake_av_script(bin_dir)

    mock_usb = tmp_path / "mock_usb"
    mock_usb.mkdir()
    staging_dir = tmp_path / "staging"
    staging_dir.mkdir()

    cfg_path = tmp_path / "config.yaml"
    sec_path = tmp_path / "secrets.json"
    monkeypatch.setenv("KIOSK_MAV_CONFIG", str(cfg_path))
    monkeypatch.setenv("KIOSK_MAV_SECRETS", str(sec_path))
    monkeypatch.setenv("KIOSK_MAV_EXTRA_BIN_DIR", str(bin_dir))
    monkeypatch.setenv("KIOSK_MAV_DEV_MODE", "1")

    cm = get_config_manager(cfg_path)
    cm.update_section("ui", {"allow_mock_usb": True, "mock_usb_root": str(mock_usb)})
    cm.update_section("paths", {"staging_local_dir": str(staging_dir)})

    init_db(cm.config.paths.database_url)
    db = get_session_factory()()
    ensure_local_user(db, "admin", "AdminPass123!", role="admin", display_name="Test Admin")
    ensure_local_user(db, "operator", "OperPass123!", role="user", display_name="Media Operator")

    dest = StorageDestination(
        name="Local Staging",
        driver="local",
        enabled=True,
        is_default=True,
        # like a destination upgraded from before 2.11: it keeps the signed receipt next to the files
        # (new destinations default to off; tests/test_v211_receipt.py)
        config_json=json.dumps({"base_path": str(staging_dir), "write_manifest": True}),
    )
    db.add(dest)
    db.commit()
    db.refresh(dest)
    db.close()

    app = create_app()
    client = TestClient(app)

    yield {
        "client": client,
        "app": app,
        "tmp_path": tmp_path,
        "mock_av": mock_av,
        "mock_usb": mock_usb,
        "staging_dir": staging_dir,
        "dest_id": dest.id,
        "cm": cm,
    }

    reset_db_engine()
    reset_config_manager()


def _login(client: TestClient, username: str, password: str) -> dict[str, str]:
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    token = r.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_auth_rbac_and_dynamic_no_code_av_manager(env_ctx):
    client: TestClient = env_ctx["client"]
    mock_av: Path = env_ctx["mock_av"]

    admin_hdr = _login(client, "admin", "AdminPass123!")
    user_hdr = _login(client, "operator", "OperPass123!")

    # Non-admin must be blocked from Admin endpoints
    assert client.get("/api/admin/overview", headers=user_hdr).status_code == 403
    assert client.post("/api/scanners", headers=user_hdr, json={}).status_code == 403

    # Admin lists built-in No-Code AV presets
    presets = client.get("/api/scanners/presets", headers=admin_hdr)
    assert presets.status_code == 200
    types = {p["engine_type"] for p in presets.json()}
    assert {"kesl", "clamav", "yara", "icap", "rest", "custom_cli"}.issubset(types)

    # Admin dynamically adds a Custom CLI AV engine via UI API (zero code!)
    add_res = client.post(
        "/api/scanners",
        headers=admin_hdr,
        json={
            "name": "Enterprise Custom AV #1",
            "engine_type": "custom_cli",
            "enabled": True,
            "required": True,
            "max_file_size_mb": 0,
            "timeout_seconds": 60,
            "config": {
                "binary_path": str(mock_av),
                "args": ["--scan", "{file_path}"],
                "clean_exit_codes": [0],
                "infected_exit_codes": [1],
                "threat_regex": r"FOUND:\s*(.+)",
                "health_args": ["--version"],
            },
        },
    )
    assert add_res.status_code == 200, add_res.text
    eng_id = add_res.json()["id"]
    assert add_res.json()["last_health_status"] == "healthy"

    # 1-Click Live EICAR Self-Test via Admin API
    st = client.post(f"/api/scanners/{eng_id}/selftest", headers=admin_hdr)
    assert st.status_code == 200, st.text
    st_data = st.json()
    assert st_data["passed"] is True
    assert st_data["clean_test"]["verdict"] == "clean"
    assert st_data["eicar_test"]["verdict"] == "infected"
    assert "EICAR" in st_data["eicar_test"]["threat_name"]

    # Min Required Engines Safeguard: cannot disable or delete last active engine (min=1)
    dis = client.put(f"/api/scanners/{eng_id}", headers=admin_hdr, json={"enabled": False})
    assert dis.status_code == 400
    dele = client.delete(f"/api/scanners/{eng_id}", headers=admin_hdr)
    assert dele.status_code == 400

    # Add a 2nd engine -> now deleting the 1st engine is allowed!
    add2 = client.post(
        "/api/scanners",
        headers=admin_hdr,
        json={
            "name": "Enterprise Custom AV #2",
            "engine_type": "custom_cli",
            "enabled": True,
            "required": True,
            "config": {
                "binary_path": str(mock_av),
                "args": ["{file_path}"],
                "clean_exit_codes": [0],
                "infected_exit_codes": [1],
                "health_args": ["--version"],
            },
        },
    )
    assert add2.status_code == 200
    assert client.delete(f"/api/scanners/{eng_id}", headers=admin_hdr).status_code == 200


def test_validator_3_tier_and_spoof_detection(env_ctx):
    tmp: Path = env_ctx["tmp_path"]
    from backend.app.roles import apply_role_to_policy

    # formats come from the role (2.1): the global policy alone allows nothing
    policy, _role = apply_role_to_policy("user")
    bare = tmp / "bare.jpg"
    bare.write_bytes(b"\xff\xd8\xff\xe0" + b"\x00" * 64)
    assert validate_media_file(bare, "bare.jpg", env_ctx["cm"].config.policy).status == ValidationStatus.BLOCKED_POLICY

    # Tier 1: OS Junk Auto-Skip
    junk = tmp / ".DS_Store"
    junk.write_bytes(b"Mac OS X junk")
    assert validate_media_file(junk, "folder/.DS_Store", policy).status == ValidationStatus.SKIPPED_JUNK

    # Tier 2: a format the role does not allow is blocked
    doc = tmp / "notes.pdf"
    doc.write_bytes(b"%PDF-1.7 sample")
    assert validate_media_file(doc, "notes.pdf", policy).status == ValidationStatus.BLOCKED_POLICY

    # Tier 3: Windows PE executable renamed to .mp4 MUST be caught as SPOOFED!
    spoof_mp4 = tmp / "camera_clip.mp4"
    spoof_mp4.write_bytes(b"MZ\x90\x00\x03\x00\x00\x00This program cannot be run in DOS mode.")
    val_spoof = validate_media_file(spoof_mp4, "camera_clip.mp4", policy)
    assert val_spoof.status == ValidationStatus.SPOOFED
    assert "Windows program" in val_spoof.real_type and val_spoof.verdict == "disguised"

    # Valid JPEG photo -> VALID
    photo = tmp / "IMG_0001.jpg"
    photo.write_bytes(_generate_valid_jpeg_bytes())
    assert validate_media_file(photo, "DCIM/IMG_0001.jpg", policy).status == ValidationStatus.VALID

    # Real MP4 generated via ffmpeg -> VALID (inspected by ffprobe without altering bytes)
    real_mp4 = tmp / "clip_4k.mp4"
    if _generate_valid_mp4(real_mp4):
        assert validate_media_file(real_mp4, "clip_4k.mp4", policy).status == ValidationStatus.VALID


def test_pipeline_clean_transfer_bit_exact_and_manifest(env_ctx):
    client: TestClient = env_ctx["client"]
    mock_av: Path = env_ctx["mock_av"]
    mock_usb: Path = env_ctx["mock_usb"]
    staging_dir: Path = env_ctx["staging_dir"]
    dest_id: int = env_ctx["dest_id"]

    # Register healthy AV engine
    admin_hdr = _login(client, "admin", "AdminPass123!")
    r = client.post(
        "/api/scanners",
        headers=admin_hdr,
        json={
            "name": "Primary Mock AV",
            "engine_type": "custom_cli",
            "enabled": True,
            "required": True,
            "config": {
                "binary_path": str(mock_av),
                "args": ["{file_path}"],
                "clean_exit_codes": [0],
                "infected_exit_codes": [1],
                "threat_regex": r"FOUND:\s*(.+)",
                "health_args": ["--version"],
            },
        },
    )
    assert r.status_code == 200

    # Populate simulated USB with clean photo + real MP4 + benign OS junk + unsupported txt (using skip_and_log mode)
    env_ctx["cm"].update_section("policy", {"unsupported_action": "skip_and_log"})
    dcim = mock_usb / "DCIM"
    dcim.mkdir()
    photo_bytes = _generate_valid_jpeg_bytes()
    photo_path = dcim / "A001.jpg"
    photo_path.write_bytes(photo_bytes)
    expected_photo_hash = hashlib.sha256(photo_bytes).hexdigest()

    (dcim / ".DS_Store").write_bytes(b"apple junk")
    (dcim / "readme.txt").write_text("not media")

    mp4_path = dcim / "clip.mp4"
    has_mp4 = _generate_valid_mp4(mp4_path)
    expected_mp4_hash = hashlib.sha256(mp4_path.read_bytes()).hexdigest() if has_mp4 else ""

    # Run transfer pipeline synchronously for deterministic test
    db = get_session_factory()()
    session_id = "TX-TEST-CLEAN-01"
    db.add(
        TransferSession(
            id=session_id,
            username="operator",
            auth_provider="local",
            project_name="Studio_Shoot_4K",
            destination_id=dest_id,
            status="pending",
        )
    )
    db.commit()
    db.close()

    run_transfer_pipeline(
        session_id=session_id,
        username="operator",
        auth_provider="local",
        device_id="mock_usb0",
        destination_id=dest_id,
        project_name="Studio_Shoot_4K",
    )

    db = get_session_factory()()
    tx = db.query(TransferSession).filter(TransferSession.id == session_id).first()
    assert tx is not None
    assert tx.status == "completed", tx.status_message
    assert tx.clean_files == (2 if has_mp4 else 1)
    assert tx.skipped_junk_files == 1
    assert tx.blocked_policy_files == 1
    assert tx.infected_files == 0

    final_dir = Path(tx.destination_path)
    assert final_dir.is_dir()
    # Bit-exact verification of transferred photo
    staged_photo = final_dir / "DCIM" / "A001.jpg"
    assert staged_photo.exists()
    assert hashlib.sha256(staged_photo.read_bytes()).hexdigest() == expected_photo_hash
    if has_mp4:
        staged_mp4 = final_dir / "DCIM" / "clip.mp4"
        assert staged_mp4.exists()
        assert hashlib.sha256(staged_mp4.read_bytes()).hexdigest() == expected_mp4_hash

    # Junk & unsupported files MUST NOT exist in staging!
    assert not (final_dir / "DCIM" / ".DS_Store").exists()
    assert not (final_dir / "DCIM" / "readme.txt").exists()

    # Manifest file must exist and match SHA-256
    manifest_file = final_dir / "_SCAN_MANIFEST.json"
    assert manifest_file.exists()
    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    assert manifest["transfer_id"] == session_id
    assert manifest["usb_device"]["serial"] == "MOCK-USB-0001"
    assert not list(staging_dir.glob(".inflight_*"))
    db.close()

    # v2: detached Ed25519 signature verifies on the archive side with kiosk-mav-verify; tampering is caught
    import importlib.machinery
    import importlib.util

    from backend.app import signing

    assert (final_dir / "_SCAN_MANIFEST.json.sig").exists()
    pub = env_ctx["tmp_path"] / "kiosk.pem"
    pub.write_text(signing.public_key_pem())
    script = Path(__file__).resolve().parents[1] / "system" / "bin" / "kiosk-mav-verify"
    loader = importlib.machinery.SourceFileLoader("kiosk_mav_verify", str(script))
    verify = importlib.util.module_from_spec(importlib.util.spec_from_loader("kiosk_mav_verify", loader))
    loader.exec_module(verify)
    assert verify.main([str(final_dir), "--pubkey", str(pub)]) == 0
    staged_photo.write_bytes(staged_photo.read_bytes() + b"x")
    assert verify.main([str(final_dir), "--pubkey", str(pub)]) == 1
    staged_photo.write_bytes(photo_bytes)
    (final_dir / "DCIM" / "planted.jpg").write_bytes(photo_bytes)
    assert verify.main([str(final_dir), "--pubkey", str(pub)]) == 1


def test_pipeline_strict_abort_and_atomic_rollback_on_malware(env_ctx):
    client: TestClient = env_ctx["client"]
    mock_av: Path = env_ctx["mock_av"]
    mock_usb: Path = env_ctx["mock_usb"]
    staging_dir: Path = env_ctx["staging_dir"]
    dest_id: int = env_ctx["dest_id"]

    admin_hdr = _login(client, "admin", "AdminPass123!")
    assert client.post(
        "/api/scanners",
        headers=admin_hdr,
        json={
            "name": "Strict AV",
            "engine_type": "custom_cli",
            "enabled": True,
            "required": True,
            "config": {
                "binary_path": str(mock_av),
                "args": ["{file_path}"],
                "clean_exit_codes": [0],
                "infected_exit_codes": [1],
                "threat_regex": r"FOUND:\s*(.+)",
                "health_args": ["--version"],
            },
        },
    ).status_code == 200

    # Put 1 clean photo FIRST (so it gets uploaded to .inflight), THEN 1 infected file!
    (mock_usb / "01_clean.jpg").write_bytes(_generate_valid_jpeg_bytes())
    # EICAR hidden inside a structurally valid JPEG (COM segment) so it passes the validator and must be
    # caught by the AV engine. (Appending it after EOI is now rejected earlier as a polyglot.)
    (mock_usb / "02_infected.jpg").write_bytes(_generate_valid_jpeg_bytes(EICAR_TEST_STRING.encode("ascii")))

    db = get_session_factory()()
    session_id = "TX-TEST-MALWARE-01"
    db.add(
        TransferSession(
            id=session_id,
            username="operator",
            auth_provider="local",
            project_name="Compromised_Drive",
            destination_id=dest_id,
            status="pending",
        )
    )
    db.commit()
    db.close()

    run_transfer_pipeline(
        session_id=session_id,
        username="operator",
        auth_provider="local",
        device_id="mock_usb0",
        destination_id=dest_id,
        project_name="Compromised_Drive",
    )

    db = get_session_factory()()
    tx = db.query(TransferSession).filter(TransferSession.id == session_id).first()
    assert tx is not None
    assert tx.status == "aborted_malware"
    assert tx.infected_files == 1
    assert tx.clean_files == 0  # Rolled back!

    # ATOMIC ROLLBACK VERIFICATION: Staging directory must be completely empty (not even 01_clean.jpg!)
    assert list(staging_dir.rglob("*")) == []

    # QUARANTINE VAULT VERIFICATION: Evidence preserved read-only (0400)
    qrec = db.query(QuarantineRecord).filter(QuarantineRecord.session_id == session_id).first()
    assert qrec is not None
    assert "EICAR" in qrec.threat_name
    qfile = Path(qrec.quarantine_path)
    assert qfile.exists()
    assert stat.S_IMODE(qfile.stat().st_mode) == 0o400
    db.close()


def test_rfc3507_icap_client_clean_and_infected(tmp_path: Path):
    """Tests native pure-Python ICAP scanner against an embedded RFC 3507 mock ICAP server."""
    stop_ev = threading.Event()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.listen(5)
    srv.settimeout(0.5)

    def _serve():
        while not stop_ev.is_set():
            try:
                conn, _ = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(2.0)
                data = b""
                while True:
                    try:
                        chunk = conn.recv(8192)
                    except TimeoutError:
                        break
                    if not chunk:
                        break
                    data += chunk
                    if data.startswith(b"OPTIONS") and b"\r\n\r\n" in data:
                        break
                    if data.endswith(b"\r\n0\r\n\r\n"):
                        break
                if data.startswith(b"OPTIONS"):
                    conn.sendall(
                        b"ICAP/1.0 200 OK\r\n"
                        b"Methods: RESPMOD\r\n"
                        b"Service: Mock-Enterprise-ICAP\r\n"
                        b"ISTag: \"ICAP-DB-2026\"\r\n\r\n"
                    )
                elif b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in data:
                    conn.sendall(
                        b"ICAP/1.0 200 OK\r\n"
                        b"X-Infection-Found: Type=0; Resolution=2; Threat=EICAR.ICAP.Test;\r\n"
                        b"Encapsulated: null-body=0\r\n\r\n"
                    )
                else:
                    conn.sendall(b"ICAP/1.0 204 No Modifications\r\n\r\n")

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    try:
        scanner = IcapScanner(
            engine_id=99,
            name="Enterprise ICAP",
            engine_type="icap",
            config={"host": "127.0.0.1", "port": port, "service": "avscan"},
        )
        health = scanner.check_health()
        assert health.healthy is True
        assert "ICAP-DB-2026" in health.db_version

        clean_f = tmp_path / "clean.jpg"
        clean_f.write_bytes(_generate_valid_jpeg_bytes())
        _r = scanner.scan_file(clean_f)
        assert _r.verdict == ScanVerdict.CLEAN, _r.details

        bad_f = tmp_path / "eicar.com"
        bad_f.write_text(EICAR_TEST_STRING, encoding="ascii")
        res = scanner.scan_file(bad_f)
        assert res.verdict == ScanVerdict.INFECTED
        assert "EICAR.ICAP.Test" in res.threat_name
    finally:
        stop_ev.set()
        srv.close()
        t.join(timeout=2)


def test_frontend_serving_destination_test_and_fail_closed_gate(env_ctx):
    client: TestClient = env_ctx["client"]
    admin_hdr = _login(client, "admin", "AdminPass123!")

    # Offline SPA & static assets must load cleanly
    assert client.get("/").status_code == 200
    assert client.get("/static/app.js").status_code == 200
    assert client.get("/static/styles.css").status_code == 200
    assert client.get("/api/health").json()["status"] in ("ok", "degraded")

    # Destination live write + SHA-256 test endpoint
    dest_id = env_ctx["dest_id"]
    tr = client.post(f"/api/destinations/{dest_id}/test", headers=admin_hdr)
    assert tr.status_code == 200
    assert tr.json()["ok"] is True

    # Fail-Closed Gate: With 0 active AV engines and min_required_engines=1, gate MUST block!
    gate = client.get("/api/scanners/gate-status", headers=admin_hdr)
    assert gate.status_code == 200
    assert gate.json()["ok"] is False
    assert "Fail-Closed" in gate.json()["message"]

    # Admin policy update & overview endpoints
    ov = client.get("/api/admin/overview", headers=admin_hdr)
    assert ov.status_code == 200
    assert ov.json()["policy_mode"] == "strict_abort_rollback"


def test_kesl_12_5_output_parser():
    from backend.app.scanners.kesl_scanner import KeslScanner

    clean_out = (
        "Scanned objects                     : 1\n"
        "Total detected objects              : 0\n"
        "Infected objects and other objects  : 0\n"
        "Scan errors                         : 0\n"
    )
    verdict, threat, _ = KeslScanner.parse_scan_output(0, clean_out)
    assert verdict == ScanVerdict.CLEAN
    assert threat == ""

    infected_out = (
        "Scanned objects                     : 1\n"
        "Total detected objects              : 1\n"
        "Infected objects and other objects  : 1\n"
        "Scan errors                         : 0\n"
    )
    verdict2, threat2, _ = KeslScanner.parse_scan_output(0, infected_out)
    assert verdict2 == ScanVerdict.INFECTED
    assert threat2 != ""


def test_instant_preflight_blocks_disallowed_and_renamed_pdf_before_scan(env_ctx):
    client: TestClient = env_ctx["client"]
    mock_usb: Path = env_ctx["mock_usb"]
    staging_dir: Path = env_ctx["staging_dir"]
    dest_id: int = env_ctx["dest_id"]
    user_hdr = _login(client, "operator", "OperPass123!")

    # Case 1: Disallowed .pdf file on USB -> MUST be rejected instantly in /api/transfers/start BEFORE scan!
    (mock_usb / "IMG_01.jpg").write_bytes(_generate_valid_jpeg_bytes())
    (mock_usb / "secret.pdf").write_bytes(b"%PDF-1.7\nConfidential document")

    r1 = client.post(
        "/api/transfers/start",
        headers=user_hdr,
        json={"device_id": "mock_usb0", "destination_id": dest_id, "project_name": "TestBlocked"},
    )
    assert r1.status_code == 400
    assert r1.json()["detail"]["code"] == "PREFLIGHT_BLOCKED"
    assert r1.json()["detail"]["blocked_files"][0]["path"] == "secret.pdf"
    assert list(staging_dir.rglob("*")) == []  # Nothing touched in staging!

    # Case 2: User renames secret.pdf -> renamed_photo.jpg! MUST be caught instantly by 64-byte Magic-Byte pre-flight!
    (mock_usb / "secret.pdf").unlink()
    (mock_usb / "renamed_photo.jpg").write_bytes(b"%PDF-1.7\nDisguised PDF pretending to be JPEG")

    r2 = client.post(
        "/api/transfers/start",
        headers=user_hdr,
        json={"device_id": "mock_usb0", "destination_id": dest_id, "project_name": "TestSpoofedPDF"},
    )
    assert r2.status_code == 400
    assert r2.json()["detail"]["code"] == "PREFLIGHT_SPOOFED"
    assert r2.json()["detail"]["spoofed_files"][0]["path"] == "renamed_photo.jpg"
    assert "PDF" in r2.json()["detail"]["spoofed_files"][0]["reason"]

    # Case 3: plain text renamed to .mp4. 2.12: text is inert, so it is "another format" (not transferred, listed
    # with the reason) and not "disguised"; with the default policy the start is refused because of it
    (mock_usb / "renamed_photo.jpg").unlink()
    (mock_usb / "fake_video.mp4").write_bytes(b"Hello this is just plain text renamed to mp4!")

    r3 = client.post(
        "/api/transfers/start",
        headers=user_hdr,
        json={"device_id": "mock_usb0", "destination_id": dest_id, "project_name": "TestSpoofedText"},
    )
    assert r3.status_code == 400
    assert r3.json()["detail"]["code"] == "PREFLIGHT_BLOCKED"
    assert r3.json()["detail"]["blocked_files"][0]["path"] == "fake_video.mp4"
    assert r3.json()["detail"]["blocked_files"][0]["verdict"] == "other"


def test_role_quotas_multidir_review_db_update_cancel_and_scan_logs(env_ctx):
    client: TestClient = env_ctx["client"]
    mock_av: Path = env_ctx["mock_av"]
    mock_usb: Path = env_ctx["mock_usb"]
    dest_id: int = env_ctx["dest_id"]
    admin_hdr = _login(client, "admin", "AdminPass123!")

    # 1. Add AV engine with update_args & test Manual DB Update endpoint
    eng = client.post(
        "/api/scanners",
        headers=admin_hdr,
        json={
            "name": "Updatable AV",
            "engine_type": "custom_cli",
            "enabled": True,
            "required": True,
            "config": {
                "binary_path": str(mock_av),
                "args": ["{file_path}"],
                "clean_exit_codes": [0],
                "infected_exit_codes": [1],
                "health_args": ["--version"],
                "update_args": ["--version"],
            },
        },
    )
    assert eng.status_code == 200
    eng_id = eng.json()["id"]

    upd = client.post(f"/api/scanners/{eng_id}/update-db", headers=admin_hdr)
    assert upd.status_code == 200, upd.text
    assert upd.json()["ok"] is True
    assert "MockEnterpriseAV" in upd.json()["last_db_version"]
    assert upd.json()["last_db_updated_at"] is not None

    # 2. Create Custom Role 'photographer' with strict extension & 1MB file size quota
    role_res = client.post(
        "/api/admin/roles",
        headers=admin_hdr,
        json={
            "name": "photographer",
            "display_name": "عکاس",
            "is_admin": False,
            "max_file_size_mb": 1,
            "max_session_size_mb": 5,
            "max_files_per_session": 5,
            "allowed_extensions": ["jpg", "jpeg"],
        },
    )
    assert role_res.status_code == 200, role_res.text

    # Create user 'ali' assigned to 'photographer'
    u_res = client.post(
        "/api/auth/users",
        headers=admin_hdr,
        json={"username": "ali", "password": "AliPassword1!", "display_name": "Ali", "role": "photographer"},
    )
    assert u_res.status_code == 200, u_res.text
    ali_hdr = _login(client, "ali", "AliPassword1!")

    # Populate multiple directories on USB
    (mock_usb / "DCIM").mkdir()
    (mock_usb / "AUDIO").mkdir()
    (mock_usb / "DOCS").mkdir()

    (mock_usb / "DCIM" / "small.jpg").write_bytes(_generate_valid_jpeg_bytes())
    (mock_usb / "DCIM" / "oversize.jpg").write_bytes(_generate_valid_jpeg_bytes(b"\x00" * 60000) + b"\x00" * (2 * 1024 * 1024))
    (mock_usb / "AUDIO" / "track.wav").write_bytes(b"RIFF\x24\x00\x00\x00WAVEfmt " + b"\x00" * 48)
    (mock_usb / "DOCS" / "disguised.jpg").write_bytes(b"%PDF-1.7\nSpoofed PDF")

    # 3. Directory-Grouped Pre-Transfer Review across multiple selected paths
    pre = client.post(
        "/api/usb/devices/mock_usb0/preflight",
        headers=ali_hdr,
        json={"selected_paths": ["DCIM", "AUDIO/track.wav", "DOCS/disguised.jpg"]},
    )
    assert pre.status_code == 200, pre.text
    pdata = pre.json()
    assert pdata["valid_count"] == 1
    assert pdata["valid_files"][0]["path"] == "DCIM/small.jpg"
    assert pdata["blocked_count"] == 2  # oversize.jpg (>1MB quota) + track.wav (not in photographer extensions)
    assert pdata["spoofed_count"] == 1  # disguised.jpg (PDF header)
    dir_names = {d["directory"] for d in pdata["directories"]}
    assert {"/DCIM", "/AUDIO", "/DOCS"}.issubset(dir_names)

    # 4. Transfer ONLY the user-confirmed clean file -> succeeds & appears in Detailed File Scan Logs!
    tx = client.post(
        "/api/transfers/start",
        headers=ali_hdr,
        json={
            "device_id": "mock_usb0",
            "destination_id": dest_id,
            "project_name": "PhotoShoot",
            "selected_paths": ["DCIM/small.jpg"],
        },
    )
    assert tx.status_code == 200, tx.text
    tx_id = tx.json()["id"]

    # Wait briefly for background transfer to finish
    for _ in range(30):
        st = client.get(f"/api/transfers/{tx_id}", headers=ali_hdr).json()
        if st["status"] in ("completed", "failed"):
            break
        time.sleep(0.2)
    assert st["status"] == "completed"

    # Detailed File Scan Logs in Admin Panel must contain full per-engine scan breakdown
    slogs = client.get(f"/api/admin/scan-logs?session_id={tx_id}", headers=admin_hdr)
    assert slogs.status_code == 200
    rows = slogs.json()
    assert len(rows) == 1
    assert rows[0]["relative_path"] == "DCIM/small.jpg"
    assert rows[0]["status"] == "clean"
    assert len(rows[0]["scan_results"]) == 1
    assert rows[0]["scan_results"][0]["engine_name"] == "Updatable AV"

    # 5. Reliable Cancel test on pending session
    db = get_session_factory()()
    db.add(
        TransferSession(
            id="TX-CANCEL-TEST",
            username="ali",
            auth_provider="local",
            project_name="CancelMe",
            destination_id=dest_id,
            status="running",
        )
    )
    db.commit()
    db.close()

    cres = client.post("/api/transfers/TX-CANCEL-TEST/cancel", headers=ali_hdr)
    assert cres.status_code == 200
    assert cres.json()["signalled"] is True
    after_cancel = client.get("/api/transfers/TX-CANCEL-TEST", headers=ali_hdr).json()
    assert after_cancel["status"] == "aborted_user"




