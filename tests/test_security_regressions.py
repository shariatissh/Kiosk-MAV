"""Regression tests for the v2 security fixes (C1-C10, I-items). Each test fails on v1.0.0."""

from __future__ import annotations

import hashlib
import io
import json
import struct
import zipfile
from pathlib import Path

import pytest

from backend.app.config import SecurityPolicyConfig
from backend.app.roles import EffectiveTransferPolicy, default_role_extensions
from backend.app.scanners.base import ScanResult, ScanVerdict
from backend.app.scanners.validator import (
    ValidationStatus,
    fast_preflight_validate_file,
    filename_rejection_reason,
    validate_media_file,
)
from backend.app.scanners.verdict import FileVerdict, evaluate_scan_results


def _jpeg(comment: bytes = b"") -> bytes:
    from PIL import Image

    buf = io.BytesIO()
    Image.new("RGB", (8, 8), (10, 20, 30)).save(buf, format="JPEG")
    data = buf.getvalue()
    if comment:
        data = data[:2] + b"\xff\xfe" + (len(comment) + 2).to_bytes(2, "big") + comment + data[2:]
    return data


def _png() -> bytes:
    from PIL import Image

    buf = io.BytesIO()
    Image.new("RGB", (8, 8)).save(buf, format="PNG")
    return buf.getvalue()


def _res(name: str, verdict: ScanVerdict, required: bool = True) -> ScanResult:
    return ScanResult(engine_id=hash(name) % 1000, engine_name=name, engine_type="x", verdict=verdict, required=required)


# formats come from a role (2.1): validator tests use the default media formats a role starts with
POLICY = EffectiveTransferPolicy(allowed_extensions=default_role_extensions())


# ---------------------------------------------------------------- C1 coverage
class TestCoverage:
    def test_all_engines_skipped_is_not_clean(self):
        d = evaluate_scan_results([_res("A", ScanVerdict.SKIPPED_OVERSIZE)], POLICY)
        assert d.verdict == FileVerdict.UNCOVERED and not d.releasable

    def test_no_results_is_not_clean(self):
        assert evaluate_scan_results([], POLICY).verdict == FileVerdict.UNCOVERED

    def test_optional_error_only_is_not_clean(self):
        d = evaluate_scan_results([_res("A", ScanVerdict.ERROR, required=False)], POLICY)
        assert d.verdict == FileVerdict.UNCOVERED

    def test_required_error_fails(self):
        d = evaluate_scan_results([_res("A", ScanVerdict.CLEAN), _res("B", ScanVerdict.ERROR)], POLICY)
        assert d.verdict == FileVerdict.ERROR

    def test_infected_wins(self):
        d = evaluate_scan_results([_res("A", ScanVerdict.CLEAN), _res("B", ScanVerdict.INFECTED, False)], POLICY)
        assert d.verdict == FileVerdict.INFECTED

    def test_min_clean_verdicts(self):
        pol = SecurityPolicyConfig(min_clean_verdicts_per_file=2)
        assert evaluate_scan_results([_res("A", ScanVerdict.CLEAN)], pol).verdict == FileVerdict.UNCOVERED
        both = [_res("A", ScanVerdict.CLEAN), _res("B", ScanVerdict.CLEAN)]
        assert evaluate_scan_results(both, pol).verdict == FileVerdict.CLEAN

    def test_min_required_engines_cannot_be_zero(self):
        with pytest.raises(Exception):
            SecurityPolicyConfig(min_required_engines=0)


# ---------------------------------------------------------------- C2 positive parsing
class TestPositiveParsing:
    def test_kesl_empty_output_is_error(self):
        from backend.app.scanners.kesl_scanner import KeslScanner

        assert KeslScanner.parse_scan_output(0, "")[0] == ScanVerdict.ERROR
        assert KeslScanner.parse_scan_output(0, "License expired")[0] == ScanVerdict.ERROR
        assert KeslScanner.parse_scan_output(0, "Scanned objects : 0\nTotal detected objects : 0")[0] == ScanVerdict.ERROR
        assert KeslScanner.parse_scan_output(0, "Scanned objects : 1\nTotal detected objects : 0\nScan errors : 1")[0] == ScanVerdict.ERROR

    def test_kesl_unknown_db_date_is_not_healthy(self, monkeypatch):
        from backend.app.scanners.kesl_scanner import KeslScanner

        sc = KeslScanner(engine_id=1, name="k", engine_type="kesl", config={})
        monkeypatch.setattr(sc, "_app_info", lambda: {"_returncode": "0", "version": "12.5", "anti-virus databases release date": "garbage"})
        monkeypatch.setattr("os.geteuid", lambda: 1000)
        h = sc.check_health()
        assert h.healthy is False

    def test_yara_without_rules_is_error(self, tmp_path):
        from backend.app.scanners.yara_scanner import YaraScanner

        f = tmp_path / "a.jpg"
        f.write_bytes(b"x")
        sc = YaraScanner(engine_id=1, name="y", engine_type="yara", config={"rules_dir": str(tmp_path / "none")})
        assert sc.scan_file(f).verdict == ScanVerdict.ERROR

    def test_rest_missing_verdict_key_is_error(self, tmp_path, monkeypatch):
        import httpx

        from backend.app.scanners.rest_scanner import RestApiScanner

        class _Resp:
            status_code = 200

            def raise_for_status(self):
                return None

            def json(self):
                return {"status": "queued"}

        class _Client:
            def __init__(self, *a, **k):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def post(self, *a, **k):
                return _Resp()

        monkeypatch.setattr(httpx, "Client", _Client)
        f = tmp_path / "a.jpg"
        f.write_bytes(b"x")
        sc = RestApiScanner(engine_id=1, name="r", engine_type="rest", config={"scan_url": "https://av.local/scan"})
        assert sc.scan_file(f).verdict == ScanVerdict.ERROR


# ---------------------------------------------------------------- C3 filenames
@pytest.mark.parametrize(
    "name",
    [
        "a;!sh -c id;.jpg",
        "DCIM/CON.jpg",
        "x\\..\\y.jpg",
        "evil‮gpj.exe.jpg",
        "trailing.jpg ",
        "col:on.jpg",
        "nl\nname.jpg",
        "a" * 300 + ".jpg",
    ],
)
def test_unsafe_filenames_rejected(name):
    assert filename_rejection_reason(name) is not None


def test_normal_persian_filename_ok():
    assert filename_rejection_reason("عکس‌ها/۱۴۰۵/IMG_0001.jpg") is None


# ---------------------------------------------------------------- C4 read-back
def test_local_driver_detects_storage_corruption(tmp_path, monkeypatch):
    from backend.app.storage import local as local_mod

    drv = local_mod.LocalStorageDriver("t", {"base_path": str(tmp_path / "dst")})
    drv.begin_session("TX1", "p")
    src = tmp_path / "f.jpg"
    src.write_bytes(b"payload")
    monkeypatch.setattr(local_mod, "_read_back_sha256", lambda p: "0" * 64)
    with pytest.raises(IOError):
        drv.upload_file(src, "f.jpg", hashlib.sha256(b"payload").hexdigest())
    assert not list((tmp_path / "dst" / ".inflight_TX1").rglob("f.jpg*"))


# ---------------------------------------------------------------- C5 SFTP host key
def test_sftp_rejects_unpinned_and_wrong_host_key():
    import paramiko

    from backend.app.storage.sftp import HostKeyMismatch, _PinnedFingerprintPolicy, key_fingerprint

    key = paramiko.ECDSAKey.generate()
    with pytest.raises(HostKeyMismatch) as exc:
        _PinnedFingerprintPolicy("").missing_host_key(None, "h", key)
    assert exc.value.presented.startswith("SHA256:")
    with pytest.raises(HostKeyMismatch):
        _PinnedFingerprintPolicy("SHA256:AAAA").missing_host_key(None, "h", key)
    _PinnedFingerprintPolicy(key_fingerprint(key)).missing_host_key(None, "h", key)  # pinned: accepted




# ---------------------------------------------------------------- C7 scanner binaries
def test_interpreters_and_unlisted_binaries_rejected(monkeypatch, tmp_path):
    from backend.app.scanners.cli_scanner import binary_rejection_reason

    monkeypatch.delenv("KIOSK_MAV_DEV_MODE", raising=False)
    assert binary_rejection_reason("/usr/bin/python3") is not None
    assert binary_rejection_reason("/bin/sh") is not None
    assert binary_rejection_reason("/usr/bin/find") is not None
    script = tmp_path / "av.sh"
    script.write_text("#!/bin/sh\nexit 0\n")
    script.chmod(0o755)
    monkeypatch.setenv("KIOSK_MAV_EXTRA_BIN_DIR", str(tmp_path))
    assert binary_rejection_reason(str(script)) is not None  # extra dir ignored outside dev mode
    monkeypatch.setenv("KIOSK_MAV_DEV_MODE", "1")
    assert binary_rejection_reason(str(script)) is None


# ---------------------------------------------------------------- C10 validators
def _write(tmp: Path, name: str, data: bytes) -> Path:
    p = tmp / name
    p.write_bytes(data)
    return p


@pytest.mark.parametrize(
    "name,data",
    [
        ("poly.jpg", None),  # JPEG + appended ZIP
        ("poly.png", None),
        ("bom.mp4", b"\xef\xbb\xbfMZ" + b"\x00" * 200),
    ],
)
def test_polyglots_and_hidden_executables(tmp_path, name, data):
    if name == "poly.jpg":
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w") as z:
            z.writestr("payload.exe", b"MZ" + b"\x00" * 100)
        data = _jpeg() + zbuf.getvalue()
    elif name == "poly.png":
        data = _png() + b"<script>alert(1)</script>"
    p = _write(tmp_path, name, data)
    res = validate_media_file(p, name, POLICY)
    assert res.status in (ValidationStatus.SPOOFED, ValidationStatus.BLOCKED_POLICY), res


def test_valid_jpeg_with_comment_passes(tmp_path):
    p = _write(tmp_path, "ok.jpg", _jpeg(b"Shot on location"))
    assert validate_media_file(p, "ok.jpg", POLICY).status == ValidationStatus.VALID


def test_mp4_box_overflow_rejected(tmp_path):
    data = struct.pack(">I4s", 24, b"ftyp") + b"isom\x00\x00\x02\x00isomiso2" + struct.pack(">I4s", 10_000_000, b"mdat") + b"\x00" * 64
    p = _write(tmp_path, "trunc.mp4", data)
    res = validate_media_file(p, "trunc.mp4", POLICY)
    # 2.11: a box that runs past the end is a cut-short (damaged) file: never transferred, but not "disguised"
    assert res.status == ValidationStatus.BLOCKED_POLICY and res.verdict == "damaged"


def test_xml_entity_bomb_rejected(tmp_path):
    xml = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]><x:xmpmeta xmlns:x="adobe:ns:meta/">&b;</x:xmpmeta>'
    p = _write(tmp_path, "a.xmp", xml)
    assert validate_media_file(p, "a.xmp", POLICY).status == ValidationStatus.SPOOFED


def test_valid_xmp_passes(tmp_path):
    xml = b'<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"/></x:xmpmeta><?xpacket end="w"?>'
    p = _write(tmp_path, "a.xmp", xml)
    assert validate_media_file(p, "a.xmp", POLICY).status == ValidationStatus.VALID


def test_subtitle_with_script_rejected(tmp_path):
    p = _write(tmp_path, "a.srt", b"1\n00:00:01,000 --> 00:00:02,000\n<script>x()</script>\n")
    assert validate_media_file(p, "a.srt", POLICY).status == ValidationStatus.SPOOFED


def test_drp_with_embedded_executable_rejected(tmp_path):
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as z:
        z.writestr("project.xml", "<project/>")
        z.writestr("tools/run.bin", b"\x7fELF" + b"\x00" * 64)
    p = _write(tmp_path, "edit.drp", zbuf.getvalue())
    assert validate_media_file(p, "edit.drp", POLICY).status == ValidationStatus.SPOOFED


def test_extension_without_validator_is_blocked(tmp_path):
    pol = EffectiveTransferPolicy(allowed_extensions=["jpg", "xyz"])
    p = _write(tmp_path, "a.xyz", b"whatever data here")
    assert fast_preflight_validate_file(p, "a.xyz", pol).status == ValidationStatus.BLOCKED_POLICY


def test_empty_file_blocked(tmp_path):
    p = _write(tmp_path, "a.jpg", b"")
    assert fast_preflight_validate_file(p, "a.jpg", POLICY).status == ValidationStatus.BLOCKED_POLICY


def test_missing_ffprobe_is_unverifiable(tmp_path, monkeypatch):
    import shutil as _sh

    real_which = _sh.which
    monkeypatch.setattr("backend.app.scanners.validator.shutil.which", lambda n: None if n == "ffprobe" else real_which(n))
    wav = b"RIFF" + struct.pack("<I", 36) + b"WAVEfmt " + struct.pack("<IHHIIHH", 16, 1, 1, 8000, 16000, 2, 16) + b"data" + struct.pack("<I", 0)
    p = _write(tmp_path, "a.wav", wav)
    assert validate_media_file(p, "a.wav", POLICY).status == ValidationStatus.UNVERIFIABLE


# ---------------------------------------------------------------- I7 production lock & I17 secrets
def test_production_lock_blocks_weakening(tmp_path, monkeypatch):
    from backend.app.config import ConfigManager

    monkeypatch.delenv("KIOSK_MAV_DEV_MODE", raising=False)
    monkeypatch.setenv("KIOSK_MAV_SECRETS", str(tmp_path / "s.json"))
    cm = ConfigManager(tmp_path / "c.yaml")
    with pytest.raises(ValueError):
        cm.update_section("policy", {"fail_closed_on_av_error": False})
    with pytest.raises(ValueError):
        cm.update_section("ui", {"allow_mock_usb": True})
    cm.update_section("policy", {"max_concurrent_workers": 3})  # harmless change still works


def test_secrets_encrypted_at_rest(tmp_path, monkeypatch):
    from cryptography.fernet import Fernet

    from backend.app.config import ConfigManager

    key = tmp_path / "secrets_key"
    key.write_bytes(Fernet.generate_key())
    monkeypatch.setenv("KIOSK_MAV_SECRETS_KEY_FILE", str(key))
    monkeypatch.setenv("KIOSK_MAV_SECRETS", str(tmp_path / "s.json"))
    cm = ConfigManager(tmp_path / "c.yaml")
    cm.set_secret("ldap_bind_password", "S3cr3t-Value")
    raw = (tmp_path / "s.json").read_text()
    assert "S3cr3t-Value" not in raw and json.loads(raw)["_format"] == "fernet-v1"
    assert ConfigManager(tmp_path / "c.yaml").get_secret("ldap_bind_password") == "S3cr3t-Value"


def test_legacy_plaintext_secrets_upgraded(tmp_path, monkeypatch):
    from cryptography.fernet import Fernet

    from backend.app.config import ConfigManager

    (tmp_path / "s.json").write_text(json.dumps({"jwt_secret": "x" * 48, "smb_pw": "old"}))
    key = tmp_path / "k"
    key.write_bytes(Fernet.generate_key())
    monkeypatch.setenv("KIOSK_MAV_SECRETS_KEY_FILE", str(key))
    monkeypatch.setenv("KIOSK_MAV_SECRETS", str(tmp_path / "s.json"))
    cm = ConfigManager(tmp_path / "c.yaml")
    assert cm.get_secret("smb_pw") == "old"
    assert "old" not in (tmp_path / "s.json").read_text()


def test_mock_usb_requires_dev_mode(tmp_path, monkeypatch):
    from backend.app import config as cfg_mod
    from backend.app.usb.monitor import list_usb_devices

    monkeypatch.setenv("KIOSK_MAV_CONFIG", str(tmp_path / "c.yaml"))
    monkeypatch.setenv("KIOSK_MAV_SECRETS", str(tmp_path / "s.json"))
    monkeypatch.setenv("KIOSK_MAV_DEV_MODE", "1")
    cfg_mod.reset_config_manager()
    cm = cfg_mod.get_config_manager(tmp_path / "c.yaml")
    (tmp_path / "usb").mkdir()
    cm.update_section("ui", {"allow_mock_usb": True, "mock_usb_root": str(tmp_path / "usb")})
    assert any(d.is_mock for d in list_usb_devices())
    monkeypatch.delenv("KIOSK_MAV_DEV_MODE")
    assert not any(d.is_mock for d in list_usb_devices())
    cfg_mod.reset_config_manager()
