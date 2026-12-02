"""2.2.2: fresh-install regressions found on a real kiosk (install.sh and the post-install self-test)."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

from backend.app.roles import EffectiveTransferPolicy
from backend.app.scanners.validator import ValidationStatus, validate_media_file

ROOT = Path(__file__).resolve().parents[1]


def test_install_sh_never_sources_os_release_into_its_own_shell():
    """/etc/os-release defines VERSION ("26.04.1 LTS ..."); sourcing it into install.sh made the 'current'
    link point at a release that does not exist, so the service could not start."""
    body = (ROOT / "install.sh").read_text()
    assert not re.search(r"^\s*(\.|source)\s+/etc/os-release", body, re.M)
    assert subprocess.run(["bash", "-n", str(ROOT / "install.sh")]).returncode == 0
    assert '[ -x "$BASE/current/.venv/bin/python" ]' in body  # a broken link stops the install at once


def test_selftest_spoof_check_does_not_depend_on_a_role(env_ctx):
    """The acceptance test must judge the disguised content, not 'this role may not use mp4' (2.1 has no global list)."""
    tmp: Path = env_ctx["tmp_path"]
    spoof = tmp / "disguised_malware.mp4"
    spoof.write_bytes(b"MZ\x90\x00\x03\x00\x00\x00This program cannot be run in DOS mode.")
    policy = env_ctx["cm"].config.policy
    assert validate_media_file(spoof, spoof.name, policy).status == ValidationStatus.BLOCKED_POLICY  # the old check
    probe = EffectiveTransferPolicy(**policy.model_dump(), allowed_extensions=["mp4"])
    assert validate_media_file(spoof, spoof.name, probe).status == ValidationStatus.SPOOFED
    assert "EffectiveTransferPolicy" in (ROOT / "wizard" / "selftest.py").read_text()


def test_ctl_selftest_passes_the_credential_files():
    """Settings are encrypted at rest; the self-test run from kiosk-mav-ctl needs the same keys as the service."""
    body = (ROOT / "system" / "bin" / "kiosk-mav-ctl").read_text()
    block = body.split("  selftest)", 1)[1].split(";;", 1)[0] if ";;" in body.split("  selftest)", 1)[1] else body.split("  selftest)", 1)[1][:600]
    assert "KIOSK_MAV_SECRETS_KEY_FILE=/etc/kiosk-mav/credentials/secrets_key" in block
    assert "KIOSK_MAV_MANIFEST_KEY_FILE=/etc/kiosk-mav/credentials/manifest_signing_key" in block


def _snap_check(path: Path) -> bool:
    """Run is_snap_browser from the kiosk script on a path (the function is extracted, nothing else runs)."""
    body = (ROOT / "system" / "kiosk" / "kiosk-mav-kiosk").read_text()
    func = re.search(r"^is_snap_browser\(\) \{.*?^\}", body, re.M | re.S)
    assert func, "is_snap_browser() not found"
    return subprocess.run(["bash", "-c", f'{func.group(0)}\nis_snap_browser "$1"', "x", str(path)]).returncode == 0


def test_snap_browser_detection_for_the_display_unit(tmp_path):
    """A snap browser must not get NoNewPrivileges/ProtectSystem (snap-confine fails: black kiosk screen)."""
    (tmp_path / "usr/lib/snapd").mkdir(parents=True)
    (tmp_path / "snap/bin").mkdir(parents=True)
    (tmp_path / "usr/bin").mkdir(parents=True)
    snap = tmp_path / "usr/lib/snapd/snap-exec"
    snap.write_text("#!/bin/sh\n")
    (tmp_path / "usr/bin/snap").symlink_to(snap)  # 26.04: /usr/bin/snap does not stay /usr/bin/snap after readlink
    (tmp_path / "snap/bin/chromium").symlink_to(tmp_path / "usr/bin/snap")
    assert _snap_check(tmp_path / "snap/bin/chromium")
    # apt "chromium" stub that hands over to snap
    stub = tmp_path / "usr/bin/chromium"
    stub.write_text("#!/bin/sh\nexec snap run chromium \"$@\"\n")
    assert _snap_check(stub)
    # a real browser binary is not snap
    chrome = tmp_path / "usr/bin/google-chrome-stable"
    chrome.write_bytes(b"\x7fELF" + b"\x00" * 200)
    assert not _snap_check(chrome)
    unit = (ROOT / "system" / "kiosk" / "kiosk-mav-kiosk").read_text()
    assert "TimeoutStopSec=15" in unit and 'is_snap_browser "$(find_browser)"' in unit


def test_admin_networks_normalisation_and_cli():
    from backend.app.config import normalize_networks

    assert normalize_networks("192.168.101.0/24, 10.0.0.5;10.0.0.5") == ["192.168.101.0/24", "10.0.0.5/32"]
    assert normalize_networks("") == []
    with pytest.raises(ValueError):
        normalize_networks("not-an-ip")
    ctl = (ROOT / "system/bin/kiosk-mav-ctl").read_text()
    assert "admin-networks) need_root; manage admin-networks" in ctl
    assert "Management IP range" in (ROOT / "wizard/installer.py").read_text()


def test_kiosk_param_alone_does_not_start_touch_mode():
    js = (ROOT / "frontend/kiosk.js").read_text()
    assert "if (OSK) setTouch(true);" in js and "KIOSK || OSK" not in js


def test_config_save_keeps_file_mode(tmp_path):
    import os

    from backend.app.config import ConfigManager

    path = tmp_path / "config.yaml"
    mgr = ConfigManager(path)
    mgr.save()
    os.chmod(path, 0o640)
    mgr.save()
    assert (path.stat().st_mode & 0o777) == 0o640


def test_usbguard_policy_allows_bot_plus_uas_disks():
    body = (ROOT / "system/bin/kiosk-mav-usbguard-policy").read_text()
    assert body.count("08:06:50 08:06:62") == 2


def test_write_file_safely_falls_back_in_place(tmp_path, monkeypatch):
    import tempfile

    from backend.app.config import write_file_safely

    target = tmp_path / "config.yaml"
    target.write_text("old")

    def deny(*a, **k):
        raise PermissionError("directory not writable")

    monkeypatch.setattr(tempfile, "mkstemp", deny)
    write_file_safely(target, "new")
    assert target.read_text() == "new"


def test_mount_helper_accepts_uas_drives_by_usb_path():
    body = (ROOT / "system/bin/kiosk-mav-mount").read_text()
    assert '"$bus" == "scsi"' in body and "*/usb[0-9]*/*" in body
    assert "-usb-" in (ROOT / "system/udev/99-kiosk-mav-usb.rules").read_text()


def test_usb_diagnose_is_installed_and_wired():
    assert "kiosk-mav-usb-diagnose" in (ROOT / "system/deploy/install-system.sh").read_text()
    assert "usb-diagnose) need_root" in (ROOT / "system/bin/kiosk-mav-ctl").read_text()
    assert subprocess.run(["bash", "-n", str(ROOT / "system/bin/kiosk-mav-usb-diagnose")]).returncode == 0


def test_snap_chromium_policy_dir_and_shortcut_guard():
    kk = (ROOT / "system/kiosk/kiosk-mav-kiosk").read_text()
    assert "/var/snap/chromium/current/policies/managed" in kk
    js = (ROOT / "frontend/kiosk.js").read_text()
    assert 'k === "f1"' in js and 'k === "escape"' in js and '"f5"' not in js


def test_nginx_websocket_locations_repeat_the_proxy_headers():
    import re

    conf = (ROOT / "system/nginx/kiosk-mav.conf").read_text()
    blocks = re.findall(r"location [^{]+\{([^}]*)\}", conf)
    ws = [b for b in blocks if "proxy_set_header Upgrade" in b]
    assert len(ws) == 2
    for b in ws:
        for h in ("Host", "X-Real-IP", "X-Forwarded-For", "X-Forwarded-Proto"):
            assert f"proxy_set_header {h}" in b, h
    assert "ExecStopPost=+/usr/local/bin/kiosk-mav-remote" in (ROOT / "system/bin/kiosk-mav-remote").read_text()


def test_remote_support_shows_the_pointer():
    assert "wayvnc --render-cursor" in (ROOT / "system/bin/kiosk-mav-remote").read_text()
    assert "rfb.showDotCursor = true" in (ROOT / "frontend/app.js").read_text()
