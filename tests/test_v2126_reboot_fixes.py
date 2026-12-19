"""2.12.6: after-reboot findings on the test kiosk/console – the sysctl file is read last, apport is switched off,
and host-check run as root no longer calls the program code writable."""

from __future__ import annotations

import os
import pwd
from pathlib import Path

import pytest

from backend.app import hardening

ROOT = Path(__file__).resolve().parents[1]
NEW = "99-zz-kiosk-mav-hardening.conf"


def test_sysctl_file_sorts_after_distribution_files():
    assert (ROOT / "system/sysctl" / NEW).exists() and not (ROOT / "system/sysctl/80-kiosk-mav-hardening.conf").exists()
    # systemd-sysctl / sysctl --system apply files in file-name order, the last value wins
    assert sorted(["99-protect-links.conf", "99-sysctl.conf", "99-cloudimg-ipv6.conf", NEW])[-1] == NEW
    for f in ("system/deploy/install-system.sh", "system/bin/kiosk-mav-ctl"):
        text = (ROOT / f).read_text()
        assert f"/etc/sysctl.d/{NEW}" in text and "rm -f /etc/sysctl.d/80-kiosk-mav-hardening.conf" in text
        assert "systemctl disable --now apport.service" in text
    up = (ROOT / "system/deploy/upgrade.sh").read_text()
    assert up.count(f"sysctl.d/{NEW}") == 2 and up.count("sysctl.d/80-kiosk-mav-hardening.conf") == 2  # backup + rollback
    assert f"/etc/sysctl.d/{NEW}" in (ROOT / "uninstall.sh").read_text()
    assert f"/etc/sysctl.d/{NEW}" in hardening.check_sysctl_file.__code__.co_consts


@pytest.mark.skipif(os.geteuid() != 0, reason="the root path of the check")
def test_app_code_check_reads_owner_and_mode_as_root(tmp_path, monkeypatch):
    me = pwd.getpwuid(0)
    svc = pwd.struct_passwd(("kiosk-mav", "x", 4242, 4242, "", "/", "/bin/false"))
    monkeypatch.setattr(pwd, "getpwnam", lambda n: svc if n == "kiosk-mav" else me)
    d = tmp_path / "code"
    d.mkdir()
    os.chown(d, 0, 0)
    d.chmod(0o755)
    assert not hardening._service_can_write(d)  # root-owned, go-w: os.access would have said True
    os.chown(d, 4242, 0)
    assert hardening._service_can_write(d)
    os.chown(d, 0, 4242)
    d.chmod(0o775)
    assert hardening._service_can_write(d)
    os.chown(d, 0, 0)
    d.chmod(0o757)
    assert hardening._service_can_write(d)


def test_guides_explain_the_fixes():
    admin = (ROOT / "backend/app/admin_guide.js").read_text()
    user = (ROOT / "frontend/guide.js").read_text()
    assert "99-zz-kiosk-mav-hardening.conf" in admin and "apport" in admin and "KIOSK_MAV_ENGINE_READY_WAIT" in admin
    assert "still starting" in user
