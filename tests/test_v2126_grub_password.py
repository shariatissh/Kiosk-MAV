"""2.12.6: ``kiosk-mav-ctl grub-password`` (password for changing boot settings; normal boot stays automatic).

Runs the real command against a fake /etc/grub.d and /boot/grub with stub grub-mkpasswd-pbkdf2 and update-grub.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
UBUNTU_10_LINUX = """#! /bin/sh
set -e
CLASS="--class gnu-linux --class gnu --class os"
echo "menuentry 'Ubuntu' ${CLASS} {"
echo "  linux /vmlinuz"
echo "}"
echo "submenu 'Advanced options for Ubuntu' {"
echo "  menuentry 'Ubuntu (recovery mode)' ${CLASS} { linux /vmlinuz single }"
echo "}"
"""


@pytest.fixture()
def env(tmp_path):
    if shutil.which("bash") is None:
        pytest.skip("bash needed")
    etc, boot, bak, bin_ = (tmp_path / "grub.d", tmp_path / "boot", tmp_path / "bak", tmp_path / "bin")
    for d in (etc, boot, bak, bin_):
        d.mkdir()
    (etc / "10_linux").write_text(UBUNTU_10_LINUX)
    (etc / "10_linux").chmod(0o755)
    (etc / "40_custom").write_text("#!/bin/sh\nexec tail -n +3 $0\n")
    (etc / "40_custom").chmod(0o755)
    (bin_ / "grub-mkpasswd-pbkdf2").write_text(
        "#!/bin/sh\nread a; read b\necho 'Enter password: Reenter password: PBKDF2 hash of your password is "
        "grub.pbkdf2.sha512.10000.AAAA.BBBB'\n")
    (bin_ / "update-grub").write_text(
        f"#!/bin/sh\nset -e\n: > {boot}/grub.cfg\nfor f in {etc}/*; do [ -x \"$f\" ] && sh \"$f\" >> {boot}/grub.cfg; done\n")
    for f in bin_.iterdir():
        f.chmod(0o755)
    src = (ROOT / "system/bin/kiosk-mav-ctl").read_text()
    src = (src.replace("/etc/grub.d", str(etc)).replace("/boot/grub", str(boot))
              .replace("/var/backups/kiosk-mav", str(bak))
              .replace('need_root() { [ "$(id -u)" -eq 0 ]', 'need_root() { true'))
    ctl = tmp_path / "kiosk-mav-ctl"
    ctl.write_text(src)
    ctl.chmod(0o755)
    e = dict(os.environ, PATH=f"{bin_}:{os.environ['PATH']}")
    return {"ctl": ctl, "etc": etc, "boot": boot, "env": e}


def _run(env, *args, stdin=""):
    return subprocess.run(["bash", str(env["ctl"]), "grub-password", *args], input=stdin, capture_output=True,
                          text=True, env=env["env"], timeout=30)


def test_set_protects_editing_but_keeps_normal_boot_automatic(env):
    assert "OFF" in _run(env, "status").stdout
    r = _run(env, "set", stdin="Secret-123\nSecret-123\n")
    assert r.returncode == 0, r.stderr
    cfg = (env["boot"] / "grub.cfg").read_text()
    assert 'set superusers="kioskadmin"' in cfg and "password_pbkdf2 kioskadmin grub.pbkdf2.sha512.10000.AAAA.BBBB" in cfg
    assert "menuentry 'Ubuntu' --class gnu-linux --class gnu --class os --unrestricted {" in cfg
    # the Advanced options submenu (recovery mode = root shell) stays protected
    assert "submenu 'Advanced options for Ubuntu' {" in cfg
    assert "Secret-123" not in cfg and "Secret-123" not in (env["etc"] / "01_kiosk-mav-password").read_text()
    assert oct((env["etc"] / "01_kiosk-mav-password").stat().st_mode & 0o777) == "0o700"
    assert "ON" in _run(env, "status").stdout
    assert _run(env, "remove").returncode == 0
    assert "password_pbkdf2" not in (env["boot"] / "grub.cfg").read_text()


def test_set_refuses_mismatch_and_short_passwords(env):
    assert _run(env, "set", stdin="Secret-123\nOther-1234\n").returncode == 1
    assert _run(env, "set", stdin="short\nshort\n").returncode == 1
    assert not (env["etc"] / "01_kiosk-mav-password").exists()


def test_never_leaves_a_kiosk_that_waits_for_a_password_at_boot(env):
    (env["etc"] / "10_linux").write_text(UBUNTU_10_LINUX.replace('CLASS="--class gnu-linux --class gnu --class os"',
                                                                  'CLASS="--class other"'))
    r = _run(env, "set", stdin="Secret-123\nSecret-123\n")
    assert r.returncode == 1 and "nothing changed" in r.stderr
    assert not (env["etc"] / "01_kiosk-mav-password").exists()
    assert "password_pbkdf2" not in (env["boot"] / "grub.cfg").read_text()


def test_guide_explains_it():
    g = (ROOT / "backend/app/admin_guide.js").read_text()
    assert 'id: "grub-password"' in g and "kiosk-mav-ctl grub-password set" in g
    for lang in ("fa", "en"):
        for shot in ("admin-grub-set", "admin-grub-boot"):
            assert (ROOT / f"backend/app/guide_img/{shot}-{lang}.webp").is_file()
