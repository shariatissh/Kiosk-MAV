"""2.8.1: the temporary freshclam config must be readable by freshclam under Ubuntu's AppArmor profile.

Saeed's kiosk (2026-12-07): every "Update database" from the vendor or a mirror failed with
"ERROR: Can't open/parse the config file /run/kiosk-mav-freshclam.XXXXXX.conf ... exit code 2". Ubuntu's
/etc/apparmor.d/usr.bin.freshclam (enforced) lets freshclam read /etc/clamav/*.conf and /var/lib/clamav/** only.
The fake freshclam in tests/test_v233_clamav_updates.py enforces the same rule, so these tests fail on the old code.
"""

from __future__ import annotations

import os
import shutil
import time
from pathlib import Path

import pytest

from backend.app.scanners import updates
from tests.test_v233_clamav_updates import _run_helper

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "system/bin/kiosk-mav-av-update"
pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")

# the fake freshclam saves the config it was given, so the test can read it after the helper removed it
SAVE_CONF = 'cp "$CONF" "$KIOSK_MAV_CLAMAV_DB/../seen-$(date +%s%N).conf"; '
WRITE_DAILY = 'printf "%s" "$NEW_DAILY" | base64 -d > "$DBDIR/daily.cvd"; echo "daily.cvd updated"; exit 0'


def _seen(tmp: Path) -> list[str]:
    return [p.read_text() for p in sorted(tmp.glob("seen-*.conf"))]


def test_helper_never_builds_a_freshclam_config_in_run_or_tmp():
    src = HELPER.read_text()
    assert "mktemp /run/kiosk-mav-freshclam" not in src
    assert 'mktemp "$CLAM_DB/kiosk-mav-freshclam.XXXXXX.conf"' in src


def test_vendor_update_works_under_the_apparmor_rule_and_passes_a_valid_config(tmp_path):
    rc, out, db = _run_helper(tmp_path, SAVE_CONF + 'echo "daily.cld database is up-to-date"; exit 1', "clamav")
    assert rc == 0, out
    assert "Can't open/parse" not in out and "already up to date" in out
    (conf,) = _seen(tmp_path)
    lines = [ln for ln in conf.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    assert all(len(ln.split(None, 1)) == 2 for ln in lines), conf  # "Option value" on every line
    dbdirs = [ln for ln in lines if ln.startswith("DatabaseDirectory ")]
    assert dbdirs == [f"DatabaseDirectory {db}/slot-b"]
    assert not any(ln.startswith("NotifyClamd") for ln in lines)
    assert "DatabaseMirror database.clamav.net" in lines
    # the temporary file is gone and nothing is left next to the slots
    assert not list(db.glob("kiosk-mav-freshclam.*.conf"))


def test_mirror_config_replaces_the_vendor_servers(tmp_path):
    rc, out, db = _run_helper(tmp_path, SAVE_CONF + 'echo "up-to-date"; exit 1', "clamav", "--mirror", "http://av.corp.local/clamav")
    assert rc == 0, out
    lines = _seen(tmp_path)[0].splitlines()
    assert "PrivateMirror http://av.corp.local/clamav" in lines and "ScriptedUpdates no" in lines
    assert not any(ln.startswith(("DatabaseMirror", "DatabaseCustomURL", "NotifyClamd")) for ln in lines)
    assert sum(ln.startswith("DatabaseDirectory ") for ln in lines) == 1


def test_a_broken_freshclam_conf_is_reported_with_its_line_and_nothing_is_downloaded(tmp_path):
    etc = tmp_path / "etc-clamav"
    etc.mkdir()
    (etc / "freshclam.conf").write_text("DatabaseMirror database.clamav.net\nBogusOptionWithoutValue\n")
    (etc / "clamd.conf").write_text("LocalSocket /x\n")
    rc, out, db = _run_helper(tmp_path, 'touch "$KIOSK_MAV_CLAMAV_DB/DOWNLOADED"; exit 0', "clamav")
    assert rc == 31, out
    assert "KMAV-FC-CONFIG Parse error at" in out and ":2: Unknown option BogusOptionWithoutValue" in out
    assert not (db / "DOWNLOADED").exists(), "the dry check stops before freshclam downloads anything"
    known = updates.classify_output("clamav", False, out)
    assert known["code"] == "config_error" and "Unknown option BogusOptionWithoutValue" in known["message"]


def test_an_unreadable_config_names_the_file():
    # what 2.6-2.8.0 did on a real kiosk: freshclam cannot open the file at all, no parse error line
    src = HELPER.read_text()
    assert "AppArmor blocked freshclam from reading" in src and "(AppArmor or file permissions)" in src
    text = ("ERROR: Can't open/parse the config file /run/kiosk-mav-freshclam.19wQWa.conf\n"
            "KMAV-FC-CONFIG AppArmor blocked freshclam from reading /run/kiosk-mav-freshclam.19wQWa.conf\n"
            "kiosk-mav-av-update: freshclam cannot read its configuration; nothing was downloaded")
    known = updates.classify_output("clamav", False, text)
    assert known["code"] == "config_error" and "AppArmor blocked freshclam" in known["message"]


def test_stale_temporary_configs_are_cleaned_up(tmp_path):
    db = tmp_path / "clamdb"
    db.mkdir()
    old = db / "kiosk-mav-freshclam.abc123.conf"
    old.write_text("DatabaseDirectory /x\n")
    t = time.time() - 7200
    os.utime(old, (t, t))
    rc, out, _ = _run_helper(tmp_path, 'echo "up-to-date"; exit 1', "clamav")
    assert rc == 0, out
    assert not old.exists()


@pytest.mark.skipif(not Path("/usr/bin/freshclam").exists() or not Path("/etc/clamav/freshclam.conf").exists(),
                    reason="needs the real freshclam and Ubuntu's default freshclam.conf")
@pytest.mark.parametrize("args", [(), ("--mirror", "http://av.corp.local/clamav")])
def test_real_freshclam_parses_the_generated_config(tmp_path, args):
    etc = tmp_path / "etc-clamav"
    etc.mkdir()
    shutil.copy("/etc/clamav/freshclam.conf", etc / "freshclam.conf")
    (etc / "clamd.conf").write_text("LocalSocket /x\n")
    rc, out, _ = _run_helper(tmp_path, 'echo "up-to-date"; exit 1', "clamav", *args,
                             extra_env={"REAL_FRESHCLAM": "/usr/bin/freshclam"})
    assert rc == 0, out
    assert "Can't open/parse" not in out


def test_guide_and_panel_explain_the_config_error():
    admin = (ROOT / "backend/app/admin_guide.js").read_text()
    public = (ROOT / "frontend/guide.js").read_text()
    app = (ROOT / "frontend/app.js").read_text()
    assert 'id: "p-fc-config"' in admin and "p-fc-config" not in public
    assert "Can't open/parse the config file" in admin and "AppArmor" in admin
    assert admin.count("[[p-fc-config]]") >= 3  # engines and update-source troubleshooting, stale database steps
    assert 'r.code === "config_error"' in app and "KMAV-FC-CONFIG" in app
    assert "KMAV-FC-CONFIG" in (ROOT / "docs/AV-UPDATES.md").read_text()
