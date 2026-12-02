"""2.2.2: fresh-install regressions found on a real kiosk (install.sh and the post-install self-test)."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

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
