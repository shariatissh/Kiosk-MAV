"""2.17: what is left of the 2.0 fleet section: the trusted keys for signed antivirus packages."""

from __future__ import annotations

import base64
import importlib.machinery
import importlib.util
from pathlib import Path

import pytest
import yaml

from backend.app.config import AppConfig
from backend.app.scanners.updates import central_pack_url
from tests.test_kiosk_mav import _login

ROOT = Path(__file__).resolve().parents[1]


def test_old_policy_address_becomes_the_package_address(env_ctx):
    old = {"fleet": {"enabled": True, "policy_url": "https://conf.example/kiosk/policy.json", "heartbeat_url": "https://x/h",
                     "poll_interval_minutes": 5, "kiosk_id": "k1", "trusted_public_keys": ["QUJD"]}}
    cfg = AppConfig.model_validate(old)
    assert cfg.fleet.model_dump() == {"trusted_public_keys": ["QUJD"],
                                      "avpack_url": "https://conf.example/kiosk/avpacks/{engine}.kmavpack"}
    old["fleet"]["avpack_url"] = "https://own/{engine}.kmavpack"
    assert AppConfig.model_validate(old).fleet.avpack_url == "https://own/{engine}.kmavpack"
    assert central_pack_url("clamav") == ""
    env_ctx["cm"].update_section("fleet", {"avpack_url": "https://own/{engine}.kmavpack"})
    assert central_pack_url("kesl") == "https://own/kesl.kmavpack"


def test_policy_bundles_are_gone(env_ctx):
    adm = _login(env_ctx["client"], "admin", "AdminPass123!")
    assert env_ctx["client"].get("/api/admin/fleet", headers=adm).status_code == 404
    assert not (ROOT / "system/bin/kiosk-mav-policy").exists()
    inst = (ROOT / "system/deploy/install-system.sh").read_text()
    assert "rm -f /usr/local/bin/kiosk-mav-policy" in inst
    up = (ROOT / "system/deploy/upgrade.sh").read_text()
    assert up.count("/usr/local/bin/kiosk-mav-policy") == 1, "still in the backup, for a rollback"


def test_upgrade_says_so_where_bundles_were_in_use(tmp_path):
    import subprocess
    import sys
    import tarfile

    up = (ROOT / "system/deploy/upgrade.sh").read_text()
    code = up.split('- "$B/system-files.tgz" <<\'PY\'\n')[1].split("\nPY\n")[0]
    for enabled, want in ((True, 0), (False, 1), (None, 1)):
        d = tmp_path / str(enabled) / "etc/kiosk-mav"
        d.mkdir(parents=True)
        (d / "config.yaml").write_text(yaml.safe_dump({} if enabled is None else {"fleet": {"enabled": enabled}}))
        tgz = tmp_path / f"{enabled}.tgz"
        with tarfile.open(tgz, "w:gz") as t:
            t.add(d, "etc/kiosk-mav")
        assert subprocess.run([sys.executable, "-c", code, str(tgz)]).returncode == want


def test_avpack_keygen(tmp_path, capsys):
    loader = importlib.machinery.SourceFileLoader("kiosk_mav_avpack", str(ROOT / "system/bin/kiosk-mav-avpack"))
    spec = importlib.util.spec_from_loader("kiosk_mav_avpack", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    key = tmp_path / "org.pem"
    assert mod.main(["keygen", str(key)]) == 0
    pub = capsys.readouterr().out.strip().rsplit(" ", 1)[-1]
    assert len(base64.b64decode(pub)) == 32 and key.stat().st_mode & 0o777 == 0o600
    assert mod.load_pub(pub) == mod._raw_pub(mod.load_private(key).public_key())
    assert mod.main(["keygen", str(key)]) == 2, "never over an existing key"


@pytest.fixture(autouse=True)
def _clean():
    yield
    for p in (ROOT / "system/bin/__pycache__",):
        if p.exists():
            import shutil

            shutil.rmtree(p)
