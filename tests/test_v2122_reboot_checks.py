"""2.12.2: what a reboot of the test kiosk and console showed (2026-12-19).

1. Engine containers did not come back after a reboot: /run is emptied, the pack's socket folder (the container's
   disk device source) was gone and Incus refused to start ("Missing source path").
2. CVE-2026-98232 was reported on patched Ubuntu kernels (tested in test_hostsec.py).
3. ``kiosk-mav-ctl host-check`` stopped with "Secrets file is encrypted but no key is available".
4. ``kiosk-mav-ctl selftest`` stopped at the secure org storage destination before showing its table.
5. The self-test marked engine and destination checks FAIL on the central console, where they do not apply.
"""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


@pytest.fixture()
def tool(tmp_path, monkeypatch):
    t = _load("kmav_engine_tool_2121", ROOT / "system" / "libexec" / "kiosk-mav-engine")
    monkeypatch.setattr(t, "SOCK_ROOT", tmp_path / "run" / "kiosk-mav-engines")
    monkeypatch.setattr(t, "TMPFILES_CONF", tmp_path / "tmpfiles.d" / "kiosk-mav-engines.conf")
    monkeypatch.setattr(shutil, "chown", lambda *a, **k: None)
    return t


def _inst(name, pack, role, status="Stopped"):
    return {"name": name, "status": status, "config": {"user.kmav.pack": pack, "user.kmav.role": role}}


def test_prepare_recreates_socket_folders_and_lists_them_for_boot(tool, monkeypatch):
    calls: list[tuple] = []
    monkeypatch.setattr(tool, "instances", lambda: [
        _inst("kmav-eset-8-aaaa", "eset", "current"), _inst("kmav-eset-7-bbbb", "eset", "previous"),
        _inst("kmav-clamav-8-cccc", "clamav", "current", "Running")])
    monkeypatch.setattr(tool, "incus", lambda *a, **k: calls.append(a) or "")
    assert tool.cmd_prepare() == 0
    for pack in ("eset", "clamav"):
        assert (tool.SOCK_ROOT / pack).is_dir()
    conf = tool.TMPFILES_CONF.read_text()
    assert f"d {tool.SOCK_ROOT}/eset 0750 root" in conf and f"d {tool.SOCK_ROOT}/clamav 0750 root" in conf
    # only the stopped *current* container is started; the previous one stays off for rollback
    assert calls == [("start", "kmav-eset-8-aaaa")]


def test_start_and_switch_create_the_folder_first(tool, monkeypatch):
    seen: list[bool] = []
    monkeypatch.setattr(tool, "incus", lambda *a, **k: seen.append((tool.SOCK_ROOT / "kesl").is_dir()) or "")
    monkeypatch.setattr(tool, "members", lambda pack: {"current": "kmav-kesl-9-dddd"})
    if hasattr(os, "geteuid"):
        monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert tool.main(["start", "kesl"]) == 0
    assert seen and all(seen)
    monkeypatch.setattr(tool, "wait_healthy", lambda pack, seconds=240: {"healthy": True})
    monkeypatch.setattr(tool, "selftest", lambda pack: {"ok": True})
    shutil.rmtree(tool.SOCK_ROOT)
    seen.clear()
    tool._switch_to("kesl", "kmav-kesl-10-eeee", "kmav-kesl-9-dddd")
    assert seen[-1] is True  # the folder exists when the new container starts


def test_install_and_upgrade_run_prepare():
    src = (ROOT / "system" / "libexec" / "kiosk-mav-engine").read_text()
    assert src.count("prepare_socket_dirs()") >= 3  # install, remove, prepare
    inst = (ROOT / "system" / "deploy" / "install-system.sh").read_text()
    assert "kiosk-mav-engine prepare" in inst and "rm -f /etc/tmpfiles.d/kiosk-mav-engines-local.conf" in inst


def test_host_check_has_root_and_vault_key():
    ctl = (ROOT / "system" / "bin" / "kiosk-mav-ctl").read_text()
    block = ctl[ctl.index("  host-check)"):ctl.index("PYEOF\n    ) ;;")]
    assert "need_root" in block and "KIOSK_MAV_SECRETS_KEY_FILE=/etc/kiosk-mav/credentials/secrets_key" in block
    assert 'deployment.role == "kiosk"' in block


def test_selftest_handles_org_storage_and_roles():
    src = (ROOT / "wizard" / "selftest.py").read_text()
    assert "SecureStorageError" in src and "SECURE_DRIVER" in src
    assert 'role == "central"' in src and "N/A" in src and "ok is False" in src


def test_secure_storage_driver_needs_a_user(env_ctx):
    """The reason the self-test stopped: building the org storage driver without a signed-in user raises."""
    from backend.app.db import get_session_factory
    from backend.app.storage.factory import build_driver_from_row
    from backend.app.storage.secure import SecureStorageError, ensure_secure_destination

    db = get_session_factory()()
    try:
        row = ensure_secure_destination(db)
        with pytest.raises(SecureStorageError):
            build_driver_from_row(row)
    finally:
        db.close()


def test_guide_mentions_reboot_engines():
    for f in ("backend/app/admin_guide.js",):
        assert "kiosk-mav-engine prepare" in (ROOT / f).read_text() and "7.0.0-48" in (ROOT / f).read_text()
    assert json  # keep import used
