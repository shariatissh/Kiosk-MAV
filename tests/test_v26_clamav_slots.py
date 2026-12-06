"""2.6.0: atomic ClamAV database switch with automatic rollback (A/B slots under /var/lib/clamav)."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import os
import shutil
import sys
from pathlib import Path

import pytest

from backend.app import privileged
from backend.app.privileged import HelperResult
from backend.app.scanners import updates
from tests.test_kiosk_mav import _login
from tests.test_v233_clamav_updates import _engine, _run_helper, cvd

ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")

WRITE_DAILY = 'printf "%s" "$NEW_DAILY" | base64 -d > "$DBDIR/daily.cvd"; echo "daily.cvd updated"; exit 0'


def _flat_db(tmp: Path, daily: int = 100) -> Path:
    db = tmp / "clamdb"
    db.mkdir(exist_ok=True)
    (db / "daily.cvd").write_bytes(cvd(daily))
    (db / "main.cvd").write_bytes(cvd(62))
    (db / "freshclam.dat").write_bytes(b"state")
    return db


def _version(path: Path) -> int:
    h = updates.read_cvd_header(path)
    assert h is not None
    return h["version"]


def _pack_dir(tmp: Path, daily: bytes) -> Path:
    d = tmp / "av-packs" / "clamav" / "pkg1"
    d.mkdir(parents=True, exist_ok=True)
    (d / "daily.cvd").write_bytes(daily)
    return d


def test_init_slots_moves_the_database_and_points_clamd_at_it(tmp_path):
    db = _flat_db(tmp_path)
    rc, out, _ = _run_helper(tmp_path, "exit 0", "clamav", "--init-slots", mem_kb=4_000_000)
    assert rc == 0, out
    assert os.readlink(db / "current") == "slot-a"
    assert _version(db / "slot-a" / "daily.cvd") == 100 and (db / "slot-a" / "freshclam.dat").exists()
    assert not (db / "daily.cvd").exists() and (db / "slot-b").is_dir()
    for c in ("clamd.conf", "freshclam.conf"):
        lines = (tmp_path / "etc-clamav" / c).read_text().splitlines()
        assert lines.count(f"DatabaseDirectory {db}/current") == 1 and "DatabaseDirectory /var/lib/clamav" not in lines
    clamd = (tmp_path / "etc-clamav" / "clamd.conf").read_text()
    assert "ConcurrentDatabaseReload no" in clamd and "LocalSocket" in clamd  # 4 GB: one database in memory
    # idempotent
    rc, out, _ = _run_helper(tmp_path, "exit 0", "clamav", "--init-slots", mem_kb=4_000_000)
    assert rc == 0 and "moved" not in out and os.readlink(db / "current") == "slot-a"
    assert (tmp_path / "etc-clamav" / "clamd.conf").read_text().count("ConcurrentDatabaseReload") == 1


def test_big_kiosk_keeps_concurrent_reload(tmp_path):
    _flat_db(tmp_path)
    rc, _, _ = _run_helper(tmp_path, "exit 0", "clamav", "--init-slots", mem_kb=8_000_000)
    assert rc == 0 and "ConcurrentDatabaseReload" not in (tmp_path / "etc-clamav" / "clamd.conf").read_text()


def test_package_update_switches_slots_and_keeps_the_previous_database(tmp_path):
    db = _flat_db(tmp_path)
    _pack_dir(tmp_path, cvd(101))
    rc, out, _ = _run_helper(tmp_path, "exit 0", "clamav", "--from-dir", str(tmp_path / "av-packs/clamav/pkg1"))
    assert rc == 0, out
    assert "KMAV-DB-SLOT slot-b" in out and os.readlink(db / "current") == "slot-b"
    assert _version(db / "current" / "daily.cvd") == 101
    assert _version(db / "slot-a" / "daily.cvd") == 100, "the previous database is kept for a rollback"
    assert _version(db / "current" / "main.cvd") == 62, "files not in the package are carried over"
    # manual rollback to the previous database
    rc, out, _ = _run_helper(tmp_path, "exit 0", "clamav", "--rollback")
    assert rc == 0, out
    assert os.readlink(db / "current") == "slot-a" and _version(db / "current" / "daily.cvd") == 100


@pytest.mark.parametrize("marker, why", [(b"NOEICAR", "EICAR test file was not caught"),
                                         (b"BADRELOAD", "did not load the new database")])
def test_a_database_that_fails_the_live_test_is_rolled_back(tmp_path, marker, why):
    db = _flat_db(tmp_path)
    _pack_dir(tmp_path, cvd(102, marker))
    rc, out, _ = _run_helper(tmp_path, "exit 0", "clamav", "--from-dir", str(tmp_path / "av-packs/clamav/pkg1"))
    assert rc == 40, out
    assert "KMAV-ROLLED-BACK" in out and why in out
    assert os.readlink(db / "current") == "slot-a" and _version(db / "current" / "daily.cvd") == 100
    k = updates.classify_output("clamav", False, out)
    assert k["code"] == "rolled_back" and "قبلی" in k["message"]


def test_clamd_that_never_loads_the_new_database_is_rolled_back(tmp_path):
    db = _flat_db(tmp_path)
    (db / "STUCK").write_text("")
    _pack_dir(tmp_path, cvd(103))
    rc, out, _ = _run_helper(tmp_path, "exit 0", "clamav", "--from-dir", str(tmp_path / "av-packs/clamav/pkg1"))
    assert rc == 40 and "did not load the new database" in out
    assert os.readlink(db / "current") == "slot-a"


def test_vendor_download_goes_into_the_other_slot(tmp_path, monkeypatch):
    import base64

    db = _flat_db(tmp_path)
    monkeypatch.setenv("NEW_DAILY", base64.b64encode(cvd(104)).decode())
    rc, out, _ = _run_helper(tmp_path, WRITE_DAILY, "clamav")
    assert rc == 0, out
    assert os.readlink(db / "current") == "slot-b" and _version(db / "slot-b" / "daily.cvd") == 104
    assert _version(db / "slot-a" / "daily.cvd") == 100
    # a damaged download never becomes active
    monkeypatch.setenv("NEW_DAILY", base64.b64encode(cvd(105, b"CORRUPT")).decode())
    rc, out, _ = _run_helper(tmp_path, WRITE_DAILY, "clamav")
    assert rc == 40 and "damaged" in out and os.readlink(db / "current") == "slot-b"
    # "already up to date" (exit 1) switches nothing
    rc, out, _ = _run_helper(tmp_path, "exit 1", "clamav")
    assert rc == 0 and "already up to date" in out and os.readlink(db / "current") == "slot-b"


def test_rollback_without_a_previous_database_is_refused(tmp_path):
    _flat_db(tmp_path)
    rc, out, _ = _run_helper(tmp_path, "exit 0", "clamav", "--rollback")
    assert rc == 8 and "no previous database" in out


def test_undo_slots_restores_the_flat_layout(tmp_path):
    db = _flat_db(tmp_path)
    _pack_dir(tmp_path, cvd(101))
    assert _run_helper(tmp_path, "exit 0", "clamav", "--from-dir", str(tmp_path / "av-packs/clamav/pkg1"))[0] == 0
    rc, out, _ = _run_helper(tmp_path, "exit 0", "clamav", "--undo-slots")
    assert rc == 0, out
    assert not (db / "current").exists() and not (db / "slot-a").exists() and not (db / "slot-b").exists()
    assert _version(db / "daily.cvd") == 101, "the active database is the one kept"
    assert f"DatabaseDirectory {db}\n" in (tmp_path / "etc-clamav" / "clamd.conf").read_text()


def _load_helperd():
    sys.dont_write_bytecode = True
    loader = importlib.machinery.SourceFileLoader("kiosk_mav_helperd", str(ROOT / "system/bin/kiosk-mav-helperd"))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def test_web_service_may_roll_back_but_never_rearrange_the_slots():
    h = _load_helperd()
    assert h.check_request("av.update", ["clamav", "--rollback"], None) is None
    for mode in ("--init-slots", "--undo-slots"):
        assert h.check_request("av.update", ["clamav", mode], None) == "argument not allowed"


def test_install_upgrade_and_rollback_handle_the_slots():
    inst = (ROOT / "system/deploy/install-system.sh").read_text()
    assert "kiosk-mav-av-update clamav --init-slots" in inst
    up = (ROOT / "system/deploy/upgrade.sh").read_text()
    i_undo, i_restore = up.index("--undo-slots"), up.index('tar -xpzf "$B/system-files.tgz"')
    assert i_undo < i_restore, "the slots are undone with the new helper, before the old helpers come back"
    assert "--init-slots" in (ROOT / "wizard/installer.py").read_text()


# --------------------------------------------------------------------------------------- backend + API
def _slotted(tmp: Path) -> Path:
    db = tmp / "slotdb"
    (db / "slot-a").mkdir(parents=True)
    (db / "slot-b").mkdir()
    (db / "slot-a" / "daily.cvd").write_bytes(cvd(200))
    (db / "slot-b" / "daily.cvd").write_bytes(cvd(201))
    (db / "slot-b" / "main.cvd").write_bytes(cvd(62))
    (db / "current").symlink_to("slot-b")
    return db


def test_backend_reads_the_active_slot(tmp_path):
    from backend.app.scanners.clamav_scanner import ClamAvScanner

    db = _slotted(tmp_path)
    assert updates.clamav_active_dir(db) == db / "current"
    assert updates.clamav_active_dir(tmp_path) == tmp_path
    assert updates.installed_cvd_version(db, "daily") == 201
    s = ClamAvScanner(engine_id=1, name="c", engine_type="clamav", config={"db_dir": str(db), "socket_path": "/nonexistent"})
    assert s._db_headers()["daily"]["version"] == 201


def test_api_shows_slots_and_rolls_back(env_ctx, tmp_path, monkeypatch):
    client = env_ctx["client"]
    hdr = _login(client, "admin", "AdminPass123!")
    db = _slotted(tmp_path)
    eid = _engine(client, hdr, db)
    eng = next(e for e in client.get("/api/scanners", headers=hdr).json() if e["id"] == eid)
    slots = eng["runtime"]["db_slots"]
    assert slots["enabled"] and slots["active"] == "slot-b" and slots["previous"] == "slot-a" and slots["can_rollback"]
    assert slots["active_db"]["daily_version"] == 201 and slots["previous_db"]["daily_version"] == 200
    calls = []

    def fake(op, args, timeout=60, stdin=None):
        calls.append((op, args))
        (db / "current").unlink()
        (db / "current").symlink_to("slot-a")
        return HelperResult(0, "KMAV-DB-SLOT slot-a (previous database kept in slot-b)\n", "")

    monkeypatch.setattr(privileged, "run_privileged", fake)
    r = client.post(f"/api/scanners/{eid}/rollback-db", headers=hdr).json()
    assert calls == [("av.update", ["clamav", "--rollback"])]
    assert r["ok"] and r["slots"]["active"] == "slot-a"
    monkeypatch.setattr(privileged, "run_privileged", lambda op, args, timeout=60, stdin=None: HelperResult(
        40, "KMAV-ROLLED-BACK the EICAR test file was not caught\n", ""))
    r = client.post(f"/api/scanners/{eid}/rollback-db", headers=hdr).json()
    assert not r["ok"] and r["code"] == "rolled_back"
    # an engine without slots (or not ClamAV) cannot roll back
    flat = _engine_named(client, hdr, tmp_path / "flat")
    assert client.post(f"/api/scanners/{flat}/rollback-db", headers=hdr).status_code == 400
    assert client.post(f"/api/scanners/{eid}/rollback-db", headers=_login(client, "operator", "OperPass123!")).status_code == 403


def _engine_named(client, hdr, db_dir: Path) -> int:
    db_dir.mkdir(exist_ok=True)
    r = client.post("/api/scanners", headers=hdr, json={"name": "ClamAV flat", "engine_type": "clamav", "config": {"db_dir": str(db_dir)}})
    assert r.status_code == 200, r.text
    return r.json()["id"]


def test_update_that_was_rolled_back_says_so(env_ctx, tmp_path, monkeypatch):
    client = env_ctx["client"]
    hdr = _login(client, "admin", "AdminPass123!")
    eid = _engine(client, hdr, _slotted(tmp_path))
    monkeypatch.setattr(privileged, "run_privileged", lambda op, args, timeout=60, stdin=None: HelperResult(
        40, "KMAV-ROLLED-BACK clamd reload failed\n", ""))
    r = client.post(f"/api/scanners/{eid}/update-db", headers=hdr).json()
    assert r["ok"] is False and r["code"] == "rolled_back" and "clamd reload failed" in r["message"]
