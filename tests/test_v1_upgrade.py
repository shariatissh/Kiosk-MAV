"""Upgrade path: a database created by Kiosk-MAV 1.0.0 (fixture dumped from the v1 code) must be adopted,
migrated in place and keep working: logins, history, quarantine records, audit trail."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient

from backend.app.config import get_config_manager, reset_config_manager
from backend.app.db import TransferSession, get_session_factory, reset_db_engine

FIXTURE = Path(__file__).parent / "fixtures" / "v1_sample.sql"


def test_v1_database_is_adopted_and_migrated(tmp_path, monkeypatch):
    reset_config_manager()
    reset_db_engine()
    db_file = tmp_path / "kiosk_mav.db"
    con = sqlite3.connect(db_file)
    con.executescript(FIXTURE.read_text(encoding="utf-8"))
    con.close()
    assert "alembic_version" not in {r[0] for r in sqlite3.connect(db_file).execute("select name from sqlite_master")}

    monkeypatch.setenv("KIOSK_MAV_CONFIG", str(tmp_path / "config.yaml"))
    monkeypatch.setenv("KIOSK_MAV_SECRETS", str(tmp_path / "secrets.json"))
    monkeypatch.setenv("KIOSK_MAV_DEV_MODE", "1")
    monkeypatch.setenv("KIOSK_MAV_DISABLE_JANITOR", "1")
    cm = get_config_manager(tmp_path / "config.yaml")
    cm.update_section("paths", {"database_url": f"sqlite:///{db_file}", "data_dir": str(tmp_path / "data"),
                                "scratch_dir": str(tmp_path / "data" / "scratch"),
                                "quarantine_dir": str(tmp_path / "data" / "q")})

    from backend.app import manage

    assert manage.main(["migrate"]) == 0
    cols = {r[1] for r in sqlite3.connect(db_file).execute("pragma table_info(users)")}
    assert {"failed_logins", "totp_enabled", "must_change_password"} <= cols
    tables = {r[0] for r in sqlite3.connect(db_file).execute("select name from sqlite_master where type='table'")}
    assert {"auth_sessions", "login_throttle", "oidc_states", "alembic_version"} <= tables
    assert manage.main(["migrate"]) == 0  # idempotent

    from backend.app.main import create_app

    with TestClient(create_app()) as client:  # lifespan: migrate + crash recovery
        r = client.post("/api/auth/login", json={"username": "operator", "password": "OperPass123!"})
        assert r.status_code == 200, r.text  # v1 Argon2 hashes still verify
        hist = client.get("/api/transfers").json()
        ids = {t["id"] for t in hist}
        assert {"TX-V1-0001", "TX-V1-0002"} <= ids

        db = get_session_factory()()
        assert db.get(TransferSession, "TX-V1-0001").status == "completed"
        assert db.get(TransferSession, "TX-V1-0002").status == "failed"  # was "running" when v1 stopped
        db.close()

        client.cookies.clear()
        adm = client.post("/api/auth/login", json={"username": "admin", "password": "AdminPass123!"}).json()
        hdr = {"Authorization": f"Bearer {adm['access_token']}"}
        client.cookies.clear()
        q = client.get("/api/admin/quarantine", headers=hdr).json()
        assert q and q[0]["encrypted"] is False  # legacy clear-text evidence stays readable
        chain = client.get("/api/admin/audit-verify", headers=hdr).json()
        assert chain["ok"] is True and chain["legacy_unchained"] >= 1

    reset_db_engine()
    reset_config_manager()


def test_schema_downgrade_to_v1_is_exact(tmp_path, monkeypatch):
    """Manual rollback: v2 schema -> exact v1 schema (data kept), and back up again."""
    reset_config_manager()
    reset_db_engine()
    db_file = tmp_path / "k.db"
    con = sqlite3.connect(db_file)
    con.executescript(FIXTURE.read_text(encoding="utf-8"))
    v1_schema = {r[0]: {c[1] for c in con.execute(f"pragma table_info({r[0]})")}
                 for r in con.execute("select name from sqlite_master where type='table'").fetchall()}
    con.close()
    monkeypatch.setenv("KIOSK_MAV_CONFIG", str(tmp_path / "config.yaml"))
    monkeypatch.setenv("KIOSK_MAV_SECRETS", str(tmp_path / "secrets.json"))
    cm = get_config_manager(tmp_path / "config.yaml")
    cm.update_section("paths", {"database_url": f"sqlite:///{db_file}", "data_dir": str(tmp_path / "d"),
                                "scratch_dir": str(tmp_path / "d" / "s"), "quarantine_dir": str(tmp_path / "d" / "q")})
    from backend.app import manage

    assert manage.main(["migrate"]) == 0
    assert manage.main(["downgrade", "v1"]) == 0
    con = sqlite3.connect(db_file)
    after = {r[0]: {c[1] for c in con.execute(f"pragma table_info({r[0]})")}
             for r in con.execute("select name from sqlite_master where type='table'").fetchall()}
    assert after == v1_schema  # same tables, same columns as Kiosk-MAV 1.0.0
    assert con.execute("select count(*) from transfer_sessions").fetchone()[0] == 2
    assert con.execute("select count(*) from users").fetchone()[0] == 2
    con.close()
    reset_db_engine()
    assert manage.main(["migrate"]) == 0  # and forward again
    reset_db_engine()
    reset_config_manager()
