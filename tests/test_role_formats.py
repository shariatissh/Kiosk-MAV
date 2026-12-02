"""2.1: allowed file formats are a per-role setting only (no global policy.allowed_extensions)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from backend.app import fleet
from backend.app.config import get_config_manager, reset_config_manager
from backend.app.db import RoleProfile, get_session_factory, init_db, reset_db_engine
from backend.app.roles import default_role_extensions, get_effective_role_policy, migrated_extensions
from tests.test_kiosk_mav import _login


def test_migrated_extensions_rules():
    base = ["jpg", "mp4", "mov"]
    assert migrated_extensions("[]", base) == base  # inherited the global list -> gets it
    assert migrated_extensions('["jpg", "png", "MP4"]', base) == ["jpg", "mp4"]  # narrowed as before
    assert migrated_extensions("not json", base) == base


def test_legacy_global_list_moves_into_roles(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    reset_config_manager()
    reset_db_engine()
    cfg = tmp_path / "config.yaml"
    db_file = tmp_path / "k.db"
    cfg.write_text(yaml.safe_dump({
        "paths": {"data_dir": str(tmp_path), "database_url": f"sqlite:///{db_file}"},
        "policy": {"allowed_extensions": ["jpg", "MP4", "xyz-no-validator"], "min_required_engines": 1},
    }), encoding="utf-8")
    monkeypatch.setenv("KIOSK_MAV_CONFIG", str(cfg))
    monkeypatch.setenv("KIOSK_MAV_SECRETS", str(tmp_path / "secrets.json"))
    monkeypatch.setenv("KIOSK_MAV_DEV_MODE", "1")
    # a 2.0 database: roles that inherit ("[]") and one with its own list
    import sqlalchemy as sa
    from alembic import command

    from backend.app.migrations.runner import _config

    cm = get_config_manager(cfg)
    assert cm.legacy_allowed_extensions == ["jpg", "MP4", "xyz-no-validator"]
    engine = sa.create_engine(f"sqlite:///{db_file}")
    with engine.begin() as conn:
        c = _config(engine)
        c.attributes["connection"] = conn
        command.upgrade(c, "0002_v2_security")
        conn.execute(sa.text(
            "INSERT INTO role_profiles (name, display_name, description, is_admin, max_file_size_mb, "
            "max_session_size_mb, max_files_per_session, allowed_extensions_json, allowed_destination_ids_json, "
            "is_system, created_at, updated_at) VALUES "
            "('user','u','',0,0,0,0,'[]','[]',1,'2026-01-01','2026-01-01'),"
            "('photo','p','',0,0,0,0,'[\"jpg\",\"png\"]','[]',0,'2026-01-01','2026-01-01')"))
    engine.dispose()

    init_db(f"sqlite:///{db_file}")
    db = get_session_factory()()
    try:
        rows = {r.name: json.loads(r.allowed_extensions_json) for r in db.query(RoleProfile).all()}
        assert rows["user"] == ["jpg", "mp4"]
        assert rows["photo"] == ["jpg"]
        assert rows["admin"] == default_role_extensions()  # seeded after the migration with the defaults
        assert get_effective_role_policy("user", db=db).allowed_extensions == ["jpg", "mp4"]
    finally:
        db.close()
    assert "allowed_extensions" not in (yaml.safe_load(cfg.read_text(encoding="utf-8"))["policy"])
    assert get_config_manager().legacy_allowed_extensions is None
    reset_db_engine()
    reset_config_manager()


def test_policy_api_has_no_global_formats_and_updates_partially(env_ctx):
    client: TestClient = env_ctx["client"]
    hdr = _login(client, "admin", "AdminPass123!")
    pol = client.get("/api/admin/policy", headers=hdr).json()["policy"]
    assert "allowed_extensions" not in pol
    env_ctx["cm"].update_section("policy", {"min_clean_verdicts_per_file": 2})
    r = client.put("/api/admin/policy", headers=hdr, json={"allowed_extensions": ["jpg"]})
    assert r.status_code == 422
    r = client.put("/api/admin/policy", headers=hdr, json={"malware_action": "per_file_quarantine"})
    assert r.status_code == 200, r.text
    p = env_ctx["cm"].config.policy
    assert p.malware_action == "per_file_quarantine"
    assert p.min_clean_verdicts_per_file == 2  # untouched field kept (was reset to its default before)


def test_role_formats_validation_and_catalog(env_ctx):
    client: TestClient = env_ctx["client"]
    hdr = _login(client, "admin", "AdminPass123!")
    cat = client.get("/api/admin/formats", headers=hdr).json()
    exts = {f["ext"] for f in cat["formats"]}
    assert {"jpg", "mp4", "cr3", "wav", "xmp"} <= exts
    assert {f["group"] for f in cat["formats"]} <= {"photo", "raw", "video", "cinema", "audio", "sidecar", "camera", "document", "office", "text", "data"}

    bad = client.post("/api/admin/roles", headers=hdr, json={"name": "x1", "allowed_extensions": ["exe"]})
    assert bad.status_code == 400
    empty = client.post("/api/admin/roles", headers=hdr, json={"name": "x2", "allowed_extensions": []})
    assert empty.status_code == 400
    ok = client.post("/api/admin/roles", headers=hdr, json={"name": "x3"})
    assert ok.status_code == 200 and ok.json()["allowed_extensions"] == cat["defaults"]
    upd = client.put(f"/api/admin/roles/{ok.json()['id']}", headers=hdr, json={"allowed_extensions": [".JPG", "cr3"]})
    assert upd.status_code == 200 and upd.json()["allowed_extensions"] == ["cr3", "jpg"]


def test_fleet_bundle_cannot_set_global_formats(env_ctx):
    with pytest.raises(fleet.BundleRejected):
        fleet._merged_config({"policy": {"allowed_extensions": ["jpg"]}})
