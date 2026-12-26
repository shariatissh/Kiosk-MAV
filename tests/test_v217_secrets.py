"""2.17: a stored password is kept, replaced or deleted on purpose, and never comes back; the engines page without the helper."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from backend.app.main import create_app
from tests.test_kiosk_mav import _login, env_ctx  # noqa: F401

SECRET = "Sup3r-secret-value"


@pytest.fixture()
def web(env_ctx):  # noqa: F811
    with TestClient(create_app()) as client:
        yield client, _login(client, "admin", "AdminPass123!")


def _stored(ref: str) -> str:
    from backend.app.config import get_config_manager

    return get_config_manager().get_secret(ref) or ""


def test_destination_password(web):
    client, admin = web
    cfg = {"server": "nas.local", "share": "in", "username": "svc", "password": SECRET}
    dest = client.post("/api/destinations", json={"name": "NAS", "driver": "smb", "config": cfg}, headers=admin).json()
    assert dest["config"]["has_password"] is True and SECRET not in str(dest)

    def save(**extra):
        body = {"config": {"server": "nas.local", "share": "in", "username": "svc", **extra}}
        r = client.put(f"/api/destinations/{dest['id']}", json=body, headers=admin)
        assert r.status_code == 200, r.text
        return r.json()["config"]["has_password"]

    def ref():
        import json

        from backend.app.db import StorageDestination, get_session_factory

        db = get_session_factory()()
        try:
            return json.loads(db.get(StorageDestination, dest["id"]).config_json).get("password_secret_ref", "")
        finally:
            db.close()

    first = ref()
    assert _stored(first) == SECRET
    assert save() is True and _stored(ref()) == SECRET, "no password in the request keeps the stored one"
    assert save(password="another-One-9") is True and _stored(ref()) == "another-One-9"
    assert save(password="") is False and ref() == "" and _stored(first) == "", "an empty one deletes it, also from the vault"


def test_engine_key(web):
    client, admin = web
    body = {"name": "REST AV", "engine_type": "rest", "enabled": False, "config": {"auth_header_value": SECRET}}
    kinds = {p["engine_type"]: p for p in client.get("/api/scanners/presets", headers=admin).json()}
    body["engine_type"] = next(t for t, p in kinds.items() if any(f["type"] == "password" for f in p["fields"]))
    r = client.post("/api/scanners", json=body, headers=admin)
    assert r.status_code == 200, r.text
    eng = r.json()
    assert eng["has_secret"] == ["auth_header_value"] and SECRET not in r.text
    assert SECRET not in client.get("/api/scanners", headers=admin).text

    def put(config):
        out = client.put(f"/api/scanners/{eng['id']}", json={"config": config}, headers=admin)
        assert out.status_code == 200, out.text
        return out.json()["has_secret"]

    assert put({"url": "https://av.local"}) == ["auth_header_value"]
    assert put({"auth_header_value": ""}) == []


def test_sign_in_secrets(web):
    client, admin = web
    cfg = client.get("/api/auth/config", headers=admin).json()

    def save(**extra):
        body = {**{k: cfg[k] for k in ("local_enabled", "session_ttl_minutes", "idle_timeout_minutes",
                                       "require_totp_for_admins", "ldap", "oidc")}, **extra}
        r = client.put("/api/auth/config", json=body, headers=admin)
        assert r.status_code == 200, r.text
        now = client.get("/api/auth/config", headers=admin)
        assert SECRET not in now.text
        return now.json()["ldap_has_bind_password"], now.json()["oidc_has_client_secret"]

    assert save(ldap_bind_password=SECRET, oidc_client_secret=SECRET) == (True, True)
    assert save() == (True, True)
    assert save(ldap_bind_password="") == (False, True)
    assert save(oidc_client_secret="") == (False, False)


def test_engine_containers_without_the_helper(web, monkeypatch):
    from backend.app import privileged

    def gone(*_a, **_k):
        raise privileged.HelperUnavailable("The privileged helper is not running")

    client, admin = web
    monkeypatch.setattr(privileged, "run_privileged", gone)
    r = client.get("/api/scanners/containers", headers=admin)
    assert r.status_code == 200 and r.json()["helper_ok"] is False and r.json()["packs"] == []
