"""2.4: first-run setup console (open, claim, two-step first, finish, lock) and the TOTP QR code."""

from __future__ import annotations

import json
from pathlib import Path

import pyotp
import pytest
from fastapi.testclient import TestClient

from backend.app.config import get_config_manager, reset_config_manager
from backend.app.db import ScannerEngine, StorageDestination, get_session_factory, init_db, reset_db_engine
from backend.app.main import create_app

ROOT = Path(__file__).resolve().parents[1]
PW = "Very-Strong-Pass-2026"


@pytest.fixture()
def fresh(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """A just-installed kiosk: no users, setup opened by the installer."""
    reset_config_manager()
    reset_db_engine()
    monkeypatch.setenv("KIOSK_MAV_CONFIG", str(tmp_path / "config.yaml"))
    monkeypatch.setenv("KIOSK_MAV_SECRETS", str(tmp_path / "secrets.json"))
    monkeypatch.setenv("KIOSK_MAV_DEV_MODE", "1")
    cm = get_config_manager(tmp_path / "config.yaml")
    init_db(cm.config.paths.database_url)
    from backend.app.setup import open_setup

    db = get_session_factory()()
    try:
        code = open_setup(db)
    finally:
        db.close()
    yield {"code": code, "cm": cm, "app": create_app(), "tmp": tmp_path}
    reset_db_engine()
    reset_config_manager()


def _client(env, ip: str | None = None) -> TestClient:
    return TestClient(env["app"], client=(ip, 50000)) if ip else TestClient(env["app"])


def _csrf(c: TestClient) -> dict[str, str]:
    return {"X-CSRF-Token": c.cookies.get("kiosk_mav_csrf") or ""}


def _claim(c: TestClient, code: str, **kw):
    body = {"code": code, "username": "boss", "password": PW, "display_name": "Boss", "management_networks": ""}
    body.update(kw)
    return c.post("/api/setup/claim", json=body)


def _totp_on(c: TestClient) -> None:
    r = c.post("/api/auth/totp/setup", headers=_csrf(c))
    assert r.status_code == 200, r.text
    secret = r.json()["secret"]
    r = c.post("/api/auth/totp/enable", headers=_csrf(c), json={"code": pyotp.TOTP(secret).now()})
    assert r.status_code == 200, r.text


def _engine_and_destination(tmp: Path) -> None:
    db = get_session_factory()()
    try:
        db.add(ScannerEngine(name="Mock", engine_type="custom_cli", enabled=True, required=True,
                             config_json="{}", last_health_status="healthy"))
        db.add(StorageDestination(name="Local", driver="local", enabled=True, is_default=True,
                                  config_json=json.dumps({"base_path": str(tmp)}), last_test_status="ok"))
        db.commit()
    finally:
        db.close()


def test_upgraded_install_is_never_in_setup_mode(env_ctx):
    c = env_ctx["client"]
    assert c.get("/api/setup/status").json() == {"open": False}
    assert get_config_manager().config.setup.completed is True
    assert c.post("/api/setup/verify-code", json={"code": "AAAA-BBBB"}).status_code == 404
    # root cannot open it on an installation that already has an administrator
    from backend.app.setup import open_setup

    db = get_session_factory()()
    try:
        with pytest.raises(RuntimeError):
            open_setup(db)
    finally:
        db.close()


def test_full_flow_claim_totp_finish_then_locked(fresh):
    c = _client(fresh)
    st = c.get("/api/setup/status").json()
    assert st["open"] and st["stage"] == "claim" and st["code_valid"]

    assert c.post("/api/setup/verify-code", json={"code": fresh["code"].lower().replace("-", " ")}).status_code == 200
    weak = _claim(c, fresh["code"], password="short")
    assert weak.status_code == 400 and weak.json()["detail"]["code"] == "PASSWORD_POLICY"
    r = _claim(c, fresh["code"])
    assert r.status_code == 200, r.text
    assert r.json()["user"]["is_admin"] is True

    # the public part is closed now, even with the right code
    assert _claim(TestClient(fresh["app"]), fresh["code"], username="evil").status_code == 409
    assert c.get("/api/setup/status").json()["stage"] == "signin"

    # two-step sign-in comes first: the admin API refuses everything else until then
    r = c.get("/api/setup/progress")
    assert r.status_code == 403 and r.json()["detail"]["code"] == "SETUP_TOTP_FIRST"
    assert c.get("/api/admin/roles").status_code == 403
    _totp_on(c)
    prog = c.get("/api/setup/progress").json()
    assert prog["steps"]["totp"]["ok"] and set(prog["blockers"]) == {"engines", "destinations"}

    r = c.post("/api/setup/complete", headers=_csrf(c), json={"require_totp_for_admins": True})
    assert r.status_code == 409 and r.json()["detail"]["code"] == "SETUP_INCOMPLETE"
    _engine_and_destination(fresh["tmp"])
    r = c.post("/api/setup/complete", headers=_csrf(c), json={"require_totp_for_admins": True})
    assert r.status_code == 200, r.text

    cfg = get_config_manager().config
    assert cfg.setup.completed and cfg.setup.completed_by == "boss" and cfg.auth.require_totp_for_admins
    assert c.get("/api/setup/status").json() == {"open": False}
    for method, path in (("get", "/api/setup/progress"), ("post", "/api/setup/verify-code"),
                         ("post", "/api/setup/claim"), ("post", "/api/setup/complete"), ("put", "/api/setup/access")):
        body = {"code": fresh["code"], "username": "evil", "password": PW}
        assert getattr(c, method)(path, headers=_csrf(c), **({} if method == "get" else {"json": body})).status_code == 404, path
    # the admin session (two-step verified when enrolling) keeps working under the new rule
    assert c.get("/api/admin/roles").status_code == 200
    # root cannot reopen it either
    from backend.app.setup import open_setup

    db = get_session_factory()()
    try:
        with pytest.raises(RuntimeError):
            open_setup(db)
    finally:
        db.close()


def test_wrong_codes_burn_the_code(fresh):
    from backend.app.setup import MAX_FAILURES

    c = _client(fresh)
    for i in range(MAX_FAILURES):
        r = c.post("/api/setup/verify-code", json={"code": "ZZZZ-ZZZZ-ZZZZ-ZZZZ"})
        assert r.status_code == 403
        assert r.json()["detail"]["tries_left"] == MAX_FAILURES - i - 1
    r = c.post("/api/setup/verify-code", json={"code": fresh["code"]})
    assert r.status_code == 410  # even the right code is gone now
    assert c.get("/api/setup/status").json()["code_valid"] is False
    assert _claim(c, fresh["code"]).status_code == 410


def test_expired_code_is_refused(fresh):
    from backend.app.setup import code_file

    doc = json.loads(code_file().read_text())
    doc["expires_at"] = "2000-01-01T00:00:00+00:00"
    code_file().write_text(json.dumps(doc))
    r = _client(fresh).post("/api/setup/verify-code", json={"code": fresh["code"]})
    assert r.status_code == 410 and r.json()["detail"]["code"] == "SETUP_CODE_EXPIRED"


def test_code_is_stored_hashed_and_reissue_invalidates_old(fresh):
    from backend.app.setup import code_file, normalize_code, open_setup

    raw = code_file().read_text()
    assert normalize_code(fresh["code"]) not in raw
    db = get_session_factory()()
    try:
        new = open_setup(db)
    finally:
        db.close()
    c = _client(fresh)
    assert c.post("/api/setup/verify-code", json={"code": fresh["code"]}).status_code == 403
    assert c.post("/api/setup/verify-code", json={"code": new}).status_code == 200


def test_remote_claim_must_keep_own_network(fresh):
    c = _client(fresh, "192.168.50.7")
    st = c.get("/api/setup/status").json()
    assert st["local"] is False and st["suggested_network"] == "192.168.50.0/24"
    r = _claim(c, fresh["code"], management_networks="10.0.0.0/8")
    assert r.status_code == 400 and r.json()["detail"]["code"] == "NETWORK_EXCLUDES_YOU"
    r = _claim(c, fresh["code"], management_networks="192.168.50.0/24")
    assert r.status_code == 200, r.text
    assert "192.168.50.0/24" in get_config_manager().config.auth.admin_allowed_networks
    _totp_on(c)
    r = c.put("/api/setup/access", headers=_csrf(c), json={"management_networks": "10.0.0.0/8"})
    assert r.status_code == 400
    r = c.put("/api/setup/access", headers=_csrf(c), json={"management_networks": "192.168.50.7, 10.0.0.0/8"})
    assert r.status_code == 200 and r.json()["networks"] == ["192.168.50.7/32", "10.0.0.0/8"]


def test_operators_cannot_sign_in_during_setup(fresh):
    from backend.app.auth.local_auth import ensure_local_user

    db = get_session_factory()()
    try:
        ensure_local_user(db, "op", "OperPass123!xyz", role="user")
    finally:
        db.close()
    c = _client(fresh)
    r = c.post("/api/auth/login", json={"username": "op", "password": "OperPass123!xyz"})
    assert r.status_code == 403 and r.json()["detail"]["code"] == "SETUP_NOT_FINISHED"


def test_require_totp_toggle_in_auth_config(env_ctx):
    from tests.test_kiosk_mav import _login

    c = env_ctx["client"]
    hdr = _login(c, "admin", "AdminPass123!")
    cfg = c.get("/api/auth/config", headers=hdr).json()
    assert cfg["require_totp_for_admins"] is False
    body = {k: cfg[k] for k in ("local_enabled", "session_ttl_minutes", "idle_timeout_minutes", "ldap", "oidc")}
    # a session without the second factor cannot switch it on (it would lock itself out)
    r = c.put("/api/auth/config", headers=hdr, json={**body, "require_totp_for_admins": True})
    assert r.status_code == 400
    # older clients that do not send the field keep the value
    assert c.put("/api/auth/config", headers=hdr, json=body).status_code == 200
    assert get_config_manager().config.auth.require_totp_for_admins is False


def test_totp_setup_returns_scannable_qr(env_ctx):
    from tests.test_kiosk_mav import _login

    c = env_ctx["client"]
    hdr = _login(c, "admin", "AdminPass123!")
    r = c.post("/api/auth/totp/setup", headers=hdr)
    assert r.status_code == 200
    d = r.json()
    assert d["qr_svg"].startswith("<svg") and "<script" not in d["qr_svg"]
    assert d["otpauth_uri"].startswith("otpauth://totp/")
    try:
        import numpy as np
        import zxingcpp
    except ImportError:
        return
    from backend.app.auth.qr import encode

    m = encode(d["otpauth_uri"])
    img = np.full(((len(m) + 8) * 6, (len(m) + 8) * 6), 255, np.uint8)
    for y, row in enumerate(m):
        for x, v in enumerate(row):
            if v:
                img[(y + 4) * 6:(y + 5) * 6, (x + 4) * 6:(x + 5) * 6] = 0
    assert zxingcpp.read_barcodes(img)[0].text == d["otpauth_uri"]


@pytest.mark.parametrize("length", [1, 17, 40, 90, 150, 300])
def test_qr_structure(length):
    from backend.app.auth.qr import encode

    m = encode("A" * length)
    n = len(m)
    assert all(len(r) == n for r in m) and (n - 17) % 4 == 0
    for cx, cy in ((0, 0), (n - 7, 0), (0, n - 7)):  # finder patterns: dark ring, light ring, dark 3x3 centre
        assert all(m[cy][cx + i] for i in range(7)) and all(m[cy + 3][cx + 2 + i] for i in range(3))
        assert not m[cy + 1][cx + 1]
    assert all(m[6][x] == (x % 2 == 0) for x in range(8, n - 8))  # timing pattern
    assert m[n - 8][8]  # the always-dark module


def test_installer_and_cli_wiring():
    inst = (ROOT / "wizard/installer.py").read_text()
    assert "def main_base" in inst and "--classic" in inst and "finish_classic_setup()" in inst
    sh = (ROOT / "install.sh").read_text()
    assert "only the role question" in sh and "Interactive setup wizard" not in sh
    ctl = (ROOT / "system/bin/kiosk-mav-ctl").read_text()
    assert "setup-code)" in ctl and "manage setup-code" in ctl and "setup-status) need_root" in ctl
    from backend.app.fleet import ALLOWED_SECTIONS

    assert "setup" not in ALLOWED_SECTIONS  # a central bundle can never reopen setup
