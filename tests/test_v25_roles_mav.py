"""2.5: installation roles (setup steps, health, API visibility) and the web MAV scan service."""

from __future__ import annotations

from pathlib import Path
import time

import pytest

from backend.app.config import get_config_manager
from backend.app.scanners.base import EICAR_TEST_STRING
from tests.test_kiosk_mav import _login


def _engine(client, headers, mock_av) -> int:
    r = client.post("/api/scanners", headers=headers, json={
        "name": "Mock AV", "engine_type": "custom_cli", "enabled": True, "required": True, "max_file_size_mb": 0,
        "timeout_seconds": 60, "config": {"binary_path": str(mock_av), "args": ["--scan", "{file_path}"],
                                          "clean_exit_codes": [0], "infected_exit_codes": [1],
                                          "threat_regex": r"FOUND:\s*(.+)", "health_args": ["--version"]}})
    assert r.status_code == 200, r.text
    return r.json()["id"]


def _wait(client, headers, scan_id: str) -> dict:
    for _ in range(100):
        r = client.get(f"/api/mav/scans/{scan_id}", headers=headers)
        assert r.status_code == 200, r.text
        if r.json()["status"] != "scanning":
            return r.json()
        time.sleep(0.1)
    raise AssertionError("scan did not finish")


@pytest.fixture()
def mav(env_ctx, monkeypatch):
    get_config_manager().update_section("deployment", {"role": "mav"})
    # the MAV server has no media to validate; ffprobe presence is not what these tests are about
    monkeypatch.setattr("backend.app.scanners.validator.deep_validation_available", lambda: (True, "ok"))
    return env_ctx


def test_mav_scan_clean_and_infected(mav):
    c = mav["client"]
    admin = _login(c, "admin", "AdminPass123!")
    _engine(c, admin, mav["mock_av"])
    user = _login(c, "operator", "OperPass123!")
    r = c.post("/api/mav/scan", headers=user, files={"file": ("report.pdf", b"%PDF-1.4 harmless", "application/pdf")})
    assert r.status_code == 200, r.text
    done = _wait(c, user, r.json()["id"])
    assert done["verdict"] == "clean" and done["engines"][0]["verdict"] == "clean", done
    assert len(done["sha256"]) == 64 and done["size_bytes"] == len(b"%PDF-1.4 harmless")
    r = c.post("/api/mav/scan", headers=user, files={"file": ("../../evil.exe", EICAR_TEST_STRING.encode(), "x")})
    done = _wait(c, user, r.json()["id"])
    assert done["verdict"] == "infected" and "EICAR" in done["engines"][0]["threat"]
    assert done["filename"] == "evil.exe"  # no path from the browser is kept
    # the uploaded files are gone; only the record stays
    from backend.app.mav import work_dir

    assert not list(work_dir().glob("*.bin"))
    mine = c.get("/api/mav/scans", headers=user).json()
    assert len(mine) == 2 and "username" not in mine[0]
    # a user sees only their own scans; the admin sees everybody's
    other = c.get("/api/mav/scans?all_users=true", headers=admin).json()
    assert len(other) == 2 and other[0]["username"] == "operator"
    assert c.get(f"/api/mav/scans/{mine[0]['id']}", headers=admin).status_code == 200
    s = c.get("/api/mav/summary", headers=admin).json()
    assert s["scans_24h"] == 2 and s["by_verdict"] == {"clean": 1, "infected": 1}


def test_mav_refuses_without_healthy_engines(mav):
    c = mav["client"]
    user = _login(c, "operator", "OperPass123!")
    r = c.post("/api/mav/scan", headers=user, files={"file": ("a.txt", b"hello", "text/plain")})
    done = _wait(c, user, r.json()["id"])
    assert done["status"] == "failed" and done["verdict"] == "error"  # never a "clean" that was not earned


def test_mav_limits(mav):
    c = mav["client"]
    user = _login(c, "operator", "OperPass123!")
    assert c.post("/api/mav/scan", headers=user, files={"file": ("e", b"", "x")}).status_code == 400
    get_config_manager().update_section("mav", {"max_upload_mb": 1})
    r = c.post("/api/mav/scan", headers=user, files={"file": ("big", b"x" * (1024 * 1024 + 1), "x")})
    assert r.status_code == 413
    from fastapi.testclient import TestClient

    assert TestClient(c.app).get("/api/mav/scans").status_code == 401  # no session, no scans


def test_mav_api_only_on_a_mav_server(env_ctx):
    h = _login(env_ctx["client"], "operator", "OperPass123!")
    assert env_ctx["client"].post("/api/mav/scan", headers=h, files={"file": ("a", b"a", "x")}).status_code == 404


def test_roles_shape_setup_and_health(env_ctx):
    from backend.app.main import collect_health

    c = env_ctx["client"]
    assert c.get("/api/auth/providers").json()["app_role"] == "kiosk"
    cm = get_config_manager()
    cm.update_section("deployment", {"role": "central"})
    h = collect_health()
    assert h["role"] == "central" and "engines" not in h["problems"]  # a console scans nothing
    assert h["checks"]["kernel_usb_cves"]["ok"]
    from backend.app.db import get_session_factory
    from backend.app.setup import _progress
    from backend.app.auth.security import CurrentUser

    admin = CurrentUser(username="admin", display_name="A", email="", role="admin", provider="sso", is_admin=True)
    db = get_session_factory()()
    try:
        p = _progress(admin, db)
        assert p["role"] == "central" and "console" in p["steps"] and "destinations" not in p["steps"]
        assert p["blockers"] == ["console"]  # the CA is not set up in this test environment
        cm.update_section("deployment", {"role": "mav"})
        p = _progress(admin, db)
        assert "engines" in p["steps"] and "destinations" not in p["steps"] and "roles" not in p["steps"]
    finally:
        db.close()


def test_role_is_never_set_from_the_web(env_ctx):
    """deployment.* is not in any admin API, and a central profile cannot carry it either."""
    from backend.app.central import profile

    with pytest.raises(profile.ProfileError):
        profile.clean_settings({"deployment": {"role": "central"}})
    h = _login(env_ctx["client"], "admin", "AdminPass123!")
    r = env_ctx["client"].put("/api/admin/ui", headers=h, json={"deployment": {"role": "central"}})
    assert get_config_manager().config.deployment.role == "kiosk", r.text


def test_installer_role_question(monkeypatch):
    from wizard import installer

    args = installer.parse_args(["--role", "central"])
    assert installer.choose_role(args) == "central"
    args = installer.parse_args([])
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    assert installer.choose_role(args) == "kiosk"  # unattended: a kiosk, like every install before 2.5
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr(installer.IntPrompt, "ask", lambda *a, **k: 3)
    assert installer.choose_role(installer.parse_args([])) == "mav"
    with pytest.raises(SystemExit):
        installer.parse_args(["--role", "server"])


def test_topbar_switch_has_a_fixed_centre_column():
    """2.5.1 (Saeed): the Transfer/Admin switch must not jump from the middle to the side when switching."""
    root = Path(__file__).resolve().parents[1]
    js = (root / "frontend" / "app.js").read_text(encoding="utf-8")
    css = (root / "frontend" / "styles.css").read_text(encoding="utf-8")
    assert '<div class="top-switch">${switcher}</div>' in js
    assert "grid-template-columns: minmax(0, 1fr) auto minmax(max-content, 1fr)" in css
    assert "${inMenu ? \"\" : langSeg}" in js  # admins get language/look in the account menu


def test_251_menu_regroup_and_secure_storage_page():
    """2.5.1: menus grouped by job; secure org storage is its own page under Transfer (kiosk only)."""
    root = Path(__file__).resolve().parents[1]
    js = (root / "frontend" / "app.js").read_text(encoding="utf-8")
    guide = (root / "backend" / "app" / "admin_guide.js").read_text(encoding="utf-8")
    assert '["securestore", "usb", L("حافظه امن سازمانی", "Secure org storage")]' in js
    assert "PAGES.securestore = " in js
    assert '["secure", L("حافظه امن سازمانی"' not in js  # no longer a Users tab
    assert 'where: { view: "admin", page: "securestore", spot: "#reg-drive" }' in guide
    assert "Users › Secure org storage" not in guide and "کاربران › حافظه امن سازمانی" not in guide
    assert '["sysset", L("قواعد ایمنی", "Safety rules")]' in js
    assert 'data-open-page="engines"' in js and "fixBtn(key)" in js


def test_mav_users_sign_in_from_their_own_computers(env_ctx):
    """2.5.2: on a kiosk a standard user signs in only at the kiosk's screen; a web MAV server exists for users on
    their own computers, so there they may sign in over the network. Admins still need the management networks."""
    from fastapi.testclient import TestClient

    remote = TestClient(env_ctx["app"], client=("10.20.30.40", 50000))
    r = remote.post("/api/auth/login", json={"username": "operator", "password": "OperPass123!"})
    assert r.status_code == 403 and "kiosk terminal" in r.text  # kiosk role: unchanged
    get_config_manager().update_section("deployment", {"role": "mav"})
    r = remote.post("/api/auth/login", json={"username": "operator", "password": "OperPass123!"})
    assert r.status_code == 200, r.text
    r = remote.post("/api/auth/login", json={"username": "admin", "password": "AdminPass123!"})
    assert r.status_code == 403 and "not permitted from this network" in r.text
