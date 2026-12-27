"""2.17 review items 7-12 and 28-46: signing in, two-step sign-in, identity, event log, uploads, trust."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import sqlite3
import subprocess
from pathlib import Path

import pyotp
import pytest

from backend.app import audit
from backend.app.auth.ldap_auth import LdapUnavailable
from backend.app.auth.security import CurrentUser
from backend.app.db import (
    AuditLog,
    RoleProfile,
    ScannerEngine,
    SecureStorageAssignment,
    SoftwareRequest,
    StorageDestination,
    User,
    get_session_factory,
)
from tests.test_kiosk_mav import _login

ROOT = Path(__file__).resolve().parents[1]
ADMIN = ("admin", "AdminPass123!")
OPER = ("operator", "OperPass123!")


def _person(name="ali", provider="ldap", role="user"):
    return CurrentUser(username=name, display_name=name, email="", role=role, provider=provider, is_admin=False)


@pytest.fixture
def client(env_ctx):
    return env_ctx["client"]


@pytest.fixture
def ldap(env_ctx, monkeypatch):
    """A directory with ali / ali-pass; ``box["down"]`` makes it unreachable."""
    box: dict = {"down": False, "role": "user"}

    def fake(username, password):
        if box["down"]:
            raise LdapUnavailable("down", "no route to host")
        return _person(username, role=box["role"]) if (username, password) in {("ali", "ali-pass"), ("sara", "sara-pass")} else None

    monkeypatch.setattr("backend.app.auth.router.authenticate_ldap", fake)
    cfg = env_ctx["cm"].config.model_copy(deep=True)
    cfg.auth.ldap.enabled = True
    env_ctx["cm"].save(cfg)
    return box


def _signin(client, name, password, **kw):
    return client.post("/api/auth/login", json={"username": name, "password": password, **kw})


def _bearer(r):
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _actions(action):
    with get_session_factory()() as db:
        return [(r.severity, json.loads(r.details_json), r.source_ip) for r in db.query(AuditLog).filter(AuditLog.action == action)]


# ------------------------------------------------------------------------------------------------ 8, 38: two-step
def _enrol(client, hdr):
    secret = client.post("/api/auth/totp/setup", headers=hdr).json()["secret"]
    r = client.post("/api/auth/totp/enable", headers=hdr, json={"code": pyotp.TOTP(secret).now()})
    assert r.status_code == 200, r.text
    return secret, r.json()["recovery_codes"]


def test_recovery_codes_work_once_and_admin_can_reset(client):
    hdr = _login(client, *OPER)
    secret, codes = _enrol(client, hdr)
    assert len(set(codes)) == 10
    assert _signin(client, *OPER).json()["detail"]["code"] == "TOTP_REQUIRED"
    # the code that turned it on cannot be used again
    assert _signin(client, *OPER, otp=pyotp.TOTP(secret).now()).status_code == 401
    r = _signin(client, *OPER, otp=codes[0].lower().replace("-", " "))
    assert r.status_code == 200 and r.json()["recovery_codes_left"] == 9
    assert _signin(client, *OPER, otp=codes[0]).status_code == 401
    me = client.get("/api/auth/me", headers=_bearer(_signin(client, *OPER, otp=codes[1]))).json()
    assert me["totp_enabled"] and me["recovery_codes_left"] == 8
    with get_session_factory()() as db:  # never readable in the database
        u = db.query(User).filter_by(username="operator").one()
        assert codes[2] not in u.recovery_codes_enc and codes[2].replace("-", "") not in u.recovery_codes_enc

    adm = _login(client, *ADMIN)
    row = next(u for u in client.get("/api/auth/users", headers=adm).json() if u["username"] == "operator")
    assert row["totp_enabled"] and row["recovery_codes_left"] == 8
    assert client.post(f"/api/auth/users/{row['id']}/reset-2fa", headers=adm).status_code == 200
    assert _signin(client, *OPER).status_code == 200
    assert _actions("admin.totp_reset")[0][0] == "WARNING"
    own = next(u for u in client.get("/api/auth/users", headers=adm).json() if u["username"] == "admin")
    assert client.post(f"/api/auth/users/{own['id']}/reset-2fa", headers=adm).status_code == 400


def test_new_recovery_codes_replace_the_old_and_turning_off_needs_a_code(client):
    hdr = _login(client, *OPER)
    _secret, codes = _enrol(client, hdr)
    assert client.post("/api/auth/totp/recovery-codes", headers=hdr, json={"code": "000000"}).status_code == 400
    new = client.post("/api/auth/totp/recovery-codes", headers=hdr, json={"code": codes[0]}).json()["recovery_codes"]
    assert not set(new) & set(codes)
    assert _signin(client, *OPER, otp=codes[1]).status_code == 401
    assert client.post("/api/auth/totp/disable", headers=hdr, json={"code": new[0]}).status_code == 200
    assert _signin(client, *OPER).status_code == 200


def test_wrong_codes_while_turning_it_on_are_limited(client):
    hdr = _login(client, *OPER)
    client.post("/api/auth/totp/setup", headers=hdr)
    got = [client.post("/api/auth/totp/enable", headers=hdr, json={"code": "000000"}).status_code for _ in range(8)]
    assert got[0] == 400 and got[-1] == 429


def test_reset_2fa_from_the_command_line(client, monkeypatch):
    from backend.app import manage

    _enrol(client, _login(client, *OPER))
    monkeypatch.setattr(manage, "_defaults", lambda: None)
    assert manage.main(["reset-2fa", "nobody"]) == 1
    assert manage.main(["reset-2fa", "operator"]) == 0
    assert _signin(client, *OPER).status_code == 200


# ------------------------------------------------------------------------------------------------ 9, 31-33: LDAP
def test_ldap_outage_is_not_a_wrong_password(client, ldap):
    ldap["down"] = True
    for _ in range(8):
        r = _signin(client, "ali", "ali-pass")
        assert r.status_code == 424 and r.json()["detail"]["code"] == "LDAP_UNAVAILABLE"
    assert _actions("auth.ldap_unavailable")[0][0] == "ERROR"
    ldap["down"] = False
    assert _signin(client, "ali", "ali-pass").status_code == 200  # never locked
    # an outage does not take the lock off a local account
    ldap["down"] = True
    assert [_signin(client, "operator", "wrong").status_code for _ in range(7)][-1] == 429


def test_ldap_person_is_not_the_local_account_of_the_same_name(client, ldap):
    adm = _login(client, *ADMIN)
    assert client.post("/api/auth/users", headers=adm, json={"username": "ali", "password": "Local-Ali-Pass-1", "role": "user"}).status_code == 200
    with get_session_factory()() as db:
        db.query(User).filter_by(username="ali").one().must_change_password = True
        db.commit()
    r = _signin(client, "ali", "ali-pass")
    assert r.json()["user"]["provider"] == "ldap" and r.json()["must_change_password"] is False
    hdr = _bearer(r)
    secret, codes = _enrol(client, hdr)  # LDAP people have their own second step
    assert _signin(client, "ali", "ali-pass").json()["detail"]["code"] == "TOTP_REQUIRED"
    assert _signin(client, "ali", "Local-Ali-Pass-1").status_code == 200  # the local ali has none
    ext = client.get("/api/auth/external-accounts", headers=adm).json()
    assert [(e["provider"], e["username"], e["totp_enabled"]) for e in ext] == [("ldap", "ali", True)]
    assert client.post(f"/api/auth/external-accounts/{ext[0]['id']}/reset-2fa", headers=adm).status_code == 200
    assert _signin(client, "ali", "ali-pass").status_code == 200


def test_ldap_admin_passes_the_two_step_rule_with_a_code(client, ldap, env_ctx):
    ldap["role"] = "admin"
    env_ctx["cm"].update_section("auth", {"require_totp_for_admins": True})
    hdr = _bearer(_signin(client, "ali", "ali-pass"))
    assert client.get("/api/admin/policy", headers=hdr).status_code == 403
    _secret, codes = _enrol(client, hdr)
    assert client.get("/api/admin/policy", headers=hdr).status_code == 200
    assert client.get("/api/admin/policy", headers=_bearer(_signin(client, "ali", "ali-pass", otp=codes[0]))).status_code == 200


def test_ldap_test_says_what_a_real_sign_in_would_refuse(monkeypatch):
    from backend.app.auth import ldap_auth
    from backend.app.config import LdapConfig

    monkeypatch.setattr("backend.app.config.is_dev_mode", lambda: False)
    assert "LDAPS" in ldap_auth.insecure_reason(LdapConfig(use_ssl=False))
    assert ldap_auth.insecure_reason(LdapConfig(use_ssl=True, verify_tls=False))
    assert ldap_auth.insecure_reason(LdapConfig(use_ssl=True)) == ""


# ------------------------------------------------------------------------------------------------ 10
def test_temporary_password_opens_nothing_until_changed(client):
    with get_session_factory()() as db:
        db.query(User).filter_by(username="operator").one().must_change_password = True
        db.commit()
    hdr = _login(client, *OPER)
    r = client.get("/api/usb/devices", headers=hdr)
    assert r.status_code == 403 and r.json()["detail"]["code"] == "PASSWORD_CHANGE_REQUIRED"
    assert client.get("/api/auth/me", headers=hdr).json()["must_change_password"] is True
    assert client.post("/api/auth/password", headers=hdr, json={
        "current_password": OPER[1], "new_password": "A-New-Long-Pass-77"}).status_code == 200
    assert client.get("/api/usb/devices", headers=hdr).status_code == 200


# ------------------------------------------------------------------------------------------------ 12: identity
def test_secure_storage_belongs_to_one_sign_in_method(client, ldap, env_ctx):
    from backend.app.storage.secure import assignment_for

    adm = _login(client, *ADMIN)
    client.post("/api/auth/users", headers=adm, json={"username": "ali", "password": "Local-Ali-Pass-1", "role": "user"})
    with get_session_factory()() as db:
        db.add(SecureStorageAssignment(username="ali", provider="local", kind="folder", destination_id=env_ctx["dest_id"], folder="ali"))
        db.commit()
        assert assignment_for(db, "ali", "local") is not None
        assert assignment_for(db, "ali", "ldap") is None


# ------------------------------------------------------------------------------------------------ 36: SSO
def test_sso_errors_come_back_to_the_sign_in_page_and_browser_is_bound(client, env_ctx, monkeypatch):
    from backend.app.auth import oidc_auth
    from backend.app.auth import router as auth_router

    def loc(r):
        assert r.status_code in (303, 307)
        return r.headers["location"]

    assert loc(client.get("/api/auth/oidc/start", follow_redirects=False)) == "/?sso_error=off"
    cfg = env_ctx["cm"].config.model_copy(deep=True)
    cfg.auth.oidc.enabled, cfg.auth.oidc.issuer_url, cfg.auth.oidc.client_id = True, "https://sso.corp", "kiosk"
    env_ctx["cm"].save(cfg)

    def boom(*_a, **_k):
        raise OSError("no route")

    monkeypatch.setattr(oidc_auth, "fetch_discovery", boom)
    assert loc(client.get("/api/auth/oidc/start", follow_redirects=False)) == "/?sso_error=unreachable"
    monkeypatch.setattr(oidc_auth, "fetch_discovery", lambda *_a: {"authorization_endpoint": "https://sso.corp/a"})
    r = client.get("/api/auth/oidc/start", follow_redirects=False)
    assert loc(r).startswith("https://sso.corp/a?") and "kiosk_mav_sso=" in r.headers["set-cookie"]
    assert loc(client.get("/api/auth/oidc/callback?error=access_denied", follow_redirects=False)) == "/?sso_error=cancelled"
    # another browser (no cookie) cannot finish the sign-in this browser started
    from urllib.parse import parse_qs, urlsplit

    state = parse_qs(urlsplit(loc(r)).query)["state"][0]
    with pytest.raises(ValueError, match="(?i)browser"):
        oidc_auth.complete_oidc_callback(code="c", state=state, browser="other")
    monkeypatch.setattr(auth_router, "complete_oidc_callback", lambda **_k: _person("reza", "oidc", "no-such-role"))
    assert loc(client.get("/api/auth/oidc/callback?code=c&state=s", follow_redirects=False)) == "/?sso_error=role"


def test_sso_from_the_kiosks_own_screen(client, env_ctx, monkeypatch):
    """37: comes back to the loopback address with the screen's flags, asks for the password again, never stays there."""
    from urllib.parse import parse_qs, urlsplit

    from backend.app.auth import oidc_auth

    cfg = env_ctx["cm"].config.model_copy(deep=True)
    oi = cfg.auth.oidc
    oi.enabled, oi.issuer_url, oi.client_id, oi.redirect_uri = True, "https://sso.corp", "kiosk", "https://kiosk.corp/api/auth/oidc/callback"
    env_ctx["cm"].save(cfg)
    monkeypatch.setattr(oidc_auth, "fetch_discovery", lambda *_a: {"authorization_endpoint": "https://sso.corp/a"})

    def start(query=""):
        r = client.get(f"/api/auth/oidc/start{query}", follow_redirects=False)
        return {k: v[0] for k, v in parse_qs(urlsplit(r.headers["location"]).query).items()}

    office = start()
    assert office["redirect_uri"] == "https://kiosk.corp/api/auth/oidc/callback" and "prompt" not in office
    assert client.get("/api/auth/oidc/kiosk-wait").json() == {"overdue": False}
    own = start("?ui=kiosk.osk.sso.evil")
    assert own["redirect_uri"].endswith("/api/auth/oidc/callback") and "kiosk.corp" not in own["redirect_uri"]
    assert own["prompt"] == "login"
    back = client.get("/api/auth/oidc/callback?error=access_denied", follow_redirects=False)
    assert back.headers["location"] == "/?kiosk=1&osk=1&sso=1&sso_error=cancelled"

    # nobody comes back from the SSO page: the display session is told once
    start("?ui=kiosk")
    monkeypatch.setattr(oidc_auth.KioskSso, "LIMIT_S", 0)
    assert client.get("/api/auth/oidc/kiosk-wait").json() == {"overdue": True}
    assert client.get("/api/auth/oidc/kiosk-wait").json() == {"overdue": False}
    # the kiosk page opened again (back key): nothing to do
    start("?ui=kiosk")
    client.get("/api/auth/providers")
    assert client.get("/api/auth/oidc/kiosk-wait").json() == {"overdue": False}


# ------------------------------------------------------------------------------------------------ 34, 35
def test_admins_of_every_sign_in_method_are_counted(client, ldap):
    from backend.app.software_release import admins

    ldap["role"] = "admin"
    _signin(client, "sara", "sara-pass")
    with get_session_factory()() as db:
        assert set(admins(db)) == {("local", "admin"), ("ldap", "sara")}


# ------------------------------------------------------------------------------------------------ 28: uploads
def test_a_large_body_is_refused_before_it_is_read(env_ctx):
    import asyncio

    app = env_ctx["app"]
    read = 0

    async def go(headers):
        nonlocal read
        read, sent = 0, []

        async def receive():
            nonlocal read
            read += 1
            return {"type": "http.request", "body": b"x" * 65536, "more_body": read < 400}

        async def send(m):
            sent.append(m)

        scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST", "scheme": "http",
                 "path": "/api/scanners/1/update-pack", "raw_path": b"/api/scanners/1/update-pack", "query_string": b"",
                 "root_path": "", "client": ("10.0.0.9", 1), "server": ("k", 80),
                 "headers": [(b"content-type", b"multipart/form-data; boundary=x"), *headers]}
        await app(scope, receive, send)
        return sent[0]["status"]

    assert asyncio.run(go([(b"content-length", b"26214400")])) == 401 and read == 0
    assert asyncio.run(go([(b"transfer-encoding", b"chunked")])) == 401 and read == 0
    assert asyncio.run(go([(b"content-length", b"26214400"), (b"authorization", b"Bearer nonsense")])) == 401 and read == 0
    tok = _login(env_ctx["client"], *ADMIN)["Authorization"].encode()
    asyncio.run(go([(b"content-length", b"26214400"), (b"authorization", tok)]))
    assert read > 0


# ------------------------------------------------------------------------------------------------ 29, 30, 39: event log
def _chain(n=5):
    for i in range(n):
        audit.record_audit(action=f"t.{i}", details={"i": i})


def test_cut_off_end_fake_row_and_removed_start_are_found(env_ctx):
    _chain()
    ok = audit.verify_audit_chain()
    assert ok["ok"] and ok["checkpoint"] == "ok"
    f = get_session_factory()
    with f() as db:
        last = db.query(AuditLog).order_by(AuditLog.id.desc()).first()
        keep = {c.name: getattr(last, c.name) for c in AuditLog.__table__.columns}
        db.delete(last)
        db.commit()
    assert audit.verify_audit_chain()["reason"] == "the last entries are missing"
    with f() as db:
        db.add(AuditLog(**keep))
        db.commit()
    assert audit.verify_audit_chain()["ok"]
    with f() as db:  # a row somebody typed in, without a fingerprint
        db.add(AuditLog(id=keep["id"] + 1, timestamp=keep["timestamp"], action="forged", actor="x", entry_hash="", prev_hash=""))
        db.commit()
    assert "without a fingerprint" in audit.verify_audit_chain()["reason"]
    with f() as db:
        db.delete(db.get(AuditLog, keep["id"] + 1))
        db.delete(db.query(AuditLog).order_by(AuditLog.id.asc()).first())
        db.commit()
    assert "before this one are missing" in audit.verify_audit_chain()["reason"]


def test_checkpoint_cannot_be_edited_and_retention_moves_the_start(env_ctx):
    _chain()
    f = audit.checkpoint_path()
    good = f.read_text()
    doc = json.loads(good)
    doc["body"] = doc["body"].replace('"last_id":5', '"last_id":3')
    f.write_text(json.dumps(doc))
    assert audit.verify_audit_chain()["reason"] == "the signed checkpoint was changed"
    _chain(1)
    assert not audit.verify_audit_chain()["ok"]  # writing more does not hide it
    f.write_text(good)
    f.unlink()
    assert audit.verify_audit_chain()["checkpoint"] == "missing"
    _chain(1)
    assert audit.verify_audit_chain()["checkpoint"] == "ok"

    from datetime import datetime, timedelta, timezone

    from backend.app.pipeline.worker import janitor

    with get_session_factory()() as db:  # the two oldest fall out of the retention time
        env_ctx["cm"].update_section("policy", {"audit_retention_days": 30})
        old = datetime.now(timezone.utc) - timedelta(days=60)
        rows = db.query(AuditLog).order_by(AuditLog.id.asc()).all()
        prev = audit.GENESIS
        for i, r in enumerate(rows):
            if i < 2:
                r.timestamp = old
            r.prev_hash = prev
            prev = r.entry_hash = audit.compute_entry_hash(prev, r)
        db.commit()
    audit.checkpoint_path().unlink()
    _chain(1)
    assert audit.verify_audit_chain()["ok"]
    assert janitor.run_once()["audit_pruned"] == 2
    assert audit.verify_audit_chain()["ok"]


def test_console_raises_an_alarm_when_a_device_log_gets_shorter(env_ctx):
    from backend.app.central import monitor
    from backend.app.db import CentralAlert, CentralDevice

    a = {"ready": True, "version": "2.17.0", "audit_chain": {"state": "ok", "last_id": 50, "head": "a" * 64}}

    def facts(**kw):
        return {**a, "audit_chain": {**a["audit_chain"], **kw}}

    with get_session_factory()() as db:
        cols = {c.name for c in CentralDevice.__table__.columns if not c.nullable and c.default is None and not c.primary_key}
        dev = CentralDevice(**{c: "x" for c in cols if c not in ("enrolled_at",)}, name="K1")
        db.add(dev)
        db.commit()

        def opened(new, prev):
            db.query(CentralAlert).delete()
            monitor.evaluate(db, dev, new, prev)
            monitor.commit(db)
            return [x.kind for x in db.query(CentralAlert).filter(CentralAlert.kind == "audit_cut")]

        assert opened(facts(last_id=60, head="b" * 64), a) == []
        assert opened(a, a) == []
        assert opened(facts(last_id=40), a) == ["audit_cut"]
        assert db.query(CentralAlert).one().severity == "critical"
        assert opened(facts(last_id=40, restored="r1"), a) == ["audit_cut"]  # a backup was put back: said, no alarm
        assert (db.query(CentralAlert).one().severity, json.loads(db.query(CentralAlert).one().detail_json)["reason"]) == ("warning", "restored")
        assert opened(facts(last_id=40, restored="r1"), facts(restored="r1")) == ["audit_cut"]  # an old restore excuses nothing
        assert db.query(CentralAlert).one().severity == "critical"
        assert opened(facts(head="c" * 64), a) == ["audit_cut"]
        assert opened(facts(state="invalid", last_id=None), a) == ["audit_cut"]
        assert opened({"ready": True, "version": "2.16.0"}, a) == []  # went back to a version without checkpoints


def test_one_huge_event_does_not_stop_the_siem_queue(env_ctx):
    import socket

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    s.settimeout(5)
    env_ctx["cm"].update_section("siem", {"enabled": True, "protocol": "udp", "host": "127.0.0.1", "port": s.getsockname()[1]})
    audit.record_audit(action="t.huge", details={"names": ["ن" * 200] * 2000})
    audit.record_audit(action="t.next", details={"a": 1})
    first, second = s.recv(70000).decode("utf-8", "replace"), s.recv(70000).decode()
    assert '"truncated": true' in first and "t.next" in second
    # a frame that still cannot be sent is dropped, not tried for ever
    dropped = audit.siem.dropped
    audit.siem.submit(b"x" * 70000, 10)
    audit.record_audit(action="t.after")
    assert "t.after" in s.recv(70000).decode()
    assert audit.siem.dropped == dropped + 1
    s.close()


def test_siem_test_button(client, env_ctx):
    import socket
    import threading

    hdr = _login(client, *ADMIN)
    assert client.post("/api/admin/siem/test", headers=hdr, json={"host": ""}).status_code == 400
    srv = socket.create_server(("127.0.0.1", 0))
    got = []

    def accept():
        c, _ = srv.accept()
        got.append(c.recv(4096))
        c.close()

    t = threading.Thread(target=accept)
    t.start()
    body = {"protocol": "tcp", "host": "127.0.0.1", "port": srv.getsockname()[1]}
    r = client.post("/api/admin/siem/test", headers=hdr, json=body).json()
    t.join(5)
    srv.close()
    assert r["ok"] and r["confirmed"] and b"siem.test" in got[0]
    r = client.post("/api/admin/siem/test", headers=hdr, json=body).json()
    assert not r["ok"] and r["kind"] == "refused"
    assert env_ctx["cm"].config.siem.host == ""  # trying does not save


def test_events_carry_the_address_and_what_changed(client):
    hdr = _login(client, *ADMIN)
    r = client.post("/api/scanners", headers=hdr, json={"name": "Rules", "engine_type": "yara", "config": {}})
    eid = r.json()["id"]
    assert client.put(f"/api/scanners/{eid}", headers=hdr, json={"max_db_age_hours": 0, "timeout_seconds": 60}).status_code == 200
    sev, d, ip = _actions("admin.scanner_updated")[-1]
    assert sev == "WARNING" and ip == "testclient"
    assert d["changes"] == {"timeout_seconds": [300, 60], "max_db_age_hours": [72, 0]}
    client.put("/api/admin/policy", headers=hdr, json={"scratch_max_usage_percent": 80})
    assert _actions("admin.policy_updated")[-1][1]["changes"] == {"scratch_max_usage_percent": [85, 80]}


# ------------------------------------------------------------------------------------------------ 44
def test_engine_details_are_for_administrators_by_right(client, env_ctx):
    with get_session_factory()() as db:
        db.add(ScannerEngine(name="Clam", engine_type="clamav", config_json='{"socket_path": "/secret/path"}',
                             last_health_message="cannot open /secret/path"))
        db.add(RoleProfile(name="boss", display_name="Boss", is_admin=True))
        db.commit()
    adm = _login(client, *ADMIN)
    client.post("/api/auth/users", headers=adm, json={"username": "boss1", "password": "Boss-Pass-12345", "role": "boss"})
    boss = _login(client, "boss1", "Boss-Pass-12345")
    assert client.get("/api/scanners", headers=boss).json()[0]["config"]
    oper = _login(client, *OPER)
    for path in ("/api/scanners", "/api/scanners/gate-status"):
        assert "/secret/path" not in client.get(path, headers=oper).text
    assert "engines" in client.get("/api/scanners/gate-status", headers=oper).json()


# ------------------------------------------------------------------------------------------------ 42
def test_role_in_use_cannot_be_deleted(client, env_ctx):
    hdr = _login(client, *ADMIN)
    with get_session_factory()() as db:
        db.add(RoleProfile(name="editor", display_name="Editor"))
        db.commit()
        rid = db.query(RoleProfile).filter_by(name="editor").one().id
    cfg = env_ctx["cm"].config.model_copy(deep=True)
    cfg.auth.ldap.group_role_map = {"CN=Editors,DC=corp": "editor"}
    env_ctx["cm"].save(cfg)
    r = client.delete(f"/api/admin/roles/{rid}", headers=hdr)
    assert r.status_code == 409 and "CN=Editors" in r.json()["detail"]
    cfg.auth.ldap.group_role_map = {}
    env_ctx["cm"].save(cfg)
    assert client.delete(f"/api/admin/roles/{rid}", headers=hdr).status_code == 200


def test_destination_in_use_cannot_be_deleted(client, env_ctx):
    hdr = _login(client, *ADMIN)
    did = env_ctx["dest_id"]
    with get_session_factory()() as db:
        db.add(SecureStorageAssignment(username="ali", provider="ldap", kind="folder", destination_id=did, folder="ali"))
        db.commit()
    r = client.delete(f"/api/destinations/{did}", headers=hdr)
    assert r.status_code == 409 and "ali" in r.json()["detail"]
    with get_session_factory()() as db:
        db.query(SecureStorageAssignment).delete()
        db.commit()
    assert client.delete(f"/api/destinations/{did}", headers=hdr).status_code == 200
    with get_session_factory()() as db:
        assert db.get(StorageDestination, did) is None and db.query(SoftwareRequest).count() == 0


# ------------------------------------------------------------------------------------------------ 7, 11, 45
def test_a_missing_helper_is_not_reported_as_a_restart(client):
    hdr = _login(client, *ADMIN)
    r = client.get("/api/admin/system/network", headers=hdr)
    assert r.status_code not in (502, 503, 504)
    for f in (ROOT / "backend/app").rglob("*.py"):
        assert not __import__("re").search(r"status_code=50[234]\b(?!.*database)", f.read_text(encoding="utf-8").replace(
            'if h["checks"]["database"]["ok"] else 503', "")), f


def test_health_says_when_the_video_check_is_missing(env_ctx, monkeypatch):
    from backend.app import main
    from backend.app.scanners import validator

    monkeypatch.setattr(validator.shutil, "which", lambda _n: None)
    h = main.collect_health()
    assert "deep_validation" in h["problems"] and not h["ready"]


def test_without_the_sandbox_nothing_is_opened(env_ctx, monkeypatch, tmp_path):
    from backend.app import sandbox
    from backend.app.scanners.registry import check_fail_closed_gate

    monkeypatch.setitem(sandbox._state, "available", False)
    monkeypatch.setitem(sandbox._state, "detail", "bwrap is not installed")
    monkeypatch.setattr("backend.app.config.is_dev_mode", lambda: False)
    cm = env_ctx["cm"]
    cfg = cm.config.model_copy(deep=True)
    cfg.setup.completed = True
    cm.save(cfg)
    sandbox.decide_default()  # an installation that worked without it goes on
    assert cm.config.policy.require_sandbox is False and sandbox.sandbox_problem() == ""
    cfg = cm.config.model_copy(deep=True)
    cfg.policy.require_sandbox = True
    cm.save(cfg)
    ok, msg, _ = check_fail_closed_gate()
    assert not ok and "sandbox" in msg
    with pytest.raises(sandbox.SandboxRequired):
        sandbox.wrap(["true"], [])
    with pytest.raises(ValueError, match="production-locked"):
        cm.update_section("policy", {"require_sandbox": False})


# ------------------------------------------------------------------------------------------------ 40, 41, 43, 46
def _load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def test_root_keeps_its_own_list_of_signing_keys(tmp_path, monkeypatch, capsys):
    import base64

    tool = _load("kmav_engine_tool_217", ROOT / "system/libexec/kiosk-mav-engine")
    k1, k2 = (base64.b64encode(bytes([i]) * 32).decode() for i in (1, 2))
    monkeypatch.setattr(tool, "TRUST_FILE", tmp_path / "trusted")
    monkeypatch.setattr(tool, "CONFIG_FILE", tmp_path / "config.yaml")
    monkeypatch.setattr(tool, "DATA_DIR", tmp_path)
    monkeypatch.setattr(tool, "APP_ROOT", tmp_path)
    monkeypatch.setattr(tool.sys, "executable", __import__("sys").executable)
    (tmp_path / "config.yaml").write_text(f"fleet:\n  trusted_public_keys: ['{k1}']\n")
    assert tool.cmd_trust("first", k1) == 0 and tool.trusted_keys() == [k1]
    with pytest.raises(tool.EngineError, match="trusted-keys accept"):
        tool.cmd_trust("first", k2)  # the web service cannot add another one
    (tmp_path / "config.yaml").write_text(f"fleet:\n  trusted_public_keys: ['{k2}']\n")
    tool.cmd_trust("seed")
    assert tool.trusted_keys() == [k1]  # seeding happens once
    tool.cmd_trust("list")
    assert "WAITING" in capsys.readouterr().out
    tool.cmd_trust("accept")
    assert tool.trusted_keys() == [k2]
    helper = _load("kmav_helperd_217", ROOT / "system/bin/kiosk-mav-helperd")
    assert helper.check_request("engine.trust", [k1], None) is None
    assert helper.check_request("engine.trust", ["--help"], None)


def test_unmount_leaves_other_mounts_alone(tmp_path):
    """The helper's own rule, run with a findmnt that says what is mounted there."""
    src = (ROOT / "system/bin/kiosk-mav-mount").read_text(encoding="utf-8")
    fn = src[src.index("assert_ours() {"):src.index("do_umount() {")]

    def run(mounted):
        return subprocess.run(["bash", "-c", f"""
            die() {{ echo "$1" >&2; exit "$2"; }}
            findmnt() {{ echo '{mounted}'; }}
            backing_device() {{ echo /dev/loop7; }}
            DEV_PATH=/dev/sdb1 MAPPER_NAME=kmav-sdb1 TARGET_DIR=/run/kiosk-mav/mounts/x
            {fn}
            assert_ours"""], capture_output=True).returncode

    assert run("/dev/sda2") == 12
    assert [run(m) for m in ("/dev/sdb1", "/dev/loop7", "/dev/mapper/kmav-sdb1", "apfs-fuse", "")] == [0] * 5
    assert "assert_external_device\n    do_umount" in src


def test_installer_address_must_be_https_or_come_with_a_fingerprint(env_ctx, monkeypatch, tmp_path):
    from backend.app.central import engines, vendorfetch

    monkeypatch.setattr(engines, "root", lambda: tmp_path)
    with pytest.raises(vendorfetch.FetchError, match="https"):
        vendorfetch.set_source("eset", "http://mirror.corp/efs.bin", True)
    with pytest.raises(vendorfetch.FetchError, match="SHA-256"):
        vendorfetch.set_source("eset", "https://mirror.corp/efs.bin", True, "abc")
    v = vendorfetch.set_source("eset", "http://mirror.corp/efs.bin", True, "AB" * 32)
    assert v["want_sha256"] == "ab" * 32
    vendorfetch.set_source("eset", "https://download.eset.com/x", True)

    class R:
        def __init__(self, url, history=()):
            import httpx

            self.url, self.history = httpx.URL(url), list(history)

    vendorfetch._check_safe("eset", R("https://cdn.eset.com/x", [R("https://download.eset.com/x")]))
    with pytest.raises(vendorfetch.FetchError):
        vendorfetch._check_safe("eset", R("http://cdn.eset.com/x", [R("https://download.eset.com/x")]))


# ------------------------------------------------------------------------------------------------ migration
def test_migration_0014_up_and_down(tmp_path):
    from alembic import command
    from sqlalchemy import create_engine

    from backend.app.migrations.runner import _config

    db = tmp_path / "m.db"
    eng = create_engine(f"sqlite:///{db}")
    cfg = _config(eng)

    def go(step, rev):
        with eng.begin() as c:
            cfg.attributes["connection"] = c
            step(cfg, rev)

    go(command.upgrade, "0013_v215")
    con = sqlite3.connect(db)

    def insert(table, **vals):
        for _cid, name, typ, notnull, dflt, pk in con.execute(f"PRAGMA table_info({table})").fetchall():
            if notnull and dflt is None and not pk and name not in vals:
                vals[name] = 0 if "INT" in typ or "BOOL" in typ else "2026-01-01 00:00:00" if "DATE" in typ else "x"
        con.execute(f"INSERT INTO {table} ({','.join(vals)}) VALUES ({','.join('?' * len(vals))})", list(vals.values()))

    insert("users", username="ali", role="user")
    insert("transfer_sessions", id="T1", username="Sara", auth_provider="oidc")
    for n in ("ali", "sara", "omid"):
        insert("secure_storage_assignments", username=n)
    con.commit()
    con.close()
    go(command.upgrade, "0014_v217")
    con = sqlite3.connect(db)
    assert dict(con.execute("SELECT username, provider FROM secure_storage_assignments")) == {
        "ali": "local", "sara": "oidc", "omid": "ldap"}
    con.close()
    go(command.downgrade, "0013_v215")
    con = sqlite3.connect(db)
    assert con.execute("SELECT count(*) FROM secure_storage_assignments").fetchone()[0] == 3
    assert "provider" not in [r[1] for r in con.execute("PRAGMA table_info(secure_storage_assignments)")]
    assert not con.execute("SELECT 1 FROM sqlite_master WHERE name='external_accounts'").fetchall()
    con.close()
