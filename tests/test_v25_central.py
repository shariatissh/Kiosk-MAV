"""2.5: central console + device agent, end to end (real console process; nginx-equivalent headers or real nginx)."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest
import yaml

from backend.app.central import agent as ag
from backend.app.central import profile
from backend.app.central import state as st
from backend.app.config import get_config_manager
from tests.central_support import Central, HeaderTransport, free_port, start_nginx
from tests.test_kiosk_mav import _login

PROFILE = {"ui": {"default_language": "en"}, "auth": {"lockout_minutes": 33},
           "branding": {"public_name": "Branch Kiosk"}}


@pytest.fixture(scope="module")
def central(tmp_path_factory):
    c = Central(tmp_path_factory.mktemp("central"), free_port())
    yield c
    c.stop()


@pytest.fixture()
def kiosk(env_ctx, central, monkeypatch):
    t = HeaderTransport(central)
    monkeypatch.setattr(ag, "transport", t)
    monkeypatch.setenv("KIOSK_MAV_DISABLE_AGENT", "1")
    env_ctx["transport"] = t
    env_ctx["headers"] = _login(env_ctx["client"], "admin", "AdminPass123!")
    yield env_ctx
    # leave the console clean for the next test: remove every device this test connected
    for d in central.ok("GET", "/api/central/devices"):
        central.ok("POST", f"/api/central/devices/{d['id']}/remove")


def _group(central: Central, name: str, **kw) -> dict:
    body = {"name": name, "settings": PROFILE, "lockdown": "off", "exception_users": [], "auto_remediate": False,
            "av_central_updates": False}
    body.update(kw)
    existing = [g for g in central.ok("GET", "/api/central/groups") if g["name"] == name]
    if existing:
        return central.ok("PUT", f"/api/central/groups/{existing[0]['id']}", json=body)
    return central.ok("POST", "/api/central/groups", json=body)


def _connect(central: Central, kiosk, group_id: int | None, name: str = "Branch 1") -> dict:
    code = central.ok("POST", "/api/central/connect-codes", json={"name": name, "group_id": group_id})["connect_code"]
    assert code.startswith("kmav://127.0.0.1:") and code.endswith("#" + central.fingerprint)
    r = kiosk["client"].post("/api/admin/agent/connect", json={"connect_code": code}, headers=kiosk["headers"])
    assert r.status_code == 200, r.text
    return r.json()


def _device(central: Central, device_id: str) -> dict:
    devs = [d for d in central.ok("GET", "/api/central/devices?include_removed=true") if d["device_id"] == device_id]
    assert devs, device_id
    return central.ok("GET", f"/api/central/devices/{devs[0]['id']}")


def _alerts(central: Central, device_name: str) -> set[str]:
    return {a["kind"] for a in central.ok("GET", "/api/central/alerts") if a["device"] == device_name}


# ----------------------------------------------------------------------------------------------------- flows
def test_connect_apply_profile_and_monitor(central, kiosk):
    g = _group(central, "Branches")
    res = _connect(central, kiosk, g["id"])
    assert res["first_checkin"]["status"] == "applied", res
    cfg = get_config_manager().config
    assert cfg.agent.enrolled and cfg.ui.default_language == "en" and cfg.auth.lockout_minutes == 33
    assert cfg.branding.public_name == "Branch Kiosk"
    dev = _device(central, res["device_id"])
    assert dev["state"] == "online" and dev["in_sync"] and dev["group"] == "Branches"
    assert dev["facts"]["role"] == "kiosk" and "engines" in dev["facts"], dev["facts"]
    assert dev["facts"]["compliance"] == []
    # the device panel shows what is managed, and that nothing is locked (lockdown off)
    st_ = kiosk["client"].get("/api/admin/agent", headers=kiosk["headers"]).json()
    assert st_["enrolled"] and st_["lockdown_in_force"] == "off"
    assert "ui.default_language" in st_["managed"]
    ov = central.ok("GET", "/api/central/overview")
    assert ov["devices"] >= 1 and ov["online"] >= 1
    # a connect code works once
    used = [c for c in central.ok("GET", "/api/central/connect-codes") if c["device"] == res["device_id"]]
    assert used and used[0]["status"] == "used"


def test_lockdown_off_local_change_is_reported_then_reapplied(central, kiosk):
    g = _group(central, "Open group")
    res = _connect(central, kiosk, g["id"], "Open kiosk")
    c, h = kiosk["client"], kiosk["headers"]
    r = c.put("/api/admin/ui", json={"default_language": "fa"}, headers=h)
    assert r.status_code == 200, r.text  # like ESXi without lockdown: the local panel still works
    assert ag.run_once()["status"] == "ok"
    dev = _device(central, res["device_id"])
    assert [x["key"] for x in dev["facts"]["compliance"]] == ["ui.default_language"]
    assert "not_compliant" in _alerts(central, "Open kiosk")
    central.ok("POST", f"/api/central/devices/{dev['id']}/reapply")
    assert ag.run_once()["status"] == "applied"
    assert get_config_manager().config.ui.default_language == "en"
    ag.run_once()
    assert "not_compliant" not in _alerts(central, "Open kiosk")


def test_auto_remediation_without_lockdown(central, kiosk):
    g = _group(central, "Auto fix", auto_remediate=True)
    _connect(central, kiosk, g["id"], "Auto kiosk")
    kiosk["client"].put("/api/admin/ui", json={"default_language": "fa"}, headers=kiosk["headers"])
    ag.run_once()
    assert get_config_manager().config.ui.default_language == "en"
    assert "drift_corrected" in _alerts(central, "Auto kiosk")


def test_normal_lockdown_locks_managed_settings_and_remote_admin(central, kiosk):
    g = _group(central, "Locked", lockdown="normal", exception_users=["auditor"])
    _connect(central, kiosk, g["id"], "Locked kiosk")
    c, h = kiosk["client"], kiosk["headers"]
    r = c.put("/api/admin/ui", json={"default_language": "fa"}, headers=h)
    assert r.status_code == 400 and "CENTRALLY_MANAGED" in r.text
    assert c.put("/api/admin/ui", json={"default_language": "en", "site_name": "Lobby"}, headers=h).status_code == 200
    assert get_config_manager().config.ui.site_name == "Lobby"  # an unmanaged setting still saves
    # a change behind the panel's back (config.yaml edited by hand) is put back at the next check-in
    cm = get_config_manager()
    raw = yaml.safe_load(cm.config_path.read_text())
    raw["auth"]["lockout_minutes"] = 99
    cm.config_path.write_text(yaml.safe_dump(raw))
    cm.load()
    assert cm.config.auth.lockout_minutes == 99
    ag.run_once()
    assert get_config_manager().config.auth.lockout_minutes == 33
    assert "drift_corrected" in _alerts(central, "Locked kiosk")


def test_normal_lockdown_remote_admin_refused_unless_exception(central, kiosk):
    from fastapi.testclient import TestClient

    from backend.app.auth.local_auth import ensure_local_user
    from backend.app.db import get_session_factory

    get_config_manager().update_section("auth", {"admin_allowed_networks": ["127.0.0.0/8", "::1/128", "10.0.0.0/8"]})
    db = get_session_factory()()
    ensure_local_user(db, "auditor", "AuditorPass123!", role="admin", display_name="Auditor")
    db.close()
    g = _group(central, "Locked2", lockdown="normal", exception_users=["auditor"],
               settings={"ui": {"default_language": "en"}})
    _connect(central, kiosk, g["id"], "Locked kiosk 2")
    remote = TestClient(kiosk["client"].app, client=("10.9.9.9", 5000))
    hh = _login(remote, "admin", "AdminPass123!")
    r = remote.get("/api/admin/overview", headers=hh)
    assert r.status_code == 403 and r.json()["detail"]["code"] == "LOCKDOWN_NORMAL"
    assert remote.get("/api/admin/agent", headers=hh).status_code == 200  # it can still read why
    remote2 = TestClient(kiosk["client"].app, client=("10.9.9.8", 5000))
    ha = _login(remote2, "auditor", "AuditorPass123!")
    assert remote2.get("/api/admin/overview", headers=ha).status_code == 200


def test_strict_lockdown_emergency_unlock_and_disconnect(central, kiosk):
    g = _group(central, "Strict", lockdown="strict", settings={"ui": {"default_language": "en"}})
    res = _connect(central, kiosk, g["id"], "Strict kiosk")
    c, h = kiosk["client"], kiosk["headers"]
    r = c.get("/api/admin/overview", headers=h)
    assert r.status_code == 403 and r.json()["detail"]["code"] == "LOCKDOWN_STRICT"
    req = c.post("/api/admin/agent/emergency/request", headers=h).json()["request_code"]
    dev = _device(central, res["device_id"])
    # wrong answers are counted; the request code dies after five
    bad = c.post("/api/admin/agent/emergency/answer", json={"answer": "U02-AAAA-BBBB-CCCC"}, headers=h)
    assert bad.status_code == 400
    ans = central.ok("POST", f"/api/central/devices/{dev['id']}/emergency",
                     json={"request_code": req, "action": "unlock", "hours": 2, "reason": "network down"})["answer"]
    r = c.post("/api/admin/agent/emergency/answer", json={"answer": ans}, headers=h)
    assert r.status_code == 200 and r.json()["action"] == "unlock", r.text
    assert c.get("/api/admin/overview", headers=h).status_code == 200
    # the same answer cannot be used twice (the request code was burnt)
    assert c.post("/api/admin/agent/emergency/answer", json={"answer": ans}, headers=h).status_code == 409
    ag.run_once()
    assert "emergency_open" in _alerts(central, "Strict kiosk")
    # close it again, then disconnect with a "disconnect" answer
    c.post("/api/admin/agent/emergency/close", headers=h)
    assert c.get("/api/admin/overview", headers=h).status_code == 403
    req = c.post("/api/admin/agent/emergency/request", headers=h).json()["request_code"]
    ans = central.ok("POST", f"/api/central/devices/{dev['id']}/emergency",
                     json={"request_code": req, "action": "disconnect", "reason": "console lost"})["answer"]
    r = c.post("/api/admin/agent/emergency/answer", json={"answer": ans}, headers=h)
    assert r.status_code == 200 and r.json()["action"] == "disconnect"
    assert not get_config_manager().config.agent.enrolled
    assert c.get("/api/admin/overview", headers=h).status_code == 200
    assert _device(central, res["device_id"])["status"] == "revoked"


def test_leave_only_without_lockdown_and_console_removal(central, kiosk):
    g = _group(central, "Strict leave", lockdown="normal", settings={})
    res = _connect(central, kiosk, g["id"], "Leaver")
    c, h = kiosk["client"], kiosk["headers"]
    assert c.post("/api/admin/agent/leave", headers=h).status_code == 409
    dev = _device(central, res["device_id"])
    central.ok("POST", f"/api/central/devices/{dev['id']}/remove")
    assert ag.run_once()["status"] == "removed"
    assert not get_config_manager().config.agent.enrolled and ag.lockdown_mode() == "off"
    assert not ag.agent_dir().exists()
    # a removed device can connect again with a new code
    g2 = _group(central, "Open again", settings={})
    res2 = _connect(central, kiosk, g2["id"], "Leaver again")
    assert c.post("/api/admin/agent/leave", headers=h).status_code == 200  # lockdown off: local leave allowed
    assert _device(central, res2["device_id"])["status"] == "revoked"


# ----------------------------------------------------------------------------------------------------- security
def test_connect_code_is_one_time_and_ca_is_pinned(central, kiosk):
    code = central.ok("POST", "/api/central/connect-codes", json={"name": "once"})["connect_code"]
    c, h = kiosk["client"], kiosk["headers"]
    # a code whose CA fingerprint does not match the console's CA is refused before anything is sent
    wrong = code[:-64] + "0" * 64
    r = c.post("/api/admin/agent/connect", json={"connect_code": wrong}, headers=h)
    assert r.status_code == 400 and r.json()["detail"]["code"] == "CA_MISMATCH"
    assert "POST /api/agent/v1/enroll" not in kiosk["transport"].calls
    assert c.post("/api/admin/agent/connect", json={"connect_code": code}, headers=h).status_code == 200
    ag._release("test", "test")
    r = c.post("/api/admin/agent/connect", json={"connect_code": code}, headers=h)
    assert r.status_code == 400 and r.json()["detail"]["code"] == "REFUSED"
    r = c.post("/api/admin/agent/connect", json={"connect_code": "kmav://not-a-real-connect-code"}, headers=h)
    assert r.json()["detail"]["code"] == "BAD_CODE"


def test_agent_api_needs_nginx_secret_and_valid_certificate(central, kiosk):
    import httpx
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    from datetime import datetime, timedelta, timezone
    from urllib.parse import quote

    res = _connect(central, kiosk, None, "Sec kiosk")
    pem = (ag.agent_dir() / "device.crt").read_text()
    url = central.url + "/api/agent/v1/checkin"
    # no secret (i.e. not through nginx's agent port): looks like nothing is there
    assert httpx.post(url, json={"facts": {}}, headers={"X-Kmav-Client-Verify": "SUCCESS",
                      "X-Kmav-Client-Cert": quote(pem)}).status_code == 404
    sec = {"X-Kmav-Agent-Secret": central.secret()}
    assert httpx.post(url, json={"facts": {}}, headers={**sec, "X-Kmav-Client-Verify": "NONE"}).status_code == 401
    # a self-made certificate with the right device id is refused (not issued by the console's CA)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, res["device_id"])])
    now = datetime.now(timezone.utc)
    fake = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + timedelta(days=1))
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .sign(key, hashes.SHA256()))
    fpem = fake.public_bytes(serialization.Encoding.PEM).decode()
    r = httpx.post(url, json={"facts": {}}, headers={**sec, "X-Kmav-Client-Verify": "SUCCESS", "X-Kmav-Client-Cert": quote(fpem)})
    assert r.status_code == 401
    # the main port never serves the agent API (nginx 443 answers 404; checked in the nginx config test)
    conf = (Path(__file__).resolve().parents[1] / "system/nginx/kiosk-mav.conf").read_text()
    assert "location /api/agent/ {\n        return 404;" in conf


def test_state_signature_serial_and_allow_list():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization

    key = Ed25519PrivateKey.generate()
    pub = base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()

    def signed(doc: dict) -> tuple[bytes, dict]:
        data = json.dumps(doc).encode()
        sig = key.sign(st.PURPOSE.encode() + b"\x00" + data)
        return data, {"alg": "Ed25519", "purpose": st.PURPOSE, "key_id": "k", "public_key": pub,
                      "sha256": "", "signature": base64.b64encode(sig).decode()}

    base = {"schema": st.SCHEMA, "serial": 5, "device_id": "kmav-aaaaaaaa", "issued_at": "2026-01-01T00:00:00Z",
            "settings": {"ui": {"default_language": "en"}}, "lockdown": "off", "exception_users": [],
            "checkin_minutes": 5}
    data, sig = signed(base)
    assert st.verify(data, sig, device_id="kmav-aaaaaaaa", pinned_key_b64=pub, applied_serial=4)["serial"] == 5
    with pytest.raises(st.StateRejected):  # replay of an older / same serial
        st.verify(data, sig, device_id="kmav-aaaaaaaa", pinned_key_b64=pub, applied_serial=5)
    with pytest.raises(st.StateRejected):  # for another device
        st.verify(data, sig, device_id="kmav-bbbbbbbb", pinned_key_b64=pub, applied_serial=0)
    other = base64.b64encode(Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
    with pytest.raises(st.StateRejected):  # signed by a key the device did not pin
        st.verify(data, sig, device_id="kmav-aaaaaaaa", pinned_key_b64=other, applied_serial=0)
    for bad in ({"auth": {"ldap": {"enabled": False}}}, {"auth": {"local_admin_breakglass": False}},
                {"system_console": {"allow_remote_network_changes": True}}, {"paths": {"data_dir": "/"}}):
        d2, s2 = signed({**base, "settings": bad})
        with pytest.raises(st.StateRejected):
            st.verify(d2, s2, device_id="kmav-aaaaaaaa", pinned_key_b64=pub, applied_serial=0)
    tampered = data.replace(b'"en"', b'"fa"')
    with pytest.raises(st.StateRejected):
        st.verify(tampered, sig, device_id="kmav-aaaaaaaa", pinned_key_b64=pub, applied_serial=0)


def test_profile_cleaning_and_network_safety():
    clean = profile.clean_settings({"auth": {"admin_allowed_networks": "10.1.0.0/16, 10.2.3.4"}})
    assert clean["auth"]["admin_allowed_networks"] == ["127.0.0.0/8", "::1/128", "10.1.0.0/16", "10.2.3.4/32"]
    for bad in ({"policy": {"min_required_engines": 0}}, {"policy": {"malware_action": "ignore"}},
                {"branding": {"public_name": "<script>"}}, {"policy": {"fail_closed_on_av_error": False}},
                {"siem": {"host": "bad host!"}}):
        with pytest.raises(profile.ProfileError):
            profile.clean_settings(bad)


def test_console_refuses_bad_profiles(central):
    r = central.api("POST", "/api/central/groups", json={"name": "Bad", "settings": {"auth": {"ldap": {}}}})
    assert r.status_code == 400 and r.json()["detail"]["code"] == "BAD_PROFILE"
    r = central.api("POST", "/api/central/groups", json={"name": "Bad", "settings": {}, "lockdown": "total"})
    assert r.status_code == 422


def test_emergency_codes():
    secret = st.new_secret()
    req = st.new_request_code()
    ans = st.answer_code(secret, "kmav-12345678", req, "U", 4)
    assert st.check_answer(secret, "kmav-12345678", req, ans) == ("U", 4)
    assert st.check_answer(secret, "kmav-12345678", req, ans.lower().replace("-", " ")) == ("U", 4)
    assert st.check_answer(secret, "kmav-87654321", req, ans) is None  # another device
    assert st.check_answer(secret, "kmav-12345678", st.new_request_code(), ans) is None  # another request
    assert st.check_answer(secret, "kmav-12345678", req, "U08" + ans[3:]) is None  # hours changed
    assert st.check_answer(st.new_secret(), "kmav-12345678", req, ans) is None


def test_antivirus_package_from_console(central, kiosk, tmp_path):
    from backend.app.scanners import updates

    _connect(central, kiosk, None, "AV kiosk")
    header = b"ClamAV-VDB:05 Dec 2026 07-30 +0000:27500:2000000:90:x:x:builder:1796455800"
    cvd = tmp_path / "daily.cvd"
    cvd.write_bytes(header.ljust(512, b" ") + b"\x00" * 2048)
    with cvd.open("rb") as f:
        doc = central.ok("POST", "/api/central/updates/clamav/cvd", files=[("files", ("daily.cvd", f, "application/octet-stream"))])
    assert doc["label"] == "ClamAV daily 27500"
    older = tmp_path / "old" / "daily.cvd"
    older.parent.mkdir()
    older.write_bytes(header.replace(b"27500", b"27400").ljust(512, b" "))
    with older.open("rb") as f:
        r = central.api("POST", "/api/central/updates/clamav/cvd", files=[("files", ("daily.cvd", f, "application/octet-stream"))])
    assert r.status_code == 400  # never older than what the console has
    dest = tmp_path / "dl.kmavpack"
    assert ag.download_pack("clamav", dest, updates.MAX_PACK_BYTES) == 200
    # verified with the console key the device pinned when it connected; no key typed on the kiosk
    assert get_config_manager().config.fleet.trusted_public_keys == []
    meta, staged = updates.verify_pack(dest, "clamav", None)
    assert (staged / "daily.cvd").read_bytes()[:10] == b"ClamAV-VDB"
    assert ag.download_pack("kesl", tmp_path / "k", updates.MAX_PACK_BYTES) == 404


def test_group_profile_can_switch_engines_to_central_updates(central, kiosk):
    from backend.app.db import ScannerEngine, get_session_factory

    db = get_session_factory()()
    db.add(ScannerEngine(name="Clam", engine_type="clamav", enabled=False, required=False, config_json="{}"))
    db.commit()
    db.close()
    g = _group(central, "AV central", settings={}, av_central_updates=True)
    _connect(central, kiosk, g["id"], "AV group kiosk")
    db = get_session_factory()()
    row = db.query(ScannerEngine).filter(ScannerEngine.name == "Clam").one()
    assert json.loads(row.update_json)["source"] == "central"
    db.close()


def test_offline_sweep_opens_and_resolves_alert(env_ctx):
    """In-process console: the minute timer marks a silent device offline."""
    from datetime import datetime, timedelta, timezone

    from backend.app.central import monitor
    from backend.app.db import CentralAlert, CentralDevice, get_session_factory

    get_config_manager().update_section("deployment", {"role": "central"})
    db = get_session_factory()()
    dev = CentralDevice(device_id="kmav-0000aaaa", name="Silent", status="active",
                        last_seen_at=datetime.now(timezone.utc) - timedelta(hours=2))
    db.add(dev)
    db.commit()
    monitor.sweep(db)
    a = db.query(CentralAlert).filter(CentralAlert.device_pk == dev.id, CentralAlert.kind == "offline").one()
    assert a.status == "open" and a.severity == "critical"
    dev.last_seen_at = datetime.now(timezone.utc)
    db.commit()
    monitor.sweep(db)
    db.refresh(a)
    assert a.status == "resolved"
    db.close()


def test_central_api_is_hidden_on_a_kiosk(env_ctx):
    h = _login(env_ctx["client"], "admin", "AdminPass123!")
    assert env_ctx["client"].get("/api/central/overview", headers=h).status_code == 404
    assert env_ctx["client"].get("/api/agent/v1/ca").status_code == 404


def test_a_console_cannot_connect_to_another_console(env_ctx):
    get_config_manager().update_section("deployment", {"role": "central"})
    with pytest.raises(ag.AgentError) as e:
        ag.connect("kmav://10.0.0.1:8443/ABCD-EFGH-JKLM-NPQR#" + "a" * 64, "admin")
    assert e.value.code == "IS_CENTRAL"


# ----------------------------------------------------------------------------------------------------- real nginx
def test_real_nginx_mutual_tls(central, env_ctx, monkeypatch, tmp_path):
    proc = start_nginx(central, tmp_path / "nginx")
    if proc is None:
        pytest.skip("nginx is not installed")
    monkeypatch.setenv("KIOSK_MAV_DISABLE_AGENT", "1")
    monkeypatch.setattr(ag, "transport", ag.Transport())
    try:
        h = _login(env_ctx["client"], "admin", "AdminPass123!")
        g = _group(central, "TLS group", settings={"ui": {"default_language": "en"}})
        code = central.ok("POST", "/api/central/connect-codes", json={"name": "TLS kiosk", "group_id": g["id"]})["connect_code"]
        r = env_ctx["client"].post("/api/admin/agent/connect", json={"connect_code": code}, headers=h)
        assert r.status_code == 200, r.text
        assert r.json()["first_checkin"]["status"] == "applied", r.json()
        assert get_config_manager().config.ui.default_language == "en"
        # without a client certificate the agent API is closed at nginx
        import httpx
        import ssl

        base = get_config_manager().config.agent.central_url
        ctx = ssl.create_default_context(cadata=(ag.agent_dir() / "ca.crt").read_text())
        with httpx.Client(verify=ctx) as c:
            r = c.post(base + "/api/agent/v1/checkin", json={"facts": {}},
                       extensions={"sni_hostname": ag.AGENT_SERVER_NAME})
            assert r.status_code == 401
            assert c.get(base + "/", extensions={"sni_hostname": ag.AGENT_SERVER_NAME}).status_code == 404
        # the console's certificate is only good for its fixed name: a device checking another name fails
        with httpx.Client(verify=ctx) as c, pytest.raises(httpx.ConnectError):
            c.get(base + "/api/agent/v1/ca", extensions={"sni_hostname": "evil.example"})
        # renewal over mutual TLS (the old certificate keeps working until the new one is saved)
        assert ag._renew_if_due(force=True)
        assert ag.run_once()["status"] == "ok"
        ag.leave("admin")
    finally:
        proc.terminate()
        proc.wait(5)
