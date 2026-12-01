"""v2 platform tests: sessions/CSRF, lockout, ownership, device lock, crash recovery, janitor,
tamper-evident audit, encrypted quarantine vault, manifest signatures, WebSocket auth, security headers."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from starlette.websockets import WebSocketDisconnect

from backend.app.audit import record_audit, verify_audit_chain
from backend.app.db import AuditLog, AuthSession, QuarantineRecord, TransferSession, get_session_factory
from tests.test_kiosk_mav import _login, env_ctx  # noqa: F401  (fixture re-export)


def _row(**kw) -> TransferSession:
    base = dict(id="TX-TEST-0001", username="admin", auth_provider="local", project_name="p", destination_id=1,
                policy_mode="strict_abort_rollback", status="running", usb_device_id="mock_usb0", user_role="admin")
    base.update(kw)
    return TransferSession(**base)


def _add(row):
    db = get_session_factory()()
    try:
        db.add(row)
        db.commit()
    finally:
        db.close()


# ------------------------------------------------------------------ sessions, CSRF, lockout
def test_cookie_session_requires_csrf_and_logout_revokes(env_ctx):
    c = env_ctx["client"]
    r = c.post("/api/auth/login", json={"username": "operator", "password": "OperPass123!"})
    assert r.status_code == 200
    assert "kiosk_mav_session" in r.cookies and "kiosk_mav_csrf" in r.cookies
    set_cookie = r.headers.get("set-cookie", "").lower()
    assert "httponly" in set_cookie and "samesite=strict" in set_cookie

    assert c.get("/api/auth/me").status_code == 200  # cookie auth on a safe method
    # state-changing request with the cookie but without the CSRF header -> rejected
    assert c.post("/api/auth/logout").status_code == 403
    csrf = c.cookies.get("kiosk_mav_csrf")
    assert c.post("/api/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 200
    assert c.get("/api/auth/me").status_code == 401


def test_query_string_token_is_ignored(env_ctx):
    c = env_ctx["client"]
    token = _login(c, "operator", "OperPass123!")["Authorization"][7:]
    c.cookies.clear()
    assert c.get(f"/api/auth/me?token={token}").status_code == 401


def test_revoked_bearer_session_rejected(env_ctx):
    c = env_ctx["client"]
    hdr = _login(c, "operator", "OperPass123!")
    c.cookies.clear()
    assert c.get("/api/auth/me", headers=hdr).status_code == 200
    db = get_session_factory()()
    db.query(AuthSession).update({AuthSession.revoked_at: datetime.now(timezone.utc)})
    db.commit()
    db.close()
    assert c.get("/api/auth/me", headers=hdr).status_code == 401


def test_idle_timeout(env_ctx):
    c = env_ctx["client"]
    hdr = _login(c, "operator", "OperPass123!")
    c.cookies.clear()
    db = get_session_factory()()
    db.query(AuthSession).update({AuthSession.last_seen_at: datetime.now(timezone.utc) - timedelta(hours=3)})
    db.commit()
    db.close()
    assert c.get("/api/auth/me", headers=hdr).status_code == 401


def test_lockout_after_repeated_failures(env_ctx):
    c = env_ctx["client"]
    limit = env_ctx["cm"].config.auth.max_failed_logins
    for _ in range(limit):
        assert c.post("/api/auth/login", json={"username": "operator", "password": "wrong-password"}).status_code == 401
    # even the right password is refused while locked
    r = c.post("/api/auth/login", json={"username": "operator", "password": "OperPass123!"})
    assert r.status_code == 429


def test_unknown_user_and_wrong_password_look_identical(env_ctx):
    c = env_ctx["client"]
    a = c.post("/api/auth/login", json={"username": "nobody-here", "password": "x" * 12})
    b = c.post("/api/auth/login", json={"username": "operator", "password": "x" * 12})
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json()


# ------------------------------------------------------------------ ownership & device lock
def test_foreign_transfer_is_invisible(env_ctx):
    c = env_ctx["client"]
    _add(_row(id="TX-ADMIN-1", status="completed"))
    op = _login(c, "operator", "OperPass123!")
    c.cookies.clear()
    assert c.get("/api/transfers/TX-ADMIN-1", headers=op).status_code == 404
    assert c.post("/api/transfers/TX-ADMIN-1/cancel", headers=op).status_code == 404
    assert all(t["id"] != "TX-ADMIN-1" for t in c.get("/api/transfers", headers=op).json())
    adm = _login(c, "admin", "AdminPass123!")
    c.cookies.clear()
    assert c.get("/api/transfers/TX-ADMIN-1", headers=adm).status_code == 200


def test_same_username_other_provider_is_not_owner(env_ctx):
    c = env_ctx["client"]
    _add(_row(id="TX-LDAP-1", username="operator", auth_provider="ldap", status="completed"))
    op = _login(c, "operator", "OperPass123!")
    c.cookies.clear()
    assert c.get("/api/transfers/TX-LDAP-1", headers=op).status_code == 404


def _prepare_usb(env_ctx):
    from tests.test_kiosk_mav import _generate_valid_jpeg_bytes

    (env_ctx["mock_usb"] / "a.jpg").write_bytes(_generate_valid_jpeg_bytes())


def test_device_busy_and_user_busy(env_ctx):
    c = env_ctx["client"]
    _prepare_usb(env_ctx)
    op = _login(c, "operator", "OperPass123!")
    c.cookies.clear()
    body = {"device_id": "mock_usb0", "destination_id": env_ctx["dest_id"], "project_name": "x", "selected_paths": ["a.jpg"]}

    _add(_row(id="TX-BUSY-DEV", username="someone", status="running", usb_device_id="mock_usb0"))
    r = c.post("/api/transfers/start", headers=op, json=body)
    assert r.status_code == 409 and r.json()["detail"]["code"] == "DEVICE_BUSY"
    assert c.post("/api/usb/devices/mock_usb0/eject", headers=op).status_code == 409

    db = get_session_factory()()
    db.query(TransferSession).filter(TransferSession.id == "TX-BUSY-DEV").update(
        {TransferSession.usb_device_id: "other", TransferSession.username: "operator"})
    db.commit()
    db.close()
    r = c.post("/api/transfers/start", headers=op, json=body)
    assert r.status_code == 409 and r.json()["detail"]["code"] == "USER_BUSY"


# ------------------------------------------------------------------ crash recovery & janitor
def test_recover_interrupted_sessions(env_ctx):
    from backend.app.pipeline.worker import recover_interrupted_sessions

    staging = env_ctx["staging_dir"]
    _add(_row(id="TX-CRASH-1", status="running", destination_id=env_ctx["dest_id"]))
    inflight = staging / ".inflight_TX-CRASH-1"
    inflight.mkdir()
    (inflight / "half.jpg").write_bytes(b"partial")
    scratch = env_ctx["cm"].config.paths.scratch_dir
    from pathlib import Path

    (Path(scratch) / "TX-CRASH-1").mkdir(parents=True, exist_ok=True)

    assert "TX-CRASH-1" in recover_interrupted_sessions()
    db = get_session_factory()()
    row = db.get(TransferSession, "TX-CRASH-1")
    assert row.status == "failed" and "restart" in row.status_message
    db.close()
    assert not inflight.exists()
    assert not (Path(scratch) / "TX-CRASH-1").exists()


def test_janitor_purges_expired_quarantine_and_stale_sessions(env_ctx, tmp_path):
    from backend.app.pipeline.worker import Janitor

    ev = tmp_path / "evidence.bin"
    ev.write_bytes(b"x")
    db = get_session_factory()()
    db.add(QuarantineRecord(session_id="TX-Q", original_path="a.jpg", quarantine_path=str(ev), sha256="0" * 64,
                            threat_name="EICAR", detected_by="t", status="quarantined",
                            purge_after=datetime.now(timezone.utc) - timedelta(days=1)))
    db.commit()
    db.close()
    _add(_row(id="TX-STALE", status="running", destination_id=env_ctx["dest_id"],
              heartbeat_at=datetime.now(timezone.utc) - timedelta(days=2)))

    rep = Janitor().run_once()
    assert rep["quarantine_purged"] == 1 and not ev.exists()
    assert rep["stale_failed"] == 1
    db = get_session_factory()()
    assert db.get(TransferSession, "TX-STALE").status == "failed"
    db.close()


# ------------------------------------------------------------------ audit chain
def test_audit_chain_detects_tampering(env_ctx):
    for i in range(5):
        record_audit(action=f"test.event{i}", actor="t", details={"i": i})
    assert verify_audit_chain()["ok"] is True
    db = get_session_factory()()
    victim = db.query(AuditLog).order_by(AuditLog.id.desc()).offset(2).first()
    victim.details_json = json.dumps({"i": 999})
    db.commit()
    res = verify_audit_chain()
    assert res["ok"] is False and res["broken_at_id"] == victim.id
    db.delete(db.get(AuditLog, victim.id))
    db.commit()
    db.close()
    assert verify_audit_chain()["ok"] is False  # deletion breaks the link as well


def test_audit_does_not_commit_callers_session(env_ctx):
    db = get_session_factory()()
    db.add(_row(id="TX-UNCOMMITTED"))  # pending in the caller's session (v1 audit committed it)
    record_audit(action="test.isolation", actor="t")
    db.rollback()
    db.close()
    db2 = get_session_factory()()
    assert db2.get(TransferSession, "TX-UNCOMMITTED") is None
    db2.close()


# ------------------------------------------------------------------ vault & signatures
def test_vault_roundtrip_and_tamper_detection(env_ctx, tmp_path):
    from backend.app.quarantine import CHUNK, decrypt_stream, encrypt_to_vault

    src = tmp_path / "mal.bin"
    payload = b"X5O!P%@AP" * (CHUNK // 4)  # > 2 chunks
    src.write_bytes(payload)
    dst = tmp_path / "vault" / "q.kmq"
    wrapped = encrypt_to_vault(src, dst)
    raw = dst.read_bytes()
    assert b"X5O!P%@AP" not in raw
    assert b"".join(decrypt_stream(dst, wrapped)) == payload

    trunc = tmp_path / "vault" / "t.kmq"
    trunc.write_bytes(raw[: len(raw) - 100])
    with pytest.raises(Exception):
        b"".join(decrypt_stream(trunc, wrapped))
    flipped = bytearray(raw)
    flipped[40] ^= 1
    bad = tmp_path / "vault" / "f.kmq"
    bad.write_bytes(bytes(flipped))
    with pytest.raises(Exception):
        b"".join(decrypt_stream(bad, wrapped))


def test_manifest_signature_and_domain_separation(env_ctx, tmp_path, monkeypatch):
    from backend.app import signing

    monkeypatch.setenv("KIOSK_MAV_MANIFEST_KEY_FILE", str(tmp_path / "k" / "sign.key"))
    data = b'{"files":[]}'
    sig_bytes, doc = signing.sign_manifest(data)
    pub = __import__("base64").b64decode(doc["public_key"])
    assert signing.verify_bytes(data, json.loads(sig_bytes), [pub])[0] is True
    assert signing.verify_bytes(data + b" ", doc, [pub])[0] is False
    assert signing.verify_bytes(data, doc, [b"\x00" * 32])[0] is False
    assert signing.verify_bytes(data, doc, [pub], purpose="kiosk-mav-policy-v1")[0] is False


# ------------------------------------------------------------------ websocket & headers
def test_websocket_requires_session_origin_and_ownership(env_ctx):
    c = env_ctx["client"]
    _add(_row(id="TX-WS-ADMIN", status="completed"))
    with pytest.raises(WebSocketDisconnect) as e:
        with c.websocket_connect("/api/transfers/ws/TX-WS-ADMIN") as ws:
            ws.receive_json()
    assert e.value.code == 4401

    c.post("/api/auth/login", json={"username": "operator", "password": "OperPass123!"})
    with pytest.raises(WebSocketDisconnect) as e:
        with c.websocket_connect("/api/transfers/ws/TX-WS-ADMIN", headers={"origin": "http://evil.example"}) as ws:
            ws.receive_json()
    assert e.value.code == 4403
    with pytest.raises(WebSocketDisconnect) as e:
        with c.websocket_connect("/api/transfers/ws/TX-WS-ADMIN") as ws:
            ws.receive_json()
    assert e.value.code == 4404

    c.cookies.clear()
    c.post("/api/auth/login", json={"username": "admin", "password": "AdminPass123!"})
    with c.websocket_connect("/api/transfers/ws/TX-WS-ADMIN", headers={"origin": "http://testserver"}) as ws:
        msg = ws.receive_json()
        assert msg["type"] == "snapshot" and msg["status"] == "completed"


def test_security_headers_and_health(env_ctx):
    c = env_ctx["client"]
    r = c.get("/")
    assert "script-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY"
    h = c.get("/api/health").json()
    assert set(h) >= {"status", "ready", "version"} and "checks" not in h  # no internals unauthenticated
    adm = _login(c, "admin", "AdminPass123!")
    detail = c.get("/api/admin/health", headers=adm).json()
    assert "engines" in detail["checks"]
    assert "kiosk_mav_up 1" in c.get("/metrics").text


def test_admin_audit_verify_signing_key_and_quarantine_download(env_ctx, tmp_path):
    from backend.app.quarantine import encrypt_to_vault

    c = env_ctx["client"]
    adm = _login(c, "admin", "AdminPass123!")
    c.cookies.clear()
    assert c.get("/api/admin/audit-verify", headers=adm).json()["ok"] is True
    assert "BEGIN PUBLIC KEY" in c.get("/api/admin/signing-key", headers=adm).json()["public_key_pem"]

    src = tmp_path / "e.bin"
    src.write_bytes(b"EVIDENCE" * 1000)
    vault = tmp_path / "vault" / "e.kmq"
    wrapped = encrypt_to_vault(src, vault)
    db = get_session_factory()()
    rec = QuarantineRecord(session_id="TX-Q2", original_path="e.jpg", quarantine_path=str(vault), sha256="a" * 64,
                           status="quarantined", encrypted=True, wrapped_key=wrapped)
    db.add(rec)
    db.commit()
    rid = rec.id
    db.close()
    assert c.get(f"/api/admin/quarantine/{rid}/download", headers=adm).status_code == 400
    r = c.get(f"/api/admin/quarantine/{rid}/download?confirm=I-UNDERSTAND-THIS-IS-MALWARE", headers=adm)
    assert r.status_code == 200 and r.content == b"EVIDENCE" * 1000
    op = _login(c, "operator", "OperPass123!")
    c.cookies.clear()
    assert c.get(f"/api/admin/quarantine/{rid}/download?confirm=I-UNDERSTAND-THIS-IS-MALWARE", headers=op).status_code == 403
    assert c.delete(f"/api/admin/quarantine/{rid}", headers=adm).status_code == 200
    db = get_session_factory()()
    assert db.get(QuarantineRecord, rid).wrapped_key == ""
    db.close()
