"""2.17 review items 47-49, 55-58 and 87: leaving the console, engine downloads, alert messages, CVSS 4, facts."""

from __future__ import annotations

import http.server
import json
import shutil
import socketserver
import threading
import time
from collections import namedtuple

import pytest

from backend.app.central import agent as ag
from backend.app.central import console, engines, monitor, notify, vulndb
from backend.app.config import get_config_manager
from backend.app.db import CentralAlert, CentralNotification, ScannerEngine, get_session_factory
from backend.app.enginepack import containers
from tests.test_kiosk_mav import _login
from tests.test_v25_central import _alerts, _connect, _device, _group, central, kiosk  # noqa: F401 (fixtures)


# ------------------------------------------------------------------------------------- 47: update source on leaving
def test_leaving_the_console_gives_engines_their_own_source_back(env_ctx):
    with get_session_factory()() as db:
        for n, kind, src in (("Clam", "clamav", {"source": "mirror", "mirror_url": "https://mirror.local/"}), ("Eset", "eset", {})):
            db.add(ScannerEngine(name=n, engine_type=kind, enabled=True, update_json=json.dumps(src)))
        db.commit()
    ag._engines_to_central()
    from backend.app.scanners import updates

    with get_session_factory()() as db:
        now = {e.name: updates.load_settings(e.update_json) for e in db.query(ScannerEngine).all()}
    assert now["Clam"]["source"] == now["Eset"]["source"] == "central"
    changed = ag._engines_to_local()
    assert {"Clam: mirror", "Eset: vendor"} <= set(changed)
    with get_session_factory()() as db:
        now = {e.name: updates.load_settings(e.update_json) for e in db.query(ScannerEngine).all()}
    assert (now["Clam"]["source"], now["Clam"]["mirror_url"]) == ("mirror", "https://mirror.local/")
    assert now["Eset"]["source"] == "vendor"
    assert ag._engines_to_local() == []


def test_leave_restores_the_source_end_to_end(central, kiosk):  # noqa: F811
    g = _group(central, "Sources", av_central_updates=True)
    with get_session_factory()() as db:
        db.add(ScannerEngine(name="Eset", engine_type="eset", enabled=False, update_json="{}"))
        db.commit()
    _connect(central, kiosk, g["id"], "Leaver")
    with get_session_factory()() as db:
        assert '"central"' in db.query(ScannerEngine).filter_by(name="Eset").one().update_json
    ag._release("test", "admin")
    with get_session_factory()() as db:
        assert json.loads(db.query(ScannerEngine).filter_by(name="Eset").one().update_json)["source"] == "vendor"


# ------------------------------------------------------------------------------------- 48: long downloads
def test_an_engine_download_does_not_hold_the_agent(central, kiosk, monkeypatch):  # noqa: F811
    _connect(central, kiosk, None, "Slow line")
    gate, began = threading.Event(), threading.Event()

    def slow(offers):
        began.set()
        gate.wait(20)
        return []

    monkeypatch.setattr(containers, "sync_from_console", slow)
    real = ag._checkin
    monkeypatch.setattr(ag, "_checkin", lambda: {**real(), "_offers": [{"pack_id": "eset", "serial": 9}]})
    try:
        t0 = time.monotonic()
        ag.run_once(background=True)
        assert began.wait(5)
        ag.run_once(background=True)  # the next check-in goes through while the first download still runs
        r = kiosk["client"].post("/api/admin/agent/emergency/request", json={"reason": "download running"},
                                 headers=kiosk["headers"])
        assert r.status_code == 200, r.text
        assert time.monotonic() - t0 < 15
    finally:
        gate.set()


# ------------------------------------------------------------------------------------- 58: one identity file
def test_device_identity_is_one_file_and_survives_lost_answers(central, kiosk, monkeypatch):  # noqa: F811
    d = _connect(central, kiosk, None, "Renewer")
    pem = (ag.agent_dir() / "device.pem").read_text()
    assert "PRIVATE KEY" in pem and "BEGIN CERTIFICATE" in pem
    assert (ag.agent_dir() / "device.pem").stat().st_mode & 0o777 == 0o600
    dev = _device(central, d["device_id"])
    # two renewals whose answer never arrives: the device still holds its first certificate
    with monkeypatch.context() as m:
        m.setattr(ag, "_save_identity", lambda *_a: (_ for _ in ()).throw(OSError("power cut")))
        for _ in range(2):
            with pytest.raises(OSError):
                ag._renew_if_due({"not_after": "2000-01-01T00:00:00+00:00"} | ag.load_state() | {"cert_not_after": "2000-01-01T00:00:00+00:00"})
    ag.run_once()
    assert _device(central, dev["device_id"])["status"] == "active"


# ------------------------------------------------------------------------------------- 57: damaged reports
def test_facts_with_wrong_types_are_cleaned():
    f = console._clip_facts({"threats_24h": "many", "transfers_24h": None, "engines": ["x", {"name": "a", "db_age_hours": "old"}],
                             "hardening": "no", "last_drift": [1], "audit_chain": "x", "problems": [1, "p"]})
    assert f["threats_24h"] == 0 and f["transfers_24h"] == 0
    assert f["engines"] == [{"name": "a", "db_age_hours": None}]
    assert f["hardening"] == [] and f["last_drift"] == {} and f["audit_chain"] == {} and f["problems"] == ["1", "p"]


def test_a_long_command_result_is_stored_shortened(central, kiosk):  # noqa: F811
    d = _connect(central, kiosk, None, "Talker")
    dev = _device(central, d["device_id"])
    cid = central.ok("POST", f"/api/central/devices/{dev['id']}/commands", json={"kind": "checkin"})["id"]
    ag._call("GET", "/api/agent/v1/commands?wait=0")
    ag._call("POST", f"/api/agent/v1/commands/{cid}", {"ok": True, "result": {"text": "ب" * 60000}})
    c = central.ok("GET", f"/api/central/commands/{cid}")
    assert c["status"] == "done" and c["result"]["truncated"] is True


# ------------------------------------------------------------------------------------- 55: CVSS 4
@pytest.mark.parametrize("vector,score", [
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3),
    ("CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.5),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0.0),
    ("CVSS:4.0/AV:N", None), ("nonsense", None)])
def test_cvss4(vector, score):
    assert vulndb.cvss4_score(vector) == score


def test_a_record_with_only_cvss4_has_a_severity():
    rec = {"severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}]}
    assert "critical" in vulndb.severity_of(rec)


# ------------------------------------------------------------------------------------- 56: free space
def test_engine_install_needs_free_space(env_ctx, monkeypatch, tmp_path):
    usage = namedtuple("usage", "total used free")
    monkeypatch.setattr(shutil, "disk_usage", lambda _p: usage(100 * 1024 ** 3, 95 * 1024 ** 3, 5 * 1024 ** 3))
    containers.check_space(100 * 1024 ** 2)
    with pytest.raises(containers.BundleRejected, match="NO_SPACE"):
        containers.check_space(1024 ** 3)
    h = _login(env_ctx["client"], "admin", "AdminPass123!")
    monkeypatch.setattr(shutil, "disk_usage", lambda _p: usage(100, 99, 1))
    r = env_ctx["client"].post("/api/scanners/containers/upload", files={"file": ("e.kmavengine", b"x" * 100)}, headers=h)
    assert r.status_code == 400 and "NO_SPACE" in r.text


def test_nginx_takes_as_much_as_the_program():
    import re
    from pathlib import Path

    text = (Path(__file__).resolve().parents[1] / "system/nginx/kiosk-mav.conf").read_text()
    m = re.search(r"location = /api/scanners/containers/upload \{\s*client_max_body_size (\d+)m;", text)
    assert m and int(m.group(1)) * 1024 ** 2 >= containers.MAX_BUNDLE


# ------------------------------------------------------------------------------------- 49 and 87: alert messages
class _Gateway:
    """An SMS gateway / webhook receiver on this machine."""

    def __init__(self):
        self.seen: list[tuple[str, str, bytes, dict]] = []
        self.status = 200
        me = self

        class H(http.server.BaseHTTPRequestHandler):
            def _do(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                me.seen.append((self.command, self.path, body, dict(self.headers)))
                self.send_response(me.status)
                self.end_headers()
                self.wfile.write(b"token s3cr3t-token refused" if me.status != 200 else b"ok")

            do_GET = do_POST = _do

            def log_message(self, *_a):
                pass

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()


class _Smtp:
    """The smallest mail server that takes a message."""

    def __init__(self):
        self.mails: list[str] = []
        me = self

        class H(socketserver.StreamRequestHandler):
            def handle(self):
                say = lambda s: self.wfile.write(s.encode() + b"\r\n")  # noqa: E731
                say("220 test")
                data: list[str] | None = None
                for raw in self.rfile:
                    line = raw.decode("utf-8", "replace").rstrip("\r\n")
                    if data is not None:
                        if line == ".":
                            me.mails.append("\n".join(data))
                            data = None
                            say("250 taken")
                        else:
                            data.append(line)
                        continue
                    cmd = line.upper()
                    if cmd == "DATA":
                        data = []
                        say("354 go")
                    elif cmd == "QUIT":
                        say("221 bye")
                        return
                    else:
                        say("250 ok")

        self.srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), H)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()


@pytest.fixture
def gateway():
    g = _Gateway()
    yield g
    g.srv.shutdown()


@pytest.fixture
def smtp():
    s = _Smtp()
    yield s
    s.srv.shutdown()


@pytest.fixture
def cons(env_ctx, monkeypatch):
    env_ctx["cm"].update_section("deployment", {"role": "central"})
    monkeypatch.setattr(notify, "kick", lambda: None)  # the tests send themselves
    return env_ctx


def _set(**kw):
    get_config_manager().update_section("notify", kw)


def _rows():
    with get_session_factory()() as db:
        return [(r.channel, r.event, r.status, r.tries, r.error) for r in db.query(CentralNotification).order_by(CentralNotification.id)]


def test_alert_goes_out_by_mail_sms_and_webhook(cons, gateway, smtp):
    cm = cons["cm"]
    cm.set_secret("notify_sms_token", "s3cr3t-token")
    cm.set_secret("notify_webhook_secret", "hook-key")
    _set(min_severity="warning", email_enabled=True, smtp_host="127.0.0.1", smtp_port=smtp.port, smtp_security="none",
         email_from="console@org.test", email_to=["it@org.test"], sms_enabled=True, sms_url=gateway.url + "/send?key={token}",
         sms_body='{"to":"{to}","message":"{text}"}', sms_to=["+989120000000", "09121111111"],
         webhook_enabled=True, webhook_url=gateway.url + "/hook")
    with get_session_factory()() as db:
        monitor.open_alert(db, None, "console_disk", {"free": 1}, severity="critical")
        monitor.open_alert(db, None, "vuln_feed_update", {})  # info: below the chosen level
        monitor.commit(db)
        monitor.open_alert(db, None, "console_disk", {"free": 2}, severity="critical")  # still the same problem
        monitor.commit(db)
    assert len(_rows()) == 3
    assert notify.tick() == {"sent": 3, "failed": 0}
    assert len(smtp.mails) == 1 and "it@org.test" in smtp.mails[0]
    sms = [s for s in gateway.seen if s[1].startswith("/send")]
    assert [json.loads(s[2])["to"] for s in sms] == ["+989120000000", "09121111111"]
    assert "key=s3cr3t-token" in sms[0][1] and "دیسک" in json.loads(sms[0][2])["message"]
    hook = next(s for s in gateway.seen if s[1] == "/hook")
    import hashlib
    import hmac

    assert hook[3]["X-Kiosk-MAV-Signature"] == "sha256=" + hmac.new(b"hook-key", hook[2], hashlib.sha256).hexdigest()
    with get_session_factory()() as db:
        monitor.resolve_console(db, {"console_disk"})
        monitor.commit(db)
    assert [r[1] for r in _rows()][-3:] == ["resolved"] * 3


def test_a_failed_message_is_kept_and_tried_again_without_showing_the_token(cons, gateway):
    cons["cm"].set_secret("notify_sms_token", "s3cr3t-token")
    _set(sms_enabled=True, sms_url=gateway.url + "/x?t={token}&to={to}&m={text}", sms_method="GET", sms_to=["09120000000"])
    gateway.status = 500
    with get_session_factory()() as db:
        monitor.open_alert(db, None, "console_disk", {}, severity="critical")
        monitor.commit(db)
    assert notify.tick() == {"sent": 0, "failed": 1}
    assert notify.tick() == {"sent": 0, "failed": 0}  # waits before the next try
    (row,) = _rows()
    assert row[2] == "queued" and row[3] == 1 and row[4].startswith("rejected") and "s3cr3t" not in row[4]
    from datetime import timedelta

    with get_session_factory()() as db:
        r = db.query(CentralNotification).one()
        r.next_try_at = r.next_try_at - timedelta(hours=1)
        db.commit()
    gateway.status = 200
    assert notify.tick()["sent"] == 1
    with get_session_factory()() as db:
        r = db.query(CentralNotification).one()
        r.status, r.created_at, r.next_try_at = "queued", r.created_at - timedelta(hours=25), r.created_at
        db.commit()
    gateway.status = 500
    notify.tick()
    assert _rows()[0][2] == "failed"  # a day is enough


def test_one_bad_number_blocks_nobody_and_nobody_is_told_twice(cons, monkeypatch):
    from datetime import timedelta

    _set(sms_enabled=True, sms_url="http://127.0.0.1:9/x", sms_to=["0911", "0912", "0913"])
    monkeypatch.setattr(notify, "_got", {})
    told, bad = [], {"0911"}

    def one(cfg, to, text):
        if to in bad:
            raise notify.NotifyError("rejected", "bad number")
        told.append(to)

    monkeypatch.setattr(notify, "_send_one_sms", one)
    with get_session_factory()() as db:
        monitor.open_alert(db, None, "console_disk", {}, severity="critical")
        monitor.commit(db)
    assert notify.tick()["failed"] == 1 and told == ["0912", "0913"]
    bad.clear()
    with get_session_factory()() as db:
        r = db.query(CentralNotification).one()
        r.next_try_at = r.next_try_at - timedelta(hours=1)
        db.commit()
    assert notify.tick()["sent"] == 1 and told == ["0912", "0913", "0911"] and notify._got == {}


def test_a_worse_alert_is_told_again(cons, gateway):
    _set(min_severity="warning", webhook_enabled=True, webhook_url=gateway.url)
    with get_session_factory()() as db:
        monitor.open_alert(db, None, "console_disk", {}, severity="warning")
        monitor.open_alert(db, None, "console_disk", {}, severity="critical")
        monitor.commit(db)
    assert len(_rows()) == 2


def test_notify_settings_api(cons, gateway):
    c, h = cons["client"], _login(cons["client"], "admin", "AdminPass123!")
    put = lambda **kw: c.put("/api/central/notify", json=kw, headers=h)  # noqa: E731
    for bad in ({"email_to": ["nobody"]}, {"sms_to": ["12ab"]}, {"webhook_url": "ftp://x"}, {"sms_enabled": True, "sms_url": "https://x/"},
                {"ca_file": "/nonexistent.pem"}, {"email_from": "a@b\r\nBcc: x@y"}):
        r = put(**bad)
        assert r.status_code == 400 and r.json()["detail"]["code"] == "BAD_FIELD", bad
    r = put(webhook_enabled=True, webhook_url=gateway.url + "/a", webhook_secret="hook-key", smtp_password="pw", muted_kinds=["offline", "junk"])
    assert r.status_code == 200, r.text
    v = r.json()
    assert v["has_secret"] == {"smtp_password": True, "sms_token": False, "webhook_secret": True}
    assert "hook-key" not in r.text and v["muted_kinds"] == ["offline"] and v["active"] == ["webhook"]
    assert c.post("/api/central/notify/test", json={"channel": "webhook"}, headers=h).json()["ok"] is True
    assert c.post("/api/central/notify/test", json={"channel": "email"}, headers=h).json()["kind"] == "not_set"
    # another server never receives the secret that was entered for the first one
    assert put(webhook_url="http://127.0.0.1:9/b").json()["has_secret"]["webhook_secret"] is False
    assert c.post("/api/central/notify/test", json={"channel": "webhook"}, headers=h).json()["kind"] == "refused"


def test_every_alert_kind_has_words():
    assert set(monitor.SEVERITY) == set(notify.KIND_TEXT)


def test_failed_nightly_build_raises_one_alert_that_closes(cons):
    engines._build_alert("eset", "licence ended")
    engines._build_alert("kesl", "no network")
    with get_session_factory()() as db:
        (a,) = db.query(CentralAlert).filter_by(kind="engine_build_failed").all()
        assert [e["name"] for e in json.loads(a.detail_json)["engines"]] == ["eset", "kesl"]
    engines._build_alert("eset", "")
    engines._build_alert("clamav", "")
    with get_session_factory()() as db:
        assert db.query(CentralAlert).filter_by(kind="engine_build_failed").one().status == "open"
    engines._build_alert("kesl", "")
    with get_session_factory()() as db:
        assert db.query(CentralAlert).filter_by(kind="engine_build_failed").one().status == "resolved"
