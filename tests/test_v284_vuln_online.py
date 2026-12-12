"""2.8.4: the central console's vulnerability database: large uploads (the HTTP 413), background downloads with
progress, the three update modes (off / notify / auto), the console disk alert and ``kiosk-mav-ctl vuln-import``."""

from __future__ import annotations

import http.server
import os
import re
import threading
import time
from email.utils import formatdate
from pathlib import Path

import pytest

from backend.app.central import monitor, vulnscan
from backend.app.config import CentralConfig, get_config_manager
from backend.app.db import CentralAlert, CentralVulnFeed, get_session_factory
from tests.test_v253_security import _feed_zip, _osv

ROOT = Path(__file__).resolve().parents[1]
UBU = [_osv("UBUNTU-CVE-2026-9", "Ubuntu:26.04:LTS", "openssl", [{"introduced": "0"}, {"fixed": "9.9"}],
            [{"type": "Ubuntu", "score": "high"}], ["CVE-2026-0009"])]


# ------------------------------------------------------------------------------------------------ helpers
class _Files(http.server.BaseHTTPRequestHandler):
    """Serves ``files[path] = (bytes, mtime)``; ``slow`` paths trickle out (for cancel)."""
    files: dict[str, tuple[bytes, float]] = {}
    slow: set[str] = set()

    def log_message(self, *a):  # quiet
        pass

    def _head(self):
        item = self.files.get(self.path)
        if item is None:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return None
        data, mtime = item
        self.send_response(200)
        self.send_header("Content-Type", "application/zip")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Last-Modified", formatdate(mtime, usegmt=True))
        self.end_headers()
        return data

    def do_HEAD(self):
        self._head()

    def do_GET(self):
        data = self._head()
        if data is None:
            return
        if self.path in self.slow:
            for i in range(0, len(data), 64 * 1024):
                try:
                    self.wfile.write(data[i:i + 64 * 1024])
                except (BrokenPipeError, ConnectionResetError):
                    return
                time.sleep(0.05)
        else:
            self.wfile.write(data)


@pytest.fixture()
def server():
    _Files.files = {}
    _Files.slow = set()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Files)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


@pytest.fixture()
def console(env_ctx, tmp_path):
    cm = get_config_manager()
    cm.update_section("paths", {"data_dir": str(tmp_path / "data")})
    vulnscan._index_cache.clear()
    with vulnscan._job_lock:
        vulnscan._job.clear()
        vulnscan._job.update(state="idle")
    return cm


def _urls(cm, *urls):
    cm.update_section("central", {"vuln_feed_urls": list(urls)})


def _wait(timeout=30.0):
    end = time.time() + timeout
    while time.time() < end:
        j = vulnscan.job_view()
        if j.get("state") != "running":
            return j
        time.sleep(0.1)
    raise AssertionError(f"download still running: {vulnscan.job_view()}")


def _alerts(kind):
    db = get_session_factory()()
    try:
        return db.query(CentralAlert).filter(CentralAlert.kind == kind, CentralAlert.status.in_(["open", "acknowledged"])).all()
    finally:
        db.close()


# ------------------------------------------------------------------------------------------------ config
def test_old_boolean_is_migrated_to_the_mode():
    assert CentralConfig.model_validate({"vuln_online_refresh": True}).vuln_update_mode == "auto"
    assert CentralConfig.model_validate({"vuln_online_refresh": False}).vuln_update_mode == "off"
    assert CentralConfig.model_validate({"vuln_online_refresh": True, "vuln_update_mode": "notify"}).vuln_update_mode == "notify"
    assert CentralConfig().vuln_update_mode == "off"
    assert "vuln_online_refresh" not in CentralConfig.model_validate({"vuln_online_refresh": True}).model_dump()
    with pytest.raises(ValueError):
        CentralConfig.model_validate({"vuln_update_mode": "sometimes"})


def test_old_config_file_loads_and_is_saved_in_the_new_form(console):
    console.update_section("central", {"vuln_update_mode": "off"})
    text = console.config_path.read_text().replace("vuln_update_mode: 'off'", "vuln_online_refresh: true").replace(
        "vuln_update_mode: off", "vuln_online_refresh: true")
    assert "vuln_online_refresh: true" in text
    console.config_path.write_text(text)
    from backend.app.config import reset_config_manager

    reset_config_manager()
    cm = get_config_manager(console.config_path)
    assert cm.config.central.vuln_update_mode == "auto"
    cm.update_section("central", {"vuln_check_hours": 24})
    assert "vuln_online_refresh" not in cm.config_path.read_text()


# ------------------------------------------------------------------------------------------------ downloads
def test_background_download_progress_result_and_skip(console, server, tmp_path):
    data = _feed_zip(tmp_path / "u.zip", UBU).read_bytes()
    _Files.files["/Ubuntu/all.zip"] = (data, time.time() - 3600)
    url = server + "/Ubuntu/all.zip"
    _urls(console, url)
    j = vulnscan.start_download("chief")
    assert j["state"] == "running" and j["total_files"] == 1
    j = _wait()
    assert j["state"] == "done" and j["results"][0]["ok"] and j["results"][0]["records"] == 1, j
    assert j["bytes"] == len(data) and j["finished_at"]
    on = vulnscan.online_view()
    u = on["urls"][0]
    assert u["name"] == "Ubuntu" and u["downloaded_at"] and u["size"] == len(data) and u["records"] == 1
    assert u["available"] is False and u["remote"]["size"] == len(data) and on["disk"]["free"] > 0
    db = get_session_factory()()
    try:
        row = db.query(CentralVulnFeed).one()
        assert row.source == "online" and row.url == url
    finally:
        db.close()
    assert not list(vulnscan.feed_dir().glob(".download-*"))
    # unchanged on the server: not downloaded again, unless forced
    assert _wait() and vulnscan.start_download("chief")
    j = _wait()
    assert j["state"] == "done" and j["results"][0].get("unchanged"), j
    vulnscan.start_download("chief", [url], force=True)
    j = _wait()
    assert j["results"][0]["ok"] and not j["results"][0].get("unchanged")
    # one download at a time; an address that is not configured is ignored
    with vulnscan._job_lock:
        vulnscan._job["state"] = "running"
    with pytest.raises(vulnscan.FeedError):
        vulnscan.start_download("chief")
    with vulnscan._job_lock:
        vulnscan._job["state"] = "done"
    with pytest.raises(vulnscan.FeedError):
        vulnscan.start_download("chief", ["https://elsewhere.invalid/x.zip"])


def test_errors_are_readable_and_kept_per_source(console, server, tmp_path):
    _urls(console, server + "/missing/all.zip", "http://127.0.0.1:9/Debian/all.zip")
    vulnscan.start_download("chief")
    j = _wait(60)
    assert j["state"] == "failed"
    r404, rnet = j["results"]
    assert not r404["ok"] and "404" in r404["error"]
    assert not rnet["ok"] and "cannot reach" in rnet["error"]
    st = {u["name"]: u for u in vulnscan.online_view()["urls"]}
    assert "404" in st["missing"]["last_error"] and st["Debian"]["last_error"]


def test_disk_space_is_checked_before_downloading(console, server, tmp_path, monkeypatch):
    _Files.files["/Ubuntu/all.zip"] = (_feed_zip(tmp_path / "u.zip", UBU).read_bytes(), time.time())
    _urls(console, server + "/Ubuntu/all.zip")
    monkeypatch.setattr(vulnscan, "disk_free", lambda: {"free": 10 * 1024 * 1024, "total": 10 ** 10})
    vulnscan.start_download("chief")
    j = _wait()
    assert j["state"] == "failed" and "disk space" in j["results"][0]["error"]
    assert not list(vulnscan.feed_dir().glob(".download-*"))


def test_cancel_stops_and_removes_the_partial_file(console, server):
    big = os.urandom(6 * 1024 * 1024)
    _Files.files["/Ubuntu/all.zip"] = (big, time.time())
    _Files.slow.add("/Ubuntu/all.zip")
    _urls(console, server + "/Ubuntu/all.zip")
    vulnscan.start_download("chief")
    for _ in range(100):
        if vulnscan.job_view().get("stage") == "downloading" and vulnscan.job_view().get("bytes", 0) > 0:
            break
        time.sleep(0.05)
    assert vulnscan.cancel_download()
    j = _wait()
    assert j["state"] == "cancelled"
    assert not list(vulnscan.feed_dir().glob(".download-*"))
    assert not vulnscan.cancel_download()


# ------------------------------------------------------------------------------------------------ modes
def test_notify_mode_checks_without_downloading_and_alerts(console, server, tmp_path):
    data = _feed_zip(tmp_path / "u.zip", UBU).read_bytes()
    url = server + "/Ubuntu/all.zip"
    _Files.files["/Ubuntu/all.zip"] = (data, time.time() - 3 * 86400)
    _urls(console, url)
    console.update_section("central", {"vuln_update_mode": "notify"})
    db = get_session_factory()()
    try:
        on = vulnscan.check_online(db)  # nothing loaded yet: an update
        assert on["urls"][0]["available"] is True and on["last_check_at"]
        assert len(_alerts("vuln_feed_update")) == 1
        assert db.query(CentralVulnFeed).count() == 0  # no download in notify mode
        vulnscan.start_download("chief")
        assert _wait()["state"] == "done"
        assert not _alerts("vuln_feed_update")  # a successful download closes it
        on = vulnscan.check_online(db)
        assert on["urls"][0]["available"] is False
        # a file rebuilt an hour later is not an update; one three days newer is
        _Files.files["/Ubuntu/all.zip"] = (data + b"\0", time.time() - 3 * 86400 + 3600)
        assert vulnscan.check_online(db)["urls"][0]["available"] is False
        _Files.files["/Ubuntu/all.zip"] = (data + b"\0\0", time.time())
        on = vulnscan.check_online(db)
        assert on["urls"][0]["available"] is True and _alerts("vuln_feed_update")
        # leaving notify mode closes the alert at the next minute timer
        console.update_section("central", {"vuln_update_mode": "off"})
        vulnscan.tick(db)
        assert not _alerts("vuln_feed_update")
    finally:
        db.close()


def test_is_update_ignores_small_rebuilds(console):
    db = get_session_factory()()
    try:
        url = "https://example.invalid/Ubuntu/all.zip"
        assert vulnscan.is_update(db, url, {"last_modified": formatdate(time.time(), usegmt=True)}, {})  # nothing loaded
        row = CentralVulnFeed(name="all.zip", path="/nonexistent", sha256="x" * 64, size=1, records=1,
                              families_json='{"ubuntu": 1}', newest_modified="", source="upload", url="",
                              imported_at=vulnscan._now(), imported_by="chief")
        db.add(row)
        db.commit()
        soon = {"last_modified": formatdate(time.time() + 3600, usegmt=True), "size": 5}
        later = {"last_modified": formatdate(time.time() + 2 * 86400, usegmt=True), "size": 5}
        assert not vulnscan.is_update(db, url, soon, {})   # an upload just now counts as fresh
        assert vulnscan.is_update(db, url, later, {})
        same = {"etag": "abc", "last_modified": later["last_modified"]}
        assert not vulnscan.is_update(db, url, same, {"downloaded_at": "x", "etag": "abc"})
    finally:
        db.close()


def test_auto_mode_starts_once_and_remembers_the_check(console, server, tmp_path):
    _Files.files["/Ubuntu/all.zip"] = (_feed_zip(tmp_path / "u.zip", UBU).read_bytes(), time.time())
    _urls(console, server + "/Ubuntu/all.zip")
    console.update_section("central", {"vuln_update_mode": "auto"})
    db = get_session_factory()()
    try:
        vulnscan.tick(db)
        j = vulnscan.job_view()
        assert j["state"] == "running" and j["reason"] == "auto"
        assert _wait()["state"] == "done"
        last = vulnscan.load_online()["last_check_at"]
        vulnscan.tick(db)  # not due again for vuln_check_hours
        assert vulnscan.job_view()["finished_at"] and vulnscan.load_online()["last_check_at"] == last
        assert vulnscan.online_view()["next_check_at"] > last
    finally:
        db.close()


def test_off_mode_does_nothing_on_the_timer(console, server):
    _urls(console, server + "/Ubuntu/all.zip")
    db = get_session_factory()()
    try:
        vulnscan.tick(db)
        assert vulnscan.job_view()["state"] == "idle" and not vulnscan.load_online().get("last_check_at")
        assert vulnscan.online_view()["next_check_at"] == ""
    finally:
        db.close()


# ------------------------------------------------------------------------------------------------ console disk
def test_console_disk_alert_levels(console, monkeypatch):
    import collections
    import shutil

    du = collections.namedtuple("du", "total used free")
    db = get_session_factory()()
    try:
        monkeypatch.setattr(shutil, "disk_usage", lambda p: du(100 * 1024 ** 3, 99 * 1024 ** 3, 300 * 1024 ** 2))
        d = monitor.check_console_disk(db)
        monitor.commit(db)
        assert d["level"] == "critical"
        a = _alerts("console_disk")
        assert len(a) == 1 and a[0].severity == "critical"
        monkeypatch.setattr(shutil, "disk_usage", lambda p: du(100 * 1024 ** 3, 95 * 1024 ** 3, 5 * 1024 ** 3))
        assert monitor.check_console_disk(db)["level"] == "warning"
        monitor.commit(db)
        assert _alerts("console_disk")[0].severity == "warning"
        monkeypatch.setattr(shutil, "disk_usage", lambda p: du(100 * 1024 ** 3, 50 * 1024 ** 3, 50 * 1024 ** 3))
        assert monitor.check_console_disk(db)["level"] == "ok"
        monitor.commit(db)
        assert not _alerts("console_disk")
    finally:
        db.close()


# ------------------------------------------------------------------------------------------------ CLI
def test_vuln_import_cli(console, tmp_path, capsys):
    from backend.app import manage

    f = _feed_zip(tmp_path / "all.zip", UBU)
    assert manage._vuln_import(console, [str(f)]) == 1  # a kiosk: refused
    console.update_section("deployment", {"role": "central"})
    assert manage._vuln_import(console, []) == 2
    assert manage._vuln_import(console, [str(tmp_path / "nope.zip")]) == 1
    assert manage._vuln_import(console, [str(f)]) == 0
    assert f.is_file()  # the original stays
    assert "1 records (ubuntu)" in capsys.readouterr().out
    db = get_session_factory()()
    try:
        assert db.query(CentralVulnFeed).one().imported_by.startswith("root")
    finally:
        db.close()


# ------------------------------------------------------------------------------------------------ upload API (real console)
def test_raw_upload_with_name_header_and_multipart(tmp_path, tmp_path_factory):
    from tests.central_support import Central, free_port

    central = Central(tmp_path_factory.mktemp("central284"), free_port())
    try:
        feed = _feed_zip(tmp_path / "Ubuntu-all.zip", UBU).read_bytes()
        r = central.admin.post("/api/central/security/feeds", content=feed,
                        headers={**central.csrf, "Content-Type": "application/octet-stream", "X-File-Name": "Ubuntu%20all.zip"})
        assert r.status_code == 200, r.text
        assert r.json()["records"] == 1 and r.json()["name"] == "Ubuntu all.zip"
        r = central.admin.post("/api/central/security/feeds", content=b"",
                        headers={**central.csrf, "Content-Type": "application/octet-stream"})
        assert r.status_code == 400
        up = central.ok("POST", "/api/central/security/feeds", files={"file": ("all.zip", feed, "application/zip")})
        assert up["records"] == 1
        sec = central.ok("GET", "/api/central/security")
        assert sec["online"]["mode"] == "off" and sec["settings"]["vuln_update_mode"] == "off"
        assert "vuln_online_refresh" not in sec["settings"]
        # the old setting name still works through the API
        s = central.ok("PUT", "/api/central/security/settings", json={"vuln_online_refresh": True})
        assert s["vuln_update_mode"] == "auto"
        s = central.ok("PUT", "/api/central/security/settings", json={"vuln_update_mode": "notify"})
        assert s["vuln_update_mode"] == "notify"
        assert central.api("PUT", "/api/central/security/settings", json={"vuln_update_mode": "x"}).status_code == 422
        st = central.ok("GET", "/api/central/security/refresh")
        assert st["job"]["state"] == "idle" and "disk" in st
        assert central.api("POST", "/api/central/security/refresh/cancel").status_code == 409
        assert "console_disk" in central.ok("GET", "/api/central/overview")
    finally:
        central.stop()


# ------------------------------------------------------------------------------------------------ nginx, UI, guide, docs
def test_nginx_takes_large_feed_uploads():
    conf = (ROOT / "system/nginx/kiosk-mav.conf").read_text()
    m = re.search(r"location ~ \^\(([^$]+)\)\$ \{([^}]+)\}", conf)
    assert m and "/api/central/security/feeds" in m.group(1)
    assert "client_max_body_size 3g" in m.group(2) and "proxy_request_buffering off" in m.group(2)
    assert re.match(f"^({m.group(1)})$", "/api/central/security/feeds")
    assert not re.match(f"^({m.group(1)})$", "/api/central/security/feeds/3")


def test_ui_guide_and_docs():
    app = (ROOT / "frontend/app.js").read_text(encoding="utf-8")
    assert "data-umode" in app and "#sec-online" not in app and "vuln_online_refresh" not in app
    assert "application/octet-stream" in app and "upload.onprogress" in app and "/api/central/security/refresh/cancel" in app
    assert "console_disk" in app and "vuln_feed_update" in app
    guide = (ROOT / "backend/app/admin_guide.js").read_text(encoding="utf-8")
    assert 'id: "central-vuln-online"' in guide and "[[central-vuln-online]]" in guide
    for text in ("فقط بررسی کن و خبر بده", "Check and notify only", "vuln-import", "HTTP 413", "فضای دیسک کنسول کافی نیست"):
        assert text in guide, text
    assert "vuln-import)" in (ROOT / "system/bin/kiosk-mav-ctl").read_text()
    for doc in ("docs/CENTRAL.md", "docs/CONFIG.md", "docs/UPGRADE.md", "CHANGELOG.md"):
        t = (ROOT / doc).read_text(encoding="utf-8")
        assert "vuln_update_mode" in t or "2.8.4" in t, doc
    assert "## 2.8.4" in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
