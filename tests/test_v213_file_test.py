"""2.13: the administrator's File test. The file runs through the transfer's own checks in a dry run: nothing is
transferred, quarantined, recorded as a transfer or requested for approval; the file is deleted afterwards and the
only record is one audit line with the name and the verdict."""

from __future__ import annotations

import io
import json
import time
import zipfile
from pathlib import Path
from urllib.parse import quote

from fastapi.testclient import TestClient

from backend.app import filetest
from backend.app.db import ApprovedSoftware, AuditLog, QuarantineRecord, TransferSession, get_session_factory
from backend.app.scanners.base import EICAR_TEST_STRING
from tests.test_kiosk_mav import _generate_valid_jpeg_bytes, _login
from tests.test_v28_live_review import _engine

ROOT = Path(__file__).resolve().parents[1]
ELF = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8 + b"\x02\x00\x3e\x00" + b"\x00" * 200


def _role(client: TestClient, admin: dict, exts: list[str], name: str = "finance", **extra) -> None:
    r = client.post("/api/admin/roles", headers=admin, json={
        "name": name, "display_name": "کارشناس مالی", "is_admin": False, "allowed_extensions": exts, **extra})
    assert r.status_code == 200, r.text


def _test(client: TestClient, admin: dict, name: str, data: bytes, role: str, dest: int) -> dict:
    r = client.post(f"/api/admin/file-test?role={role}&destination_id={dest}", content=data,
                    headers={**admin, "Content-Type": "application/octet-stream", "X-File-Name": quote(name)})
    assert r.status_code == 200, r.text
    jid = r.json()["id"]
    for _ in range(400):
        snap = client.get(f"/api/admin/file-test/{jid}", headers=admin).json()
        if snap["phase"] in ("done", "failed", "cancelled"):
            assert snap["phase"] == "done", snap
            return snap
        time.sleep(0.05)
    raise AssertionError("file test did not finish")


def _setup(env_ctx) -> tuple[TestClient, dict, int]:
    client: TestClient = env_ctx["client"]
    admin = _login(client, "admin", "AdminPass123!")
    _engine(client, admin, env_ctx["mock_av"])
    return client, admin, env_ctx["dest_id"]


def test_pass_disguised_virus_and_nothing_is_kept(env_ctx):
    client, admin, dest = _setup(env_ctx)
    _role(client, admin, ["jpg", "txt"])

    ok = _test(client, admin, "عکس.jpg", _generate_valid_jpeg_bytes(), "finance", dest)
    res = ok["result"]
    assert res["verdict"] == "pass" and res["effect"] == "none"
    assert res["files"][0]["outcome"] == "pass" and res["files"][0]["rule"]["code"] == "role_format"
    assert res["files"][0]["engines"][0]["verdict"] == "clean"
    assert ok["engines"][0]["state"] == "done" and ok["engines"][0]["verdict"] == "clean"
    assert res["real"]["id"] == "jpeg" and res["role"]["allows_ext"] is True
    assert len(res["sha256"]) == 64

    fake = _test(client, admin, "photo.jpg", ELF, "finance", dest)["result"]
    assert fake["verdict"] == "disguised"
    f = fake["files"][0]
    assert f["rule"] == {"code": "spoof_action", "value": "strict_abort_rollback"}
    assert fake["effect"] == "stops"
    # decided before the antivirus (a transfer never scans it); the test still shows every engine's answer
    assert f["scanned"] and f["in_transfer"] is False

    bad = _test(client, admin, "note.txt", EICAR_TEST_STRING.encode(), "finance", dest)["result"]
    assert bad["verdict"] == "infected"
    assert bad["files"][0]["engines"][0]["verdict"] == "infected"
    assert bad["files"][0]["rule"]["code"] == "malware_action"

    # dry run: no transfer, no quarantine, no approval request, no file left, one audit line per test
    db = get_session_factory()()
    try:
        assert db.query(TransferSession).count() == 0
        assert db.query(QuarantineRecord).count() == 0
        assert db.query(ApprovedSoftware).count() == 0
        lines = db.query(AuditLog).filter(AuditLog.action == "admin.file_test").all()
        assert len(lines) == 3
        details = [json.loads(x.details_json) if isinstance(x.details_json, str) else x.details_json for x in lines]
        assert {d["verdict"] for d in details} == {"pass", "disguised", "infected"}
        assert all("sha256" not in d for d in details)
        assert not db.query(AuditLog).filter(AuditLog.action.like("security.%")).count()
    finally:
        db.close()
    root = filetest.work_root()
    assert not root.exists() or not any(root.iterdir())


def test_disallowed_format_damaged_and_policy_effects(env_ctx):
    client, admin, dest = _setup(env_ctx)
    _role(client, admin, ["jpg"])
    no = _test(client, admin, "report.pdf", b"%PDF-1.7\n%\xe2\xe3\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n", "finance", dest)
    f = no["result"]["files"][0]
    assert no["result"]["verdict"] == "not_transferred" and f["rule"]["code"] == "format"
    assert no["result"]["role"]["allows_ext"] is False
    assert no["result"]["real"]["group"] == "pdf"  # the real content is shown even when the name decides

    broken = _test(client, admin, "cut.jpg", b"\xff\xd8\xff\xe0" + b"\x00" * 10, "finance", dest)["result"]
    assert broken["verdict"] == "not_transferred" and broken["files"][0]["verdict"] in ("damaged", "other")

    # "quarantine only that file": a disguised file no longer stops the transfer
    env_ctx["cm"].update_section("policy", {"spoof_action": "per_file_quarantine"})
    fake = _test(client, admin, "x.jpg", ELF, "finance", dest)["result"]
    assert fake["verdict"] == "disguised" and fake["effect"] == "continues"


def test_archive_is_opened_as_the_role_says(env_ctx):
    client, admin, dest = _setup(env_ctx)
    _role(client, admin, ["jpg"])
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.jpg", _generate_valid_jpeg_bytes())
        z.writestr("b.jpg", ELF)
        z.writestr("c.txt", "hello")
    res = _test(client, admin, "photos.zip", buf.getvalue(), "finance", dest)["result"]
    assert res["archive"]["opened"] is True and res["archive"]["files"] == 3
    by = {Path(f["path"]).name: f["outcome"] for f in res["files"]}
    assert by == {"a.jpg": "pass", "b.jpg": "disguised", "c.txt": "not_transferred"}
    assert res["verdict"] == "disguised"
    assert res["counts"]["pass"] == 1
    root = filetest.work_root()
    assert not root.exists() or not any(root.iterdir())
    from backend.app.usb import archives

    assert not [p for p in archives.sandbox_root().iterdir() if not p.name.startswith(".")] \
        if archives.sandbox_root().exists() else True


def test_start_problems_and_destination_rules(env_ctx):
    client, admin, dest = _setup(env_ctx)
    _role(client, admin, ["jpg"], allowed_destination_ids=[dest + 99])
    res = _test(client, admin, "a.jpg", _generate_valid_jpeg_bytes(), "finance", dest)["result"]
    assert res["verdict"] == "start"
    assert res["start_problems"][0]["code"] == "dest_role"
    assert res["files"][0]["outcome"] == "pass"  # the file itself is fine


def test_only_admins_one_at_a_time_size_limit(env_ctx, monkeypatch):
    client, admin, dest = _setup(env_ctx)
    _role(client, admin, ["jpg"])
    oper = _login(client, "operator", "OperPass123!")
    hdr = {"Content-Type": "application/octet-stream", "X-File-Name": "a.jpg"}
    url = f"/api/admin/file-test?role=finance&destination_id={dest}"
    assert client.post(url, content=b"x", headers={**oper, **hdr}).status_code == 403
    assert client.get("/api/admin/file-test/options", headers=oper).status_code == 403

    opts = client.get("/api/admin/file-test/options", headers=admin).json()
    assert opts["max_mb"] == filetest.MAX_MB and opts["busy_by"] == ""
    assert "finance" in {r["name"] for r in opts["roles"]} and dest in {d["id"] for d in opts["destinations"]}

    held = filetest.reserve("someone", "finance", dest, "x.jpg")
    try:
        r = client.post(url, content=b"x", headers={**admin, **hdr})
        assert r.status_code == 409 and r.json()["detail"]["by"] == "someone"
        assert client.get("/api/admin/file-test/options", headers=admin).json()["busy_by"] == "someone"
    finally:
        filetest.release(held)

    monkeypatch.setattr(filetest, "MAX_MB", 0)
    assert client.post(url, content=b"xx", headers={**admin, **hdr}).status_code == 413
    monkeypatch.setattr(filetest, "MAX_MB", 500)
    assert client.post(url, content=b"", headers={**admin, **hdr}).status_code == 400
    assert client.post(f"/api/admin/file-test?role=nope&destination_id={dest}", content=b"x",
                       headers={**admin, **hdr}).status_code == 400
    # the slot is free again after every refused upload
    assert client.get("/api/admin/file-test/options", headers=admin).json()["busy_by"] == ""
    root = filetest.work_root()
    assert not root.exists() or not any(root.iterdir())


def test_kiosk_only_and_leftovers_removed(env_ctx):
    client, admin, _dest = _setup(env_ctx)
    d = filetest.work_root() / "stale"
    d.mkdir(parents=True)
    (d / "f").write_bytes(b"x")
    assert filetest.cleanup_leftovers() == 1 and not d.exists()
    env_ctx["cm"].update_section("deployment", {"role": "mav"})
    assert client.get("/api/admin/file-test/options", headers=admin).status_code == 404


def test_page_guide_and_search_are_wired():
    app = (ROOT / "frontend/app.js").read_text(encoding="utf-8")
    guide = (ROOT / "backend/app/admin_guide.js").read_text(encoding="utf-8")
    assert '["filetest", "flask"' in app and "PAGES.filetest" in app
    assert 'id: "file-test"' in guide and '"admin:filetest"' in guide
    assert "admin-filetest" in guide
    for lang in ("fa", "en"):
        for img in ("admin-filetest", "admin-filetest-result", "admin-filetest-many"):
            assert (ROOT / f"backend/app/guide_img/{img}-{lang}.webp").is_file()
    # 2.16: several files in one test, said on the page and in the guide
    assert 'id="ft-file" multiple' in app and "function ftResultMany" in app and "max_files" in app
    assert '{ img: "admin-filetest-many"' in guide and "۱۰۰ فایل" in guide and "100 files" in guide


def test_nginx_lets_the_file_test_upload_through():
    conf = (ROOT / "system/nginx/kiosk-mav.conf").read_text(encoding="utf-8")
    block = conf.split("location = /api/admin/file-test {", 1)[1].split("}", 1)[0]
    assert "client_max_body_size 510m" in block and "proxy_request_buffering off" in block
    assert filetest.MAX_MB <= 500


# ---------------------------------------------------------------------------------------------- 2.16: several files
def _send_many(client: TestClient, admin: dict, files: list[tuple[str, bytes]], role: str, dest: int) -> dict:
    """Sends the files as the page does: the first takes the slot, the next name the test, the last starts it."""
    jid = ""
    total = sum(len(d) for _, d in files)
    for i, (name, data) in enumerate(files):
        q = f"role={role}&destination_id={dest}&last={int(i == len(files) - 1)}"
        q += f"&test_id={jid}" if jid else f"&count={len(files)}&total={total}"
        r = client.post(f"/api/admin/file-test?{q}", content=data,
                        headers={**admin, "Content-Type": "application/octet-stream", "X-File-Name": quote(name)})
        assert r.status_code == 200, r.text
        jid = r.json()["id"]
        assert r.json()["count"] == i + 1
    for _ in range(400):
        snap = client.get(f"/api/admin/file-test/{jid}", headers=admin).json()
        if snap["phase"] in ("done", "failed", "cancelled"):
            assert snap["phase"] == "done", snap
            return snap
        time.sleep(0.05)
    raise AssertionError("file test did not finish")


def test_several_files_in_one_test_each_with_its_own_answer(env_ctx):
    client, admin, dest = _setup(env_ctx)
    _role(client, admin, ["jpg", "txt"])
    jpg = _generate_valid_jpeg_bytes()
    snap = _send_many(client, admin, [("a.jpg", jpg), ("photo.jpg", ELF), ("note.txt", EICAR_TEST_STRING.encode()),
                                      ("a.jpg", jpg)], "finance", dest)
    res = snap["result"]
    assert res["count"] == 4 and snap["count"] == 4
    by = {u["name"]: u for u in res["uploads"]}
    assert set(by) == {"a.jpg", "photo.jpg", "note.txt", "a (2).jpg"}   # same name twice: both kept
    assert by["a.jpg"]["verdict"] == "pass" and by["a (2).jpg"]["verdict"] == "pass"
    assert by["photo.jpg"]["verdict"] == "disguised" and by["photo.jpg"]["match"] is False
    assert by["note.txt"]["verdict"] == "infected"
    assert by["note.txt"]["engines"][0]["verdict"] == "infected" and by["a.jpg"]["engines"][0]["verdict"] == "clean"
    assert all(len(u["sha256"]) == 64 and u["paths"] == [u["name"]] for u in res["uploads"])
    # one transfer: the worst file decides what happens to all of them
    assert res["verdict"] == "infected" and res["effect"] == "stops"
    assert res["counts"]["pass"] == 2 and res["total_size"] == 2 * len(jpg) + len(ELF) + len(EICAR_TEST_STRING)
    db = get_session_factory()()
    try:
        lines = db.query(AuditLog).filter(AuditLog.action == "admin.file_test").all()
        assert len(lines) == 1   # one line for the whole test
        d = json.loads(lines[0].details_json) if isinstance(lines[0].details_json, str) else lines[0].details_json
        assert d["count"] == 4 and "note.txt" in d["files"] and "sha256" not in d
        assert db.query(TransferSession).count() == 0 and db.query(QuarantineRecord).count() == 0
    finally:
        db.close()
    root = filetest.work_root()
    assert not root.exists() or not any(root.iterdir())


def test_several_files_meet_the_roles_transfer_limits_and_archives_stay_apart(env_ctx):
    client, admin, dest = _setup(env_ctx)
    _role(client, admin, ["jpg"], max_files_per_session=2)
    jpg = _generate_valid_jpeg_bytes()
    res = _send_many(client, admin, [("1.jpg", jpg), ("2.jpg", jpg), ("3.jpg", jpg)], "finance", dest)["result"]
    assert res["verdict"] == "start" and res["start_problems"][0]["code"] == "quota"
    assert all(u["verdict"] == "pass" for u in res["uploads"])   # each file is fine on its own

    _role(client, admin, ["jpg"], name="photos")
    zips = []
    for inner in (jpg, ELF):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("x.jpg", inner)
        zips.append(buf.getvalue())
    res = _send_many(client, admin, [("a.zip", zips[0]), ("a.ZIP", zips[1])], "photos", dest)["result"]
    by = {u["name"]: u for u in res["uploads"]}
    assert set(by) == {"a.zip", "a (2).ZIP"}
    assert by["a.zip"]["archive"]["opened"] and by["a.zip"]["verdict"] == "pass"
    assert by["a (2).ZIP"]["verdict"] == "disguised"
    paths = [p for u in res["uploads"] for p in u["paths"]]
    assert len(paths) == len(set(paths)) == 2


def test_several_files_limits_cancel_and_a_dropped_upload_frees_the_slot(env_ctx, monkeypatch):
    client, admin, dest = _setup(env_ctx)
    _role(client, admin, ["jpg"])
    hdr = {**admin, "Content-Type": "application/octet-stream", "X-File-Name": "a.jpg"}
    url = f"/api/admin/file-test?role=finance&destination_id={dest}"
    free = lambda: client.get("/api/admin/file-test/options", headers=admin).json()["busy_by"] == ""  # noqa: E731

    r = client.post(f"{url}&count={filetest.MAX_UPLOADS + 1}&last=0", content=b"x", headers=hdr)
    assert r.status_code == 400 and r.json()["detail"]["code"] == "TOO_MANY"
    r = client.post(f"{url}&total={filetest.MAX_MB * 1048576 + 1}&last=0", content=b"x", headers=hdr)
    assert r.status_code == 413 and free()

    # the files together may not pass MAX_MB: the whole test ends and the slot is free
    monkeypatch.setattr(filetest, "MAX_MB", 1)
    jid = client.post(f"{url}&last=0", content=b"x" * 700_000, headers=hdr).json()["id"]
    r = client.post(f"{url}&test_id={jid}&last=1", content=b"y" * 700_000, headers=hdr)
    assert r.status_code == 413 and free()
    monkeypatch.setattr(filetest, "MAX_MB", 500)

    # another administrator cannot add to a test that is not theirs
    jid = client.post(f"{url}&last=0", content=b"x", headers=hdr).json()["id"]
    other = filetest.get_job(jid)
    other.username = "someone-else"
    assert client.post(f"{url}&test_id={jid}", content=b"x", headers=hdr).status_code == 404
    other.username = "admin"
    # stopped between two files: nothing is kept and the slot is free
    assert client.post(f"/api/admin/file-test/{jid}/cancel", headers=admin).status_code == 200
    assert client.get(f"/api/admin/file-test/{jid}", headers=admin).json()["phase"] == "cancelled" and free()
    assert client.post(f"{url}&test_id={jid}", content=b"x", headers=hdr).status_code == 404

    # a page that went away half way: the next test takes the slot after IDLE_SECONDS
    client.post(f"{url}&last=0", content=b"x", headers=hdr)
    assert not free()
    monkeypatch.setattr(filetest, "IDLE_SECONDS", 0)
    assert client.post(f"{url}&last=0", content=b"x", headers=hdr).status_code == 200
    monkeypatch.setattr(filetest, "IDLE_SECONDS", 120)
    for j in list(filetest._running):
        filetest.release(j, "cancelled")
    root = filetest.work_root()
    assert not root.exists() or not any(root.iterdir())
