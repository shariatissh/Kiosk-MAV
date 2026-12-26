"""2.17 review items 15-27: file test clean-up, photo rebuilding, long names, cancelling, times, drives, space."""

from __future__ import annotations

import threading
import time
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from PIL import Image

from backend.app import cdr
from backend.app.db import (
    AuditLog,
    AuthSession,
    QuarantineRecord,
    RoleProfile,
    SoftwareRequest,
    TransferFile,
    TransferSession,
    get_session_factory,
)
from backend.app.pipeline import engine
from backend.app.pipeline.engine import run_transfer_pipeline
from backend.app.pipeline.worker import janitor
from backend.app.storage.base import render_destination_subpath
from tests.test_kiosk_mav import _generate_valid_jpeg_bytes, _login
from tests.test_v28_live_review import _engine

JPG = _generate_valid_jpeg_bytes()


def _session(ctx, name, **kw):
    with get_session_factory()() as db:
        db.add(TransferSession(id=name, username="operator", auth_provider="local", project_name=name,
                               destination_id=ctx["dest_id"], status="pending", **kw))
        db.commit()


def _tx(ctx, name, **kw):
    _session(ctx, name)
    run_transfer_pipeline(session_id=name, username="operator", auth_provider="local", device_id="mock_usb0",
                          destination_id=ctx["dest_id"], project_name=name, **kw)
    with get_session_factory()() as db:
        row = db.get(TransferSession, name)
        files = {f.relative_path: (f.status, f.reason) for f in db.query(TransferFile).filter(
            TransferFile.session_id == name)}
        db.expunge(row)
        return row, files


@pytest.fixture
def ctx(env_ctx):
    client = env_ctx["client"]
    env_ctx["admin"] = _login(client, "admin", "AdminPass123!")
    _engine(client, env_ctx["admin"], env_ctx["mock_av"])
    return env_ctx


def _tree(ctx, suffixes=(".json", ".sig")):
    root = ctx["staging_dir"]
    return sorted(p.name for p in root.rglob("*") if p.is_file() and p.suffix not in suffixes)


# ------------------------------------------------------------------------------------- 15, 16-18: file test, photos
def test_janitor_leaves_a_running_file_test_alone(ctx):
    from backend.app import filetest

    d = filetest.work_root() / "job1"
    d.mkdir(parents=True)
    orphan = Path(ctx["cm"].config.paths.scratch_dir) / "TX-old"
    orphan.mkdir(parents=True)
    janitor.run_once()
    assert d.exists() and not orphan.exists()


def _pages(n=3):
    return [Image.effect_noise((40, 30 + i), 60 + i).convert("RGB") for i in range(n)]


@pytest.mark.parametrize("ext,kw", [("tiff", {}), ("tif", {"compression": "tiff_deflate"}),
                                    ("webp", {"duration": [100, 250, 400], "lossless": True}),
                                    ("gif", {"duration": [100, 250, 400], "loop": 0}),
                                    ("png", {"duration": [100, 250, 400]})])
def test_every_page_and_frame_survives_rebuilding(tmp_path, ext, kw):
    pages = _pages()
    if ext in ("gif", "webp", "png"):
        pages = [p.resize((40, 30)) for p in pages]
    src, dst = tmp_path / f"a.{ext}", tmp_path / f"b.{ext}"
    pages[0].save(src, save_all=True, append_images=pages[1:], **kw)
    _sha, info = cdr.reconstruct(src, dst)
    assert info["frames"] == 3
    with Image.open(src) as a, Image.open(dst) as b:
        assert b.n_frames == 3
        for i in range(3):
            a.seek(i)
            b.seek(i)
            assert a.size == b.size and a.convert("RGB").tobytes() == b.convert("RGB").tobytes()
            if ext != "tif" and ext != "tiff":
                a.load()
                b.load()
                assert a.info["duration"] == b.info["duration"]


def test_rebuild_drops_payload_and_keeps_camera_data(tmp_path):
    src, dst = tmp_path / "a.jpg", tmp_path / "b.jpg"
    ex = Image.Exif()
    ex[0x0110] = "Camera X"
    ex.get_ifd(0x8769)[0x927C] = b"VENDOR-BLOB"
    Image.new("RGB", (30, 20), "red").save(src, exif=ex.tobytes())
    src.write_bytes(src.read_bytes() + b"MZ payload")
    cdr.reconstruct(src, dst)
    data = dst.read_bytes()
    assert b"payload" not in data and b"VENDOR-BLOB" not in data
    with Image.open(dst) as im:
        assert im.getexif()[0x0110] == "Camera X"


def test_misnamed_photo_and_broken_photo_do_not_fail_the_transfer(ctx):
    ctx["cm"].update_section("policy", {"cdr_images": True})
    usb = ctx["mock_usb"]
    Image.new("RGB", (20, 20), "red").save(usb / "x.png")
    (usb / "x.png").rename(usb / "a.jpg")
    (usb / "b.jpg").write_bytes(JPG)
    row, files = _tx(ctx, "TX-CDR")
    assert row.status == "completed" and files["a.jpg"][0] == "clean"

    def broken(src, dst):
        raise cdr.CdrError("cut short")

    real = cdr.reconstruct
    calls = []
    engine_cdr = lambda s, d: broken(s, d) if not calls.append(1) and len(calls) == 1 else real(s, d)  # noqa: E731
    cdr.reconstruct = engine_cdr
    try:
        row, files = _tx(ctx, "TX-CDR2")
    finally:
        cdr.reconstruct = real
    assert row.status == "completed" and row.clean_files == 1
    assert files["a.jpg"][0] == "blocked_policy" and "بازسازی" in files["a.jpg"][1]


# ------------------------------------------------------------------------------------------- 19-22: one transfer
def test_longest_file_name_goes_through(ctx):
    name = "ن" * 125 + ".jpg"  # 254 bytes, the file system's limit is 255
    (ctx["mock_usb"] / name).write_bytes(JPG)
    row, _files = _tx(ctx, "TX-LONG")
    assert row.status == "completed", row.status_message
    assert _tree(ctx) == [name]


def test_cancelling_a_queued_transfer_ends_it_at_once(ctx):
    from backend.app.pipeline.worker import get_worker_pool

    ctx["cm"].update_section("policy", {"max_concurrent_workers": 1})
    (ctx["mock_usb"] / "a.jpg").write_bytes(JPG)
    gate = threading.Event()
    get_worker_pool().submit(lambda: gate.wait(20))
    try:
        user = _login(ctx["client"], "operator", "OperPass123!")
        r = ctx["client"].post("/api/transfers/start", headers=user,
                               json={"device_id": "mock_usb0", "destination_id": ctx["dest_id"], "project_name": "q"})
        tx = r.json()["id"]
        ctx["client"].post(f"/api/transfers/{tx}/cancel", headers=user)
        got = ctx["client"].get(f"/api/transfers/{tx}", headers=user).json()
        assert (got.get("session") or got)["status"] == "aborted_user"
        r = ctx["client"].post("/api/transfers/start", headers=user,
                               json={"device_id": "mock_usb0", "destination_id": ctx["dest_id"], "project_name": "q"})
        assert r.status_code == 200  # nothing of the cancelled one is in the way
        ctx["client"].post(f"/api/transfers/{r.json()['id']}/cancel", headers=user)
    finally:
        gate.set()
    time.sleep(0.2)
    assert _tree(ctx) == []


def test_error_after_the_files_arrived_is_not_called_rolled_back(ctx, monkeypatch):
    (ctx["mock_usb"] / "a.jpg").write_bytes(JPG)
    real = engine.record_audit

    def audit(**kw):
        if kw["action"] == "transfer.completed":
            raise RuntimeError("log disk is full")
        return real(**kw)

    monkeypatch.setattr(engine, "record_audit", audit)
    row, _files = _tx(ctx, "TX-LATE")
    assert row.status == "completed" and "log disk is full" in row.status_message
    assert _tree(ctx) == ["a.jpg"] and Path(row.destination_path).is_dir()


def test_destination_folder_uses_local_time_and_iranian_dates():
    tehran = timezone(timedelta(hours=3, minutes=30))
    now = datetime(2026, 12, 26, 0, 30, tzinfo=tehran)  # 21:00 UTC of the day before
    got = render_destination_subpath("{date}/{jdate}/{jyear}-{jmonth}/{time}/{username}", "ali", "p", "T", now=now)
    assert got == "2026-12-26/1405-10-05/1405-10/003000/ali"


# ------------------------------------------------------------------------------------------- the review's names
def test_files_inside_archives_arrive_after_the_review(ctx):
    """The review names them "a-extracted/x.jpg"; until 2.16 the start answered fine and nothing was found."""
    with get_session_factory()() as db:
        db.query(RoleProfile).filter(RoleProfile.name == "user").update({"archive_action": "extract"})
        db.commit()
    with zipfile.ZipFile(ctx["mock_usb"] / "a.zip", "w") as z:
        z.writestr("in/x.jpg", JPG)
        z.writestr("in/y.jpg", JPG)
    (ctx["mock_usb"] / "Photo.jpg").write_bytes(JPG)
    (ctx["mock_usb"] / "photo.jpg").write_bytes(JPG)
    client, user = ctx["client"], _login(ctx["client"], "operator", "OperPass123!")
    rid = client.post("/api/usb/devices/mock_usb0/review", headers=user, json={"selected_paths": []}).json()["id"]
    for _ in range(100):
        job = client.get(f"/api/usb/reviews/{rid}", headers=user).json()
        if job["phase"] in ("done", "failed"):
            break
        time.sleep(0.05)
    names = [f["path"] for f in job["result"]["valid_files"]]
    assert "a-extracted/in/x.jpg" in names and "photo (2).jpg" in names
    r = client.post("/api/transfers/start", headers=user, json={
        "device_id": "mock_usb0", "destination_id": ctx["dest_id"], "project_name": "arch", "review_id": rid,
        "excluded": ["a-extracted/in/y.jpg"]})
    assert r.status_code == 200, r.text
    for _ in range(200):
        got = client.get(f"/api/transfers/{r.json()['id']}", headers=user).json()
        got = got.get("session") or got
        if got["status"] not in ("queued", "running", "pending"):
            break
        time.sleep(0.05)
    assert got["status"] == "completed", got
    assert _tree(ctx) == ["Photo.jpg", "photo (2).jpg", "x.jpg"]


def test_vanished_and_empty_files_are_reported_and_do_not_stop(ctx):
    usb = ctx["mock_usb"]
    (usb / "a.jpg").write_bytes(JPG)
    (usb / "empty.jpg").write_bytes(b"")
    row, files = _tx(ctx, "TX-GONE", selected_paths=["a.jpg", "empty.jpg", "was-here.jpg"])
    assert row.status == "completed" and row.clean_files == 1 and row.total_files == 3 == row.processed_files
    assert files["empty.jpg"][0] == files["was-here.jpg"][0] == "blocked_policy"
    assert "پیدا نشد" in files["was-here.jpg"][1] and "خالی" in files["empty.jpg"][1]


def test_full_destination_is_said_before_copying(ctx, monkeypatch):
    from backend.app.storage.local import LocalStorageDriver

    (ctx["mock_usb"] / "a.jpg").write_bytes(JPG)
    monkeypatch.setattr(LocalStorageDriver, "free_bytes", lambda self: 1000)
    monkeypatch.setattr(LocalStorageDriver, "upload_file", lambda *a, **k: pytest.fail("nothing may be copied"))
    row, _files = _tx(ctx, "TX-FULL")
    assert row.status == "failed" and "فضای خالی مقصد" in row.status_message
    assert not list(ctx["staging_dir"].iterdir())


# ----------------------------------------------------------------------------------------- 23, 24: drives
class _Drive:
    def __init__(self, id="sdz1", mounted=True, serial="S1"):
        self.id, self.device_path, self.is_mock, self.encryption = id, f"/dev/{id}", False, "bitlocker"
        self.mountpoint, self.serial, self.status = "/m" if mounted else "", serial, "ready"


@pytest.fixture
def helper(ctx, monkeypatch):
    from backend.app.usb import monitor

    calls: list[tuple[str, str]] = []
    state = {"drives": [_Drive()]}

    class R:
        ok, returncode, stdout, stderr = True, 0, "", ""

    def run(op, args, **kw):
        calls.append((op, args[0]))
        state["drives"] = [_Drive(d.id, mounted=False) if d.device_path == args[0] else d for d in state["drives"]]
        return R()

    monkeypatch.setattr(monitor, "run_privileged", run)
    monkeypatch.setattr(monitor, "list_usb_devices", lambda: list(state["drives"]))
    monkeypatch.setattr(monitor, "_unlocked", {"sdz1"})
    from backend.app.auth import local_screen

    monkeypatch.setattr(local_screen, "_users", {})
    ctx["calls"], ctx["drives"] = calls, state
    return ctx


def _sid(user):
    with get_session_factory()() as db:
        return db.query(AuthSession.id).filter(AuthSession.username == user).order_by(AuthSession.id.desc()).first()[0]


def test_sign_out_locks_the_drive(helper):
    from backend.app.auth.local_screen import note_use

    user = _login(helper["client"], "operator", "OperPass123!")
    helper["calls"].clear()
    note_use("sdz1", _sid("operator"))
    janitor.run_once()
    assert helper["calls"] == []  # still signed in
    helper["client"].post("/api/auth/logout", headers=user)
    assert helper["calls"] == [("usb.unmount", "/dev/sdz1")]
    with get_session_factory()() as db:
        assert db.query(AuditLog).filter(AuditLog.action == "usb.closed_on_leave").count() == 1


def test_drive_in_a_transfer_stays_open_after_sign_out(helper):
    from backend.app.auth.local_screen import note_use

    user = _login(helper["client"], "operator", "OperPass123!")
    helper["calls"].clear()
    note_use("sdz1", _sid("operator"))
    _session(helper, "TX-RUN", usb_device_id="sdz1")
    helper["client"].post("/api/auth/logout", headers=user)
    assert helper["calls"] == []


def test_drive_pulled_out_is_unmounted(helper):
    from backend.app.usb.monitor import unmount_usb

    helper["drives"]["drives"] = []
    helper["calls"].clear()
    unmount_usb("sdz1")
    assert helper["calls"] == [("usb.unmount", "/dev/sdz1")]


def test_drive_without_serial_cannot_become_an_org_drive(helper):
    helper["drives"]["drives"] = [_Drive(serial="NOSERIAL-sdz")]
    r = helper["client"].post("/api/admin/org-drives", headers=helper["admin"], json={"device_id": "sdz1", "label": "x"})
    assert r.status_code == 400 and "سریال" in r.text


# --------------------------------------------------------------------------------------- 25, 27: space, software
def test_quarantine_over_its_limit_loses_the_oldest_first(ctx, monkeypatch, tmp_path):
    from backend.app import quarantine

    paths = []
    with get_session_factory()() as db:
        for i in range(4):
            p = tmp_path / f"q{i}"
            p.write_bytes(b"x" * 100)
            paths.append(p)
            db.add(QuarantineRecord(session_id="s", username="u", original_path=f"{i}", quarantine_path=str(p),
                                    sha256=str(i) * 64, size_bytes=100, threat_type="malware", encrypted=True))
        db.commit()
        monkeypatch.setattr(quarantine, "limit_bytes", lambda root, gb: 250)
        assert quarantine.purge_over_limit(db, tmp_path, 0) == 2
        assert [p.exists() for p in paths] == [False, False, True, True]
        assert db.query(AuditLog).filter(AuditLog.action == "quarantine.purged_for_space").count() == 1


def test_no_room_for_held_software(tmp_path):
    from backend.app.software_gate import has_room, vault_dir

    vault_dir(tmp_path).mkdir()
    (vault_dir(tmp_path) / "a").write_bytes(b"x" * 1000)
    assert has_room(tmp_path, 1000, 1) and not has_room(tmp_path, 1024**3, 1)


def _request(db, code, **kw):
    now = datetime.now(timezone.utc)
    row = SoftwareRequest(code=code, session_id="s", sha256="a" * 64, file_name="a.exe", rel_path="a.exe", size_bytes=1,
                          username="operator", user_role="user", destination_id=1, vault_path="", wrapped_key="",
                          status="approved", created_at=now, **kw)
    db.add(row)
    db.commit()
    return row


def test_approved_software_resumes_after_a_restart_and_expires(ctx, monkeypatch, tmp_path):
    from backend.app import software_release

    started = []
    monkeypatch.setattr(software_release, "start_delivery", lambda i: started.append(i) or True)
    now = datetime.now(timezone.utc)
    with get_session_factory()() as db:
        a = _request(db, "R-1", decided_at=now)
        _request(db, "R-2", decided_at=now, error="destination is off")
        old = _request(db, "R-3", decided_at=now - timedelta(days=8), error="destination is off")
        assert software_release.resume(db) == ["R-1"] and started == [a.id]
        assert software_release.expire(db, now, tmp_path / "none") == 1
        db.refresh(old)
        assert old.status == "expired"


def test_smb_opens_a_dropped_connection_again(monkeypatch):
    from smbprotocol.exceptions import SMBConnectionClosed

    from backend.app.storage import smb

    monkeypatch.setattr(smb.time, "sleep", lambda s: None)
    drv = smb.SmbStorageDriver("s", {"host": "h", "share": "x"})
    n = []

    def flaky():
        n.append(1)
        if len(n) < 3:
            raise SMBConnectionClosed("gone")
        return "ok"

    assert drv._with_retry(flaky) == "ok"

    def differs():
        n.append(1)
        raise smb._ReadBackError("mismatch")

    n.clear()
    with pytest.raises(OSError, match="mismatch"):
        drv._with_retry(differs)
    assert len(n) == 1


