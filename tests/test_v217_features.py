"""2.17 review items 86, 91-93, 96 and 97: giving files back from the quarantine, reports, check only, rebuilding
Office and PDF files, phones and cameras, trusted software publishers."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from backend.app import quarantine_release as qr
from backend.app.auth.local_auth import ensure_local_user
from backend.app.db import AuditLog, QuarantineRecord, TransferSession, get_session_factory
from tests.test_kiosk_mav import _login
from tests.test_v217_transfers import JPG, _tree, _tx, ctx  # noqa: F401 (fixture)

EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def _audits(action: str) -> list[AuditLog]:
    with get_session_factory()() as db:
        return db.query(AuditLog).filter_by(action=action).all()


# ================================================================================================ 86: false alarms
@pytest.fixture
def caught(ctx):  # noqa: F811
    """A photo the test antivirus calls malware, in the quarantine; and a second administrator."""
    (ctx["mock_usb"] / "photo.jpg").write_bytes(JPG[:2] + b"\xff\xfe" + (len(EICAR) + 2).to_bytes(2, "big") + EICAR + JPG[2:])
    _tx(ctx, "TX-FA")
    with get_session_factory()() as db:
        ensure_local_user(db, "admin2", "Second-Admin-Pass-1", role="admin", display_name="Second")
        rec = db.query(QuarantineRecord).one()
        assert rec.status == "quarantined"
        ctx["rec"] = rec.id
    ctx["admin2"] = _login(ctx["client"], "admin2", "Second-Admin-Pass-1")

    def release(who="admin", **kw):
        return ctx["client"].post(f"/api/admin/quarantine/{ctx['rec']}/release", headers=ctx[who], json={"action": "approve", **kw})

    def view():
        for _ in range(200):
            row = next(r for r in ctx["client"].get("/api/admin/quarantine", headers=ctx["admin"]).json() if r["id"] == ctx["rec"])
            if not row["release"].get("running"):
                return row
            time.sleep(0.05)
        raise AssertionError("still running")

    ctx["release"], ctx["view"] = release, view
    return ctx


def _antivirus_was_fixed(ctx):  # noqa: F811
    p = Path(ctx["mock_av"])
    p.write_text(p.read_text().replace("EICAR", "NOT-IN-ANY-FILE"))


def test_two_administrators_then_every_check_again(caught):
    c = caught
    assert c["release"]().json()["detail"]["code"] == "NO_REASON"
    r = c["release"](reason="our own camera, vendor confirmed")
    assert r.status_code == 200 and len(r.json()["release"]["approvals"]) == 1
    assert c["release"](reason="again me").json()["detail"]["code"] == "SAME_ADMIN"
    assert c["release"]("admin2").status_code == 200
    row = c["view"]()
    assert row["status"] == "quarantined" and row["release"]["result"] == "STILL_DETECTED", row
    assert "photo.jpg" not in _tree(c)
    _antivirus_was_fixed(c)
    r = c["client"].post(f"/api/admin/quarantine/{c['rec']}/release", headers=c["admin"], json={"action": "again"})
    assert r.status_code == 200
    row = c["view"]()
    assert row["status"] == "released", row
    out = list(c["staging_dir"].rglob("photo.jpg"))
    assert len(out) == 1 and f"released-{c['rec']}" in str(out[0]) and EICAR in out[0].read_bytes()
    assert not Path(row["quarantine_path"]).exists()
    op = _login(c["client"], "operator", "OperPass123!")
    mine = c["client"].get("/api/transfers/TX-FA", headers=op).json()["released_files"]
    assert mine[0]["path"] == "photo.jpg"
    assert _audits("quarantine.released") and _audits("quarantine.release_refused")


def test_who_may_not_release(caught, monkeypatch):
    c = caught
    op = _login(c["client"], "operator", "OperPass123!")
    assert c["client"].post(f"/api/admin/quarantine/{c['rec']}/release", headers=op, json={"action": "approve"}).status_code == 403
    with get_session_factory()() as db:
        db.get(TransferSession, "TX-FA").username = "admin"
        db.get(QuarantineRecord, c["rec"]).username = "admin"
        db.commit()
    assert c["release"](reason="mine").json()["detail"]["code"] == "OWN_FILE"
    monkeypatch.setattr("backend.app.software_release.admins", lambda _db: [("local", "admin2")])
    assert c["release"]("admin2", reason="x").json()["detail"]["code"] == "ONE_ADMIN"
    assert c["client"].post(f"/api/admin/quarantine/{c['rec']}/release", headers=c["admin"], json={"action": "again"}).json()["detail"]["code"] == "NOT_APPROVED"


def test_old_approvals_do_not_count(caught):
    c = caught
    c["release"](reason="first")
    with get_session_factory()() as db:
        rec = db.get(QuarantineRecord, c["rec"])
        doc = json.loads(rec.release_json)
        doc["approvals"][0]["at"] = "2026-01-01T00:00:00+00:00"
        rec.release_json = json.dumps(doc)
        db.commit()
        assert qr.state(rec) == {}
    assert c["release"]("admin2").json()["detail"]["code"] == "NO_REASON"


def test_a_missing_destination_keeps_the_file(caught):
    from backend.app.db import StorageDestination

    c = caught
    _antivirus_was_fixed(c)
    c["release"](reason="first")
    with get_session_factory()() as db:
        db.query(StorageDestination).filter_by(id=c["dest_id"]).update({"enabled": False})
        db.commit()
    assert c["release"]("admin2").json()["detail"]["code"] == "NO_DESTINATION"
    assert c["view"]()["status"] == "quarantined"


# ============================================================================================ 97: trusted publishers
SIGNED = Path(__file__).parent / "fixtures" / "authenticode"


def test_signatures_are_really_checked(tmp_path):
    from backend.app.scanners.authenticode import matches, verify

    states = {p.stem: verify(p).state for p in SIGNED.glob("*.exe")}
    assert states == {"good": "valid", "good-no-time": "valid", "old": "valid", "old-no-time": "valid", "too-late": "valid",
                      "same-name-other-ca": "valid", "other": "valid", "ec": "valid", "sha1": "weak", "web-cert": "certificate",
                      "plain": "none"}
    good = verify(SIGNED / "good.exe")
    assert good.publisher and good.issuer and good.signed_at and not good.known  # our own test authority
    # a signature counts for the publisher it was trusted for, made while its certificate was good
    counts = {p.stem for p in SIGNED.glob("*.exe") if matches(verify(p), good.pin)}
    assert "good" in counts and "good-no-time" in counts and "old" in counts
    assert not counts & {"old-no-time", "too-late", "same-name-other-ca", "other", "sha1", "web-cert", "plain"}
    assert not matches(good, {}) and not matches(good, {**good.pin, "issuer_key": ""})

    # every way of slipping something past the signature
    data = (SIGNED / "good.exe").read_bytes()
    f = tmp_path / "x.exe"

    def state(b: bytes) -> str:
        f.write_bytes(b)
        return verify(f).state

    pe = int.from_bytes(data[60:64], "little")
    entry = pe + 24 + (112 if data[pe + 24:pe + 26] == b"\x0b\x02" else 96) + 32
    off = int.from_bytes(data[entry:entry + 4], "little")
    assert state(data) == "valid"
    assert state(data[:off - 3] + bytes([data[off - 3] ^ 1]) + data[off - 2:]) == "changed"
    assert state(data + b"PK\x03\x04payload!") == "changed"                 # data after the file
    grown = bytearray(data + b"evil-code-here!!" * 4)                        # data inside the signature block
    size = len(grown) - off
    grown[entry + 4:entry + 8] = grown[off:off + 4] = size.to_bytes(4, "little")
    assert state(bytes(grown)) == "changed"
    assert state(data[:-40]) != "valid"
    for i in range(off + 8, len(data) - 8, 97):                              # no byte of the signature can break it open
        broken = data[:i] + bytes([data[i] ^ 0x55]) + data[i + 1:]
        s = state(broken)
        assert s in ("valid", "damaged", "changed", "weak", "unsupported", "certificate"), (i, s)
        if s == "valid":  # only parts that carry no decision may change (the time stamp is dropped when it is wrong)
            assert verify(f).pin["issuer_key"] == good.issuer_key and verify(f).publisher == good.publisher


def _publisher_setup(env_ctx):
    from tests.test_v27_software import _setup, _transfer

    client, hdr, tech, role_id = _setup(env_ctx)
    usb: Path = env_ctx["mock_usb"]
    for name in ("good", "good-no-time", "other", "sha1", "plain", "same-name-other-ca"):
        (usb / f"{name}.exe").write_bytes((SIGNED / f"{name}.exe").read_bytes())

    def carry(*names):
        st = _transfer(client, env_ctx, tech, [f"{n}.exe" for n in names])
        assert st["status"] == "completed", st["status_message"]
        return {f["relative_path"][:-4]: f["status"] for f in st["files"]}

    def requests():
        d = client.get("/api/admin/software", headers=hdr).json()
        return {r["rel_path"][:-4] if "rel_path" in r else r["file_name"][:-4]: r for r in d["requests"]}, d

    return client, hdr, role_id, carry, requests


def test_a_trusted_publisher_goes_through_and_others_wait(env_ctx):
    client, hdr, role_id, carry, requests = _publisher_setup(env_ctx)
    assert set(carry("good", "plain", "sha1").values()) == {"held_approval"}
    reqs, _ = requests()
    assert reqs["good"]["info"]["signature"]["check"]["state"] == "valid"
    url = "/api/admin/software/publishers"
    for bad in ("plain", "sha1"):
        r = client.post(url, headers=hdr, json={"request_id": reqs[bad]["id"], "roles": ["it"]})
        assert r.status_code == 400 and r.json()["detail"]["code"] == "NO_SIGNATURE"
    assert client.post(url, headers=hdr, json={"request_id": reqs["good"]["id"], "roles": ["user"]}).status_code == 400
    r = client.post(url, headers=hdr, json={"request_id": reqs["good"]["id"], "roles": ["it"]})
    assert r.status_code == 200 and r.json()["status"] == "approved", r.text
    assert client.post(url, headers=hdr, json={"request_id": reqs["good"]["id"], "roles": ["it"]}).json()["detail"]["code"] == "EXISTS"
    # another program of the same publisher passes; other publishers and a namesake with another authority wait
    out = carry("good-no-time", "other", "same-name-other-ca")
    assert out == {"good-no-time": "clean", "other": "held_approval", "same-name-other-ca": "held_approval"}
    _, d = requests()
    [pub] = d["publishers"]
    assert pub["used_count"] == 1 and pub["last_used_at"]
    manifest = [json.loads(p.read_text()) for p in env_ctx["staging_dir"].rglob("_SCAN_MANIFEST.json")]
    [rec] = [f for m in manifest for f in m["files"] if f["path"] == "good-no-time.exe"]
    assert "publisher" in json.dumps(rec) and pub["publisher"] in json.dumps(rec)
    # the File test says the same as a real transfer
    from tests.test_v213_file_test import _test

    assert _test(client, hdr, "a.exe", (SIGNED / "good-no-time.exe").read_bytes(), "it", env_ctx["dest_id"])["result"]["files"][0]["outcome"] == "pass"
    assert _test(client, hdr, "b.exe", (SIGNED / "other.exe").read_bytes(), "it", env_ctx["dest_id"])["result"]["files"][0]["outcome"] == "held"
    # an antivirus always wins over a signature
    av = Path(env_ctx["mock_av"])
    was = av.read_text()
    av.write_text("#!/bin/sh\ncase \"$1\" in --version) echo 1; exit 0;; esac\nexit 1\n")
    from tests.test_v27_software import _transfer

    tech = _login(client, "tech", "Sx7-paper-Trail!")
    st = _transfer(client, env_ctx, tech, ["good-no-time.exe"])
    assert st["infected_files"] == 1 or st["status"] == "aborted_malware"
    av.write_text(was)
    # taken back: waits again
    assert client.delete(f"{url}/{pub['id']}", headers=hdr).status_code == 200
    assert client.delete(f"{url}/{pub['id']}", headers=hdr).status_code == 404
    assert carry("good-no-time") == {"good-no-time": "held_approval"}
    assert _audits("admin.publisher_trusted") and _audits("admin.publisher_revoked")


def test_two_administrators_trust_a_publisher_when_the_role_asks_for_two(env_ctx):
    client, hdr, role_id, carry, requests = _publisher_setup(env_ctx)
    client.put(f"/api/admin/roles/{role_id}", headers=hdr, json={"software_approvals": 2})
    carry("good")
    reqs, _ = requests()
    url = "/api/admin/software/publishers"
    row = client.post(url, headers=hdr, json={"request_id": reqs["good"]["id"], "roles": ["it"]}).json()
    assert row["status"] == "pending"
    assert carry("good-no-time") == {"good-no-time": "held_approval"}
    assert client.post(f"{url}/{row['id']}/approve", headers=hdr).status_code == 409
    second = _login(client, "admin2", "Sx7-second-Admin!")
    assert client.post(f"{url}/{row['id']}/approve", headers=second).json()["status"] == "approved"
    assert client.post(f"{url}/{row['id']}/approve", headers=second).status_code == 409
    # a role that goes away takes its trust with it: an empty list would mean "every role"
    from backend.app.db import RoleProfile, SoftwareRequest, TrustedPublisher

    with get_session_factory()() as db:
        db.query(SoftwareRequest).update({"status": "rejected"})
        db.commit()
        assert db.get(RoleProfile, role_id)
    users = client.get("/api/auth/users", headers=hdr).json()
    tech = next(u for u in users if u["username"] == "tech")
    assert client.put(f"/api/auth/users/{tech['id']}", headers=hdr, json={"role": "user"}).status_code == 200
    r = client.delete(f"/api/admin/roles/{role_id}", headers=hdr)
    assert r.status_code == 200, r.text
    with get_session_factory()() as db:
        assert not db.query(TrustedPublisher).all()


# ====================================================================================== 92: only check, no transfer
def _check(c, hdr, paths=()):
    r = c["client"].post("/api/transfers/check", headers=hdr, json={"device_id": "mock_usb0", "selected_paths": list(paths)})
    assert r.status_code == 200, r.text
    assert r.json()["kind"] == "check"
    for _ in range(400):
        t = c["client"].get(f"/api/transfers/{r.json()['id']}", headers=hdr).json()
        if t["status"] not in ("queued", "running"):
            return t
        time.sleep(0.05)
    raise AssertionError("the check did not finish")


def test_only_check_says_what_every_file_is_and_moves_nothing(ctx):  # noqa: F811
    usb: Path = ctx["mock_usb"]
    (usb / "photo.jpg").write_bytes(JPG)
    (usb / "bad.jpg").write_bytes(JPG[:2] + b"\xff\xfe" + (len(EICAR) + 2).to_bytes(2, "big") + EICAR + JPG[2:])
    (usb / "autorun.inf").write_bytes(b"[autorun]\nopen=" + EICAR)   # junk for a transfer, looked at here
    (usb / "tool.exe").write_bytes(b"MZ" + b"\0" * 300)              # not allowed for the role, still scanned
    (usb / "movie.jpg").write_bytes(b"MZ" + b"\0" * 300)             # a program named .jpg
    before = {p: p.read_bytes() for p in usb.rglob("*") if p.is_file()}
    op = _login(ctx["client"], "operator", "OperPass123!")
    t = _check(ctx, op)
    assert t["status"] == "completed", t["status_message"]
    by = {f["relative_path"]: f for f in t["files"]}
    assert {k: by[k]["status"] for k in ("photo.jpg", "bad.jpg", "autorun.inf", "tool.exe", "movie.jpg")} == {
        "photo.jpg": "clean", "bad.jpg": "infected", "autorun.inf": "infected", "tool.exe": "blocked_policy", "movie.jpg": "spoofed"}
    assert all(f["scan_results"] and f["sha256"] for f in t["files"]) and by["tool.exe"]["reason"]
    assert t["infected_files"] == 3 and t["processed_files"] == t["total_files"] == len(before)
    # nothing left the drive, nothing was kept
    assert {p: p.read_bytes() for p in usb.rglob("*") if p.is_file()} == before and not _tree(ctx)
    with get_session_factory()() as db:
        assert not db.query(QuarantineRecord).count()
    assert not (Path(ctx["scratch"]) / t["id"]).exists() if "scratch" in ctx else True
    assert len(_audits("security.malware_on_drive")) == 2 and _audits("check.completed")[0].severity == "CRITICAL"
    # it is not a transfer in any number, and the console hears only of the danger
    o = ctx["client"].get("/api/admin/overview", headers=ctx["admin"]).json()
    assert (o["transfers_total"], o["transfers_completed"], o["checks_total"]) == (0, 0, 1)
    from backend.app.central.reports import pending

    assert pending("", "full") == []
    assert ctx["client"].get("/api/admin/scan-logs", headers=ctx["admin"]).json()[0]["session_kind"] == "check"


def test_only_check_one_folder_unreadable_files_and_the_switch(ctx, monkeypatch):  # noqa: F811
    from backend.app.config import get_config_manager
    from backend.app.pipeline import engine

    usb: Path = ctx["mock_usb"]
    (usb / "a").mkdir(exist_ok=True)
    for n in ("a/one.jpg", "a/two.jpg", "other.jpg"):
        (usb / n).write_bytes(JPG)
    real = engine._copy_to_scratch_with_sha256

    def copy(src, dst, cancel_event=None):
        if src.name == "two.jpg":
            raise OSError(5, "Input/output error")
        return real(src, dst, cancel_event=cancel_event)

    monkeypatch.setattr(engine, "_copy_to_scratch_with_sha256", copy)
    t = _check(ctx, ctx["admin"], ["a"])
    got = {f["relative_path"]: f["status"] for f in t["files"]}
    assert got == {"a/one.jpg": "clean", "a/two.jpg": "scan_error"} and t["status"] == "completed"
    assert t["total_files"] - t["clean_files"] == 1  # said to be not checked, never counted as clean
    # an antivirus that does not answer: nothing is called clean
    cm = get_config_manager()
    cm.config.policy.allow_check_only = False
    try:
        r = ctx["client"].post("/api/transfers/check", headers=ctx["admin"], json={"device_id": "mock_usb0"})
        assert r.status_code == 403 and r.json()["detail"]["code"] == "CHECK_OFF"
    finally:
        cm.config.policy.allow_check_only = True


def test_only_check_can_be_cancelled(ctx, monkeypatch):  # noqa: F811
    from backend.app.pipeline import check

    (ctx["mock_usb"] / "photo.jpg").write_bytes(JPG)

    def slow(files, scanners):
        time.sleep(0.6)
        return real(files, scanners)

    real = check.scan_files_multi_engine
    monkeypatch.setattr(check, "scan_files_multi_engine", slow)
    c, hdr = ctx["client"], ctx["admin"]
    sid = c.post("/api/transfers/check", headers=hdr, json={"device_id": "mock_usb0"}).json()["id"]
    busy = c.post("/api/transfers/check", headers=hdr, json={"device_id": "mock_usb0"})
    assert busy.status_code == 409 and busy.json()["detail"]["code"] == "DEVICE_BUSY"
    time.sleep(0.2)
    assert c.post(f"/api/transfers/{sid}/cancel", headers=hdr).status_code == 200
    for _ in range(100):
        t = c.get(f"/api/transfers/{sid}", headers=hdr).json()
        if t["status"] not in ("queued", "running"):
            break
        time.sleep(0.05)
    assert t["status"] == "aborted_user" and "بررسی" in t["status_message"]


# ========================================================================================== 91: report of a period
def _period(c, hdr, a="-1", b="1"):
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    return c.get("/api/admin/reports/period", headers=hdr, params={
        "since": (now + timedelta(days=float(a))).isoformat(), "until": (now + timedelta(days=float(b))).isoformat()})


def test_period_report_of_a_kiosk(caught):
    c = caught
    (c["mock_usb"] / "photo.jpg").write_bytes(JPG)
    _tx(c, "TX-OK")
    _check(c, c["admin"])
    r = _period(c["client"], c["admin"]).json()
    assert r["role"] == "kiosk" and r["partial"] and not r["before_retention"]
    t = r["transfers"]
    assert (t["count"], t["completed"], t["threat"]) == (2, 1, 1) and t["files"] == 1 and t["dangerous"] == 1
    assert r["checks"] == {"count": 1, "infected": 0}
    assert r["before"]["count"] == 0 and sum(u["count"] for u in r["by_user"]) == 2
    assert r["threats"] and r["threats"][0]["files"] == 1 and [i["id"] for i in r["incidents"]] == ["TX-FA"]
    assert r["quarantine"] == {"added": 1, "now": 1} and r["events"]["sign_in"]["auth.login_success"] >= 1
    old = _period(c["client"], c["admin"], "-400", "-370").json()
    assert old["before_retention"] and old["transfers"]["count"] == 0
    for bad in (("1", "-1"), ("-800", "0")):
        assert _period(c["client"], c["admin"], *bad).json()["detail"]["code"] == "BAD_PERIOD"
    op = _login(c["client"], "operator", "OperPass123!")
    assert _period(c["client"], op).status_code == 403
    assert c["client"].get("/api/transfers/TX-OK", headers=op).json()["files_total"] == 1


def test_period_report_of_a_console_and_a_scan_server(ctx):  # noqa: F811
    from datetime import datetime, timedelta, timezone

    from backend.app import period_report
    from backend.app.db import CentralAlert, CentralDevice, CentralEvent, CentralTransfer, MavScan

    now = datetime.now(timezone.utc)
    a, b = now - timedelta(days=1), now + timedelta(days=1)
    with get_session_factory()() as db:
        d = CentralDevice(name="kiosk-1", device_id="d-1", status="active", facts_json='{"version": "2.17.0"}')
        db.add(d)
        db.flush()
        db.add(CentralTransfer(device_pk=d.id, uid="1", status="completed", finished_at=now, username="ali", clean_files=4, transferred_bytes=9))
        db.add(CentralTransfer(device_pk=d.id, uid="2", status="aborted_malware", finished_at=now, username="ali", infected_files=1,
                               stopped_json='[{"status":"infected","threats":["Eicar"]}]'))
        db.add(CentralTransfer(device_pk=d.id, uid="3", status="aborted_policy", finished_at=now, blocked_files=2))
        db.add(CentralEvent(device_pk=d.id, kind="offline", at=now))
        db.add(CentralAlert(device_pk=d.id, kind="offline", severity="critical", opened_at=now))
        db.add(MavScan(id="m1", username="sara", filename="a.pdf", verdict="infected", size_bytes=5, status="done",
                       engines_json='[{"verdict":"infected","threat_name":"Eicar"}]', created_at=now))
        db.add(MavScan(id="m2", username="sara", filename="b.pdf", verdict="clean", size_bytes=5, status="done", created_at=now))
        db.commit()
        r = period_report.console(db, a, b)
        assert (r["transfers"]["count"], r["transfers"]["threat"], r["transfers"]["refused"]) == (3, 1, 1)
        [dev] = r["devices"]
        assert dev["outages"] == 1 and dev["version"] == "2.17.0" and dev["transfers"]["files"] == 4
        assert r["threats"] == [{"name": "Eicar", "files": 1}] and r["alerts"][0]["count"] == 1 and r["incidents"][0]["device"] == "kiosk-1"
        m = period_report.mav(db, a, b)
        assert m["scans"] == {"count": 2, "clean": 1, "threat": 1, "failed": 0, "bytes": 10} and m["incidents"][0]["project"] == "a.pdf"
        assert period_report.console(db, a - timedelta(days=9), a)["transfers"]["count"] == 0


# ======================================================================= 93: Office and PDF without their active parts
ACTIVE = Path(__file__).parent / "fixtures" / "active"
EXTS = ["docm", "docx", "xlsm", "xlsx", "pptx", "pdf", "rtf", "csv", "odt", "doc", "jpg"]


def _clean_role(c, action="clean"):
    r = c["client"].post("/api/admin/roles", headers=c["admin"], json={
        "name": "office", "display_name": "Office", "allowed_extensions": EXTS, "active_content_action": action})
    assert r.status_code == 200 and r.json()["active_content_action"] == action, r.text


@pytest.mark.parametrize("name,new,gone,kept", [
    ("evil.docm", "evil.docx", {"VBA macros", "Remote template", "DDE field", "Embedded object (oleObject1.bin)"}, b"HELLO"),
    ("evil.xlsm", "evil.xlsx", {"VBA macros", "Embedded object (oleObject1.bin)"}, b"SHEETTEXT"),
    ("evil.pptx", "evil.pptx", {"Embedded object (oleObject1.bin)"}, b"SLIDETEXT"),
    ("evil.odt", "evil.odt", {"Macros", "Script event handlers"}, b"HELLO"),
    ("evil.pdf", "evil.pdf", {"JavaScript", "Embedded file", "Launch action", "Form that sends data out"}, None),
    ("evil.rtf", "evil.rtf", {"Embedded object", "Remote template", "DDE field"}, b"BEFORE"),
    ("evil.csv", "evil.csv", {"Formulas that call out (2)"}, b"-5,+3"),
])
def test_active_content_is_taken_out_and_the_document_stays(tmp_path, name, new, gone, kept):
    import zipfile

    from backend.app import docclean
    from backend.app.scanners.documents import find_active_content

    src = ACTIVE / name
    ext = src.suffix[1:]
    assert find_active_content(ext, src)
    dst = tmp_path / docclean.clean_name(name, set())
    assert dst.name == new
    assert set(docclean.rebuild_checked(src, dst, ext)) == gone
    assert find_active_content(dst.suffix[1:], dst) == []
    if ext == "pdf":
        from pypdf import PdfReader

        a, b = PdfReader(str(src)), PdfReader(str(dst))
        assert [p.extract_text() for p in a.pages] == [p.extract_text() for p in b.pages] and len(b.outline) == len(a.outline)
        assert sum(len(p.get("/Annots", [])) for p in b.pages) == 4  # web links stay; the form button does nothing now
    elif zipfile.is_zipfile(dst):
        with zipfile.ZipFile(dst) as z:
            assert z.testzip() is None and not [n for n in z.namelist() if n.endswith(".bin") and "vba" in n]
            assert any(kept in z.read(n) for n in z.namelist())
            if ext == "docm":
                doc = z.read("word/document.xml")
                assert b"FIELDRESULT" in doc and b"imagedata" in doc and b"OLEObject" not in doc  # result and picture stay
    else:
        assert kept in dst.read_bytes()
    assert list(tmp_path.iterdir()) == [dst]


def test_what_cannot_be_rebuilt_is_refused(tmp_path):
    import zipfile

    from backend.app import docclean

    def refuse(data: bytes, ext: str, why: str) -> None:
        src = tmp_path / f"x.{ext}"
        src.write_bytes(data)
        out = tmp_path / f"out.{docclean.WITHOUT_MACROS.get(ext, ext)}"
        with pytest.raises(docclean.CleanError, match=why):
            docclean.rebuild_checked(src, out, ext)
        assert not out.exists()

    refuse((ACTIVE / "plain.pdf").read_bytes(), "pdf", "nothing could be taken out")
    refuse(b"%PDF-1.4 broken", "pdf", "")
    refuse(b"\xd0\xcf\x11\xe0" + b"\0" * 600, "doc", "not rebuilt")
    refuse(b"{\\rtf1 {\\object {\\objdata 01", "rtf", "not closed")
    p = tmp_path / "m.zip"
    with zipfile.ZipFile(ACTIVE / "evil.xlsm") as z, zipfile.ZipFile(p, "w") as o:
        for i in z.infolist():
            o.writestr(i.filename, z.read(i))
        o.writestr("xl/macrosheets/sheet1.xml", "<x/>")
    refuse(p.read_bytes(), "xlsm", "Excel 4.0")
    p.unlink()
    with zipfile.ZipFile(ACTIVE / "evil.docm") as z, zipfile.ZipFile(p, "w") as o:
        for i in z.infolist():
            d = z.read(i)
            o.writestr(i.filename, b'<!DOCTYPE x [<!ENTITY a "b">]>' + d if i.filename == "word/document.xml" else d)
    refuse(p.read_bytes(), "docm", "entity")


def test_a_role_that_cleans_documents(ctx):  # noqa: F811
    usb: Path = ctx["mock_usb"]
    for f in ("evil.docm", "evil.pdf", "plain.pdf"):
        (usb / f).write_bytes((ACTIVE / f).read_bytes())
    (usb / "evil.docx").write_bytes((ACTIVE / "evil.docm").read_bytes())  # a macro document that says .docx
    _clean_role(ctx)
    t, _files = _tx(ctx, "TX-CLEAN", user_role="office")
    assert t.status == "completed", t.status_message
    tree = _tree(ctx)
    names = {Path(p).name for p in tree}
    assert {"evil.pdf", "plain.pdf", "evil.docx", "evil (2).docx"} <= names and "evil.docm" not in names
    out = {Path(p).name: next(ctx["staging_dir"].rglob(Path(p).name)) for p in tree}
    assert out["plain.pdf"].read_bytes() == (ACTIVE / "plain.pdf").read_bytes()  # nothing active: bit for bit
    from backend.app.scanners.documents import find_active_content

    for n in ("evil.pdf", "evil.docx", "evil (2).docx"):
        assert find_active_content(n.rsplit(".", 1)[1], out[n]) == []
    m = json.loads(t.manifest_json)
    entry = next(f for f in m["files"] if f.get("cdr", {}).get("original_path") == "evil.docm")
    assert entry["path"] == "evil (2).docx" and "VBA macros" in entry["cdr"]["removed"]
    import hashlib

    assert entry["sha256"] == hashlib.sha256(out["evil (2).docx"].read_bytes()).hexdigest()
    assert len(_audits("transfer.active_content_removed")) == 3 and not _audits("transfer.active_content_allowed")


# =========================================================================================== 96: phones and cameras
def _usb(root: Path, name: str, vendor: str, product: str, *faces: str) -> None:
    d = root / name
    d.mkdir(parents=True)
    for f, v in (("busnum", "1"), ("devnum", "7"), ("manufacturer", vendor), ("product", product), ("serial", f"S-{name}")):
        (d / f).write_text(v + "\n")
    for i, f in enumerate(faces):
        x = root / f"{name}:1.{i}"
        x.mkdir()
        for part, v in zip(("bInterfaceClass", "bInterfaceSubClass", "bInterfaceProtocol"), f.split(":"), strict=True):
            (x / part).write_text(v + "\n")


def test_phones_and_cameras_are_listed_only_when_turned_on_and_harmless(env_ctx, tmp_path, monkeypatch):
    from backend.app.usb import monitor

    root = tmp_path / "sys"
    _usb(root, "1-4", "Samsung", "Galaxy S24", "06:01:01")
    _usb(root, "1-4.2", "Canon", "EOS R5", "06:01:01")
    _usb(root, "2-1", "Google", "Pixel 9", "06:01:01", "ff:42:01")     # USB debugging on
    _usb(root, "2-2", "SanDisk", "Ultra", "08:06:50")
    assert monitor.list_phones(root) == []                              # off until root says so
    monkeypatch.setattr(monitor, "phones_allowed", lambda: True)
    by = {d.id: d for d in monitor.list_phones(root)}
    assert set(by) == {"ph-1-4", "ph-1-4_2", "ph-2-1"}
    assert by["ph-1-4"].kind == "phone" and by["ph-1-4"].status == "ready" and by["ph-1-4"].device_path == "/dev/bus/usb/001/007"
    assert by["ph-1-4_2"].kind == "camera" and by["ph-1-4_2"].filesystem_label == "MTP / PTP"
    assert by["ph-2-1"].status == "unsupported" and by["ph-2-1"].reason
    for d in by.values():
        monitor._validate_dev_name(d.id)
    # a locked phone says what to do; a phone pulled out is taken off
    calls = []

    class Res:
        ok, returncode, stdout, stderr = False, 17, "", "no files"

    monkeypatch.setattr(monitor, "list_usb_devices", lambda: [by["ph-1-4"]])
    monkeypatch.setattr(monitor, "run_privileged", lambda op, args, **kw: calls.append((op, args)) or Res)
    with pytest.raises(ValueError, match="انتقال فایل"):
        monitor.mount_usb_readonly("ph-1-4")
    monkeypatch.setattr(monitor, "list_usb_devices", list)
    monkeypatch.setattr(monitor, "_mounted", lambda t: True)
    monitor.unmount_usb("ph-1-4")
    assert calls[0][0] == "usb.mount" and calls[1] == ("usb.unmount", ["/dev/bus/usb/000/000", calls[0][1][1]])


def test_usbguard_rules_stay_in_their_mode_on_an_upgrade(tmp_path):
    """2.17: an upgrade ran the generator without arguments, which put a kiosk with registered sticks back into "any
    stick" mode. And phones get a rule only when they are turned on."""
    import os
    import subprocess

    root = Path(__file__).resolve().parents[1]
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    for name, body in (("usbguard", 'echo \'allow id 046d:c31c serial "" name "Keyboard" with-interface 03:01:01\'; echo \'allow id 04e8:6860 with-interface 06:01:01\''),
                       ("systemctl", "true"), ("update-grub", "true")):
        (bin_ / name).write_text(f"#!/bin/sh\n{body}\n")
        (bin_ / name).chmod(0o755)
    etc = tmp_path / "etc"
    (etc / "usbguard").mkdir(parents=True)
    (etc / "kiosk-mav").mkdir()
    body = (root / "system/bin/kiosk-mav-usbguard-policy").read_text().replace("/etc/", f"{etc}/").replace("-o root -g root ", "")
    script = tmp_path / "policy"
    script.write_text(body)
    rules = etc / "usbguard/rules.conf"

    def run(*args: str) -> str:
        r = subprocess.run(["bash", str(script), *args], capture_output=True, text=True, env={**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}"})
        assert r.returncode == 0, r.stderr
        return rules.read_text()

    assert "allow with-interface equals { 08:*:* }" in run("--refresh") and "Keyboard" in rules.read_text()
    sticks = tmp_path / "list"
    sticks.write_text("0951:1666 ABC12345 office\n")
    registered = run("--approved-media", str(sticks))
    again = run("--refresh")
    assert [x for x in again.splitlines() if "ABC12345" in x] == [x for x in registered.splitlines() if "ABC12345" in x] != []
    assert "allow with-interface equals { 08:*:* }" not in again and "06:01:01" not in again
    (etc / "kiosk-mav/allow-phones").touch()
    on = run("--refresh").splitlines()
    assert on.index("allow with-interface equals { 06:01:01 }") < next(i for i, x in enumerate(on) if x.startswith("block "))
    assert any("ABC12345" in x for x in on)
    assert "allow with-interface equals { 08:*:* }" in run()  # turned back by hand: any stick again


def test_a_mount_helper_does_not_give_its_lock_to_a_fuse_program():
    """ntfs-3g, apfs-fuse and the like keep running; with the lock in hand they blocked the eject for a minute."""
    src = (Path(__file__).resolve().parents[1] / "system/bin/kiosk-mav-mount").read_text()
    for line in src.splitlines():
        s = line.strip()
        if s.startswith(("mount -t ", "as_user() {")) or "apfs-fuse -o" in s or "dislocker-fuse -r" in s:
            assert "9>&-" in s, s
