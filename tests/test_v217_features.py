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
