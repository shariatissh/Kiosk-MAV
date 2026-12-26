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
