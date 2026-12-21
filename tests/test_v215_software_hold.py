"""2.15: software "hold and release" (Saeed, 2026-12-20): a clean software file waits on the kiosk, encrypted, and is
written to the transfer's destination by itself once enough administrators approve it."""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

import sqlalchemy as sa

from backend.app.scanners.base import EICAR_TEST_STRING
from tests.test_kiosk_mav import _login
from tests.test_v27_software import _setup, _transfer, make_exe


def _requests(client, hdr):
    return client.get("/api/admin/software", headers=hdr).json()


def _wait_status(client, hdr, req_id, want, tries=100):
    for _ in range(tries):
        data = _requests(client, hdr)
        row = next((r for r in data["requests"] + data["closed"] if r["id"] == req_id), None)
        if row and row["status"] == want and not row["delivering"]:
            return row
        time.sleep(0.1)
    raise AssertionError(f"request {req_id} never reached {want}: {row}")


def test_clean_software_is_held_then_delivered_after_one_approval(env_ctx):
    client, hdr, tech, _ = _setup(env_ctx)
    mock_usb: Path = env_ctx["mock_usb"]
    exe = make_exe(b"tool v2")
    (mock_usb / "setup.exe").write_bytes(exe)
    (mock_usb / "readme.pdf").write_bytes(b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n")
    sha = hashlib.sha256(exe).hexdigest()

    st = _transfer(client, env_ctx, tech, ["setup.exe", "readme.pdf"])
    assert st["status"] == "completed", st["status_message"]
    assert not list(env_ctx["staging_dir"].rglob("setup.exe"))  # not released yet
    held = next(f for f in st["files"] if f["relative_path"] == "setup.exe")
    assert held["status"] == "held_approval" and "R-" in held["reason"]
    [mine] = st["software_requests"]
    assert mine["status"] == "waiting" and "sha256" not in mine  # the user view hides admin-only details
    manifest = json.loads(next(env_ctx["staging_dir"].rglob("_SCAN_MANIFEST.json")).read_text())
    assert manifest["summary"]["held_for_approval_files"] == 1

    # the user says why; the administrator sees it with the file's details
    r = client.post(f"/api/transfers/software-requests/{mine['code']}/reason", headers=tech,
                    json={"reason": "for the server room"})
    assert r.status_code == 200
    data = _requests(client, hdr)
    assert data["admins"] >= 2
    [req] = data["requests"]
    assert req["reason"] == "for the server room" and req["sha256"] == sha and req["username"] == "tech"
    assert req["info"]["kind"] == "pe" and req["approvals_needed"] == 1 and req["scan"]
    from backend.app.db import SoftwareRequest, get_session_factory

    db = get_session_factory()()
    vault = Path(db.query(SoftwareRequest).filter(SoftwareRequest.id == req["id"]).one().vault_path)
    db.close()
    assert vault.is_file() and exe not in vault.read_bytes()  # held encrypted

    # a user cannot approve; one administrator is enough for this role
    assert client.post(f"/api/admin/software/requests/{req['id']}/approve", headers=tech, json={}).status_code == 403
    r = client.post(f"/api/admin/software/requests/{req['id']}/approve", headers=hdr, json={"scope": "once"})
    assert r.status_code == 200, r.text
    done = _wait_status(client, hdr, req["id"], "delivered")
    assert done["error"] == "" and f"approved-{req['code']}" in done["delivered_path"]
    out = list(env_ctx["staging_dir"].rglob("setup.exe"))
    assert len(out) == 1 and out[0].read_bytes() == exe and f"approved-{req['code']}" in str(out[0])
    assert not vault.exists()
    # "this once" does not put it on the approved list: the next copy is held again
    assert not [i for i in _requests(client, hdr)["items"] if i["sha256"] == sha]
    st2 = _transfer(client, env_ctx, tech, ["setup.exe"])
    assert st2["software_requests"][0]["status"] == "waiting"
    actions = {e["action"] for e in client.get("/api/admin/audit-logs", headers=hdr).json()}
    assert {"software.held", "software.approved", "software.delivered", "software.reason"} <= actions


def test_two_approvals_scope_role_and_reject(env_ctx):
    client, hdr, tech, role_id = _setup(env_ctx)
    assert client.put(f"/api/admin/roles/{role_id}", headers=hdr,
                      json={"software_approvals": 2}).json()["software_approvals"] == 2
    mock_usb: Path = env_ctx["mock_usb"]
    exe = make_exe(b"tool v3")
    (mock_usb / "agent.exe").write_bytes(exe)
    sha = hashlib.sha256(exe).hexdigest()
    _transfer(client, env_ctx, tech, ["agent.exe"])
    [req] = _requests(client, hdr)["requests"]
    assert req["approvals_needed"] == 2

    r = client.post(f"/api/admin/software/requests/{req['id']}/approve", headers=hdr, json={"scope": "role"})
    assert r.json()["status"] == "waiting" and len(r.json()["approvals"]) == 1
    assert client.post(f"/api/admin/software/requests/{req['id']}/approve", headers=hdr, json={}).status_code == 409
    hdr2 = _login(client, "admin2", "Sx7-second-Admin!")
    r = client.post(f"/api/admin/software/requests/{req['id']}/approve", headers=hdr2, json={"scope": "role"})
    assert r.status_code == 200
    _wait_status(client, hdr, req["id"], "delivered")
    item = next(i for i in _requests(client, hdr)["items"] if i["sha256"] == sha)
    assert item["status"] == "approved" and item["roles"] == ["it"]
    # approved for this role from now on: the next transfer releases it at once, with both approvers named
    st = _transfer(client, env_ctx, tech, ["agent.exe"])
    assert st["status"] == "completed" and not st["software_requests"]
    entry = next(f for f in st["manifest"]["files"] if f.get("software_approval"))
    assert entry["status"] == "clean" and entry["software_approval"]["approved_by"] == "admin2"

    # a different file, rejected: the held copy is deleted and the user sees the note
    other = make_exe(b"unknown tool")
    (mock_usb / "other.exe").write_bytes(other)
    st = _transfer(client, env_ctx, tech, ["other.exe"])
    [req2] = [r for r in _requests(client, hdr)["requests"] if r["file_name"] == "other.exe"]
    r = client.post(f"/api/admin/software/requests/{req2['id']}/reject", headers=hdr, json={"note": "not needed"})
    assert r.json()["status"] == "rejected"
    mine = client.get(f"/api/transfers/{st['id']}", headers=tech).json()["software_requests"][0]
    assert mine["status"] == "rejected" and mine["note"] == "not needed"
    assert client.post(f"/api/transfers/software-requests/{req2['code']}/reason", headers=tech,
                       json={"reason": "late"}).status_code == 409


def test_requester_may_approve_only_without_enough_other_admins(env_ctx):
    from backend.app import software_release
    from backend.app.db import SoftwareRequest, get_session_factory

    client, hdr, _tech, _ = _setup(env_ctx)  # admins: admin, admin2
    db = get_session_factory()()
    row = SoftwareRequest(code="R-100001", sha256="a" * 64, username="admin", user_role="it", status="waiting",
                          approvals_needed=1)
    db.add(row)
    db.commit()
    try:
        software_release.approve(db, row.id, "admin", "once", "")
        raise AssertionError("the requester approved although another admin exists")
    except software_release.ReleaseError as exc:
        assert exc.status == 403
    row.approvals_needed = 2  # two needed, only one other admin: the requester may be one of them
    db.commit()
    software_release.approve(db, row.id, "admin", "once", "")
    assert json.loads(row.approvals_json)[0]["self"] is True
    db.close()


def test_infected_software_is_never_held_and_expiry_deletes_the_copy(env_ctx):
    from datetime import datetime, timedelta, timezone

    from backend.app import software_release
    from backend.app.db import SoftwareRequest, get_session_factory
    from backend.app.software_gate import vault_dir

    client, hdr, tech, _ = _setup(env_ctx)
    mock_usb: Path = env_ctx["mock_usb"]
    (mock_usb / "bad.exe").write_bytes(make_exe(EICAR_TEST_STRING.encode("ascii")))
    _transfer(client, env_ctx, tech, ["bad.exe"])
    assert not _requests(client, hdr)["requests"]

    (mock_usb / "ok.exe").write_bytes(make_exe(b"ok"))
    _transfer(client, env_ctx, tech, ["ok.exe"])
    db = get_session_factory()()
    row = db.query(SoftwareRequest).filter(SoftwareRequest.file_name == "ok.exe").one()
    vault = Path(row.vault_path)
    assert vault.is_file()
    later = datetime.now(timezone.utc) + timedelta(days=8)
    from backend.app.config import get_config_manager

    root = vault_dir(Path(get_config_manager().config.paths.quarantine_dir))
    assert software_release.expire(db, later, root) == 1
    db.refresh(row)
    assert row.status == "expired" and not vault.exists()
    db.close()


def test_approved_list_counts_per_role():
    from backend.app.software_gate import approved_for

    class Row:
        status, roles_json = "approved", '["it"]'

    assert approved_for(Row, "it") and not approved_for(Row, "media")
    Row.roles_json = "[]"
    assert approved_for(Row, "media")  # approvals before 2.15 count for every role with software on


def test_software_info_reads_version_and_script(tmp_path):
    from backend.app.scanners.software_info import describe, version_strings

    def entry(key: str, value: str) -> bytes:
        k = key.encode("utf-16-le") + b"\x00\x00"
        head = 6 + len(k)
        pad = (4 - head % 4) % 4
        v = value.encode("utf-16-le") + b"\x00\x00"
        body = k + b"\x00" * pad + v
        import struct

        return struct.pack("<HHH", 6 + len(body), len(value) + 1, 1) + body

    blob = b"\x00" * 10 + entry("ProductName", "Remote Tool") + b"\x00\x00" + entry("FileVersion", "9.0.4")
    assert version_strings(blob) == {"ProductName": "Remote Tool", "FileVersion": "9.0.4"}
    p = tmp_path / "x.ps1"
    p.write_text("Write-Host hi\n" * 100)
    info = describe(p, "ps1")
    assert info["kind"] == "script" and info["preview"].count("\n") == 39
    exe = tmp_path / "a.exe"
    exe.write_bytes(make_exe())
    assert describe(exe, "exe")["signature"]["state"] == "none"


def test_migration_keeps_old_roles_at_two_approvals(tmp_path):
    from alembic import command

    from backend.app.migrations.runner import _config

    eng = sa.create_engine(f"sqlite:///{tmp_path / 'm.db'}")
    cfg = _config(eng)
    with eng.begin() as conn:
        cfg.attributes["connection"] = conn
        command.upgrade(cfg, "0012_v211")
        conn.execute(sa.text(
            "INSERT INTO role_profiles (name, display_name, description, is_admin, max_file_size_mb, "
            "max_session_size_mb, max_files_per_session, allowed_extensions_json, allowed_destination_ids_json, "
            "is_system, active_content_action, archive_action, software_action, created_at, updated_at) VALUES "
            "('it', 'IT', '', 0, 0, 0, 0, '[\"exe\"]', '[]', 0, 'block', 'extract', 'approved', '2026-01-01', '2026-01-01'),"
            "('media', 'Media', '', 0, 0, 0, 0, '[\"jpg\"]', '[]', 0, 'block', 'extract', 'block', '2026-01-01', '2026-01-01')"))
        conn.execute(sa.text(
            "INSERT INTO approved_software (sha256, file_name, size_bytes, note, status, requested_by, request_count, "
            "scan_json, proposed_by, approved_by, closed_by, created_at) VALUES "
            "('" + "b" * 64 + "', 'a.exe', 1, '', 'approved', '', 0, '[]', 'x', 'y', '', '2026-01-01'),"
            "('" + "c" * 64 + "', 'b.exe', 1, '', 'requested', 'u', 1, '[]', '', '', '', '2026-01-01')"))
    with eng.begin() as conn:
        cfg.attributes["connection"] = conn
        command.upgrade(cfg, "head")
        roles = dict(conn.execute(sa.text("SELECT name, software_approvals FROM role_profiles")).fetchall())
        sw = dict(conn.execute(sa.text("SELECT file_name, status FROM approved_software")).fetchall())
    assert roles == {"it": 2, "media": 1}
    assert sw == {"a.exe": "approved", "b.exe": "rejected"}
    with eng.begin() as conn:
        cfg.attributes["connection"] = conn
        command.downgrade(cfg, "0012_v211")
