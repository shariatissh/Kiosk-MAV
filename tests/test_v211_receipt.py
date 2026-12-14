"""2.11: the signed receipt (_SCAN_MANIFEST.json + .sig) next to transferred files is a per-destination choice.

Saeed (2026-12-14): photographers, camera crews and office staff found two unexplained .json files in every folder.
New destinations write only the files; the receipt always stays in the database and an administrator downloads it
from Reports › Transfers. Destinations that existed before 2.11 keep writing it (no hidden change on upgrade).
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import io
import json
import zipfile
from pathlib import Path

import sqlalchemy as sa
from fastapi.testclient import TestClient

from tests.test_kiosk_mav import _generate_valid_jpeg_bytes, _login
from tests.test_v22_secure_storage import _engine, _wait


def _verify_tool():
    script = Path(__file__).resolve().parents[1] / "system" / "bin" / "kiosk-mav-verify"
    loader = importlib.machinery.SourceFileLoader("kiosk_mav_verify_211", str(script))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader("kiosk_mav_verify_211", loader))
    loader.exec_module(mod)
    return mod


def _new_dest(client, admin, base: Path, **cfg) -> dict:
    base.mkdir(parents=True, exist_ok=True)
    r = client.post("/api/destinations", headers=admin, json={
        "name": f"Archive {base.name}", "driver": "local", "config": {"base_path": str(base), **cfg}})
    assert r.status_code == 200, r.text
    return r.json()


def _transfer(client, hdr, env_ctx, dest_id: int, project: str) -> dict:
    (env_ctx["mock_usb"] / "photo.jpg").write_bytes(_generate_valid_jpeg_bytes())
    r = client.post("/api/transfers/start", headers=hdr, json={
        "device_id": "mock_usb0", "destination_id": dest_id, "project_name": project})
    assert r.status_code == 200, r.text
    st = _wait(client, hdr, r.json()["id"])
    assert st["status"] == "completed", st["status_message"]
    return st


def test_new_destination_keeps_the_folder_clean_and_receipt_downloads(env_ctx):
    client: TestClient = env_ctx["client"]
    admin = _login(client, "admin", "AdminPass123!")
    _engine(client, admin, env_ctx)
    dest = _new_dest(client, admin, env_ctx["tmp_path"] / "photos")
    assert dest["write_manifest"] is False and dest["config"]["write_manifest"] is False

    oper = _login(client, "operator", "OperPass123!")
    st = _transfer(client, oper, env_ctx, dest["id"], "Wedding")
    folder = Path(st["destination_path"])
    assert sorted(p.name for p in folder.rglob("*") if p.is_file()) == ["photo.jpg"]  # only what the user brought
    assert st["has_receipt"] is True and st["receipt_in_folder"] is False
    assert st["manifest"]["destination"]["receipt_in_folder"] is False

    # administrators only
    assert client.get(f"/api/transfers/{st['id']}/receipt.zip", headers=oper).status_code in (401, 403)
    r = client.get(f"/api/transfers/{st['id']}/receipt.zip", headers=admin)
    assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
    zf = zipfile.ZipFile(io.BytesIO(r.content))
    assert sorted(zf.namelist()) == ["_SCAN_MANIFEST.json", "_SCAN_MANIFEST.json.sig"]
    assert json.loads(zf.read("_SCAN_MANIFEST.json"))["transfer_id"] == st["id"]
    audit = [e for e in client.get("/api/admin/audit-logs", headers=admin).json()
             if e["action"] == "transfer.receipt_downloaded"]
    assert audit and audit[0]["resource_id"] == st["id"]

    # the archive side still verifies the folder with the downloaded receipt
    from backend.app import signing

    receipt = env_ctx["tmp_path"] / "receipt.zip"
    receipt.write_bytes(r.content)
    pub = env_ctx["tmp_path"] / "kiosk.pem"
    pub.write_text(signing.public_key_pem())
    verify = _verify_tool()
    assert verify.main([str(folder), "--pubkey", str(pub), "--receipt", str(receipt)]) == 0
    assert verify.main([str(folder), "--pubkey", str(pub)]) == 2  # no receipt in the folder: clear usage error
    unzipped = env_ctx["tmp_path"] / "receipt"
    zf.extractall(unzipped)
    assert verify.main([str(folder), "--pubkey", str(pub), "--receipt", str(unzipped)]) == 0
    photo = next(folder.rglob("photo.jpg"))
    photo.write_bytes(photo.read_bytes() + b"x")
    assert verify.main([str(folder), "--pubkey", str(pub), "--receipt", str(receipt)]) == 1


def test_turning_the_receipt_on_per_destination(env_ctx):
    client: TestClient = env_ctx["client"]
    admin = _login(client, "admin", "AdminPass123!")
    _engine(client, admin, env_ctx)
    dest = _new_dest(client, admin, env_ctx["tmp_path"] / "audit")

    r = client.put(f"/api/destinations/{dest['id']}", headers=admin,
                   json={"config": {**dest["config"], "write_manifest": True}})
    assert r.status_code == 200 and r.json()["write_manifest"] is True
    # a client that does not send the key (older panel, script) keeps the choice
    cfg = {k: v for k, v in r.json()["config"].items() if k not in ("write_manifest", "has_password")}
    r = client.put(f"/api/destinations/{dest['id']}", headers=admin, json={"config": cfg})
    assert r.json()["write_manifest"] is True
    changed = [e for e in client.get("/api/admin/audit-logs", headers=admin).json()
               if e["action"] == "admin.destination_updated" and "write_manifest_was" in (e.get("details") or {})]
    assert changed

    st = _transfer(client, admin, env_ctx, dest["id"], "Audit")
    folder = Path(st["destination_path"])
    assert (folder / "_SCAN_MANIFEST.json").exists() and (folder / "_SCAN_MANIFEST.json.sig").exists()
    assert st["receipt_in_folder"] is True
    # the copy in the folder and the downloadable one are byte-identical
    zf = zipfile.ZipFile(io.BytesIO(client.get(f"/api/transfers/{st['id']}/receipt.zip", headers=admin).content))
    assert zf.read("_SCAN_MANIFEST.json") == (folder / "_SCAN_MANIFEST.json").read_bytes()
    assert zf.read("_SCAN_MANIFEST.json.sig") == (folder / "_SCAN_MANIFEST.json.sig").read_bytes()


def test_org_drive_setting(env_ctx):
    client: TestClient = env_ctx["client"]
    admin = _login(client, "admin", "AdminPass123!")
    assert client.get("/api/admin/secure-storage", headers=admin).json()["org_drive_receipt"] is False
    oper = _login(client, "operator", "OperPass123!")
    assert client.put("/api/admin/secure-storage-settings", headers=oper,
                      json={"write_manifest": True}).status_code in (401, 403)
    r = client.put("/api/admin/secure-storage-settings", headers=admin, json={"write_manifest": True})
    assert r.status_code == 200 and r.json()["org_drive_receipt"] is True
    assert client.get("/api/admin/secure-storage", headers=admin).json()["org_drive_receipt"] is True


def test_receipt_of_a_transfer_from_before_211(env_ctx):
    """Before 2.11 only the signature itself was stored; the .sig document is rebuilt byte for byte."""
    from backend.app.db import TransferSession, get_session_factory
    from backend.app.pipeline.router import receipt_signature_bytes
    from backend.app.signing import sign_manifest

    data = json.dumps({"schema": "kiosk-mav-manifest/2", "transfer_id": "TX-OLD"}, indent=2).encode()
    sig_bytes, doc = sign_manifest(data)
    db = get_session_factory()()
    row = TransferSession(id="TX-OLD", username="operator", auth_provider="local", project_name="old",
                          destination_id=env_ctx["dest_id"], status="completed", manifest_json=data.decode(),
                          manifest_signature=doc["signature"], manifest_key_id=doc["key_id"])
    db.add(row)
    db.commit()
    assert receipt_signature_bytes(row) == sig_bytes
    db.close()


def test_migration_keeps_existing_destinations_writing_the_receipt(tmp_path):
    from alembic import command

    from backend.app.migrations.runner import _config

    eng = sa.create_engine(f"sqlite:///{tmp_path / 'm.db'}")
    cfg = _config(eng)
    with eng.begin() as conn:
        cfg.attributes["connection"] = conn
        command.upgrade(cfg, "0011_v289")
        conn.execute(sa.text(
            "INSERT INTO storage_destinations (name, driver, enabled, is_default, path_template, config_json, "
            "last_test_status, last_test_message, created_at, updated_at) VALUES "
            "('NAS', 'smb', 1, 1, '{date}', '{\"host\": \"nas\"}', '', '', '2026-01-01', '2026-01-01'), "
            "('Org', 'secure_storage', 1, 0, '{date}', '{}', '', '', '2026-01-01', '2026-01-01'), "
            "('Chosen', 'local', 1, 0, '{date}', '{\"write_manifest\": false}', '', '', '2026-01-01', '2026-01-01')"))
    with eng.begin() as conn:
        cfg.attributes["connection"] = conn
        command.upgrade(cfg, "head")
        rows = {n: json.loads(c) for n, c in conn.execute(sa.text("SELECT name, config_json FROM storage_destinations"))}
        cols = {c["name"] for c in sa.inspect(conn).get_columns("transfer_sessions")}
    assert rows["NAS"] == {"host": "nas", "write_manifest": True}
    assert rows["Org"] == {"write_manifest": True}
    assert rows["Chosen"] == {"write_manifest": False}  # an explicit choice is never overwritten
    assert "manifest_sig_json" in cols
    with eng.begin() as conn:
        cfg.attributes["connection"] = conn
        command.downgrade(cfg, "0011_v289")
        rows = {n: json.loads(c) for n, c in conn.execute(sa.text("SELECT name, config_json FROM storage_destinations"))}
    assert rows["NAS"] == {"host": "nas"}
