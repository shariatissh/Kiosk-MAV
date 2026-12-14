"""2.2: secure org storage. The admin gives each user their own protected destination: a registered company
drive (serial + a marker the kiosk signs) or a personal folder on an organisation server."""

from __future__ import annotations

import json
import time
from pathlib import Path

from fastapi.testclient import TestClient

from tests.test_kiosk_mav import _generate_valid_jpeg_bytes, _login

SECURE_NAME = "حافظه امن سازمانی"


def _engine(client: TestClient, admin: dict, env_ctx) -> None:
    eng = client.post("/api/scanners", headers=admin, json={
        "name": "AV", "engine_type": "custom_cli", "enabled": True, "required": True,
        "config": {"binary_path": str(env_ctx["mock_av"]), "args": ["{file_path}"], "clean_exit_codes": [0],
                   "infected_exit_codes": [1], "health_args": ["--version"]}})
    assert eng.status_code == 200, eng.text
    client.post(f"/api/scanners/{eng.json()['id']}/health", headers=admin)


def _org_drive(env_ctx) -> Path:
    org = env_ctx["tmp_path"] / "org_drive"
    org.mkdir(exist_ok=True)
    env_ctx["cm"].update_section("ui", {"mock_orgdrive_root": str(org)})
    return org


def _wait(client, hdr, tid):
    for _ in range(60):
        st = client.get(f"/api/transfers/{tid}", headers=hdr).json()
        if st["status"] not in ("queued", "pending", "running"):
            return st
        time.sleep(0.2)
    return st


def _secure_dest(client, hdr):
    return next((d for d in client.get("/api/destinations", headers=hdr).json() if d.get("secure")), None)


def _audit(client, admin, action):
    return [e for e in client.get("/api/admin/audit-logs", headers=admin).json() if e["action"] == action]


def test_register_org_drive_assign_and_transfer(env_ctx):
    client: TestClient = env_ctx["client"]
    admin = _login(client, "admin", "AdminPass123!")
    _engine(client, admin, env_ctx)
    org = _org_drive(env_ctx)

    ov = client.get("/api/admin/secure-storage", headers=admin).json()
    assert {c["device_id"] for c in ov["candidates"]} == {"mock_usb0", "mock_usb1"}
    r = client.post("/api/admin/org-drives", headers=admin, json={"device_id": "mock_usb1", "label": "Finance 01"})
    assert r.status_code == 200, r.text
    drive = r.json()
    assert (org / ".kiosk-mav-orgdrive.json").exists() and (org / ".kiosk-mav-orgdrive.sig").exists()
    assert client.post("/api/admin/org-drives", headers=admin,
                       json={"device_id": "mock_usb1", "label": "again"}).status_code == 409
    assert _audit(client, admin, "admin.org_drive_registered")

    # nobody sees secure storage until the admin assigns it, and the admin's destination list never shows the row
    oper = _login(client, "operator", "OperPass123!")
    assert _secure_dest(client, oper) is None
    assert all(d["driver"] != "secure_storage" for d in client.get("/api/destinations", headers=admin).json())

    r = client.put("/api/admin/secure-storage/Operator", headers=admin, json={"kind": "drive", "org_drive_id": drive["id"]})
    assert r.status_code == 200, r.text
    # one drive belongs to one user
    assert client.put("/api/admin/secure-storage/admin", headers=admin,
                      json={"kind": "drive", "org_drive_id": drive["id"]}).status_code == 409

    dest = _secure_dest(client, oper)
    assert dest and dest["secure"]["available"] and dest["secure"]["label"] == "Finance 01"
    devs = {d["id"]: d for d in client.get("/api/usb/devices", headers=oper).json()}
    assert devs["mock_usb1"]["org_drive"] == {"id": drive["id"], "label": "Finance 01", "mine": True}
    assert "org_drive" not in devs["mock_usb0"]
    # the org drive is a destination only
    assert client.post("/api/usb/devices/mock_usb1/mount", headers=oper).status_code == 400
    assert client.get("/api/usb/devices/mock_usb1/browse", headers=oper).status_code == 400
    assert client.post("/api/usb/devices/mock_usb1/preflight", headers=oper, json={}).status_code == 400
    r = client.post("/api/transfers/start", headers=oper, json={
        "device_id": "mock_usb1", "destination_id": dest["id"], "project_name": "x"})
    assert r.status_code == 400 and "مبدأ" in r.text

    (env_ctx["mock_usb"] / "photo.jpg").write_bytes(_generate_valid_jpeg_bytes())
    r = client.post("/api/transfers/start", headers=oper, json={
        "device_id": "mock_usb0", "destination_id": dest["id"], "project_name": "Audit"})
    assert r.status_code == 200, r.text
    st = _wait(client, oper, r.json()["id"])
    assert st["status"] == "completed", st["status_message"]
    assert st["destination_name"] == f"{SECURE_NAME}: Finance 01"
    # 2.11: org drives get only the files unless the administrator turns the receipt on; it stays in the database
    assert not list((org / "Kiosk-MAV").rglob("_SCAN_MANIFEST.json*"))
    manifest = client.get(f"/api/transfers/{r.json()['id']}", headers=oper).json()["manifest"]
    assert manifest["destination"]["driver"] == "secure_storage"
    assert manifest["destination"]["receipt_in_folder"] is False
    assert next((org / "Kiosk-MAV").rglob("photo.jpg"))
    assert not list(env_ctx["staging_dir"].rglob("photo.jpg"))  # nothing went to the regular destination

    ov = client.get("/api/admin/secure-storage", headers=admin).json()
    assert ov["drives"][0]["assigned_to"] == "operator" and ov["drives"][0]["last_used_at"]
    assert client.post("/api/admin/secure-storage/operator/test", headers=admin).json()["ok"]


def test_marker_must_match_and_unplugged_drive_is_explained(env_ctx):
    client: TestClient = env_ctx["client"]
    admin = _login(client, "admin", "AdminPass123!")
    _engine(client, admin, env_ctx)
    org = _org_drive(env_ctx)
    drive = client.post("/api/admin/org-drives", headers=admin, json={"device_id": "mock_usb1", "label": "HR"}).json()
    client.put("/api/admin/secure-storage/operator", headers=admin, json={"kind": "drive", "org_drive_id": drive["id"]})
    oper = _login(client, "operator", "OperPass123!")
    (env_ctx["mock_usb"] / "photo.jpg").write_bytes(_generate_valid_jpeg_bytes())
    dest = _secure_dest(client, oper)

    # a copied or edited marker is refused: the transfer fails and nothing is written
    marker = org / ".kiosk-mav-orgdrive.json"
    data = json.loads(marker.read_text())
    marker.write_text(json.dumps({**data, "token": "0" * 32}, sort_keys=True))
    r = client.post("/api/transfers/start", headers=oper, json={
        "device_id": "mock_usb0", "destination_id": dest["id"], "project_name": "x"})
    assert r.status_code == 200, r.text
    st = _wait(client, oper, r.json()["id"])
    assert st["status"] == "failed" and "فایل شناسایی" in st["status_message"]
    assert not (org / "Kiosk-MAV").exists() or not list((org / "Kiosk-MAV").rglob("photo.jpg"))
    assert not client.post("/api/admin/secure-storage/operator/test", headers=admin).json()["ok"]

    # unplugged: shown as unavailable with the reason, and refused before anything starts
    env_ctx["cm"].update_section("ui", {"mock_orgdrive_root": ""})
    dest = _secure_dest(client, oper)
    assert dest["secure"]["available"] is False and "وصل کنید" in dest["secure"]["reason"]
    r = client.post("/api/transfers/start", headers=oper, json={
        "device_id": "mock_usb0", "destination_id": dest["id"], "project_name": "x"})
    assert r.status_code == 409 and r.json()["detail"]["code"] == "SECURE_UNAVAILABLE"

    # retiring removes the assignment and the drive can be registered again (with a fresh marker)
    env_ctx["cm"].update_section("ui", {"mock_orgdrive_root": str(org)})
    r = client.post(f"/api/admin/org-drives/{drive['id']}/retire", headers=admin)
    assert r.json()["unassigned_users"] == ["operator"]
    assert _secure_dest(client, oper) is None
    assert client.post("/api/admin/org-drives", headers=admin,
                       json={"device_id": "mock_usb1", "label": "HR 2"}).status_code == 200
    assert client.patch(f"/api/admin/org-drives/{drive['id']}", headers=admin, json={"label": "HR B"}).status_code == 200


def test_personal_folder_on_a_server(env_ctx):
    client: TestClient = env_ctx["client"]
    admin = _login(client, "admin", "AdminPass123!")
    _engine(client, admin, env_ctx)
    # restrict the operator's role to nothing that exists: the personal folder still works (assigned per user)
    roles = client.get("/api/admin/roles", headers=admin).json()
    user_role = next(r for r in roles if r["name"] == "user")
    assert client.put(f"/api/admin/roles/{user_role['id']}", headers=admin,
                      json={"allowed_destination_ids": [999]}).status_code == 200

    bad = client.put("/api/admin/secure-storage/operator", headers=admin,
                     json={"kind": "folder", "destination_id": env_ctx["dest_id"], "folder": "../etc"})
    assert bad.status_code == 400
    assert client.put("/api/admin/secure-storage/operator", headers=admin,
                      json={"kind": "folder", "destination_id": env_ctx["dest_id"], "folder": "{date}"}).status_code == 400
    r = client.put("/api/admin/secure-storage/operator", headers=admin,
                   json={"kind": "folder", "destination_id": env_ctx["dest_id"], "folder": "people/{username}"})
    assert r.status_code == 200, r.text
    assert _audit(client, admin, "admin.secure_storage_assigned")

    oper = _login(client, "operator", "OperPass123!")
    dests = client.get("/api/destinations", headers=oper).json()
    assert [d["driver"] for d in dests] == ["secure_storage"]
    dest = dests[0]
    assert dest["secure"]["kind"] == "folder" and dest["secure"]["label"] == "Local Staging / people/operator"

    (env_ctx["mock_usb"] / "photo.jpg").write_bytes(_generate_valid_jpeg_bytes())
    r = client.post("/api/transfers/start", headers=oper, json={
        "device_id": "mock_usb0", "destination_id": dest["id"], "project_name": "Mine"})
    assert r.status_code == 200, r.text
    st = _wait(client, oper, r.json()["id"])
    assert st["status"] == "completed", st["status_message"]
    hit = next(env_ctx["staging_dir"].rglob("photo.jpg"))
    assert hit.relative_to(env_ctx["staging_dir"]).parts[:2] == ("people", "operator")

    # the admin cannot edit, test or delete the system row through the normal destination API
    assert client.delete(f"/api/destinations/{dest['id']}", headers=admin).status_code == 404
    assert client.put("/api/admin/secure-storage/operator", headers=admin, json={"kind": "none"}).status_code == 200
    assert client.get("/api/destinations", headers=oper).json() == []
    assert _audit(client, admin, "admin.secure_storage_removed")


def test_unassigned_user_cannot_use_the_secure_row(env_ctx):
    client: TestClient = env_ctx["client"]
    admin = _login(client, "admin", "AdminPass123!")
    _org_drive(env_ctx)
    drive = client.post("/api/admin/org-drives", headers=admin, json={"device_id": "mock_usb1", "label": "X"}).json()
    client.put("/api/admin/secure-storage/admin", headers=admin, json={"kind": "drive", "org_drive_id": drive["id"]})
    secure_id = _secure_dest(client, admin)["id"]
    oper = _login(client, "operator", "OperPass123!")
    (env_ctx["mock_usb"] / "photo.jpg").write_bytes(_generate_valid_jpeg_bytes())
    r = client.post("/api/transfers/start", headers=oper, json={
        "device_id": "mock_usb0", "destination_id": secure_id, "project_name": "x"})
    assert r.status_code == 403
    # the default destination never falls back to secure storage
    r = client.post("/api/transfers/start", headers=oper, json={"device_id": "mock_usb0", "project_name": "x"})
    assert r.status_code == 200, r.text
