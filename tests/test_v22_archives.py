"""2.2: archives (zip, 7z, rar, tar) open as virtual folders extracted in the kiosk's sandbox; the user's drive
stays read-only, nothing is overwritten, bombs/traversal/links are refused and passwords are never stored."""

from __future__ import annotations

import io
import json
import shutil
import subprocess
import tarfile
import time
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app.usb import archives
from tests.test_kiosk_mav import _login
from tests.test_v22_formats import make_docx, make_pdf

SEVENZIP = archives.sevenzip_binary()


def _zip(entries: dict[str, bytes], method=zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", method) as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return buf.getvalue()


def _setup_role(client: TestClient, exts: list[str], archive_action: str = "extract") -> dict[str, str]:
    hdr = _login(client, "admin", "AdminPass123!")
    r = client.post("/api/admin/roles", headers=hdr, json={
        "name": "docs", "display_name": "Docs", "allowed_extensions": exts, "archive_action": archive_action})
    assert r.status_code == 200, r.text
    assert r.json()["archive_action"] == archive_action
    assert client.post("/api/auth/users", headers=hdr, json={
        "username": "clerk", "password": "Sx7-paper-Trail!", "display_name": "Clerk", "role": "docs"}).status_code == 200
    return _login(client, "clerk", "Sx7-paper-Trail!")


def _browse(client, hdr, path=""):
    r = client.get(f"/api/usb/devices/mock_usb0/browse?path={path}", headers=hdr)
    return r


def test_zip_opens_as_a_new_folder_and_the_drive_is_untouched(env_ctx):
    client: TestClient = env_ctx["client"]
    usb: Path = env_ctx["mock_usb"]
    clerk = _setup_role(client, ["pdf", "docx"])
    (usb / "in").mkdir()
    (usb / "in" / "papers.zip").write_bytes(_zip({"a/report.docx": make_docx(), "a/paper.pdf": make_pdf(),
                                                   "__MACOSX/._x": b"junk", "tool.exe": b"MZ" + b"\0" * 64}))
    (usb / "in" / "papers-extracted").mkdir()  # a real folder with the obvious name: never reused
    before = sorted(p.name for p in (usb / "in").iterdir())

    d = _browse(client, clerk, "in").json()
    virt = [e for e in d["entries"] if e.get("is_archive")]
    assert len(virt) == 1 and virt[0]["name"] == "papers-extracted-2" and virt[0]["relative_path"] == "in/papers.zip::"
    zip_entry = next(e for e in d["entries"] if e["name"] == "papers.zip")
    assert zip_entry["allowed"] is False  # the archive file itself is not a role format

    inner = _browse(client, clerk, "in/papers.zip::/a").json()
    assert {e["name"] for e in inner["entries"]} == {"report.docx", "paper.pdf"}
    assert inner["display_path"] == "in/papers-extracted-2/a"
    assert [c["name"] for c in inner["crumbs"]] == ["in", "papers-extracted-2", "a"]
    assert sorted(p.name for p in (usb / "in").iterdir()) == before  # nothing was written to the drive

    pre = client.post("/api/usb/devices/mock_usb0/preflight", headers=clerk, json={"selected_paths": ["in/papers.zip::"]}).json()
    paths = {f["path"] for f in pre["valid_files"]}
    assert paths == {"in/papers-extracted-2/a/report.docx", "in/papers-extracted-2/a/paper.pdf"}
    assert any(f["path"].endswith("tool.exe") for f in pre["blocked_files"] + pre["spoofed_files"])


def test_all_files_mode_expands_archives_and_role_can_turn_it_off(env_ctx):
    client: TestClient = env_ctx["client"]
    usb: Path = env_ctx["mock_usb"]
    clerk = _setup_role(client, ["pdf"], archive_action="block")
    (usb / "x.zip").write_bytes(_zip({"in.pdf": make_pdf()}))
    d = _browse(client, clerk).json()
    assert not any(e.get("is_archive") for e in d["entries"])
    assert _browse(client, clerk, "x.zip::").status_code in (400, 404)
    pre = client.post("/api/usb/devices/mock_usb0/preflight", headers=clerk, json={"selected_paths": []}).json()
    assert pre["valid_count"] == 0 and pre["blocked_count"] == 1

    admin = _login(client, "admin", "AdminPass123!")
    role = next(r for r in client.get("/api/admin/roles", headers=admin).json() if r["name"] == "docs")
    assert client.put(f"/api/admin/roles/{role['id']}", headers=admin, json={"archive_action": "extract"}).status_code == 200
    pre = client.post("/api/usb/devices/mock_usb0/preflight", headers=clerk, json={"selected_paths": []}).json()
    assert {f["path"] for f in pre["valid_files"]} == {"x-extracted/in.pdf"}
    assert pre["blocked_count"] == 0  # the archive itself is replaced by its folder


def test_nested_tar_inside_zip(env_ctx):
    client: TestClient = env_ctx["client"]
    usb: Path = env_ctx["mock_usb"]
    clerk = _setup_role(client, ["pdf"])
    tbuf = io.BytesIO()
    with tarfile.open(fileobj=tbuf, mode="w:gz") as t:
        data = make_pdf()
        info = tarfile.TarInfo("deep/doc.pdf")
        info.size = len(data)
        t.addfile(info, io.BytesIO(data))
    (usb / "outer.zip").write_bytes(_zip({"inner.tar.gz": tbuf.getvalue()}))
    pre = client.post("/api/usb/devices/mock_usb0/preflight", headers=clerk, json={"selected_paths": ["outer.zip::"]}).json()
    assert {f["path"] for f in pre["valid_files"]} == {"outer-extracted/inner-extracted/deep/doc.pdf"}


@pytest.mark.parametrize("name,payload,reason", [
    ("slip.zip", {"../../evil.pdf": b"%PDF-1.4"}, "مسیر ناامن"),
    ("abs.zip", {"/etc/evil.pdf": b"%PDF-1.4"}, "مسیر ناامن"),
    ("bomb.zip", {"big.pdf": b"\0" * (40 * 1024 * 1024)}, "بمب"),
])
def test_unsafe_archives_are_refused(env_ctx, name, payload, reason):
    client: TestClient = env_ctx["client"]
    usb: Path = env_ctx["mock_usb"]
    clerk = _setup_role(client, ["pdf"])
    (usb / name).write_bytes(_zip(payload))
    r = _browse(client, clerk, f"{name}::")
    assert r.status_code == 422, r.text
    assert reason in r.json()["detail"]["message"]
    assert not list(archives.sandbox_root().glob(".tmp-*"))
    admin = _login(client, "admin", "AdminPass123!")
    assert "usb.archive_rejected" in client.get("/api/admin/audit-logs?limit=50", headers=admin).text


def test_tar_links_and_disguised_archives_are_refused(env_ctx):
    client: TestClient = env_ctx["client"]
    usb: Path = env_ctx["mock_usb"]
    clerk = _setup_role(client, ["pdf"])
    tbuf = io.BytesIO()
    with tarfile.open(fileobj=tbuf, mode="w") as t:
        link = tarfile.TarInfo("passwd")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        t.addfile(link)
    (usb / "links.tar").write_bytes(tbuf.getvalue())
    (usb / "fake.zip").write_bytes(b"MZ" + b"\0" * 200)
    assert _browse(client, clerk, "links.tar::").status_code == 422
    r = _browse(client, clerk, "fake.zip::")
    assert r.status_code == 422 and "جعلی" in r.json()["detail"]["message"]


def test_no_overwrite_for_duplicate_names_inside_one_archive(tmp_path, env_ctx):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z, pytest.warns(UserWarning):
        z.writestr("a.pdf", make_pdf(b"one"))
        z.writestr("a.pdf", make_pdf(b"two"))
    arc = env_ctx["mock_usb"] / "dup.zip"
    arc.write_bytes(buf.getvalue())
    out = archives.ensure_extracted(arc, "dup.zip", scope="s")
    assert sorted(p.name for p in out.iterdir()) == ["a (2).pdf", "a.pdf"]
    assert archives.forget(scope="s") == 1 and archives.cached_dir(arc) is None


@pytest.mark.skipif(not SEVENZIP, reason="7-Zip is not installed")
def test_password_archive_needs_the_password_and_a_wrong_one_extracts_nothing(env_ctx):
    client: TestClient = env_ctx["client"]
    usb: Path = env_ctx["mock_usb"]
    clerk = _setup_role(client, ["pdf"])
    src = env_ctx["tmp_path"] / "src"
    src.mkdir()
    (src / "secret.pdf").write_bytes(make_pdf())
    subprocess.run([SEVENZIP, "a", "-bd", "-pCorrect-Horse", "-mhe=on", str(usb / "locked.7z"), str(src / "secret.pdf")],
                   check=True, capture_output=True)
    r = _browse(client, clerk, "locked.7z::")
    assert r.status_code == 423 and r.json()["detail"]["code"] == "ARCHIVE_PASSWORD"
    r = client.post("/api/usb/devices/mock_usb0/archive-unlock", headers=clerk, json={"path": "locked.7z::", "password": "nope"})
    assert r.status_code == 403 and r.json()["detail"]["code"] == "ARCHIVE_WRONG_PASSWORD"
    root = archives.sandbox_root()
    assert not root.exists() or not any(root.iterdir())  # a wrong password leaves nothing behind
    r = client.post("/api/usb/devices/mock_usb0/archive-unlock", headers=clerk,
                    json={"path": "locked.7z::", "password": "Correct-Horse"})
    assert r.status_code == 200, r.text
    assert [e["name"] for e in _browse(client, clerk, "locked.7z::").json()["entries"]] == ["secret.pdf"]
    admin = _login(client, "admin", "AdminPass123!")
    logs = client.get("/api/admin/audit-logs?limit=50", headers=admin).text
    assert "usb.archive_password_failed" in logs and "usb.archive_extracted" in logs
    assert "Correct-Horse" not in logs and "nope" not in logs
    # eject forgets what was opened from the drive
    client.post("/api/usb/devices/mock_usb0/eject", headers=clerk)
    assert _browse(client, clerk, "locked.7z::").status_code == 423


@pytest.mark.skipif(not SEVENZIP, reason="7-Zip is not installed")
def test_aes_zip_goes_through_7zip(env_ctx):
    usb: Path = env_ctx["mock_usb"]
    src = env_ctx["tmp_path"] / "src2"
    src.mkdir()
    (src / "a.pdf").write_bytes(make_pdf())
    subprocess.run([SEVENZIP, "a", "-bd", "-tzip", "-mem=AES256", "-pPw-123", str(usb / "aes.zip"), str(src / "a.pdf")],
                   check=True, capture_output=True)
    with pytest.raises(archives.ArchivePasswordRequired):
        archives.ensure_extracted(usb / "aes.zip", "aes.zip", scope="t")
    with pytest.raises(archives.ArchiveWrongPassword):
        archives.ensure_extracted(usb / "aes.zip", "aes.zip", scope="t", password="bad")
    out = archives.ensure_extracted(usb / "aes.zip", "aes.zip", scope="t", password="Pw-123")
    assert (out / "a.pdf").read_bytes().startswith(b"%PDF")


def test_transfer_from_an_archive_records_the_archive_in_the_manifest(env_ctx):
    client: TestClient = env_ctx["client"]
    usb: Path = env_ctx["mock_usb"]
    hdr = _login(client, "admin", "AdminPass123!")
    eng = client.post("/api/scanners", headers=hdr, json={
        "name": "AV", "engine_type": "custom_cli", "enabled": True, "required": True,
        "config": {"binary_path": str(env_ctx["mock_av"]), "args": ["{file_path}"], "clean_exit_codes": [0],
                   "infected_exit_codes": [1], "health_args": ["--version"]}})
    client.post(f"/api/scanners/{eng.json()['id']}/health", headers=hdr)
    clerk = _setup_role(client, ["pdf"])
    (usb / "batch.zip").write_bytes(_zip({"p/one.pdf": make_pdf()}))
    tx = client.post("/api/transfers/start", headers=clerk, json={
        "device_id": "mock_usb0", "destination_id": env_ctx["dest_id"], "project_name": "Zip",
        "selected_paths": ["batch.zip::"]})
    assert tx.status_code == 200, tx.text
    for _ in range(50):
        st = client.get(f"/api/transfers/{tx.json()['id']}", headers=clerk).json()
        if st["status"] not in ("queued", "pending", "running"):
            break
        time.sleep(0.2)
    assert st["status"] == "completed", st["status_message"]
    manifest = json.loads(next(env_ctx["staging_dir"].rglob("_SCAN_MANIFEST.json")).read_text())
    files = {f["path"]: f for f in manifest["files"]}
    assert set(files) == {"batch-extracted/p/one.pdf"}
    assert files["batch-extracted/p/one.pdf"]["source_archive"]["archive"] == "batch.zip"
    assert len(files["batch-extracted/p/one.pdf"]["source_archive"]["archive_sha256"]) == 64
    assert next(env_ctx["staging_dir"].rglob("one.pdf"))
    shutil.rmtree(archives.sandbox_root(), ignore_errors=True)
