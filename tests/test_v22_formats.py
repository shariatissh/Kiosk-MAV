"""2.2: any file type: office/PDF/text validators, active content per role, custom formats."""

from __future__ import annotations

import io
import json
import struct
import time
import zipfile
import zlib
from pathlib import Path

from fastapi.testclient import TestClient

from backend.app.roles import EffectiveTransferPolicy
from backend.app.scanners import documents
from backend.app.scanners.formats import (
    CustomFormat,
    check_header,
    format_catalog,
    set_custom_formats,
    supported_extensions,
)
from backend.app.scanners.validator import ValidationStatus, fast_preflight_validate_file, validate_media_file
from tests.test_kiosk_mav import _login


# ------------------------------------------------------------------ fixture builders
def make_docx(extra: dict[str, bytes] | None = None, main: str = "word/document.xml") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="x"></Types>')
        z.writestr("_rels/.rels", '<?xml version="1.0"?><Relationships xmlns="x"></Relationships>')
        if main not in (extra or {}):
            z.writestr(main, '<?xml version="1.0"?><w:document xmlns:w="x"><w:body>Hello</w:body></w:document>')
        for k, v in (extra or {}).items():
            z.writestr(k, v)
    return buf.getvalue()


def make_odt() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(zipfile.ZipInfo("mimetype"), "application/vnd.oasis.opendocument.text")
        z.writestr("content.xml", "<office:document-content/>")
        z.writestr("META-INF/manifest.xml", "<manifest/>")
    return buf.getvalue()


def make_pdf(body: bytes = b"", compressed_js: bool = False) -> bytes:
    objs = [b"1 0 obj << /Type /Catalog /Pages 2 0 R " + body + b">> endobj\n",
            b"2 0 obj << /Type /Pages /Kids [] /Count 0 >> endobj\n"]
    if compressed_js:
        inner = zlib.compress(b"3 0 obj << /S /JavaScript /JS (app.alert(1)) >> endobj")
        objs.append(b"4 0 obj << /Type /ObjStm /Filter /FlateDecode /Length %d >>\nstream\n" % len(inner)
                    + inner + b"\nendstream endobj\n")
    return b"%PDF-1.7\n" + b"".join(objs) + b"trailer << /Root 1 0 R >>\n%%EOF\n"


def make_ole(stream_names: list[str]) -> bytes:
    """A minimal valid OLE2 compound file (512-byte sectors) holding empty streams with these names."""
    ssize = 512
    entries = [("Root Entry", 5)] + [(n, 2) for n in stream_names]
    n_dir_sectors = (len(entries) * 128 + ssize - 1) // ssize
    # sector 0 = FAT, sectors 1..n = directory
    fat = [0xFFFFFFFD] + [i + 2 for i in range(n_dir_sectors - 1)] + [0xFFFFFFFE]
    fat += [0xFFFFFFFF] * (ssize // 4 - len(fat))
    hdr = bytearray(512)
    hdr[0:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    struct.pack_into("<HHHHH", hdr, 24, 0x3E, 3, 0xFFFE, 9, 6)
    struct.pack_into("<I", hdr, 44, 1)  # FAT sectors
    struct.pack_into("<I", hdr, 48, 1)  # first directory sector
    struct.pack_into("<I", hdr, 56, 4096)
    struct.pack_into("<I", hdr, 60, 0xFFFFFFFE)
    struct.pack_into("<I", hdr, 68, 0xFFFFFFFE)
    difat = [0] + [0xFFFFFFFF] * 108
    struct.pack_into("<109I", hdr, 76, *difat)
    d = bytearray(n_dir_sectors * ssize)
    for i, (name, etype) in enumerate(entries):
        raw = (name + "\x00").encode("utf-16-le")
        off = i * 128
        d[off: off + len(raw)] = raw
        struct.pack_into("<H", d, off + 64, len(raw))
        d[off + 66] = etype
        struct.pack_into("<III", d, off + 68, 0xFFFFFFFF, 0xFFFFFFFF, i + 1 if i == 0 and len(entries) > 1 else 0xFFFFFFFF)
    return bytes(hdr) + struct.pack(f"<{ssize // 4}I", *fat) + bytes(d)


def policy(exts: list[str], active: str = "block") -> EffectiveTransferPolicy:
    return EffectiveTransferPolicy(allowed_extensions=exts, active_content_action=active)


def check(tmp_path: Path, name: str, data: bytes, pol: EffectiveTransferPolicy):
    p = tmp_path / name
    p.write_bytes(data)
    return fast_preflight_validate_file(p, name, pol), validate_media_file(p, name, pol)


# ------------------------------------------------------------------ office / pdf / text
def test_clean_documents_pass(tmp_path: Path):
    pol = policy(["docx", "xlsx", "pdf", "odt", "doc", "xls", "txt", "csv", "json"])
    for name, data in [
        ("a.docx", make_docx()),
        ("b.xlsx", make_docx(main="xl/workbook.xml")),
        ("c.pdf", make_pdf()),
        ("d.odt", make_odt()),
        ("e.doc", make_ole(["WordDocument", "SummaryInformation"])),
        ("f.xls", make_ole(["Workbook"])),
        ("g.txt", "سلام دنیا\nline 2\n".encode()),
        ("h.csv", b"name,size\nfoo,1\n"),
        ("i.json", b'{"a": [1, 2, 3]}'),
    ]:
        pre, deep = check(tmp_path, name, data, pol)
        assert pre.status == ValidationStatus.VALID, (name, pre.reason)
        assert deep.status == ValidationStatus.VALID, (name, deep.reason)
        assert not deep.active_content


def test_macros_and_scripts_are_blocked_by_default(tmp_path: Path):
    pol = policy(["docx", "pdf", "doc", "rtf", "csv", "xlsx"])
    cases = [
        ("macro.docx", make_docx({"word/vbaProject.bin": b"\xd0\xcf\x11\xe0junk"}), "VBA"),
        ("dde.docx", make_docx({"word/document.xml": b"<w:document>DDEAUTO c:\\\\windows\\\\cmd.exe</w:document>"}), "DDE"),
        ("remote.docx", make_docx({"word/_rels/settings.xml.rels":
                                   b'<Relationship Type="attachedTemplate" Target="http://x/t.dotm" TargetMode="External"/>'}),
         "Remote"),
        ("exe.xlsx", make_docx({"xl/embeddings/oleObject1.bin": b"MZ\x90\x00payload"}, main="xl/workbook.xml"), "Executable"),
        ("js.pdf", make_pdf(b"/OpenAction << /S /JavaScript /JS (app.alert(1)) >> "), "JavaScript"),
        ("hidden.pdf", make_pdf(compressed_js=True), "JavaScript"),
        ("hexname.pdf", make_pdf(b"/OpenAction << /S /J#61vaScript /JS (x) >> "), "JavaScript"),
        ("launch.pdf", make_pdf(b"/OpenAction << /S /Launch /F (cmd.exe) >> "), "Launch"),
        ("vba.doc", make_ole(["WordDocument", "Macros", "VBA"]), "VBA"),
        ("ole.rtf", b"{\\rtf1 {\\object\\objemb {\\*\\objdata 0105}}}", "OLE"),
        ("inj.csv", b"name,cmd\nx,=cmd|' /C calc'!A0\n", "formula"),
    ]
    for name, data, word in cases:
        pre, deep = check(tmp_path, name, data, pol)
        assert pre.status == ValidationStatus.BLOCKED_POLICY, (name, pre.status, pre.reason)
        assert deep.status == ValidationStatus.BLOCKED_POLICY, (name, deep.reason)
        assert any(word.lower() in f.lower() for f in deep.active_content or []), (name, deep.active_content)


def test_role_can_allow_active_content(tmp_path: Path):
    pre, deep = check(tmp_path, "macro.docx", make_docx({"word/vbaProject.bin": b"x"}), policy(["docx"], "allow"))
    assert pre.status == ValidationStatus.VALID and deep.status == ValidationStatus.VALID
    assert deep.active_content and "allowed active content" in deep.reason


def test_disguised_documents_are_spoofs(tmp_path: Path):
    pol = policy(["docx", "doc", "pdf", "json", "odt"])
    jar = io.BytesIO()
    with zipfile.ZipFile(jar, "w") as z:
        z.writestr("META-INF/MANIFEST.MF", "Main-Class: Evil")
        z.writestr("Evil.class", b"\xca\xfe\xba\xbe")
    msi = make_ole(["\x05SummaryInformation", "!_StringData"])  # an installer, not a Word file
    for name, data in [("jar.docx", jar.getvalue()), ("setup.doc", msi), ("exe.pdf", b"MZ\x90\x00"),
                       ("poly.pdf", make_pdf() + b"PK\x03\x04\x14\x00" + b"A" * 200)]:
        pre, deep = check(tmp_path, name, data, pol)
        assert ValidationStatus.SPOOFED in (pre.status, deep.status), (name, pre.reason, deep.reason)
    # 2.11: inert look-alikes are not disguised: broken JSON is still text, a Word file named .odt is a Word file
    for name, data, code in [("bad.json", b'{"a": ', "text_variant"), ("x.odt", make_docx(), "renamed")]:
        pre, deep = check(tmp_path, name, data, pol)
        assert deep.status == ValidationStatus.VALID and deep.note_code == code, (name, deep.reason, deep.note)


def test_zip_bomb_and_path_traversal_in_office_container(tmp_path: Path):
    bomb = make_docx({"word/media/zero.bin": b"\x00" * (20 * 1024 * 1024)})
    assert "zip bomb" in (documents.check_document_structure("docx", _w(tmp_path, "b.docx", bomb)) or "")
    trav = make_docx({"../../etc/evil": b"x"})
    assert "Unsafe path" in (documents.check_document_structure("docx", _w(tmp_path, "t.docx", trav)) or "")


def _w(tmp_path: Path, name: str, data: bytes) -> Path:
    p = tmp_path / name
    p.write_bytes(data)
    return p


def test_legacy_persian_text_is_accepted_and_binary_is_not(tmp_path: Path):
    assert documents.check_document_structure("txt", _w(tmp_path, "fa.txt", "سلام".encode("cp1256"))) is None
    assert documents.check_document_structure("txt", _w(tmp_path, "bin.txt", b"ab\x01\x02cd")) is not None


def test_camera_card_metadata_is_verifiable():
    assert check_header("bdm", b"INDX0100" + b"\x00" * 20)[0]
    assert check_header("mpl", b"MPLS0200" + b"\x00" * 20)[0]
    assert check_header("cpi", b"HDMV0100" + b"\x00" * 20)[0]
    assert not check_header("bdm", b"MZ\x90\x00" + b"\x00" * 20)[0]
    groups = {f["ext"]: f["group"] for f in format_catalog()}
    assert groups["bdm"] == "camera" and groups["docx"] == "office" and groups["csv"] == "data"


# ------------------------------------------------------------------ custom formats
def test_custom_signature_format(tmp_path: Path):
    set_custom_formats([CustomFormat("dwgx", "CAD", "signature", [{"offset": 0, "hex": "41433130"}])])
    try:
        assert "dwgx" in supported_extensions()
        pol = policy(["dwgx"])
        ok, _ = check(tmp_path, "plan.dwgx", b"AC1032" + b"\x00" * 50, pol)
        assert ok.status == ValidationStatus.VALID
        bad, _ = check(tmp_path, "fake.dwgx", b"XXXX" + b"\x00" * 50, pol)
        assert bad.status == ValidationStatus.BLOCKED_POLICY and bad.verdict == "damaged"  # 2.11: unknown != disguised
        exe, _ = check(tmp_path, "evil.dwgx", b"MZ\x90\x00" + b"\x00" * 50, pol)
        assert exe.status == ValidationStatus.SPOOFED
    finally:
        set_custom_formats([])


def test_custom_format_api(env_ctx):
    client: TestClient = env_ctx["client"]
    hdr = _login(client, "admin", "AdminPass123!")
    assert client.post("/api/admin/custom-formats", headers=hdr, json={"ext": "exe", "signatures": [{"hex": "4d5a"}]}).status_code == 400
    assert client.post("/api/admin/custom-formats", headers=hdr, json={"ext": "pdf", "signatures": [{"hex": "2550"}]}).status_code == 409
    assert client.post("/api/admin/custom-formats", headers=hdr, json={"ext": "abc", "signatures": []}).status_code == 400
    r = client.post("/api/admin/custom-formats", headers=hdr,
                    json={"ext": ".KMX", "label": "Customer export", "signatures": [{"offset": 0, "hex": "4B 4D 58 31"}]})
    assert r.status_code == 200, r.text
    fid = r.json()["id"]
    cat = client.get("/api/admin/formats", headers=hdr).json()["formats"]
    assert any(f["ext"] == "kmx" and f["group"] == "custom" and f["check"] == "signature" for f in cat)
    roles = client.get("/api/admin/roles", headers=hdr).json()
    user_role = next(x for x in roles if x["name"] == "user")
    assert client.put(f"/api/admin/roles/{user_role['id']}", headers=hdr,
                      json={"allowed_extensions": user_role["allowed_extensions"] + ["kmx"],
                            "active_content_action": "allow"}).status_code == 200
    lst = client.get("/api/admin/custom-formats", headers=hdr).json()
    assert lst[0]["roles"]
    assert client.delete(f"/api/admin/custom-formats/{fid}", headers=hdr).status_code == 200
    roles = client.get("/api/admin/roles", headers=hdr).json()
    user_role = next(x for x in roles if x["name"] == "user")
    assert "kmx" not in user_role["allowed_extensions"]
    assert user_role["active_content_action"] == "allow"


def test_office_transfer_end_to_end_with_manifest(env_ctx):
    client: TestClient = env_ctx["client"]
    mock_usb: Path = env_ctx["mock_usb"]
    hdr = _login(client, "admin", "AdminPass123!")
    eng = client.post("/api/scanners", headers=hdr, json={
        "name": "AV", "engine_type": "custom_cli", "enabled": True, "required": True,
        "config": {"binary_path": str(env_ctx["mock_av"]), "args": ["{file_path}"], "clean_exit_codes": [0],
                   "infected_exit_codes": [1], "health_args": ["--version"]}})
    assert eng.status_code == 200
    client.post(f"/api/scanners/{eng.json()['id']}/health", headers=hdr)
    r = client.post("/api/admin/roles", headers=hdr, json={
        "name": "office", "display_name": "Office", "allowed_extensions": ["docx", "pdf", "csv"],
        "active_content_action": "block"})
    assert r.status_code == 200, r.text
    assert client.post("/api/auth/users", headers=hdr, json={
        "username": "clerk", "password": "Sx7-paper-Trail!", "display_name": "Clerk", "role": "office"}).status_code == 200
    clerk = _login(client, "clerk", "Sx7-paper-Trail!")
    (mock_usb / "in").mkdir()
    (mock_usb / "in" / "report.docx").write_bytes(make_docx())
    (mock_usb / "in" / "paper.pdf").write_bytes(make_pdf())
    (mock_usb / "in" / "macro.docx").write_bytes(make_docx({"word/vbaProject.bin": b"x"}))
    pre = client.post("/api/usb/devices/mock_usb0/preflight", headers=clerk, json={"selected_paths": ["in"]}).json()
    assert pre["valid_count"] == 2 and pre["blocked_count"] == 1
    assert "محتوای فعال" in pre["blocked_files"][0]["reason"]
    tx = client.post("/api/transfers/start", headers=clerk, json={
        "device_id": "mock_usb0", "destination_id": env_ctx["dest_id"], "project_name": "Docs",
        "selected_paths": ["in/report.docx", "in/paper.pdf"]})
    assert tx.status_code == 200, tx.text
    for _ in range(50):
        st = client.get(f"/api/transfers/{tx.json()['id']}", headers=clerk).json()
        if st["status"] not in ("queued", "pending", "running"):
            break
        time.sleep(0.2)
    assert st["status"] == "completed", st["status_message"]
    manifest = json.loads(next(env_ctx["staging_dir"].rglob("_SCAN_MANIFEST.json")).read_text())
    assert manifest["policy"]["active_content_action"] == "block"
    assert {f["path"] for f in manifest["files"]} == {"in/report.docx", "in/paper.pdf"}
