"""2.7: enterprise formats (CAD, GIS, science, DICOM, mail, certificates, IT, databases), risk levels, templates."""

from __future__ import annotations

import io
import struct
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from backend.app.scanners import catalog
from backend.app.scanners.formats import (
    FORMAT_GROUPS,
    format_catalog,
    role_presets,
    supported_extensions,
)
from backend.app.scanners.validator import ValidationStatus
from tests.test_kiosk_mav import _login
from tests.test_v22_formats import check, policy

V = ValidationStatus.VALID


def _sqlite(pages: int = 2, page: int = 4096) -> bytes:
    hdr = bytearray(100)
    hdr[0:16] = b"SQLite format 3\x00"
    hdr[16:18] = struct.pack(">H", page)
    hdr[24:28] = struct.pack(">I", 1)
    hdr[28:32] = struct.pack(">I", pages)
    hdr[92:96] = struct.pack(">I", 1)
    return bytes(hdr) + b"\x00" * (pages * page - 100)


def _zip(entries: dict[str, bytes], first: str | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        if first:
            z.writestr(zipfile.ZipInfo(first), entries.pop(first))
        for k, v in entries.items():
            z.writestr(k, v)
    return buf.getvalue()


def _shp(size_words: int = 50) -> bytes:
    hdr = bytearray(100)
    hdr[0:4] = b"\x00\x00\x27\x0a"
    hdr[24:28] = struct.pack(">I", size_words)
    hdr[28:32] = struct.pack("<I", 1000)
    return bytes(hdr)


def _dbf(records: int = 2, rlen: int = 10) -> bytes:
    hlen = 33 + 32
    hdr = bytearray(32)
    hdr[0], hdr[1], hdr[2], hdr[3] = 0x03, 124, 12, 7
    hdr[4:8] = struct.pack("<I", records)
    hdr[8:10] = struct.pack("<H", hlen)
    hdr[10:12] = struct.pack("<H", rlen)
    return bytes(hdr) + b"\x00" * (hlen - 32) + b" " * (records * rlen) + b"\x1a"


def _pcap(packets: int = 3) -> bytes:
    out = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHiIII", 2, 4, 0, 0, 65535, 1)
    for _ in range(packets):
        out += struct.pack("<IIII", 0, 0, 60, 60) + b"\x00" * 60
    return out


GOOD: dict[str, bytes] = {
    "dwg": b"AC1032" + b"\x00" * 200,
    "dxf": b"  0\nSECTION\n  2\nHEADER\n  0\nENDSEC\n  0\nEOF\n",
    "step": b"ISO-10303-21;\nHEADER;\nENDSEC;\nDATA;\nENDSEC;\nEND-ISO-10303-21;\n",
    "ifc": b"ISO-10303-21;\nHEADER;\nFILE_SCHEMA(('IFC4'));\nENDSEC;\nEND-ISO-10303-21;\n",
    "stl": b"\x00" * 80 + struct.pack("<I", 1) + b"\x00" * 50,
    "obj": b"# cube\nv 0 0 0\nv 1 0 0\nv 0 1 0\nf 1 2 3\n",
    "3mf": _zip({"3D/3dmodel.model": b"<model/>", "[Content_Types].xml": b"<Types/>"}),
    "glb": b"glTF" + struct.pack("<II", 2, 20) + b"\x00" * 8,
    "gltf": b'{"asset": {"version": "2.0"}}',
    "kml": b'<?xml version="1.0"?><kml xmlns="http://www.opengis.net/kml/2.2"><Document/></kml>',
    "gpx": b'<?xml version="1.0"?><gpx version="1.1"><trk/></gpx>',
    "kmz": _zip({"doc.kml": b"<kml/>"}),
    "shp": _shp(),
    "dbf": _dbf(),
    "prj": b'GEOGCS["WGS 84",DATUM["WGS_1984"]]',
    "gpkg": _sqlite(),
    "sqlite": _sqlite(),
    "h5": b"\x89HDF\r\n\x1a\n" + b"\x00" * 100,
    "parquet": b"PAR1" + b"\x00" * 20 + b"PAR1",
    "npy": b"\x93NUMPY\x01\x00" + struct.pack("<H", 70) + b"{'descr': '<f8', 'fortran_order': False, 'shape': (3,), }".ljust(70) + b"\x00" * 24,
    "dcm": b"\x00" * 128 + b"DICM" + b"\x02\x00" * 20,
    "eml": b"From: a@example.org\r\nTo: b@example.org\r\nSubject: hi\r\n\r\nHello\r\n",
    "ics": b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nEND:VCALENDAR\r\n",
    "vcf": b"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Sara Ahmadi\r\nEND:VCARD\r\n",
    "pem": b"-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIU\n-----END CERTIFICATE-----\n",
    "der": b"\x30\x82\x00\x04" + b"\x02\x01\x01\x00",
    "pcap": _pcap(),
    "evtx": b"ElfFile\x00" + b"\x00" * (4096 - 8) + b"ElfChnk\x00" + b"\x00" * (65536 - 8),
    "sql": b"CREATE TABLE t (id int);\nINSERT INTO t VALUES (1);\n",
    "epub": _zip({"mimetype": b"application/epub+zip", "META-INF/container.xml": b"<container/>"}, first="mimetype"),
    "woff": b"wOFF" + b"\x00\x01\x00\x00" + struct.pack(">I", 44) + b"\x00" * 32,
    "jp2": b"\x00\x00\x00\x0cjP  \r\n\x87\n" + b"\x00" * 40,
}


def test_every_group_format_is_verifiable_and_grouped():
    supported = supported_extensions()
    missing = [e for exts in FORMAT_GROUPS.values() for e in exts if e not in supported and e != "icpf"]
    assert not missing
    groups = {f["ext"]: f["group"] for f in format_catalog()}
    assert groups["dwg"] == "cad" and groups["shp"] == "gis" and groups["dcm"] == "medical"
    assert groups["pcap"] == "it" and groups["pem"] == "certs" and groups["eml"] == "email"
    assert "other" not in groups.values()


def test_genuine_enterprise_files_pass(tmp_path: Path):
    for ext, data in GOOD.items():
        pre, deep = check(tmp_path, f"f.{ext}", data, policy([ext]))
        assert pre.status == V, (ext, pre.reason)
        assert deep.status == V, (ext, deep.reason)


def test_disguised_files_are_caught(tmp_path: Path):
    exe = b"MZ\x90\x00" + b"\x00" * 300
    for ext in ("dwg", "step", "shp", "sqlite", "h5", "dcm", "pcap", "evtx", "stl", "pem"):
        pre, _ = check(tmp_path, f"evil.{ext}", exe, policy([ext]))
        assert pre.status == ValidationStatus.SPOOFED, (ext, pre.status)
    # a PDF renamed to .dwg
    pre, _ = check(tmp_path, "x.dwg", b"%PDF-1.7\n" + b"\x00" * 50, policy(["dwg"]))
    assert pre.status == ValidationStatus.SPOOFED


def test_declared_lengths_must_match(tmp_path: Path):
    def deep(ext: str, data: bytes):
        res = check(tmp_path, f"t.{ext}", data, policy([ext]))[1]
        # 2.11: a length that does not fit means cut short or bytes added: never transferred, reported as damaged
        assert res.status == ValidationStatus.BLOCKED_POLICY, (ext, res.reason)
        return res

    assert deep("stl", GOOD["stl"] + b"PAYLOAD").verdict == "damaged"
    assert deep("shp", _shp() + b"X").verdict == "damaged"
    assert deep("dbf", _dbf() + b"hidden payload").verdict == "damaged"
    assert deep("sqlite", _sqlite() + b"tail").verdict == "damaged"
    assert deep("parquet", b"PAR1" + b"\x00" * 20).verdict == "damaged"
    assert deep("glb", b"glTF" + struct.pack("<II", 2, 99) + b"\x00" * 8).verdict == "damaged"
    assert deep("der", b"\x30\x82\x00\x04\x02\x01\x01\x00EXTRA").verdict == "damaged"
    assert deep("pcap", _pcap()[:-10]).verdict == "damaged"


def test_dicom_preamble_polyglot_is_rejected(tmp_path: Path):
    data = b"MZ" + b"\x00" * 126 + b"DICM" + b"\x00" * 40
    pre, deep = check(tmp_path, "scan.dcm", data, policy(["dcm"]))
    assert pre.status == ValidationStatus.SPOOFED


def test_zip_based_container_with_program_inside_is_rejected(tmp_path: Path):
    bad = _zip({"3D/3dmodel.model": b"<model/>", "tool.exe": b"MZ\x90\x00" + b"\x00" * 64})
    _, deep = check(tmp_path, "part.3mf", bad, policy(["3mf"]))
    assert deep.status == ValidationStatus.SPOOFED
    fake_epub = _zip({"mimetype": b"application/zip", "a.txt": b"x"}, first="mimetype")
    _, deep = check(tmp_path, "book.epub", fake_epub, policy(["epub"]))
    assert deep.status == ValidationStatus.SPOOFED


def test_risky_contents_follow_the_active_content_rule(tmp_path: Path):
    key = b"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n"
    pre, _ = check(tmp_path, "k.pem", key, policy(["pem"]))
    assert pre.status == ValidationStatus.BLOCKED_POLICY and "Private key" in " ".join(pre.active_content or [])
    pre, _ = check(tmp_path, "k.pem", key, policy(["pem"], active="allow"))
    assert pre.status == V and pre.active_content

    mail = (b"From: x@example.org\r\nSubject: invoice\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n"
            b"Content-Disposition: attachment; filename=\"invoice.exe\"\r\n\r\nTVqQ\r\n--b--\r\n")
    pre, _ = check(tmp_path, "m.eml", mail, policy(["eml"]))
    assert pre.status == ValidationStatus.BLOCKED_POLICY

    pickled = b"\x93NUMPY\x01\x00" + struct.pack("<H", 70) + b"{'descr': '|O', 'fortran_order': False, 'shape': (3,), }".ljust(70)
    pre, _ = check(tmp_path, "a.npy", pickled + b"\x80\x04", policy(["npy"]))
    assert pre.status == ValidationStatus.BLOCKED_POLICY

    access = b"\x00\x01\x00\x00Standard ACE DB\x00" + b"\x00" * 200
    pre, _ = check(tmp_path, "d.accdb", access, policy(["accdb"]))
    assert pre.status == ValidationStatus.BLOCKED_POLICY


def test_risk_levels_and_templates():
    risk = {f["ext"]: f["risk"] for f in format_catalog()}
    assert risk["jpg"] == "low" and risk["docx"] == "medium" and risk["docm"] == "high"
    assert risk["pfx"] == "high" and risk["accdb"] == "high" and risk["dwg"] == "low"
    presets = {p["id"]: set(p["formats"]) for p in role_presets()}
    assert {"media", "office", "engineering", "gis", "it", "research", "medical"} <= set(presets)
    for pid, exts in presets.items():
        assert exts, pid
        assert not (exts & catalog.HIGH_RISK), pid
        assert exts <= supported_extensions(), pid
    assert {"dwg", "step", "stl", "pdf"} <= presets["engineering"]
    assert {"shp", "dbf", "shx", "prj", "kml"} <= presets["gis"]


def test_catalog_api_and_high_risk_audit(env_ctx):
    from backend.app.db import AuditLog, get_session_factory

    client: TestClient = env_ctx["client"]
    hdr = _login(client, "admin", "AdminPass123!")
    cat = client.get("/api/admin/formats", headers=hdr).json()
    assert cat["presets"] and any(f.get("name") == "AutoCAD drawing" for f in cat["formats"])
    eng = next(p for p in cat["presets"] if p["id"] == "engineering")
    r = client.post("/api/admin/roles", headers=hdr, json={"name": "engineers", "allowed_extensions": eng["formats"]})
    assert r.status_code == 200, r.text
    rid = r.json()["id"]
    r = client.put(f"/api/admin/roles/{rid}", headers=hdr, json={"allowed_extensions": eng["formats"] + ["accdb"]})
    assert r.status_code == 200
    with get_session_factory()() as db:
        ev = db.query(AuditLog).filter(AuditLog.action == "admin.role_high_risk_formats").all()
    assert ev and "accdb" in ev[-1].details_json


def test_existing_roles_are_unchanged_by_the_bigger_catalog(env_ctx):
    """No migration: a role keeps exactly the formats it had; new formats start unticked."""
    client: TestClient = env_ctx["client"]
    hdr = _login(client, "admin", "AdminPass123!")
    user_role = next(x for x in client.get("/api/admin/roles", headers=hdr).json() if x["name"] == "user")
    assert "dwg" not in user_role["allowed_extensions"] and "jpg" in user_role["allowed_extensions"]
