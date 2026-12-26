"""2.7: content checks for enterprise file families beyond media and office.

Engineering/CAD, maps (GIS), science, medical images (DICOM), e-mail and calendars, certificates, IT logs and
network captures, databases, e-books, design files and fonts. Every format here has a positive content check:
a header check on the first 1 KiB (pre-flight) and, where the format allows it, a bounded structure check on
the scratch copy (declared lengths must match the file, containers are walked, text must be text). As with
the office documents, findings that make a genuine file risky (a private key, macros in an Access database,
Python objects in a NumPy file, a dangerous e-mail attachment) are reported as *active content*, which the
role blocks by default.

All checks are read-only, bounded and offline (Python standard library + defusedxml only).
"""

from __future__ import annotations

import json
import re
import struct
import zipfile
from collections.abc import Iterator
from email.header import decode_header, make_header
from email.parser import BytesParser
from email.policy import compat32
from email.utils import collapse_rfc2231_value
from pathlib import Path

# ---------------------------------------------------------------------------------------------
# Families (extension -> kind)
# ---------------------------------------------------------------------------------------------
CAD_TEXT = {"dxf", "step", "stp", "p21", "ifc", "iges", "igs", "obj", "gbr", "ger", "drl", "xln"}
CAD_BIN = {"dwg", "dwf", "stl", "3mf", "glb", "gltf", "fbx", "ply"}
GIS = {"kml", "kmz", "gpx", "shp", "shx", "dbf", "prj", "cpg", "gpkg", "mbtiles"}
SCIENCE = {"h5", "hdf5", "he5", "nc", "fits", "fit", "fts", "mat", "npy", "parquet", "avro", "jsonl", "ndjson"}
MEDICAL = {"dcm", "dicom"}
MAIL = {"eml", "mbox", "ics", "vcf"}
CERTS = {"pem", "crt", "cer", "der", "csr", "crl", "p7b", "p7c", "p12", "pfx"}
ITOPS = {"pcap", "pcapng", "evtx", "sql", "toml", "properties", "rst"}
DATABASE = {"sqlite", "sqlite3", "mdb", "accdb"}
EBOOK = {"epub"}
DESIGN = {"ai", "indd", "ttf", "otf", "woff", "woff2"}
IMAGES = {"jp2", "j2k", "jxl", "ico", "exr", "dpx"}

ALL_EXTS = CAD_TEXT | CAD_BIN | GIS | SCIENCE | MEDICAL | MAIL | CERTS | ITOPS | DATABASE | EBOOK | DESIGN | IMAGES

ZIP_BASED = {"3mf": "3D/3dmodel.model", "kmz": None, "epub": "mimetype"}
SQLITE_EXTS = {"sqlite", "sqlite3", "gpkg", "mbtiles"}
PLAIN_TEXT = {"prj", "cpg", "sql", "toml", "properties", "rst", "gbr", "ger", "drl", "xln", "obj", "step", "stp",
              "p21", "ifc", "iges", "igs", "dxf", "eml", "mbox", "ics", "vcf", "jsonl", "ndjson", "gltf", "pem",
              "csr", "kml", "gpx"}
# Files that are only plain text when the first bytes say so (PEM certificates may also be binary DER).
MAYBE_TEXT = {"crt", "cer", "crl"}
ASN1_EXTS = {"der", "crt", "cer", "crl", "p7b", "p7c", "p12", "pfx"}

# Formats whose whole structure is walked on the scratch copy (the rest get the header check + antivirus).
DEEP_EXTS = (PLAIN_TEXT | ASN1_EXTS | set(ZIP_BASED) | SQLITE_EXTS
             | {"stl", "glb", "shp", "shx", "dbf", "parquet", "npy", "pcap", "pcapng", "evtx", "dcm", "dicom",
                "woff", "woff2", "ai"})

DANGEROUS_PREFIXES = (b"MZ", b"\x7fELF", b"#!", b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa",
                      b"PK\x03\x04", b"Rar!", b"7z\xbc\xaf")
DANGEROUS_ATTACHMENT = re.compile(
    r"\.(exe|dll|scr|com|pif|cpl|msi|msp|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|jar|lnk|reg|iso|img|vhdx?|"
    r"docm|xlsm|pptm|dotm|xlam|one|chm|application|appx|msix)[\s.]*$", re.IGNORECASE)

MAX_TEXT_BYTES = 2 * 1024 * 1024 * 1024
MAX_XML_BYTES = 256 * 1024 * 1024
MAX_JSON_BYTES = 256 * 1024 * 1024
MAX_WALK_RECORDS = 20_000_000

PCAP_MAGICS = (b"\xa1\xb2\xc3\xd4", b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x4d\x3c\xb2\xa1")
WKT_ROOTS = (b"PROJCS", b"GEOGCS", b"GEOCCS", b"COMPD_CS", b"LOCAL_CS", b"VERT_CS", b"PROJCRS", b"GEOGCRS",
             b"GEODCRS", b"COMPOUNDCRS", b"VERTCRS", b"ENGCRS", b"BOUNDCRS")
OBJ_KEYWORDS = (b"#", b"v ", b"vt ", b"vn ", b"vp ", b"f ", b"o ", b"g ", b"s ", b"l ", b"p ", b"mtllib", b"usemtl",
                b"cstype", b"\n", b"\r")
DBF_VERSIONS = {0x02, 0x03, 0x04, 0x05, 0x30, 0x31, 0x32, 0x43, 0x63, 0x83, 0x8B, 0x8E, 0xCB, 0xF5, 0xFB}


def _danger(text: str) -> str:
    from backend.app.scanners.filetype import danger

    return danger(text)


def _strip_bom(data: bytes) -> bytes:
    for bom in (b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff"):
        if data.startswith(bom):
            return data[len(bom):]
    return data


def _is_text(head: bytes) -> bool:
    from backend.app.scanners import filetype

    return filetype.text_encoding(head) is not None


def _first_line(head: bytes) -> bytes:
    return _strip_bom(head).lstrip().split(b"\n", 1)[0].rstrip(b"\r")


def _asn1_len(head: bytes) -> tuple[int, int] | None:
    """(header_length, content_length) of a DER SEQUENCE at offset 0, or None."""
    if len(head) < 2 or head[0] != 0x30:
        return None
    b = head[1]
    if b < 0x80:
        return 2, b
    n = b & 0x7F
    if n == 0 or n > 4 or len(head) < 2 + n:
        return None
    return 2 + n, int.from_bytes(head[2:2 + n], "big")


# ---------------------------------------------------------------------------------------------
# Header checks (first 1 KiB): (ok, hint)
# ---------------------------------------------------------------------------------------------
def header_ok(ext: str, head: bytes) -> tuple[bool, str]:
    line = _first_line(head)
    body = _strip_bom(head).lstrip()
    if ext in PLAIN_TEXT and not _is_text(head):
        return False, "Binary data in a text file"
    if ext == "dwg":
        return bool(re.match(rb"AC(1\.[0-9]{2}|2\.[0-9]{2}|10[0-9]{2})", head[:6])), "Expected AutoCAD DWG header (AC10xx)"
    if ext == "dxf":
        ok = head.startswith(b"AutoCAD Binary DXF\r\n\x1a\x00") or line.strip() in (b"0", b"999")
        return ok, "Expected DXF (group code 0 / 999 or binary DXF sentinel)"
    if ext in ("step", "stp", "p21", "ifc"):
        return body.startswith(b"ISO-10303-21;"), "Expected STEP/IFC header (ISO-10303-21;)"
    if ext in ("iges", "igs"):
        return len(line) >= 73 and line[72:73] in (b"S", b"G"), "Expected IGES start section (column 73 = S)"
    if ext == "obj":
        return body.startswith(OBJ_KEYWORDS) or body == b"", "Expected Wavefront OBJ text (v / f / # lines)"
    if ext in ("gbr", "ger"):
        return body.startswith((b"G04", b"%FS", b"%MO", b"%TF", b"G75", b"G01", b"%")), "Expected Gerber (RS-274X) text"
    if ext in ("drl", "xln"):
        return b"M48" in head[:256] or body.startswith((b";", b"%")), "Expected Excellon drill file (M48)"
    if ext == "dwf":
        return head.startswith((b"(DWF V", b"PK\x03\x04")), "Expected Autodesk DWF header"
    if ext == "stl":
        if head.startswith(b"solid") and _is_text(head):
            return True, ""
        return len(head) >= 84, "Expected STL (ASCII 'solid' or binary triangle table)"
    if ext in ZIP_BASED:
        return head.startswith(b"PK\x03\x04"), f"Expected ZIP-based .{ext} container"
    if ext == "glb":
        return head.startswith(b"glTF") and len(head) >= 12, "Expected binary glTF (glTF magic)"
    if ext == "gltf":
        return body.startswith(b"{"), "Expected glTF JSON"
    if ext == "fbx":
        return head.startswith(b"Kaydara FBX Binary  \x00") or body.startswith((b"; FBX", b"FBXHeaderExtension")), "Expected Autodesk FBX header"
    if ext == "ply":
        return head.startswith((b"ply\n", b"ply\r\n")), "Expected PLY header ('ply')"
    if ext == "kml":
        return body.startswith(b"<") and b"<kml" in head, "Expected KML (XML with a <kml> root)"
    if ext == "gpx":
        return body.startswith(b"<") and b"<gpx" in head, "Expected GPX (XML with a <gpx> root)"
    if ext in ("shp", "shx"):
        return head.startswith(b"\x00\x00\x27\x0a") and len(head) >= 100, "Expected ESRI shapefile header (9994)"
    if ext == "dbf":
        return len(head) >= 32 and head[0] in DBF_VERSIONS and 1 <= head[2] <= 12 and 1 <= head[3] <= 31, "Expected dBASE table header"
    if ext == "prj":
        return body.upper().startswith(WKT_ROOTS), "Expected a WKT projection (PROJCS / GEOGCS …)"
    if ext == "cpg":
        return len(head) <= 64 and bool(re.fullmatch(rb"[A-Za-z0-9_\-. ]+\s*", body or b"x")), "Expected a code page name"
    if ext in SQLITE_EXTS:
        return head.startswith(b"SQLite format 3\x00"), "Expected SQLite database header"
    if ext in ("mdb", "accdb"):
        return head[4:19] in (b"Standard Jet DB", b"Standard ACE DB"), "Expected Microsoft Access database header"
    if ext in ("h5", "hdf5", "he5"):
        return head.startswith(b"\x89HDF\r\n\x1a\n"), "Expected HDF5 signature"
    if ext == "nc":
        return head.startswith((b"CDF\x01", b"CDF\x02", b"CDF\x05", b"\x89HDF\r\n\x1a\n")), "Expected NetCDF (CDF/HDF5) signature"
    if ext in ("fits", "fit", "fts"):
        return head.startswith(b"SIMPLE  ="), "Expected FITS header (SIMPLE  =)"
    if ext == "mat":
        return head.startswith((b"MATLAB 5.0 MAT-file", b"MATLAB 7.3 MAT-file")), "Expected MATLAB MAT-file header"
    if ext == "npy":
        return head.startswith(b"\x93NUMPY"), "Expected NumPy .npy header"
    if ext == "parquet":
        return head.startswith(b"PAR1"), "Expected Apache Parquet header (PAR1)"
    if ext == "avro":
        return head.startswith(b"Obj\x01"), "Expected Avro object container (Obj\\x01)"
    if ext in ("jsonl", "ndjson"):
        return body[:1] in (b"{", b"[", b""), "Expected one JSON value per line"
    if ext in MEDICAL:
        if len(head) < 132 or head[128:132] != b"DICM":
            return False, "Expected DICOM (DICM after the 128-byte preamble)"
        if head[:128].startswith(DANGEROUS_PREFIXES):
            return False, "DICOM preamble holds a program (PE/ELF/ZIP polyglot)"
        return True, ""
    if ext == "eml":
        return bool(re.match(rb"(?:From |[A-Za-z0-9-]+:)", body)), "Expected an e-mail header line"
    if ext == "mbox":
        return body.startswith(b"From "), "Expected mbox ('From ' separator)"
    if ext == "ics":
        return body.upper().startswith(b"BEGIN:VCALENDAR"), "Expected iCalendar (BEGIN:VCALENDAR)"
    if ext == "vcf":
        return body.upper().startswith(b"BEGIN:VCARD"), "Expected vCard (BEGIN:VCARD)"
    if ext in ("pem", "csr"):
        return body.startswith(b"-----BEGIN "), "Expected PEM text (-----BEGIN …)"
    if ext in ASN1_EXTS:
        if ext in MAYBE_TEXT and body.startswith(b"-----BEGIN "):
            return True, ""
        return _asn1_len(head) is not None, "Expected DER-encoded certificate data (ASN.1 SEQUENCE)"
    if ext == "pcap":
        return head[:4] in PCAP_MAGICS and len(head) >= 24, "Expected libpcap capture header"
    if ext == "pcapng":
        return head.startswith(b"\x0a\x0d\x0d\x0a") and len(head) >= 28, "Expected pcapng section header block"
    if ext == "evtx":
        return head.startswith(b"ElfFile\x00"), "Expected Windows event log (ElfFile)"
    if ext in ("sql", "toml", "properties", "rst"):
        return True, ""
    if ext == "ai":
        return head.startswith(b"%PDF-"), "Expected PDF-compatible Illustrator file (%PDF-)"
    if ext == "indd":
        return head.startswith(bytes.fromhex("0606edf5d81d46e5bd31efe7fe74b71d")), "Expected Adobe InDesign header"
    if ext == "ttf":
        return head[:4] in (b"\x00\x01\x00\x00", b"true", b"ttcf"), "Expected TrueType font header"
    if ext == "otf":
        return head[:4] in (b"OTTO", b"\x00\x01\x00\x00"), "Expected OpenType font header"
    if ext == "woff":
        return head.startswith(b"wOFF"), "Expected WOFF font header"
    if ext == "woff2":
        return head.startswith(b"wOF2"), "Expected WOFF2 font header"
    if ext == "jp2":
        return head.startswith(b"\x00\x00\x00\x0cjP  \r\n\x87\n"), "Expected JPEG 2000 (jP signature box)"
    if ext == "j2k":
        return head.startswith(b"\xff\x4f\xff\x51"), "Expected JPEG 2000 codestream (SOC/SIZ)"
    if ext == "jxl":
        return head.startswith((b"\xff\x0a", b"\x00\x00\x00\x0cJXL \r\n\x87\n")), "Expected JPEG XL signature"
    if ext == "ico":
        return head[:4] in (b"\x00\x00\x01\x00", b"\x00\x00\x02\x00") and len(head) >= 22, "Expected Windows icon header"
    if ext == "exr":
        return head.startswith(b"\x76\x2f\x31\x01"), "Expected OpenEXR magic"
    if ext == "dpx":
        return head[:4] in (b"SDPX", b"XPDS"), "Expected DPX header (SDPX)"
    return False, f"No content validator exists for '.{ext}'"


# ---------------------------------------------------------------------------------------------
# Structure checks on the scratch copy: None = OK, else the reason
# ---------------------------------------------------------------------------------------------
def _text_problem(path: Path, size: int) -> str | None:
    from backend.app.scanners import documents

    if size > MAX_TEXT_BYTES:
        return "Text file larger than the inspection limit"
    return documents.check_document_structure("txt", path, True)


def _xml_problem(path: Path, size: int, root: str) -> str | None:
    if size > MAX_XML_BYTES:
        return "XML file larger than the inspection limit"
    raw = path.read_bytes()
    try:
        from defusedxml import ElementTree as DET
        from defusedxml.common import DefusedXmlException

        try:
            tree = DET.fromstring(raw, forbid_dtd=True, forbid_entities=True, forbid_external=True)
        except DefusedXmlException as exc:
            return _danger(f"Unsafe XML construct: {exc.__class__.__name__}")
    except Exception as exc:
        return f"Malformed XML: {str(exc)[:120]}"
    if tree.tag.rsplit("}", 1)[-1] != root:
        return f"XML root is not <{root}>"
    low = raw.lower()
    for needle in (b"<script", b"javascript:", b"<?php", b"<xsl:"):
        if needle in low:
            return _danger(f"Active content ({needle.decode()}) inside the XML file")
    return None


def _json_problem(path: Path, size: int, lines: bool) -> str | None:
    from backend.app.scanners import documents

    if size > MAX_JSON_BYTES:
        return "JSON larger than the inspection limit"
    try:
        text = "".join(documents._iter_text(path))
    except UnicodeDecodeError:
        return "Not valid text"
    try:
        if lines:
            for _n, ln in enumerate(text.splitlines(), 1):
                if ln.strip():
                    json.loads(ln)
            return None
        data = json.loads(text)
    except (ValueError, RecursionError) as exc:
        return f"Invalid JSON: {str(exc)[:120]}"
    if not isinstance(data, dict) or "asset" not in data:
        return "glTF JSON has no 'asset' object"
    return None


def _zip_problem(ext: str, path: Path, size: int, reject_trailing: bool) -> str | None:
    from backend.app.scanners import documents

    zf, problem = documents._open_zip(path)
    if problem or zf is None:
        return problem
    with zf:
        infos = zf.infolist()
        names = [i.filename for i in infos]
        if any(i.flag_bits & 0x1 for i in infos):
            return _danger(f"Encrypted entries inside the .{ext} container")
        need = ZIP_BASED[ext]
        if ext == "epub":
            if not infos or infos[0].filename != "mimetype" or zf.read("mimetype").strip() != b"application/epub+zip":
                return "EPUB must start with mimetype 'application/epub+zip'"
        elif ext == "kmz":
            if not any(n.lower().endswith(".kml") for n in names):
                return "KMZ holds no .kml file"
        elif need and need not in names:
            return f".{ext} container has no {need}"
        for info in infos:
            if info.is_dir():
                continue
            with zf.open(info) as member:
                head = member.read(8)
            if head.startswith(DANGEROUS_PREFIXES):
                return _danger(f"Program or nested archive inside the .{ext} container: {info.filename}")
        bad = zf.testzip()
        if bad:
            return f"CRC error in entry {bad}"
    return documents._zip_trailing_problem(path, size, reject_trailing)


def _sqlite_problem(path: Path, size: int) -> str | None:
    with path.open("rb") as f:
        hdr = f.read(100)
    if len(hdr) < 100:
        return "Truncated SQLite header"
    page = struct.unpack(">H", hdr[16:18])[0]
    page = 65536 if page == 1 else page
    if page < 512 or page & (page - 1):
        return "Invalid SQLite page size"
    if size % page:
        return "SQLite file size is not a whole number of pages (truncated or data appended)"
    pages = struct.unpack(">I", hdr[28:32])[0]
    if pages and struct.unpack(">I", hdr[24:28])[0] == struct.unpack(">I", hdr[92:96])[0] and pages * page != size:
        return "SQLite header page count does not match the file size"
    return None


def _stl_problem(path: Path, size: int) -> str | None:
    with path.open("rb") as f:
        head = f.read(84)
    if size >= 84:
        n = struct.unpack("<I", head[80:84])[0]
        if 84 + 50 * n == size:
            return None
    if head.startswith(b"solid"):
        problem = _text_problem(path, size)
        if problem:
            return problem
        with path.open("rb") as f:
            f.seek(max(0, size - 4096))
            if b"endsolid" not in f.read():
                return "ASCII STL has no 'endsolid'"
        return None
    return "Binary STL size does not match its triangle count"


def _shp_problem(path: Path, size: int) -> str | None:
    with path.open("rb") as f:
        hdr = f.read(100)
    words = struct.unpack(">I", hdr[24:28])[0]
    version = struct.unpack("<I", hdr[28:32])[0]
    if version != 1000:
        return "Shapefile version is not 1000"
    if words * 2 != size:
        return "Shapefile length in the header does not match the file size"
    return None


def _dbf_problem(path: Path, size: int) -> str | None:
    with path.open("rb") as f:
        hdr = f.read(32)
    records = struct.unpack("<I", hdr[4:8])[0]
    hlen = struct.unpack("<H", hdr[8:10])[0]
    rlen = struct.unpack("<H", hdr[10:12])[0]
    if hlen < 33 or rlen < 1:
        return "Invalid dBASE header lengths"
    expected = hlen + records * rlen
    if size < expected or size - expected > 1:
        return "dBASE table size does not match its record count (truncated or data appended)"
    return None


def _glb_problem(path: Path, size: int) -> str | None:
    with path.open("rb") as f:
        hdr = f.read(12)
    if struct.unpack("<I", hdr[8:12])[0] != size:
        return "glTF binary length does not match the file size"
    return None


def _woff_problem(path: Path, size: int) -> str | None:
    with path.open("rb") as f:
        hdr = f.read(12)
    if struct.unpack(">I", hdr[8:12])[0] != size:
        return "Font length in the header does not match the file size"
    return None


def _parquet_problem(path: Path, size: int) -> str | None:
    if size < 12:
        return "Truncated Parquet file"
    with path.open("rb") as f:
        f.seek(size - 4)
        if f.read(4) != b"PAR1":
            return "Parquet file does not end with PAR1 (truncated or data appended)"
    return None


def _npy_header(path: Path) -> dict | str:
    with path.open("rb") as f:
        pre = f.read(10)
        if len(pre) < 10:
            return "Truncated NumPy header"
        major = pre[6]
        if major == 1:
            hlen = struct.unpack("<H", pre[8:10])[0]
        else:
            pre += f.read(2)
            hlen = struct.unpack("<I", pre[8:12])[0]
        if hlen > 1 << 20:
            return "NumPy header too large"
        text = f.read(hlen).decode("latin-1", "replace")
    m = re.search(r"'descr'\s*:\s*('[^']*'|\[)", text)
    if not m or "'shape'" not in text:
        return "NumPy header has no descr/shape"
    return {"descr": m.group(1), "raw": text}


def _pcap_problem(path: Path, size: int) -> str | None:
    with path.open("rb") as f:
        hdr = f.read(24)
        endian = "<" if hdr[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        snap = struct.unpack(endian + "I", hdr[16:20])[0] or 262144
        pos, n = 24, 0
        while pos < size and n < MAX_WALK_RECORDS:
            f.seek(pos)
            rec = f.read(16)
            if len(rec) < 16:
                return "Truncated packet record"
            incl = struct.unpack(endian + "I", rec[8:12])[0]
            if incl > max(snap, 262144):
                return "Packet record longer than the capture's snap length"
            pos += 16 + incl
            n += 1
        if pos > size:
            return "Last packet record is truncated"
    return None


def _pcapng_problem(path: Path, size: int) -> str | None:
    with path.open("rb") as f:
        hdr = f.read(12)
        bom = hdr[8:12]
        endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">" if bom == b"\x1a\x2b\x3c\x4d" else None
        if endian is None:
            return "pcapng byte-order magic missing"
        pos, n = 0, 0
        while pos < size and n < MAX_WALK_RECORDS:
            f.seek(pos)
            blk = f.read(8)
            if len(blk) < 8:
                return "Truncated pcapng block"
            length = struct.unpack(endian + "I", blk[4:8])[0]
            if length < 12 or length % 4 or pos + length > size:
                return "Invalid pcapng block length"
            f.seek(pos + length - 4)
            if struct.unpack(endian + "I", f.read(4))[0] != length:
                return "pcapng block trailer does not match its length"
            pos += length
            n += 1
    return None


def _evtx_problem(path: Path, size: int) -> str | None:
    if size < 4096 or (size - 4096) % 65536:
        return "Windows event log size is not header + whole 64 KiB chunks"
    with path.open("rb") as f:
        f.seek(4096)
        first = f.read(8)
    if size > 4096 and first != b"ElfChnk\x00":
        return "Windows event log chunk signature missing"
    return None


def _asn1_problem(path: Path, size: int) -> str | None:
    with path.open("rb") as f:
        head = f.read(8)
    if head.startswith(b"-----BEGIN "):
        return _text_problem(path, size)
    parsed = _asn1_len(head)
    if parsed is None:
        return "Not DER-encoded data"
    hl, cl = parsed
    if hl + cl != size:
        return "DER length does not match the file size (truncated or data appended)"
    return None


def _dicom_problem(path: Path, size: int) -> str | None:
    with path.open("rb") as f:
        pre = f.read(132)
    if pre[:128].startswith(DANGEROUS_PREFIXES) or pre[:128].lstrip(b"\x00").startswith(DANGEROUS_PREFIXES):
        return _danger("DICOM preamble holds a program (PE/ELF/ZIP polyglot)")
    if pre[128:132] != b"DICM":
        return "DICOM prefix missing"
    return None


def check_structure(ext: str, path: Path, reject_trailing_data: bool = True) -> str | None:
    size = path.stat().st_size
    if size == 0:
        return "Empty file"
    try:
        if ext in ("kml", "gpx"):
            return _text_problem(path, size) or _xml_problem(path, size, ext)
        if ext == "gltf":
            return _json_problem(path, size, lines=False)
        if ext in ("jsonl", "ndjson"):
            return _text_problem(path, size) or _json_problem(path, size, lines=True)
        if ext in ZIP_BASED:
            return _zip_problem(ext, path, size, reject_trailing_data)
        if ext in SQLITE_EXTS:
            return _sqlite_problem(path, size)
        if ext == "stl":
            return _stl_problem(path, size)
        if ext in ("shp", "shx"):
            return _shp_problem(path, size)
        if ext == "dbf":
            return _dbf_problem(path, size)
        if ext == "glb":
            return _glb_problem(path, size)
        if ext in ("woff", "woff2"):
            return _woff_problem(path, size)
        if ext == "parquet":
            return _parquet_problem(path, size)
        if ext == "npy":
            hdr = _npy_header(path)
            return hdr if isinstance(hdr, str) else None
        if ext == "pcap":
            return _pcap_problem(path, size)
        if ext == "pcapng":
            return _pcapng_problem(path, size)
        if ext == "evtx":
            return _evtx_problem(path, size)
        if ext in MEDICAL:
            return _dicom_problem(path, size)
        if ext in ASN1_EXTS:
            return _asn1_problem(path, size)
        if ext == "ai":
            from backend.app.scanners import documents

            return documents.check_document_structure("pdf", path, reject_trailing_data)
        if ext in PLAIN_TEXT:
            return _text_problem(path, size)
    except (OSError, struct.error, ValueError, zipfile.BadZipFile, RuntimeError) as exc:
        return f"Structural validation failed: {exc}"
    return None


# ---------------------------------------------------------------------------------------------
# Active content: genuine files that are still risky (blocked unless the role allows active content)
# ---------------------------------------------------------------------------------------------
def _read_text(path: Path, limit: int = 64 * 1024 * 1024) -> str:
    with path.open("rb") as f:
        raw = f.read(limit)
    try:
        return _strip_bom(raw).decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


MAX_MESSAGE_BYTES = 256 * 1024 * 1024
_BAD_HEADS = (b"MZ", b"\x7fELF", b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa")


def _iter_low_text(path: Path, overlap: int = 4096, chunk: int = 16 * 1024 * 1024) -> Iterator[str]:
    """The whole file in lower case, in pieces that overlap a little (2.17: before, only the first 64 MB counted)."""
    keep = b""
    with path.open("rb") as f:
        while raw := f.read(chunk):
            yield (keep + raw).decode("latin-1").lower()
            keep = raw[-overlap:]


def _messages(path: Path, mbox: bool) -> Iterator[bytes | None]:
    """The messages of an .eml (one) or .mbox (many); None for one too large to inspect."""
    buf: list[bytes] = []
    size = 0
    with path.open("rb") as f:
        blank = True
        for line in iter(lambda: f.readline(1 << 20), b""):
            if mbox and blank and line.startswith(b"From "):
                if buf or size > MAX_MESSAGE_BYTES:
                    yield b"".join(buf) if size <= MAX_MESSAGE_BYTES else None
                buf, size = [], 0
                blank = False
                continue
            blank = not line.strip()
            size += len(line)
            if size > MAX_MESSAGE_BYTES:
                buf = []
            else:
                buf.append(line)
    if buf or size > MAX_MESSAGE_BYTES:
        yield b"".join(buf) if size <= MAX_MESSAGE_BYTES else None


def _mail_name(raw: str) -> str:
    """An attachment name as a mail program shows it: ``=?UTF-8?B?cnVuLmV4ZQ==?=`` is ``run.exe``."""
    try:
        return str(make_header(decode_header(raw))).strip()
    except (ValueError, LookupError, UnicodeError):
        return raw.strip()


def _mail_active(path: Path, mbox: bool) -> list[str]:
    """2.17: every message is parsed like a mail program does (encoded and split attachment names, encoded bodies,
    messages inside messages), and an attachment is also judged by its first bytes, not only by its name."""
    found: list[str] = []
    for raw in _messages(path, mbox):
        if raw is None:
            found.append("E-mail too large to inspect")
            continue
        names: list[str] = [m.group(1) for m in re.finditer(
            r'(?:file)?name\*?=\s*"?([^";\r\n]+)', raw.decode("latin-1"), re.IGNORECASE)] if len(raw) < 8 << 20 else []
        for part in BytesParser(policy=compat32).parsebytes(raw).walk():
            for getter in (part.get_filename, lambda p=part: p.get_param("name")):
                try:
                    val = getter()
                except (ValueError, LookupError, UnicodeError):
                    val = None
                if val:
                    names.append(collapse_rfc2231_value(val) if isinstance(val, tuple) else str(val))
            if part.is_multipart():
                continue
            try:
                body = part.get_payload(decode=True)
            except (ValueError, LookupError):
                body = None
            if not isinstance(body, bytes):
                continue
            if body.startswith(_BAD_HEADS):
                found.append("Program attached to the e-mail")
            if part.get_content_maintype() == "text":
                low = body.replace(b"\0", b"").lower()
                if b"<script" in low or b"javascript:" in low:
                    found.append("Script inside the e-mail body")
        for n in names:
            shown = _mail_name(n)
            if DANGEROUS_ATTACHMENT.search(shown):
                found.append(f"Dangerous attachment ({shown[:80]})")
    return found


def find_active_content(ext: str, path: Path) -> list[str]:
    found: list[str] = []
    try:
        if ext in ("pem", "crt", "cer", "csr"):
            text = _read_text(path)
            if "PRIVATE KEY" in text:
                found.append("Private key inside (a secret, not only a certificate)")
        elif ext in ("p12", "pfx"):
            found.append("PKCS#12 bundle (holds private keys)")
        elif ext in ("mdb", "accdb"):
            found.append("Access database (can hold VBA macros and queries that run code)")
        elif ext == "npy":
            hdr = _npy_header(path)
            if isinstance(hdr, dict) and ("O" in hdr["descr"] or hdr["descr"] == "["):
                found.append("Python objects (pickle) that run code when loaded")
        elif ext in ("eml", "mbox"):
            found.extend(_mail_active(path, ext == "mbox"))
        elif ext == "epub":
            with zipfile.ZipFile(path) as zf:
                for info in zf.infolist():
                    if info.filename.lower().endswith((".xhtml", ".html", ".htm", ".js")) and info.file_size < 32 << 20:
                        data = zf.read(info).lower()
                        if info.filename.lower().endswith(".js") or b"<script" in data:
                            found.append(f"Script inside the e-book ({info.filename})")
                            break
        elif ext == "gltf":
            if any(re.search(r'"uri"\s*:\s*"(?:https?|ftp)://', text) for text in _iter_low_text(path)):
                found.append("Loads files from the internet (external URI)")
        elif ext == "sql":
            for text in _iter_low_text(path):
                for needle, label in (("xp_cmdshell", "Runs operating-system commands (xp_cmdshell)"),
                                      ("load_file(", "Reads server files (LOAD_FILE)"),
                                      ("into outfile", "Writes server files (INTO OUTFILE)")):
                    if needle in text:
                        found.append(label)
                if re.search(r"\bcopy\b[^;]{0,4000}\bfrom\s+program\b", text):
                    found.append("Runs a program (COPY … FROM PROGRAM)")
        elif ext == "ai":
            from backend.app.scanners import documents

            found.extend(documents.find_active_content("pdf", path))
    except (OSError, ValueError, zipfile.BadZipFile, struct.error) as exc:
        return [f"Could not inspect the file: {exc}"]
    return sorted(set(found))
