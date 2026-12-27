"""Office/PDF/text/data validators and active-content detection (2.2: any file type, not only media).

Every check is read-only and bounded (sizes, entry counts, decompressed bytes), so a crafted document cannot
exhaust the kiosk. Two questions are answered separately:

* ``check_document_structure(ext, path)`` – is the file really what its extension says (structure)?
  Returns ``None`` or a reason. A failure here means a disguised or broken file (treated like a spoof).
* ``find_active_content(ext, path)`` – does a genuine document carry active content (macros, JavaScript,
  embedded executables/OLE objects, remote templates, DDE, encryption that hides the content)?
  Returns a list of findings; the role decides whether a finding blocks the file (default: block).
"""

from __future__ import annotations

import base64
import csv
import html
import io
import json
import mmap
import re
import struct
import zipfile
import zlib
from pathlib import Path
from typing import Any

from backend.app.scanners import enterprise, filetype
from backend.app.scanners.filetype import danger, inspect_tail, note

# ---------------------------------------------------------------------------------------------
# Families
# ---------------------------------------------------------------------------------------------
PDF_EXTS = {"pdf"}
OOXML_MAIN_PART = {
    "docx": "word/document.xml", "docm": "word/document.xml", "dotx": "word/document.xml",
    "xlsx": "xl/workbook.xml", "xlsm": "xl/workbook.xml", "xltx": "xl/workbook.xml",
    "pptx": "ppt/presentation.xml", "pptm": "ppt/presentation.xml", "ppsx": "ppt/presentation.xml",
    "vsdx": "visio/document.xml",
    # 2.7: templates and the binary workbook (same containers, same checks)
    "potx": "ppt/presentation.xml", "xlsb": "xl/workbook.bin",
}
OOXML_EXTS = set(OOXML_MAIN_PART)
OOXML_MACRO_EXTS = {"docm", "xlsm", "pptm"}
ODF_MIMES = {
    "odt": "application/vnd.oasis.opendocument.text",
    "ods": "application/vnd.oasis.opendocument.spreadsheet",
    "odp": "application/vnd.oasis.opendocument.presentation",
    "odg": "application/vnd.oasis.opendocument.graphics",
    # 2.7: OpenDocument templates
    "ott": "application/vnd.oasis.opendocument.text-template",
    "ots": "application/vnd.oasis.opendocument.spreadsheet-template",
    "otp": "application/vnd.oasis.opendocument.presentation-template",
}
ODF_EXTS = set(ODF_MIMES)
OLE_REQUIRED_STREAM = {"doc": ("worddocument",), "xls": ("workbook", "book"), "ppt": ("powerpoint document",),
                       "msg": ("__properties_version1.0",), "vsd": ("visiodocument",),
                       # 2.7: legacy templates/shows (same OLE2 streams as their documents)
                       "dot": ("worddocument",), "xlt": ("workbook", "book"), "pot": ("powerpoint document",),
                       "pps": ("powerpoint document",)}
OLE_EXTS = set(OLE_REQUIRED_STREAM)
RTF_EXTS = {"rtf"}
PLAIN_TEXT_EXTS = {"txt", "log", "md", "ini", "cfg", "conf", "yaml", "yml", "tex", "nfo"}
CSV_EXTS = {"csv", "tsv"}
JSON_EXTS = {"json", "geojson"}
DOCUMENT_EXTS = PDF_EXTS | OOXML_EXTS | ODF_EXTS | OLE_EXTS | RTF_EXTS
TEXT_DATA_EXTS = PLAIN_TEXT_EXTS | CSV_EXTS | JSON_EXTS
# 2.7: the enterprise families (CAD, GIS, science, DICOM, mail, certificates, IT, databases, …) share the
# document entry points below, so their risky findings follow the role's "active content" rule too.
ENTERPRISE_EXTS = enterprise.ALL_EXTS
ALL_EXTS = DOCUMENT_EXTS | TEXT_DATA_EXTS | ENTERPRISE_EXTS
ZIP_CONTAINER_EXTS = OOXML_EXTS | ODF_EXTS

MAX_DOCUMENT_BYTES = 2 * 1024 * 1024 * 1024
MAX_TEXT_BYTES = 2 * 1024 * 1024 * 1024
MAX_JSON_BYTES = 256 * 1024 * 1024
MAX_ZIP_ENTRIES = 20000
MAX_ZIP_EXPANDED = 4 * 1024 * 1024 * 1024
MAX_ZIP_RATIO = 250
MAX_PDF_INFLATE = 256 * 1024 * 1024
MAX_PDF_STREAMS = 50000


def header_ok(ext: str, head: bytes) -> tuple[bool, str]:
    """Positive magic-byte check (first 1 KiB) for the document/text families."""
    if ext in ENTERPRISE_EXTS:
        return enterprise.header_ok(ext, head)
    if ext in PDF_EXTS:
        return pdf_header_offset(head) is not None, "Expected PDF header (%PDF-)"
    if ext in ZIP_CONTAINER_EXTS:
        return head.startswith(b"PK\x03\x04"), "Expected ZIP-based office document"
    if ext in OLE_EXTS:
        return head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"), "Expected OLE2 compound document"
    if ext in RTF_EXTS:
        return head.startswith(b"{\\rtf"), "Expected RTF header ({\\rtf)"
    if ext in TEXT_DATA_EXTS:
        # 2.12: UTF-16 without BOM, Ctrl-Z and ANSI colour codes are text too; JSON layout is judged later (a note)
        if filetype.text_encoding(head) is None:
            return False, "Binary data in a text file"
        return True, ""
    return False, f"No content validator exists for '.{ext}'"


def pdf_header_offset(head: bytes) -> int | None:
    """Where %PDF- starts. Readers accept it within the first KiB; the kiosk accepts it at the start or after
    blank lines / a few bytes that are not a program or archive (mail systems and old scanners add them)."""
    i = head.find(b"%PDF-")
    if i < 0 or i >= 1024:
        return None
    if i == 0 or not head[:i].strip(b" \t\r\n\x00\xef\xbb\xbf") or (i <= 16 and not filetype._strong_binary(head[:i])):
        return i
    return None


def _strip_bom(data: bytes) -> bytes:
    for bom in (b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff"):
        if data.startswith(bom):
            return data[len(bom):]
    return data


# ---------------------------------------------------------------------------------------------
# ZIP safety shared by OOXML / ODF (and reused by the archive module)
# ---------------------------------------------------------------------------------------------
# 2.12: the compression ratio only matters for big members (a sheet of repeated values compresses 1000:1).
ZIP_RATIO_MIN_BYTES = 16 * 1024 * 1024


def zip_member_problem(info: zipfile.ZipInfo) -> str | None:
    name = info.filename
    if name.startswith(("/", "\\")) or ".." in Path(name.replace("\\", "/")).parts or ":" in name:
        return danger(f"Unsafe path inside the container: {name}")
    if (info.compress_size and info.file_size > ZIP_RATIO_MIN_BYTES
            and info.file_size / max(1, info.compress_size) > MAX_ZIP_RATIO):
        return danger(f"Suspicious compression ratio for {name} (zip bomb)")
    return None


def _zip_trailing_problem(path: Path, size: int, reject_unknown: bool = True) -> str | None:
    with path.open("rb") as f:
        tail_len = min(size, 65557)
        f.seek(size - tail_len)
        tail = f.read()
    eocd = tail.rfind(b"PK\x05\x06")
    if eocd == -1:
        return "ZIP end-of-central-directory missing"
    comment_len = struct.unpack("<H", tail[eocd + 20: eocd + 22])[0]
    end = size - len(tail) + eocd + 22 + comment_len
    if end < size:
        return inspect_tail(path, end, size, "zip", reject_unknown)
    return None


def _open_zip(path: Path) -> tuple[zipfile.ZipFile | None, str | None]:
    try:
        zf = zipfile.ZipFile(path)
    except zipfile.BadZipFile as exc:
        return None, f"Corrupt ZIP container: {exc}"
    infos = zf.infolist()
    if len(infos) > MAX_ZIP_ENTRIES:
        zf.close()
        return None, danger("Too many entries in the container")
    total = 0
    for info in infos:
        problem = zip_member_problem(info)
        if problem:
            zf.close()
            return None, problem
        total += info.file_size
        if total > MAX_ZIP_EXPANDED:
            zf.close()
            return None, danger("Container expands beyond the safe size")
    return zf, None


# ---------------------------------------------------------------------------------------------
# OOXML
# ---------------------------------------------------------------------------------------------
_DANGEROUS_EMBEDDED = (b"MZ", b"\x7fELF", b"#!", b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa")


def _ooxml_structure(ext: str, path: Path) -> str | None:
    zf, problem = _open_zip(path)
    if problem or zf is None:
        return problem
    with zf:
        names = {i.filename.lower() for i in zf.infolist()}
        if "[content_types].xml" not in names:
            return "Office document has no [Content_Types].xml"
        # 2.12: the main part is found through _rels/.rels like Office does (Word for Mac and Office Online may
        # write word/document2.xml); only its folder must fit the extension
        main = filetype.ooxml_main_part(zf)
        want = OOXML_MAIN_PART[ext].split("/", 1)[0]
        if not main or main.split("/", 1)[0].lower() != want:
            return f"Office document has no {OOXML_MAIN_PART[ext]} (wrong extension or not an office file)"
        if any(i.flag_bits & 0x1 for i in zf.infolist()):
            return danger("Encrypted ZIP entries inside an office document")
        bad = zf.testzip()
        if bad:
            return f"CRC error in office document entry {bad}"
    return None


MAX_XML_PART = 128 * 1024 * 1024
MAX_EMBED_DEPTH = 3
MAX_EMBED_BYTES = 256 * 1024 * 1024
_XML_COMMENT = re.compile(r"<!--.*?-->", re.S)
_INSTR = re.compile(r"<(?:[\w.-]+:)?instrText\b[^>]*>(.*?)</(?:[\w.-]+:)?instrText\s*>", re.S)
_FLD_SIMPLE = re.compile(r"""\binstr\s*=\s*(?:"([^"]*)"|'([^']*)')""", re.S)
_PARAGRAPH_END = re.compile(r"</(?:[\w.-]+:)?p\s*>")
_DDE = re.compile(r"\bDDE(?:AUTO)?\b", re.I)
_RELATIONSHIP = re.compile(r"<(?:[\w.-]+:)?Relationship\b([^>]*)>", re.S)
_ATTR = re.compile(r"""([\w:.-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')""", re.S)


def _xml_text(data: bytes) -> str:
    """An XML part as text whatever its encoding (UTF-16 is legal in office files and hid names from a byte search),
    without comments (``DD<!-- -->EAUTO``)."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = data.decode("utf-16", "replace")
    elif data[:4] in (b"<\x00?\x00", b"<\x00w\x00") or data[1:2] == b"\x00":
        text = data.decode("utf-16-le", "replace")
    elif data[:1] == b"\x00":
        text = data.decode("utf-16-be", "replace")
    else:
        text = data.decode("utf-8-sig", "replace")
    return _XML_COMMENT.sub("", text)


def _read_part(zf: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes | None:
    if info.file_size > MAX_XML_PART:
        return None
    return zf.read(info)


def _has_dde_field(text: str) -> bool:
    """Word joins the pieces of a field instruction before it runs it, so they are joined here too: ``DD`` + ``EAUTO``."""
    if "DDEAUTO" in text:
        return True
    if "instr" not in text:
        return False
    for para in _PARAGRAPH_END.split(text):
        joined = html.unescape("".join(re.sub(r"<[^>]+>", "", m) for m in _INSTR.findall(para)))
        if _DDE.search(joined):
            return True
    whole = html.unescape("".join(re.sub(r"<[^>]+>", "", m) for m in _INSTR.findall(text)))
    if re.match(r"\s*DDE(?:AUTO)?\b", whole, re.I):
        return True
    return any(_DDE.search(html.unescape(a or b)) for a, b in _FLD_SIMPLE.findall(text))


_REMOTE_TYPES = ("attachedtemplate", "oleobject", "frame", "subdocument", "package", "control")


def _external_loads(text: str) -> bool:
    for m in _RELATIONSHIP.finditer(text):
        attrs = {k.rsplit(":", 1)[-1].lower(): html.unescape(a or b) for k, a, b in _ATTR.findall(m.group(1))}
        if attrs.get("targetmode", "").strip().lower() != "external":
            continue
        kind = attrs.get("type", "").rstrip("/").rsplit("/", 1)[-1].lower()
        if any(t in kind for t in _REMOTE_TYPES):
            return True
    return False


def _embedded_active(zf: zipfile.ZipFile, info: zipfile.ZipInfo, head: bytes, depth: int) -> list[str]:
    """2.17: a macro workbook inside a Word document opens with a double click, so an embedded office file is
    inspected like the document around it (at most MAX_EMBED_DEPTH levels deep)."""
    where = info.filename
    if head.startswith(_DANGEROUS_EMBEDDED):
        return [f"Executable embedded in the document ({where})"]
    if head.startswith(b"\xd0\xcf\x11\xe0"):
        return [f"Embedded OLE object ({where})"]
    if head.startswith((b"Rar!", b"7z\xbc\xaf", b"MSCF", b"\x1f\x8b")):
        return [f"Archive embedded in the document ({where})"]
    if where.lower().endswith(".bin"):
        return [f"Embedded OLE object ({where})"]
    if not head.startswith(b"PK\x03\x04"):
        return []
    if depth >= MAX_EMBED_DEPTH or info.file_size > MAX_EMBED_BYTES:
        return [f"Embedded file that cannot be inspected ({where})"]
    try:
        with zipfile.ZipFile(io.BytesIO(zf.read(info))) as inner:
            infos = inner.infolist()
            if len(infos) > MAX_ZIP_ENTRIES or any(zip_member_problem(i) for i in infos) \
                    or sum(i.file_size for i in infos) > MAX_ZIP_EXPANDED:
                return [f"Embedded file that cannot be inspected ({where})"]
            low = {i.filename.lower() for i in infos}
            if "[content_types].xml" not in low:
                odf = "mimetype" in low and "content.xml" in low
                if odf:
                    return [f"{f} (inside {where})" for f in _odf_active_zip(inner)]
                return [f"Archive embedded in the document ({where})"]
            return [f"{f} (inside {where})" for f in _ooxml_active_zip(inner, depth + 1)]
    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError, zlib.error, NotImplementedError):
        return [f"Embedded file that cannot be inspected ({where})"]


def _ooxml_active_zip(zf: zipfile.ZipFile, depth: int = 0) -> list[str]:
    found: list[str] = []
    infos = [i for i in zf.infolist() if not i.is_dir()]
    names = [i.filename.lower() for i in infos]
    if any(n.endswith(("vbaproject.bin", "vbadata.xml")) for n in names):
        found.append("VBA macros (vbaProject.bin)")
    if any("/activex/" in n for n in names):
        found.append("ActiveX controls")
    if any(n.startswith(("xl/macrosheets/", "xl/intl-macrosheets/")) for n in names):
        found.append("Excel 4.0 (XLM) macro sheets")
    for info, n in zip(infos, names, strict=True):
        if n.endswith((".xml", ".rels", ".vml")):
            if n == "[content_types].xml" or n.endswith(".rels") or n.startswith(("word/", "xl/externallinks/")):
                data = _read_part(zf, info)
                if data is None:
                    found.append(f"Part too large to inspect ({info.filename})")
                    continue
                text = _xml_text(data)
                if n == "[content_types].xml":
                    # 2.17: a binary workbook (.xlsb) always calls itself "macroEnabled", with or without macros
                    if re.search(r"macroEnabled|vbaProject", text.replace("application/vnd.ms-excel.sheet.binary.macroEnabled.main", ""), re.I):
                        found.append("Macro-enabled content type")
                elif n.endswith(".rels"):
                    if _external_loads(text):
                        found.append(f"Remote template or external object ({info.filename})")
                elif n.startswith("xl/externallinks/"):
                    if re.search(r"<(?:[\w.-]+:)?(?:ddeLink|oleLink)\b", text):
                        found.append(f"DDE or OLE link to another program ({info.filename})")
                elif _has_dde_field(text):
                    found.append(f"DDE field ({info.filename})")
            continue
        with zf.open(info) as member:
            head = member.read(8)
        if "/embeddings/" in n:
            found.extend(_embedded_active(zf, info, head, depth))
        elif head.startswith((b"MZ", b"\x7fELF")):
            found.append(f"Executable embedded in the document ({info.filename})")
    return sorted(set(found))


def _ooxml_active(ext: str, path: Path) -> list[str]:
    zf, problem = _open_zip(path)
    if problem or zf is None:
        return [problem or "Unreadable office container"]
    with zf:
        found = _ooxml_active_zip(zf)
    if ext in OOXML_MACRO_EXTS and not found:
        found.append("Macro-enabled office format")
    return sorted(set(found))


# ---------------------------------------------------------------------------------------------
# ODF
# ---------------------------------------------------------------------------------------------
def _odf_structure(ext: str, path: Path) -> str | None:
    zf, problem = _open_zip(path)
    if problem or zf is None:
        return problem
    with zf:
        infos = zf.infolist()
        # 2.12: the spec wants 'mimetype' first, but several exporters put it elsewhere; LibreOffice opens them
        if "mimetype" not in {i.filename for i in infos}:
            return "OpenDocument has no 'mimetype' entry"
        mt = zf.read("mimetype").strip()
        if mt.decode("ascii", "replace") != ODF_MIMES[ext]:
            return f"OpenDocument mimetype {mt[:80]!r} does not match .{ext}"
        if "content.xml" not in {i.filename for i in infos}:
            return "OpenDocument has no content.xml"
        if any(i.flag_bits & 0x1 for i in infos):
            return danger("Encrypted ZIP entries inside an OpenDocument")
        bad = zf.testzip()
        if bad:
            return f"CRC error in OpenDocument entry {bad}"
    return None


def _odf_active_zip(zf: zipfile.ZipFile) -> list[str]:
    found: list[str] = []
    infos = [i for i in zf.infolist() if not i.is_dir()]
    low = [i.filename.lower() for i in infos]
    if any(n.startswith(("basic/", "scripts/")) for n in low):
        found.append("Macros (Basic/Scripts)")
    if any(re.match(r"object \d+/", n) for n in low):
        found.append("Embedded objects")
    for info, n in zip(infos, low, strict=True):
        if n == "meta-inf/manifest.xml":
            if "encryption-data" in _xml_text(_read_part(zf, info) or b""):
                found.append("Encrypted document (content cannot be inspected)")
        elif n in ("content.xml", "styles.xml"):
            data = _read_part(zf, info)
            if data is None:
                found.append(f"Part too large to inspect ({info.filename})")
                continue
            text = _xml_text(data)
            if "event-listener" in text or "vnd.sun.star.script" in text:
                found.append("Script event handlers")
            if re.search(r"dde-(?:source|link|connection)", text):
                found.append("DDE link to another program")
        elif not n.endswith(".xml"):
            with zf.open(info) as member:
                head = member.read(8)
            if head.startswith((b"MZ", b"\x7fELF")):
                found.append(f"Executable embedded in the document ({info.filename})")
            elif head.startswith(b"\xd0\xcf\x11\xe0"):
                found.append("Embedded objects")
    return sorted(set(found))


def _odf_active(ext: str, path: Path) -> list[str]:
    zf, problem = _open_zip(path)
    if problem or zf is None:
        return [problem or "Unreadable OpenDocument"]
    with zf:
        return _odf_active_zip(zf)


# ---------------------------------------------------------------------------------------------
# OLE2 compound files (doc / xls / ppt / msg / vsd): minimal, bounded directory reader
# ---------------------------------------------------------------------------------------------
class OleError(ValueError):
    pass


def ole_stream_names(path: Path, max_entries: int = 100000) -> list[str]:
    """Lists the names of every storage/stream (lower case) of an OLE2 compound file."""
    with path.open("rb") as f:
        hdr = f.read(512)
        if len(hdr) < 512 or not hdr.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
            raise OleError("Not an OLE2 compound file")
        major = struct.unpack("<H", hdr[26:28])[0]
        sector_shift = struct.unpack("<H", hdr[30:32])[0]
        if (major, sector_shift) not in ((3, 9), (4, 12)):
            raise OleError("Unsupported OLE2 sector size")
        ssize = 1 << sector_shift
        n_fat = struct.unpack("<I", hdr[44:48])[0]
        first_dir = struct.unpack("<I", hdr[48:52])[0]
        first_difat = struct.unpack("<I", hdr[68:72])[0]
        n_difat = struct.unpack("<I", hdr[72:76])[0]
        f.seek(0, 2)
        file_size = f.tell()
        max_sectors = (file_size // ssize) + 1
        if n_fat > max_sectors:
            raise OleError("OLE2 FAT larger than the file")

        def read_sector(sid: int) -> bytes:
            off = (sid + 1) * ssize
            if sid >= max_sectors or off + ssize > file_size + ssize:
                raise OleError("OLE2 sector outside the file")
            f.seek(off)
            return f.read(ssize)

        fat_sectors = [s for s in struct.unpack("<109I", hdr[76:512]) if s < 0xFFFFFFFA][:n_fat]
        sid, guard = first_difat, 0
        while sid < 0xFFFFFFFA and len(fat_sectors) < n_fat:
            guard += 1
            if guard > n_difat + 1 or guard > max_sectors:
                raise OleError("OLE2 DIFAT loop")
            data = read_sector(sid)
            vals = struct.unpack(f"<{ssize // 4}I", data)
            fat_sectors.extend(v for v in vals[:-1] if v < 0xFFFFFFFA)
            sid = vals[-1]
        fat: list[int] = []
        for s in fat_sectors[:n_fat]:
            fat.extend(struct.unpack(f"<{ssize // 4}I", read_sector(s)))
        names: list[str] = []
        sid, seen = first_dir, set()
        while sid < 0xFFFFFFFA:
            if sid in seen or sid >= len(fat):
                raise OleError("OLE2 directory chain is broken or loops")
            seen.add(sid)
            data = read_sector(sid)
            for i in range(0, ssize, 128):
                entry = data[i: i + 128]
                name_len = struct.unpack("<H", entry[64:66])[0]
                etype = entry[66]
                if etype == 0 or name_len < 2 or name_len > 64:
                    continue
                names.append(entry[: name_len - 2].decode("utf-16-le", "replace").lower())
                if len(names) > max_entries:
                    raise OleError("Too many OLE2 directory entries")
            sid = fat[sid]
        return names


def _ole_structure(ext: str, path: Path) -> str | None:
    try:
        names = ole_stream_names(path)
    except (OleError, struct.error, OSError) as exc:
        return f"Broken OLE2 document: {exc}"
    if "encryptedpackage" in names:
        return None  # a password-protected OOXML file is an OLE2 envelope; reported as active content
    required = OLE_REQUIRED_STREAM[ext]
    if not any(r in names for r in required):
        return f"OLE2 document has no {'/'.join(required)} stream (wrong extension or not a .{ext} file)"
    return None


def _ole_active(ext: str, path: Path) -> list[str]:
    try:
        names = ole_stream_names(path)
    except (OleError, struct.error, OSError) as exc:
        return [f"Unreadable OLE2 document: {exc}"]
    found = []
    if any(n in ("macros", "_vba_project_cur", "vba", "_vba_project", "dir") for n in names) or "vba" in names:
        found.append("VBA macros")
    if "objectpool" in names or "objinfo" in names:
        found.append("Embedded OLE objects")
    if "\x01ole10native" in names:
        found.append("Embedded package (Ole10Native, can carry any file)")
    if "encryptedpackage" in names or "encryptioninfo" in names:
        found.append("Password-protected document (content cannot be inspected)")
    if ext == "xls" and any(n.startswith("_xlm") for n in names):
        found.append("Excel 4.0 (XLM) macros")
    return sorted(set(found))


# ---------------------------------------------------------------------------------------------
# PDF
# ---------------------------------------------------------------------------------------------
_PDF_NAME_HEX = re.compile(rb"#([0-9A-Fa-f]{2})")
_PDF_ACTIVE = {
    b"/JavaScript": "JavaScript", b"/JS": "JavaScript", b"/Launch": "Launch action (runs a program)",
    b"/EmbeddedFile": "Embedded file", b"/EmbeddedFiles": "Embedded file", b"/RichMedia": "Rich media (Flash/3D)",
    b"/XFA": "XFA form (scriptable)", b"/SubmitForm": "Form that sends data out", b"/ImportData": "Import data action",
    b"/GoToR": "Link that opens another document", b"/GoToE": "Link into an embedded document",
}
_PDF_NAME_RE = re.compile(rb"/[A-Za-z0-9#]+")
_STREAM_RE = re.compile(rb"stream\r?\n")


def _pdf_names(chunk: Any, start: int = 0, end: int | None = None) -> set[bytes]:
    out = set()
    for m in _PDF_NAME_RE.finditer(chunk, start, len(chunk) if end is None else end):
        name = m.group(0)
        if b"#" in name:
            name = _PDF_NAME_HEX.sub(lambda h: bytes([int(h.group(1), 16)]), name)
        out.add(name)
    return out


def _pdf_structure(path: Path, size: int, reject_trailing_data: bool) -> str | None:
    with path.open("rb") as f:
        head = f.read(1024)
        at = pdf_header_offset(head)
        if at is None or not re.match(rb"%PDF-[12]\.\d", head[at:at + 16]):
            return "PDF header is missing or has an unknown version"
        # the last %%EOF: normally in the last KiB; look further back when something was glued after it
        eof_abs = -1
        window = 4096
        while True:
            start = max(0, size - window)
            f.seek(start)
            chunk = f.read(size - start)
            i = chunk.rfind(b"%%EOF")
            if i >= 0:
                eof_abs = start + i
            if eof_abs >= 0 or start == 0 or window >= 64 * 1024 * 1024:
                break
            window *= 8
    if eof_abs == -1:
        return "PDF has no %%EOF marker (truncated or not a PDF)"
    tail = inspect_tail(path, eof_abs + 5, size, "pdf", reject_trailing_data)
    if at and tail is None:
        return note(f"{at} بایت پیش از شروع PDF هست (معمولاً خط خالی که سامانهٔ ایمیل اضافه کرده است)", "leading_data")
    return tail


_PDF_FILTER_ALIAS = {b"/Fl": b"/FlateDecode", b"/AHx": b"/ASCIIHexDecode", b"/A85": b"/ASCII85Decode",
                     b"/LZW": b"/LZWDecode", b"/RL": b"/RunLengthDecode", b"/DCT": b"/DCTDecode",
                     b"/CCF": b"/CCITTFaxDecode"}
_PDF_OBJ_START = re.compile(rb"\d\s+\d+\s+obj\b")
MAX_PDF_TEXT_STREAM = 64 * 1024 * 1024  # a stream in one of the text encodings (hex, base 85, LZW, run length)


class PdfInspectError(ValueError):
    pass


def _pdf_unescape(chunk: bytes) -> bytes:
    """``/Fl#61teDecode`` is ``/FlateDecode`` to a reader."""
    return _PDF_NAME_HEX.sub(lambda h: bytes([int(h.group(1), 16)]), chunk) if b"#" in chunk else chunk


def _pdf_filters(sdict: bytes) -> list[bytes] | None:
    """The stream's filters in order; None when they are named elsewhere in the file (an indirect object)."""
    m = re.search(rb"/(?:Filter|F)\s*(\[[^\]]*\]|/[^\s/<>\[\]()]+|\d+\s+\d+\s+R)", sdict)
    if not m:
        return []
    val = m.group(1)
    if not val.startswith((b"/", b"[")) or re.search(rb"\d+\s+\d+\s+R", val):
        return None
    return [_PDF_FILTER_ALIAS.get(n, n) for n in re.findall(rb"/[^\s/<>\[\]()]+", val)]


def _pdf_lzw(data: bytes, limit: int) -> bytes:
    out = bytearray()
    table: list[bytes] = [bytes([i]) for i in range(256)] + [b"", b""]
    width, bits, nbits, prev = 9, 0, 0, b""
    for byte in data:
        bits = (bits << 8) | byte
        nbits += 8
        while nbits >= width:
            code = (bits >> (nbits - width)) & ((1 << width) - 1)
            nbits -= width
            bits &= (1 << nbits) - 1
            if code == 256:
                table = table[:258]
                width, prev = 9, b""
                continue
            if code == 257:
                return bytes(out)
            if code < len(table):
                entry = table[code]
            elif code == len(table) and prev:
                entry = prev + prev[:1]
            else:
                raise PdfInspectError("broken LZW data")
            out += entry
            if len(out) > limit:
                raise PdfInspectError("too large")
            if prev and len(table) < 4096:
                table.append(prev + entry[:1])
            prev = entry
            # EarlyChange 1 (the default): the code gets wider one entry early
            width = 9 if len(table) < 511 else 10 if len(table) < 1023 else 11 if len(table) < 2047 else 12
    return bytes(out)


def _pdf_runlength(data: bytes, limit: int) -> bytes:
    out = bytearray()
    i = 0
    while i < len(data) and data[i] != 128:
        n = data[i]
        if n < 128:
            out += data[i + 1: i + 2 + n]
            i += n + 2
        else:
            out += data[i + 1: i + 2] * (257 - n)
            i += 2
        if len(out) > limit:
            raise PdfInspectError("too large")
    return bytes(out)


def _pdf_flate(data: Any, limit: int) -> bytes:
    """Inflates what can be inflated (a reader shows a damaged stream up to the damage)."""
    out = bytearray()
    d = zlib.decompressobj()
    try:
        for i in range(0, len(data), _PDF_CHUNK):
            out += d.decompress(data[i: i + _PDF_CHUNK], max(1, limit - len(out)))
            if d.unconsumed_tail or len(out) >= limit:
                raise PdfInspectError("too large")
            if d.eof:
                break
    except zlib.error as exc:
        if not out:
            raise PdfInspectError("broken Flate data") from exc
    return bytes(out)


_PDF_CHUNK = 4 * 1024 * 1024


def _pdf_unpredict(data: bytes, sdict: bytes) -> bytes:
    """Undoes a PNG predictor, which would otherwise break the names in an object stream apart."""
    m = re.search(rb"/Predictor\s+(\d+)", sdict)
    if not m or int(m.group(1)) < 10:
        return data
    num = {k: int(v.group(1)) if (v := re.search(rb"/" + k + rb"\s+(\d+)", sdict)) else d
           for k, d in ((b"Columns", 1), (b"Colors", 1), (b"BitsPerComponent", 8))}
    bpp = max(1, num[b"Colors"] * num[b"BitsPerComponent"] // 8)
    row = (num[b"Columns"] * num[b"Colors"] * num[b"BitsPerComponent"] + 7) // 8
    if not 0 < row <= 1 << 20 or len(data) > MAX_PDF_TEXT_STREAM:
        raise PdfInspectError("predictor")
    out = bytearray()
    prev = bytes(row)
    for i in range(0, len(data), row + 1):
        ft, line = data[i], bytearray(data[i + 1: i + 1 + row])
        for x in range(len(line)):
            a = line[x - bpp] if x >= bpp else 0
            b = prev[x]
            c = prev[x - bpp] if x >= bpp else 0
            if ft == 1:
                line[x] = (line[x] + a) & 255
            elif ft == 2:
                line[x] = (line[x] + b) & 255
            elif ft == 3:
                line[x] = (line[x] + (a + b) // 2) & 255
            elif ft == 4:
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                line[x] = (line[x] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 255
        out += line
        prev = bytes(line).ljust(row, b"\0")
    return bytes(out)


def _pdf_decode(raw: Any, sdict: bytes, limit: int) -> bytes:
    """Undoes the stream's whole filter chain (2.17: hex, base 85, LZW, run length and Flate, in any order)."""
    filters = _pdf_filters(sdict)
    if filters is None:
        raise PdfInspectError("filter named elsewhere")
    data: Any = raw
    for f in filters:
        if f == b"/FlateDecode":
            data = _pdf_flate(data, limit)
            continue
        if len(data) > MAX_PDF_TEXT_STREAM:
            raise PdfInspectError("too large")
        data = bytes(data)
        if f == b"/ASCIIHexDecode":
            digits = re.sub(rb"[^0-9A-Fa-f]", b"", data.split(b">", 1)[0])
            data = bytes.fromhex((digits + b"0" * (len(digits) % 2)).decode("ascii"))
        elif f == b"/ASCII85Decode":
            body = data.split(b"~>", 1)[0].strip()
            try:
                data = base64.a85decode(body[2:] if body.startswith(b"<~") else body, ignorechars=b" \t\n\r\v\x00\x0c")
            except ValueError as exc:
                raise PdfInspectError("broken base 85 data") from exc
        elif f == b"/LZWDecode":
            data = _pdf_lzw(data, limit)
        elif f == b"/RunLengthDecode":
            data = _pdf_runlength(data, limit)
        elif f == b"/Crypt":
            continue
        else:
            raise PdfInspectError(f.decode("latin-1"))
    return _pdf_unpredict(bytes(data), sdict) if filters else bytes(data[:MAX_PDF_TEXT_STREAM])


def _pdf_active(path: Path, size: int) -> list[str]:
    """Scans object names, including the ones hidden in compressed object streams (bounded inflate). 2.17: the file
    is mapped, not read into memory, and the whole filter chain of a stream is undone."""
    if size > MAX_DOCUMENT_BYTES or not size:
        return ["PDF too large to inspect"]
    with path.open("rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as data:
        return _pdf_active_map(data)


def _pdf_active_map(data: mmap.mmap) -> list[str]:
    """Names count where a reader looks for objects: between the streams, inside object streams, and in a stream's
    raw bytes only when something there really looks like an object. (Before 2.17 every byte counted, so a big scan
    or font whose compressed bytes happened to contain "/JS" was refused as "JavaScript".)"""
    names: set[bytes] = set()
    inflated = 0
    streams = 0
    pos = 0
    hidden = False
    while True:
        m = _STREAM_RE.search(data, pos)
        names |= _pdf_names(data, pos, m.start() if m else len(data))
        if not m:
            break
        start, at = m.end(), m.start()
        end = data.find(b"endstream", start)
        if end == -1:
            end = len(data)
        streams += 1
        if streams > MAX_PDF_STREAMS:
            return ["PDF has too many streams to inspect"]
        if _PDF_OBJ_START.search(data, start, end):
            names |= _pdf_names(data, start, end)
        # the stream's dictionary: from its "n g obj" on (a nested /DecodeParms << >> must not hide the /Filter)
        window = data[max(pos, at - 65536): at]
        begin = 0
        for o in _PDF_OBJ_START.finditer(window):
            begin = o.end()
        sdict = _pdf_unescape(window[begin:])
        pos = min(end + 9, len(data))
        if b"/ObjStm" not in sdict and not re.search(rb"/First\s*\d+", sdict):
            continue
        try:
            out = _pdf_decode(data[start:end], sdict, MAX_PDF_INFLATE - inflated)
        except PdfInspectError as exc:
            if str(exc) == "too large":
                return ["PDF expands beyond the safe inspection size"]
            hidden = True  # objects a reader may see and the kiosk cannot
            continue
        inflated += len(out)
        if inflated >= MAX_PDF_INFLATE:
            return ["PDF expands beyond the safe inspection size"]
        names |= _pdf_names(out)
    if b"/Encrypt" in names:
        return ["Encrypted PDF (content cannot be inspected)"]
    found = {label for key, label in _PDF_ACTIVE.items() if key in names}
    if hidden:
        found.add("Compressed objects that cannot be inspected")
    if b"/OpenAction" in names and (b"/JavaScript" in names or b"/JS" in names or b"/Launch" in names):
        found.add("Runs an action when opened")
    if b"/AA" in names and (b"/JavaScript" in names or b"/JS" in names):
        found.add("Automatic actions with JavaScript")
    return sorted(found)


# ---------------------------------------------------------------------------------------------
# RTF
# ---------------------------------------------------------------------------------------------
def _rtf_structure(path: Path, size: int) -> str | None:
    with path.open("rb") as f:
        f.seek(max(0, size - 256))
        tail = f.read()
    if b"}" not in tail:
        return "RTF does not end with a closing brace"
    return None


def _rtf_active(path: Path, size: int) -> list[str]:
    if not size:
        return []
    found = []
    with path.open("rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as data:
        if re.search(rb"\\object|\\objdata|\\objocx|\\objemb|\\objlink|\\objautlink", data):
            found.append("Embedded OLE object (common RTF exploit carrier)")
        if data.find(b"\\objupdate") >= 0:
            found.append("Object that updates itself when opened")
        if re.search(rb"\\\*\\template\s*[^}]*(?:https?|\\\\)", data, re.I):
            found.append("Remote template")
        for m in re.finditer(rb"\\fldinst", data):
            # the pieces of a field instruction, without the formatting words and groups between them
            piece = re.sub(rb"\\[a-zA-Z]+-?\d* ?|[{}\r\n]", b"", data[m.end(): m.end() + 4096].split(b"\\fldrslt")[0])
            if re.match(rb"\s*(?:\\\*)?\s*\"?\s*DDE(?:AUTO)?\b", piece, re.I):
                found.append("DDE field")
                break
        else:
            if data.find(b"DDEAUTO") >= 0:
                found.append("DDE field")
    return found


# ---------------------------------------------------------------------------------------------
# Text, CSV, JSON
# ---------------------------------------------------------------------------------------------
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0e-\x1f\x7f]")


def _decoder_for(head: bytes) -> tuple[str, int]:
    if head.startswith(b"\xef\xbb\xbf"):
        return "utf-8", 3
    if head.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return "utf-32", 0
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf-16", 0
    enc = filetype.text_encoding(head)  # 2.12: UTF-16 without BOM (Windows exports)
    if enc in ("utf-16-le", "utf-16-be"):
        return enc, 0
    return "utf-8", 0


def _iter_text(path: Path, chunk_size: int = 4 * 1024 * 1024):
    """Yields decoded text chunks (UTF-8/UTF-16, falling back to Windows-1256 for legacy Persian files)."""
    import codecs

    with path.open("rb") as f:
        head = f.read(4096)
        enc, skip = _decoder_for(head)
        f.seek(skip)
        dec = codecs.getincrementaldecoder(enc)()
        fallback = False
        while True:
            raw = f.read(chunk_size)
            final = not raw
            try:
                text = dec.decode(raw, final=final)
            except UnicodeDecodeError:
                if fallback or enc != "utf-8":
                    raise
                f.seek(skip)
                dec = codecs.getincrementaldecoder("cp1256")()
                fallback = True
                continue
            if text:
                yield text
            if final:
                return


def _text_structure(ext: str, path: Path, size: int) -> str | None:
    if size > MAX_TEXT_BYTES:
        return "Text file larger than the inspection limit"
    try:
        for chunk in _iter_text(path):
            # 2.12: tab, form feed, Ctrl-Z (old DOS end mark) and ESC (colour codes in logs) are normal in text;
            # other control characters are tolerated in small numbers (one in 256 characters)
            if len(filetype._BAD_CONTROL.findall(chunk)) > max(1, len(chunk) // 256):
                return "Control characters in a text file (binary data?)"
    except UnicodeDecodeError:
        return "Not valid text (UTF-8, UTF-16 or Windows-1256)"
    if ext in JSON_EXTS:
        if size > MAX_JSON_BYTES:
            return "JSON larger than the inspection limit"
        try:
            text = "".join(_iter_text(path))
            json.loads(text)
        except (ValueError, RecursionError) as exc:
            # text is inert whatever its layout (comments, trailing commas…): a note, not a block
            return note(f"متن است ولی JSON استاندارد نیست ({str(exc)[:80]})", "text_variant")
    if ext in CSV_EXTS:
        try:
            sample = next(_iter_text(path, 256 * 1024), "")
            rows = list(csv.reader(io.StringIO(sample), delimiter="\t" if ext == "tsv" else ","))
            if not rows:
                return "Empty CSV"
        except csv.Error as exc:
            return note(f"متن است ولی ساختار CSV کامل نیست ({str(exc)[:80]})", "text_variant")
    return None


# Spreadsheet formula injection: a cell that starts a formula and calls out (DDE, command, web, hyperlink).
_CSV_FORMULA = re.compile(r"(?:^|[,;\t\"])\s*[=+\-@][^,\n\r]*(?:\||\bcmd\b|\bDDE\b|HYPERLINK\(|WEBSERVICE\(|IMPORTXML\(|msexcel)",
                          re.IGNORECASE)


def _text_active(ext: str, path: Path) -> list[str]:
    found: list[str] = []
    if ext in CSV_EXTS:
        for chunk in _iter_text(path):
            if _CSV_FORMULA.search(chunk):
                found.append("Spreadsheet formula that calls out (CSV/DDE injection)")
                break
    return found


# ---------------------------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------------------------
def check_document_structure(ext: str, path: Path, reject_trailing_data: bool = True) -> str | None:
    if ext in ENTERPRISE_EXTS:
        return enterprise.check_structure(ext, path, reject_trailing_data)
    size = path.stat().st_size
    if size == 0:
        return "Empty file"
    if size > MAX_DOCUMENT_BYTES and ext not in TEXT_DATA_EXTS:
        return "Document larger than the inspection limit"
    try:
        if ext in PDF_EXTS:
            return _pdf_structure(path, size, reject_trailing_data)
        if ext in OOXML_EXTS:
            return _ooxml_structure(ext, path) or _zip_trailing_problem(path, size, reject_trailing_data)
        if ext in ODF_EXTS:
            return _odf_structure(ext, path) or _zip_trailing_problem(path, size, reject_trailing_data)
        if ext in OLE_EXTS:
            return _ole_structure(ext, path)
        if ext in RTF_EXTS:
            return _rtf_structure(path, size)
        if ext in TEXT_DATA_EXTS:
            return _text_structure(ext, path, size)
    except (OSError, struct.error, ValueError, zipfile.BadZipFile, RuntimeError) as exc:
        return f"Structural validation failed: {exc}"
    return None


def find_active_content(ext: str, path: Path) -> list[str]:
    if ext in ENTERPRISE_EXTS:
        return enterprise.find_active_content(ext, path)
    size = path.stat().st_size
    try:
        if ext in PDF_EXTS:
            return _pdf_active(path, size)
        if ext in OOXML_EXTS:
            return _ooxml_active(ext, path)
        if ext in ODF_EXTS:
            return _odf_active(ext, path)
        if ext in OLE_EXTS:
            return _ole_active(ext, path)
        if ext in RTF_EXTS:
            return _rtf_active(path, size)
        if ext in TEXT_DATA_EXTS:
            return _text_active(ext, path)
    except (OSError, struct.error, ValueError, zipfile.BadZipFile, RuntimeError, UnicodeDecodeError) as exc:
        return [f"Could not inspect the document: {exc}"]
    return []
