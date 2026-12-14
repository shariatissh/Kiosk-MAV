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

import csv
import io
import json
import re
import struct
import zipfile
import zlib
from pathlib import Path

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
        # 2.11: UTF-16 without BOM, Ctrl-Z and ANSI colour codes are text too; JSON layout is judged later (a note)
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
# 2.11: the compression ratio only matters for big members (a sheet of repeated values compresses 1000:1).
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
        # 2.11: the main part is found through _rels/.rels like Office does (Word for Mac and Office Online may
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


def _ooxml_active(ext: str, path: Path) -> list[str]:
    found: list[str] = []
    zf, problem = _open_zip(path)
    if problem or zf is None:
        return [problem or "Unreadable office container"]
    with zf:
        names = [i.filename for i in zf.infolist()]
        low = [n.lower() for n in names]
        if any(n.endswith(("vbaproject.bin", "vbadata.xml")) for n in low):
            found.append("VBA macros (vbaProject.bin)")
        if any("/activex/" in n for n in low):
            found.append("ActiveX controls")
        if any(n.startswith(("xl/macrosheets/", "xl/intl-macrosheets/")) for n in low):
            found.append("Excel 4.0 (XLM) macro sheets")
        for n, orig in zip(low, names, strict=True):
            if "/embeddings/" in n:
                with zf.open(orig) as member:
                    head = member.read(8)
                if head.startswith(_DANGEROUS_EMBEDDED):
                    found.append(f"Executable embedded in the document ({orig})")
                elif head.startswith(b"\xd0\xcf\x11\xe0") or n.endswith(".bin"):
                    found.append(f"Embedded OLE object ({orig})")
        try:
            ctypes = zf.read("[Content_Types].xml")
            if b"macroEnabled" in ctypes or b"vbaProject" in ctypes:
                found.append("Macro-enabled content type")
        except KeyError:
            pass
        for n, orig in zip(low, names, strict=True):
            if n.endswith(".rels"):
                rels = zf.read(orig)
                if b'TargetMode="External"' in rels and (b"attachedTemplate" in rels or b"oleObject" in rels
                                                         or b"frame" in rels or b"subDocument" in rels):
                    found.append(f"Remote template or external object ({orig})")
        main = OOXML_MAIN_PART[ext]
        if main.startswith("word/"):
            real_main = filetype.ooxml_main_part(zf) or "word/document.xml"
            for part in (real_main, "word/footnotes.xml", "word/endnotes.xml", "word/header1.xml"):
                try:
                    data = zf.read(part)
                except KeyError:
                    continue
                if re.search(rb"DDEAUTO|\bDDE\b", data):
                    found.append(f"DDE field ({part})")
                    break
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
        # 2.11: the spec wants 'mimetype' first, but several exporters put it elsewhere; LibreOffice opens them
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


def _odf_active(ext: str, path: Path) -> list[str]:
    found: list[str] = []
    zf, problem = _open_zip(path)
    if problem or zf is None:
        return [problem or "Unreadable OpenDocument"]
    with zf:
        low = [i.filename.lower() for i in zf.infolist()]
        if any(n.startswith(("basic/", "scripts/")) for n in low):
            found.append("Macros (Basic/Scripts)")
        if any(re.match(r"object \d+/", n) for n in low):
            found.append("Embedded objects")
        try:
            manifest = zf.read("META-INF/manifest.xml")
            if b"encryption-data" in manifest:
                found.append("Encrypted document (content cannot be inspected)")
        except KeyError:
            pass
        for part in ("content.xml", "styles.xml"):
            try:
                data = zf.read(part)
            except KeyError:
                continue
            if b"script:event-listener" in data or b"xlink:href=\"vnd.sun.star.script" in data:
                found.append("Script event handlers")
                break
    return sorted(set(found))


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


def _pdf_names(chunk: bytes) -> set[bytes]:
    out = set()
    for m in _PDF_NAME_RE.finditer(chunk):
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


def _pdf_active(path: Path, size: int) -> list[str]:
    """Scans object names, including the ones hidden in compressed object streams (bounded inflate)."""
    data = path.read_bytes() if size <= MAX_DOCUMENT_BYTES else b""
    if not data:
        return ["PDF too large to inspect"]
    names = _pdf_names(data)
    if b"/Encrypt" in names:
        return ["Encrypted PDF (content cannot be inspected)"]
    inflated = 0
    streams = 0
    pos = 0
    while True:
        m = _STREAM_RE.search(data, pos)
        if not m:
            break
        start = m.end()
        end = data.find(b"endstream", start)
        if end == -1:
            break
        streams += 1
        if streams > MAX_PDF_STREAMS:
            return ["PDF has too many streams to inspect"]
        dict_start = data.rfind(b"<<", max(0, m.start() - 2048), m.start())
        sdict = data[dict_start: m.start()] if dict_start != -1 else b""
        if b"/FlateDecode" in sdict or b"/Fl " in sdict or b"/Fl/" in sdict:
            try:
                d = zlib.decompressobj()
                out = d.decompress(data[start:end], MAX_PDF_INFLATE - inflated)
                inflated += len(out)
                if b"/ObjStm" in sdict or b"/XRef" not in sdict:
                    names |= _pdf_names(out)
            except zlib.error:
                pass
            if inflated >= MAX_PDF_INFLATE:
                return ["PDF expands beyond the safe inspection size"]
        pos = end + 9
    found = {label for key, label in _PDF_ACTIVE.items() if key in names}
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
    data = path.read_bytes()
    found = []
    if re.search(rb"\\object|\\objdata|\\objocx|\\objemb|\\objlink|\\objautlink", data):
        found.append("Embedded OLE object (common RTF exploit carrier)")
    if b"\\objupdate" in data:
        found.append("Object that updates itself when opened")
    if re.search(rb"\\\*\\template\s*[^}]*(?:https?|\\\\)", data):
        found.append("Remote template")
    if re.search(rb"DDEAUTO", data):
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
    enc = filetype.text_encoding(head)  # 2.11: UTF-16 without BOM (Windows exports)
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
            # 2.11: tab, form feed, Ctrl-Z (old DOS end mark) and ESC (colour codes in logs) are normal in text;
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
