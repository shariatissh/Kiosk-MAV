"""2.12: what a file really is, and how much a wrong extension matters.

Before 2.12 every difference between a file's extension and its first bytes was called "disguised" and, with
the default policy, stopped the whole drive. Most of those files were ordinary: a PNG saved as .jpg, a .docx
saved as .doc, a bank's spreadsheet export that is really an HTML table, a Samsung photo with its motion video
after the picture, a log file with colour codes. This module answers three separate questions:

1. ``identify(path, head)`` – what are the bytes really? Strong signatures only (programs, scripts, archives,
   installers, shortcuts, office containers refined by their inner structure, PDF, images, audio, video) and
   a careful text detector (UTF-8, UTF-16 with or without BOM, Windows-1256).
2. ``decide(claimed_ext, real, allowed)`` – what does a difference mean? One of:
     * ``match``      – the content is the claimed format (or an equivalent extension such as .jpeg / .jpg);
     * ``harmless``   – an inert file of the same kind (image as image, Word as Word, text as text) or of a
                        format the role allows anyway: it is checked as what it really is and transferred with
                        a note;
     * ``other``      – a real, inert file of a kind the role does not allow: not transferred, not "disguised";
     * ``disguised``  – a program, script, active web page, shortcut, installer or archive under another
                        extension: blocked as disguised (the policy decides about the drive);
     * ``damaged``    – nothing recognisable (broken, cut short, empty sectors): not transferred, not
                        "disguised".
3. ``inspect_tail(path, start, size)`` – what is after the logical end of a file? Known harmless data (more
   JPEG images, a motion-photo MP4, Samsung's SEF trailer, RIFF/ID3 tags, zero padding, a few bytes of text)
   is accepted with a note; a program, archive, script or document glued after the end (a polyglot) is
   disguised; a large unknown remainder is treated as damaged when the policy rejects trailing data.

Everything is read-only and bounded.
"""

from __future__ import annotations

import io
import re
import struct
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

# ---------------------------------------------------------------------------------------------
# Results with a severity (a plain ``str`` everywhere else in the validators means "damaged")
# ---------------------------------------------------------------------------------------------


class Problem(str):
    """A reason string that also says how bad it is: ``damaged`` | ``danger`` | ``note``."""

    severity: str = "damaged"
    code: str = ""

    def __new__(cls, text: str, severity: str = "damaged", code: str = "") -> Problem:
        obj = super().__new__(cls, text)
        obj.severity = severity
        obj.code = code
        return obj


def danger(text: str, code: str = "") -> Problem:
    return Problem(text, "danger", code)


def note(text: str, code: str) -> Problem:
    return Problem(text, "note", code)


def severity_of(problem: str | None) -> str:
    if not problem:
        return ""
    return getattr(problem, "severity", "damaged")


# ---------------------------------------------------------------------------------------------
# Equivalent extensions: one format, several names. A role that allows one allows all of them.
# ---------------------------------------------------------------------------------------------
EQUIVALENT: tuple[frozenset[str], ...] = tuple(frozenset(s) for s in (
    {"jpg", "jpeg", "jpe", "jfif"}, {"tif", "tiff"}, {"aif", "aiff"}, {"mpg", "mpeg"}, {"yml", "yaml"},
    {"heic", "heif"}, {"step", "stp"}, {"iges", "igs"}, {"fits", "fit", "fts"}, {"h5", "hdf5"},
    {"dcm", "dicom"}, {"sqlite", "sqlite3"}, {"jsonl", "ndjson"}, {"p7b", "p7c"}, {"gbr", "ger"},
    {"drl", "xln"},
))
_EQ = {e: s for s in EQUIVALENT for e in s}
# Names that only exist as another name of a listed format (they are not shown as a format of their own).
ALIAS_ONLY = {"jpe", "jfif"}


def equivalents(ext: str) -> frozenset[str]:
    return _EQ.get(ext, frozenset({ext}))


def expand_allowed(allowed: set[str] | frozenset[str]) -> set[str]:
    out = set(allowed)
    for e in allowed:
        out |= _EQ.get(e, set())
    return out


# ---------------------------------------------------------------------------------------------
# Kinds: what a claimed extension promises, and what identified content is
# ---------------------------------------------------------------------------------------------
IMAGE = {"jpg", "jpeg", "jpe", "jfif", "png", "gif", "bmp", "webp", "tif", "tiff", "heic", "heif", "avif", "jp2",
         "j2k", "jxl", "ico", "exr", "dpx", "psd", "psb", "dng", "cr2", "cr3", "nef", "nrw", "arw", "srf", "sr2",
         "raf", "orf", "rw2", "pef", "iiq"}
AV = {"mp4", "mov", "m4v", "3gp", "mxf", "mkv", "avi", "mts", "m2ts", "ts", "webm", "wmv", "mpg", "mpeg", "vob", "dv",
      "wav", "aif", "aiff", "mp3", "flac", "aac", "m4a", "ogg", "r3d", "braw", "ari", "crm", "cine", "prores", "lrv"}
WORD = {"doc", "docx", "dot", "dotx", "docm", "rtf", "odt", "ott"}
SHEET = {"xls", "xlsx", "xlt", "xltx", "xlsb", "xlsm", "ods", "ots", "csv", "tsv"}
SLIDES = {"ppt", "pptx", "pot", "potx", "pps", "ppsx", "pptm", "odp", "otp"}
PDF = {"pdf", "ai"}
TEXT = {"txt", "log", "md", "rst", "ini", "cfg", "conf", "toml", "properties", "yaml", "yml", "tex", "nfo", "csv",
        "tsv", "json", "geojson", "jsonl", "ndjson", "srt", "ass", "ssa", "vtt", "sub", "edl", "cube", "3dl", "lut",
        "ale", "xmp", "xml", "fcpxml", "cdl", "sql", "eml", "mbox", "ics", "vcf", "dxf", "step", "stp", "p21", "ifc",
        "iges", "igs", "obj", "gbr", "ger", "drl", "xln", "prj", "cpg", "kml", "gpx", "gltf", "pem", "csr"}
FONT = {"ttf", "otf", "woff", "woff2"}

# Text formats whose own active-content check still runs when their content is only "some other text".
TEXT_WITH_OWN_CHECK = {"eml", "mbox", "sql", "gltf", "pem", "csr"}

# Groups of identified content that are never acceptable under another extension.
DANGER_GROUPS = {"executable", "script", "archive", "installer", "shortcut", "ole"}
# Documents can carry macros, scripts or exploits: under another kind's extension, and not allowed for the role,
# they count as disguised; under an extension of the same kind (a .docx saved as .doc) they are checked as
# what they are.
DOCUMENT_GROUPS = {"pdf", "word", "sheet", "slides"}


def kinds_of_ext(ext: str) -> set[str]:
    k = set()
    if ext in IMAGE:
        k.add("image")
    if ext in AV:
        k.add("av")
    if ext in WORD:
        k.add("word")
    if ext in SHEET:
        k.add("sheet")
    if ext in SLIDES:
        k.add("slides")
    if ext in PDF:
        k.add("pdf")
    if ext in TEXT:
        k.add("text")
    if ext in FONT:
        k.add("font")
    return k


@dataclass(frozen=True)
class RealType:
    id: str                 # e.g. "png", "pe", "zip", "docx", "html"
    label: str              # English display name ("PNG image")
    label_fa: str           # Persian display name ("تصویر PNG")
    group: str              # image | av | word | sheet | slides | pdf | text | page | font | executable | script
    #                         | archive | installer | shortcut | ole | unknown
    ext: str = ""           # the extension whose validator checks this content ("" = the kiosk has none)
    kinds: frozenset[str] = field(default_factory=frozenset)  # kinds it may stand in for (see kinds_of_ext)
    strong: bool = True     # identified by a definite signature (weak = text heuristics, MP3/MPEG sync bytes)

    @property
    def dangerous(self) -> bool:
        return self.group in DANGER_GROUPS or (self.group == "page" and "active" in self.id)


def _rt(id_: str, label: str, label_fa: str, group: str, ext: str = "", kinds: set[str] | None = None,
        strong: bool = True) -> RealType:
    return RealType(id_, label, label_fa, group, ext, frozenset(kinds if kinds is not None else {group}), strong)


UNKNOWN = _rt("unknown", "unrecognised data", "محتوای ناشناخته", "unknown", kinds=set(), strong=False)
EMPTY = _rt("empty", "empty file", "فایل خالی", "unknown", kinds=set(), strong=False)

_ISO_BOXES = {b"ftyp", b"moov", b"mdat", b"free", b"skip", b"wide", b"pnot", b"uuid", b"meta", b"moof", b"mfra",
              b"styp", b"sidx", b"junk", b"PICT", b"pict"}
_HEIF = {b"heic", b"heix", b"hevc", b"hevx", b"heim", b"heis", b"mif1", b"msf1", b"mif2", b"MiHE", b"MiHA", b"MiHB",
         b"MiPr"}
_AVIF = {b"avif", b"avis"}
OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


def _pe(head: bytes) -> bool:
    """MZ with a PE header where e_lfanew points, or an MZ header that is not text (DOS program)."""
    if not head.startswith(b"MZ"):
        return False
    if len(head) >= 64:
        off = struct.unpack("<I", head[60:64])[0]
        if 64 <= off <= len(head) - 4 and head[off:off + 4] == b"PE\x00\x00":
            return True
    return not _looks_text(head[:256])


def _elf(head: bytes) -> bool:
    return head.startswith(b"\x7fELF") and len(head) > 6 and head[4] in (1, 2) and head[5] in (1, 2) and head[6] == 1


_MACHO = (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")


def _macho(head: bytes) -> bool:
    if head[:4] in _MACHO:
        return True
    # Universal binary (CAFEBABE + small arch count); Java class files share the magic and are programs too
    return head.startswith(b"\xca\xfe\xba\xbe")


def _shebang(text_start: bytes) -> bool:
    return bool(re.match(rb"#!\s*/", text_start))


_ACTIVE_MARKUP = re.compile(
    rb"<script|javascript:|vbscript:|<iframe|<object|<embed|<applet|<hta:|<\?php|\bon[a-z]{3,20}\s*=\s*[\"']?[a-z]|"
    rb"<meta[^>]+http-equiv\s*=\s*[\"']?refresh|<link[^>]+rel\s*=\s*[\"']?import|<form[^>]+action\s*=|"
    rb"ActiveXObject|WScript\.|<msxsl:script|<xsl:", re.IGNORECASE)
_PAGE_START = re.compile(rb"<(?:!doctype\s+html|html|head|body|script|hta:|svg|\?php|frameset)\b", re.IGNORECASE)


def _looks_text(data: bytes) -> bool:
    return text_encoding(data) is not None


def _utf16_guess(data: bytes) -> str | None:
    """UTF-16 without BOM: one byte of nearly every pair is zero (Latin text), never both."""
    n = len(data) // 2
    if n < 4:
        return None
    even = sum(1 for i in range(0, n * 2, 2) if data[i] == 0)
    odd = sum(1 for i in range(1, n * 2, 2) if data[i] == 0)
    if odd >= 0.4 * n and even <= 0.02 * n:
        return "utf-16-le"
    if even >= 0.4 * n and odd <= 0.02 * n:
        return "utf-16-be"
    # Persian/Arabic (U+06xx) or other single-script text: the high byte of every character is one of a few values
    hi_le = {data[i] for i in range(1, n * 2, 2)}
    hi_be = {data[i] for i in range(0, n * 2, 2)}
    if 0 in hi_le and len(hi_le) <= 4 and len({data[i] for i in range(0, n * 2, 2)}) > len(hi_le):
        return "utf-16-le"
    if 0 in hi_be and len(hi_be) <= 4 and len({data[i] for i in range(1, n * 2, 2)}) > len(hi_be):
        return "utf-16-be"
    return None


_BAD_CONTROL = re.compile(r"[\x00-\x08\x0e-\x19\x1c-\x1f\x7f]")  # \t \n \v \f \r, Ctrl-Z and ESC are allowed


def text_encoding(data: bytes) -> str | None:
    """The encoding of ``data`` if it is text (UTF-8, UTF-16/32 with or without BOM, Windows-1256), else None.
    ``data`` may be cut in the middle of a character."""
    if not data:
        return "utf-8"
    for bom, enc in ((b"\xef\xbb\xbf", "utf-8-sig"), (b"\xff\xfe\x00\x00", "utf-32"), (b"\x00\x00\xfe\xff", "utf-32"),
                     (b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16")):
        if data.startswith(bom):
            return enc if _decodes_clean(data, enc) else None
    if b"\x00" in data:
        guess = _utf16_guess(data)
        return guess if guess and _decodes_clean(data, guess) else None
    for enc in ("utf-8", "cp1256"):
        if _decodes_clean(data, enc):
            return enc
    return None


def _decodes_clean(data: bytes, enc: str) -> bool:
    decoded: str | None = None
    if enc.startswith(("utf-16", "utf-32")):
        unit = 4 if enc.startswith("utf-32") else 2
        try:
            decoded = data[: len(data) - len(data) % unit].decode(enc, errors="ignore" if enc in ("utf-16", "utf-32")
                                                                  else "strict")
        except UnicodeDecodeError:
            return False
    else:
        for cut in range(4):  # a multi-byte character may be cut at the end of the sample
            try:
                decoded = (data[: len(data) - cut] if cut else data).decode(enc)
                break
            except UnicodeDecodeError:
                continue
    if decoded is None:
        return False
    text: str = decoded
    bad = len(_BAD_CONTROL.findall(text))
    return bad <= max(1, len(text) // 256)


def decode_text(data: bytes) -> str:
    enc = text_encoding(data) or "latin-1"
    return data.decode(enc, errors="replace")


def _tabular(text: str) -> bool:
    lines = [ln for ln in text.splitlines()[:20] if ln.strip()]
    if len(lines) < 2:
        return False
    for d in ("\t", ",", ";", "|"):
        counts = [ln.count(d) for ln in lines[:-1] or lines]  # the last line may be cut
        if counts[0] >= 1 and all(c == counts[0] for c in counts):
            return True
    return False


def _read(path: Path | None, n: int, offset: int = 0) -> bytes:
    if path is None:
        return b""
    try:
        with path.open("rb") as f:
            f.seek(offset)
            return f.read(n)
    except OSError:
        return b""


ACTIVE_SCAN_BYTES = 32 * 1024 * 1024


def markup_is_active(path: Path | None, head: bytes) -> bool:
    """True when a web page / SVG / XML file holds scripts, handlers, active objects or XSLT (bounded read)."""
    data = _read(path, ACTIVE_SCAN_BYTES) if path is not None else head
    if path is not None and path.stat().st_size > ACTIVE_SCAN_BYTES:
        return True  # too big to be sure; a page this size is not a normal export
    text = decode_text(data).encode("utf-8", "replace")
    return bool(_ACTIVE_MARKUP.search(text))


def _identify_text(head: bytes, path: Path | None) -> RealType | None:
    enc = text_encoding(head)
    if enc is None:
        return None
    text = head.decode(enc, errors="replace")
    start = text.lstrip("﻿ \t\r\n").encode("utf-8", "replace")
    if _shebang(start):
        return _rt("script", "script with an interpreter line (#!)", "اسکریپت اجرایی (#!)", "script")
    low = start[:256].lower()
    if _PAGE_START.match(start):
        active = markup_is_active(path, head)
        if b"<svg" in low[:200] and not low.startswith((b"<html", b"<!doctype")):
            return (_rt("svg-active", "SVG with scripts", "SVG دارای اسکریپت", "page") if active
                    else _rt("svg", "SVG drawing", "نقشهٔ SVG", "page", kinds={"page"}))
        if active:
            return _rt("html-active", "web page with scripts or active objects", "صفحهٔ وب دارای اسکریپت یا شیء فعال", "page")
        kinds = {"page", "word"} | ({"sheet"} if b"<table" in decode_text(_read(path, 1 << 20) or head).lower().encode() else set())
        return _rt("html", "web page (HTML) without scripts", "صفحهٔ وب (HTML) بدون اسکریپت", "page", "html", kinds)
    if start.startswith(b"<"):
        sample = decode_text(_read(path, 64 * 1024) or head)
        if "urn:schemas-microsoft-com:office:spreadsheet" in sample:
            act = markup_is_active(path, head)
            return (_rt("html-active", "Excel XML with scripts", "اکسل XML دارای اسکریپت", "page") if act
                    else _rt("xml-sheet", "Excel 2003 XML spreadsheet", "صفحه‌گسترده XML اکسل ۲۰۰۳", "sheet", "xml-office", {"sheet", "text"}))
        if "schemas.microsoft.com/office/word/2003/wordml" in sample:
            act = markup_is_active(path, head)
            return (_rt("html-active", "Word XML with scripts", "ورد XML دارای اسکریپت", "page") if act
                    else _rt("xml-word", "Word 2003 XML document", "سند XML ورد ۲۰۰۳", "word", "xml-office", {"word", "text"}))
        if markup_is_active(path, head):
            return _rt("xml-active", "XML with scripts or XSLT", "XML دارای اسکریپت یا XSLT", "page")
        return _rt("xml", "XML text", "متن XML", "text", "txt", {"text"}, strong=False)
    if _tabular(text):
        return _rt("csv", "table as text (CSV / tab-separated)", "جدول متنی (CSV یا جداشده با Tab)", "text",
                   "tsv" if "\t" in text.splitlines()[0] else "csv", {"text", "sheet"}, strong=False)
    return _rt("text", "plain text", "متن ساده", "text", "txt", {"text"}, strong=False)


def _iso(head: bytes) -> RealType | None:
    if len(head) < 12 or head[4:8] not in _ISO_BOXES:
        return None
    if head[4:8] != b"ftyp":
        return _rt("mov", "QuickTime video", "ویدیوی QuickTime", "av", "mov", {"av"})
    brand = head[8:12]
    compat = {head[i:i + 4] for i in range(16, min(len(head), struct.unpack(">I", head[:4])[0]), 4)}
    if brand in _AVIF or (_AVIF & compat and brand not in (b"isom", b"mp41", b"mp42")):
        return _rt("avif", "AVIF image", "تصویر AVIF", "image", "avif", {"image"})
    if brand in _HEIF or (brand in (b"mif1", b"msf1") or (_HEIF & compat and b"mp41" not in compat and b"isom" not in compat)):
        return _rt("heic", "HEIF/HEIC photo", "عکس HEIC", "image", "heic", {"image"})
    if brand == b"crx ":
        return _rt("cr3", "Canon CR3 RAW photo", "عکس خام کانن CR3", "image", "cr3", {"image"})
    if brand == b"qt  ":
        return _rt("mov", "QuickTime video", "ویدیوی QuickTime", "av", "mov", {"av"})
    if brand in (b"M4A ", b"M4B ", b"M4P "):
        return _rt("m4a", "MPEG-4 audio (M4A)", "صوت M4A", "av", "m4a", {"av"})
    if brand.startswith(b"3g"):
        return _rt("3gp", "3GP video", "ویدیوی 3GP", "av", "3gp", {"av"})
    return _rt("mp4", "MPEG-4 video", "ویدیوی MP4", "av", "mp4", {"av"})


def _identify_zip(path: Path | None) -> RealType:
    archive = _rt("zip", "ZIP archive", "فایل فشردهٔ ZIP", "archive")
    if path is None:
        return archive
    try:
        with zipfile.ZipFile(path) as zf:
            infos = zf.infolist()
            names = {i.filename for i in infos}
            lower = {n.lower() for n in names}
            if "androidmanifest.xml" in lower or "classes.dex" in lower:
                return _rt("apk", "Android app (APK)", "برنامهٔ اندروید (APK)", "executable")
            if "appxmanifest.xml" in lower or "appxblockmap.xml" in lower:
                return _rt("msix", "Windows app package (MSIX/APPX)", "بستهٔ نصب ویندوز (MSIX)", "installer")
            if "mimetype" in names and infos:
                mt = zf.read("mimetype")[:120].strip().decode("ascii", "replace")
                odf = {"application/vnd.oasis.opendocument.text": ("odt", "word"),
                       "application/vnd.oasis.opendocument.text-template": ("ott", "word"),
                       "application/vnd.oasis.opendocument.spreadsheet": ("ods", "sheet"),
                       "application/vnd.oasis.opendocument.spreadsheet-template": ("ots", "sheet"),
                       "application/vnd.oasis.opendocument.presentation": ("odp", "slides"),
                       "application/vnd.oasis.opendocument.presentation-template": ("otp", "slides"),
                       "application/vnd.oasis.opendocument.graphics": ("odg", "image")}
                if mt in odf:
                    ext, grp = odf[mt]
                    return _rt(ext, f"OpenDocument ({ext})", f"سند اپن‌آفیس ({ext})", grp, ext, {grp})
                if mt == "application/epub+zip":
                    return _rt("epub", "EPUB e-book", "کتاب الکترونیکی EPUB", "word", "epub", {"word"})
            if "[content_types].xml" in lower:
                main = ooxml_main_part(zf)
                if main:
                    top = main.split("/", 1)[0].lower()
                    ct = zf.read(next(n for n in names if n.lower() == "[content_types].xml"))[:200000]
                    macro = b"macroEnabled" in ct
                    if top == "word":
                        t = "dotx" if b"template.main" in ct else "docx"
                        return _rt("docm" if macro else t, "Word document (.docx)", "سند ورد (docx)", "word", t, {"word"})
                    if top == "xl":
                        t = "xlsb" if main.lower().endswith(".bin") else ("xltx" if b"template.main" in ct else "xlsx")
                        return _rt("xlsm" if macro else t, "Excel workbook (.xlsx)", "کارپوشه اکسل (xlsx)", "sheet", t, {"sheet"})
                    if top == "ppt":
                        t = "ppsx" if b"slideshow.main" in ct else ("potx" if b"template.main" in ct else "pptx")
                        return _rt("pptm" if macro else t, "PowerPoint presentation (.pptx)", "ارائهٔ پاورپوینت (pptx)", "slides", t, {"slides"})
                    if top == "visio":
                        return _rt("vsdx", "Visio drawing (.vsdx)", "نقشهٔ ویزیو (vsdx)", "image", "vsdx", {"image"})
                    if top in ("documents", "fixeddocseq.fdseq"):
                        return _rt("xps", "XPS document", "سند XPS", "pdf", "", {"pdf"})
            if "meta-inf/manifest.mf" in lower or any(n.endswith(".class") for n in lower):
                return _rt("jar", "Java program (JAR)", "برنامهٔ جاوا (JAR)", "executable")
            if any(n.endswith(".kml") for n in lower) and len(names) < 2000:
                return _rt("kmz", "Google Earth KMZ", "نقشهٔ KMZ گوگل ارث", "text", "kmz", {"text"})
            if "3d/3dmodel.model" in lower:
                return _rt("3mf", "3D model (3MF)", "مدل سه‌بعدی 3MF", "text", "3mf", {"text"})
    except (zipfile.BadZipFile, OSError, KeyError, ValueError, RuntimeError, EOFError):
        return _rt("zip-broken", "damaged ZIP container", "فایل ZIP خراب", "unknown", kinds=set(), strong=False)
    return archive


def ooxml_main_part(zf: zipfile.ZipFile) -> str | None:
    """The office document's main part, found the official way (``_rels/.rels`` officeDocument relation)."""
    names = {i.filename: i for i in zf.infolist()}
    rels = next((n for n in names if n.lower() == "_rels/.rels"), None)
    if rels:
        try:
            data = zf.read(rels)[:1 << 20].decode("utf-8", "replace")
        except (KeyError, RuntimeError, zipfile.BadZipFile):
            data = ""
        for m in re.finditer(r"<Relationship\b[^>]*>", data):
            tag = m.group(0)
            if re.search(r'Type="[^"]*/officeDocument"', tag):
                t = re.search(r'Target="([^"]+)"', tag)
                if t:
                    target = t.group(1).lstrip("/").replace("\\", "/")
                    hit = next((n for n in names if n.lower() == target.lower()), None)
                    if hit:
                        return hit
    for fixed in ("word/document.xml", "xl/workbook.xml", "xl/workbook.bin", "ppt/presentation.xml", "visio/document.xml"):
        hit = next((n for n in names if n.lower() == fixed), None)
        if hit:
            return hit
    return None


def _identify_ole(path: Path | None) -> RealType:
    from backend.app.scanners import documents

    if path is None:
        return _rt("ole", "Microsoft compound file (OLE2)", "فایل مرکب مایکروسافت (OLE2)", "ole")
    try:
        names = set(documents.ole_stream_names(path))
    except (documents.OleError, struct.error, OSError, ValueError):
        return _rt("ole-broken", "damaged Microsoft compound file", "فایل مرکب مایکروسافت خراب", "unknown",
                   kinds=set(), strong=False)
    if "worddocument" in names:
        return _rt("doc", "Word 97-2003 document (.doc)", "سند ورد ۹۷ (doc)", "word", "doc", {"word"})
    if "workbook" in names or "book" in names:
        return _rt("xls", "Excel 97-2003 workbook (.xls)", "کارپوشه اکسل ۹۷ (xls)", "sheet", "xls", {"sheet"})
    if "powerpoint document" in names:
        return _rt("ppt", "PowerPoint 97-2003 (.ppt)", "ارائهٔ پاورپوینت ۹۷ (ppt)", "slides", "ppt", {"slides"})
    if "visiodocument" in names:
        return _rt("vsd", "Visio drawing (.vsd)", "نقشهٔ ویزیو (vsd)", "image", "vsd", {"image"})
    if "__properties_version1.0" in names:
        return _rt("msg", "Outlook message (.msg)", "نامهٔ اوت‌لوک (msg)", "text", "msg", {"text"})
    if "encryptedpackage" in names:
        return _rt("office-protected", "password-protected Office file", "فایل آفیس رمزدار", "word", "",
                   {"word", "sheet", "slides"})
    return _rt("ole", "Windows Installer or unknown compound file (OLE2)", "بستهٔ نصب ویندوز یا فایل مرکب ناشناخته",
               "ole")


def identify(path: Path | None, head: bytes | None = None) -> RealType:
    """What the bytes really are. ``head`` = the first bytes (at least 1 KiB when available); ``path`` lets
    ZIP/OLE containers be refined by their inner structure and pages be checked for scripts."""
    if head is None:
        head = _read(path, 1024)
    if not head:
        return EMPTY
    h = head
    # ------- programs, shortcuts, installers
    if _pe(h):
        return _rt("pe", "Windows program (EXE/DLL)", "برنامهٔ ویندوز (EXE/DLL)", "executable")
    if _elf(h):
        return _rt("elf", "Linux program (ELF)", "برنامهٔ لینوکس (ELF)", "executable")
    if _macho(h):
        return _rt("macho", "macOS or Java program", "برنامهٔ مک یا جاوا", "executable")
    if h.startswith(b"dex\n0"):
        return _rt("dex", "Android program (DEX)", "برنامهٔ اندروید (DEX)", "executable")
    if h.startswith(b"L\x00\x00\x00\x01\x14\x02\x00"):
        return _rt("lnk", "Windows shortcut (LNK)", "میان‌بر ویندوز (LNK)", "shortcut")
    if h.startswith(b"MSCF\x00\x00\x00\x00"):
        return _rt("cab", "Windows cabinet / installer (CAB)", "بستهٔ نصب ویندوز (CAB)", "installer")
    if h.startswith((b"\xed\xab\xee\xdb", b"!<arch>\ndebian")):
        return _rt("pkg", "Linux installer package", "بستهٔ نصب لینوکس", "installer")
    # ------- archives and containers
    if h.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return _identify_zip(path)
    if h.startswith(OLE_MAGIC):
        return _identify_ole(path)
    if h.startswith(b"Rar!\x1a\x07"):
        return _rt("rar", "RAR archive", "فایل فشردهٔ RAR", "archive")
    if h.startswith(b"7z\xbc\xaf\x27\x1c"):
        return _rt("7z", "7-Zip archive", "فایل فشردهٔ 7-Zip", "archive")
    if h.startswith(b"\x1f\x8b\x08"):
        return _rt("gz", "gzip archive", "فایل فشردهٔ gzip", "archive")
    if re.match(rb"BZh[1-9]1AY&SY", h):
        return _rt("bz2", "bzip2 archive", "فایل فشردهٔ bzip2", "archive")
    if h.startswith((b"\xfd7zXZ\x00", b"\x28\xb5\x2f\xfd")):
        return _rt("xz", "XZ / Zstandard archive", "فایل فشردهٔ XZ", "archive")
    if len(h) >= 262 and h[257:262] == b"ustar":
        return _rt("tar", "TAR archive", "فایل فشردهٔ TAR", "archive")
    # ------- documents
    pdf_at = h.find(b"%PDF-")
    if 0 <= pdf_at < 1024 and (pdf_at == 0 or not _strong_binary(h[:pdf_at])):
        return _rt("pdf", "PDF document", "سند PDF", "pdf", "pdf", {"pdf"})
    if h.lstrip(b"\xef\xbb\xbf \t\r\n").startswith(b"{\\rtf"):
        return _rt("rtf", "RTF document", "سند RTF", "word", "rtf", {"word"})
    # ------- images
    if h.startswith(b"\xff\xd8\xff"):
        return _rt("jpeg", "JPEG image", "تصویر JPEG", "image", "jpg")
    if h.startswith(b"\x89PNG\r\n\x1a\n"):
        return _rt("png", "PNG image", "تصویر PNG", "image", "png")
    if h.startswith((b"GIF87a", b"GIF89a")):
        return _rt("gif", "GIF image", "تصویر GIF", "image", "gif")
    if h.startswith(b"RIFF") and h[8:12] == b"WEBP":
        return _rt("webp", "WebP image", "تصویر WebP", "image", "webp")
    if h.startswith(b"BM") and len(h) >= 26 and struct.unpack("<I", h[14:18])[0] in (12, 40, 52, 56, 64, 108, 124):
        return _rt("bmp", "BMP image", "تصویر BMP", "image", "bmp")
    if h.startswith((b"II*\x00", b"MM\x00*", b"II+\x00", b"MM\x00+")):
        return _rt("tiff", "TIFF image", "تصویر TIFF", "image", "tif")
    if h.startswith(b"8BPS"):
        return _rt("psd", "Photoshop image", "تصویر فتوشاپ", "image", "psd")
    if h.startswith(b"\x00\x00\x00\x0cjP  \r\n\x87\n"):
        return _rt("jp2", "JPEG 2000 image", "تصویر JPEG 2000", "image", "jp2")
    if h.startswith((b"\xff\x0a", b"\x00\x00\x00\x0cJXL \r\n\x87\n")):
        return _rt("jxl", "JPEG XL image", "تصویر JPEG XL", "image", "jxl")
    if h[:4] == b"\x00\x00\x01\x00" and len(h) >= 22 and 0 < h[4] + h[5] * 256 < 256:
        return _rt("ico", "Windows icon", "آیکون ویندوز", "image", "ico")
    # ------- audio / video
    iso = _iso(h)
    if iso is not None:
        return iso
    if h.startswith(b"\x1a\x45\xdf\xa3"):
        webm = b"webm" in h[:64]
        return _rt("webm" if webm else "mkv", "WebM video" if webm else "Matroska video (MKV)",
                   "ویدیوی WebM" if webm else "ویدیوی MKV", "av", "webm" if webm else "mkv", {"av"})
    if h.startswith((b"RIFF", b"RF64")) and h[8:12] == b"WAVE":
        return _rt("wav", "WAV audio", "صوت WAV", "av", "wav", {"av"})
    if h.startswith(b"RIFF") and h[8:12] == b"AVI ":
        return _rt("avi", "AVI video", "ویدیوی AVI", "av", "avi", {"av"})
    if h.startswith(b"FORM") and h[8:12] in (b"AIFF", b"AIFC"):
        return _rt("aiff", "AIFF audio", "صوت AIFF", "av", "aiff", {"av"})
    if h.startswith(b"fLaC"):
        return _rt("flac", "FLAC audio", "صوت FLAC", "av", "flac", {"av"})
    if h.startswith(b"OggS"):
        return _rt("ogg", "Ogg audio/video", "صوت/ویدیوی Ogg", "av", "ogg", {"av"})
    if h.startswith(b"\x30\x26\xb2\x75\x8e\x66\xcf\x11"):
        return _rt("asf", "Windows Media (WMV/WMA)", "ویدیوی ویندوز مدیا (WMV)", "av", "wmv", {"av"})
    if h.startswith(b"FLV\x01"):
        return _rt("flv", "Flash video (FLV)", "ویدیوی FLV", "av", "", {"av"})
    if h.startswith(b"ID3"):
        return _rt("mp3", "MP3 audio", "صوت MP3", "av", "mp3", {"av"})
    if h.startswith((b"\x00\x00\x01\xba", b"\x00\x00\x01\xb3")):
        return _rt("mpeg", "MPEG video", "ویدیوی MPEG", "av", "mpg", {"av"})
    if len(h) > 376 and h[0] == 0x47 and h[188] == 0x47 and h[376] == 0x47:
        return _rt("ts", "MPEG transport stream", "ویدیوی TS", "av", "ts", {"av"}, strong=False)
    if len(h) > 1 and h[0] == 0xFF and (h[1] & 0xF6) == 0xF0:
        return _rt("aac", "AAC audio", "صوت AAC", "av", "aac", {"av"}, strong=False)
    if len(h) > 2 and h[0] == 0xFF and (h[1] & 0xE0) == 0xE0 and (h[1] & 0x06) and (h[2] & 0xF0) != 0xF0:
        return _rt("mp3", "MP3 audio", "صوت MP3", "av", "mp3", {"av"}, strong=False)
    # ------- fonts and other strong binary signatures used by the enterprise formats
    if h[:4] in (b"OTTO", b"\x00\x01\x00\x00", b"true", b"ttcf"):
        return _rt("font", "font file", "فایل قلم (فونت)", "font", "otf" if h[:4] == b"OTTO" else "ttf", {"font"})
    if h.startswith((b"wOFF", b"wOF2")):
        return _rt("woff", "web font", "قلم وب", "font", "woff" if h[3:4] == b"F" else "woff2", {"font"})
    # ------- text (scripts, web pages, XML, tables, plain text)
    t = _identify_text(h, path)
    if t is not None:
        return t
    return UNKNOWN


def _strong_binary(data: bytes) -> bool:
    return bool(data) and (_pe(data) or _elf(data) or data[:4] in _MACHO or data.startswith((b"PK\x03\x04", OLE_MAGIC)))


# ---------------------------------------------------------------------------------------------
# Decision
# ---------------------------------------------------------------------------------------------
@dataclass
class Decision:
    verdict: str            # match | harmless | other | disguised | damaged
    real: RealType
    validate_as: str = ""   # the extension whose checks apply (claimed ext, or the real format's)
    reason: str = ""        # Persian, for the user and the report


# Claimed extensions that legitimately hold another identified container (checked deeper by their validator).
LEGIT_REAL = {
    "ai": {"pdf"}, "kmz": {"kmz"}, "3mf": {"3mf"}, "epub": {"epub"}, "dwf": {"zip"},
    "drp": {"zip"}, "msg": {"msg"}, "vsd": {"vsd"}, "vsdx": {"vsdx"}, "xlsb": {"xlsb"}, "odg": {"odg"},
    "dcm": {"tiff"}, "dicom": {"tiff"},
}


def same_format(claimed: str, real: RealType) -> bool:
    if not real.ext and real.id not in LEGIT_REAL.get(claimed, set()):
        return False
    if real.ext in equivalents(claimed) or real.id in LEGIT_REAL.get(claimed, set()):
        return True
    fam = {  # several extensions, one validator family
        "mp4": {"mp4", "mov", "m4v", "m4a", "3gp", "lrv"}, "mov": {"mp4", "mov", "m4v", "m4a", "3gp", "lrv"},
        "mkv": {"mkv", "webm"},
    }
    for group in fam.values():
        if claimed in group and real.ext in group:
            return True
    if real.id in ("docm", "xlsm", "pptm") and claimed in (real.id, real.ext):
        return True
    return False


def decide(claimed: str, real: RealType, allowed: set[str], supported: set[str]) -> Decision:
    """What a difference between the claimed extension and the identified content means (see module doc)."""
    name_fa = real.label_fa
    if real.dangerous:
        return Decision("disguised", real, reason=f"فایل جعلی: پسوندش «.{claimed}» است ولی در واقع {name_fa} است")
    if real.group == "unknown":
        why = "خالی است" if real is EMPTY else "محتوایش برای هیچ فرمت شناخته‌شده‌ای جور نیست"
        return Decision("damaged", real, reason=f"فایل خراب است یا شناخته نشد: پسوندش «.{claimed}» است ولی {why}")
    if same_format(claimed, real):
        return Decision("match", real, validate_as=claimed)
    real_ext = real.ext
    checkable = bool(real_ext) and (real_ext in supported or real_ext in ("html", "xml-office"))
    same_kind = bool(kinds_of_ext(claimed) & set(real.kinds))
    real_allowed = bool(real_ext) and bool(expand_allowed({real_ext}) & allowed)
    if checkable and (same_kind or real_allowed):
        return Decision("harmless", real, validate_as=real_ext,
                        reason=f"پسوند «.{claimed}» است ولی محتوا {name_fa} است؛ محتوای واقعی بررسی شد و بی‌خطر است")
    if real.group in DOCUMENT_GROUPS and real.strong:
        # a document (it can carry macros, scripts or exploits) that the role does not allow, named as another
        # kind of file: this is how documents are smuggled past a format rule
        return Decision("disguised", real,
                        reason=f"فایل جعلی: پسوندش «.{claimed}» است ولی در واقع {name_fa} است (برای نقش شما مجاز نیست)")
    if not checkable and same_kind:
        return Decision("other", real, reason=f"محتوای این فایل {name_fa} است که کیوسک نمی‌تواند آن را بررسی کند")
    return Decision("other", real, reason=f"پسوند «.{claimed}» است ولی محتوا {name_fa} است که برای نقش شما مجاز نیست")


# ---------------------------------------------------------------------------------------------
# What follows the logical end of a file
# ---------------------------------------------------------------------------------------------
TAIL_NOTE_BYTES = 64 * 1024          # unknown data up to this size is only noted
TAIL_SCAN_BYTES = 256 * 1024 * 1024  # dangerous-signature scan limit

_SIG_SCAN = re.compile(
    rb"PK\x03\x04[\x0a-\x3f]\x00|Rar!\x1a\x07|7z\xbc\xaf\x27\x1c|\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1|%PDF-[12]\.|"
    rb"\x7fELF[\x01\x02][\x01\x02]\x01|MSCF\x00\x00\x00\x00|[\xce\xcf]\xfa\xed\xfe[\x07\x0c\x12]\x00\x00[\x00\x01]|"
    rb"<script|<html|<\?php|<!doctype html|<hta:|MZ", re.IGNORECASE)


def _dangerous_in(data: bytes, base_offset: int = 0) -> str | None:
    for m in _SIG_SCAN.finditer(data):
        sig = m.group(0)
        if sig == b"MZ" or sig == b"mz" or sig.lower() == b"mz":
            if sig != b"MZ":
                continue
            i = m.start()
            hdr = data[i:i + 64]
            if len(hdr) == 64:
                off = struct.unpack("<I", hdr[60:64])[0]
                if 64 <= off <= 4096 and data[i + off:i + off + 4] == b"PE\x00\x00":
                    return "Windows program"
            continue
        low = sig.lower()
        if low.startswith(b"pk"):
            return "ZIP archive"
        if low.startswith(b"rar"):
            return "RAR archive"
        if low.startswith(b"7z"):
            return "7-Zip archive"
        if sig.startswith(OLE_MAGIC):
            return "Office/installer compound file"
        if low.startswith(b"%pdf"):
            return "PDF document"
        if low.startswith(b"\x7felf"):
            return "Linux program"
        if low.startswith(b"mscf"):
            return "cabinet installer"
        if sig[:1] in (b"\xce", b"\xcf"):
            return "macOS program"
        return "web page or script"
    return None


def dangerous_after(path: Path, start: int, end: int) -> Problem | None:
    """2.12: strong program/archive/document/script signatures in ``path[start:end]`` (used for a JPEG with no
    end marker, where glued data would hide inside the image data). Returns a danger Problem or None."""
    if end - start > TAIL_SCAN_BYTES:
        return Problem("تصویر بدون علامت پایان و بزرگ‌تر از حد بررسی است", "damaged", "extra_unknown")
    with path.open("rb") as f:
        f.seek(start)
        carry = b""
        left = end - start
        while left > 0:
            chunk = f.read(min(4 << 20, left))
            if not chunk:
                break
            data = carry + chunk
            found = _dangerous_in(data)
            if found:
                return danger(f"فایل چندچهره (polyglot): داخل دادهٔ تصویر یک {found} پنهان شده است", "polyglot")
            carry = data[-4200:]
            left -= len(chunk)
    return None


def _all_padding(path: Path, start: int, end: int) -> bool:
    with path.open("rb") as f:
        f.seek(start)
        left = end - start
        while left > 0:
            chunk = f.read(min(left, 1 << 20))
            if not chunk:
                return True
            if chunk.strip(b"\x00 \t\r\n") and chunk.strip(b"\xff"):
                return False
            left -= len(chunk)
    return True


def _skip_iso(f: io.BufferedReader, pos: int, end: int) -> int:
    start = pos
    seen = False
    while pos + 8 <= end:
        f.seek(pos)
        hdr = f.read(16)
        size, typ = struct.unpack(">I4s", hdr[:8])
        if not re.fullmatch(rb"[a-zA-Z0-9 _\-]{4}", typ):
            break
        if size == 1:
            size = struct.unpack(">Q", hdr[8:16])[0]
        elif size == 0:
            size = end - pos
        if size < 8 or pos + size > end:
            break
        if not seen and typ not in _ISO_BOXES:
            break
        seen = True
        pos += size
    return pos if seen else start


def _skip_riff_chunks(f: io.BufferedReader, pos: int, end: int, big_endian: bool = False) -> int:
    while pos + 8 <= end:
        f.seek(pos)
        hdr = f.read(8)
        typ, size = hdr[:4], struct.unpack(">I" if big_endian else "<I", hdr[4:8])[0]
        if not re.fullmatch(rb"[A-Za-z0-9 _]{4}", typ) or pos + 8 + size > end:
            break
        pos += 8 + size + (size & 1)
    return min(pos, end)


def inspect_tail(path: Path, start: int, size: int, family: str, reject_unknown: bool = True) -> Problem | None:
    """Classifies the bytes after a file's logical end (``start``). ``family``: jpeg | png | gif | riff | aiff |
    iso | pdf | zip | other. Returns None when there is nothing, else a Problem (note | danger | damaged)."""
    from backend.app.scanners.formats import _jpeg_end

    if start >= size:
        return None
    end = size
    known: list[str] = []
    with path.open("rb") as f:
        # Samsung SEF trailer: ... SEFH <entries> <dir size:4> "SEFT" at the very end
        f.seek(max(0, size - 8))
        last = f.read(8)
        if last.endswith(b"SEFT") and len(last) == 8:
            sef_len = struct.unpack("<I", last[:4])[0]
            sef_start = size - 8 - sef_len
            if start <= sef_start < size:
                f.seek(sef_start)
                if f.read(4) == b"SEFH":
                    end = sef_start
                    known.append("Samsung camera data")
        pos = start
        unknown_from = None
        for _ in range(64):
            if pos >= end:
                break
            f.seek(pos)
            h = f.read(16)
            if family in ("jpeg", "other") and h.startswith(b"\xff\xd8\xff"):
                nxt = _jpeg_end(f, end, pos)
                if isinstance(nxt, int):
                    pos = nxt
                    known.append("another JPEG image")
                    continue
            if family in ("riff",):
                nxt = _skip_riff_chunks(f, pos, end)
                if nxt > pos:
                    pos = nxt
                    known.append("audio/video chunks")
                    continue
            if family == "aiff":
                nxt = _skip_riff_chunks(f, pos, end, big_endian=True)
                if nxt > pos:
                    pos = nxt
                    known.append("audio chunks")
                    continue
            if h.startswith(b"ID3") and len(h) >= 10:
                n = (h[6] << 21) | (h[7] << 14) | (h[8] << 7) | h[9]
                pos = min(end, pos + 10 + n + (10 if h[5] & 0x10 else 0))
                known.append("ID3 tag")
                continue
            if h.startswith(b"TAG") and end - pos == 128:
                pos = end
                known.append("ID3v1 tag")
                continue
            if h.startswith(b"APETAGEX"):
                pos = end if end - pos <= 1 << 20 else pos
                if pos == end:
                    known.append("APE tag")
                    continue
            nxt = _skip_iso(f, pos, end)
            if nxt > pos:
                known.append("embedded video (motion photo)")
                pos = nxt
                continue
            if h.startswith(b"MotionPhoto_Data"):
                pos += 16
                continue
            unknown_from = pos
            break
        if unknown_from is None or _all_padding(path, unknown_from, end):
            if known:
                return note("داده‌های شناخته‌شدهٔ دوربین/ضبط بعد از پایان فایل: " + "، ".join(sorted(set(known))),
                            "extra_known")
            return None
        # unknown bytes: look for a program, an archive, a document or a script anywhere in them
        unknown_len = end - unknown_from
        scanned = 0
        f.seek(unknown_from)
        carry = b""
        while scanned < min(unknown_len, TAIL_SCAN_BYTES):
            chunk = f.read(min(4 << 20, unknown_len - scanned))
            if not chunk:
                break
            data = carry + chunk
            found = _dangerous_in(data)
            if found:
                return danger(f"فایل چندچهره (polyglot): بعد از پایان فایل، یک {found} چسبانده شده است", "polyglot")
            carry = data[-4200:]
            scanned += len(chunk)
    if unknown_len > TAIL_SCAN_BYTES:
        return Problem(f"{unknown_len} بایت دادهٔ ناشناخته بعد از پایان فایل (بیش از حد بررسی)", "damaged", "extra_unknown")
    if unknown_len <= TAIL_NOTE_BYTES or not reject_unknown:
        return note(f"{unknown_len} بایت دادهٔ اضافهٔ بی‌خطر بعد از پایان فایل (برنامه، فایل فشرده یا اسکریپت نیست)",
                    "extra_data")
    return Problem(f"{unknown_len} بایت دادهٔ ناشناخته بعد از پایان فایل؛ فایل خراب یا دست‌کاری‌شده است", "damaged",
                   "extra_unknown")


# ---------------------------------------------------------------------------------------------
# Spreadsheet/document exports that are markup (HTML tables, Office 2003 XML) – checked as what they are
# ---------------------------------------------------------------------------------------------
def check_markup(path: Path, kind: str) -> tuple[Problem | None, list[str]]:
    """``kind`` html | xml-office. Returns (problem, active-content findings)."""
    from backend.app.scanners import documents

    size = path.stat().st_size
    if size > ACTIVE_SCAN_BYTES:
        return Problem("بزرگ‌تر از حدی است که کیوسک بتواند صفحهٔ وب/XML را کامل بررسی کند", "damaged"), []
    raw = path.read_bytes()
    if markup_is_active(path, raw[:1024]):
        return danger("اسکریپت، شیء فعال یا XSLT داخل صفحه/XML", "active_markup"), []
    if kind == "xml-office":
        try:
            from defusedxml import ElementTree as DET
            from defusedxml.common import DefusedXmlException

            try:
                DET.fromstring(raw, forbid_dtd=True, forbid_entities=True, forbid_external=True)
            except DefusedXmlException as exc:
                return danger(f"Unsafe XML construct: {exc.__class__.__name__}"), []
        except Exception as exc:
            return Problem(f"Malformed XML: {str(exc)[:120]}"), []
    text = re.sub(r"<[^>]{0,2000}>", ",", decode_text(raw))
    findings = []
    if documents._CSV_FORMULA.search(text):
        findings.append("Spreadsheet formula that calls out (CSV/DDE injection)")
    return None, findings
