"""Format-specific structural validators (C10).

Every allowed extension maps to exactly one validator. An extension without a validator is never
accepted (fail-closed). Two levels exist:

* ``check_header(ext, head)`` – positive magic-byte check on the first 1 KiB (pre-flight, on the USB).
* ``check_structure(ext, path, policy)`` – deep check on the scratch copy: container walk, trailing
  data (polyglot) detection, text/XML sidecar sanitisation, project-archive inspection.

All checks are read-only and never modify a byte of the media.
"""

from __future__ import annotations

import io
import re
import struct
import zipfile
from pathlib import Path
from collections.abc import Callable
from typing import Any

from backend.app.scanners import catalog, documents, enterprise, filetype, software
from backend.app.scanners.filetype import danger, inspect_tail, note

HEAD_BYTES = 1024
MAX_SIDECAR_BYTES = 16 * 1024 * 1024
MAX_PROJECT_ARCHIVE_BYTES = 512 * 1024 * 1024

# ---------------------------------------------------------------------------------------------
# Format families
# ---------------------------------------------------------------------------------------------
ISO_BMFF_EXTS = {"mp4", "mov", "m4a", "heic", "heif", "avif", "cr3", "braw", "crm", "m4v", "3gp", "lrv"}
TIFF_EXTS = {"tif", "tiff", "dng", "cr2", "nef", "nrw", "arw", "srf", "sr2", "pef", "iiq"}
TEXT_SIDECAR_EXTS = {"srt", "ass", "ssa", "vtt", "sub", "edl", "cube", "3dl", "lut", "ale"}
XML_SIDECAR_EXTS = {"xmp", "xml", "fcpxml", "cdl"}
PROJECT_ARCHIVE_EXTS = {"drp"}
# Containers/streams that ffprobe must be able to parse completely.
FFPROBE_EXTS = {
    "mp4", "mov", "m4v", "mxf", "mkv", "avi", "mts", "m2ts", "ts", "webm", "wmv", "mpg", "mpeg", "vob",
    "dv", "wav", "aif", "aiff", "mp3", "flac", "aac", "m4a", "ogg", "3gp", "lrv",
}

# Formats whose whole structure is walked on the scratch copy (not only the first bytes).
DEEP_CHECKED_EXTS = (
    {"jpg", "jpeg", "png", "gif", "wav", "avi", "webp", "aif", "aiff"} | ISO_BMFF_EXTS | TEXT_SIDECAR_EXTS
    | XML_SIDECAR_EXTS | PROJECT_ARCHIVE_EXTS | FFPROBE_EXTS | (documents.ALL_EXTS - documents.ENTERPRISE_EXTS)
    | enterprise.DEEP_EXTS | {"iso", "vhd", "hex"}
)

ISO_TOP_LEVEL_BOXES = {
    b"ftyp", b"moov", b"mdat", b"free", b"skip", b"wide", b"pnot", b"uuid", b"meta", b"moof", b"mfra",
    b"styp", b"sidx", b"ssix", b"prft", b"pdin", b"emsg", b"junk", b"PICT", b"pict",
}
HEIF_BRANDS = {b"heic", b"heix", b"hevc", b"hevx", b"heim", b"heis", b"mif1", b"msf1", b"avif", b"avis"}


def _strip_bom(data: bytes) -> bytes:
    for bom in (b"\xef\xbb\xbf", b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff", b"\xff\xfe", b"\xfe\xff"):
        if data.startswith(bom):
            return data[len(bom):]
    return data


# ---------------------------------------------------------------------------------------------
# Header (pre-flight) checks: (ok, hint)
# ---------------------------------------------------------------------------------------------
def _iso_header(ext: str, head: bytes) -> tuple[bool, str]:
    if len(head) < 12 or head[4:8] not in ISO_TOP_LEVEL_BOXES:
        return False, "Expected ISO-BMFF/QuickTime box structure (ftyp/moov/mdat/wide)"
    if head[4:8] == b"ftyp":
        brand = head[8:12]
        if ext in ("heic", "heif", "avif") and brand not in HEIF_BRANDS:
            return False, f"ftyp brand {brand!r} is not HEIF"
        if ext == "cr3" and brand != b"crx ":
            return False, f"ftyp brand {brand!r} is not Canon CR3"
    return True, ""


def _ts_header(head: bytes, packet: int, offset: int) -> tuple[bool, str]:
    needed = offset + packet * 2 + 1
    if len(head) < needed:
        return (len(head) > offset and head[offset] == 0x47), "Expected MPEG-TS sync byte 0x47"
    ok = head[offset] == 0x47 and head[offset + packet] == 0x47 and head[offset + 2 * packet] == 0x47
    return ok, f"Expected MPEG-TS sync bytes every {packet} bytes"


def _text_header(ext: str, head: bytes) -> tuple[bool, str]:
    if filetype.text_encoding(head) is None:
        return False, "Binary data in a text sidecar"
    body = _strip_bom(head)
    if ext == "vtt" and not body.lstrip().startswith(b"WEBVTT"):
        return False, "WebVTT must start with 'WEBVTT'"
    if ext in ("ass", "ssa") and not body.lstrip().lower().startswith(b"[script info]"):
        return False, "ASS/SSA must start with '[Script Info]'"
    return True, ""


def _xml_header(head: bytes) -> tuple[bool, str]:
    body = _strip_bom(head).lstrip()
    return body.startswith(b"<"), "Expected XML document"


HeaderCheck = Callable[[str, bytes], tuple[bool, str]]

_HEADER_CHECKS: dict[str, HeaderCheck] = {}


def _reg(exts: set[str] | tuple[str, ...], fn: HeaderCheck) -> None:
    for e in exts:
        _HEADER_CHECKS[e] = fn


_reg(("jpg", "jpeg", "jpe", "jfif"), lambda e, h: (h.startswith(b"\xff\xd8\xff"), "Expected JPEG header (FF D8 FF)"))
_reg(("png",), lambda e, h: (h.startswith(b"\x89PNG\r\n\x1a\n"), "Expected PNG header"))
_reg(("gif",), lambda e, h: (h.startswith((b"GIF87a", b"GIF89a")), "Expected GIF header"))
_reg(("bmp",), lambda e, h: (h.startswith(b"BM") and len(h) >= 26, "Expected BMP header"))
_reg(("webp",), lambda e, h: (h.startswith(b"RIFF") and h[8:12] == b"WEBP", "Expected RIFF/WEBP header"))
_reg(TIFF_EXTS, lambda e, h: (h.startswith((b"II*\x00", b"MM\x00*", b"II+\x00", b"MM\x00+")), "Expected TIFF/RAW header"))
_reg(("orf",), lambda e, h: (h.startswith((b"IIRO", b"IIRS", b"MMOR", b"II*\x00", b"MM\x00*")), "Expected Olympus RAW header"))
_reg(("rw2",), lambda e, h: (h.startswith((b"IIU\x00", b"II*\x00")), "Expected Panasonic RAW header"))
_reg(("raf",), lambda e, h: (h.startswith(b"FUJIFILMCCD-RAW"), "Expected Fujifilm RAF header"))
_reg(("psd", "psb"), lambda e, h: (h.startswith(b"8BPS"), "Expected Adobe Photoshop (8BPS) header"))
_reg(ISO_BMFF_EXTS, _iso_header)
_reg(("mkv", "webm"), lambda e, h: (h.startswith(b"\x1a\x45\xdf\xa3"), "Expected Matroska/EBML header"))
_reg(("avi",), lambda e, h: (h.startswith(b"RIFF") and h[8:12] == b"AVI ", "Expected RIFF/AVI header"))
_reg(("wav",), lambda e, h: (h.startswith((b"RIFF", b"RF64")) and h[8:12] == b"WAVE", "Expected RIFF/WAVE header"))
_reg(("aif", "aiff"), lambda e, h: (h.startswith(b"FORM") and h[8:12] in (b"AIFF", b"AIFC"), "Expected AIFF header"))
_reg(("flac",), lambda e, h: (h.startswith(b"fLaC"), "Expected FLAC header"))
_reg(("ogg",), lambda e, h: (h.startswith(b"OggS"), "Expected Ogg header"))
_reg(("mp3",), lambda e, h: (h.startswith(b"ID3") or (len(h) > 1 and h[0] == 0xFF and (h[1] & 0xE0) == 0xE0), "Expected MP3/ID3 header"))
_reg(("aac",), lambda e, h: (h.startswith((b"ADIF", b"ID3")) or len(h) > 1 and h[0] == 255 and h[1] & 246 == 240, "Expected AAC ADTS/ADIF header"))
_reg(("mxf",), lambda e, h: (h.startswith(b"\x06\x0e\x2b\x34\x02\x05\x01\x01\x0d\x01\x02"), "Expected SMPTE MXF partition pack"))
_reg(("wmv",), lambda e, h: (h.startswith(b"\x30\x26\xb2\x75\x8e\x66\xcf\x11"), "Expected ASF/WMV header"))
_reg(("r3d",), lambda e, h: (b"RED1" in h[:16] or b"RED2" in h[:16], "Expected RED R3D header"))
_reg(("ts",), lambda e, h: _ts_header(h, 188, 0))
_reg(("mts", "m2ts"), lambda e, h: _ts_header(h, 192, 4))
_reg(("mpg", "mpeg", "vob"), lambda e, h: (h.startswith((b"\x00\x00\x01\xba", b"\x00\x00\x01\xb3")), "Expected MPEG-PS pack/sequence header"))
_reg(("dv",), lambda e, h: (len(h) > 2 and h[0] == 0x1F and h[1] == 0x07, "Expected DV DIF header block"))
_reg(("ari",), lambda e, h: (h.startswith(b"ARRI\x12\x34\x56\x78"), "Expected ARRIRAW header"))
_reg(("cine",), lambda e, h: (h.startswith(b"CI") and len(h) >= 44, "Expected Phantom CINE header"))
_reg(("prores",), lambda e, h: (h[4:8] == b"icpf", "Expected Apple ProRes frame ('icpf')"))
_reg(TEXT_SIDECAR_EXTS, _text_header)
_reg(XML_SIDECAR_EXTS, lambda e, h: _xml_header(h))
_reg(PROJECT_ARCHIVE_EXTS, lambda e, h: (h.startswith(b"PK\x03\x04"), "Expected ZIP-based project archive"))


_reg(documents.ALL_EXTS, documents.header_ok)
_reg(software.SOFTWARE_EXTS, software.header_ok)  # 2.7: only reachable for a role with approved software on

# Camera card metadata (AVCHD/Blu-ray structure written by Sony/Panasonic cameras). Without these a normal
# camera card was blocked by the strict policy just because of its index files.
_reg(("bdm",), lambda e, h: (h[:8] in (b"INDX0100", b"INDX0200", b"INDX0300", b"MOBJ0100", b"MOBJ0200", b"MOBJ0300"),
                             "Expected AVCHD index/movie-object file"))
_reg(("mpl",), lambda e, h: (h[:4] == b"MPLS" and h[4:6] == b"01" or h[:4] == b"MPLS" and h[4:6] == b"02"
                             or h[:4] == b"MPLS" and h[4:6] == b"03", "Expected AVCHD playlist (MPLS)"))
_reg(("cpi",), lambda e, h: (h[:4] == b"HDMV" and h[4:6] in (b"01", b"02", b"03"), "Expected AVCHD clip info (HDMV)"))


# ---------------------------------------------------------------------------------------------
# Custom formats defined by the admin (2.2): extension + byte signature(s), or "text".
# They only get a signature check (no deep structure check) and the AV scan; the UI says so.
# ---------------------------------------------------------------------------------------------
# Never definable as a custom format: executables, scripts and installers stay impossible to allow.
FORBIDDEN_CUSTOM_EXTS = {
    "exe", "dll", "com", "scr", "pif", "cpl", "msi", "msp", "msc", "bat", "cmd", "ps1", "psm1", "vbs", "vbe",
    "js", "jse", "wsf", "wsh", "hta", "jar", "class", "lnk", "url", "reg", "inf", "sys", "drv", "ocx", "sh",
    "bash", "zsh", "py", "pyc", "pl", "rb", "php", "elf", "so", "dylib", "app", "dmg", "pkg", "deb", "rpm",
    "apk", "ipa", "appx", "msix", "iso", "img", "vhd", "vhdx", "vmdk", "html", "htm", "xhtml", "svg", "chm",
    "scf", "library-ms", "settingcontent-ms", "application", "gadget", "xbap", "docm", "xlsm", "pptm",
}


class CustomFormat:
    __slots__ = ("ext", "label", "kind", "signatures", "max_size_mb")

    def __init__(self, ext: str, label: str, kind: str, signatures: list[dict], max_size_mb: int = 0):
        self.ext = ext
        self.label = label
        self.kind = kind  # "signature" | "text"
        self.signatures = signatures  # [{"offset": int, "hex": "89504e47"}]
        self.max_size_mb = max_size_mb

    def header_ok(self, head: bytes) -> tuple[bool, str]:
        if self.kind == "text":
            body = _strip_bom(head)
            if b"\x00" in body and not head.startswith((b"\xff\xfe", b"\xfe\xff")):
                return False, "Binary data in a text file"
            return True, ""
        for sig in self.signatures:
            want = bytes.fromhex(sig["hex"])
            off = int(sig.get("offset", 0))
            if head[off: off + len(want)] == want:
                return True, ""
        return False, f"None of the signatures defined for .{self.ext} matched"


_CUSTOM: dict[str, CustomFormat] = {}


def set_custom_formats(items: list[CustomFormat]) -> None:
    """Replaces the in-memory custom format table (called at start-up and after every admin change)."""
    global _CUSTOM
    _CUSTOM = {c.ext: c for c in items if c.ext not in _HEADER_CHECKS and c.ext not in FORBIDDEN_CUSTOM_EXTS}


def custom_format(ext: str) -> CustomFormat | None:
    return _CUSTOM.get(ext)


def builtin_extensions() -> set[str]:
    return set(_HEADER_CHECKS)


def supported_extensions() -> set[str]:
    return set(_HEADER_CHECKS) | set(_CUSTOM)


# How the admin panel groups formats when an admin picks a role's allowed formats (display only, 2.7: by use).
FORMAT_GROUPS: dict[str, tuple[str, ...]] = catalog.GROUPS


def format_catalog() -> list[dict[str, Any]]:
    """Every format a role may allow (the validator can verify it), with its display group, risk and names."""
    group_of = {ext: g for g, exts in FORMAT_GROUPS.items() for ext in exts}
    order = {g: i for i, g in enumerate(FORMAT_GROUPS)}
    items = []
    for e in supported_extensions():
        if e in filetype.ALIAS_ONLY:
            continue  # 2.12: only another name of a listed format (allowed together with it)
        c = _CUSTOM.get(e)
        item: dict[str, Any] = {"ext": e, "group": "custom" if c else group_of.get(e, "other"),
                "check": "signature" if c else ("deep" if e in DEEP_CHECKED_EXTS else "header"),
                "risk": catalog.risk_of(e, custom=bool(c))}
        same = sorted(filetype.equivalents(e) - {e})
        if same and not c:
            item["also"] = same  # 2.12: equivalent names that a role allowing this format accepts too
        if c:
            item["label"] = c.label
        elif e in catalog.NAMES:
            item["name"], item["name_fa"] = catalog.NAMES[e]
        items.append(item)
    return sorted(items, key=lambda i: (order.get(i["group"], 98 if i["group"] == "custom" else 99), i["ext"]))


def role_presets() -> list[dict]:
    """2.7: role templates per kind of work (only formats this kiosk can verify; never a high-risk one)."""
    ok = supported_extensions()
    out = []
    for pid, (fa, en, exts) in catalog.PRESETS.items():
        picked = sorted({e for e in exts if e in ok and catalog.risk_of(e) != "high"})
        out.append({"id": pid, "fa": fa, "en": en, "formats": picked})
    return out


def high_risk(exts: list[str] | set[str]) -> list[str]:
    return sorted(e for e in exts if catalog.risk_of(e, custom=e in _CUSTOM) == "high")


def check_header(ext: str, head: bytes) -> tuple[bool, str]:
    fn = _HEADER_CHECKS.get(ext)
    if fn is None and ext in _CUSTOM:
        return (_CUSTOM[ext].header_ok(head) if head else (False, "Empty file"))
    if fn is None:
        return False, f"No content validator exists for '.{ext}' (fail-closed)"
    if not head:
        return False, "Empty file"
    return fn(ext, head)


# ---------------------------------------------------------------------------------------------
# Deep structural checks on the scratch copy: return None when OK, otherwise the reason.
# ---------------------------------------------------------------------------------------------
_JPEG_STANDALONE = {0x01, *range(0xD0, 0xD8)}


def _jpeg_end(data: io.BufferedReader, size: int, start: int = 0, quirks: list[str] | None = None) -> int | str:
    """Walks JPEG markers from ``start``; returns offset just after EOI, or an error string.

    2.12: tolerant like libjpeg (and so every viewer and Telegram/WhatsApp/phone gallery): stray bytes between
    segments are skipped ("extraneous bytes before marker"), and a file that ends inside the image data without
    the 2-byte EOI marker is reported in ``quirks`` (``no_eoi``) instead of failing; the caller looks for glued programs and then
    transfers it with a note.
    """
    data.seek(start)
    if data.read(2) != b"\xff\xd8":
        return "JPEG does not start with SOI"
    pos = start + 2
    seen_sos = False
    while pos < size:
        data.seek(pos)
        if data.read(1) != b"\xff":
            # stray bytes before the next marker: find the next 0xFF followed by a real marker byte
            data.seek(pos)
            window = data.read(min(size - pos, 1 << 16))
            j = 0
            while True:
                j = window.find(b"\xff", j)
                if j == -1 or j == len(window) - 1 or window[j + 1] not in (0x00, 0xFF):
                    break
                j += 1
            if j == -1 or j == len(window) - 1:
                if seen_sos and quirks is not None:
                    quirks.append("no_eoi")
                    return size
                return f"Corrupt JPEG marker at offset {pos}"
            if quirks is not None and "stray" not in quirks:
                quirks.append("stray")
            pos += j
            data.seek(pos + 1)
        b = data.read(1)
        while b == b"\xff":  # optional fill bytes
            b = data.read(1)
        if not b:
            if seen_sos and quirks is not None:
                quirks.append("no_eoi")
                return size
            return "Truncated JPEG marker"
        marker = b[0]
        pos = data.tell()
        if marker == 0xD9:
            return pos
        if marker in _JPEG_STANDALONE:
            continue
        seg_len_raw = data.read(2)
        if len(seg_len_raw) != 2:
            if seen_sos and quirks is not None:
                quirks.append("no_eoi")
                return size
            return "Truncated JPEG segment"
        seg_len = struct.unpack(">H", seg_len_raw)[0]
        if seg_len < 2 or pos + seg_len > size:
            return f"Invalid JPEG segment length at offset {pos}"
        pos += seg_len
        if marker != 0xDA:
            continue
        if not seen_sos and quirks is not None:
            quirks.append(f"sos:{pos}")
        seen_sos = True
        # SOS: skip entropy-coded data up to the next real marker (not stuffing 0xFF00 or RSTn).
        data.seek(pos)
        while True:
            chunk = data.read(1 << 20)
            if not chunk:
                if quirks is not None:
                    quirks.append("no_eoi")
                    return size
                return "JPEG has no EOI marker"
            i = 0
            found = -1
            while True:
                i = chunk.find(b"\xff", i)
                if i == -1 or i == len(chunk) - 1:
                    break
                nxt = chunk[i + 1]
                if nxt == 0x00 or 0xD0 <= nxt <= 0xD7 or nxt == 0xFF:
                    i += 1
                    continue
                found = i
                break
            if found >= 0:
                pos += found
                break
            pos += len(chunk) - 1 if chunk.endswith(b"\xff") else len(chunk)
            data.seek(pos)
    if seen_sos and quirks is not None:
        quirks.append("no_eoi")
        return size
    return "JPEG has no EOI marker"


def _check_jpeg(path: Path, size: int) -> str | None:
    quirks: list[str] = []
    with path.open("rb") as f:
        end = _jpeg_end(f, size, quirks=quirks)
        if isinstance(end, str):
            return end
        # Multi-Picture Format (camera previews) appends further complete JPEG images; allow only those.
        guard = 0
        while end < size and guard < 16:
            f.seek(end)
            nxt = f.read(2)
            if nxt == b"\xff\xd8":
                end2 = _jpeg_end(f, size, end)
                if isinstance(end2, str):
                    break  # a broken preview copy is unknown trailing data, judged below
                end = end2
                guard += 1
                continue
            break
    if "no_eoi" in quirks:
        # Without an end marker anything glued after the picture hides inside the image data, so look for
        # programs, archives, documents and scripts there (the same strong signatures as after any file's end).
        first_sos = next((int(q[4:]) for q in quirks if q.startswith("sos:")), 0)
        hit = filetype.dangerous_after(path, first_sos, size)
        if hit:
            return hit
        # Viewers show such a picture (a cut-off one with a grey bottom); it is the person's own file and holds
        # nothing that can run, so it is transferred with a note instead of being called damaged.
        return note("تصویر علامت پایان JPEG را ندارد (برخی برنامه‌ها و پیام‌رسان‌ها آن را نمی‌نویسند)؛ بی‌خطر است. "
                    "اگر پایین تصویر خاکستری دیده شد، فایل اصلی کامل ذخیره نشده بوده است", "image_end")
    if end < size:
        tail = inspect_tail(path, end, size, "jpeg", _REJECT_TAIL[0])
        if tail:
            return tail
    if "stray" in quirks:
        return note("بین بخش‌های تصویر چند بایت اضافه هست (کار برخی برنامه‌ها)؛ تصویر سالم است", "image_end")
    return None


def _check_png(path: Path, size: int) -> str | None:
    with path.open("rb") as f:
        f.seek(8)
        pos = 8
        while pos < size:
            hdr = f.read(8)
            if len(hdr) != 8:
                return "Truncated PNG chunk header"
            length, ctype = struct.unpack(">I4s", hdr)
            if not re.fullmatch(rb"[A-Za-z]{4}", ctype):
                return f"Invalid PNG chunk type at offset {pos}"
            pos += 12 + length
            if pos > size:
                return "PNG chunk exceeds file size"
            f.seek(pos)
            if ctype == b"IEND":
                return inspect_tail(path, pos, size, "png", _REJECT_TAIL[0]) if pos != size else None
        return "PNG has no IEND chunk"


def _check_gif(path: Path, size: int) -> str | None:
    with path.open("rb") as f:
        hdr = f.read(13)
        if len(hdr) < 13:
            return "Truncated GIF header"
        flags = hdr[10]
        if flags & 0x80:
            f.read(3 * (2 ** ((flags & 0x07) + 1)))

        def skip_sub_blocks() -> bool:
            while True:
                n = f.read(1)
                if not n:
                    return False
                if n[0] == 0:
                    return True
                f.seek(n[0], 1)

        while True:
            b = f.read(1)
            if not b:
                return "GIF has no trailer"
            if b == b"\x3b":
                pos = f.tell()
                return None if pos == size else inspect_tail(path, pos, size, "gif", _REJECT_TAIL[0])
            if b == b"\x21":
                f.read(1)
                if not skip_sub_blocks():
                    return "Truncated GIF extension"
            elif b == b"\x2c":
                desc = f.read(9)
                if len(desc) < 9:
                    return "Truncated GIF image descriptor"
                if desc[8] & 0x80:
                    f.read(3 * (2 ** ((desc[8] & 0x07) + 1)))
                f.read(1)
                if not skip_sub_blocks():
                    return "Truncated GIF image data"
            else:
                return f"Invalid GIF block 0x{b[0]:02x}"


def _check_riff(path: Path, size: int) -> str | None:
    with path.open("rb") as f:
        hdr = f.read(12)
    if hdr[:4] == b"RF64":
        return None  # 64-bit sizes live in ds64; ffprobe validates the stream
    field = struct.unpack("<I", hdr[4:8])[0]
    declared = field + 8
    if field in (0, 0xFFFFFFFF) or declared > size:
        # recorders that stream or stop early leave the size empty, 'unknown' or too big; ffprobe checks the data
        return note("اندازهٔ ثبت‌شده در سرآیند فایل کامل نیست (ضبط‌کننده آن را ننوشته است)؛ محتوا با ffprobe بررسی شد",
                    "header_size")
    if size - declared > 1:
        return inspect_tail(path, declared + (declared & 1), size, "riff", _REJECT_TAIL[0])
    return None


def _check_aiff(path: Path, size: int) -> str | None:
    with path.open("rb") as f:
        hdr = f.read(12)
    declared = struct.unpack(">I", hdr[4:8])[0] + 8
    if declared > size:
        return "AIFF FORM chunk truncated"
    if size - declared > 1:
        return inspect_tail(path, declared + (declared & 1), size, "aiff", _REJECT_TAIL[0])
    return None


def _check_iso_bmff(path: Path, size: int) -> str | None:
    """Walks top-level boxes; they must tile the file exactly (no hidden appended payload)."""
    pos = 0
    seen_media = False
    with path.open("rb") as f:
        while pos < size:
            f.seek(pos)
            hdr = f.read(8)
            if len(hdr) < 8:
                if hdr.strip(b"\x00") == b"":
                    return None if pos + len(hdr) == size else "Truncated box header"
                return "Truncated ISO-BMFF box header"
            box_size, box_type = struct.unpack(">I4s", hdr)
            if not re.fullmatch(rb"[\x20-\x7e]{4}", box_type):
                if seen_media:  # the movie is complete; judge what follows it (padding, or a glued file)
                    return inspect_tail(path, pos, size, "iso", _REJECT_TAIL[0])
                return f"Invalid ISO-BMFF box type at offset {pos}"
            if box_size == 1:
                large = f.read(8)
                if len(large) < 8:
                    return "Truncated 64-bit box size"
                box_size = struct.unpack(">Q", large)[0]
                if box_size < 16:
                    return "Invalid 64-bit box size"
            elif box_size == 0:
                box_size = size - pos
            elif box_size < 8:
                return f"Invalid box size {box_size} at offset {pos}"
            if pos + box_size > size:
                return f"Box '{box_type.decode('latin-1')}' exceeds file size (truncated or crafted)"
            if box_type in (b"moov", b"mdat", b"moof", b"meta"):
                seen_media = True
            pos += box_size
    if not seen_media:
        return "ISO-BMFF file has no moov/mdat/meta box"
    return None


def _check_text_sidecar(path: Path, size: int, ext: str) -> str | None:
    if size > MAX_SIDECAR_BYTES:
        return f"Sidecar larger than {MAX_SIDECAR_BYTES // (1024 * 1024)} MB"
    raw = path.read_bytes()
    enc = filetype.text_encoding(raw)  # UTF-8, UTF-16 with or without BOM, or Windows-1256 (legacy Persian)
    if enc is None:
        return "Sidecar is not valid text"
    text = raw.decode(enc, errors="replace")
    if len(filetype._BAD_CONTROL.findall(text)) > max(1, len(text) // 256):
        return "Control characters in text sidecar"
    lowered = text.lower()
    for needle in ("<script", "javascript:", "<iframe", "<object", "<embed", "vbscript:"):
        if needle in lowered:
            return danger(f"Active content ('{needle}') inside text sidecar")
    return None


def _check_xml_sidecar(path: Path, size: int, ext: str) -> str | None:
    if size > MAX_SIDECAR_BYTES:
        return f"XML sidecar larger than {MAX_SIDECAR_BYTES // (1024 * 1024)} MB"
    raw = path.read_bytes()
    try:
        from defusedxml import ElementTree as DET
        from defusedxml.common import DefusedXmlException

        try:
            root = DET.fromstring(raw, forbid_dtd=True, forbid_entities=True, forbid_external=True)
        except DefusedXmlException as exc:
            return danger(f"Unsafe XML construct: {exc.__class__.__name__}")
    except ImportError:  # pragma: no cover - defusedxml is a hard dependency
        return "defusedxml not installed; cannot validate XML sidecar safely"
    except Exception as exc:
        return f"Malformed XML: {exc}"
    lowered = raw.lower()
    for needle in (b"<script", b"javascript:", b"<html", b"<?php", b"xmlns:xsl", b"<xsl:"):
        if needle in lowered:
            return danger(f"Active content ({needle.decode()}) inside XML sidecar")
    for pi in re.findall(rb"<\?([A-Za-z0-9_:-]+)", raw):
        if pi.lower() not in (b"xml", b"xpacket", b"adobe-xap-filters"):
            return danger(f"Unexpected XML processing instruction <?{pi.decode(errors='replace')}?>")
    if ext == "xmp" and "xmpmeta" not in root.tag and "RDF" not in root.tag:
        return "XMP sidecar has no x:xmpmeta/rdf:RDF root"
    return None


DANGEROUS_EMBEDDED_PREFIXES = (b"MZ", b"\x7fELF", b"#!", b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe", b"PK\x03\x04", b"Rar!", b"7z\xbc\xaf")


def _check_project_archive(path: Path, size: int, ext: str) -> str | None:
    if size > MAX_PROJECT_ARCHIVE_BYTES:
        return "Project archive too large"
    try:
        with zipfile.ZipFile(path) as zf:
            total = 0
            infos = zf.infolist()
            if len(infos) > 5000:
                return "Project archive has too many entries"
            for info in infos:
                name = info.filename
                if name.startswith(("/", "\\")) or ".." in Path(name.replace("\\", "/")).parts or ":" in name:
                    return danger(f"Unsafe path inside project archive: {name}")
                if info.flag_bits & 0x1:
                    return danger("Encrypted entries are not allowed in project archives")
                total += info.file_size
                if info.compress_size and info.file_size / max(1, info.compress_size) > 200:
                    return danger(f"Suspicious compression ratio for {name} (zip bomb)")
                if total > 4 * MAX_PROJECT_ARCHIVE_BYTES:
                    return "Project archive expands beyond safe size"
                if info.is_dir():
                    continue
                with zf.open(info) as member:
                    head = member.read(8)
                if head.startswith(DANGEROUS_EMBEDDED_PREFIXES):
                    return danger(f"Executable/archive embedded in project archive: {name}")
            bad = zf.testzip()
            if bad:
                return f"CRC error in project archive entry {bad}"
        with path.open("rb") as f:
            # ZIP must end with its End-Of-Central-Directory record (+ comment); no appended payload.
            tail_len = min(size, 65557)
            f.seek(size - tail_len)
            tail = f.read()
            eocd = tail.rfind(b"PK\x05\x06")
            if eocd == -1:
                return "ZIP end-of-central-directory missing"
            comment_len = struct.unpack("<H", tail[eocd + 20 : eocd + 22])[0]
            if eocd + 22 + comment_len != len(tail):
                return "Trailing data after ZIP end-of-central-directory"
    except zipfile.BadZipFile as exc:
        return f"Corrupt project archive: {exc}"
    return None


# 2.12: whether unknown data after a file's end counts as damage (policy reject_trailing_data); set per call
_REJECT_TAIL = [True]


def check_structure(ext: str, path: Path, reject_trailing_data: bool = True) -> str | None:
    """Deep structural validation. Returns None if valid, else a reason (a ``filetype.Problem`` says how bad:
    note / danger; a plain string means damaged)."""
    _REJECT_TAIL[0] = reject_trailing_data
    size = path.stat().st_size
    if size == 0:
        return "Empty file"
    custom = _CUSTOM.get(ext)
    if custom is not None:
        if custom.max_size_mb and size > custom.max_size_mb * 1024 * 1024:
            return f"Larger than the {custom.max_size_mb} MB defined for .{ext}"
        if custom.kind == "text":
            return documents.check_document_structure("txt", path, reject_trailing_data)
        return None
    if ext in software.SOFTWARE_EXTS:
        return software.check_structure(ext, path)
    if ext in documents.ALL_EXTS:
        return documents.check_document_structure(ext, path, reject_trailing_data)
    try:
        if ext in TEXT_SIDECAR_EXTS:
            return _check_text_sidecar(path, size, ext)
        if ext in XML_SIDECAR_EXTS:
            return _check_xml_sidecar(path, size, ext)
        if ext in PROJECT_ARCHIVE_EXTS:
            return _check_project_archive(path, size, ext)
        if ext in ("jpg", "jpeg", "jpe", "jfif"):
            return _check_jpeg(path, size)
        if ext == "png":
            return _check_png(path, size)
        if ext == "gif":
            return _check_gif(path, size)
        if ext in ("wav", "avi", "webp"):
            return _check_riff(path, size)
        if ext in ("aif", "aiff"):
            return _check_aiff(path, size)
        if ext in ISO_BMFF_EXTS:
            return _check_iso_bmff(path, size)
    except (OSError, struct.error, ValueError) as exc:
        return f"Structural validation failed: {exc}"
    return None
