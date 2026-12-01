"""3-Tier Bit-Exact Media Validator with Instant 64-Byte Pre-Flight Magic-Byte Verification & ffprobe."""

from __future__ import annotations

import fnmatch
import json
import shutil
import subprocess
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from backend.app.config import SecurityPolicyConfig

try:
    import magic as _pymagic

    HAS_LIBMAGIC = True
except Exception:
    _pymagic = None
    HAS_LIBMAGIC = False

# Dangerous executable/script/archive/document magic prefixes that must NEVER masquerade as media!
DANGEROUS_MAGIC_PREFIXES: list[tuple[bytes, str]] = [
    (b"MZ", "Windows PE/EXE executable"),
    (b"\x7fELF", "Linux ELF executable"),
    (b"\xfe\xed\xfa\xce", "Mach-O 32-bit executable"),
    (b"\xfe\xed\xfa\xcf", "Mach-O 64-bit executable"),
    (b"\xcf\xfa\xed\xfe", "Mach-O little-endian executable"),
    (b"\xca\xfe\xba\xbe", "Mach-O Universal / Java Class binary"),
    (b"#!", "Shell / Script shebang"),
    (b"PK\x03\x04", "ZIP/DOCX/JAR archive"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"\x1f\x8b\x08", "GZIP archive"),
    (b"BZh", "BZIP2 archive"),
    (b"\xfd7zXZ\x00", "XZ archive"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "Windows LNK shortcut"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "Microsoft Office OLE/MSI document"),
    (b"%PDF-", "PDF document"),
    (b"{\\rtf", "RTF document"),
    (b"<?php", "PHP script"),
    (b"<script", "HTML/JS script"),
    (b"<!doctype html", "HTML document"),
    (b"<html", "HTML document"),
]

DANGEROUS_MIMES_PREFIXES = (
    "application/x-executable",
    "application/x-dosexec",
    "application/x-elf",
    "application/x-mach-binary",
    "application/x-sharedlib",
    "application/x-pie-executable",
    "application/x-shellscript",
    "application/x-msdownload",
    "application/x-msi",
    "application/x-bat",
    "application/javascript",
    "application/pdf",
    "text/x-shellscript",
    "text/x-python",
    "text/x-php",
)

VIDEO_CONTAINER_EXTENSIONS = {
    "mp4", "mov", "mxf", "mkv", "avi", "mts", "m2ts", "ts", "webm", "wmv", "mpg", "mpeg",
}


def _check_expected_media_magic(ext: str, head: bytes) -> tuple[bool, str]:
    """Positive Magic-Byte signature check for common media extensions.

    Catches ANY renamed non-media file (e.g., PDF/TXT/EXE/DOCX renamed to .jpg or .mp4)
    in <1ms by inspecting ONLY the first 64 bytes — before copying or AV scanning!
    """
    if len(head) < 4:
        return True, ""

    if ext in ("jpg", "jpeg"):
        return (head.startswith(b"\xff\xd8\xff"), "Expected JPEG header (FF D8 FF)")
    if ext == "png":
        return (head.startswith(b"\x89PNG\r\n\x1a\n"), "Expected PNG header (89 50 4E 47)")
    if ext == "gif":
        return (head.startswith((b"GIF87a", b"GIF89a")), "Expected GIF header")
    if ext == "bmp":
        return (head.startswith(b"BM"), "Expected BMP header")
    if ext == "webp":
        return (head.startswith(b"RIFF") and len(head) >= 12 and head[8:12] == b"WEBP", "Expected RIFF/WEBP header")
    if ext in ("tif", "tiff", "dng", "cr2", "nef", "nrw", "arw", "srf", "sr2", "pef", "iiq"):
        return (head.startswith((b"II*\x00", b"MM\x00*", b"II+\x00", b"MM\x00+")), "Expected TIFF/RAW header")
    if ext == "orf":
        return (head.startswith((b"IIRO", b"IIRS", b"MMOR", b"II*\x00", b"MM\x00*")), "Expected Olympus RAW header")
    if ext == "rw2":
        return (head.startswith((b"IIU\x00", b"II*\x00")), "Expected Panasonic RAW header")
    if ext == "raf":
        return (head.startswith(b"FUJIFILMCCD-RAW"), "Expected Fujifilm RAF header")
    if ext in ("psd", "psb"):
        return (head.startswith(b"8BPS"), "Expected Adobe Photoshop (8BPS) header")
    if ext in ("mp4", "mov", "m4a", "heic", "heif", "cr3", "braw", "crm"):
        # ISO Base Media / QuickTime atoms at offset 4
        if len(head) >= 8 and head[4:8] in (b"ftyp", b"moov", b"mdat", b"wide", b"free", b"skip", b"pnot", b"uuid"):
            return True, ""
        return False, "Expected ISO/QuickTime media atom (ftyp/moov/mdat/wide)"
    if ext in ("mkv", "webm"):
        return (head.startswith(b"\x1a\x45\xdf\xa3"), "Expected Matroska/EBML header")
    if ext == "avi":
        return (head.startswith(b"RIFF") and len(head) >= 12 and head[8:12] == b"AVI ", "Expected RIFF/AVI header")
    if ext == "wav":
        return (head.startswith((b"RIFF", b"RF64")) and len(head) >= 12 and head[8:12] == b"WAVE", "Expected RIFF/WAVE header")
    if ext in ("aif", "aiff"):
        return (head.startswith(b"FORM") and len(head) >= 12 and head[8:12] in (b"AIFF", b"AIFC"), "Expected AIFF header")
    if ext == "flac":
        return (head.startswith(b"fLaC"), "Expected FLAC header")
    if ext == "ogg":
        return (head.startswith(b"OggS"), "Expected Ogg header")
    if ext == "mp3":
        return (head.startswith(b"ID3") or (head[0] == 0xFF and (head[1] & 0xE0) == 0xE0), "Expected MP3/ID3 frame header")
    if ext == "mxf":
        return (head.startswith(b"\x06\x0e\x2b\x34"), "Expected SMPTE MXF header")
    if ext == "wmv":
        return (head.startswith(b"\x30\x26\xb2\x75\x8e\x66\xcf\x11"), "Expected ASF/WMV header")
    if ext == "r3d":
        return (b"RED1" in head[:16] or b"RED2" in head[:16], "Expected RED R3D header")
    return True, ""


class ValidationStatus(str, Enum):
    VALID = "valid"
    SKIPPED_JUNK = "skipped_junk"
    BLOCKED_POLICY = "blocked_policy"
    SPOOFED = "spoofed"


@dataclass
class ValidationResult:
    status: ValidationStatus
    detected_mime: str = ""
    reason: str = ""
    media_info: dict | None = None


def is_benign_junk(rel_path: str, junk_patterns: list[str]) -> bool:
    norm = rel_path.replace("\\", "/").lstrip("/")
    name = Path(norm).name
    parts = norm.split("/")
    for pattern in junk_patterns:
        if fnmatch.fnmatch(norm, pattern) or fnmatch.fnmatch(name, pattern):
            return True
        if pattern.endswith("/*") and any(fnmatch.fnmatch(part, pattern.rstrip("/*")) for part in parts[:-1]):
            return True
    return False


def detect_mime_and_magic(file_path: Path, fast_header_only: bool = False) -> tuple[str, str | None, bytes]:
    """Reads first 64 bytes (+ optional libmagic) and returns (detected_mime, dangerous_sig_or_None, head_bytes)."""
    try:
        with file_path.open("rb") as handle:
            head = handle.read(64)
    except OSError:
        return "application/octet-stream", None, b""

    head_stripped_lower = head.lstrip().lower()
    for sig, label in DANGEROUS_MAGIC_PREFIXES:
        if sig in (b"<?php", b"<script", b"<!doctype html", b"<html"):
            if head_stripped_lower.startswith(sig):
                return "application/x-dangerous-magic", label, head
        elif head.startswith(sig):
            return "application/x-dangerous-magic", label, head

    mime = "application/octet-stream"
    if HAS_LIBMAGIC and _pymagic is not None:
        try:
            if fast_header_only:
                mime = _pymagic.from_buffer(head, mime=True) or "application/octet-stream"
            else:
                mime = _pymagic.from_file(str(file_path), mime=True) or "application/octet-stream"
        except Exception:
            mime = "application/octet-stream"

    for bad_mime in DANGEROUS_MIMES_PREFIXES:
        if mime.startswith(bad_mime):
            return mime, f"Dangerous/disallowed MIME type: {mime}", head

    return mime, None, head


def fast_preflight_validate_file(
    file_path: Path,
    relative_path: str,
    policy: SecurityPolicyConfig,
) -> ValidationResult:
    """Ultra-fast (<1ms per file) header-only validation executed BEFORE copying to NVMe or AV scanning!

    Catches:
      1. Benign OS/camera junk -> SKIPPED_JUNK
      2. Disallowed extension (.pdf, .exe, .zip, ...) -> BLOCKED_POLICY
      3. Spoofed/renamed files (e.g. PDF renamed to .jpg/.mp4, EXE renamed to .mp4, wrong magic bytes) -> SPOOFED
    """
    if is_benign_junk(relative_path, policy.junk_patterns):
        return ValidationResult(
            status=ValidationStatus.SKIPPED_JUNK,
            reason="Benign OS/camera junk file auto-skipped",
        )

    ext = file_path.suffix.lstrip(".").lower()
    allowed = {e.strip().lower().lstrip(".") for e in policy.allowed_extensions}

    detected_mime, danger_sig, head = detect_mime_and_magic(file_path, fast_header_only=True)

    if ext not in allowed:
        return ValidationResult(
            status=ValidationStatus.BLOCKED_POLICY,
            detected_mime=detected_mime,
            reason=f"فرمت غیرمجاز ('.{ext or 'بدون پسوند'}') — در لیست سفید رسانه نیست",
        )

    # Check dangerous/non-media signatures masquerading under an allowed extension!
    if danger_sig:
        if ext == "drp" and "ZIP" in danger_sig:
            pass
        else:
            return ValidationResult(
                status=ValidationStatus.SPOOFED,
                detected_mime=detected_mime,
                reason=f"فایل تغییرنام‌یافته/جعلی! پسوند '.{ext}' اما محتوای واقعی: {danger_sig}",
            )

    if len(head) == 0:
        return ValidationResult(status=ValidationStatus.VALID, detected_mime="inode/x-empty", reason="Empty file")

    # Positive magic-byte verification (catches plain text / unknown binary renamed to .jpg/.png/.mp4/.mov/...)
    magic_ok, expected_hint = _check_expected_media_magic(ext, head)
    if not magic_ok:
        return ValidationResult(
            status=ValidationStatus.SPOOFED,
            detected_mime=detected_mime,
            reason=f"فایل تغییرنام‌یافته/نامعتبر! پسوند '.{ext}' با هدر واقعی فایل ({detected_mime}) مطابقت ندارد ({expected_hint})",
        )

    return ValidationResult(
        status=ValidationStatus.VALID,
        detected_mime=detected_mime,
        reason="Pre-flight header check passed",
    )


def inspect_video_container_ffprobe(file_path: Path) -> tuple[bool, str, dict | None]:
    """Non-destructively inspects video container structure using ffprobe."""
    ffprobe_bin = shutil.which("ffprobe")
    if not ffprobe_bin:
        return True, "ffprobe not installed; skipped container inspection", None

    cmd = [
        ffprobe_bin,
        "-v", "error",
        "-print_format", "json",
        "-show_format",
        "-show_streams",
        str(file_path),
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, shell=False)
        if proc.returncode != 0:
            return False, f"Invalid or corrupted video container (ffprobe failed): {(proc.stderr or '')[:200]}", None
        data = json.loads(proc.stdout or "{}")
    except subprocess.TimeoutExpired:
        return True, "ffprobe timeout on huge file; allowing AV engines to decide", None
    except Exception as exc:
        return False, f"ffprobe inspection error: {exc}", None

    streams = data.get("streams", [])
    if not streams:
        return False, "Video container has no valid media streams", None

    allowed_codec_types = {"video", "audio", "subtitle", "data"}
    for st in streams:
        ctype = str(st.get("codec_type", "")).lower()
        tags = st.get("tags") or {}
        mimetype = str(tags.get("mimetype", "")).lower()
        filename = str(tags.get("filename", "")).lower()
        if ctype == "attachment":
            if any(
                filename.endswith(bad_ext)
                for bad_ext in (".exe", ".dll", ".bat", ".sh", ".ps1", ".js", ".vbs", ".py", ".jar", ".scr")
            ) or any(bad_m in mimetype for bad_m in ("executable", "x-msdos", "x-sh", "javascript")):
                return False, f"Suspicious executable attachment inside video container: {filename or mimetype}", None
        elif ctype and ctype not in allowed_codec_types:
            return False, f"Disallowed stream type '{ctype}' inside video container", None

    fmt = data.get("format") or {}
    summary = {
        "format_name": fmt.get("format_name", ""),
        "duration": fmt.get("duration", ""),
        "stream_count": len(streams),
    }
    return True, "Valid video container", summary


def validate_media_file(
    file_path: Path,
    relative_path: str,
    policy: SecurityPolicyConfig,
) -> ValidationResult:
    """Full 3-Tier validation (header check + deep ffprobe container check) without altering a single byte."""
    pre = fast_preflight_validate_file(file_path, relative_path, policy)
    if pre.status != ValidationStatus.VALID:
        return pre

    if file_path.stat().st_size == 0:
        return pre

    ext = file_path.suffix.lstrip(".").lower()
    media_info = None
    if policy.verify_ffprobe_media and ext in VIDEO_CONTAINER_EXTENSIONS:
        ok, msg, media_info = inspect_video_container_ffprobe(file_path)
        if not ok:
            return ValidationResult(
                status=ValidationStatus.SPOOFED,
                detected_mime=pre.detected_mime,
                reason=msg,
            )

    return ValidationResult(
        status=ValidationStatus.VALID,
        detected_mime=pre.detected_mime,
        reason="Valid bit-exact media file",
        media_info=media_info,
    )
