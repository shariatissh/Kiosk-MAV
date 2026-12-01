"""3-Tier Bit-Exact Media Validator (Junk Skip + Extension Policy + Magic-Byte Spoof Detection + ffprobe)."""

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

# Dangerous executable/script/archive magic prefixes that must NEVER masquerade as media!
DANGEROUS_MAGIC_PREFIXES: list[tuple[bytes, str]] = [
    (b"MZ", "Windows PE/EXE executable"),
    (b"\x7fELF", "Linux ELF executable"),
    (b"\xfe\xed\xfa\xce", "Mach-O 32-bit executable"),
    (b"\xfe\xed\xfa\xcf", "Mach-O 64-bit executable"),
    (b"\xcf\xfa\xed\xfe", "Mach-O little-endian executable"),
    (b"\xca\xfe\xba\xbe", "Mach-O Universal / Java Class binary"),
    (b"#!", "Shell / Script shebang"),
    (b"#!/", "Shell / Script shebang"),
    (b"PK\x03\x04", "ZIP/JAR/Office archive"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"\x1f\x8b\x08", "GZIP archive"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "Windows LNK shortcut"),
    (b"<?php", "PHP script"),
    (b"<script", "HTML/JS script"),
    (b"%PDF-", "PDF document"),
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
    "text/x-shellscript",
    "text/x-python",
    "text/x-php",
)

VIDEO_CONTAINER_EXTENSIONS = {
    "mp4", "mov", "mxf", "mkv", "avi", "mts", "m2ts", "ts", "webm", "wmv", "mpg", "mpeg",
}

TEXT_SIDECAR_EXTENSIONS = {
    "srt", "ass", "ssa", "vtt", "sub", "xmp", "xml", "edl", "fcpxml", "cube", "3dl", "lut", "ale", "cdl",
}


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
        if any(fnmatch.fnmatch(part, pattern.rstrip("/*")) for part in parts[:-1]):
            if pattern.endswith("/*"):
                return True
    return False


def detect_mime_and_magic(file_path: Path) -> tuple[str, str | None]:
    """Returns (detected_mime, dangerous_signature_label_or_None)."""
    try:
        with file_path.open("rb") as handle:
            head = handle.read(64)
    except OSError:
        return "application/octet-stream", None

    # Check explicit dangerous magic headers
    head_stripped = head.lstrip()
    for sig, label in DANGEROUS_MAGIC_PREFIXES:
        if head.startswith(sig) or (sig in (b"<?php", b"<script") and head_stripped.lower().startswith(sig)):
            return "application/x-dangerous-magic", label

    # Check libmagic if installed
    mime = "application/octet-stream"
    if HAS_LIBMAGIC and _pymagic is not None:
        try:
            mime = _pymagic.from_file(str(file_path), mime=True) or "application/octet-stream"
        except Exception:
            mime = "application/octet-stream"

    for bad_mime in DANGEROUS_MIMES_PREFIXES:
        if mime.startswith(bad_mime):
            return mime, f"Dangerous MIME type: {mime}"

    return mime, None


def inspect_video_container_ffprobe(file_path: Path) -> tuple[bool, str, dict | None]:
    """Non-destructively inspects video container structure using ffprobe.

    Rejects containers with suspicious embedded non-media attachments (e.g. exe/scripts hidden in MKV/MOV)
    while preserving 100% of file bytes and camera metadata.
    """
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
            # Allow harmless font/cover attachments only; block executables/scripts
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
    """Performs 3-Tier validation without altering a single byte of the file."""
    # Tier 1: Benign OS / Camera junk auto-skip
    if is_benign_junk(relative_path, policy.junk_patterns):
        return ValidationResult(
            status=ValidationStatus.SKIPPED_JUNK,
            reason="Benign OS/camera junk file auto-skipped",
        )

    ext = file_path.suffix.lstrip(".").lower()
    allowed = {e.strip().lower().lstrip(".") for e in policy.allowed_extensions}

    # Check magic bytes first so spoofed executables are ALWAYS caught as SPOOFED!
    detected_mime, danger_sig = detect_mime_and_magic(file_path)

    if ext not in allowed:
        return ValidationResult(
            status=ValidationStatus.BLOCKED_POLICY,
            detected_mime=detected_mime,
            reason=f"Extension '.{ext or '(none)'}' is not in the media whitelist",
        )

    # Note: DaVinci Resolve .drp files are actually ZIP containers; allow ZIP magic ONLY for .drp
    if danger_sig:
        if ext == "drp" and "ZIP" in danger_sig:
            pass
        elif ext in ("xml", "fcpxml", "xmp") and "HTML/JS" in danger_sig:
            return ValidationResult(
                status=ValidationStatus.SPOOFED,
                detected_mime=detected_mime,
                reason=f"Suspicious script content in '.{ext}' file ({danger_sig})",
            )
        else:
            return ValidationResult(
                status=ValidationStatus.SPOOFED,
                detected_mime=detected_mime,
                reason=f"Spoofed file detected! Extension '.{ext}' actually contains: {danger_sig}",
            )

    # Reject zero-byte files only? No — keep 0-byte sidecars or warn? Valid media can't be spoofed if empty.
    if file_path.stat().st_size == 0:
        return ValidationResult(status=ValidationStatus.VALID, detected_mime="inode/x-empty", reason="Empty file")

    # Deep video container verification (non-destructive)
    media_info = None
    if policy.verify_ffprobe_media and ext in VIDEO_CONTAINER_EXTENSIONS:
        ok, msg, media_info = inspect_video_container_ffprobe(file_path)
        if not ok:
            return ValidationResult(
                status=ValidationStatus.SPOOFED,
                detected_mime=detected_mime,
                reason=msg,
            )

    return ValidationResult(
        status=ValidationStatus.VALID,
        detected_mime=detected_mime,
        reason="Valid bit-exact media file",
        media_info=media_info,
    )
