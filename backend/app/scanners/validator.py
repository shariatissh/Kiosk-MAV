"""3-Tier Bit-Exact Media Validator with Instant 64-Byte Pre-Flight Magic-Byte Verification & ffprobe."""

from __future__ import annotations

import fnmatch
import json
import re
import shutil
import subprocess
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from backend.app.config import SecurityPolicyConfig
from backend.app.scanners import documents
from backend.app.scanners.software import SOFTWARE_EXTS
from backend.app.scanners.formats import FFPROBE_EXTS, HEAD_BYTES, check_header, check_structure

try:
    import magic as _pymagic

    HAS_LIBMAGIC = True
except Exception:
    _pymagic = None  # type: ignore[assignment]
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

VIDEO_CONTAINER_EXTENSIONS = FFPROBE_EXTS

# 2.2: some allowed formats legitimately use a container that is "dangerous" under any other extension
# (an Office file IS a ZIP, a .doc IS an OLE2 file). Only these pairs are exempt; the deep structure check then
# proves the container really holds that format (a JAR renamed to .docx has no word/document.xml).
LEGIT_CONTAINER: dict[str, set[str]] = {}
for _e in documents.ZIP_CONTAINER_EXTS | {"drp", "3mf", "kmz", "epub", "dwf"}:
    LEGIT_CONTAINER.setdefault(_e, set()).add("ZIP/DOCX/JAR archive")
for _e in documents.OLE_EXTS:
    LEGIT_CONTAINER.setdefault(_e, set()).add("Microsoft Office OLE/MSI document")
LEGIT_CONTAINER.setdefault("pdf", set()).add("PDF document")
LEGIT_CONTAINER.setdefault("ai", set()).add("PDF document")  # 2.7: Illustrator files are PDF-compatible
LEGIT_CONTAINER.setdefault("rtf", set()).add("RTF document")
LEGIT_MIME_PREFIX = {"pdf": "application/pdf", "ai": "application/pdf"}

# Documents up to this size are inspected already in the review (structure + active content), so a macro
# document is shown as blocked before the transfer starts. Bigger ones are inspected on the scratch copy.
PREFLIGHT_DOCUMENT_BYTES = 32 * 1024 * 1024

# C3: names that are dangerous on the destination (SMB/NTFS) or in shell/CLI tooling.
_WINDOWS_RESERVED = re.compile(r"^(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³])(\..*)?$", re.IGNORECASE)
_FORBIDDEN_NAME_CHARS = re.compile(r'[\x00-\x1f\x7f\\:*?"<>|;]|[\u202a-\u202e\u2066-\u2069\u200e\u200f]')


def filename_rejection_reason(rel_path: str) -> str | None:
    """Rejects path components that could break or abuse destination filesystems and tooling."""
    if len(rel_path.encode("utf-8")) > 1024:
        return "Path longer than 1024 bytes"
    for part in rel_path.split("/"):
        if not part or part in (".", ".."):
            return f"Invalid path component '{part}'"
        if len(part.encode("utf-8")) > 255:
            return f"Name longer than 255 bytes: {part[:40]}..."
        if _FORBIDDEN_NAME_CHARS.search(part):
            return f"Forbidden character in name (control, bidi-override or one of \\ : * ? \" < > | ;): {part!r}"
        if part != part.rstrip(" ."):
            return f"Name ends with a space or dot: {part!r}"
        if _WINDOWS_RESERVED.match(part):
            return f"Reserved Windows device name: {part}"
    return None


class ValidationStatus(str, Enum):
    VALID = "valid"
    SKIPPED_JUNK = "skipped_junk"
    BLOCKED_POLICY = "blocked_policy"
    SPOOFED = "spoofed"
    # The file could not be verified (validator unavailable / timed out): never released, transfer fails.
    UNVERIFIABLE = "unverifiable"


@dataclass
class ValidationResult:
    status: ValidationStatus
    detected_mime: str = ""
    reason: str = ""
    media_info: dict | None = None
    # 2.2: active content found in a document (macros, JavaScript, embedded objects...); allowed only by role
    active_content: list[str] | None = None


def needs_content_check(relative_path: str, policy: SecurityPolicyConfig) -> bool:
    """True when the pre-flight check must open the file (it is not junk, its name is safe and its format is
    allowed). Used to count the files the live review still has to read, for an honest time estimate."""
    if is_benign_junk(relative_path, policy.junk_patterns):
        return False
    if filename_rejection_reason(relative_path.replace("\\", "/").strip("/")):
        return False
    ext = Path(relative_path).suffix.lstrip(".").lower()
    return ext in {e.strip().lower().lstrip(".") for e in getattr(policy, "allowed_extensions", ())}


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


def _active_content_result(ext: str, path: Path, policy: SecurityPolicyConfig, mime: str) -> ValidationResult | None:
    """Runs the document checks; returns a blocking result, or None (and records allowed findings)."""
    problem = documents.check_document_structure(ext, path, getattr(policy, "reject_trailing_data", True))
    if problem:
        return ValidationResult(status=ValidationStatus.SPOOFED, detected_mime=mime,
                                reason=f"ساختار سند خراب یا مشکوک است:  {problem}")
    findings = documents.find_active_content(ext, path)
    if findings and getattr(policy, "active_content_action", "block") != "allow":
        return ValidationResult(status=ValidationStatus.BLOCKED_POLICY, detected_mime=mime, active_content=findings,
                                reason="محتوای فعال در سند (برای نقش شما مجاز نیست): " + "، ".join(findings))
    if findings:
        return ValidationResult(status=ValidationStatus.VALID, detected_mime=mime, active_content=findings,
                                reason="Document with allowed active content: " + ", ".join(findings))
    return None


def detect_mime_and_magic(file_path: Path, fast_header_only: bool = False) -> tuple[str, str | None, bytes]:
    """Reads first 64 bytes (+ optional libmagic) and returns (detected_mime, dangerous_sig_or_None, head_bytes)."""
    try:
        with file_path.open("rb") as handle:
            head = handle.read(HEAD_BYTES)
    except OSError:
        return "application/octet-stream", None, b""

    # C2: a BOM or leading whitespace must not hide a dangerous signature.
    normalized = head
    for bom in (b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff"):
        if normalized.startswith(bom):
            normalized = normalized[len(bom):]
            break
    normalized_lower = normalized.lstrip().lower()
    for sig, label in DANGEROUS_MAGIC_PREFIXES:
        if head.startswith(sig) or normalized.startswith(sig) or normalized_lower.startswith(sig.lower()):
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

    name_problem = filename_rejection_reason(relative_path.replace("\\", "/").strip("/"))
    if name_problem:
        return ValidationResult(
            status=ValidationStatus.BLOCKED_POLICY,
            reason=f"نام فایل خطرناک است:  {name_problem}",
        )

    ext = file_path.suffix.lstrip(".").lower()
    # Formats come from the user's role (roles.EffectiveTransferPolicy); the global policy has none -> nothing allowed.
    allowed = {e.strip().lower().lstrip(".") for e in getattr(policy, "allowed_extensions", ())}

    # 2.8: a format the role does not allow is decided from the name alone. The file is never opened, which
    # makes "All allowed files" on a big drive fast (most files on a drive are usually not allowed).
    if ext not in allowed:
        return ValidationResult(
            status=ValidationStatus.BLOCKED_POLICY,
            reason=f"فرمت '.{ext or 'بدون پسوند'}' برای نقش شما مجاز نیست",
        )

    detected_mime, danger_sig, head = detect_mime_and_magic(file_path, fast_header_only=True)
    if danger_sig and danger_sig.startswith("Dangerous/disallowed MIME") and detected_mime.startswith(
            LEGIT_MIME_PREFIX.get(ext, "\0")):
        danger_sig = None

    # 2.7: an allowed software format IS a program, so a program signature is expected; it is released only
    # when its exact SHA-256 was approved by two administrators (pipeline/engine.py), whatever its header says.
    if ext in SOFTWARE_EXTS:
        danger_sig = None

    # Check dangerous/non-media signatures masquerading under an allowed extension!
    if danger_sig:
        if danger_sig in LEGIT_CONTAINER.get(ext, ()):
            pass
        else:
            return ValidationResult(
                status=ValidationStatus.SPOOFED,
                detected_mime=detected_mime,
                reason=f"فایل جعلی: پسوندش «.{ext}» است ولی در واقع {danger_sig} است",
            )

    if len(head) == 0:
        return ValidationResult(
            status=ValidationStatus.BLOCKED_POLICY,
            detected_mime="inode/x-empty",
            reason="فایل خالی (۰ بایت) منتقل نمی‌شود",
        )

    # Positive magic-byte verification for EVERY allowed extension (no validator -> not accepted).
    magic_ok, expected_hint = check_header(ext, head)
    if not magic_ok and expected_hint.startswith("No content validator"):
        return ValidationResult(
            status=ValidationStatus.BLOCKED_POLICY,
            detected_mime=detected_mime,
            reason=f"کیوسک نمی‌تواند محتوای فرمت «.{ext}» را بررسی کند، پس آن را قبول نمی‌کند",
        )
    if not magic_ok:
        return ValidationResult(
            status=ValidationStatus.SPOOFED,
            detected_mime=detected_mime,
            reason=f"فایل جعلی یا خراب: پسوند «.{ext}» با محتوای واقعی فایل ({detected_mime}) جور نیست ({expected_hint})",
        )

    if ext in documents.ALL_EXTS:
        try:
            small = file_path.stat().st_size <= PREFLIGHT_DOCUMENT_BYTES
        except OSError:
            small = False
        if small:
            doc = _active_content_result(ext, file_path, policy, detected_mime)
            if doc is not None:
                return doc

    return ValidationResult(
        status=ValidationStatus.VALID,
        detected_mime=detected_mime,
        reason="Pre-flight header check passed",
    )


def inspect_video_container_ffprobe(
    file_path: Path, timeout_seconds: int = 120
) -> tuple[bool | None, str, dict | None]:
    """Non-destructively inspects container structure using ffprobe.

    Returns (True, ...) valid, (False, ...) invalid, (None, ...) could not verify (fail-closed upstream).
    """
    ffprobe_bin = shutil.which("ffprobe")
    if not ffprobe_bin:
        return None, "ffprobe is not installed; deep container validation impossible", None

    cmd = [
        ffprobe_bin,
        "-v", "error",
        "-print_format", "json",
        "-show_format",
        "-show_streams",
        str(file_path),
    ]
    from backend.app.sandbox import wrap

    cmd = wrap(cmd, [file_path.resolve()])
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_seconds, shell=False)
        if proc.returncode != 0:
            return False, f"Invalid or corrupted video container (ffprobe failed): {(proc.stderr or '')[:200]}", None
        data = json.loads(proc.stdout or "{}")
    except subprocess.TimeoutExpired:
        return None, f"ffprobe timed out after {timeout_seconds}s", None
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
    """Full validation on the scratch copy (header + structure + ffprobe) without altering a single byte."""
    pre = fast_preflight_validate_file(file_path, relative_path, policy)
    if pre.status != ValidationStatus.VALID:
        return pre

    ext = file_path.suffix.lstrip(".").lower()

    active: list[str] | None = pre.active_content
    if ext in documents.ALL_EXTS:
        # always re-run on the scratch copy (the bytes that are actually released), whatever the preflight saw
        doc = _active_content_result(ext, file_path, policy, pre.detected_mime)
        if doc is not None and doc.status != ValidationStatus.VALID:
            return doc
        active = doc.active_content if doc is not None else None

    problem = None if ext in documents.ALL_EXTS else check_structure(
        ext, file_path, reject_trailing_data=policy.reject_trailing_data)
    if problem:
        return ValidationResult(
            status=ValidationStatus.SPOOFED,
            detected_mime=pre.detected_mime,
            reason=f"ساختار فایل خراب یا مشکوک است:  {problem}",
        )

    media_info = None
    if policy.verify_ffprobe_media and ext in FFPROBE_EXTS:
        ok, msg, media_info = inspect_video_container_ffprobe(file_path, policy.ffprobe_timeout_seconds)
        if ok is None:
            if policy.require_deep_validation:
                return ValidationResult(
                    status=ValidationStatus.UNVERIFIABLE,
                    detected_mime=pre.detected_mime,
                    reason=msg,
                )
        elif not ok:
            return ValidationResult(
                status=ValidationStatus.SPOOFED,
                detected_mime=pre.detected_mime,
                reason=msg,
            )

    return ValidationResult(
        status=ValidationStatus.VALID,
        detected_mime=pre.detected_mime,
        reason="Valid bit-exact file" + (" (allowed active content: " + ", ".join(active) + ")" if active else ""),
        media_info=media_info,
        active_content=active,
    )


validate_file = validate_media_file


def deep_validation_available() -> tuple[bool, str]:
    """Used by the fail-closed gate: ffprobe must exist when deep validation is required."""
    if shutil.which("ffprobe"):
        return True, "ffprobe available"
    return False, "ffprobe is not installed (apt install ffmpeg); deep media validation is required by policy"
