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

from backend.app import docclean
from backend.app.config import SecurityPolicyConfig
from backend.app.scanners import documents, filetype
from backend.app.scanners.software import SOFTWARE_EXTS
from backend.app.scanners.formats import (
    FFPROBE_EXTS,
    HEAD_BYTES,
    check_header,
    check_structure,
    custom_format,
    supported_extensions,
)

try:
    import magic as _pymagic

    HAS_LIBMAGIC = True
except Exception:
    _pymagic = None  # type: ignore[assignment]
    HAS_LIBMAGIC = False

# 2.12: the decision whether a file is disguised moved to scanners/filetype.py (identify + decide). libmagic only
# supplies the MIME type shown in reports; it never decides (its guesses such as "text/x-python" for a .txt file
# with code in it were a main source of false alarms).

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
    # 2.12: how the content relates to the extension. "" = matches; "harmless" = another inert format of the
    # same kind (transferred with a note); "other" = a real file of a format the role does not allow;
    # "damaged" = broken or unrecognisable; "disguised" = program/script/archive under another name.
    verdict: str = ""
    note: str = ""            # Persian note shown next to a transferred file ("" = nothing to say)
    note_code: str = ""       # renamed | extra_known | extra_data | text_variant | header_size | leading_data | image_end
    real_type: str = ""       # what the content really is (English), when it differs from the extension
    real_type_fa: str = ""
    validate_as: str = ""     # the extension whose checks were applied
    rebuild: bool = False     # 2.17: the role's "clean" setting: it goes on only as a copy without ``active_content``

    def note_dict(self) -> dict[str, str] | None:
        if not self.note:
            return None
        return {"code": self.note_code, "text": self.note, "real": self.real_type, "real_fa": self.real_type_fa}


def allowed_set(policy: SecurityPolicyConfig) -> set[str]:
    """The role's formats plus their equivalent names (.jpg also allows .jpeg/.jpe/.jfif, .tif allows .tiff...)."""
    return filetype.expand_allowed({e.strip().lower().lstrip(".") for e in getattr(policy, "allowed_extensions", ())})


def needs_content_check(relative_path: str, policy: SecurityPolicyConfig) -> bool:
    """True when the pre-flight check must open the file (it is not junk, its name is safe and its format is
    allowed). Used to count the files the live review still has to read, for an honest time estimate."""
    if is_benign_junk(relative_path, policy.junk_patterns):
        return False
    if filename_rejection_reason(relative_path.replace("\\", "/").strip("/")):
        return False
    ext = Path(relative_path).suffix.lstrip(".").lower()
    return ext in allowed_set(policy)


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


def _problem_result(problem: str, mime: str, base: ValidationResult | None, what: str) -> ValidationResult | None:
    """Turns a structure finding into a result by its severity; None = only a note (recorded on ``base``)."""
    sev = filetype.severity_of(problem)
    if sev == "note":
        if base is not None and not base.note:
            base.note, base.note_code = str(problem), getattr(problem, "code", "") or "extra_data"
        return None
    if sev == "danger":
        return ValidationResult(status=ValidationStatus.SPOOFED, detected_mime=mime, verdict="disguised",
                                reason=f"{what} مشکوک است:  {problem}")
    return ValidationResult(status=ValidationStatus.BLOCKED_POLICY, detected_mime=mime, verdict="damaged",
                            reason=f"فایل خراب است:  {problem}")


def _active_content_result(ext: str, path: Path, policy: SecurityPolicyConfig, mime: str,
                           base: ValidationResult | None = None, claimed: str = "") -> ValidationResult | None:
    """Runs the document checks; returns a blocking result, or None (and records allowed findings)."""
    problem: str | None
    if ext in ("html", "xml-office"):
        problem, findings = filetype.check_markup(path, ext)
        if problem:
            res = _problem_result(problem, mime, base, "ساختار سند")
            if res is not None:
                return res
    else:
        problem = documents.check_document_structure(ext, path, getattr(policy, "reject_trailing_data", True))
        if problem:
            res = _problem_result(problem, mime, base, "ساختار سند")
            if res is not None:
                return res
        findings = documents.find_active_content(ext, path)
    if claimed in filetype.TEXT_WITH_OWN_CHECK and claimed != ext:
        findings = list(findings) + documents.find_active_content(claimed, path)
    action = getattr(policy, "active_content_action", "block")
    if findings and action == "clean" and docclean.supports(ext) and not any(f.startswith("Encrypted") for f in findings):
        return ValidationResult(status=ValidationStatus.VALID, detected_mime=mime, active_content=findings, rebuild=True,
                                reason="Goes on as a copy without: " + ", ".join(findings))
    if findings and action != "allow":
        return ValidationResult(status=ValidationStatus.BLOCKED_POLICY, detected_mime=mime, active_content=findings,
                                reason="محتوای فعال در سند (برای نقش شما مجاز نیست): " + "، ".join(findings))
    if findings:
        return ValidationResult(status=ValidationStatus.VALID, detected_mime=mime, active_content=findings,
                                reason="Document with allowed active content: " + ", ".join(findings))
    return None


def detect_mime_and_magic(file_path: Path, fast_header_only: bool = False) -> tuple[str, str | None, bytes]:
    """Reads the first 1 KiB and returns (MIME type for reports, None, head bytes). 2.12: libmagic is only a label;
    the second value is kept for compatibility and is always None (filetype.identify decides)."""
    try:
        with file_path.open("rb") as handle:
            head = handle.read(HEAD_BYTES)
    except OSError:
        return "application/octet-stream", None, b""
    mime = "application/octet-stream"
    if HAS_LIBMAGIC and _pymagic is not None and head:
        try:
            mime = (_pymagic.from_buffer(head, mime=True) if fast_header_only
                    else _pymagic.from_file(str(file_path), mime=True)) or mime
        except Exception:
            mime = "application/octet-stream"
    return mime, None, head


def _with(res: ValidationResult, base: ValidationResult) -> ValidationResult:
    """Carries the content verdict and note of ``base`` onto a later result."""
    for k in ("verdict", "real_type", "real_type_fa", "validate_as"):
        if not getattr(res, k):
            setattr(res, k, getattr(base, k))
    if base.note and not res.note:
        res.note, res.note_code = base.note, base.note_code
    return res


def fast_preflight_validate_file(
    file_path: Path,
    relative_path: str,
    policy: SecurityPolicyConfig,
) -> ValidationResult:
    """Fast validation of the first 1 KiB (plus container directories) executed BEFORE copying or AV scanning.

      1. Benign OS/camera junk -> SKIPPED_JUNK
      2. Format the role does not allow, dangerous name -> BLOCKED_POLICY (the file is not opened)
      3. 2.12: the real content is identified (filetype.identify) and compared with the extension
         (filetype.decide): match / harmless (VALID with a note) / other format or damaged (BLOCKED_POLICY)
         / disguised program, script, archive (SPOOFED)
    """
    if is_benign_junk(relative_path, policy.junk_patterns):
        return ValidationResult(status=ValidationStatus.SKIPPED_JUNK, reason="Benign OS/camera junk file auto-skipped")

    name_problem = filename_rejection_reason(relative_path.replace("\\", "/").strip("/"))
    if name_problem:
        return ValidationResult(status=ValidationStatus.BLOCKED_POLICY, reason=f"نام فایل خطرناک است:  {name_problem}")

    ext = file_path.suffix.lstrip(".").lower()
    # Formats come from the user's role (roles.EffectiveTransferPolicy); the global policy has none -> nothing allowed.
    allowed = allowed_set(policy)

    # 2.8: a format the role does not allow is decided from the name alone. The file is never opened, which
    # makes "All allowed files" on a big drive fast (most files on a drive are usually not allowed).
    if ext not in allowed:
        return ValidationResult(status=ValidationStatus.BLOCKED_POLICY,
                                reason=f"فرمت '.{ext or 'بدون پسوند'}' برای نقش شما مجاز نیست")

    detected_mime, _unused, head = detect_mime_and_magic(file_path, fast_header_only=True)
    if len(head) == 0:
        return ValidationResult(status=ValidationStatus.BLOCKED_POLICY, detected_mime="inode/x-empty", verdict="empty",
                                reason="فایل خالی (۰ بایت) منتقل نمی‌شود")

    claimed_ok, expected_hint = check_header(ext, head)
    if not claimed_ok and expected_hint.startswith("No content validator"):
        return ValidationResult(status=ValidationStatus.BLOCKED_POLICY, detected_mime=detected_mime,
                                reason=f"کیوسک نمی‌تواند محتوای فرمت «.{ext}» را بررسی کند، پس آن را قبول نمی‌کند")

    # 2.7: an allowed software format IS a program, so a program signature is expected; it is released only
    # when every engine says clean and administrators approved it (software_gate.py, 2.15 hold and release), whatever its header says.
    if ext in SOFTWARE_EXTS:
        if not claimed_ok:
            return ValidationResult(status=ValidationStatus.SPOOFED, detected_mime=detected_mime, verdict="disguised",
                                    reason=f"فایل جعلی یا خراب: پسوند «.{ext}» با محتوای فایل جور نیست ({expected_hint})")
        return ValidationResult(status=ValidationStatus.VALID, detected_mime=detected_mime, validate_as=ext,
                                reason="Pre-flight header check passed")

    real = filetype.identify(file_path, head)
    base = ValidationResult(status=ValidationStatus.VALID, detected_mime=detected_mime, validate_as=ext,
                            reason="Pre-flight header check passed")
    supported = supported_extensions()
    decision: filetype.Decision | None = None
    if real.dangerous and not filetype.same_format(ext, real):
        decision = filetype.decide(ext, real, allowed, supported)
    elif not claimed_ok:
        decision = filetype.decide(ext, real, allowed, supported)
    elif (real.strong and real.group in ("pdf", "word", "sheet", "slides")
          and not filetype.same_format(ext, real) and custom_format(ext) is None):
        # the first bytes fit the extension (a ZIP or OLE2 header, or a weak check such as "any 84 bytes" for a
        # binary STL) but the inner structure says another office/PDF document: judge it as that document
        decision = filetype.decide(ext, real, allowed, supported)

    if decision is not None:
        base.real_type, base.real_type_fa = real.label, real.label_fa
        if decision.verdict == "disguised":
            return _with(ValidationResult(status=ValidationStatus.SPOOFED, detected_mime=detected_mime,
                                          verdict="disguised", reason=decision.reason), base)
        if decision.verdict in ("damaged", "other"):
            return _with(ValidationResult(status=ValidationStatus.BLOCKED_POLICY, detected_mime=detected_mime,
                                          verdict=decision.verdict, reason=decision.reason), base)
        base.validate_as = decision.validate_as or ext
        if decision.verdict == "harmless":
            base.verdict = "harmless"
            base.note, base.note_code = decision.reason, "renamed"
            if base.validate_as not in ("html", "xml-office"):
                ok2, hint2 = check_header(base.validate_as, head)
                if not ok2:
                    return _with(ValidationResult(status=ValidationStatus.BLOCKED_POLICY, detected_mime=detected_mime,
                                                  verdict="damaged", reason=f"فایل خراب است:  {hint2}"), base)
        elif not claimed_ok and real.ext in supported:
            base.validate_as = real.ext

    v_ext = base.validate_as
    if v_ext in documents.ALL_EXTS or v_ext in ("html", "xml-office"):
        try:
            small = file_path.stat().st_size <= PREFLIGHT_DOCUMENT_BYTES
        except OSError:
            small = False
        if small:
            doc = _active_content_result(v_ext, file_path, policy, detected_mime, base, claimed=ext)
            if doc is not None:
                return _with(doc, base)
    return base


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
    from backend.app.sandbox import SandboxRequired, wrap

    try:
        cmd = wrap(cmd, [file_path.resolve()])
    except SandboxRequired as exc:
        return None, f"Video could not be checked: {exc}", None
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_seconds, shell=False)
        if proc.returncode != 0:
            if (proc.stderr or "").startswith("bwrap:"):
                # 2.12.5: the sandbox itself failed, ffprobe never ran: the file was not checked, it is not damaged
                return None, f"Video could not be checked: the ffprobe sandbox failed ({proc.stderr[:200].strip()})", None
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
    v_ext = pre.validate_as or ext

    active: list[str] | None = pre.active_content
    rebuild = pre.rebuild
    if v_ext in documents.ALL_EXTS or v_ext in ("html", "xml-office"):
        # always re-run on the scratch copy (the bytes that are actually released), whatever the preflight saw
        doc = _active_content_result(v_ext, file_path, policy, pre.detected_mime, pre, claimed=ext)
        if doc is not None and doc.status != ValidationStatus.VALID:
            return _with(doc, pre)
        active, rebuild = (doc.active_content, doc.rebuild) if doc is not None else (None, False)

    problem = None if (v_ext in documents.ALL_EXTS or v_ext in ("html", "xml-office")) else check_structure(
        v_ext, file_path, reject_trailing_data=policy.reject_trailing_data)
    if problem:
        res = _problem_result(problem, pre.detected_mime, pre, "ساختار فایل")
        if res is not None:
            return _with(res, pre)

    media_info = None
    if policy.verify_ffprobe_media and v_ext in FFPROBE_EXTS:
        ok, msg, media_info = inspect_video_container_ffprobe(file_path, policy.ffprobe_timeout_seconds)
        if ok is None:
            if policy.require_deep_validation:
                return _with(ValidationResult(status=ValidationStatus.UNVERIFIABLE, detected_mime=pre.detected_mime,
                                              reason=msg), pre)
        elif not ok:
            if msg.startswith(("Suspicious executable attachment", "Disallowed stream type")):
                return _with(ValidationResult(status=ValidationStatus.SPOOFED, detected_mime=pre.detected_mime,
                                              verdict="disguised", reason=msg), pre)
            return _with(ValidationResult(status=ValidationStatus.BLOCKED_POLICY, detected_mime=pre.detected_mime,
                                          verdict="damaged", reason=f"فایل خراب است:  {msg}"), pre)

    return _with(ValidationResult(
        status=ValidationStatus.VALID,
        detected_mime=pre.detected_mime,
        reason="Valid bit-exact file" + (" (allowed active content: " + ", ".join(active) + ")" if active and not rebuild else ""),
        media_info=media_info,
        active_content=active,
        rebuild=rebuild,
    ), pre)


validate_file = validate_media_file



def deep_validation_available() -> tuple[bool, str]:
    """Used by the fail-closed gate: ffprobe must exist when deep validation is required."""
    if shutil.which("ffprobe"):
        return True, "ffprobe available"
    return False, "ffprobe is not installed (apt install ffmpeg); deep media validation is required by policy"
