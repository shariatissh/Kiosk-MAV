"""Software files (programs, installers, scripts, disk images, firmware): the last gate and "hold and release".

2.7 left an unapproved software file out, recorded a request, and made the user come back with the drive after two
administrators had approved its SHA-256. Saeed (2026-12-20) found that illogical. Since 2.15:

* a software file is never released unless **every** antivirus that ran called it clean (unchanged);
* a file already approved for the user's role (approved software list, by exact SHA-256) is released at once;
* so is a Windows program with a correct signature of a publisher the administrators trust for that role (2.17);
* otherwise it is **held**: an encrypted copy (same vault format as the quarantine) waits on the kiosk, the rest of
  the transfer finishes, and the user gets a tracking code and may write why the file is needed;
* administrators see who brought it, for which destination, why, what it really is (product, version, the
  publisher named in its signature, the first lines of a script) and every antivirus result, and approve it "this
  once" or "this file for this role from now on". With enough approvals (1 or 2 per role, the role setting) the file
  is scanned again with today's virus databases and written to the transfer's destination by itself;
* a held file nobody decides on is deleted after HOLD_DAYS.

This module holds the transfer-time part; ``software_release`` the administrator side and the delivery.
"""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from sqlalchemy.orm import Session

from backend.app.scanners.base import ScanResult, ScanVerdict
from backend.app.scanners.software import SOFTWARE_EXTS

HOLD_DAYS = 7
VAULT_SUBDIR = "_software"


def is_software(rel_path: str) -> bool:
    return PurePosixPath(rel_path.replace("\\", "/")).suffix.lstrip(".").lower() in SOFTWARE_EXTS


def all_clean(results: list[ScanResult], engines_expected: int) -> bool:
    return bool(results) and len(results) >= max(1, engines_expected) and all(
        r.verdict == ScanVerdict.CLEAN for r in results)


def roles_of(row: Any) -> list[str]:
    try:
        roles = json.loads(getattr(row, "roles_json", "") or "[]")
    except ValueError:
        roles = []
    return [str(r) for r in roles] if isinstance(roles, list) else []


def approved_for(row: Any, role: str) -> bool:
    """An approved file counts for the role it was approved for; "[]" = every role (all approvals before 2.15)."""
    if row is None or row.status != "approved":
        return False
    roles = roles_of(row)
    return not roles or role in roles


@dataclass
class Decision:
    action: str  # release | hold | block
    reason: str = ""
    approval: dict[str, Any] | None = None
    waiting_code: str = ""  # hold: a request for this file and user is already waiting


def check(db: Session, rel_path: str, sha256: str, username: str, user_role: str,
          results: list[ScanResult], engines_expected: int, provider: str = "local", path: Path | None = None) -> Decision:
    from backend.app.db import ApprovedSoftware, SoftwareRequest, utcnow

    code = sha256[:12]
    if not all_clean(results, engines_expected):
        return Decision("block", "نرم‌افزار فقط وقتی منتقل می‌شود که همه آنتی‌ویروس‌ها آن را سالم بدانند؛ "
                                 f"برای این فایل همه آنتی‌ویروس‌ها نتیجه «سالم» نداده‌اند (کد فایل: {code}…).")
    row = db.query(ApprovedSoftware).filter(ApprovedSoftware.sha256 == sha256).first()
    if row is not None and approved_for(row, user_role):
        row.last_seen_at = utcnow()
        db.commit()
        return Decision("release", approval={
            "sha256": sha256, "proposed_by": row.proposed_by, "approved_by": row.approved_by,
            "approved_at": row.approved_at.isoformat() if row.approved_at else "", "kind": "approved_list"})
    if path is not None and (by := trusted_publisher(db, path, rel_path, user_role)) is not None:
        by.used_count, by.last_used_at = (by.used_count or 0) + 1, utcnow()
        db.commit()
        return Decision("release", approval={
            "sha256": sha256, "kind": "publisher", "publisher": by.publisher, "proposed_by": by.proposed_by,
            "approved_by": by.approved_by, "approved_at": by.approved_at.isoformat() if by.approved_at else ""})
    waiting = (db.query(SoftwareRequest)
               .filter(SoftwareRequest.sha256 == sha256, SoftwareRequest.username == username,
                       SoftwareRequest.auth_provider == (provider or "local"), SoftwareRequest.status == "waiting")
               .first())
    if waiting is not None:
        return Decision("hold", f"همین فایل از قبل منتظر تأیید مدیر است (کد پیگیری {waiting.code}).",
                        waiting_code=waiting.code)
    return Decision("hold")


def trusted_publisher(db: Session, path: Path, rel_path: str, role: str) -> Any | None:
    """The trusted publisher whose checked signature this program carries, if it counts for ``role``."""
    from backend.app.db import TrustedPublisher
    from backend.app.scanners import authenticode
    from backend.app.scanners.software import WINDOWS_PE

    if PurePosixPath(rel_path.replace("\\", "/")).suffix.lstrip(".").lower() not in WINDOWS_PE:
        return None
    rows = [r for r in db.query(TrustedPublisher).filter(TrustedPublisher.status == "approved").all() if approved_for(r, role)]
    if not rows:
        return None
    sig = authenticode.verify(path)
    return next((r for r in rows if authenticode.matches(sig, json.loads(r.pin_json))), None)


@dataclass
class HeldFile:
    """A file held during a transfer; it becomes a SoftwareRequest only if the transfer completes."""

    code: str
    rel_path: str
    sha256: str
    size_bytes: int
    vault_path: Path
    wrapped_key: str
    scan: list[dict[str, Any]] = field(default_factory=list)
    info: dict[str, Any] = field(default_factory=dict)


def new_code(db: Session, taken: set[str]) -> str:
    from backend.app.db import SoftwareRequest

    for _ in range(50):
        code = f"R-{secrets.randbelow(900000) + 100000}"
        if code not in taken and not db.query(SoftwareRequest.id).filter(SoftwareRequest.code == code).first():
            return code
    return f"R-{secrets.token_hex(4).upper()}"


def vault_dir(quarantine_root: Path) -> Path:
    return quarantine_root / VAULT_SUBDIR


def has_room(quarantine_root: Path, size_bytes: int, max_gb: int) -> bool:
    """2.17: whether one more held file fits the limit of the scan policy."""
    from backend.app.quarantine import limit_bytes

    root = vault_dir(quarantine_root)
    used = sum(f.stat().st_size for f in root.iterdir() if f.is_file()) if root.is_dir() else 0
    return used + size_bytes <= limit_bytes(quarantine_root, max_gb)


NO_ROOM = "جای نگه‌داری نرم‌افزارهای منتظر تأیید در کیوسک پر است؛ به مدیر سیستم خبر دهید تا درخواست‌های قبلی را تعیین تکلیف کند."


def hold(db: Session, scratch_file: Path, quarantine_root: Path, rel_path: str, sha256: str, size_bytes: int,
         results: list[ScanResult], taken: set[str]) -> HeldFile:
    from backend.app.quarantine import encrypt_to_vault
    from backend.app.scanners.software_info import describe

    code = new_code(db, taken)
    taken.add(code)
    info = describe(scratch_file, PurePosixPath(rel_path.replace("\\", "/")).suffix)
    path = vault_dir(quarantine_root) / f"{code}_{secrets.token_hex(4)}.kmavq"
    wrapped = encrypt_to_vault(scratch_file, path)
    scan = [{"engine": r.engine_name, "verdict": r.verdict.value if hasattr(r.verdict, "value") else str(r.verdict)}
            for r in results]
    return HeldFile(code=code, rel_path=rel_path, sha256=sha256, size_bytes=size_bytes, vault_path=path,
                    wrapped_key=wrapped, scan=scan, info=info)


def held_reason(code: str) -> str:
    return (f"منتظر تأیید مدیر (کد پیگیری {code}). آنتی‌ویروس‌ها فایل را سالم دانستند و فایل امن در کیوسک نگه داشته "
            "شد؛ بعد از تأیید خودش به همین مقصد می‌رود و لازم نیست دوباره بیایید.")


def approvals_needed(db: Session, role: str) -> int:
    from backend.app.db import RoleProfile

    row = db.query(RoleProfile).filter(RoleProfile.name == role).first()
    n = int(getattr(row, "software_approvals", 1) or 1) if row else 1
    return 2 if n >= 2 else 1


def committed_rel_path(final_rel_path: str, committed_path: str) -> str:
    """The destination folder the transfer really used, relative to the destination root (a driver adds a suffix
    when the planned folder already existed)."""
    import re

    base = re.split(r"[\\/]", (committed_path or "").rstrip("\\/"))[-1]
    planned = final_rel_path.strip("/")
    if not base:
        return planned
    parent = planned.rsplit("/", 1)[0] if "/" in planned else ""
    return f"{parent}/{base}" if parent else base


def record_requests(db: Session, held: list[HeldFile], *, session_id: str, username: str, auth_provider: str,
                    user_role: str, destination_id: int, destination_name: str, dest_rel_path: str,
                    project_name: str) -> None:
    from backend.app.audit import record_audit
    from backend.app.db import SoftwareRequest

    now = datetime.now(timezone.utc)
    needed = approvals_needed(db, user_role)
    for h in held:
        row = SoftwareRequest(
            code=h.code, session_id=session_id, sha256=h.sha256,
            file_name=PurePosixPath(h.rel_path.replace("\\", "/")).name[:255], rel_path=h.rel_path,
            size_bytes=h.size_bytes, username=username, auth_provider=auth_provider or "local", user_role=user_role,
            destination_id=destination_id, destination_name=destination_name[:128], dest_rel_path=dest_rel_path,
            project_name=project_name[:255], scan_json=json.dumps(h.scan, ensure_ascii=False),
            info_json=json.dumps(h.info, ensure_ascii=False), vault_path=str(h.vault_path), wrapped_key=h.wrapped_key,
            status="waiting", approvals_needed=needed, created_at=now, expires_at=now + timedelta(days=HOLD_DAYS))
        db.add(row)
        db.commit()
        record_audit(action="software.held", actor=username, severity="WARNING", resource_type="software_request",
                     resource_id=h.code, details={"file": h.rel_path, "sha256": h.sha256, "transfer": session_id,
                                                  "approvals_needed": needed})


def discard(held: list[HeldFile]) -> None:
    for h in held:
        h.vault_path.unlink(missing_ok=True)
