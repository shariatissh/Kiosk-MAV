"""2.7: the last gate for software files (programs, installers, scripts, disk images, firmware).

Called by the transfer pipeline after the antivirus scan of a file whose format is a software format (only a
role with "Software: only approved files" can get that far). A file is released only when

* every antivirus that ran returned *clean* (no error, no "too big to scan", no missing engine), and
* its exact SHA-256 is on the approved software list with status ``approved`` (two different administrators).

Otherwise it is left out of the transfer and an approval request is recorded (or refreshed) so that the
administrators see the file's name, size, code and antivirus results without typing anything.
"""

from __future__ import annotations

import json
from pathlib import PurePosixPath
from typing import Any

from sqlalchemy.orm import Session

from backend.app.scanners.base import ScanResult, ScanVerdict
from backend.app.scanners.software import SOFTWARE_EXTS


def is_software(rel_path: str) -> bool:
    return PurePosixPath(rel_path.replace("\\", "/")).suffix.lstrip(".").lower() in SOFTWARE_EXTS


def check(db: Session, rel_path: str, sha256: str, size_bytes: int, username: str,
          results: list[ScanResult], engines_expected: int) -> tuple[bool, str, dict[str, Any] | None]:
    """(released?, reason for the user, approval details for the manifest)."""
    from backend.app.db import ApprovedSoftware, utcnow

    scan = [{"engine": r.engine_name, "verdict": r.verdict.value if hasattr(r.verdict, "value") else str(r.verdict)}
            for r in results]
    all_clean = bool(results) and len(results) >= max(1, engines_expected) and all(
        r.verdict == ScanVerdict.CLEAN for r in results)
    row = db.query(ApprovedSoftware).filter(ApprovedSoftware.sha256 == sha256).first()

    if all_clean and row is not None and row.status == "approved":
        row.last_seen_at = utcnow()
        db.commit()
        return True, "", {"sha256": sha256, "proposed_by": row.proposed_by, "approved_by": row.approved_by,
                          "approved_at": row.approved_at.isoformat() if row.approved_at else ""}

    name = PurePosixPath(rel_path.replace("\\", "/")).name
    if row is None:
        row = ApprovedSoftware(sha256=sha256, file_name=name[:255], size_bytes=size_bytes, status="requested",
                               requested_by=username, request_count=0)
        db.add(row)
    row.request_count = (row.request_count or 0) + 1
    row.last_seen_at = utcnow()
    row.scan_json = json.dumps(scan, ensure_ascii=False)
    if not row.file_name:
        row.file_name = name[:255]
    if not row.size_bytes:
        row.size_bytes = size_bytes
    db.commit()

    code = sha256[:12]
    if not all_clean:
        return False, ("نرم‌افزار فقط وقتی منتقل می‌شود که همه آنتی‌ویروس‌ها آن را سالم بدانند؛ "
                       f"برای این فایل همه آنتی‌ویروس‌ها نتیجه «سالم» نداده‌اند (کد فایل: {code}…)."), None
    if row.status in ("rejected", "revoked"):
        return False, f"مدیر انتقال این نرم‌افزار را رد کرده است (کد فایل: {code}…).", None
    if row.status == "pending":
        return False, ("این نرم‌افزار یک تأیید از دو تأیید لازم را گرفته است. وقتی مدیر دوم هم تأیید کند، "
                       f"دوباره منتقلش کنید (کد فایل: {code}…)."), None
    return False, ("این نرم‌افزار هنوز تأیید نشده است. درخواست تأیید برای مدیران ثبت شد؛ بعد از تأیید دو مدیر، "
                   f"دوباره منتقلش کنید (کد فایل: {code}…)."), None
