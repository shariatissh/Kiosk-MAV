"""Abstract Storage Driver interface supporting atomic .inflight commit and rollback."""

from __future__ import annotations

import hashlib
import re
import secrets
from abc import ABC, abstractmethod
from datetime import datetime
from pathlib import Path
from typing import Any


from backend.app.jalali import to_jalali


def sanitize_segment(value: str, fallback: str = "item") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._\-\u0600-\u06FF]+", "_", (value or "").strip())
    cleaned = cleaned.strip("._-")
    return cleaned[:96] or fallback


def render_destination_subpath(
    template: str,
    username: str,
    project_name: str,
    transfer_id: str,
    now: datetime | None = None,
) -> str:
    """The folder of one transfer below the destination root. 2.17: dates are the kiosk's own local time (they were
    UTC, so a transfer just after midnight in Tehran landed in the folder of the day before), and the Iranian
    calendar and the time are available as well."""
    now = now or datetime.now().astimezone()
    jy, jm, jd = to_jalali(now.date())
    replacements = {
        "time": now.strftime("%H%M%S"),
        "jdate": f"{jy:04d}-{jm:02d}-{jd:02d}",
        "jyear": f"{jy:04d}",
        "jmonth": f"{jm:02d}",
        "date": now.strftime("%Y-%m-%d"),
        "datetime": now.strftime("%Y%m%d_%H%M%S"),
        "year": now.strftime("%Y"),
        "month": now.strftime("%m"),
        "username": sanitize_segment(username, "user"),
        "project": sanitize_segment(project_name, "project"),
        "transfer_id": sanitize_segment(transfer_id, "tx"),
    }
    rendered = template or "{date}/{username}/{project}_{transfer_id}"
    for key, val in replacements.items():
        rendered = rendered.replace("{" + key + "}", val)
    # Prevent path traversal
    parts = [p for p in rendered.replace("\\", "/").split("/") if p and p not in (".", "..")]
    return "/".join(parts) or f"{replacements['date']}/{replacements['username']}/{replacements['transfer_id']}"


def compute_sha256(file_path: Path, chunk_size: int = 4 * 1024 * 1024) -> str:
    h = hashlib.sha256()
    with file_path.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


MANIFEST_NAME = "_SCAN_MANIFEST.json"
# 2.11: config_json key of a destination that also keeps the signed receipt (manifest + .sig) in each transfer
# folder. Off for new destinations; the 0012 migration switched it on for every destination that existed before.
RECEIPT_KEY = "write_manifest"


def receipt_files(manifest_bytes: bytes | None, extra_files: dict[str, bytes] | None) -> dict[str, bytes]:
    """The files ``commit_session`` writes next to the transferred files. ``None`` = the destination does not keep
    the receipt in the folder (it always stays in the kiosk database and can be downloaded from the reports)."""
    if manifest_bytes is None:
        return {}
    return {MANIFEST_NAME: manifest_bytes, **(extra_files or {})}


def wants_receipt(config: dict[str, Any] | None) -> bool:
    return bool((config or {}).get(RECEIPT_KEY, False))


def part_name() -> str:
    """Name of the temporary file a driver writes before the checked rename. 2.17: short and not derived from the
    file's own name, which may already use the full 255 bytes a file system allows (about 127 Persian letters)."""
    return f".part_{secrets.token_hex(8)}"


class TransferCancelledError(Exception):
    """Raised immediately when an operator cancels an active transfer."""


class BaseStorageDriver(ABC):
    """All storage backends implement atomic staging:
    1. begin_session(transfer_id, final_rel_path) -> prepares hidden .inflight_<transfer_id>
    2. upload_file(local_path, rel_file_path, expected_sha256) -> writes the file, then READS IT BACK from the
       destination and verifies its SHA-256 against the hash computed when it was read from the USB (C4)
    3. commit_session(manifest_bytes, extra_files) -> writes _SCAN_MANIFEST.json (+ .sig) when the destination keeps
       the receipt in the folder (manifest_bytes is None otherwise, 2.11) + atomically renames
    4. abort_session() -> completely deletes .inflight_<transfer_id> (Rollback on malware/error)
    """

    def __init__(self, name: str, config: dict[str, Any]):
        self.name = name
        self.config = config
        self.transfer_id: str = ""
        self.final_rel_path: str = ""
        self.inflight_rel_path: str = ""
        self.write_receipt: bool = wants_receipt(config)

    @abstractmethod
    def test_connection(self) -> dict[str, Any]:
        ...

    @abstractmethod
    def begin_session(self, transfer_id: str, final_rel_path: str) -> str:
        ...

    @abstractmethod
    def upload_file(self, local_path: Path, rel_file_path: str, expected_sha256: str = "", cancel_event=None) -> str:
        ...

    @abstractmethod
    def commit_session(self, manifest_bytes: bytes | None, extra_files: dict[str, bytes] | None = None) -> str:
        """Writes the manifest (+ extra files such as its detached signature), unless ``manifest_bytes`` is None,
        and atomically promotes."""
        ...

    @abstractmethod
    def abort_session(self) -> None:
        ...

    def free_bytes(self) -> int | None:
        """2.17: free space for a transfer that has begun; None when the destination does not tell."""
        return None

    def close(self) -> None:
        """Releases any persistent connection held by the driver (idempotent)."""
        return None
