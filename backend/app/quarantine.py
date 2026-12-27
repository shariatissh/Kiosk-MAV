"""Encrypted quarantine vault (I15).

v1 copied live malware in clear text to /var/lib/kiosk-mav/quarantine with mode 0400 – any process
running as kiosk-mav (or root, or a backup job) could read/execute/exfiltrate it, and AV real-time
protection on the host kept tripping over it. v2 stores evidence encrypted:

* a fresh 256-bit key per file, AES-256-GCM in 1 MiB chunks (streaming, constant memory for huge videos);
  every chunk is authenticated with its index and a "final" flag, so truncation/reordering is detected;
* the per-file key is wrapped with the vault key (Fernet, systemd credential) and stored in the DB;
* retention: ``purge_after = now + quarantine_retention_days``; the janitor deletes expired evidence.
"""

from __future__ import annotations

import os
import shutil
import struct
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from backend.app.config import get_config_manager

MAGIC = b"KMAVQ1\x00\x00"
CHUNK = 1024 * 1024


def _nonce(base: bytes, index: int) -> bytes:
    return base + struct.pack(">I", index)


def encrypt_to_vault(src: Path, dst: Path) -> str:
    """Encrypts ``src`` into ``dst``; returns the wrapped per-file key."""
    key = AESGCM.generate_key(bit_length=256)
    aead = AESGCM(key)
    base = os.urandom(8)
    dst.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
    try:
        with os.fdopen(fd, "wb") as out, src.open("rb") as fin:
            out.write(MAGIC + base)
            index = 0
            chunk = fin.read(CHUNK)
            while True:
                nxt = fin.read(CHUNK)
                final = not nxt
                aad = MAGIC + struct.pack(">IB", index, 1 if final else 0)
                ct = aead.encrypt(_nonce(base, index), chunk, aad)
                out.write(struct.pack(">I", len(ct)) + ct)
                if final:
                    break
                chunk = nxt
                index += 1
            out.flush()
            os.fsync(out.fileno())
    except BaseException:
        dst.unlink(missing_ok=True)
        raise
    return get_config_manager().encrypt_value(key)


def decrypt_stream(path: Path, wrapped_key: str) -> Iterator[bytes]:
    key = get_config_manager().decrypt_value(wrapped_key)
    aead = AESGCM(key)
    with path.open("rb") as fin:
        header = fin.read(16)
        if header[:8] != MAGIC:
            raise ValueError("Not a Kiosk-MAV vault file")
        base = header[8:16]
        index = 0
        while True:
            raw_len = fin.read(4)
            if len(raw_len) != 4:
                raise ValueError("Vault file truncated")
            ct = fin.read(struct.unpack(">I", raw_len)[0])
            peek = fin.read(1)
            final = not peek
            if peek:
                fin.seek(-1, os.SEEK_CUR)
            aad = MAGIC + struct.pack(">IB", index, 1 if final else 0)
            yield aead.decrypt(_nonce(base, index), ct, aad)
            if final:
                return
            index += 1


def limit_bytes(root: Path, max_gb: int) -> int:
    """2.17: ``max_gb`` from the scan policy; 0 = a quarter of the disk the vault is on."""
    if max_gb > 0:
        return max_gb * 1024**3
    probe = root
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    return shutil.disk_usage(probe).total // 4


def purge_over_limit(db, root: Path, max_gb: int) -> int:
    """Deletes the oldest evidence until the quarantine fits its limit again (janitor). Returns how many."""
    from backend.app.audit import record_audit
    from backend.app.db import QuarantineRecord
    from backend.app.quarantine_release import running

    rows = db.query(QuarantineRecord).filter(QuarantineRecord.status == "quarantined").order_by(
        QuarantineRecord.id.asc()).all()
    sizes = {}
    for q in rows:
        try:
            sizes[q.id] = Path(q.quarantine_path).stat().st_size
        except OSError:
            sizes[q.id] = 0
    used, limit = sum(sizes.values()), limit_bytes(root, max_gb)
    gone = []
    for q in rows[:-1]:  # the newest one stays even when it alone is over the limit
        if used <= limit:
            break
        if not sizes[q.id] or q.id in running():
            continue
        Path(q.quarantine_path).unlink(missing_ok=True)
        q.status, q.wrapped_key = "purged", ""
        used -= sizes[q.id]
        gone.append(q)
    if gone:
        db.commit()
        record_audit(action="quarantine.purged_for_space", severity="WARNING", resource_type="quarantine",
                     details={"count": len(gone), "limit_bytes": limit, "ids": [q.id for q in gone][:100],
                              "sha256": [q.sha256 for q in gone][:100]})
    return len(gone)


def purge_after_date() -> datetime:
    days = get_config_manager().config.policy.quarantine_retention_days
    return datetime.now(timezone.utc) + timedelta(days=days)
