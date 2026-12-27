"""Local Filesystem / Mounted Share Staging Storage Driver (Atomic Commit & Rollback)."""

from __future__ import annotations

import errno
import hashlib
import os
import secrets
import shutil
from pathlib import Path
from typing import Any

from backend.app.storage.base import BaseStorageDriver, TransferCancelledError, part_name, receipt_files


def _read_back_sha256(path: Path) -> str:
    fd = os.open(path, os.O_RDONLY)
    try:
        if hasattr(os, "posix_fadvise"):
            os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
        h = hashlib.sha256()
        while True:
            buf = os.read(fd, 4 * 1024 * 1024)
            if not buf:
                break
            h.update(buf)
        return h.hexdigest()
    finally:
        os.close(fd)


class LocalStorageDriver(BaseStorageDriver):
    """Writes to a local directory or pre-mounted enterprise filesystem with bit-exact verification."""

    def _base_dir(self) -> Path:
        base = Path(str(self.config.get("base_path", "/var/lib/kiosk-mav/staging")).strip())
        return base

    def _safe_join(self, root: Path, rel: str) -> Path:
        clean_parts = [p for p in rel.replace("\\", "/").split("/") if p and p not in (".", "..")]
        target = root.joinpath(*clean_parts) if clean_parts else root
        if root.resolve() not in target.resolve().parents and target.resolve() != root.resolve():
            raise ValueError(f"Path traversal blocked: {rel}")
        return target

    def test_connection(self) -> dict[str, Any]:
        base = self._base_dir()
        try:
            base.mkdir(parents=True, exist_ok=True)
            probe = base / f".kiosk_mav_probe_{secrets.token_hex(6)}.tmp"
            payload = b"Kiosk-MAV storage write verification payload\n"
            expected = hashlib.sha256(payload).hexdigest()
            probe.write_bytes(payload)
            actual = _read_back_sha256(probe)
            probe.unlink(missing_ok=True)
            if actual != expected:
                return {"ok": False, "message": "Checksum mismatch during write probe"}
            usage = shutil.disk_usage(base)
            free_gb = usage.free / (1024**3)
            return {
                "ok": True,
                "message": f"Local staging path writable ({base}) — {free_gb:.1f} GB free",
                "free_gb": round(free_gb, 2),
            }
        except OSError as exc:
            if exc.errno == errno.EROFS:
                return {"ok": False, "message": f"{base} is read-only for Kiosk-MAV. Put the folder under /srv, /mnt or /var/lib/kiosk-mav"}
            if exc.errno in (errno.EACCES, errno.EPERM):
                return {"ok": False, "message": f"Kiosk-MAV may not write to {base}. Give it the folder: sudo chown kiosk-mav: {base}"}
            return {"ok": False, "message": f"Local path test failed ({base}): {exc}"}
        except Exception as exc:
            return {"ok": False, "message": f"Local path test failed ({base}): {exc}"}

    def begin_session(self, transfer_id: str, final_rel_path: str) -> str:
        base = self._base_dir()
        base.mkdir(parents=True, exist_ok=True)
        self.transfer_id = transfer_id
        self.final_rel_path = final_rel_path.strip("/")
        self.inflight_rel_path = f".inflight_{transfer_id}"
        inflight_dir = base / self.inflight_rel_path
        inflight_dir.mkdir(parents=True, exist_ok=True)
        return str(base / self.final_rel_path)

    def free_bytes(self) -> int | None:
        try:
            return shutil.disk_usage(self._base_dir()).free
        except OSError:
            return None

    def upload_file(self, local_path: Path, rel_file_path: str, expected_sha256: str = "", cancel_event=None) -> str:
        base = self._base_dir()
        inflight_root = base / self.inflight_rel_path
        dest_file = self._safe_join(inflight_root, rel_file_path)
        dest_file.parent.mkdir(parents=True, exist_ok=True)
        part_file = inflight_root / part_name()

        h = hashlib.sha256()
        with local_path.open("rb") as src, part_file.open("wb") as dst:
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    dst.close()
                    part_file.unlink(missing_ok=True)
                    raise TransferCancelledError("Transfer cancelled during staging upload")
                buf = src.read(4 * 1024 * 1024)
                if not buf:
                    break
                dst.write(buf)
                h.update(buf)
            dst.flush()
            os.fsync(dst.fileno())

        sent_hash = h.hexdigest()
        if expected_sha256 and sent_hash != expected_sha256:
            part_file.unlink(missing_ok=True)
            raise OSError(f"Scratch copy changed before staging for {rel_file_path} (SHA-256 mismatch)")
        # C4: read back what is actually on the destination (drop the page cache first so the bytes come
        # from the storage, not from memory) and compare with the hash taken when reading the USB stick.
        stored_hash = _read_back_sha256(part_file)
        if stored_hash != (expected_sha256 or sent_hash):
            part_file.unlink(missing_ok=True)
            raise OSError(
                f"End-to-end SHA-256 mismatch for {rel_file_path}: expected {expected_sha256 or sent_hash}, "
                f"destination has {stored_hash}"
            )

        # Preserve exact modification/access timestamps (important for media/camera workflows)
        st = local_path.stat()
        os.utime(part_file, (st.st_atime, st.st_mtime))
        os.replace(part_file, dest_file)
        return str(dest_file)

    def commit_session(self, manifest_bytes: bytes | None, extra_files: dict[str, bytes] | None = None) -> str:
        base = self._base_dir()
        inflight_dir = base / self.inflight_rel_path
        for name, data in receipt_files(manifest_bytes, extra_files).items():
            target = inflight_dir / name
            with target.open("wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())

        final_dir = self._safe_join(base, self.final_rel_path)
        final_dir.parent.mkdir(parents=True, exist_ok=True)
        if final_dir.exists():
            final_dir = final_dir.with_name(f"{final_dir.name}_{secrets.token_hex(3)}")
        os.replace(inflight_dir, final_dir)
        return str(final_dir)

    def abort_session(self) -> None:
        if not self.inflight_rel_path:
            return
        inflight_dir = self._base_dir() / self.inflight_rel_path
        if inflight_dir.exists():
            shutil.rmtree(inflight_dir, ignore_errors=True)
