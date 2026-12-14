"""NFSv4 Storage Driver (delegates to mounted NFS staging path with mount verification)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from backend.app.storage.local import LocalStorageDriver


class NfsStorageDriver(LocalStorageDriver):
    """Operates on a systemd/fstab mounted NFSv4 share with mountpoint verification."""

    def _is_mounted(self, mount_point: Path) -> bool:
        """True only if the *deepest* mount containing the path is an NFS mount."""
        try:
            target = str(mount_point.resolve())
            best_len, best_fs = -1, ""
            with open("/proc/self/mounts", encoding="utf-8") as handle:
                for line in handle:
                    parts = line.split()
                    if len(parts) < 3:
                        continue
                    mnt = parts[1].replace("\\040", " ")
                    if target == mnt or target.startswith(mnt.rstrip("/") + "/"):
                        if len(mnt) > best_len:
                            best_len, best_fs = len(mnt), parts[2]
            return best_fs.startswith("nfs")
        except Exception:
            return False

    def test_connection(self) -> dict[str, Any]:
        mount_point = Path(str(self.config.get("mount_point") or self.config.get("base_path", "")).strip())
        if not str(mount_point):
            return {"ok": False, "message": "NFS mount_point / base_path is required"}
        if self.config.get("require_nfs_mount", True) and not self._is_mounted(mount_point):
            return {
                "ok": False,
                "message": (
                    f"Path '{mount_point}' is not currently mounted as NFS! "
                    "Mount the NFS export first (or set require_nfs_mount=false for testing)."
                ),
            }
        # Normalize base_path for parent LocalStorageDriver
        self.config["base_path"] = str(mount_point)
        return super().test_connection()

    def _require_mounted(self) -> None:
        # I13: verify at transfer time, not only in the admin "test" button. If the NFS export dropped,
        # the mountpoint is just an empty local directory and files would silently land on the kiosk disk.
        if self.config.get("require_nfs_mount", True) and not self._is_mounted(self._base_dir()):
            raise OSError(f"NFS destination '{self._base_dir()}' is not mounted; refusing to write locally")

    def begin_session(self, transfer_id: str, final_rel_path: str) -> str:
        self._require_mounted()
        return super().begin_session(transfer_id, final_rel_path)

    def upload_file(self, local_path: Path, rel_file_path: str, expected_sha256: str = "", cancel_event=None) -> str:
        self._require_mounted()
        return super().upload_file(local_path, rel_file_path, expected_sha256, cancel_event)

    def commit_session(self, manifest_bytes: bytes | None, extra_files: dict[str, bytes] | None = None) -> str:
        self._require_mounted()
        return super().commit_session(manifest_bytes, extra_files)

    def _base_dir(self) -> Path:
        return Path(str(self.config.get("mount_point") or self.config.get("base_path", "/mnt/kiosk-nfs")).strip())
