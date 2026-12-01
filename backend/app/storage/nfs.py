"""NFSv4 Storage Driver (delegates to mounted NFS staging path with mount verification)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from backend.app.storage.local import LocalStorageDriver


class NfsStorageDriver(LocalStorageDriver):
    """Operates on a systemd/fstab mounted NFSv4 share with mountpoint verification."""

    def _is_mounted(self, mount_point: Path) -> bool:
        try:
            target = str(mount_point.resolve())
            with open("/proc/mounts", "r", encoding="utf-8") as handle:
                for line in handle:
                    parts = line.split()
                    if len(parts) >= 3 and (parts[1] == target or target.startswith(parts[1].rstrip("/") + "/")):
                        if parts[2].startswith("nfs"):
                            return True
        except Exception:
            pass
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

    def _base_dir(self) -> Path:
        return Path(str(self.config.get("mount_point") or self.config.get("base_path", "/mnt/kiosk-nfs")).strip())
