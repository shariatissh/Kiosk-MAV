"""Storage Driver Factory."""

from __future__ import annotations

import json
from typing import Any

from backend.app.db import StorageDestination
from backend.app.storage.base import BaseStorageDriver
from backend.app.storage.local import LocalStorageDriver
from backend.app.storage.nfs import NfsStorageDriver
from backend.app.storage.sftp import SftpStorageDriver
from backend.app.storage.smb import SmbStorageDriver

SUPPORTED_DRIVERS = {
    "local": {
        "driver": "local",
        "label": "Local Staging Directory",
        "label_fa": "پوشه‌ای روی همین دستگاه (محلی)",
        "fields": [
            {"key": "base_path", "label": "Staging Directory Path", "type": "text", "default": "/var/lib/kiosk-mav/staging"},
        ],
    },
    "smb": {
        "driver": "smb",
        "label": "Windows Server / NAS (SMBv3)",
        "label_fa": "پوشه اشتراکی ویندوز یا NAS (SMBv3)",
        "fields": [
            {"key": "host", "label": "Server Host / IP", "type": "text", "default": ""},
            {"key": "share", "label": "Share Name", "type": "text", "default": "ArchiveStaging"},
            {"key": "base_subpath", "label": "Subfolder inside Share (optional)", "type": "text", "default": ""},
            {"key": "domain", "label": "AD Domain / Workgroup (optional)", "type": "text", "default": ""},
            {"key": "username", "label": "Write-Only Service Username", "type": "text", "default": ""},
            {"key": "password", "label": "Service Password", "type": "password", "default": ""},
            {"key": "min_protocol", "label": "Minimum SMB Dialect", "type": "select", "options": ["SMB3", "SMB3_02", "SMB3_11"], "default": "SMB3"},
            {"key": "encrypt", "label": "Require SMB3 Encryption (Seal)", "type": "boolean", "default": True},
        ],
    },
    "sftp": {
        "driver": "sftp",
        "label": "Linux NAS / Archive Server (SFTP / SSH)",
        "label_fa": "سرور لینوکس یا NAS (SFTP)",
        "fields": [
            {"key": "host", "label": "Server Host / IP", "type": "text", "default": ""},
            {"key": "port", "label": "SSH Port", "type": "number", "default": 22},
            {"key": "username", "label": "SSH Username", "type": "text", "default": "kiosk-ingest"},
            {"key": "base_path", "label": "Remote Staging Path", "type": "text", "default": "/archive/staging"},
            {"key": "private_key_path", "label": "SSH Private Key Path (optional)", "type": "text", "default": ""},
            {"key": "password", "label": "SSH Password (optional if key used)", "type": "password", "default": ""},
            {"key": "host_key_fingerprint", "label": "Pinned Host Key Fingerprint (SHA256:...) — required", "type": "text", "default": ""},
        ],
    },
    "nfs": {
        "driver": "nfs",
        "label": "NAS / SAN Mount (NFSv4)",
        "label_fa": "پوشه اشتراکی NFSv4",
        "fields": [
            {"key": "mount_point", "label": "Local NFS Mountpoint", "type": "text", "default": "/mnt/archive-staging"},
            {"key": "nfs_export", "label": "NFS Export (e.g. 10.0.0.5:/export/staging)", "type": "text", "default": ""},
            {"key": "require_nfs_mount", "label": "Require active NFS mount check", "type": "boolean", "default": True},
        ],
    },
}


def build_storage_driver(driver_type: str, name: str, config: dict[str, Any]) -> BaseStorageDriver:
    if driver_type == "local":
        return LocalStorageDriver(name=name, config=config)
    if driver_type == "smb":
        return SmbStorageDriver(name=name, config=config)
    if driver_type == "sftp":
        return SftpStorageDriver(name=name, config=config)
    if driver_type == "nfs":
        return NfsStorageDriver(name=name, config=config)
    raise ValueError(f"Unsupported storage driver: {driver_type}")


def build_driver_from_row(row: StorageDestination, username: str | None = None,
                          provider: str = "local") -> BaseStorageDriver:
    if row.driver == "secure_storage":  # 2.2: resolves to the signed-in user's own secure org storage
        from backend.app.storage.secure import SecureStorageError, build_secure_driver

        if not username:
            raise SecureStorageError("حافظه امن سازمانی فقط برای کاربر واردشده قابل استفاده است.")
        return build_secure_driver(username, provider)
    cfg = json.loads(row.config_json or "{}")
    return build_storage_driver(row.driver, row.name, cfg)
