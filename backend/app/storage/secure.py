"""Secure org storage (2.2): each user can have their own protected destination, chosen by the admin.

* ``drive``  – a company drive registered on the kiosk (by serial, plus a marker file the kiosk signs with its
  own key at registration). Only that drive is ever mounted writable, only while a transfer to it runs, and
  only after the marker, the serial and the registration all match. The user's own source drives stay
  read-only as always.
* ``folder`` – a personal folder on one of the organisation's servers (an existing SMB/SFTP/NFS/local
  destination): everything this user sends lands under ``<server>/<folder>/...`` (``{username}`` by default).

Every transfer to secure storage goes through the full pipeline (validation, antivirus, manifest) like any
other destination; the destination row is a single system row with driver ``secure_storage`` that resolves to
the signed-in user's own storage.
"""

from __future__ import annotations

import json
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from backend.app.config import get_config_manager
from backend.app.db import OrgDrive, SecureStorageAssignment, StorageDestination, get_session_factory
from backend.app.storage.base import BaseStorageDriver, sanitize_segment, wants_receipt
from backend.app.storage.local import LocalStorageDriver

SECURE_DRIVER = "secure_storage"
SECURE_NAME = "حافظه امن سازمانی"
MARKER = ".kiosk-mav-orgdrive.json"
MARKER_SIG = ".kiosk-mav-orgdrive.sig"
MARKER_PURPOSE = "kiosk-mav-orgdrive-v1"
MARKER_SCHEMA = "kiosk-mav-orgdrive/1"
WRITABLE_FS = {"vfat", "msdos", "exfat", "ntfs", "ntfs3", "ext4"}
IN_USE: set[str] = set()  # device ids of org drives a transfer is writing to right now (eject is refused)
_FOLDER_RE = re.compile(r"^[A-Za-z0-9 ._\-؀-ۿ{}/]{1,200}$")


class SecureStorageError(ValueError):
    pass


def ensure_secure_destination(db: Session) -> StorageDestination:
    row = db.query(StorageDestination).filter(StorageDestination.driver == SECURE_DRIVER).first()
    if row is None:
        row = StorageDestination(name=SECURE_NAME, driver=SECURE_DRIVER, enabled=True, is_default=False,
                                 path_template="{date}/{project}_{transfer_id}", config_json="{}")
        db.add(row)
        db.flush()
    return row


def org_drive_receipt(db: Session) -> bool:
    """2.11: whether org drives also get the signed receipt (_SCAN_MANIFEST.json + .sig) in each transfer folder.
    A personal folder follows the setting of the server destination it lives on."""
    row = db.query(StorageDestination).filter(StorageDestination.driver == SECURE_DRIVER).first()
    try:
        return wants_receipt(json.loads(row.config_json or "{}")) if row else False
    except ValueError:
        return False


def assignment_for(db: Session, username: str, provider: str = "local") -> SecureStorageAssignment | None:
    """2.17: a person is (sign-in method, name); the local "ali" never gets the storage of the LDAP "ali"."""
    return db.query(SecureStorageAssignment).filter(SecureStorageAssignment.username == username.lower(),
                                                    SecureStorageAssignment.provider == (provider or "local")).first()


def render_folder(template: str, username: str) -> str:
    rendered = (template or "{username}").replace("{username}", sanitize_segment(username, "user"))
    parts = [sanitize_segment(p, "user") for p in rendered.replace("\\", "/").split("/") if p and p not in (".", "..")]
    return "/".join(parts[:4]) or sanitize_segment(username, "user")


def validate_folder(template: str) -> str:
    t = (template or "{username}").strip().strip("/")
    if not _FOLDER_RE.match(t) or ".." in t or re.search(r"\{(?!username\})[^}]*\}", t):
        raise SecureStorageError("نام پوشه فقط حروف، عدد، فاصله، - _ . / و {username} می‌تواند داشته باشد.")
    if len([p for p in t.split("/") if p]) > 4:
        raise SecureStorageError("پوشه شخصی حداکثر چهار سطح دارد.")
    return t


# ----------------------------------------------------------------------------------- the marker
def _marker_bytes(drive: OrgDrive) -> bytes:
    # the label is left out on purpose so the admin can rename a drive without rewriting its marker
    return json.dumps({"schema": MARKER_SCHEMA, "drive_id": drive.id, "serial": drive.serial, "token": drive.token},
                      sort_keys=True, ensure_ascii=False).encode("utf-8")


def write_marker(root: Path, drive: OrgDrive) -> None:
    from backend.app.signing import sign_bytes

    data = _marker_bytes(drive)
    (root / MARKER).write_bytes(data)
    (root / MARKER_SIG).write_text(json.dumps(sign_bytes(data, purpose=MARKER_PURPOSE)), encoding="utf-8")


def verify_marker(root: Path, drive: OrgDrive) -> None:
    from backend.app.signing import load_private_key, public_key_raw, verify_bytes

    try:
        data = (root / MARKER).read_bytes()
        sig = json.loads((root / MARKER_SIG).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SecureStorageError("این حافظه فایل شناسایی کیوسک را ندارد؛ احتمالاً حافظه سازمانی ثبت‌شده نیست.") from exc
    own = public_key_raw(load_private_key().public_key())
    ok, _msg = verify_bytes(data, sig, [own], purpose=MARKER_PURPOSE)
    if not ok or data != _marker_bytes(drive):
        raise SecureStorageError("فایل شناسایی روی این حافظه معتبر نیست یا مال حافظه دیگری است.")


# ------------------------------------------------------------------------------------ mounting
def _target(dev_id: str) -> Path:
    return Path(get_config_manager().config.paths.mount_root) / dev_id


def mount_writable(dev: Any) -> Path:
    """Mounts a (registered) org drive writable and returns its root. Mock drives (dev mode) are folders."""
    if dev.is_mock:
        return Path(dev.mountpoint)
    from backend.app.privileged import run_privileged
    from backend.app.usb.monitor import _validate_dev_name

    target = _target(_validate_dev_name(dev.id))
    res = run_privileged("usb.mount_rw", [dev.device_path, str(target)], timeout=180)
    if not res.ok:
        raise SecureStorageError((res.stderr or res.stdout).replace("kiosk-mav-mount: ", "").strip()[:300]
                                 or "حافظه سازمانی برای نوشتن باز نشد.")
    return target


def unmount(dev: Any) -> None:
    if dev.is_mock:
        return
    from backend.app.privileged import run_privileged

    try:
        run_privileged("usb.unmount", [dev.device_path, str(_target(dev.id))], timeout=120)
    except Exception:
        pass


def connected_device(serial: str) -> Any | None:
    from backend.app.usb.monitor import list_usb_devices

    for d in list_usb_devices():
        if d.serial == serial and d.status == "ready":
            return d
    return None


# --------------------------------------------------------------------------------------- drivers
class OrgDriveDriver(LocalStorageDriver):
    """Writes into ``Kiosk-MAV/`` on the user's registered org drive, with the same atomic staging and
    end-to-end SHA-256 read-back as every other destination."""

    def __init__(self, drive: OrgDrive, dev: Any):
        super().__init__(name=f"{SECURE_NAME} ({drive.label})", config={"base_path": ""})
        self.drive_id = drive.id
        self.drive = drive
        self.dev = dev
        self.display_name = f"{SECURE_NAME}: {drive.label}"
        self._root: Path | None = None

    def _open(self) -> Path:
        if self._root is None:
            root = mount_writable(self.dev)
            try:
                verify_marker(root, self.drive)
            except SecureStorageError:
                unmount(self.dev)
                raise
            self._root = root
            IN_USE.add(self.dev.id)
            self.config["base_path"] = str(root / "Kiosk-MAV")
        return self._root

    def test_connection(self) -> dict[str, Any]:
        try:
            self._open()
            res = super().test_connection()
        except Exception as exc:
            res = {"ok": False, "message": str(exc)}
        finally:
            self.close()
        return res

    def begin_session(self, transfer_id: str, final_rel_path: str) -> str:
        self._open()
        return super().begin_session(transfer_id, final_rel_path)

    def abort_session(self) -> None:
        self._open()
        super().abort_session()

    def close(self) -> None:
        if self._root is not None:
            unmount(self.dev)
            self._root = None
            IN_USE.discard(self.dev.id)


class PersonalFolderDriver(BaseStorageDriver):
    """A server destination where everything goes under the user's personal folder."""

    def __init__(self, base: BaseStorageDriver, prefix: str, display_name: str):
        super().__init__(name=base.name, config=base.config)
        self.base = base
        self.prefix = prefix
        self.display_name = display_name

    def test_connection(self) -> dict[str, Any]:
        return self.base.test_connection()

    def begin_session(self, transfer_id: str, final_rel_path: str) -> str:
        return self.base.begin_session(transfer_id, f"{self.prefix}/{final_rel_path.strip('/')}")

    def upload_file(self, local_path: Path, rel_file_path: str, expected_sha256: str = "", cancel_event=None) -> str:
        return self.base.upload_file(local_path, rel_file_path, expected_sha256, cancel_event)

    def commit_session(self, manifest_bytes: bytes | None, extra_files: dict[str, bytes] | None = None) -> str:
        return self.base.commit_session(manifest_bytes, extra_files)

    def free_bytes(self) -> int | None:
        return self.base.free_bytes()

    def abort_session(self) -> None:
        if not self.base.inflight_rel_path and self.inflight_rel_path:  # janitor clean-up of a stale transfer
            self.base.transfer_id, self.base.inflight_rel_path = self.transfer_id, self.inflight_rel_path
        self.base.abort_session()

    def close(self) -> None:
        self.base.close()


def build_secure_driver(username: str, provider: str = "local") -> BaseStorageDriver:
    from backend.app.storage.factory import build_driver_from_row

    db = get_session_factory()()
    try:
        a = assignment_for(db, username, provider)
        if a is None:
            raise SecureStorageError("برای شما حافظه امن سازمانی تعیین نشده است.")
        if a.kind == "folder":
            base_row = db.get(StorageDestination, a.destination_id or 0)
            if base_row is None or not base_row.enabled or base_row.driver == SECURE_DRIVER:
                raise SecureStorageError("سرور پوشه شخصی شما در دسترس نیست یا خاموش است.")
            prefix = render_folder(a.folder, username)
            return PersonalFolderDriver(build_driver_from_row(base_row), prefix,
                                        f"{SECURE_NAME}: {base_row.name}/{prefix}")
        drive = db.get(OrgDrive, a.org_drive_id or 0)
        if drive is None or drive.retired:
            raise SecureStorageError("حافظه سازمانی شما دیگر فعال نیست؛ به مدیر سیستم خبر دهید.")
        dev = connected_device(drive.serial)
        if dev is None:
            raise SecureStorageError(f"حافظه سازمانی «{drive.label}» وصل نیست؛ آن را به کیوسک وصل کنید.")
        drive.last_used_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(drive)
        db.expunge(drive)
        drv = OrgDriveDriver(drive, dev)
        drv.write_receipt = org_drive_receipt(db)  # 2.11: one setting for every org drive
        return drv
    finally:
        db.close()


# --------------------------------------------------------------------------------- what users see
def user_view(db: Session, username: str, provider: str = "local") -> dict[str, Any] | None:
    a = assignment_for(db, username, provider)
    if a is None:
        return None
    if a.kind == "folder":
        base = db.get(StorageDestination, a.destination_id or 0)
        ok = bool(base and base.enabled)
        return {"kind": "folder", "label": f"{base.name if base else '?'} / {render_folder(a.folder, username)}",
                "available": ok, "reason": "" if ok else "سرور پوشه شخصی شما در دسترس نیست."}
    drive = db.get(OrgDrive, a.org_drive_id or 0)
    if drive is None or drive.retired:
        return {"kind": "drive", "label": "?", "available": False, "reason": "حافظه سازمانی شما دیگر فعال نیست."}
    dev = connected_device(drive.serial)
    return {"kind": "drive", "label": drive.label, "available": dev is not None, "device_id": dev.id if dev else "",
            "reason": "" if dev else f"حافظه سازمانی «{drive.label}» را به کیوسک وصل کنید."}


def registered_serials(db: Session) -> dict[str, OrgDrive]:
    return {d.serial: d for d in db.query(OrgDrive).filter(OrgDrive.retired.is_(False)).all()}


def new_token() -> str:
    return secrets.token_hex(16)
