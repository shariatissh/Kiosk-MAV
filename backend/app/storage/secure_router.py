"""Admin API for secure org storage (2.2): register company drives and give each user their own destination."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import or_
from sqlalchemy.orm import Session

from backend.app.audit import record_audit
from backend.app.auth.security import CurrentUser, require_admin
from backend.app.db import ExternalAccount, OrgDrive, SecureStorageAssignment, StorageDestination, User, get_db
from backend.app.storage import secure
from backend.app.storage.secure import SECURE_DRIVER, SecureStorageError

router = APIRouter(prefix="/api/admin", tags=["secure-storage"])


Provider = Literal["local", "ldap", "oidc"]


def _not(username: str, provider: str):
    """Everybody but this person."""
    return or_(SecureStorageAssignment.username != username, SecureStorageAssignment.provider != provider)


class RegisterDrive(BaseModel):
    device_id: str = Field(..., min_length=1, max_length=64)
    label: str = Field(..., min_length=1, max_length=64)


class RenameDrive(BaseModel):
    label: str = Field(..., min_length=1, max_length=64)


class SecureSettings(BaseModel):
    write_manifest: bool


class AssignStorage(BaseModel):
    kind: Literal["none", "drive", "folder"]
    org_drive_id: int | None = None
    destination_id: int | None = None
    folder: str = "{username}"


def _drive_view(d: OrgDrive, connected: dict[str, Any], owners: dict[int, str]) -> dict:
    dev = connected.get(d.serial)
    return {
        "id": d.id, "label": d.label, "serial": d.serial, "vendor": d.vendor, "model": d.model,
        "size_bytes": d.size_bytes, "filesystem": d.filesystem, "retired": d.retired,
        "registered_by": d.registered_by, "registered_at": d.registered_at, "last_used_at": d.last_used_at,
        "connected": dev is not None, "device_id": getattr(dev, "id", ""), "assigned_to": owners.get(d.id, ""),
    }


def _connected() -> dict[str, Any]:
    from backend.app.usb.monitor import list_usb_devices

    return {d.serial: d for d in list_usb_devices() if d.serial and d.status == "ready"}


@router.get("/secure-storage")
def api_secure_overview(_admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    connected = _connected()
    assignments = db.query(SecureStorageAssignment).order_by(SecureStorageAssignment.username.asc()).all()
    owners = {a.org_drive_id: a.username if a.provider == "local" else f"{a.username} ({a.provider})" for a in assignments if a.kind == "drive" and a.org_drive_id}
    drives = db.query(OrgDrive).order_by(OrgDrive.retired.asc(), OrgDrive.label.asc()).all()
    registered = {d.serial for d in drives if not d.retired}
    servers = db.query(StorageDestination).filter(StorageDestination.driver != SECURE_DRIVER).order_by(
        StorageDestination.name.asc()).all()
    names = {s.id: s.name for s in servers}
    drive_names = {d.id: d.label for d in drives}
    candidates = [{
        "device_id": d.id, "name": d.name, "vendor": d.vendor, "model": d.model, "serial": d.serial,
        "size_bytes": d.size_bytes, "filesystem": d.filesystem_label or d.filesystem,
        "writable": d.is_mock or (d.filesystem or "").lower() in secure.WRITABLE_FS,
    } for s, d in connected.items() if s not in registered and not s.startswith("NOSERIAL-")]
    return {
        "org_drive_receipt": secure.org_drive_receipt(db),
        "drives": [_drive_view(d, connected, owners) for d in drives],
        "candidates": candidates,
        "servers": [{"id": s.id, "name": s.name, "driver": s.driver, "enabled": s.enabled} for s in servers],
        "users": [{"username": u.username, "display_name": u.display_name, "role": u.role, "is_active": u.is_active,
                   "provider": "local"} for u in db.query(User).order_by(User.username.asc()).all()]
        + [{"username": x.username, "display_name": x.display_name, "role": x.role, "is_active": True,
            "provider": x.provider} for x in db.query(ExternalAccount).order_by(ExternalAccount.username.asc()).all()],
        "assignments": [{
            "username": a.username, "provider": a.provider, "kind": a.kind, "org_drive_id": a.org_drive_id, "destination_id": a.destination_id,
            "folder": a.folder,
            "label": (drive_names.get(a.org_drive_id or 0, "?") if a.kind == "drive"
                      else f"{names.get(a.destination_id or 0, '?')} / {secure.render_folder(a.folder, a.username)}"),
            "updated_by": a.updated_by, "updated_at": a.updated_at,
        } for a in assignments],
    }


@router.put("/secure-storage-settings")
def api_secure_settings(payload: SecureSettings, admin: CurrentUser = Depends(require_admin),
                        db: Session = Depends(get_db)):
    """2.11: whether org drives also get the signed receipt (_SCAN_MANIFEST.json + .sig) in each transfer folder.
    Personal folders follow the setting of the server destination they live on."""
    import json

    from backend.app.storage.base import RECEIPT_KEY

    row = secure.ensure_secure_destination(db)
    try:
        cfg = json.loads(row.config_json or "{}")
    except ValueError:
        cfg = {}
    before = bool(cfg.get(RECEIPT_KEY, False))
    cfg[RECEIPT_KEY] = payload.write_manifest
    row.config_json = json.dumps(cfg, ensure_ascii=False)
    db.commit()
    if before != payload.write_manifest:
        record_audit(action="admin.secure_storage_settings", actor=admin.username, resource_type="storage_destination",
                     resource_id=str(row.id), details={"write_manifest": payload.write_manifest,
                                                       "write_manifest_was": before})
    return {"org_drive_receipt": payload.write_manifest}


@router.post("/org-drives")
def api_register_drive(payload: RegisterDrive, admin: CurrentUser = Depends(require_admin),
                       db: Session = Depends(get_db)):
    from backend.app.usb.monitor import find_usb_device

    dev = find_usb_device(payload.device_id)
    if dev is None or dev.status != "ready":
        raise HTTPException(status_code=404, detail="این حافظه وصل یا آماده نیست؛ اگر قفل است، اول قفلش را باز کنید.")
    if not dev.serial or dev.serial.startswith("NOSERIAL-"):
        # 2.17: "NOSERIAL-sdb" is the kiosk's own stand-in for a drive without a serial number; the next such drive
        # would get the same name and count as this one
        raise HTTPException(status_code=400, detail="این حافظه شماره سریال ندارد و نمی‌تواند حافظه سازمانی باشد.")
    if not dev.is_mock and (dev.filesystem or "").lower() not in secure.WRITABLE_FS:
        raise HTTPException(status_code=400, detail=(
            f"فرمت «{dev.filesystem_label or dev.filesystem}» برای حافظه سازمانی پشتیبانی نمی‌شود. "
            "حافظه را با exFAT، FAT32، NTFS یا ext4 قالب‌بندی کنید."))
    from backend.app.pipeline.engine import ACTIVE_STATUSES
    from backend.app.db import TransferSession

    if db.query(TransferSession.id).filter(TransferSession.usb_device_id == dev.id,
                                           TransferSession.status.in_(list(ACTIVE_STATUSES))).first():
        raise HTTPException(status_code=409, detail="روی این حافظه انتقالی در حال اجراست؛ پس از پایان آن دوباره امتحان کنید.")
    label = payload.label.strip()
    drive = db.query(OrgDrive).filter(OrgDrive.serial == dev.serial).first()
    if drive is not None and not drive.retired:
        raise HTTPException(status_code=409, detail=f"این حافظه قبلاً با نام «{drive.label}» ثبت شده است.")
    reactivated = drive is not None
    if drive is None:
        drive = OrgDrive(serial=dev.serial)
        db.add(drive)
    drive.label, drive.vendor, drive.model = label, dev.vendor, dev.model
    drive.size_bytes, drive.filesystem = dev.size_bytes, dev.filesystem
    drive.token, drive.retired = secure.new_token(), False
    drive.registered_by, drive.registered_at = admin.username, datetime.now(timezone.utc)
    db.flush()
    secure.ensure_secure_destination(db)
    # the source-side read-only mount (if the drive was browsed) must go first; then write the signed marker
    from backend.app.usb.monitor import unmount_usb

    try:
        if dev.mountpoint and not dev.is_mock:
            unmount_usb(dev.id)
        root = secure.mount_writable(dev)
        try:
            secure.write_marker(root, drive)
            secure.verify_marker(root, drive)
        finally:
            secure.unmount(dev)
    except (SecureStorageError, OSError) as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=f"فایل شناسایی روی حافظه نوشته نشد:  {exc}") from exc
    db.commit()
    db.refresh(drive)
    record_audit(action="admin.org_drive_registered", actor=admin.username, resource_type="org_drive",
                 resource_id=str(drive.id), details={"label": drive.label, "serial": drive.serial,
                                                     "model": drive.model, "reactivated": reactivated}, db=db)
    return _drive_view(drive, _connected(), {})


@router.patch("/org-drives/{drive_id}")
def api_rename_drive(drive_id: int, payload: RenameDrive, admin: CurrentUser = Depends(require_admin),
                     db: Session = Depends(get_db)):
    drive = db.get(OrgDrive, drive_id)
    if drive is None:
        raise HTTPException(status_code=404, detail="حافظه سازمانی پیدا نشد.")
    old, drive.label = drive.label, payload.label.strip()
    db.commit()
    record_audit(action="admin.org_drive_renamed", actor=admin.username, resource_type="org_drive",
                 resource_id=str(drive.id), details={"from": old, "to": drive.label}, db=db)
    return {"ok": True}


@router.post("/org-drives/{drive_id}/retire")
def api_retire_drive(drive_id: int, admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    drive = db.get(OrgDrive, drive_id)
    if drive is None:
        raise HTTPException(status_code=404, detail="حافظه سازمانی پیدا نشد.")
    users = [a.username for a in db.query(SecureStorageAssignment).filter(
        SecureStorageAssignment.kind == "drive", SecureStorageAssignment.org_drive_id == drive.id).all()]
    db.query(SecureStorageAssignment).filter(SecureStorageAssignment.kind == "drive",
                                             SecureStorageAssignment.org_drive_id == drive.id).delete()
    drive.retired = True
    drive.token = secure.new_token()  # the marker on the drive no longer matches anything
    db.commit()
    record_audit(action="admin.org_drive_retired", actor=admin.username, severity="WARNING", resource_type="org_drive",
                 resource_id=str(drive.id), details={"label": drive.label, "serial": drive.serial,
                                                     "unassigned_users": users}, db=db)
    return {"ok": True, "unassigned_users": users}


@router.put("/secure-storage/{username}")
def api_assign_storage(username: str, payload: AssignStorage, provider: Provider = "local", admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    uname = username.strip().lower()
    if not uname or len(uname) > 128:
        raise HTTPException(status_code=400, detail="نام کاربری معتبر نیست.")
    row = secure.assignment_for(db, uname, provider)
    if payload.kind == "none":
        if row is not None:
            db.delete(row)
            db.commit()
            record_audit(action="admin.secure_storage_removed", actor=admin.username, severity="WARNING",
                         resource_type="user", resource_id=uname, details={"provider": provider}, db=db)
        return {"ok": True}
    details: dict[str, object] = {"kind": payload.kind, "provider": provider}
    folder = "{username}"
    if payload.kind == "drive":
        drive = db.get(OrgDrive, payload.org_drive_id or 0)
        if drive is None or drive.retired:
            raise HTTPException(status_code=400, detail="یک حافظه سازمانی ثبت‌شده انتخاب کنید.")
        other = db.query(SecureStorageAssignment).filter(SecureStorageAssignment.kind == "drive",
                                                         SecureStorageAssignment.org_drive_id == drive.id,
                                                         _not(uname, provider)).first()
        if other is not None:
            raise HTTPException(status_code=409, detail=f"حافظه «{drive.label}» قبلاً به کاربر «{other.username}» داده شده است.")
        details.update(drive=drive.label, serial=drive.serial)
    else:
        dest = db.get(StorageDestination, payload.destination_id or 0)
        if dest is None or dest.driver == SECURE_DRIVER:
            raise HTTPException(status_code=400, detail="سرور پوشه شخصی را انتخاب کنید.")
        try:
            folder = secure.validate_folder(payload.folder)
        except SecureStorageError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        details.update(server=dest.name, folder=folder)
        # 2.17: a personal folder is personal: two people (also "ali" and the LDAP "ali") never share one by accident
        mine = secure.render_folder(folder, uname).lower()
        for o in db.query(SecureStorageAssignment).filter(SecureStorageAssignment.kind == "folder",
                                                          SecureStorageAssignment.destination_id == dest.id,
                                                          _not(uname, provider)).all():
            if secure.render_folder(o.folder, o.username).lower() == mine:
                raise HTTPException(status_code=409, detail=(
                    f"پوشه «{mine}» روی این سرور مال «{o.username}» ({o.provider}) است؛ نام دیگری برای پوشه بنویسید."))
    secure.ensure_secure_destination(db)
    if row is None:
        row = SecureStorageAssignment(username=uname, provider=provider)
        db.add(row)
    row.kind = payload.kind
    row.org_drive_id = payload.org_drive_id if payload.kind == "drive" else None
    row.destination_id = payload.destination_id if payload.kind == "folder" else None
    row.folder = folder
    row.updated_by, row.updated_at = admin.username, datetime.now(timezone.utc)
    db.commit()
    record_audit(action="admin.secure_storage_assigned", actor=admin.username, resource_type="user",
                 resource_id=uname, details=details, db=db)
    return {"ok": True}


@router.post("/secure-storage/{username}/test")
def api_test_storage(username: str, provider: Provider = "local", admin: CurrentUser = Depends(require_admin)):
    try:
        driver = secure.build_secure_driver(username.strip().lower(), provider)
    except SecureStorageError as exc:
        return {"ok": False, "message": str(exc)}
    try:
        res = driver.test_connection()
    finally:
        driver.close()
    record_audit(action="admin.secure_storage_tested", actor=admin.username, resource_type="user",
                 resource_id=username.strip().lower(), details={"ok": bool(res.get("ok"))})
    return res
