"""Storage Destinations Management API Router."""

from __future__ import annotations

import json
import secrets
from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.app.audit import record_audit
from backend.app.auth.security import CurrentUser, get_current_user, require_admin
from backend.app.config import get_config_manager
from backend.app.db import StorageDestination, get_db
from backend.app.storage.base import RECEIPT_KEY, wants_receipt
from backend.app.storage.factory import SUPPORTED_DRIVERS, build_driver_from_row
from backend.app.storage.secure import SECURE_DRIVER, user_view

router = APIRouter(prefix="/api/destinations", tags=["destinations"])


class DestinationCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=128)
    driver: Literal["local", "smb", "sftp", "nfs"]
    enabled: bool = True
    is_default: bool = False
    path_template: str = "{date}/{username}/{project}_{transfer_id}"
    config: dict[str, Any] = Field(default_factory=dict)


class DestinationUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=128)
    enabled: bool | None = None
    is_default: bool | None = None
    path_template: str | None = None
    config: dict[str, Any] | None = None


def _extract_and_store_secrets(config: dict[str, Any], existing_cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    """Moves raw password out of DB config_json into mode-0600 secrets.json."""
    cm = get_config_manager()
    clean = {k: v for k, v in config.items() if k != "has_password"}
    raw_pw = clean.pop("password", None)
    if raw_pw == "" and (existing_cfg or {}).get("password_secret_ref"):  # 2.17: an empty one deletes it, none keeps it
        cm.delete_secret(str((existing_cfg or {})["password_secret_ref"]))
        clean.pop("password_secret_ref", None)
    elif raw_pw:
        ref = (existing_cfg or {}).get("password_secret_ref") or f"dest_pw_{secrets.token_hex(8)}"
        cm.set_secret(ref, str(raw_pw))
        clean["password_secret_ref"] = ref
    elif existing_cfg and existing_cfg.get("password_secret_ref") and "password_secret_ref" not in clean:
        clean["password_secret_ref"] = existing_cfg["password_secret_ref"]
    # 2.11: the receipt-in-folder choice is a plain on/off; a client that does not send it keeps what was set
    if RECEIPT_KEY in clean:
        clean[RECEIPT_KEY] = bool(clean[RECEIPT_KEY])
    else:
        clean[RECEIPT_KEY] = wants_receipt(existing_cfg)
    return clean


def _serialize_destination(row: StorageDestination, include_config: bool = False) -> dict[str, Any]:
    cfg = {}
    if include_config:
        try:
            cfg = json.loads(row.config_json or "{}")
        except Exception:
            cfg = {}
        cfg["has_password"] = bool(cfg.get("password_secret_ref"))
    return {
        "id": row.id,
        "name": row.name,
        "driver": row.driver,
        "enabled": row.enabled,
        "is_default": row.is_default,
        "path_template": row.path_template,
        "config": cfg if include_config else None,
        "write_manifest": wants_receipt(cfg) if include_config else None,
        "last_test_status": row.last_test_status,
        "last_test_message": row.last_test_message,
        "last_tested_at": row.last_tested_at,
    }


@router.get("/drivers")
def api_list_drivers(_admin: CurrentUser = Depends(require_admin)):
    return list(SUPPORTED_DRIVERS.values())


@router.get("")
def api_list_destinations(
    user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    from backend.app.roles import get_effective_role_policy

    is_admin = user.is_admin or user.role == "admin"
    q = db.query(StorageDestination)
    if not is_admin:
        q = q.filter(StorageDestination.enabled.is_(True))
    rows = q.order_by(StorageDestination.is_default.desc(), StorageDestination.id.asc()).all()
    secure_rows = [r for r in rows if r.driver == SECURE_DRIVER]
    rows = [r for r in rows if r.driver != SECURE_DRIVER]  # managed under Transfer › Secure org storage, not here
    if not is_admin:
        role_pol = get_effective_role_policy(user.role, db=db)
        if role_pol.allowed_destination_ids:
            allowed_set = set(role_pol.allowed_destination_ids)
            rows = [r for r in rows if r.id in allowed_set]
    out = [_serialize_destination(r, include_config=is_admin) for r in rows]
    # 2.2: the signed-in user's own secure org storage, only when the admin assigned one to them
    if secure_rows and (view := user_view(db, user.username, user.provider)) is not None:
        out.append({**_serialize_destination(secure_rows[0]), "is_default": False, "secure": view})
    return out


def _get_regular(db: Session, dest_id: int) -> StorageDestination:
    row = db.query(StorageDestination).filter(StorageDestination.id == dest_id).first()
    if not row or row.driver == SECURE_DRIVER:
        raise HTTPException(status_code=404, detail="Destination not found")
    return row


@router.post("")
def api_create_destination(
    payload: DestinationCreate,
    admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    if db.query(StorageDestination).filter(StorageDestination.name == payload.name.strip()).first():
        raise HTTPException(status_code=409, detail="Destination name already exists")
    if payload.is_default:
        db.query(StorageDestination).update({StorageDestination.is_default: False})
    clean_cfg = _extract_and_store_secrets(payload.config)
    row = StorageDestination(
        name=payload.name.strip(),
        driver=payload.driver,
        enabled=payload.enabled,
        is_default=payload.is_default,
        path_template=payload.path_template,
        config_json=json.dumps(clean_cfg, ensure_ascii=False),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    record_audit(
        action="admin.destination_added",
        actor=admin.username,
        resource_type="storage_destination",
        resource_id=str(row.id),
        details={"name": row.name, "driver": row.driver, "write_manifest": wants_receipt(clean_cfg)},
        db=db,
    )
    return _serialize_destination(row, include_config=True)


@router.put("/{dest_id}")
def api_update_destination(
    dest_id: int,
    payload: DestinationUpdate,
    admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    row = _get_regular(db, dest_id)
    from backend.app.central import shared

    old_cfg = json.loads(row.config_json or "{}")
    changed = [k for k in ("name", "enabled", "is_default", "path_template") if getattr(payload, k) is not None and getattr(payload, k) != getattr(row, k)]
    changed += [k for k, v in (payload.config or {}).items() if k != "has_password" and (v if k == "password" else v != old_cfg.get(k, False if k == RECEIPT_KEY else None))]
    shared.check_local("destinations", row.name, changed)
    if payload.is_default:
        db.query(StorageDestination).update({StorageDestination.is_default: False})
    if payload.name is not None:
        row.name = payload.name.strip()
    if payload.enabled is not None:
        row.enabled = payload.enabled
    if payload.is_default is not None:
        row.is_default = payload.is_default
    if payload.path_template is not None:
        row.path_template = payload.path_template
    existing_cfg = json.loads(row.config_json or "{}")
    receipt_before = wants_receipt(existing_cfg)
    if payload.config is not None:
        clean_cfg = _extract_and_store_secrets(payload.config, existing_cfg)
        row.config_json = json.dumps(clean_cfg, ensure_ascii=False)
    receipt_after = wants_receipt(json.loads(row.config_json or "{}"))
    db.commit()
    db.refresh(row)
    record_audit(
        action="admin.destination_updated",
        actor=admin.username,
        resource_type="storage_destination",
        resource_id=str(row.id),
        details={"name": row.name, "enabled": row.enabled, "write_manifest": receipt_after,
                 **({"write_manifest_was": receipt_before} if receipt_before != receipt_after else {})},
        db=db,
    )
    return _serialize_destination(row, include_config=True)


def _refuse_if_used(db: Session, row: StorageDestination) -> None:
    """2.17: nothing may be left pointing at a deleted destination (its number can be given to a new one)."""
    from backend.app.db import RoleProfile, SecureStorageAssignment, SoftwareRequest, TransferSession
    from backend.app.pipeline.engine import ACTIVE_STATUSES

    why = []
    if db.query(TransferSession.id).filter(TransferSession.destination_id == row.id,
                                           TransferSession.status.in_(list(ACTIVE_STATUSES))).first():
        why.append("یک انتقال به آن در جریان است")
    if n := db.query(SoftwareRequest).filter(SoftwareRequest.destination_id == row.id,
                                             SoftwareRequest.status.in_(("waiting", "approved"))).count():
        why.append(f"{n} نرم‌افزار منتظر تأیید به آن می‌رود (در «تأیید نرم‌افزار» تعیین تکلیف کنید)")
    people = [a.username for a in db.query(SecureStorageAssignment).filter(
        SecureStorageAssignment.destination_id == row.id).all()]
    if people:
        why.append("پوشه شخصی این افراد روی آن است: " + "، ".join(people[:5]))
    roles = []
    for r in db.query(RoleProfile).all():
        ids = json.loads(r.allowed_destination_ids_json or "[]")
        if row.id in ids:
            if ids == [row.id]:  # taking it out would leave an empty list, which means "every destination"
                why.append(f"تنها مقصد مجاز نقش «{r.display_name or r.name}» است")
            roles.append((r, [i for i in ids if i != row.id]))
    if why:
        raise HTTPException(status_code=409, detail="این مقصد هنوز لازم است: " + "؛ ".join(why) + ".")
    for r, left in roles:
        r.allowed_destination_ids_json = json.dumps(left)


@router.delete("/{dest_id}")
def api_delete_destination(
    dest_id: int,
    admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    row = _get_regular(db, dest_id)
    from backend.app.central import shared

    shared.check_local("destinations", row.name, None)
    _refuse_if_used(db, row)
    cfg = json.loads(row.config_json or "{}")
    if cfg.get("password_secret_ref"):
        get_config_manager().delete_secret(cfg["password_secret_ref"])
    name = row.name
    db.delete(row)
    db.commit()
    record_audit(
        action="admin.destination_deleted",
        actor=admin.username,
        severity="WARNING",
        resource_type="storage_destination",
        resource_id=str(dest_id),
        details={"name": name},
        db=db,
    )
    return {"ok": True}


@router.post("/{dest_id}/test")
def api_test_destination(
    dest_id: int,
    admin: CurrentUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    row = _get_regular(db, dest_id)
    driver = build_driver_from_row(row)
    result = driver.test_connection()
    row.last_test_status = "ok" if result.get("ok") else "error"
    row.last_test_message = str(result.get("message", ""))
    row.last_tested_at = datetime.now(timezone.utc)
    db.commit()
    record_audit(
        action="admin.destination_tested",
        actor=admin.username,
        resource_type="storage_destination",
        resource_id=str(dest_id),
        details=result,
        db=db,
    )
    return result
