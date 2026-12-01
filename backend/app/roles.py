"""Role-Based Access & Transfer Quota Policy Helpers (Per-Role File Types & Size Limits)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

from backend.app.config import SecurityPolicyConfig, get_config_manager
from backend.app.db import RoleProfile, get_session_factory


@dataclass
class EffectiveRolePolicy:
    name: str
    display_name: str
    is_admin: bool
    max_file_size_mb: int  # 0 = unlimited
    max_session_size_mb: int  # 0 = unlimited
    max_files_per_session: int  # 0 = unlimited
    allowed_extensions: list[str]
    allowed_destination_ids: list[int]  # empty = all enabled destinations

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "display_name": self.display_name,
            "is_admin": self.is_admin,
            "max_file_size_mb": self.max_file_size_mb,
            "max_session_size_mb": self.max_session_size_mb,
            "max_files_per_session": self.max_files_per_session,
            "allowed_extensions": self.allowed_extensions,
            "allowed_destination_ids": self.allowed_destination_ids,
        }


def _narrow(role_exts: list[str], global_exts: list[str]) -> list[str]:
    global_set = [str(e).strip().lower().lstrip(".") for e in global_exts]
    if not role_exts:
        return global_set
    allowed = set(global_set)
    return [e for e in role_exts if e in allowed]


def role_exists(role_name: str, db: Session) -> bool:
    return db.query(RoleProfile).filter(RoleProfile.name == role_name).first() is not None


def get_effective_role_policy(
    role_name: str,
    global_policy: SecurityPolicyConfig | None = None,
    db: Session | None = None,
) -> EffectiveRolePolicy:
    gp = global_policy or get_config_manager().config.policy
    own = db is None
    session = db or get_session_factory()()
    try:
        row = session.query(RoleProfile).filter(RoleProfile.name == role_name).first()
        if not row:
            # I6: an unknown role (deleted, typo in an IdP mapping) gets NOTHING, not the global policy
            # and certainly not admin because of its name.
            return EffectiveRolePolicy(
                name=role_name,
                display_name=role_name,
                is_admin=False,
                max_file_size_mb=0,
                max_session_size_mb=0,
                max_files_per_session=0,
                allowed_extensions=[],
                allowed_destination_ids=[],
            )
        try:
            role_exts = [str(e).strip().lower().lstrip(".") for e in json.loads(row.allowed_extensions_json or "[]") if str(e).strip()]
        except Exception:
            role_exts = []
        try:
            dest_ids = [int(x) for x in json.loads(row.allowed_destination_ids_json or "[]")]
        except Exception:
            dest_ids = []

        return EffectiveRolePolicy(
            name=row.name,
            display_name=row.display_name or row.name,
            is_admin=bool(row.is_admin),
            max_file_size_mb=max(0, int(row.max_file_size_mb or 0)),
            max_session_size_mb=max(0, int(row.max_session_size_mb or 0)),
            max_files_per_session=max(0, int(row.max_files_per_session or 0)),
            # I6: a role can only NARROW the global whitelist (intersection), never widen it.
            allowed_extensions=_narrow(role_exts, gp.allowed_extensions),
            allowed_destination_ids=dest_ids,
        )
    finally:
        if own:
            session.close()


def apply_role_to_policy(
    role_name: str,
    global_policy: SecurityPolicyConfig | None = None,
    db: Session | None = None,
) -> tuple[SecurityPolicyConfig, EffectiveRolePolicy]:
    """Returns a copy of SecurityPolicyConfig narrowed by the user's RoleProfile."""
    gp = global_policy or get_config_manager().config.policy
    role_pol = get_effective_role_policy(role_name, global_policy=gp, db=db)
    effective = gp.model_copy(deep=True)
    effective.allowed_extensions = list(role_pol.allowed_extensions)
    return effective, role_pol


def check_file_size_quota(size_bytes: int, role_pol: EffectiveRolePolicy) -> tuple[bool, str]:
    if role_pol.max_file_size_mb > 0 and size_bytes > role_pol.max_file_size_mb * 1024 * 1024:
        actual_mb = size_bytes / (1024 * 1024)
        return (
            False,
            f"حجم فایل ({actual_mb:.1f} MB) از سقف مجاز نقش «{role_pol.display_name}» ({role_pol.max_file_size_mb} MB) بیشتر است",
        )
    return True, ""


def check_session_quotas(file_count: int, total_bytes: int, role_pol: EffectiveRolePolicy) -> list[str]:
    violations: list[str] = []
    if role_pol.max_files_per_session > 0 and file_count > role_pol.max_files_per_session:
        violations.append(
            f"تعداد فایل‌های انتخاب‌شده ({file_count}) از سقف مجاز نقش «{role_pol.display_name}» ({role_pol.max_files_per_session} فایل) بیشتر است."
        )
    if role_pol.max_session_size_mb > 0 and total_bytes > role_pol.max_session_size_mb * 1024 * 1024:
        actual_mb = total_bytes / (1024 * 1024)
        violations.append(
            f"حجم کل فایل‌های انتخاب‌شده ({actual_mb:.1f} MB) از سقف مجاز نقش «{role_pol.display_name}» ({role_pol.max_session_size_mb} MB) بیشتر است."
        )
    return violations
