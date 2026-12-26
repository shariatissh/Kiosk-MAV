"""Role-Based Access & Transfer Quota Policy Helpers (Per-Role File Types & Size Limits)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

from backend.app.config import DEFAULT_ROLE_EXTENSIONS, SecurityPolicyConfig, get_config_manager
from backend.app.db import RoleProfile, get_session_factory


class EffectiveTransferPolicy(SecurityPolicyConfig):
    """The global security policy plus the formats of ONE role. Only this runtime copy carries
    allowed_extensions: the global policy has no format list, so a check without a role allows nothing."""

    allowed_extensions: list[str] = []
    active_content_action: str = "block"
    archive_action: str = "extract"
    software_action: str = "block"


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
    active_content_action: str = "block"  # 2.2: block | allow | clean (2.17) (documents with macros, JavaScript, ...)
    archive_action: str = "extract"  # 2.2: extract (zip/7z/rar/tar open as folders) | block (archive is a file)
    software_action: str = "block"  # 2.7: block | approved (programs, scripts, disk images: approved SHA-256 only)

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
            "active_content_action": self.active_content_action,
            "archive_action": self.archive_action,
            "software_action": self.software_action,
        }


def normalize_extensions(raw: list[Any]) -> list[str]:
    return sorted({str(e).strip().lower().lstrip(".") for e in raw if str(e).strip().lstrip(".")})


def _verifiable(exts: list[str]) -> list[str]:
    """A role can only allow formats the validator knows how to verify (anything else is rejected anyway)."""
    from backend.app.scanners.formats import supported_extensions

    ok = supported_extensions()
    return [e for e in exts if e in ok]


def default_role_extensions() -> list[str]:
    return _verifiable(normalize_extensions(DEFAULT_ROLE_EXTENSIONS))


def legacy_base_extensions(legacy_global: list[str] | None) -> list[str]:
    """What the old global whitelist allowed: the config value, or the built-in default when never changed."""
    return _verifiable(normalize_extensions(legacy_global)) if legacy_global is not None else default_role_extensions()


def migrated_extensions(own_json: str | None, base: list[str]) -> list[str]:
    """2.1 data migration for one role (formats moved from the global whitelist into each role):
    a role that inherited the global list ("[]") gets that list; a role with its own list keeps the formats it
    could really use before, i.e. its list narrowed by the old global list."""
    try:
        own = normalize_extensions(json.loads(own_json or "[]"))
    except Exception:
        own = []
    if not own:
        return list(base)
    allowed = set(base)
    return [e for e in own if e in allowed]


def role_exists(role_name: str, db: Session) -> bool:
    return db.query(RoleProfile).filter(RoleProfile.name == role_name).first() is not None


def get_effective_role_policy(
    role_name: str,
    global_policy: SecurityPolicyConfig | None = None,  # kept for callers; formats no longer depend on it
    db: Session | None = None,
) -> EffectiveRolePolicy:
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

        software_on = (getattr(row, "software_action", "block") or "block") == "approved"
        exts = _verifiable(normalize_extensions(role_exts))
        if not software_on:  # 2.7: software formats count only while the role's approved-software switch is on
            from backend.app.scanners.software import SOFTWARE_EXTS

            exts = [e for e in exts if e not in SOFTWARE_EXTS]
        return EffectiveRolePolicy(
            name=row.name,
            display_name=row.display_name or row.name,
            is_admin=bool(row.is_admin),
            max_file_size_mb=max(0, int(row.max_file_size_mb or 0)),
            max_session_size_mb=max(0, int(row.max_session_size_mb or 0)),
            max_files_per_session=max(0, int(row.max_files_per_session or 0)),
            # 2.1: the role is the only source of allowed formats (no global whitelist); an empty list allows
            # nothing, and only formats the validator can verify count.
            allowed_extensions=exts,
            allowed_destination_ids=dest_ids,
            active_content_action=row.active_content_action if row.active_content_action in ("allow", "clean") else "block",
            archive_action="block" if (row.archive_action or "extract") == "block" else "extract",
            software_action="approved" if software_on else "block",
        )
    finally:
        if own:
            session.close()


def apply_role_to_policy(
    role_name: str,
    global_policy: SecurityPolicyConfig | None = None,
    db: Session | None = None,
) -> tuple[EffectiveTransferPolicy, EffectiveRolePolicy]:
    """The global security policy combined with the user's role (its formats and quotas)."""
    gp = global_policy or get_config_manager().config.policy
    role_pol = get_effective_role_policy(role_name, db=db)
    effective = EffectiveTransferPolicy(**gp.model_dump(), allowed_extensions=list(role_pol.allowed_extensions),
                                        active_content_action=role_pol.active_content_action,
                                        archive_action=role_pol.archive_action,
                                        software_action=role_pol.software_action)
    return effective, role_pol


def check_file_size_quota(size_bytes: int, role_pol: EffectiveRolePolicy) -> tuple[bool, str]:
    if role_pol.max_file_size_mb > 0 and size_bytes > role_pol.max_file_size_mb * 1024 * 1024:
        actual_mb = size_bytes / (1024 * 1024)
        return (
            False,
            f"حجم فایل ({actual_mb:.1f} MB) از حداکثر مجاز نقش «{role_pol.display_name}» ({role_pol.max_file_size_mb} MB) بیشتر است",
        )
    return True, ""


def check_session_quotas(file_count: int, total_bytes: int, role_pol: EffectiveRolePolicy) -> list[str]:
    violations: list[str] = []
    if role_pol.max_files_per_session > 0 and file_count > role_pol.max_files_per_session:
        violations.append(
            f"تعداد فایل‌های انتخاب‌شده ({file_count}) از حداکثر مجاز نقش «{role_pol.display_name}» ({role_pol.max_files_per_session} فایل) بیشتر است."
        )
    if role_pol.max_session_size_mb > 0 and total_bytes > role_pol.max_session_size_mb * 1024 * 1024:
        actual_mb = total_bytes / (1024 * 1024)
        violations.append(
            f"حجم کل فایل‌های انتخاب‌شده ({actual_mb:.1f} MB) از حداکثر مجاز نقش «{role_pol.display_name}» ({role_pol.max_session_size_mb} MB) بیشتر است."
        )
    return violations
