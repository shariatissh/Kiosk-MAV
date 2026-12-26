"""Database schema and session lifecycle for Kiosk-MAV."""

from __future__ import annotations

import json

from datetime import datetime, timezone
from collections.abc import Generator

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    create_engine,
    event,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship, sessionmaker

from backend.app.config import get_config_manager


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class RoleProfile(Base):
    __tablename__ = "role_profiles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    display_name: Mapped[str] = mapped_column(String(128), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False)
    max_file_size_mb: Mapped[int] = mapped_column(Integer, default=0)  # 0 = unlimited
    max_session_size_mb: Mapped[int] = mapped_column(Integer, default=0)  # 0 = unlimited
    max_files_per_session: Mapped[int] = mapped_column(Integer, default=0)  # 0 = unlimited
    # The role's allowed file formats: the ONLY format list the kiosk applies (2.1, no global whitelist).
    # An empty list allows nothing.
    allowed_extensions_json: Mapped[str] = mapped_column(Text, default="[]")
    # Empty JSON list "[]" means all enabled destinations allowed
    allowed_destination_ids_json: Mapped[str] = mapped_column(Text, default="[]")
    is_system: Mapped[bool] = mapped_column(Boolean, default=False)
    # 2.2: what happens to a genuine document with active content (macros, JavaScript, embedded objects):
    # "block" (default) or "allow" (released, and the findings are written to the log and the manifest).
    active_content_action: Mapped[str] = mapped_column(String(16), default="block", server_default="block")
    archive_action: Mapped[str] = mapped_column(String(16), default="extract", server_default="extract")
    # 2.7: block | approved (software formats count only for approved SHA-256s; scanners/software.py)
    software_action: Mapped[str] = mapped_column(String(16), default="block", server_default="block")
    # 2.15: how many different administrators must approve a held software file (1 or 2)
    software_approvals: Mapped[int] = mapped_column(Integer, default=1, server_default="1")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class OrgDrive(Base):
    """2.2: a company drive registered as a "secure org storage" destination (identified by serial and by a
    marker file the kiosk signed when it was registered)."""

    __tablename__ = "org_drives"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    label: Mapped[str] = mapped_column(String(128), nullable=False)
    serial: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    vendor: Mapped[str] = mapped_column(String(128), default="")
    model: Mapped[str] = mapped_column(String(128), default="")
    size_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    filesystem: Mapped[str] = mapped_column(String(32), default="")
    token: Mapped[str] = mapped_column(String(64), nullable=False)
    retired: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    registered_by: Mapped[str] = mapped_column(String(128), default="")
    registered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class SecureStorageAssignment(Base):
    """2.2: which secure org storage a user writes to: a registered org drive or a personal server folder."""

    __tablename__ = "secure_storage_assignments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    __table_args__ = (UniqueConstraint("provider", "username", name="uq_secure_storage_identity"),)
    provider: Mapped[str] = mapped_column(String(32), default="local", server_default="local")  # 2.17: local | ldap | oidc
    username: Mapped[str] = mapped_column(String(128), index=True, nullable=False)  # lower case
    kind: Mapped[str] = mapped_column(String(16), nullable=False)  # drive | folder
    org_drive_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    destination_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    folder: Mapped[str] = mapped_column(String(255), default="{username}")
    updated_by: Mapped[str] = mapped_column(String(128), default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class SupportRequest(Base):
    """2.2: a "request support" press on the kiosk; the admin sees it in the panel (and the SIEM gets an event)."""

    __tablename__ = "support_requests"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(128), default="")  # empty when sent from the sign-in screen
    display_name: Mapped[str] = mapped_column(String(255), default="")
    kiosk_name: Mapped[str] = mapped_column(String(128), default="")
    client_ip: Mapped[str] = mapped_column(String(64), default="")
    message: Mapped[str] = mapped_column(Text, default="")
    context_json: Mapped[str] = mapped_column(Text, default="{}")  # the screen the user was on
    status: Mapped[str] = mapped_column(String(16), default="open", index=True)  # open | handled | cancelled
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    handled_by: Mapped[str] = mapped_column(String(128), default="")
    handled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class CustomFormat(Base):
    """2.2: a format the admin defines (extension + byte signature, or plain text) for customer-specific files.
    It gets a signature check and the AV scan, not a deep structure check; roles must still allow it."""

    __tablename__ = "custom_formats"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ext: Mapped[str] = mapped_column(String(32), unique=True, index=True, nullable=False)
    label: Mapped[str] = mapped_column(String(128), default="")
    kind: Mapped[str] = mapped_column(String(16), default="signature")  # signature | text
    signatures_json: Mapped[str] = mapped_column(Text, default="[]")
    max_size_mb: Mapped[int] = mapped_column(Integer, default=0)
    created_by: Mapped[str] = mapped_column(String(128), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ApprovedSoftware(Base):
    """2.7: one exact file (by SHA-256) that may be transferred as software without waiting (2.15: for the roles in
    ``roles_json``). Before 2.15 users' requests were rows here too; they now live in ``software_requests``.

    status: pending (added in advance for a role that needs two administrators; a second, different admin confirms)
    -> approved. rejected / revoked end it. Only ``approved`` releases the file. ("requested" rows from before 2.15
    are closed by migration 0013.)"""

    __tablename__ = "approved_software"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    sha256: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    file_name: Mapped[str] = mapped_column(String(255), default="")
    size_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    note: Mapped[str] = mapped_column(String(500), default="")
    status: Mapped[str] = mapped_column(String(16), default="requested", index=True)
    requested_by: Mapped[str] = mapped_column(String(128), default="")
    request_count: Mapped[int] = mapped_column(Integer, default=0)
    scan_json: Mapped[str] = mapped_column(Text, default="[]")
    proposed_by: Mapped[str] = mapped_column(String(128), default="")
    proposed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    approved_by: Mapped[str] = mapped_column(String(128), default="")
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    closed_by: Mapped[str] = mapped_column(String(128), default="")
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # 2.15: the roles this exact file is allowed for without asking again ("[]" = every role with software on,
    # which is what every approval before 2.15 meant)
    roles_json: Mapped[str] = mapped_column(Text, default="[]", server_default="[]")


class TrustedPublisher(Base):
    """2.17: programs with a correct signature of this publisher go to the roles in ``roles_json`` without waiting
    (scanners/authenticode.py says what "this publisher" means). status: pending (a second administrator is needed)
    -> approved -> revoked."""

    __tablename__ = "trusted_publishers"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    publisher: Mapped[str] = mapped_column(String(255), nullable=False)
    pin_json: Mapped[str] = mapped_column(Text, nullable=False)
    roles_json: Mapped[str] = mapped_column(Text, default="[]", server_default="[]")  # [] = every role with software on
    status: Mapped[str] = mapped_column(String(16), default="pending", index=True)
    from_request: Mapped[str] = mapped_column(String(16), default="")
    proposed_by: Mapped[str] = mapped_column(String(128), default="")
    proposed_provider: Mapped[str] = mapped_column(String(32), default="local")
    approved_by: Mapped[str] = mapped_column(String(128), default="")
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    closed_by: Mapped[str] = mapped_column(String(128), default="")
    used_count: Mapped[int] = mapped_column(Integer, default=0)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class SoftwareRequest(Base):
    """2.15 "hold and release": a software file that every antivirus called clean but nobody approved yet.

    The transfer finishes without it; the file waits here, encrypted (same vault format as the quarantine), and is
    written to the transfer's destination by itself as soon as enough administrators approve it.

    status: waiting -> approved (being delivered, or delivery failed and can be retried) -> delivered;
    waiting -> rejected | expired (the encrypted copy is deleted)."""

    __tablename__ = "software_requests"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    code: Mapped[str] = mapped_column(String(16), unique=True, index=True, nullable=False)
    session_id: Mapped[str] = mapped_column(String(64), index=True, default="")
    sha256: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    file_name: Mapped[str] = mapped_column(String(255), default="")
    rel_path: Mapped[str] = mapped_column(Text, default="")
    size_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    username: Mapped[str] = mapped_column(String(128), index=True, default="")
    auth_provider: Mapped[str] = mapped_column(String(32), default="local")
    user_role: Mapped[str] = mapped_column(String(64), default="")
    destination_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    destination_name: Mapped[str] = mapped_column(String(128), default="")
    dest_rel_path: Mapped[str] = mapped_column(Text, default="")
    project_name: Mapped[str] = mapped_column(String(255), default="")
    reason: Mapped[str] = mapped_column(String(500), default="")
    scan_json: Mapped[str] = mapped_column(Text, default="[]")
    info_json: Mapped[str] = mapped_column(Text, default="{}")
    vault_path: Mapped[str] = mapped_column(Text, default="")
    wrapped_key: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(16), default="waiting", index=True)
    approvals_needed: Mapped[int] = mapped_column(Integer, default=1)
    approvals_json: Mapped[str] = mapped_column(Text, default="[]")
    scope: Mapped[str] = mapped_column(String(16), default="once")
    decided_by: Mapped[str] = mapped_column(String(128), default="")
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    note: Mapped[str] = mapped_column(String(500), default="")
    delivered_path: Mapped[str] = mapped_column(Text, default="")
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    display_name: Mapped[str] = mapped_column(String(255), default="")
    email: Mapped[str] = mapped_column(String(255), default="")
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="user")  # RoleProfile.name
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # v2 (I2): lockout, password rotation and optional TOTP second factor
    failed_logins: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    password_changed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    totp_secret_enc: Mapped[str] = mapped_column(Text, default="", server_default="")
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    totp_last_step: Mapped[int] = mapped_column(Integer, default=0, server_default="0")  # 2.17: a code works once
    recovery_codes_enc: Mapped[str] = mapped_column(Text, default="", server_default="")


class ExternalAccount(Base):
    """2.17: a person who signed in through LDAP or single sign-on. No password here; the second factor (LDAP) and
    who the other administrators are."""

    __tablename__ = "external_accounts"
    __table_args__ = (UniqueConstraint("provider", "username", name="uq_external_accounts_identity"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)  # ldap | oidc
    username: Mapped[str] = mapped_column(String(128), nullable=False)
    display_name: Mapped[str] = mapped_column(String(255), default="", server_default="")
    email: Mapped[str] = mapped_column(String(255), default="", server_default="")
    role: Mapped[str] = mapped_column(String(64), default="", server_default="")
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    totp_secret_enc: Mapped[str] = mapped_column(Text, default="", server_default="")
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    totp_last_step: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    recovery_codes_enc: Mapped[str] = mapped_column(Text, default="", server_default="")


class AuthSession(Base):
    """v2 (I1): server-side sessions. The browser only holds an opaque random token in an HttpOnly,
    Secure, SameSite=Strict cookie; logout, idle timeout and admin revocation take effect immediately."""

    __tablename__ = "auth_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    username: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    provider: Mapped[str] = mapped_column(String(32), default="local")
    display_name: Mapped[str] = mapped_column(String(255), default="")
    email: Mapped[str] = mapped_column(String(255), default="")
    role: Mapped[str] = mapped_column(String(64), default="user")
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False)
    csrf_token: Mapped[str] = mapped_column(String(64), default="")
    client_ip: Mapped[str] = mapped_column(String(64), default="")
    user_agent: Mapped[str] = mapped_column(String(255), default="")
    mfa_verified: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_reason: Mapped[str] = mapped_column(String(64), default="")


class LoginThrottle(Base):
    """v2 (I2): per-username and per-source-IP failure counters (covers LDAP users too)."""

    __tablename__ = "login_throttle"

    key: Mapped[str] = mapped_column(String(200), primary_key=True)
    failures: Mapped[int] = mapped_column(Integer, default=0)
    window_started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class OidcState(Base):
    """v2 (I3): OIDC state/nonce/PKCE verifier persisted (survives restarts, single use, short TTL)."""

    __tablename__ = "oidc_states"

    state: Mapped[str] = mapped_column(String(128), primary_key=True)
    nonce: Mapped[str] = mapped_column(String(128), nullable=False)
    code_verifier: Mapped[str] = mapped_column(String(256), nullable=False)
    redirect_uri: Mapped[str] = mapped_column(Text, default="")
    browser_hash: Mapped[str] = mapped_column(String(64), default="", server_default="")  # 2.17: cookie of the asker
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ScannerEngine(Base):
    __tablename__ = "scanner_engines"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    engine_type: Mapped[str] = mapped_column(String(64), nullable=False)
    # engine_type: kesl | clamav | yara | mdatp | eset | sophos | bitdefender | icap | rest | custom_cli
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    required: Mapped[bool] = mapped_column(Boolean, default=True)
    priority: Mapped[int] = mapped_column(Integer, default=10)
    max_file_size_mb: Mapped[int] = mapped_column(Integer, default=0)  # 0 = unlimited
    oversize_policy: Mapped[str] = mapped_column(String(32), default="skip_with_log")  # skip_with_log | block
    timeout_seconds: Mapped[int] = mapped_column(Integer, default=300)
    max_db_age_hours: Mapped[int] = mapped_column(Integer, default=72)
    config_json: Mapped[str] = mapped_column(Text, default="{}")
    # 2.2: signature update source (vendor | mirror | console | offline | central) and its state
    update_json: Mapped[str] = mapped_column(Text, default="{}", server_default="{}")
    last_health_status: Mapped[str] = mapped_column(String(32), default="unknown")  # healthy|degraded|error|unknown
    last_health_message: Mapped[str] = mapped_column(Text, default="")
    last_db_version: Mapped[str] = mapped_column(String(255), default="")
    last_db_updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_tested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class StorageDestination(Base):
    __tablename__ = "storage_destinations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    driver: Mapped[str] = mapped_column(String(32), nullable=False)  # local | smb | sftp | nfs
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False)
    path_template: Mapped[str] = mapped_column(
        String(255), default="{date}/{username}/{project}_{transfer_id}"
    )
    config_json: Mapped[str] = mapped_column(Text, default="{}")
    last_test_status: Mapped[str] = mapped_column(String(32), default="unknown")
    last_test_message: Mapped[str] = mapped_column(Text, default="")
    last_tested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class TransferSession(Base):
    __tablename__ = "transfer_sessions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    # 2.17: "check" = "only check, no transfer" (pipeline/check.py); every number about transfers leaves those out
    kind: Mapped[str] = mapped_column(String(16), default="transfer", server_default="transfer", index=True)
    username: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    auth_provider: Mapped[str] = mapped_column(String(32), default="local")
    project_name: Mapped[str] = mapped_column(String(255), nullable=False)
    destination_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("storage_destinations.id"), nullable=True)
    destination_name: Mapped[str] = mapped_column(String(128), default="")
    destination_path: Mapped[str] = mapped_column(Text, default="")
    usb_device: Mapped[str] = mapped_column(String(128), default="")
    usb_vendor: Mapped[str] = mapped_column(String(128), default="")
    usb_model: Mapped[str] = mapped_column(String(128), default="")
    usb_serial: Mapped[str] = mapped_column(String(255), default="")
    policy_mode: Mapped[str] = mapped_column(String(64), default="strict_abort_rollback")
    status: Mapped[str] = mapped_column(String(32), default="pending", index=True)
    # pending | running | completed | aborted_malware | aborted_spoof | aborted_user | failed
    status_message: Mapped[str] = mapped_column(Text, default="")
    total_files: Mapped[int] = mapped_column(Integer, default=0)
    processed_files: Mapped[int] = mapped_column(Integer, default=0)
    clean_files: Mapped[int] = mapped_column(Integer, default=0)
    skipped_junk_files: Mapped[int] = mapped_column(Integer, default=0)
    blocked_policy_files: Mapped[int] = mapped_column(Integer, default=0)
    infected_files: Mapped[int] = mapped_column(Integer, default=0)
    total_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    transferred_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    engines_snapshot_json: Mapped[str] = mapped_column(Text, default="[]")
    manifest_json: Mapped[str] = mapped_column(Text, default="")
    # v2: data needed to recover/requeue after a crash and to sign the manifest
    usb_device_id: Mapped[str] = mapped_column(String(64), default="", server_default="", index=True)
    user_role: Mapped[str] = mapped_column(String(64), default="user", server_default="user")
    selected_paths_json: Mapped[str] = mapped_column(Text, default="[]", server_default="[]")
    manifest_signature: Mapped[str] = mapped_column(Text, default="", server_default="")
    manifest_key_id: Mapped[str] = mapped_column(String(64), default="", server_default="")
    # 2.11: the exact detached signature document (_SCAN_MANIFEST.json.sig), so the receipt can be downloaded later
    # even when the destination does not keep it next to the files
    manifest_sig_json: Mapped[str] = mapped_column(Text, default="", server_default="")
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    files: Mapped[list[TransferFile]] = relationship("TransferFile", back_populates="session", cascade="all, delete-orphan")


class TransferFile(Base):
    __tablename__ = "transfer_files"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(String(64), ForeignKey("transfer_sessions.id"), index=True)
    relative_path: Mapped[str] = mapped_column(Text, nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    sha256: Mapped[str] = mapped_column(String(64), default="")
    detected_mime: Mapped[str] = mapped_column(String(128), default="")
    status: Mapped[str] = mapped_column(String(32), default="pending")
    # clean | skipped_junk | blocked_policy | spoofed | infected | error
    reason: Mapped[str] = mapped_column(Text, default="")
    scan_results_json: Mapped[str] = mapped_column(Text, default="[]")
    processed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    session: Mapped[TransferSession] = relationship("TransferSession", back_populates="files")


class QuarantineRecord(Base):
    __tablename__ = "quarantine_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(String(64), index=True)
    username: Mapped[str] = mapped_column(String(128), default="")
    usb_serial: Mapped[str] = mapped_column(String(255), default="")
    original_path: Mapped[str] = mapped_column(Text, nullable=False)
    quarantine_path: Mapped[str] = mapped_column(Text, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    size_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    threat_type: Mapped[str] = mapped_column(String(32), default="malware")  # malware | spoofed
    threat_name: Mapped[str] = mapped_column(String(255), default="")
    detected_by: Mapped[str] = mapped_column(String(128), default="")
    status: Mapped[str] = mapped_column(String(32), default="quarantined")  # quarantined | purged | released
    # 2.17: approvals and the result of giving the file back (quarantine_release.py)
    release_json: Mapped[str] = mapped_column(Text, default="{}", server_default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    # v2 (I15): evidence is stored AES-256-GCM encrypted with a per-file key wrapped by the vault key
    encrypted: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    wrapped_key: Mapped[str] = mapped_column(Text, default="", server_default="")
    purge_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    severity: Mapped[str] = mapped_column(String(16), default="INFO")  # INFO | WARNING | CRITICAL
    actor: Mapped[str] = mapped_column(String(128), default="system", index=True)
    action: Mapped[str] = mapped_column(String(128), index=True)
    resource_type: Mapped[str] = mapped_column(String(64), default="")
    resource_id: Mapped[str] = mapped_column(String(128), default="")
    source_ip: Mapped[str] = mapped_column(String(64), default="")
    details_json: Mapped[str] = mapped_column(Text, default="{}")
    # v2 (I14): tamper-evident hash chain: entry_hash = SHA256(prev_hash || canonical(entry))
    prev_hash: Mapped[str] = mapped_column(String(64), default="", server_default="")
    entry_hash: Mapped[str] = mapped_column(String(64), default="", server_default="", index=True)


class CentralGroup(Base):
    """2.5 (central console): a group of devices that share one signed settings profile and lockdown mode."""

    __tablename__ = "central_groups"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    description: Mapped[str] = mapped_column(String(512), default="")
    profile_json: Mapped[str] = mapped_column(Text, default="{}")  # {section: {key: value}} (central/profile.py)
    lockdown: Mapped[str] = mapped_column(String(16), default="off")  # off | normal | strict
    exception_users_json: Mapped[str] = mapped_column(Text, default="[]")
    auto_remediate: Mapped[bool] = mapped_column(Boolean, default=False)
    av_central_updates: Mapped[bool] = mapped_column(Boolean, default=False)
    # 2.17: roles, destinations, formats and antivirus choices (central/shared.py): in force, and taken from a device
    # but not yet confirmed by an administrator
    shared_json: Mapped[str] = mapped_column(Text, default="{}", server_default="{}")
    shared_draft_json: Mapped[str] = mapped_column(Text, default="{}", server_default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_by: Mapped[str] = mapped_column(String(128), default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class CentralDevice(Base):
    """2.5 (central console): an enrolled kiosk or MAV server."""

    __tablename__ = "central_devices"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    name: Mapped[str] = mapped_column(String(128), default="")
    role: Mapped[str] = mapped_column(String(16), default="kiosk")
    group_id: Mapped[int | None] = mapped_column(ForeignKey("central_groups.id", ondelete="SET NULL"), nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="active", index=True)  # active | revoked
    cert_fingerprint: Mapped[str] = mapped_column(String(64), default="", index=True)
    # the certificate before the last renewal stays valid until it expires (a lost renewal answer locks nobody out)
    prev_cert_fingerprint: Mapped[str] = mapped_column(String(64), default="")
    cert_not_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    enrolled_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    enrolled_by: Mapped[str] = mapped_column(String(128), default="")
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_ip: Mapped[str] = mapped_column(String(64), default="")
    facts_json: Mapped[str] = mapped_column(Text, default="{}")  # the latest check-in
    desired_serial: Mapped[int] = mapped_column(Integer, default=1)
    applied_serial: Mapped[int] = mapped_column(Integer, default=0)
    emergency_secret: Mapped[str] = mapped_column(Text, default="")  # encrypted with the vault key
    notes: Mapped[str] = mapped_column(String(512), default="")
    # 2.8.7: this device's own settings on top of its group profile (central/inherit.py)
    overrides_json: Mapped[str] = mapped_column(Text, default="{}")
    # 2.8.8: the last power event ({"how": "poweroff"|"reboot"|..., "at": ...}) until the device is back
    power_json: Mapped[str] = mapped_column(Text, default="{}")
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_by: Mapped[str] = mapped_column(String(128), default="")


class CentralConnectCode(Base):
    """2.5 (central console): a one-time connect code an admin made for one new device."""

    __tablename__ = "central_connect_codes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    code_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    name: Mapped[str] = mapped_column(String(128), default="")
    group_id: Mapped[int | None] = mapped_column(ForeignKey("central_groups.id", ondelete="SET NULL"), nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="open", index=True)  # open | used | cancelled
    created_by: Mapped[str] = mapped_column(String(128), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    used_by_device: Mapped[str] = mapped_column(String(64), default="")
    # 2.8.6: who closed it (cancel) and refused tries with this code after it stopped working (used, expired,
    # cancelled): a used code that is tried again was copied somewhere it should not be
    closed_by: Mapped[str] = mapped_column(String(128), default="")
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    late_tries: Mapped[int] = mapped_column(Integer, default=0)
    last_try_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_try_ip: Mapped[str] = mapped_column(String(64), default="")


class CentralAlert(Base):
    """2.5 (central console): a problem on a device (or the console). One open alert per device and kind."""

    __tablename__ = "central_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_pk: Mapped[int | None] = mapped_column(ForeignKey("central_devices.id", ondelete="CASCADE"),
                                                  nullable=True, index=True)
    kind: Mapped[str] = mapped_column(String(32), index=True)
    severity: Mapped[str] = mapped_column(String(16), default="warning")  # critical | warning | info
    detail_json: Mapped[str] = mapped_column(Text, default="{}")
    status: Mapped[str] = mapped_column(String(16), default="open", index=True)  # open | acknowledged | resolved
    opened_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    acknowledged_by: Mapped[str] = mapped_column(String(128), default="")
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class CentralNotification(Base):
    """2.17: a message about an alert (e-mail, SMS, webhook): waiting, sent or given up (central/notify.py)."""

    __tablename__ = "central_notifications"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    channel: Mapped[str] = mapped_column(String(16))
    kind: Mapped[str] = mapped_column(String(32), default="")
    severity: Mapped[str] = mapped_column(String(16), default="warning")
    event: Mapped[str] = mapped_column(String(16), default="opened")  # opened | resolved
    device: Mapped[str] = mapped_column(String(128), default="")
    subject: Mapped[str] = mapped_column(String(255), default="")
    body: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(16), default="queued", index=True)  # queued | sent | failed
    tries: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str] = mapped_column(String(500), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    next_try_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class CentralInventory(Base):
    """2.5.3: a device's software inventory (OS, kernel, packages, bundled libraries) and its vulnerability findings."""

    __tablename__ = "central_inventory"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_pk: Mapped[int] = mapped_column(ForeignKey("central_devices.id", ondelete="CASCADE"), unique=True, index=True)
    inv_hash: Mapped[str] = mapped_column(String(64), default="")
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    inventory_json: Mapped[str] = mapped_column(Text, default="{}")
    findings_json: Mapped[str] = mapped_column(Text, default="[]")
    summary_json: Mapped[str] = mapped_column(Text, default="{}")
    evaluated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    index_key: Mapped[str] = mapped_column(String(64), default="")


class CentralVulnFeed(Base):
    """2.5.3: an uploaded (or fetched) vulnerability database file in OSV format."""

    __tablename__ = "central_vuln_feeds"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(255), default="")
    path: Mapped[str] = mapped_column(String(1024), default="")
    sha256: Mapped[str] = mapped_column(String(64), default="", index=True)
    size: Mapped[int] = mapped_column(Integer, default=0)
    records: Mapped[int] = mapped_column(Integer, default=0)
    families_json: Mapped[str] = mapped_column(Text, default="{}")
    newest_modified: Mapped[str] = mapped_column(String(40), default="")
    source: Mapped[str] = mapped_column(String(16), default="upload")  # upload | online
    url: Mapped[str] = mapped_column(String(1024), default="")
    imported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    imported_by: Mapped[str] = mapped_column(String(128), default="")


class CentralCheckin(Base):
    """2.5 (central console): check-in history (status only; the full facts stay on the device row)."""

    __tablename__ = "central_checkins"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_pk: Mapped[int] = mapped_column(ForeignKey("central_devices.id", ondelete="CASCADE"), index=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    ready: Mapped[bool] = mapped_column(Boolean, default=True)
    status: Mapped[str] = mapped_column(String(16), default="ok")
    threats: Mapped[int] = mapped_column(Integer, default=0)
    transfers: Mapped[int] = mapped_column(Integer, default=0)


class CentralEvent(Base):
    """2.8.8: what happened to a device: start-up after a power cut, reboot, shutdown, lost contact, back online."""

    __tablename__ = "central_events"
    __table_args__ = (UniqueConstraint("device_pk", "uid", name="uq_central_events_device_uid"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_pk: Mapped[int] = mapped_column(ForeignKey("central_devices.id", ondelete="CASCADE"), index=True)
    uid: Mapped[str] = mapped_column(String(40), default="")
    kind: Mapped[str] = mapped_column(String(32), index=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    source: Mapped[str] = mapped_column(String(16), default="device")  # device | console
    detail_json: Mapped[str] = mapped_column(Text, default="{}")


class CentralTransfer(Base):
    """2.8.8: a finished transfer reported by a kiosk (central/reports.py)."""

    __tablename__ = "central_transfers"
    __table_args__ = (UniqueConstraint("device_pk", "uid", name="uq_central_transfers_device_uid"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_pk: Mapped[int] = mapped_column(ForeignKey("central_devices.id", ondelete="CASCADE"), index=True)
    uid: Mapped[str] = mapped_column(String(64), default="")
    status: Mapped[str] = mapped_column(String(32), default="", index=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    username: Mapped[str] = mapped_column(String(128), default="", index=True)
    project: Mapped[str] = mapped_column(String(255), default="")
    destination: Mapped[str] = mapped_column(String(128), default="")
    usb: Mapped[str] = mapped_column(String(128), default="")
    total_files: Mapped[int] = mapped_column(Integer, default=0)
    clean_files: Mapped[int] = mapped_column(Integer, default=0)
    infected_files: Mapped[int] = mapped_column(Integer, default=0)
    blocked_files: Mapped[int] = mapped_column(Integer, default=0)
    skipped_files: Mapped[int] = mapped_column(Integer, default=0)
    total_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    transferred_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    message: Mapped[str] = mapped_column(Text, default="")
    level: Mapped[str] = mapped_column(String(16), default="full")  # full | anonymous
    stopped_json: Mapped[str] = mapped_column(Text, default="[]")
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class CentralSupport(Base):
    """2.8.9: a support request made on a device ("Request support"), as the device last reported it."""

    __tablename__ = "central_support"
    __table_args__ = (UniqueConstraint("device_pk", "uid", name="uq_central_support_device_uid"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_pk: Mapped[int] = mapped_column(ForeignKey("central_devices.id", ondelete="CASCADE"), index=True)
    uid: Mapped[int] = mapped_column(Integer, default=0)  # the request's id on the device
    status: Mapped[str] = mapped_column(String(16), default="open", index=True)  # open | handled | cancelled
    username: Mapped[str] = mapped_column(String(128), default="")
    display_name: Mapped[str] = mapped_column(String(255), default="")
    address: Mapped[str] = mapped_column(String(64), default="")
    message: Mapped[str] = mapped_column(Text, default="")
    context_json: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    handled_by: Mapped[str] = mapped_column(String(128), default="")
    handled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class CentralCommand(Base):
    """2.8.9: something an administrator asked one device to do now (central/commands.py on the device)."""

    __tablename__ = "central_commands"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_pk: Mapped[int] = mapped_column(ForeignKey("central_devices.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(32), default="")
    args_json: Mapped[str] = mapped_column(Text, default="{}")
    # queued | sent | done | failed | expired
    status: Mapped[str] = mapped_column(String(16), default="queued", index=True)
    created_by: Mapped[str] = mapped_column(String(128), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    done_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    result_json: Mapped[str] = mapped_column(Text, default="{}")
    error: Mapped[str] = mapped_column(Text, default="")


class MavScan(Base):
    """2.5 (web MAV): one uploaded file and every engine's verdict. The file itself is not kept."""

    __tablename__ = "mav_scans"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    username: Mapped[str] = mapped_column(String(128), index=True, default="")
    filename: Mapped[str] = mapped_column(String(255), default="")
    size_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    sha256: Mapped[str] = mapped_column(String(64), index=True, default="")
    status: Mapped[str] = mapped_column(String(16), default="scanning", index=True)  # scanning | done | failed
    verdict: Mapped[str] = mapped_column(String(16), default="")  # clean | infected | error | uncovered
    reason: Mapped[str] = mapped_column(Text, default="")
    engines_json: Mapped[str] = mapped_column(Text, default="[]")
    source_ip: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0)


_engine = None
_SessionLocal = None


def init_db(database_url: str | None = None):
    global _engine, _SessionLocal
    url = database_url or get_config_manager().config.paths.database_url
    connect_args = {"check_same_thread": False, "timeout": 30} if url.startswith("sqlite") else {}
    _engine = create_engine(url, connect_args=connect_args, future=True, pool_pre_ping=True)

    if url.startswith("sqlite"):
        @event.listens_for(_engine, "connect")
        def _set_sqlite_pragma(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.execute("PRAGMA foreign_keys=ON;")
            # I9: concurrent workers + API wait for the write lock instead of failing with "database is locked"
            cursor.execute("PRAGMA busy_timeout=30000;")
            cursor.execute("PRAGMA synchronous=NORMAL;")
            cursor.close()

    _SessionLocal = sessionmaker(bind=_engine, autoflush=False, autocommit=False, expire_on_commit=False)
    # Q2: versioned schema migrations (adopts a v1.0.0 database as the baseline automatically)
    from backend.app.migrations.runner import upgrade_to_head

    upgrade_to_head(_engine)
    seed_default_roles()
    load_custom_formats()
    _drop_legacy_global_formats()
    return _engine


def _drop_legacy_global_formats() -> None:
    """After the role migration ran, rewrite config.yaml without the old policy.allowed_extensions key."""
    cm = get_config_manager()
    if cm.legacy_allowed_extensions is None:
        return
    try:
        cm.save()
        cm.legacy_allowed_extensions = None
    except OSError:
        pass  # read-only config (tests, dry runs): the key is ignored anyway


def get_engine():
    if _engine is None:
        init_db()
    return _engine


def seed_default_roles() -> None:
    if _SessionLocal is None:
        return
    from backend.app.roles import default_role_extensions

    default_formats = json.dumps(default_role_extensions())
    db = _SessionLocal()
    try:
        defaults = [
            {
                "name": "admin",
                "display_name": "مدیر سیستم (Admin)",
                "description": "دسترسی کامل به پنل مدیریت و انتقال بدون محدودیت حجم",
                "is_admin": True,
                "max_file_size_mb": 0,
                "max_session_size_mb": 0,
                "max_files_per_session": 0,
                "allowed_extensions_json": default_formats,
                "allowed_destination_ids_json": "[]",
                "is_system": True,
            },
            {
                "name": "user",
                "display_name": "اپراتور رسانه (Standard User)",
                "description": "انتقال امن فایل‌های رسانه",
                "is_admin": False,
                "max_file_size_mb": 0,
                "max_session_size_mb": 0,
                "max_files_per_session": 0,
                "allowed_extensions_json": default_formats,
                "allowed_destination_ids_json": "[]",
                "is_system": True,
            },
        ]
        for item in defaults:
            if not db.query(RoleProfile).filter(RoleProfile.name == item["name"]).first():
                db.add(RoleProfile(**item))
        db.commit()
    finally:
        db.close()


def load_custom_formats() -> None:
    """Pushes the admin-defined formats into the validator's format table."""
    if _SessionLocal is None:
        return
    from backend.app.scanners.formats import CustomFormat as CF
    from backend.app.scanners.formats import set_custom_formats

    db = _SessionLocal()
    try:
        items = []
        for r in db.query(CustomFormat).all():
            try:
                sigs = json.loads(r.signatures_json or "[]")
            except Exception:
                sigs = []
            items.append(CF(r.ext, r.label, r.kind, sigs, int(r.max_size_mb or 0)))
        set_custom_formats(items)
    finally:
        db.close()


def reset_db_engine() -> None:
    global _engine, _SessionLocal
    if _engine is not None:
        _engine.dispose()
    _engine = None
    _SessionLocal = None


def get_session_factory():
    global _SessionLocal
    if _SessionLocal is None:
        init_db()
    return _SessionLocal


def get_db() -> Generator[Session, None, None]:
    factory = get_session_factory()
    db = factory()
    try:
        yield db
    finally:
        db.close()
