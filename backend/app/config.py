"""Configuration, Security Policies, and Protected Secrets management for Kiosk-MAV."""

from __future__ import annotations

import json
import os
import secrets
import threading
import tempfile
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator

# 2.8.3: ports the central console's device port must never use: SSH, the web panel (80/443) and the
# service's own loopback port behind nginx (8440); 2.9.2: nginx's loopback ESET update address (8447)
RESERVED_AGENT_PORTS = frozenset({22, 80, 443, 8440, 8447})


def check_agent_port(port: int) -> int:
    """The device port of a central console: 1024-65535 and not one of RESERVED_AGENT_PORTS."""
    if not 1024 <= port <= 65535:
        raise ValueError("the device port must be between 1024 and 65535")
    if port in RESERVED_AGENT_PORTS:
        raise ValueError(f"port {port} is used by the console itself; choose another device port")
    return port

# Allowed file formats are a per-role setting only (RoleProfile.allowed_extensions_json). This list is the
# starting set for the built-in roles and for new roles; the kiosk never applies a global whitelist.
# A role may only hold formats the validator can verify (scanners.formats.supported_extensions()).
DEFAULT_ROLE_EXTENSIONS: list[str] = [
    # Photos & RAW camera formats
    "jpg", "jpeg", "png", "tif", "tiff", "heic", "heif", "webp", "bmp", "gif",
    "dng", "cr2", "cr3", "nef", "nrw", "arw", "srf", "sr2", "raf", "orf", "rw2", "pef", "iiq",
    "psd", "psb",
    # Video & Cinema / Editing formats
    "mp4", "mov", "mxf", "mkv", "avi", "mts", "m2ts", "ts", "webm", "wmv", "mpg", "mpeg",
    "r3d", "braw", "ari", "crm", "cine", "prores", "dv", "vob",
    # Audio & Editing sidecars / metadata
    "wav", "aif", "aiff", "mp3", "flac", "aac", "m4a", "ogg",
    "srt", "ass", "ssa", "vtt", "sub",
    "xmp", "xml", "edl", "fcpxml", "drp", "cube", "3dl", "lut", "ale", "cdl",
]

# The list shipped up to 2.1; a config that still has exactly this list gets the 2.2 list on load.
LEGACY_JUNK_PATTERNS_21: list[str] = [
    ".DS_Store", "Thumbs.db", "desktop.ini", "._*", "__MACOSX/*", "System Volume Information/*", "$RECYCLE.BIN/*",
    ".Trash-*/*", ".Spotlight-V100/*", ".fseventsd/*", ".TemporaryItems/*", "*.THM",
]

DEFAULT_JUNK_PATTERNS: list[str] = [
    ".DS_Store",
    "Thumbs.db",
    "desktop.ini",
    "._*",
    "__MACOSX/*",
    "System Volume Information/*",
    "$RECYCLE.BIN/*",
    ".Trash-*/*",
    ".Spotlight-V100/*",
    ".fseventsd/*",
    ".TemporaryItems/*",
    "*.THM",
    # 2.2: more of what macOS, Windows and cameras leave on a drive (never user content)
    ".Trashes/*",
    ".DocumentRevisions-V100/*",
    ".PKInstallSandboxManager/*",
    ".PKInstallSandboxManager-SystemSoftware/*",
    ".apdisk",
    ".VolumeIcon.icns",
    ".com.apple.timemachine.donotpresent",
    ".localized",
    "Icon\r",
    "$Recycle.Bin/*",
    "RECYCLER/*",
    "FOUND.000/*",
    "*.CTG",
    "SONYCARD.IND",
    "AVF_INFO/*",
]


class PathsConfig(BaseModel):
    data_dir: str = "/var/lib/kiosk-mav"
    scratch_dir: str = "/var/lib/kiosk-mav/scratch"
    quarantine_dir: str = "/var/lib/kiosk-mav/quarantine"
    staging_local_dir: str = "/var/lib/kiosk-mav/staging"
    mount_root: str = "/run/kiosk-mav/mounts"
    yara_rules_dir: str = "/etc/kiosk-mav/yara"
    database_url: str = ""


class SecurityPolicyConfig(BaseModel):
    # Strict Enterprise Best Practice: abort entire transfer & rollback staged files on malware/spoof
    malware_action: Literal["strict_abort_rollback", "per_file_quarantine"] = "strict_abort_rollback"
    spoof_action: Literal["strict_abort_rollback", "per_file_quarantine"] = "strict_abort_rollback"
    unsupported_action: Literal["block_preflight", "skip_and_log", "strict_abort_rollback"] = "block_preflight"
    fail_closed_on_av_error: bool = True
    fail_closed_on_stale_db: bool = True
    # C1: at least one healthy engine must exist, and every file needs at least N positive CLEAN verdicts.
    # An engine that skipped a file (oversize) or errored never counts toward coverage.
    min_required_engines: int = Field(default=1, ge=1, le=10)
    min_clean_verdicts_per_file: int = Field(default=1, ge=1, le=10)
    max_concurrent_workers: int = Field(default=2, ge=1, le=16)
    scratch_max_usage_percent: int = Field(default=85, ge=50, le=98)
    quarantine_retention_days: int = Field(default=30, ge=1, le=3650)
    # 2.17: room the encrypted quarantine may take, in GB; 0 = by itself (a quarter of the disk it is on). Over it the
    # oldest evidence goes first, before its retention date, and the event log says which.
    quarantine_max_gb: int = Field(default=0, ge=0, le=100000)
    # room for software waiting for an administrator (0 = by itself, a quarter of the disk). When it is full a new
    # program is not held but left out, with the reason; nothing that waits is ever deleted for space.
    software_hold_max_gb: int = Field(default=0, ge=0, le=100000)
    verify_ffprobe_media: bool = True
    # C2: when the deep validator cannot run (ffprobe missing / timed out) the file is rejected.
    require_deep_validation: bool = True
    # 2.17: videos and 7z/rar archives are only opened inside the sandbox (bubblewrap); without it nothing is
    # transferred. None = not decided yet: set when the service starts (sandbox.decide_default).
    require_sandbox: bool | None = None
    ffprobe_timeout_seconds: int = Field(default=120, ge=10, le=3600)
    # Reject files with bytes appended after the format's logical end (polyglot / appended payloads).
    reject_trailing_data: bool = True
    # Phase 4: opt-in Content Disarm & Reconstruction for still images (re-encode, strip metadata).
    cdr_images: bool = False
    # 2.17: people may have a drive checked without sending anything ("only check")
    allow_check_only: bool = True
    # I8: worker pool / housekeeping
    stale_session_minutes: int = Field(default=240, ge=10, le=10080)
    transfer_retention_days: int = Field(default=365, ge=7, le=36500)
    audit_retention_days: int = Field(default=730, ge=30, le=36500)
    verify_end_to_end_sha256: bool = True
    junk_patterns: list[str] = Field(default_factory=lambda: list(DEFAULT_JUNK_PATTERNS))


class LdapConfig(BaseModel):
    enabled: bool = False
    server_url: str = ""
    use_ssl: bool = True
    start_tls: bool = False
    verify_tls: bool = True
    base_dn: str = ""
    bind_dn: str = ""
    bind_password_secret: str = "ldap_bind_password"
    user_filter: str = "(&(objectClass=user)(|(sAMAccountName={username})(userPrincipalName={username})(uid={username})))"
    username_attribute: str = "sAMAccountName"
    display_name_attribute: str = "displayName"
    email_attribute: str = "mail"
    group_attribute: str = "memberOf"
    admin_group_dn: str = ""
    # I4: exact (case-insensitive) group DN -> role name. Nested AD groups are resolved via
    # LDAP_MATCHING_RULE_IN_CHAIN when resolve_nested_groups is True.
    group_role_map: dict[str, str] = Field(default_factory=dict)
    resolve_nested_groups: bool = True
    default_role: str = "user"
    timeout_seconds: int = 10


class OidcConfig(BaseModel):
    enabled: bool = False
    provider_name: str = "Corporate SSO"
    issuer_url: str = ""
    client_id: str = ""
    client_secret_ref: str = "oidc_client_secret"
    redirect_uri: str = ""
    scopes: str = "openid profile email groups"
    admin_groups: list[str] = Field(default_factory=lambda: ["kiosk-admins", "admins"])
    groups_claim: str = "groups"
    username_claim: str = "preferred_username"
    group_role_map: dict[str, str] = Field(default_factory=dict)
    default_role: str = "user"
    verify_tls: bool = True
    # 2.17: with "two-step sign-in required for administrators", is a sign-in through this server enough? True = the
    # server is trusted to ask for the second step itself (as before 2.17); False = its token must say it did
    # (``amr`` / ``acr``), otherwise the administrator pages stay closed for that session.
    trust_provider_mfa: bool = True


class AuthConfig(BaseModel):
    local_enabled: bool = True
    # C9/I1: short absolute lifetime + idle timeout for shared kiosk terminals.
    session_ttl_minutes: int = Field(default=60, ge=5, le=1440)
    idle_timeout_minutes: int = Field(default=10, ge=1, le=240)
    # I2: brute-force protection & password policy
    max_failed_logins: int = Field(default=5, ge=3, le=50)
    lockout_minutes: int = Field(default=15, ge=1, le=1440)
    password_min_length: int = Field(default=12, ge=8, le=128)
    require_totp_for_admins: bool = False
    # I18: admin endpoints reachable only from these client networks (CIDR); kiosk loopback is always allowed.
    admin_allowed_networks: list[str] = Field(default_factory=lambda: ["127.0.0.0/8", "::1/128"])
    # Operators use the physical kiosk only; set True to let non-admin users log in from the network.
    allow_remote_operator_login: bool = False
    # 2.3: break-glass. At the kiosk's own screen (loopback) a LOCAL admin account can always sign in, even when
    # "local accounts" is off (LDAP/SSO only) and the network is down. Never from the network.
    local_admin_breakglass: bool = True
    ldap: LdapConfig = Field(default_factory=LdapConfig)
    oidc: OidcConfig = Field(default_factory=OidcConfig)


class SiemConfig(BaseModel):
    enabled: bool = False
    protocol: Literal["udp", "tcp", "tls"] = "tls"
    host: str = ""
    port: int = 6514
    facility: str = "local4"
    app_name: str = "kiosk-mav"
    tls_ca_file: str = ""
    tls_verify: bool = True
    queue_size: int = Field(default=10000, ge=100, le=1000000)


class UiConfig(BaseModel):
    site_name: str = "Kiosk-MAV"
    default_language: Literal["fa", "en"] = "fa"
    kiosk_mode: bool = False
    # Honoured ONLY when the process runs with KIOSK_MAV_DEV_MODE=1 (tests / development).
    allow_mock_usb: bool = False
    mock_usb_root: str = ""
    mock_orgdrive_root: str = ""  # 2.2: a second simulated drive, used to try secure org storage in dev mode


class BrandingConfig(BaseModel):
    """2.2: the organisation's look on the public layer (sign-in and operator screens). Images live in
    <data_dir>/branding; the admin panel and logs always keep the real product name."""

    public_name: str = ""  # replaces the product name on the public layer ("" = ui.site_name)
    tagline: str = ""
    accent: str = ""  # #rrggbb; "" = the default blue. Red is refused.
    logo: str = ""
    logo_dark: str = ""
    background: str = ""
    version: int = 0  # cache-buster for the images and theme


class RemoteSupportConfig(BaseModel):
    """2.2: remote support. The master switch is root's flag file (kiosk-mav-ctl remote-support on), not config."""

    max_minutes: int = Field(default=60, ge=5, le=120)
    default_minutes: int = Field(default=15, ge=1, le=120)
    support_requests_per_hour: int = Field(default=6, ge=1, le=60)


class SystemConsoleConfig(BaseModel):
    """2.3: the local admin's System & network console. The admin terminal's master switch is root's flag file
    (kiosk-mav-ctl admin-shell on), never config, so a web admin account alone cannot turn it on."""

    # seconds a network change waits for "Keep" before it is undone automatically
    network_rollback_seconds: int = Field(default=90, ge=30, le=600)
    # changing IP / DNS from another computer (the kiosk's own screen is always allowed)
    allow_remote_network_changes: bool = False
    # restart / shut down from the admin panel (the kiosk screen and allowed admin networks)
    allow_power_actions: bool = True
    # extra hosts for the reachability check: "host:port", "https://host/..." (e.g. Kaspersky Security Center)
    extra_targets: list[str] = Field(default_factory=list)
    # admin terminal: closed after this much inactivity, and after this long in total
    shell_idle_minutes: int = Field(default=10, ge=1, le=60)
    shell_max_minutes: int = Field(default=60, ge=5, le=480)


class BackupConfig(BaseModel):
    """2.17: backups of settings, keys and database (backend/app/backups.py). The passphrase of the copies is a secret."""

    enabled: bool = True
    every: Literal["day", "week"] = "day"
    weekday: int = Field(default=5, ge=0, le=6)  # Monday = 0; Saturday
    hour: int = Field(default=2, ge=0, le=23)
    minute: int = Field(default=30, ge=0, le=59)
    keep: int = Field(default=7, ge=1, le=100)
    # a storage destination that also gets an encrypted copy; 0 = none
    destination_id: int = Field(default=0, ge=0)


class FleetConfig(BaseModel):
    """Keys this device trusts for signed antivirus packages, and the address of an own package server.

    2.17: the signed policy bundles and heartbeats of 2.0 are gone; the central console (2.5) does both. An old
    config.yaml keeps its package address: it used to be derived from the address of the policy."""

    trusted_public_keys: list[str] = Field(default_factory=list)
    # 2.2: signed AV update packages; "{engine}" = clamav | kesl | eset
    avpack_url: str = ""

    @model_validator(mode="before")
    @classmethod
    def _from_policy_url(cls, data: Any) -> Any:
        if isinstance(data, dict) and data.get("policy_url") and not data.get("avpack_url"):
            return {**data, "avpack_url": str(data["policy_url"]).rsplit("/", 1)[0] + "/avpacks/{engine}.kmavpack"}
        return data


class SetupConfig(BaseModel):
    """2.4: first-run setup in the browser. ``completed`` defaults to True so an upgraded installation (whose
    config.yaml has no ``setup`` section) never falls back into setup mode; only the base installer writes
    ``completed: false``. The one-time setup code itself is NOT kept here (see backend/app/setup.py)."""

    completed: bool = True
    first_admin: str = ""  # local admin created by the setup claim ("" = not claimed yet)
    started_at: str = ""
    completed_at: str = ""
    completed_by: str = ""


class DeploymentConfig(BaseModel):
    """2.5: what this installation is. Chosen once by the installer (``install.sh`` asks, or ``--role``); the
    web API never changes it. An upgraded installation without this section is a kiosk, as before.

    * ``kiosk``   – the USB import kiosk (all earlier versions);
    * ``central`` – the central management console: enrolls kiosks and MAV servers, signs their settings
      profiles, monitors them, raises alerts and hands out antivirus updates. It scans nothing itself;
    * ``mav``     – a web multi-antivirus scan service: users upload a file in the browser and see each
      engine's verdict (the base the 2.6 MAV service and API are built on).
    """

    role: Literal["kiosk", "central", "mav"] = "kiosk"
    role_set_at: str = ""


class CentralConfig(BaseModel):
    """2.5: settings of the central management console (role ``central``)."""

    # the address kiosks use to reach the console ("" = this server's main IP address); shown in the connect code
    public_address: str = Field(default="", max_length=253)
    # 2.8.3: the mutual-TLS device port is changeable (``sudo kiosk-mav-ctl central-port N`` or
    # ``install.sh --role central --agent-port N``); 8443 stays the default
    agent_port: int = Field(default=8443, ge=1, le=65535)

    @field_validator("agent_port")
    @classmethod
    def _agent_port_ok(cls, v: int) -> int:
        return check_agent_port(v)

    # how often enrolled devices check in; a device that misses ~3 check-ins is "offline"
    checkin_minutes: int = Field(default=5, ge=1, le=60)
    offline_after_minutes: int = Field(default=20, ge=3, le=1440)
    # antivirus database older than this on a device raises an alert (the device's own policy still decides
    # whether the engine is used)
    stale_db_hours: int = Field(default=48, ge=6, le=720)
    connect_code_hours: int = Field(default=24, ge=1, le=168)
    device_cert_days: int = Field(default=365, ge=30, le=825)
    # keep the per-device check-in history this long (alerts and audit records follow their own retention)
    history_days: int = Field(default=30, ge=1, le=365)
    # 2.8.8: what kiosks send about finished transfers (central/reports.py): "full" (user, project, file paths of
    # stopped files), "anonymous" (counts, sizes, destination, drive, threat names; no names or paths) or "off"
    transfer_reports: Literal["full", "anonymous", "off"] = "full"
    # device events (power, availability) and transfer reports are kept this long on the console
    report_days: int = Field(default=180, ge=7, le=3650)
    # 2.5.3: vulnerability assessment (central/vulnscan.py). Devices are re-checked against the vulnerability
    # database this often, and whenever their software or the database changes.
    vuln_check_hours: int = Field(default=24, ge=1, le=168)
    # the database older than this raises a console alert ("load a newer one")
    vuln_feed_max_age_days: int = Field(default=14, ge=1, le=365)
    # a device alert is raised for fixable findings of at least this severity
    vuln_alert_min_severity: Literal["medium", "high", "critical"] = "high"
    # offline first: the database is uploaded by an administrator. 2.8.4: when the console has internet access
    # (storage.googleapis.com is often unreachable where kiosks run) the OSV files below can be kept up to date:
    #   off    - nothing automatic; "Download now" still works
    #   notify - check every ``vuln_check_hours`` whether a newer file is published, raise an alert, download on a click
    #   auto   - check, download and load newer files by itself (in the background, with progress on the page)
    # Before 2.8.4 this was the boolean ``vuln_online_refresh`` (true = auto); old config files are migrated.
    vuln_update_mode: Literal["off", "notify", "auto"] = "off"

    @model_validator(mode="before")
    @classmethod
    def _migrate_online_refresh(cls, data: Any) -> Any:
        if isinstance(data, dict) and "vuln_online_refresh" in data:
            data = dict(data)
            old = data.pop("vuln_online_refresh")
            data.setdefault("vuln_update_mode", "auto" if old is True or str(old).lower() == "true" else "off")
        return data

    vuln_feed_urls: list[str] = Field(default_factory=lambda: [
        "https://storage.googleapis.com/osv-vulnerabilities/Ubuntu/all.zip",
        "https://storage.googleapis.com/osv-vulnerabilities/Debian/all.zip",
        "https://storage.googleapis.com/osv-vulnerabilities/PyPI/all.zip",
    ], max_length=10)
    # count fixes that need an Ubuntu Pro (ESM) subscription as available
    vuln_include_ubuntu_pro: bool = False


class NotifyConfig(BaseModel):
    """2.17: messages about the console's alerts (central/notify.py). Passwords and tokens: ``set_secret``."""

    language: Literal["fa", "en"] = "fa"
    min_severity: Literal["info", "warning", "critical"] = "critical"
    send_resolved: bool = True
    muted_kinds: list[str] = Field(default_factory=list, max_length=50)
    # own certificate authority of the mail server / gateway (PEM); "" = the system's
    ca_file: str = Field(default="", max_length=500)
    email_enabled: bool = False
    smtp_host: str = Field(default="", max_length=253)
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_security: Literal["starttls", "tls", "none"] = "starttls"
    smtp_user: str = Field(default="", max_length=255)
    email_from: str = Field(default="", max_length=255)
    email_to: list[str] = Field(default_factory=list, max_length=20)
    sms_enabled: bool = False
    sms_url: str = Field(default="", max_length=1000)  # with {to}, {text} and {token}
    sms_method: Literal["GET", "POST"] = "POST"
    sms_body: str = Field(default="", max_length=2000)
    sms_to: list[str] = Field(default_factory=list, max_length=20)
    webhook_enabled: bool = False
    webhook_url: str = Field(default="", max_length=1000)


class MavConfig(BaseModel):
    """2.5: the web multi-antivirus scan service (role ``mav``)."""

    max_upload_mb: int = Field(default=2048, ge=1, le=3072)
    history_days: int = Field(default=365, ge=1, le=3650)


class AgentConfig(BaseModel):
    """2.5: this kiosk / MAV server as a device managed by a central console (the "MAV Agent").

    Written only by the agent itself (connect with a connect code, disconnect after the console revoked the
    device or with an emergency code). Keys, certificate and pinned console keys live in <data_dir>/agent/."""

    enrolled: bool = False
    central_url: str = ""  # https://<console address>:<agent port>
    device_id: str = ""
    checkin_minutes: int = Field(default=5, ge=1, le=60)


class AppConfig(BaseModel):
    paths: PathsConfig = Field(default_factory=PathsConfig)
    policy: SecurityPolicyConfig = Field(default_factory=SecurityPolicyConfig)
    auth: AuthConfig = Field(default_factory=AuthConfig)
    siem: SiemConfig = Field(default_factory=SiemConfig)
    ui: UiConfig = Field(default_factory=UiConfig)
    fleet: FleetConfig = Field(default_factory=FleetConfig)
    remote_support: RemoteSupportConfig = Field(default_factory=RemoteSupportConfig)
    branding: BrandingConfig = Field(default_factory=BrandingConfig)
    system_console: SystemConsoleConfig = Field(default_factory=SystemConsoleConfig)
    setup: SetupConfig = Field(default_factory=SetupConfig)
    deployment: DeploymentConfig = Field(default_factory=DeploymentConfig)
    central: CentralConfig = Field(default_factory=CentralConfig)
    agent: AgentConfig = Field(default_factory=AgentConfig)
    mav: MavConfig = Field(default_factory=MavConfig)
    notify: NotifyConfig = Field(default_factory=NotifyConfig)
    backup: BackupConfig = Field(default_factory=BackupConfig)


def deployment_role() -> str:
    """kiosk | central | mav (2.5)."""
    return get_config_manager().config.deployment.role


def is_dev_mode() -> bool:
    """Development/test switches (mock USB, extra scanner bin dirs) are only honoured with this env var."""
    return os.environ.get("KIOSK_MAV_DEV_MODE", "").strip().lower() in ("1", "true", "yes")


def resolve_config_path() -> Path:
    env_path = os.environ.get("KIOSK_MAV_CONFIG")
    if env_path:
        return Path(env_path)
    system_path = Path("/etc/kiosk-mav/config.yaml")
    if system_path.exists() or os.geteuid() == 0:
        return system_path
    return Path.cwd() / "data" / "config.yaml"


def resolve_secrets_path(config_path: Path) -> Path:
    env_path = os.environ.get("KIOSK_MAV_SECRETS")
    if env_path:
        return Path(env_path)
    return config_path.parent / "secrets.json"


def write_file_safely(path: Path, text: str, default_mode: int = 0o600) -> None:
    """Replace ``path`` atomically and keep its owner and mode.

    The service user owns config.yaml/secrets.json but NOT their directory (/etc/kiosk-mav is root:kiosk-mav 0750),
    so it cannot create a temporary file next to them: then the file is rewritten in place instead (a failed
    write is still never half-visible because the new text is fully built first). A save run by root keeps the
    owner and mode of the file it replaces, so the service can still read it.
    """
    uid = gid = -1  # -1 = "leave as is" for os.chown
    try:
        st = path.stat()
        mode, uid, gid = st.st_mode & 0o777, st.st_uid, st.st_gid
    except OSError:
        mode = default_mode
    try:
        fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp_")
    except PermissionError:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        return
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        if uid != -1 and hasattr(os, "chown") and os.geteuid() == 0:
            os.chown(tmp, uid, gid)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


class ConfigManager:
    """Thread-safe configuration and protected secret manager.

    2.17.1: whoever changes the settings holds ``lock`` from reading them to writing them. Before, a profile applied by
    the console and an administrator's "Save" at the same moment each wrote their own copy, and one change was lost."""

    def __init__(self, config_path: Path | None = None):
        self.lock = threading.RLock()
        self.config_path = config_path or resolve_config_path()
        self.secrets_path = resolve_secrets_path(self.config_path)
        self._config: AppConfig | None = None
        self._secrets: dict[str, str] = {}
        # set by load() when config.yaml still has the pre-2.1 global policy.allowed_extensions list
        self.legacy_allowed_extensions: list[str] | None = None
        self.load()

    def _default_local_config(self) -> AppConfig:
        if os.geteuid() == 0 and str(self.config_path).startswith("/etc/"):
            return AppConfig()
        base = self.config_path.parent
        return AppConfig(
            paths=PathsConfig(
                data_dir=str(base),
                scratch_dir=str(base / "scratch"),
                quarantine_dir=str(base / "quarantine"),
                staging_local_dir=str(base / "staging"),
                mount_root=str(base / "mounts"),
                yara_rules_dir=str(base / "yara"),
                database_url=f"sqlite:///{base / 'kiosk_mav.db'}",
            )
        )

    def load(self) -> AppConfig:
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        if self.config_path.exists():
            raw = yaml.safe_load(self.config_path.read_text(encoding="utf-8")) or {}
            # 2.1: the global policy.allowed_extensions whitelist is gone (formats are set per role). An older
            # config still carrying it is read once so the role migration can keep the formats each role had.
            policy_raw = raw.get("policy") if isinstance(raw, dict) else None
            if isinstance(policy_raw, dict) and "allowed_extensions" in policy_raw:
                legacy = policy_raw.pop("allowed_extensions")
                self.legacy_allowed_extensions = [str(e) for e in legacy] if isinstance(legacy, list) else []
            self._config = AppConfig.model_validate(raw)
            if self._config.policy.junk_patterns == LEGACY_JUNK_PATTERNS_21:
                self._config.policy.junk_patterns = list(DEFAULT_JUNK_PATTERNS)
        else:
            self._config = self._default_local_config()
            self.save()

        if not self._config.paths.database_url:
            db_file = Path(self._config.paths.data_dir) / "kiosk_mav.db"
            self._config.paths.database_url = f"sqlite:///{db_file}"

        self._ensure_directories()
        self._load_secrets()
        return self._config

    def _ensure_directories(self) -> None:
        assert self._config is not None
        for d in (
            self._config.paths.data_dir,
            self._config.paths.scratch_dir,
            self._config.paths.quarantine_dir,
            self._config.paths.staging_local_dir,
            self._config.paths.mount_root,
            self._config.paths.yara_rules_dir,
        ):
            try:
                Path(d).mkdir(parents=True, exist_ok=True)
            except PermissionError:
                pass

    # ---- I17: secrets at rest are Fernet-encrypted with a key delivered by systemd LoadCredential ----
    @staticmethod
    def _secrets_key_path() -> Path | None:
        explicit = os.environ.get("KIOSK_MAV_SECRETS_KEY_FILE")
        if explicit:
            return Path(explicit)
        cred_dir = os.environ.get("CREDENTIALS_DIRECTORY")
        if cred_dir and (Path(cred_dir) / "secrets_key").exists():
            return Path(cred_dir) / "secrets_key"
        return None

    def _fernet(self):
        key_path = self._secrets_key_path()
        if key_path is None or not key_path.exists():
            return None
        from cryptography.fernet import Fernet

        return Fernet(key_path.read_bytes().strip())

    def _load_secrets(self) -> None:
        self._secrets = {}
        if self.secrets_path.exists():
            raw = self.secrets_path.read_text(encoding="utf-8")
            try:
                doc = json.loads(raw)
            except Exception as exc:
                raise RuntimeError(f"Secrets file {self.secrets_path} is corrupt: {exc}") from exc
            if isinstance(doc, dict) and doc.get("_format") == "fernet-v1":
                fernet = self._fernet()
                if fernet is None:
                    raise RuntimeError(
                        "Secrets file is encrypted but no key is available "
                        "(expected systemd credential 'secrets_key' or KIOSK_MAV_SECRETS_KEY_FILE)"
                    )
                self._secrets = json.loads(fernet.decrypt(doc["data"].encode("ascii")).decode("utf-8"))
            elif isinstance(doc, dict):
                self._secrets = {k: v for k, v in doc.items() if not k.startswith("_")}
                if self._fernet() is not None:
                    # Transparent upgrade of a legacy plaintext v1 secrets file.
                    self._save_secrets()

        if "jwt_secret" not in self._secrets or len(self._secrets["jwt_secret"]) < 32:
            self._secrets["jwt_secret"] = secrets.token_urlsafe(48)
            self._save_secrets()

    def _derived_field_fernet(self):
        import base64

        from cryptography.fernet import Fernet
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF

        material = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"kiosk-mav-v2", info=b"field-encryption").derive(
            self._secrets["jwt_secret"].encode("utf-8")
        )
        return Fernet(base64.urlsafe_b64encode(material))

    def _value_fernet(self):
        """Field-level encryption (TOTP seeds, quarantine key wrapping).

        Encrypts with the vault key (systemd credential) when present; decryption also accepts the
        derived fallback key, so values written before the credential was provisioned stay readable.
        """
        from cryptography.fernet import MultiFernet

        keys = [f for f in (self._fernet(), self._derived_field_fernet()) if f is not None]
        return MultiFernet(keys)

    def encrypt_value(self, plaintext: bytes) -> str:
        return self._value_fernet().encrypt(plaintext).decode("ascii")

    def decrypt_value(self, token: str) -> bytes:
        return self._value_fernet().decrypt(token.encode("ascii"))

    @property
    def secrets_encrypted(self) -> bool:
        return self._fernet() is not None

    def _save_secrets(self) -> None:
        self.secrets_path.parent.mkdir(parents=True, exist_ok=True)
        fernet = self._fernet()
        if fernet is not None:
            token = fernet.encrypt(json.dumps(self._secrets).encode("utf-8")).decode("ascii")
            payload: dict[str, Any] = {"_format": "fernet-v1", "data": token}
        else:
            payload = dict(self._secrets)
        write_file_safely(self.secrets_path, json.dumps(payload, indent=2), default_mode=0o600)

    def get_secret(self, key: str, default: str = "") -> str:
        return self._secrets.get(key, default)

    def set_secret(self, key: str, value: str) -> None:
        with self.lock:
            self._secrets[key] = value
            self._save_secrets()

    def delete_secret(self, key: str) -> None:
        with self.lock:
            if key in self._secrets:
                del self._secrets[key]
                self._save_secrets()

    @property
    def config(self) -> AppConfig:
        if self._config is None:
            return self.load()
        return self._config

    def save(self, new_config: AppConfig | None = None) -> AppConfig:
        with self.lock:
            config = new_config if new_config is not None else self._config
            assert config is not None
            self.config_path.parent.mkdir(parents=True, exist_ok=True)
            payload = yaml.safe_dump(
                config.model_dump(mode="json"),
                sort_keys=False,
                allow_unicode=True,
            )
            write_file_safely(self.config_path, payload, default_mode=0o640)
            self._config = config  # after the file: a full disk must not leave settings that a restart forgets
            self._ensure_directories()
            return config

    def update_section(self, section: str, values: dict[str, Any]) -> AppConfig:
        data = self.config.model_dump(mode="json")
        if section not in data:
            raise ValueError(f"Unknown config section: {section}")
        enforce_production_lock(section, data.get(section) or {}, values)
        if section not in ("agent", "central", "deployment", "setup", "paths"):
            # 2.5: under lockdown, settings a central console manages cannot be changed on the device
            from backend.app.central.agent import check_local_change

            check_local_change(section, data.get(section) or {}, values)
        with self.lock:
            data = self.config.model_dump(mode="json")  # again: another change may have been saved since
            if isinstance(data[section], dict):
                data[section].update(values)
            else:
                data[section] = values
            return self.save(AppConfig.model_validate(data))


def normalize_networks(text: str | list[str]) -> list[str]:
    """Parse "10.0.0.0/24, 192.168.1.5" into CIDR strings (a bare address becomes /32 or /128). Raises ValueError."""
    import ipaddress

    items = text.replace(";", ",").replace(" ", ",").split(",") if isinstance(text, str) else list(text)
    out: list[str] = []
    for raw in items:
        item = raw.strip()
        if not item:
            continue
        net = str(ipaddress.ip_network(item, strict=False))  # ValueError on garbage
        if net not in out:
            out.append(net)
    return out


# I7: settings that silently weaken the security guarantees cannot be changed from the web UI/API.
# They can only be changed on the box (edit config.yaml as root) or with KIOSK_MAV_ALLOW_UNSAFE_POLICY=1.
PRODUCTION_LOCKED_SETTINGS: dict[str, dict[str, Any]] = {
    "policy": {
        "fail_closed_on_av_error": True,
        "fail_closed_on_stale_db": True,
        "verify_end_to_end_sha256": True,
        "verify_ffprobe_media": True,
        "require_deep_validation": True,
        "reject_trailing_data": True,
        "require_sandbox": True,
    },
    "ui": {"allow_mock_usb": False},
    "ldap": {"verify_tls": True},
    "oidc": {"verify_tls": True},
}


def enforce_production_lock(section: str, current: dict[str, Any], values: dict[str, Any]) -> None:
    if is_dev_mode() or os.environ.get("KIOSK_MAV_ALLOW_UNSAFE_POLICY") == "1":
        return
    locked = PRODUCTION_LOCKED_SETTINGS.get(section, {})
    for key, safe_value in locked.items():
        if key in values and values[key] != safe_value and current.get(key, safe_value) == safe_value:
            raise ValueError(
                f"Setting '{section}.{key}' is production-locked and cannot be weakened via the API "
                "(edit /etc/kiosk-mav/config.yaml on the appliance as root)."
            )
    if section == "auth":
        for sub in ("ldap", "oidc"):
            if isinstance(values.get(sub), dict):
                enforce_production_lock(sub, current.get(sub) or {}, values[sub])


_manager: ConfigManager | None = None
_manager_lock = threading.RLock()


def get_config_manager(config_path: Path | None = None) -> ConfigManager:
    global _manager
    manager = _manager
    if manager is None or (config_path is not None and manager.config_path != config_path):
        with _manager_lock:  # one manager per file, also when two threads ask for the first one
            manager = _manager
            if manager is None or (config_path is not None and manager.config_path != config_path):
                manager = _manager = ConfigManager(config_path)
    return manager


def reset_config_manager() -> None:
    global _manager
    _manager = None
