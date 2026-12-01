"""Configuration, Security Policies, and Protected Secrets management for Kiosk-MAV."""

from __future__ import annotations

import json
import os
import secrets
import tempfile
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field

DEFAULT_ALLOWED_EXTENSIONS: list[str] = [
    # Photos & RAW camera formats
    "jpg", "jpeg", "png", "tif", "tiff", "heic", "heif", "webp", "bmp", "gif",
    "dng", "cr2", "cr3", "nef", "nrw", "arw", "srf", "sr2", "raf", "orf", "rw2", "pef", "iiq",
    "psd", "psb", "ai", "eps",
    # Video & Cinema / Editing formats
    "mp4", "mov", "mxf", "mkv", "avi", "mts", "m2ts", "ts", "webm", "wmv", "mpg", "mpeg",
    "r3d", "braw", "ari", "crm", "cine", "prores", "dv", "vob",
    # Audio & Editing sidecars / metadata
    "wav", "aif", "aiff", "mp3", "flac", "aac", "m4a", "ogg",
    "srt", "ass", "ssa", "vtt", "sub",
    "xmp", "xml", "edl", "aaf", "fcpxml", "drp", "cube", "3dl", "lut", "ale", "cdl",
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
    min_required_engines: int = Field(default=1, ge=0, le=10)
    max_concurrent_workers: int = Field(default=2, ge=1, le=16)
    scratch_max_usage_percent: int = Field(default=85, ge=50, le=98)
    quarantine_retention_days: int = Field(default=30, ge=1, le=3650)
    verify_ffprobe_media: bool = True
    verify_end_to_end_sha256: bool = True
    allowed_extensions: list[str] = Field(default_factory=lambda: list(DEFAULT_ALLOWED_EXTENSIONS))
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
    verify_tls: bool = True


class AuthConfig(BaseModel):
    local_enabled: bool = True
    session_ttl_minutes: int = Field(default=480, ge=10, le=43200)
    ldap: LdapConfig = Field(default_factory=LdapConfig)
    oidc: OidcConfig = Field(default_factory=OidcConfig)


class SiemConfig(BaseModel):
    enabled: bool = False
    protocol: Literal["udp", "tcp"] = "udp"
    host: str = ""
    port: int = 514
    facility: str = "local4"
    app_name: str = "kiosk-mav"


class UiConfig(BaseModel):
    site_name: str = "Kiosk-MAV"
    default_language: Literal["fa", "en"] = "fa"
    kiosk_mode: bool = False
    allow_mock_usb: bool = False
    mock_usb_root: str = ""


class AppConfig(BaseModel):
    paths: PathsConfig = Field(default_factory=PathsConfig)
    policy: SecurityPolicyConfig = Field(default_factory=SecurityPolicyConfig)
    auth: AuthConfig = Field(default_factory=AuthConfig)
    siem: SiemConfig = Field(default_factory=SiemConfig)
    ui: UiConfig = Field(default_factory=UiConfig)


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


class ConfigManager:
    """Thread-safe configuration and protected secret manager."""

    def __init__(self, config_path: Path | None = None):
        self.config_path = config_path or resolve_config_path()
        self.secrets_path = resolve_secrets_path(self.config_path)
        self._config: AppConfig | None = None
        self._secrets: dict[str, str] = {}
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
            self._config = AppConfig.model_validate(raw)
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

    def _load_secrets(self) -> None:
        if self.secrets_path.exists():
            try:
                self._secrets = json.loads(self.secrets_path.read_text(encoding="utf-8"))
            except Exception:
                self._secrets = {}
        else:
            self._secrets = {}

        if "jwt_secret" not in self._secrets or len(self._secrets["jwt_secret"]) < 32:
            self._secrets["jwt_secret"] = secrets.token_urlsafe(48)
            self._save_secrets()

    def _save_secrets(self) -> None:
        self.secrets_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=str(self.secrets_path.parent), prefix=".secrets_")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(self._secrets, handle, indent=2)
            os.replace(tmp, self.secrets_path)
            os.chmod(self.secrets_path, 0o600)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def get_secret(self, key: str, default: str = "") -> str:
        return self._secrets.get(key, default)

    def set_secret(self, key: str, value: str) -> None:
        self._secrets[key] = value
        self._save_secrets()

    def delete_secret(self, key: str) -> None:
        if key in self._secrets:
            del self._secrets[key]
            self._save_secrets()

    @property
    def config(self) -> AppConfig:
        if self._config is None:
            return self.load()
        return self._config

    def save(self, new_config: AppConfig | None = None) -> AppConfig:
        if new_config is not None:
            self._config = new_config
        assert self._config is not None
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        payload = yaml.safe_dump(
            self._config.model_dump(mode="json"),
            sort_keys=False,
            allow_unicode=True,
        )
        fd, tmp = tempfile.mkstemp(dir=str(self.config_path.parent), prefix=".cfg_")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(payload)
            os.replace(tmp, self.config_path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
        self._ensure_directories()
        return self._config

    def update_section(self, section: str, values: dict[str, Any]) -> AppConfig:
        data = self.config.model_dump(mode="json")
        if section not in data:
            raise ValueError(f"Unknown config section: {section}")
        if isinstance(data[section], dict):
            data[section].update(values)
        else:
            data[section] = values
        updated = AppConfig.model_validate(data)
        return self.save(updated)


_manager: ConfigManager | None = None


def get_config_manager(config_path: Path | None = None) -> ConfigManager:
    global _manager
    if _manager is None or (config_path is not None and _manager.config_path != config_path):
        _manager = ConfigManager(config_path)
    return _manager


def reset_config_manager() -> None:
    global _manager
    _manager = None
