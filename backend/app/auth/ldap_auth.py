"""LDAP / LDAPS (Active Directory & FreeIPA) authentication provider."""

from __future__ import annotations

import ssl
from typing import Any

from backend.app.auth.security import CurrentUser
from backend.app.config import LdapConfig, get_config_manager

try:
    import ldap3
    from ldap3.utils.conv import escape_filter_chars

    HAS_LDAP3 = True
except Exception:
    ldap3 = None
    escape_filter_chars = lambda x: x  # noqa: E731
    HAS_LDAP3 = False


class LdapUnavailable(Exception):
    """2.17: the directory did not answer, or this kiosk may not ask it. Nothing is known about the password, so it
    must not count as a wrong one. ``code``: down | service_account | tls | config."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code


def insecure_reason(cfg: LdapConfig) -> str:
    """Why real sign-ins are refused with these settings although a connection would work ("" = they are fine).
    The connection test says the same, so it never passes for settings that cannot be used."""
    from backend.app.config import is_dev_mode

    if is_dev_mode():
        return ""
    if not (cfg.use_ssl or cfg.start_tls):
        return "رمز کاربران بدون رمزنگاری فرستاده می‌شد؛ LDAPS یا StartTLS را روشن کنید."
    if not cfg.verify_tls:
        return "گواهی سرور بررسی نمی‌شود، پس معلوم نیست رمز کاربران به کدام سرور می‌رود؛ «بررسی گواهی» را روشن کنید."
    return ""


def _build_server(cfg: LdapConfig):
    tls = None
    if cfg.use_ssl or cfg.start_tls:
        tls = ldap3.Tls(validate=ssl.CERT_REQUIRED if cfg.verify_tls else ssl.CERT_NONE)
    return ldap3.Server(
        cfg.server_url,
        use_ssl=cfg.use_ssl,
        tls=tls,
        connect_timeout=cfg.timeout_seconds,
        get_info=ldap3.NONE,
    )


def test_ldap_connection(cfg: LdapConfig | None = None, bind_password: str | None = None) -> dict[str, Any]:
    if not HAS_LDAP3:
        return {"ok": False, "message": "ldap3 library is not installed"}
    cm = get_config_manager()
    cfg = cfg or cm.config.auth.ldap
    if not cfg.server_url or not cfg.base_dn:
        return {"ok": False, "message": "LDAP server_url and base_dn are required"}
    pw = bind_password if bind_password is not None else cm.get_secret(cfg.bind_password_secret)
    try:
        server = _build_server(cfg)
        conn = ldap3.Connection(
            server,
            user=cfg.bind_dn or None,
            password=pw or None,
            auto_bind=False,
            receive_timeout=cfg.timeout_seconds,
        )
        conn.open()
        if cfg.start_tls and not cfg.use_ssl:
            conn.start_tls()
        if not conn.bind():
            return {"ok": False, "message": f"LDAP bind failed: {conn.result.get('description', 'unknown')}"}
        conn.search(
            search_base=cfg.base_dn,
            search_filter="(objectClass=*)",
            search_scope=ldap3.BASE,
            attributes=["dn"],
        )
        conn.unbind()
        why = insecure_reason(cfg)
        if why:
            return {"ok": False, "message": f"سرور جواب داد، ولی با این تنظیمات کسی نمی‌تواند وارد شود: {why}"}
        return {"ok": True, "message": "Successfully connected and bound to LDAP directory"}
    except Exception as exc:
        return {"ok": False, "message": f"LDAP error: {exc}"}


def _normalize_dn(dn: str) -> str:
    """Case-insensitive, whitespace-normalised DN comparison key (RFC 4514 semantics, pragmatic)."""
    parts = []
    for rdn in dn.split(","):
        if "=" in rdn:
            k, v = rdn.split("=", 1)
            parts.append(f"{k.strip().lower()}={' '.join(v.strip().lower().split())}")
    return ",".join(parts)


def map_groups_to_role(groups: list[str], cfg: LdapConfig) -> str:
    """I4: EXACT DN matching. v1 used a substring test, so 'CN=Kiosk-Admins-Requests,...' or any group
    whose DN merely contained the admin DN text granted admin."""
    normalized = {_normalize_dn(g) for g in groups if g}
    if cfg.admin_group_dn and _normalize_dn(cfg.admin_group_dn) in normalized:
        return "admin"
    mapped = [role for dn, role in cfg.group_role_map.items() if _normalize_dn(dn) in normalized]
    if "admin" in mapped:
        return "admin"
    if mapped:
        return sorted(mapped)[0]
    return cfg.default_role or "user"


def _nested_groups(server, cfg: LdapConfig, bind_pw: str, user_dn: str) -> list[str]:
    """Active Directory transitive membership via LDAP_MATCHING_RULE_IN_CHAIN (1.2.840.113556.1.4.1941)."""
    try:
        conn = ldap3.Connection(server, user=cfg.bind_dn or None, password=bind_pw or None,
                                auto_bind=False, receive_timeout=cfg.timeout_seconds)
        conn.open()
        if cfg.start_tls and not cfg.use_ssl:
            conn.start_tls()
        if not conn.bind():
            return []
        conn.search(
            search_base=cfg.base_dn,
            search_filter=f"(member:1.2.840.113556.1.4.1941:={escape_filter_chars(user_dn)})",
            search_scope=ldap3.SUBTREE,
            attributes=["distinguishedName"],
            size_limit=500,
        )
        found = [e.entry_dn for e in conn.entries]
        conn.unbind()
        return found
    except Exception:
        return []


def conn_result_is_outage(result: dict[str, Any]) -> bool:
    """busy (51), unavailable (52), other server trouble; a wrong password is invalidCredentials (49)."""
    return int((result or {}).get("result", 49) or 0) in (51, 52, 80)


def authenticate_ldap(username: str, password: str) -> CurrentUser | None:
    """None = the directory knows no such person or the password is wrong; ``LdapUnavailable`` = nobody can tell."""
    cm = get_config_manager()
    cfg = cm.config.auth.ldap
    if not cfg.enabled or not HAS_LDAP3 or not password or not password.strip():
        return None
    if why := insecure_reason(cfg):
        raise LdapUnavailable("tls", why)
    if not cfg.server_url or not cfg.base_dn:
        raise LdapUnavailable("config", "server_url / base_dn missing")

    bind_pw = cm.get_secret(cfg.bind_password_secret)
    safe_user = escape_filter_chars(username)
    search_filter = cfg.user_filter.replace("{username}", safe_user)

    try:
        server = _build_server(cfg)
        conn = ldap3.Connection(
            server,
            user=cfg.bind_dn or None,
            password=bind_pw or None,
            auto_bind=False,
            receive_timeout=cfg.timeout_seconds,
        )
        conn.open()
        if cfg.start_tls and not cfg.use_ssl:
            conn.start_tls()
        if not conn.bind():
            raise LdapUnavailable("service_account", f"service bind failed: {conn.result.get('description', 'unknown')}")

        attrs = [
            cfg.username_attribute,
            cfg.display_name_attribute,
            cfg.email_attribute,
            cfg.group_attribute,
        ]
        conn.search(
            search_base=cfg.base_dn,
            search_filter=search_filter,
            search_scope=ldap3.SUBTREE,
            attributes=[a for a in attrs if a],
            size_limit=2,
        )
        if len(conn.entries) != 1:
            conn.unbind()
            return None

        entry = conn.entries[0]
        user_dn = entry.entry_dn
        conn.unbind()

        # Verify user credentials via direct bind (simple bind with a non-empty password only;
        # an empty password would be an "unauthenticated bind" that many servers accept).
        user_conn = ldap3.Connection(
            server,
            user=user_dn,
            password=password,
            auto_bind=False,
            receive_timeout=cfg.timeout_seconds,
        )
        user_conn.open()
        if cfg.start_tls and not cfg.use_ssl:
            user_conn.start_tls()
        if not user_conn.bind():
            if conn_result_is_outage(user_conn.result):
                raise LdapUnavailable("down", f"user bind: {user_conn.result.get('description', 'unknown')}")
            return None
        user_conn.unbind()

        def _get_first(attr_name: str, default: str = "") -> str:
            if not attr_name or attr_name not in entry:
                return default
            val = entry[attr_name].value
            if isinstance(val, list):
                return str(val[0]) if val else default
            return str(val) if val is not None else default

        groups: list[str] = []
        if cfg.group_attribute and cfg.group_attribute in entry:
            raw_groups = entry[cfg.group_attribute].value
            if isinstance(raw_groups, list):
                groups = [str(g) for g in raw_groups]
            elif raw_groups:
                groups = [str(raw_groups)]
        if cfg.resolve_nested_groups:
            groups = list(dict.fromkeys(groups + _nested_groups(server, cfg, bind_pw, user_dn)))

        role = map_groups_to_role(groups, cfg)

        return CurrentUser(
            username=_get_first(cfg.username_attribute, username),
            display_name=_get_first(cfg.display_name_attribute, username),
            email=_get_first(cfg.email_attribute, ""),
            role=role,
            provider="ldap",
            is_admin=False,  # evaluated from the role profile at request time
        )
    except LdapUnavailable:
        raise
    except Exception as exc:
        raise LdapUnavailable("down", f"{exc.__class__.__name__}: {exc}"[:300]) from exc
