"""OAuth2 / OIDC Authentication Provider (Authorization Code + PKCE)."""

from __future__ import annotations

import base64
import hashlib
import secrets
import time
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt

from backend.app.auth.security import CurrentUser
from backend.app.config import OidcConfig, get_config_manager

# In-memory short-lived PKCE/state store (cleaned automatically on access)
_OIDC_STATES: dict[str, dict[str, Any]] = {}


def _cleanup_states() -> None:
    now = time.time()
    expired = [k for k, v in _OIDC_STATES.items() if now - v["created_at"] > 600]
    for k in expired:
        _OIDC_STATES.pop(k, None)


def fetch_discovery(cfg: OidcConfig | None = None) -> dict[str, Any]:
    cfg = cfg or get_config_manager().config.auth.oidc
    if not cfg.issuer_url:
        raise ValueError("OIDC issuer_url is not configured")
    url = cfg.issuer_url.rstrip("/")
    if not url.endswith("/.well-known/openid-configuration"):
        url = f"{url}/.well-known/openid-configuration"
    with httpx.Client(verify=cfg.verify_tls, timeout=10.0) as client:
        resp = client.get(url)
        resp.raise_for_status()
        return resp.json()


def test_oidc_discovery(cfg: OidcConfig | None = None) -> dict[str, Any]:
    try:
        doc = fetch_discovery(cfg)
        return {
            "ok": True,
            "message": "OIDC discovery metadata fetched successfully",
            "issuer": doc.get("issuer"),
            "authorization_endpoint": doc.get("authorization_endpoint"),
            "token_endpoint": doc.get("token_endpoint"),
            "userinfo_endpoint": doc.get("userinfo_endpoint"),
        }
    except Exception as exc:
        return {"ok": False, "message": f"OIDC discovery failed: {exc}"}


def build_authorization_url(redirect_uri_override: str = "") -> str:
    _cleanup_states()
    cfg = get_config_manager().config.auth.oidc
    if not cfg.enabled:
        raise ValueError("OIDC authentication is disabled")
    doc = fetch_discovery(cfg)
    auth_endpoint = doc["authorization_endpoint"]

    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(24)
    code_verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    code_challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")

    redirect_uri = redirect_uri_override or cfg.redirect_uri
    _OIDC_STATES[state] = {
        "nonce": nonce,
        "code_verifier": code_verifier,
        "redirect_uri": redirect_uri,
        "created_at": time.time(),
    }

    params = {
        "response_type": "code",
        "client_id": cfg.client_id,
        "redirect_uri": redirect_uri,
        "scope": cfg.scopes,
        "state": state,
        "nonce": nonce,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }
    return f"{auth_endpoint}?{urlencode(params)}"


def complete_oidc_callback(code: str, state: str) -> CurrentUser:
    _cleanup_states()
    entry = _OIDC_STATES.pop(state, None)
    if not entry:
        raise ValueError("Invalid or expired OIDC state")

    cm = get_config_manager()
    cfg = cm.config.auth.oidc
    doc = fetch_discovery(cfg)
    token_endpoint = doc["token_endpoint"]
    client_secret = cm.get_secret(cfg.client_secret_ref)

    form = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": entry["redirect_uri"],
        "client_id": cfg.client_id,
        "code_verifier": entry["code_verifier"],
    }
    if client_secret:
        form["client_secret"] = client_secret

    with httpx.Client(verify=cfg.verify_tls, timeout=15.0) as client:
        token_resp = client.post(token_endpoint, data=form)
        token_resp.raise_for_status()
        tokens = token_resp.json()

        claims: dict[str, Any] = {}
        id_token = tokens.get("id_token")
        if id_token:
            jwks_uri = doc.get("jwks_uri")
            if jwks_uri:
                jwk_client = jwt.PyJWKClient(jwks_uri)
                signing_key = jwk_client.get_signing_key_from_jwt(id_token)
                claims = jwt.decode(
                    id_token,
                    signing_key.key,
                    algorithms=["RS256", "RS384", "RS512", "ES256", "ES384", "PS256"],
                    audience=cfg.client_id,
                    options={"verify_exp": True},
                )
            else:
                claims = jwt.decode(id_token, options={"verify_signature": False})

        access_token = tokens.get("access_token")
        userinfo_endpoint = doc.get("userinfo_endpoint")
        if access_token and userinfo_endpoint:
            ui_resp = client.get(userinfo_endpoint, headers={"Authorization": f"Bearer {access_token}"})
            if ui_resp.status_code == 200:
                claims.update(ui_resp.json())

    username = (
        claims.get(cfg.username_claim)
        or claims.get("preferred_username")
        or claims.get("email")
        or claims.get("sub")
        or "oidc_user"
    )
    display_name = claims.get("name") or username
    email = claims.get("email") or ""

    raw_groups = claims.get(cfg.groups_claim, [])
    if isinstance(raw_groups, str):
        raw_groups = [raw_groups]
    groups_lower = {str(g).strip().lower() for g in (raw_groups or [])}
    admin_groups_lower = {g.strip().lower() for g in cfg.admin_groups}

    role = "admin" if groups_lower.intersection(admin_groups_lower) else "user"
    return CurrentUser(
        username=str(username),
        display_name=str(display_name),
        email=str(email),
        role=role,
        provider="oidc",
        is_admin=(role == "admin"),
    )
