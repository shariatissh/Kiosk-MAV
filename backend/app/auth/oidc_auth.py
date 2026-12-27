"""OAuth2 / OIDC Authentication Provider (Authorization Code + PKCE), v2.

I3 fixes versus v1:
* state / nonce / PKCE verifier are persisted in the database (single use, 10-minute TTL), not in a
  per-process dict that is lost on restart and grows without bound;
* an ID token is REQUIRED and its signature is REQUIRED (v1 silently accepted an unsigned/unverified
  token when the provider had no jwks_uri);
* ``iss`` must equal the configured issuer and the discovery issuer; ``aud`` must contain the client id
  (``azp`` checked when there are several audiences); ``nonce`` must match; ``exp``/``iat``/``nbf`` are
  enforced with small leeway;
* UserInfo claims are only merged when their ``sub`` equals the ID token ``sub``;
* group -> role mapping is exact (``group_role_map`` / ``admin_groups``).
"""

from __future__ import annotations

import base64
import hashlib
import secrets
import time
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt

from backend.app.auth.security import CurrentUser
from backend.app.config import OidcConfig, get_config_manager
from backend.app.db import OidcState, get_session_factory

STATE_TTL = timedelta(minutes=10)
ALLOWED_ALGS = {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"}


# ``amr`` values that mean a second factor was really used (RFC 8176) and what common servers put in ``acr``
_MFA_AMR = {"mfa", "otp", "hwk", "swk", "sms", "fpt", "face", "iris", "pop", "sc", "fido", "webauthn", "ngcmfa"}


def second_step_done(claims: dict[str, Any], cfg: OidcConfig) -> bool:
    if cfg.trust_provider_mfa:
        return True
    amr = claims.get("amr") or []
    methods = {str(x).lower() for x in ([amr] if isinstance(amr, str) else amr)}
    acr = str(claims.get("acr") or "").lower()
    return bool(methods & _MFA_AMR) or "mfa" in acr or "multifactor" in acr or acr.endswith("loa:3")


def browser_hash(browser: str) -> str:
    return hashlib.sha256(browser.encode("utf-8")).hexdigest() if browser else ""


def _discovery_url(cfg: OidcConfig) -> str:
    url = cfg.issuer_url.rstrip("/")
    if not url.endswith("/.well-known/openid-configuration"):
        url = f"{url}/.well-known/openid-configuration"
    return url


def fetch_discovery(cfg: OidcConfig | None = None) -> dict[str, Any]:
    cfg = cfg or get_config_manager().config.auth.oidc
    if not cfg.issuer_url:
        raise ValueError("OIDC issuer_url is not configured")
    with httpx.Client(verify=cfg.verify_tls, timeout=10.0) as client:
        resp = client.get(_discovery_url(cfg))
        resp.raise_for_status()
        doc = resp.json()
    expected_issuer = cfg.issuer_url.rstrip("/").removesuffix("/.well-known/openid-configuration")
    if str(doc.get("issuer", "")).rstrip("/") != expected_issuer.rstrip("/"):
        raise ValueError(f"Discovery issuer {doc.get('issuer')!r} does not match configured issuer {expected_issuer!r}")
    if not doc.get("jwks_uri"):
        raise ValueError("Provider metadata has no jwks_uri; ID token signatures cannot be verified")
    return doc


def test_oidc_discovery(cfg: OidcConfig | None = None) -> dict[str, Any]:
    try:
        doc = fetch_discovery(cfg)
        return {
            "ok": True,
            "message": "OIDC discovery metadata fetched and validated",
            "issuer": doc.get("issuer"),
            "authorization_endpoint": doc.get("authorization_endpoint"),
            "token_endpoint": doc.get("token_endpoint"),
            "userinfo_endpoint": doc.get("userinfo_endpoint"),
            "jwks_uri": doc.get("jwks_uri"),
        }
    except Exception as exc:
        return {"ok": False, "message": f"OIDC discovery failed: {exc}"}


class KioskSso:
    """2.17: the kiosk's own browser is on the SSO server's page, where nothing of ours runs. When nobody comes back in
    time, the display session (``kiosk-session``) starts the browser again, so the screen is never left there."""

    LIMIT_S = 300

    def __init__(self) -> None:
        self._since: float | None = None

    def left(self) -> None:
        self._since = time.monotonic()

    def came_back(self) -> None:
        self._since = None

    def overdue(self) -> bool:
        """True once: the browser is started again right after."""
        if self._since is None or time.monotonic() - self._since < self.LIMIT_S:
            return False
        self._since = None
        return True


kiosk_sso = KioskSso()


def _purge_expired(db) -> None:
    cutoff = datetime.now(timezone.utc) - STATE_TTL
    db.query(OidcState).filter(OidcState.created_at < cutoff).delete(synchronize_session=False)


def build_authorization_url(redirect_uri: str, browser: str = "", ask_again: bool = False) -> str:
    cfg = get_config_manager().config.auth.oidc
    if not cfg.enabled:
        raise ValueError("OIDC authentication is disabled")
    doc = fetch_discovery(cfg)

    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    code_verifier = secrets.token_urlsafe(64)
    code_challenge = base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")

    db = get_session_factory()()
    try:
        _purge_expired(db)
        db.add(OidcState(state=state, nonce=nonce, code_verifier=code_verifier, redirect_uri=redirect_uri,
                         browser_hash=browser_hash(browser)))
        db.commit()
    finally:
        db.close()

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
    if ask_again:
        params["prompt"] = "login"
    return f"{doc['authorization_endpoint']}?{urlencode(params)}"


def _consume_state(state: str) -> OidcState:
    db = get_session_factory()()
    try:
        row = db.get(OidcState, state)
        if row is None:
            raise ValueError("Invalid or already used OIDC state")
        db.delete(row)
        db.commit()
        created = row.created_at if row.created_at.tzinfo else row.created_at.replace(tzinfo=timezone.utc)
        if datetime.now(timezone.utc) - created > STATE_TTL:
            raise ValueError("OIDC state expired")
        return row
    finally:
        db.close()


def validate_id_token(id_token: str, doc: dict[str, Any], cfg: OidcConfig, nonce: str, signing_key: Any) -> dict[str, Any]:
    header = jwt.get_unverified_header(id_token)
    alg = header.get("alg", "")
    supported = set(doc.get("id_token_signing_alg_values_supported") or ALLOWED_ALGS)
    if alg not in ALLOWED_ALGS or alg not in supported:
        raise ValueError(f"ID token algorithm {alg!r} is not allowed")
    claims = jwt.decode(
        id_token,
        signing_key,
        algorithms=[alg],
        audience=cfg.client_id,
        issuer=doc["issuer"],
        leeway=60,
        options={"require": ["iss", "aud", "exp", "iat", "sub"], "verify_signature": True},
    )
    aud = claims.get("aud")
    if isinstance(aud, list) and len(aud) > 1 and claims.get("azp") != cfg.client_id:
        raise ValueError("ID token azp does not match client_id")
    if not nonce or not secrets.compare_digest(str(claims.get("nonce", "")), nonce):
        raise ValueError("ID token nonce mismatch (possible replay)")
    return claims


def map_claims_to_role(claims: dict[str, Any], cfg: OidcConfig) -> str:
    raw_groups = claims.get(cfg.groups_claim, [])
    if isinstance(raw_groups, str):
        raw_groups = [raw_groups]
    groups = {str(g).strip().lower() for g in (raw_groups or [])}
    if groups & {g.strip().lower() for g in cfg.admin_groups}:
        return "admin"
    mapped = [role for grp, role in cfg.group_role_map.items() if grp.strip().lower() in groups]
    if "admin" in mapped:
        return "admin"
    if mapped:
        return sorted(mapped)[0]
    return cfg.default_role or "user"


def complete_oidc_callback(code: str, state: str, browser: str = "") -> CurrentUser:
    entry = _consume_state(state)
    if entry.browser_hash and not secrets.compare_digest(entry.browser_hash, browser_hash(browser)):
        # 2.17: somebody else's sign-in link opened here would sign this person in as that somebody
        raise ValueError("this sign-in was started in another browser")
    cm = get_config_manager()
    cfg = cm.config.auth.oidc
    doc = fetch_discovery(cfg)
    client_secret = cm.get_secret(cfg.client_secret_ref)

    form = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": entry.redirect_uri,
        "client_id": cfg.client_id,
        "code_verifier": entry.code_verifier,
    }
    if client_secret:
        form["client_secret"] = client_secret

    with httpx.Client(verify=cfg.verify_tls, timeout=15.0) as client:
        token_resp = client.post(doc["token_endpoint"], data=form)
        token_resp.raise_for_status()
        tokens = token_resp.json()
        id_token = tokens.get("id_token")
        if not id_token:
            raise ValueError("Token response contains no id_token")
        signing_key = jwt.PyJWKClient(doc["jwks_uri"], cache_keys=True).get_signing_key_from_jwt(id_token).key
        claims = validate_id_token(id_token, doc, cfg, entry.nonce, signing_key)

        access_token = tokens.get("access_token")
        userinfo_endpoint = doc.get("userinfo_endpoint")
        if access_token and userinfo_endpoint:
            ui_resp = client.get(userinfo_endpoint, headers={"Authorization": f"Bearer {access_token}"})
            if ui_resp.status_code == 200:
                info = ui_resp.json()
                if str(info.get("sub", "")) == str(claims["sub"]):
                    claims = {**info, **claims}  # signed ID-token claims take precedence

    username = claims.get(cfg.username_claim) or claims.get("preferred_username") or claims.get("email") or claims["sub"]
    return CurrentUser(
        username=str(username)[:128],
        display_name=str(claims.get("name") or username)[:255],
        email=str(claims.get("email") or "")[:255],
        role=map_claims_to_role(claims, cfg),
        provider="oidc",
        is_admin=False,
        mfa_verified=second_step_done(claims, cfg),
    )
