"""Phase 4 – centrally managed fleet: Ed25519-signed policy bundles + signed heartbeats.

Bundle (JSON, produced and signed offline with ``kiosk-mav-policy sign``)::

    {"schema": "kiosk-mav-policy/1", "serial": 42, "issued_at": "...Z", "expires_at": "...Z",
     "targets": ["*"] | ["kiosk-hq-01", ...],
     "settings": {"policy": {...}, "siem": {...}, "ui": {...}, "auth": {...}}}

Detached signature document (same format as manifest signatures, purpose ``kiosk-mav-policy-v1``) is
fetched from ``<policy_url>.sig``. A kiosk applies a bundle only if:

* the signature verifies against one of ``fleet.trusted_public_keys`` (pinned, base64 raw Ed25519),
* ``serial`` is strictly greater than the last applied serial (anti-rollback / replay),
* it is not expired and targets this kiosk,
* it only touches allowed sections and passes the production lock (a central bundle cannot weaken the
  fail-closed guarantees either) – validation is all-or-nothing.

Heartbeat: periodic POST of version / health summary / applied serial to ``fleet.heartbeat_url``, signed with
the kiosk's own manifest key under purpose ``kiosk-mav-heartbeat-v1`` (header ``X-Kiosk-MAV-Signature``).
"""

from __future__ import annotations

import base64
import json
import logging
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.app.audit import record_audit
from backend.app.config import enforce_production_lock, get_config_manager

log = logging.getLogger("kiosk_mav.fleet")

POLICY_PURPOSE = "kiosk-mav-policy-v1"
HEARTBEAT_PURPOSE = "kiosk-mav-heartbeat-v1"
SCHEMA = "kiosk-mav-policy/1"
ALLOWED_SECTIONS = {"policy", "siem", "ui", "auth"}
# identity wiring stays a local decision; file formats are a per-role setting (2.1), there is no global list.
# 2.3: the local break-glass login and remote network changes are on-site security decisions too.
FORBIDDEN_KEYS = {
    "auth": {"ldap", "oidc", "local_enabled", "local_admin_breakglass"},
    "policy": {"allowed_extensions"},
    "system_console": {"allow_remote_network_changes"},
}
MAX_BUNDLE = 256 * 1024


class BundleRejected(ValueError):
    pass


def _state_path() -> Path:
    return Path(get_config_manager().config.paths.data_dir) / "fleet_state.json"


def load_state() -> dict[str, Any]:
    try:
        return json.loads(_state_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"applied_serial": 0}


def _save_state(state: dict[str, Any]) -> None:
    p = _state_path()
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
    tmp.replace(p)


def _parse_ts(value: str) -> datetime:
    ts = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)


def validate_bundle(bundle_bytes: bytes, sig_doc: dict[str, Any], *, kiosk_id: str, trusted_keys_b64: list[str],
                    applied_serial: int, now: datetime | None = None) -> dict[str, Any]:
    from backend.app.signing import verify_bytes

    if len(bundle_bytes) > MAX_BUNDLE:
        raise BundleRejected("bundle too large")
    trusted = [base64.b64decode(k) for k in trusted_keys_b64 if k]
    if not trusted:
        raise BundleRejected("no trusted fleet keys configured")
    ok, msg = verify_bytes(bundle_bytes, sig_doc, trusted, purpose=POLICY_PURPOSE)
    if not ok:
        raise BundleRejected(msg)
    try:
        bundle = json.loads(bundle_bytes)
    except ValueError as exc:
        raise BundleRejected("bundle is not JSON") from exc
    if bundle.get("schema") != SCHEMA:
        raise BundleRejected("unknown bundle schema")
    serial = bundle.get("serial")
    if not isinstance(serial, int) or serial <= applied_serial:
        raise BundleRejected(f"serial {serial} is not newer than applied serial {applied_serial} (rollback/replay)")
    now = now or datetime.now(timezone.utc)
    try:
        if _parse_ts(bundle["expires_at"]) <= now:
            raise BundleRejected("bundle expired")
        if (_parse_ts(bundle["issued_at"]) - now).total_seconds() > 300:
            raise BundleRejected("bundle issued in the future (clock skew > 5 min)")
    except (KeyError, ValueError) as exc:
        if isinstance(exc, BundleRejected):
            raise
        raise BundleRejected("missing/invalid issued_at or expires_at") from exc
    targets = bundle.get("targets") or []
    if "*" not in targets and kiosk_id not in targets:
        raise BundleRejected("bundle does not target this kiosk")
    settings = bundle.get("settings") or {}
    if not isinstance(settings, dict) or set(settings) - ALLOWED_SECTIONS:
        raise BundleRejected(f"bundle touches sections outside {sorted(ALLOWED_SECTIONS)}")
    _merged_config(settings)
    return bundle


def _merged_config(settings: dict[str, Any]) -> Any:
    """Current config + bundle settings, validated as a whole (all-or-nothing)."""
    from backend.app.config import AppConfig

    current = get_config_manager().config.model_dump(mode="json")
    trial = json.loads(json.dumps(current))
    for section, values in settings.items():
        if not isinstance(values, dict):
            raise BundleRejected(f"section {section} must be an object")
        bad = set(values) & FORBIDDEN_KEYS.get(section, set())
        if bad:
            raise BundleRejected(f"{section}.{sorted(bad)} cannot be managed centrally")
        try:
            enforce_production_lock(section, current.get(section) or {}, values)
        except ValueError as exc:
            raise BundleRejected(str(exc)) from exc
        trial[section].update(values)
    try:
        return AppConfig.model_validate(trial)
    except Exception as exc:
        raise BundleRejected(f"settings do not validate: {exc.__class__.__name__}") from exc


_apply_lock = threading.Lock()


def apply_bundle(bundle: dict[str, Any], sig_doc: dict[str, Any]) -> None:
    with _apply_lock:
        # one atomic config write: a bundle is never half-applied
        get_config_manager().save(_merged_config(bundle["settings"]))
        _record_applied(bundle, sig_doc)


def _record_applied(bundle: dict[str, Any], sig_doc: dict[str, Any]) -> None:
    state = load_state()
    state.update(applied_serial=bundle["serial"], applied_at=datetime.now(timezone.utc).isoformat(),
                 signed_by=sig_doc.get("key_id"), expires_at=bundle.get("expires_at"))
    _save_state(state)
    record_audit(action="fleet.policy_applied", actor="fleet", severity="WARNING", resource_type="fleet_policy",
                 resource_id=str(bundle["serial"]),
                 details={"key_id": sig_doc.get("key_id"), "sections": sorted(bundle["settings"])})


def _fetch(url: str) -> bytes:
    if url.startswith("file://"):
        return Path(url[len("file://"):]).read_bytes()[: MAX_BUNDLE + 1]
    if not url.startswith("https://"):
        raise BundleRejected("policy_url must be https:// or file://")
    import httpx

    r = httpx.get(url, timeout=15.0, follow_redirects=False)
    r.raise_for_status()
    return r.content[: MAX_BUNDLE + 1]


def poll_once() -> dict[str, Any]:
    cfg = get_config_manager().config.fleet
    if not cfg.enabled or not cfg.policy_url:
        return {"status": "disabled"}
    state = load_state()
    try:
        body = _fetch(cfg.policy_url)
        sig = json.loads(_fetch(cfg.policy_url + ".sig"))
        bundle = validate_bundle(body, sig, kiosk_id=cfg.kiosk_id, trusted_keys_b64=cfg.trusted_public_keys,
                                 applied_serial=int(state.get("applied_serial", 0)))
    except BundleRejected as exc:
        if "not newer" in str(exc):
            return {"status": "up_to_date", "applied_serial": state.get("applied_serial", 0)}
        record_audit(action="fleet.policy_rejected", actor="fleet", severity="CRITICAL", resource_type="fleet_policy",
                     details={"reason": str(exc), "url": cfg.policy_url})
        return {"status": "rejected", "reason": str(exc)}
    except Exception as exc:
        log.warning("fleet policy fetch failed: %s", exc.__class__.__name__)
        return {"status": "unreachable", "reason": exc.__class__.__name__}
    apply_bundle(bundle, sig)
    return {"status": "applied", "applied_serial": bundle["serial"]}


def heartbeat_once() -> dict[str, Any]:
    cfg = get_config_manager().config.fleet
    if not cfg.enabled or not cfg.heartbeat_url:
        return {"status": "disabled"}
    if not cfg.heartbeat_url.startswith("https://"):
        return {"status": "rejected", "reason": "heartbeat_url must be https://"}
    import httpx

    from backend.app import __version__
    from backend.app.main import collect_health
    from backend.app.signing import sign_bytes

    h = collect_health()
    payload = json.dumps({
        "kiosk_id": cfg.kiosk_id, "version": __version__, "time": datetime.now(timezone.utc).isoformat(),
        "status": h["status"], "ready": h["ready"], "problems": h["problems"],
        "applied_policy_serial": load_state().get("applied_serial", 0),
        "kernel_usb_cves": [f"{f['cve']}:{f['state']}" for f in h["checks"]["kernel_usb_cves"]["findings"]],
    }, sort_keys=True).encode("utf-8")
    sig = sign_bytes(payload, purpose=HEARTBEAT_PURPOSE)
    try:
        r = httpx.post(cfg.heartbeat_url, content=payload, timeout=10.0, headers={
            "Content-Type": "application/json",
            "X-Kiosk-MAV-Signature": base64.b64encode(json.dumps(sig).encode()).decode("ascii"),
        })
        return {"status": "sent", "http": r.status_code}
    except Exception as exc:
        return {"status": "unreachable", "reason": exc.__class__.__name__}


class FleetAgent:
    def __init__(self) -> None:
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.last_poll: dict[str, Any] = {}
        self.last_heartbeat: dict[str, Any] = {}

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="fleet-agent", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        delay = 20.0
        while not self._stop.wait(delay):
            cfg = get_config_manager().config.fleet
            delay = cfg.poll_interval_minutes * 60.0
            if not cfg.enabled:
                continue
            try:
                self.last_poll = poll_once()
                self.last_heartbeat = heartbeat_once()
            except Exception:
                log.exception("fleet agent pass failed")


fleet_agent = FleetAgent()
