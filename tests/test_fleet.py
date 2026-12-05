"""Phase 4: signed fleet policy bundles – CLI round trip, application, and every rejection path."""

from __future__ import annotations

import base64
import importlib.machinery
import importlib.util
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from backend.app import fleet
from backend.app.config import get_config_manager
from tests.test_kiosk_mav import _login

ROOT = Path(__file__).resolve().parents[1]


def _cli():
    loader = importlib.machinery.SourceFileLoader("kiosk_mav_policy", str(ROOT / "system/bin/kiosk-mav-policy"))
    spec = importlib.util.spec_from_loader("kiosk_mav_policy", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


@pytest.fixture()
def signer(tmp_path, capsys):
    cli = _cli()
    key = tmp_path / "fleet.pem"
    assert cli.main(["keygen", str(key)]) == 0
    pub = capsys.readouterr().out.strip().rsplit(" ", 1)[-1]
    assert len(base64.b64decode(pub)) == 32

    def make(settings: dict, *, serial: int = 1, targets=None, expires_delta=timedelta(days=1),
             issued_delta=timedelta(0), key_path: Path = key) -> tuple[bytes, dict]:
        now = datetime.now(timezone.utc).replace(microsecond=0)
        bundle = {"schema": fleet.SCHEMA, "serial": serial, "issued_at": (now + issued_delta).isoformat(),
                  "expires_at": (now + expires_delta).isoformat(), "targets": targets or ["*"], "settings": settings}
        p = tmp_path / f"policy-{serial}.json"
        p.write_text(json.dumps(bundle), encoding="utf-8")
        assert cli.main(["sign", str(p), "--key", str(key_path)]) == 0
        return p.read_bytes(), json.loads(Path(str(p) + ".sig").read_text())

    make.pub = pub  # type: ignore[attr-defined]
    make.cli = cli  # type: ignore[attr-defined]
    make.tmp = tmp_path  # type: ignore[attr-defined]
    return make


def _validate(body, sig, pub, *, applied=0, kiosk="kiosk-01"):
    return fleet.validate_bundle(body, sig, kiosk_id=kiosk, trusted_keys_b64=[pub], applied_serial=applied)


def test_cli_verify_and_bundle_applied_atomically(env_ctx, signer, capsys):
    body, sig = signer({"ui": {"default_language": "en"}}, serial=5)
    p = signer.tmp / "policy-5.json"
    assert signer.cli.main(["verify", str(p), "--pubkey", signer.pub]) == 0
    bundle = _validate(body, sig, signer.pub)
    fleet.apply_bundle(bundle, sig)
    assert get_config_manager().config.ui.default_language == "en"
    assert fleet.load_state()["applied_serial"] == 5
    # the same bundle again is a replay
    with pytest.raises(fleet.BundleRejected, match="not newer"):
        _validate(body, sig, signer.pub, applied=5)


def test_poll_once_file_url_applies_then_up_to_date(env_ctx, signer):
    body, sig = signer({"ui": {"default_language": "en"}}, serial=3)
    url = "file://" + str(signer.tmp / "policy-3.json")
    get_config_manager().update_section("fleet", {"enabled": True, "policy_url": url, "kiosk_id": "kiosk-01",
                                                  "trusted_public_keys": [signer.pub]})
    assert fleet.poll_once()["status"] == "applied"
    assert fleet.poll_once()["status"] == "up_to_date"


def test_tampered_bundle_and_untrusted_key_rejected(env_ctx, signer, tmp_path):
    body, sig = signer({"ui": {"default_language": "en"}})
    with pytest.raises(fleet.BundleRejected, match="invalid signature"):
        _validate(body.replace(b'"en"', b'"fa"'), sig, signer.pub)
    other = tmp_path / "other.pem"
    signer.cli.main(["keygen", str(other)])
    body2, sig2 = signer({"ui": {"default_language": "en"}}, serial=2, key_path=other)
    with pytest.raises(fleet.BundleRejected, match="untrusted"):
        _validate(body2, sig2, signer.pub)
    # a manifest signature (other purpose) can never be used as a policy signature
    sig_wrong = dict(sig, purpose="kiosk-mav-manifest-v1")
    with pytest.raises(fleet.BundleRejected):
        _validate(body, sig_wrong, signer.pub)


@pytest.mark.parametrize("kwargs,match", [
    ({"expires_delta": timedelta(seconds=-1)}, "expired"),
    ({"issued_delta": timedelta(hours=1)}, "future"),
    ({"targets": ["kiosk-99"]}, "does not target"),
])
def test_expired_future_and_foreign_target_rejected(env_ctx, signer, kwargs, match):
    body, sig = signer({"ui": {"default_language": "en"}}, **kwargs)
    with pytest.raises(fleet.BundleRejected, match=match):
        _validate(body, sig, signer.pub)


def test_forbidden_sections_and_keys_rejected(env_ctx, signer):
    body, sig = signer({"fleet": {"trusted_public_keys": ["AAAA"]}})
    with pytest.raises(fleet.BundleRejected, match="outside"):
        _validate(body, sig, signer.pub)
    body, sig = signer({"auth": {"local_enabled": False}}, serial=2)
    with pytest.raises(fleet.BundleRejected, match="centrally"):
        _validate(body, sig, signer.pub)
    body, sig = signer({"auth": {"local_admin_breakglass": False}}, serial=4)
    with pytest.raises(fleet.BundleRejected, match="centrally"):
        _validate(body, sig, signer.pub)
    body, sig = signer({"system_console": {"allow_remote_network_changes": True}}, serial=5)
    with pytest.raises(fleet.BundleRejected, match="outside"):
        _validate(body, sig, signer.pub)
    body, sig = signer({"ui": {"default_language": "xx"}}, serial=3)
    with pytest.raises(fleet.BundleRejected, match="validate"):
        _validate(body, sig, signer.pub)


def test_production_lock_applies_to_central_bundles(env_ctx, signer, monkeypatch):
    monkeypatch.delenv("KIOSK_MAV_DEV_MODE", raising=False)
    body, sig = signer({"policy": {"fail_closed_on_av_error": False}})
    with pytest.raises(fleet.BundleRejected, match="production-locked"):
        _validate(body, sig, signer.pub)


def test_admin_fleet_status_endpoint(env_ctx):
    c = env_ctx["client"]
    adm = _login(c, "admin", "AdminPass123!")
    c.cookies.clear()
    r = c.get("/api/admin/fleet", headers=adm)
    assert r.status_code == 200
    assert r.json()["enabled"] is False and r.json()["state"]["applied_serial"] == 0
    assert c.post("/api/admin/fleet/poll", headers=adm).json()["status"] == "disabled"
