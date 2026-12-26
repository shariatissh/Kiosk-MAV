"""2.2: antivirus update source per engine: vendor, internal mirror, Kaspersky Security Center, signed offline
package, or the same package pulled from the central management server."""

from __future__ import annotations

import base64
import importlib.machinery
import importlib.util
import io
import json
import sys
import tarfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from backend.app import privileged
from backend.app.privileged import HelperResult
from backend.app.scanners import updates
from tests.test_kiosk_mav import _login

ROOT = Path(__file__).resolve().parents[1]


def _load_tool(name: str):
    sys.dont_write_bytecode = True
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), str(ROOT / "system" / "bin" / name))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


avpack = _load_tool("kiosk-mav-avpack")


def _key(tmp: Path, name="org.pem") -> tuple[Path, str]:
    k = Ed25519PrivateKey.generate()
    p = tmp / name
    p.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    raw = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return p, base64.b64encode(raw).decode()


def _clam_db(tmp: Path, daily=b"ClamAV-VDB:daily") -> Path:
    d = tmp / "clamdb"
    d.mkdir(exist_ok=True)
    (d / "daily.cvd").write_bytes(daily + b"\0" * 100)
    (d / "main.cvd").write_bytes(b"ClamAV-VDB:main" + b"\0" * 100)
    (d / "freshclam.dat").write_bytes(b"x")  # not a database file: left out
    return d


def _build(tmp: Path, key: Path, engine="clamav", src: Path | None = None, out="p.kmavpack") -> Path:
    o = tmp / out
    assert avpack.main(["build", "--engine", engine, "--from", str(src or _clam_db(tmp)), "--key", str(key), "-o", str(o)]) == 0
    return o


@pytest.fixture()
def helper_calls(monkeypatch):
    calls: list[tuple[str, list[str]]] = []

    def fake(op, args, timeout=60, stdin=None):
        calls.append((op, list(args)))
        return HelperResult(0, "ok", "")

    monkeypatch.setattr(privileged, "run_privileged", fake)
    return calls


def _engine(client: TestClient, hdr, engine_type="clamav", name="ClamAV") -> int:
    r = client.post("/api/scanners", headers=hdr, json={"name": name, "engine_type": engine_type, "enabled": True,
                                                        "required": False, "config": {}})
    assert r.status_code == 200, r.text
    return r.json()["id"]


def test_pack_tool_builds_and_verifies(tmp_path):
    key, pub = _key(tmp_path)
    pack = _build(tmp_path, key)
    with tarfile.open(pack) as tf:
        names = sorted(tf.getnames())
    assert names == ["files/daily.cvd", "files/main.cvd", "pack.json", "pack.sig"]
    assert avpack.main(["verify", str(pack), "--pubkey", pub]) == 0
    _other, other_pub = _key(tmp_path, "other.pem")
    assert avpack.main(["verify", str(pack), "--pubkey", other_pub]) == 1


def test_update_settings_api_per_engine(env_ctx, helper_calls):
    client: TestClient = env_ctx["client"]
    hdr = _login(client, "admin", "AdminPass123!")
    clam = _engine(client, hdr)
    kesl = _engine(client, hdr, "kesl", "Kaspersky")
    eng = next(e for e in client.get("/api/scanners", headers=hdr).json() if e["id"] == clam)
    assert eng["update"]["source"] == "vendor" and "console" not in eng["update"]["sources"]
    assert client.put(f"/api/scanners/{clam}/update-settings", headers=hdr, json={"source": "console"}).status_code == 400
    assert client.put(f"/api/scanners/{clam}/update-settings", headers=hdr,
                      json={"source": "mirror", "mirror_url": "ftp://x"}).status_code == 400
    assert client.put(f"/api/scanners/{clam}/update-settings", headers=hdr,
                      json={"source": "mirror", "mirror_url": "http://av-mirror.corp.local/clamav"}).status_code == 200
    client.post(f"/api/scanners/{clam}/update-db", headers=hdr)
    assert helper_calls[-1] == ("av.update", ["clamav", "--mirror", "http://av-mirror.corp.local/clamav"])

    assert client.put(f"/api/scanners/{kesl}/update-settings", headers=hdr, json={"source": "console"}).status_code == 200
    client.post(f"/api/scanners/{kesl}/update-db", headers=hdr)
    assert helper_calls[-1] == ("av.update", ["kesl", "--console"])

    assert client.put(f"/api/scanners/{kesl}/update-settings", headers=hdr, json={"source": "offline"}).status_code == 200
    r = client.post(f"/api/scanners/{kesl}/update-db", headers=hdr).json()
    assert r["ok"] is False and "بارگذاری و نصب بسته" in r["message"]

    assert client.put(f"/api/scanners/{kesl}/update-settings", headers=hdr, json={"source": "vendor"}).status_code == 200
    client.post(f"/api/scanners/{kesl}/update-db", headers=hdr)
    assert helper_calls[-1] == ("av.update", ["kesl"])
    logs = client.get("/api/admin/audit-logs?limit=100", headers=hdr).text
    assert "admin.scanner_update_source" in logs


def test_offline_pack_upload_is_verified_staged_and_rollback_protected(env_ctx, helper_calls):
    client: TestClient = env_ctx["client"]
    tmp: Path = env_ctx["tmp_path"]
    hdr = _login(client, "admin", "AdminPass123!")
    clam = _engine(client, hdr)
    key, pub = _key(tmp)
    pack = _build(tmp, key)

    def upload(p: Path):
        return client.post(f"/api/scanners/{clam}/update-pack", headers=hdr,
                           files={"file": ("p.kmavpack", p.read_bytes(), "application/octet-stream")})

    r = upload(pack)
    assert r.status_code == 400 and "trusted_public_keys" in r.json()["detail"]  # no trusted key yet
    env_ctx["cm"].update_section("fleet", {"trusted_public_keys": [pub]})

    r = upload(pack)
    assert r.status_code == 200, r.text
    op, args = helper_calls[-1]
    assert op == "av.update" and args[:2] == ["clamav", "--from-dir"]
    staged = Path(args[2])
    assert sorted(p.name for p in staged.iterdir()) == ["daily.cvd", "main.cvd"]
    assert staged.parent == updates.pack_root() / "clamav"

    r = upload(pack)  # the same package again: not newer
    assert r.status_code == 400 and "جدیدتر" in r.json()["detail"]

    logs = client.get("/api/admin/audit-logs?limit=100", headers=hdr).text
    assert "scanner.update_pack_applied" in logs and "scanner.update_pack_rejected" in logs


def _tamper(pack: Path, out: Path, *, replace: dict[str, bytes] | None = None, add: dict[str, bytes] | None = None) -> Path:
    with tarfile.open(pack) as src, tarfile.open(out, "w") as dst:
        for m in src.getmembers():
            data = src.extractfile(m).read()  # type: ignore[union-attr]
            if replace and m.name in replace:
                data = replace[m.name]
            info = tarfile.TarInfo(m.name)
            info.size = len(data)
            dst.addfile(info, io.BytesIO(data))
        for name, data in (add or {}).items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            dst.addfile(info, io.BytesIO(data))
    return out


def test_tampered_foreign_or_unsafe_packs_are_refused(env_ctx, tmp_path):
    key, pub = _key(tmp_path)
    env_ctx["cm"].update_section("fleet", {"trusted_public_keys": [pub]})
    pack = _build(tmp_path, key)
    bad_file = _tamper(pack, tmp_path / "t1.kmavpack", replace={"files/daily.cvd": b"evil" * 40})
    with pytest.raises(updates.PackRejected, match="اثرانگشت|اندازه"):
        updates.verify_pack(bad_file, "clamav", None)
    extra = _tamper(pack, tmp_path / "t2.kmavpack", add={"files/evil.sh": b"#!/bin/sh"})
    with pytest.raises(updates.PackRejected, match="جور نیستند"):
        updates.verify_pack(extra, "clamav", None)
    with pytest.raises(updates.PackRejected, match="برای «clamav»"):
        updates.verify_pack(pack, "kesl", None)
    other_key, _ = _key(tmp_path, "other.pem")
    foreign = _build(tmp_path, other_key, out="foreign.kmavpack")
    with pytest.raises(updates.PackRejected, match="امضای بسته"):
        updates.verify_pack(foreign, "clamav", None)
    # KESL packages keep their folder structure, but no traversal
    kdir = tmp_path / "kesl"
    (kdir / "bases" / "av").mkdir(parents=True)
    (kdir / "bases" / "av" / "kdb.dat").write_bytes(b"k" * 10)
    kpack = _build(tmp_path, key, engine="kesl", src=kdir, out="k.kmavpack")
    meta, staged = updates.verify_pack(kpack, "kesl", None)
    assert (staged / "bases" / "av" / "kdb.dat").is_file() and meta["engine"] == "kesl"


def test_central_source_pulls_the_signed_pack_and_schedules_itself(env_ctx, helper_calls, tmp_path):
    client: TestClient = env_ctx["client"]
    hdr = _login(client, "admin", "AdminPass123!")
    clam = _engine(client, hdr)
    key, pub = _key(tmp_path)
    pub_dir = tmp_path / "fleet" / "avpacks"
    pub_dir.mkdir(parents=True)
    _build(tmp_path, key, out="fleet/avpacks/clamav.kmavpack")
    env_ctx["cm"].update_section("fleet", {"trusted_public_keys": [pub],
                                           "avpack_url": f"file://{tmp_path}/fleet/avpacks/{{engine}}.kmavpack"})
    eng = next(e for e in client.get("/api/scanners", headers=hdr).json() if e["id"] == clam)
    assert eng["update"]["central_url"].endswith("/fleet/avpacks/clamav.kmavpack")
    assert client.put(f"/api/scanners/{clam}/update-settings", headers=hdr,
                      json={"source": "central", "interval_hours": 4}).status_code == 200
    client.post(f"/api/scanners/{clam}/update-db", headers=hdr)
    assert helper_calls[-1][1][:2] == ["clamav", "--from-dir"]
    n = len(helper_calls)
    r = client.post(f"/api/scanners/{clam}/update-db", headers=hdr).json()
    assert len(helper_calls) == n  # same package: nothing applied again
    assert "همان آخرین بسته" in r["output"]

    sched = updates.AvUpdateScheduler()
    assert sched.run_once() == [clam]
    assert sched.run_once() == []  # not due again for 4 hours


def test_helper_accepts_only_known_update_modes():
    sys.dont_write_bytecode = True
    loader = importlib.machinery.SourceFileLoader("kmav_helperd2", str(ROOT / "system" / "bin" / "kiosk-mav-helperd"))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    h = importlib.util.module_from_spec(spec)
    loader.exec_module(h)
    assert h.check_request("av.update", ["clamav"], None) is None
    assert h.check_request("av.update", ["clamav", "--mirror", "http://m/"], None) is None
    assert h.check_request("av.update", ["kesl", "--from-dir", "/var/lib/kiosk-mav/av-packs/kesl/x"], None) is None
    assert h.check_request("av.update", ["clamav", "--config-file", "/tmp/x"], None)
    assert h.check_request("av.update", ["yara"], None)  # 2.9.2: eset has update sources too (test_v292_eset_updates)
    src = (ROOT / "system" / "bin" / "kiosk-mav-av-update").read_text()
    assert "sigtool --info" in src and "valid_pack_dir" in src and "SCServer" in src
    assert json.dumps(updates.ENGINE_SOURCES)
