"""2.9.0: building signed antivirus update packages (.kmavpack) in the central console's panel."""

from __future__ import annotations

import io
import stat
import tarfile
import zipfile
from pathlib import Path

import pytest

from tests.central_support import Central, free_port

ROOT = Path(__file__).resolve().parents[1]


def cvd(version: int, body: bytes = b"x" * 64) -> bytes:
    head = f"ClamAV-VDB:05 Dec 2026 07-30 +0000:{version}:2000:90:abc:sig:builder:1765000000".encode()
    return head.ljust(512, b" ") + body


def _items(tmp: Path, files: dict[str, bytes]):
    out = []
    for i, (rel, data) in enumerate(files.items()):
        p = tmp / f"{i}.bin"
        p.write_bytes(data)
        out.append((rel.split("/"), p))
    return out


def test_rules_before_signing(env_ctx, tmp_path):
    from backend.app.central import packbuilder as pb

    ok = pb.check_files("clamav", _items(tmp_path, {"db/main.cvd": cvd(62), "db/daily.cld": cvd(27100), "db/bytecode.cud": b"cud"}))
    assert sorted(r for r, _ in ok) == ["bytecode.cud", "daily.cld", "main.cvd"]  # the folder's name is dropped
    for files, word in (({"main.cvd": cvd(62)}, "daily"),
                        ({"daily.cvd": b"not a database"}, "سرآیند"),
                        ({"daily.cvd": cvd(1), "notes.txt": b"x"}, "ClamAV نیست")):
        with pytest.raises(pb.BuildError, match=word):
            pb.check_files("clamav", _items(tmp_path, files))
    kesl = pb.check_files("kesl", _items(tmp_path, {"upd/index/u1313g.xml": b"<x/>", "upd/bases/av/a.kdc": b"k"}))
    assert sorted(r for r, _ in kesl) == ["bases/av/a.kdc", "index/u1313g.xml"]
    for bad in ("a/../b.xml", "bad\x00name"):
        with pytest.raises(pb.BuildError):
            pb.check_files("kesl", [(bad.split("/"), tmp_path / "0.bin")])
    deep = _items(tmp_path, {"/".join(["d"] * 9) + "/f": b"1", "top.xml": b"2"})
    with pytest.raises(pb.BuildError):
        pb.check_files("kesl", deep)
    with pytest.raises(pb.BuildError, match="دو بار"):
        pb.check_files("kesl", _items(tmp_path, {"A/x.xml": b"1", "a/X.xml": b"2"}))
    with pytest.raises(pb.BuildError):
        pb.check_files("mcafee", [])


def test_archives_are_unpacked_safely(env_ctx, tmp_path):
    from backend.app.central import packbuilder as pb

    z = tmp_path / "u.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("Updates/index/u.xml", "<x/>")
        zf.writestr("Updates/bases/b.kdc", "b" * 10)
    (tmp_path / "ex").mkdir()
    got = pb.extract_archive(z, "u.zip", tmp_path / "ex")
    assert sorted("/".join(p) for p, _ in got) == ["Updates/bases/b.kdc", "Updates/index/u.xml"]
    evil = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil, "w") as zf:
        zf.writestr("../../etc/passwd", "x")
    (tmp_path / "ex2").mkdir()
    with pytest.raises(pb.BuildError):
        pb.extract_archive(evil, "evil.zip", tmp_path / "ex2")
    link = tmp_path / "link.zip"
    with zipfile.ZipFile(link, "w") as zf:
        zi = zipfile.ZipInfo("a/link")
        zi.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(zi, "/etc/shadow")
    (tmp_path / "ex3").mkdir()
    with pytest.raises(pb.BuildError, match="لینک"):
        pb.extract_archive(link, "link.zip", tmp_path / "ex3")
    t = tmp_path / "t.tar.gz"
    with tarfile.open(t, "w:gz") as tf:
        ti = tarfile.TarInfo("u/l")
        ti.type = tarfile.SYMTYPE
        ti.linkname = "/etc/shadow"
        tf.addfile(ti)
    (tmp_path / "ex4").mkdir()
    with pytest.raises(pb.BuildError, match="لینک"):
        pb.extract_archive(t, "t.tar.gz", tmp_path / "ex4")


# ------------------------------------------------------------------------------------------------ end to end
@pytest.fixture(scope="module")
def central(tmp_path_factory):
    c = Central(tmp_path_factory.mktemp("central290"), free_port())
    yield c
    c.stop()


def test_build_publish_download_and_a_separate_kiosk_accepts_it(central, env_ctx, tmp_path):
    from backend.app.config import get_config_manager
    from backend.app.scanners import updates

    r = central.api("POST", "/api/central/updates/build",
                    data={"engine": "clamav", "label": "ClamAV test", "publish": "1", "keep": "1",
                          "paths": ["clamav/main.cvd", "clamav/daily.cvd", "clamav/bytecode.cvd"]},
                    files=[("files", ("main.cvd", cvd(62))), ("files", ("daily.cvd", cvd(27100))),
                           ("files", ("bytecode.cvd", cvd(335)))])
    assert r.status_code == 200, r.text
    res = r.json()
    assert res["files"] == 3 and res["versions"]["daily.cvd"] == 27100 and res["published"]["source"] == "builder"
    u = central.ok("GET", "/api/central/updates")
    clam = next(e for e in u["engines"] if e["engine"] == "clamav")
    assert clam["pack"]["label"] == "ClamAV test" and len(u["builds"]) == 1 and u["console_public_key"]
    bid = u["builds"][0]["id"]
    dl = central.api("GET", f"/api/central/updates/builds/{bid}/download")
    assert dl.status_code == 200 and "attachment" in dl.headers.get("content-disposition", "")
    pack = tmp_path / "clamav.kmavpack"
    pack.write_bytes(dl.content)
    # a kiosk that is not connected to this console takes it once it trusts the console's key
    get_config_manager().update_section("fleet", {"trusted_public_keys": []})
    with pytest.raises(updates.PackRejected):
        updates.verify_pack(pack, "clamav", None)
    get_config_manager().update_section("fleet", {"trusted_public_keys": [u["console_public_key"]]})
    meta, staged = updates.verify_pack(pack, "clamav", None)
    assert meta["label"] == "ClamAV test" and sorted(p.name for p in staged.iterdir()) == ["bytecode.cvd", "daily.cvd", "main.cvd"]
    with pytest.raises(updates.PackRejected):
        updates.verify_pack(pack, "kesl", None)  # the engine is signed in

    # KESL from one ZIP, kept for download only: what the devices get does not change
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("KasperskyUpdates/index/u1313g.xml", "<x/>")
        zf.writestr("KasperskyUpdates/bases/av/kdb/i386/base001.kdc", "k" * 100)
    r = central.api("POST", "/api/central/updates/build", data={"engine": "kesl", "publish": "0", "keep": "1"},
                    files=[("files", ("kesl.zip", buf.getvalue()))])
    assert r.status_code == 200, r.text
    assert r.json()["files"] == 2 and "published" not in r.json()
    u = central.ok("GET", "/api/central/updates")
    assert next(e for e in u["engines"] if e["engine"] == "kesl")["pack"] is None and len(u["builds"]) == 2
    kb = next(b for b in u["builds"] if b["engine"] == "kesl")
    assert u["builds"][0]["id"] == kb["id"]  # newest first
    pack2 = tmp_path / "kesl.kmavpack"
    pack2.write_bytes(central.api("GET", f"/api/central/updates/builds/{kb['id']}/download").content)
    meta, staged = updates.verify_pack(pack2, "kesl", None)
    assert (staged / "bases" / "av" / "kdb" / "i386" / "base001.kdc").read_text() == "k" * 100

    # refused: nothing to do, a bad file; and delete
    r = central.api("POST", "/api/central/updates/build", data={"engine": "clamav", "publish": "0", "keep": "0"},
                    files=[("files", ("daily.cvd", cvd(1)))])
    assert r.status_code == 400
    r = central.api("POST", "/api/central/updates/build", data={"engine": "clamav", "publish": "1", "keep": "0"},
                    files=[("files", ("daily.cvd", b"garbage"))])
    assert r.status_code == 400 and "ClamAV" in r.json()["detail"]
    assert central.ok("DELETE", f"/api/central/updates/builds/{kb['id']}")["ok"]
    assert central.api("GET", f"/api/central/updates/builds/{kb['id']}/download").status_code == 404
    assert central.api("GET", "/api/central/updates/builds/..%2F..%2Fetc/download").status_code == 404
    get_config_manager().update_section("fleet", {"trusted_public_keys": []})


def test_panel_guide_and_nginx():
    app = (ROOT / "frontend" / "app.js").read_text(encoding="utf-8")
    for needle in ("function packBuilderSheet", "/api/central/updates/build", "inp.webkitdirectory = true", "function buildsCard",
                   "xhr.upload.onprogress", 'data-build="${e.engine}"'):
        assert needle in app, needle
    guide = (ROOT / "backend" / "app" / "admin_guide.js").read_text(encoding="utf-8")
    for needle in ("**ساختن بسته**", "**Build a package**", "**Keep for download**", "fleet.trusted_public_keys", "central.avpack_built"):
        assert needle in guide, needle
    nginx = (ROOT / "system" / "nginx" / "kiosk-mav.conf").read_text(encoding="utf-8")
    assert "/api/central/updates/(clamav/cvd|[a-z]+/pack|build)" in nginx
