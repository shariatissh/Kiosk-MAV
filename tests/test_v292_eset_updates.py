"""2.9.2: ESET for Linux update sources (vendor, mirror, ESET PROTECT, offline package, central) and ESET packages."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import sys
import threading
import xml.etree.ElementTree as ET
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from backend.app.scanners import updates

ROOT = Path(__file__).resolve().parents[1]


def _load(path: Path, name: str):
    sys.dont_write_bytecode = True
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


# ------------------------------------------------------------------------------------------ backend rules
def test_eset_has_the_five_sources_and_its_messages():
    assert updates.ENGINE_SOURCES["eset"] == ("vendor", "mirror", "console", "offline", "central")
    ok = updates.validate_settings("eset", {"source": "mirror", "mirror_url": "http://av.corp.local/mirror/eset_upd/LinuxServer"})
    assert ok["mirror_url"].endswith("/LinuxServer")
    with pytest.raises(ValueError):
        updates.validate_settings("eset", {"source": "mirror", "mirror_url": "file:///srv/eset"})
    assert updates.helper_args("eset", {"source": "console"}) == ["eset", "--console"]
    c = updates.classify_output
    assert c("eset", False, "KMAV-ESET-LOCAL-MIRROR-DOWN x")["code"] == "local_mirror_down"
    assert c("eset", False, "KMAV-ESET-PACK-FAILED x")["code"] == "pack_refused"
    m = c("eset", False, "KMAV-ESET-SOURCE-FAILED ESET did not keep the update server setting")
    assert m["code"] == "source_failed" and "ESET PROTECT" in m["message"]
    assert c("eset", True, "KMAV-ESET-SOURCE package http://127.0.0.1:8447/eset\nModules update succeeded") == {}


def test_helpers_route_eset():
    h = _load(ROOT / "system" / "bin" / "kiosk-mav-helperd", "kmav_helperd_292")
    assert h.check_request("av.update", ["eset", "--from-dir", "/var/lib/kiosk-mav/av-packs/eset/abc"], None) is None
    assert h.check_request("av.update", ["eset", "--mirror", "http://x/y"], None) is None
    assert h.check_request("av.update", ["eset", "--rm"], None)
    assert h.check_request("eset.update", [], None) is None  # the old "update from ESET's own setting" stays
    av = (ROOT / "system" / "bin" / "kiosk-mav-av-update").read_text(encoding="utf-8")
    assert "eset-wrapper --update --from-dir" in av and 'package folder is not under $PACK_ROOT/eset' in av
    from backend.app.config import RESERVED_AGENT_PORTS

    assert 8447 in RESERVED_AGENT_PORTS
    nginx = (ROOT / "system" / "nginx" / "kiosk-mav.conf").read_text(encoding="utf-8")
    assert "listen 127.0.0.1:8447;" in nginx and "alias /var/lib/kiosk-mav-eset/current/;" in nginx
    assert "limit_except GET HEAD" in nginx
    un = (ROOT / "uninstall.sh").read_text(encoding="utf-8")
    assert "eset-wrapper --update --vendor" in un and "/var/lib/kiosk-mav-eset" in un


def _mirror(tmp: Path, top: str = "mirror/eset_upd/LinuxServer") -> Path:
    d = tmp / "out" / top
    (d / "dll").mkdir(parents=True)
    (d / "update.ver").write_bytes(b"[HOSTS]\nOther=x\n")
    (d / "dll" / "em002_64_l0.nup").write_bytes(b"\x00module")
    other = tmp / "out" / "mirror" / "eset_upd" / "ep10"
    other.mkdir(parents=True)
    (other / "update.ver").write_bytes(b"[x]")
    return tmp / "out"


def test_builder_keeps_the_linuxserver_folder(tmp_path):
    from backend.app.central import packbuilder

    src = _mirror(tmp_path)
    items = [(p.relative_to(src.parent).as_posix().split("/"), p) for p in sorted(src.rglob("*")) if p.is_file()]
    out = packbuilder.check_files("eset", items)
    assert sorted(r for r, _ in out) == ["dll/em002_64_l0.nup", "update.ver"]
    only = [(p.relative_to(tmp_path).as_posix().split("/"), p) for p in sorted((src / "mirror/eset_upd/LinuxServer").rglob("*")) if p.is_file()]
    assert sorted(r for r, _ in packbuilder.check_files("eset", only)) == ["dll/em002_64_l0.nup", "update.ver"]
    with pytest.raises(packbuilder.BuildError, match="update.ver"):
        packbuilder.check_files("eset", [(["x", "a.nup"], src / "mirror/eset_upd/LinuxServer/dll/em002_64_l0.nup"),
                                         (["x", "b.nup"], src / "mirror/eset_upd/LinuxServer/dll/em002_64_l0.nup")])
    two = tmp_path / "two"
    for name in ("A", "B"):
        (two / name).mkdir(parents=True)
        (two / name / "update.ver").write_bytes(b"[x]")
    with pytest.raises(packbuilder.BuildError, match="LinuxServer"):
        packbuilder.check_files("eset", [(["two", n, "update.ver"], two / n / "update.ver") for n in ("A", "B")])
    from backend.app.central import packs

    assert "eset" in packs.ENGINES


def test_pack_needs_update_ver_at_the_top(env_ctx, tmp_path, monkeypatch):
    avpack = _load(ROOT / "system" / "bin" / "kiosk-mav-avpack", "kmav_avpack_292")
    from tests.test_v22_av_updates import _key

    key, pub = _key(tmp_path)
    env_ctx["cm"].update_section("fleet", {"trusted_public_keys": [pub]})
    src = _mirror(tmp_path) / "mirror" / "eset_upd" / "LinuxServer"
    good = tmp_path / "eset.kmavpack"
    assert avpack.main(["build", "--engine", "eset", "--from", str(src), "--key", str(key), "-o", str(good)]) == 0
    meta, staged = updates.verify_pack(good, "eset", None)
    assert (staged / "update.ver").is_file() and (staged / "dll" / "em002_64_l0.nup").is_file()
    # a folder above LinuxServer: the CLI refuses it, and a package made some other way is refused on the device
    assert avpack.main(["build", "--engine", "eset", "--from", str(src.parent), "--key", str(key), "-o", str(tmp_path / "x")]) == 1
    # a package signed for ESET whose files lack update.ver (made with a tool that does not check) is refused on the device
    monkeypatch.setattr(avpack, "collect", lambda engine, s: [(f, f.relative_to(s).as_posix()) for f in sorted(s.rglob("*")) if f.is_file()])
    bad = tmp_path / "bad.kmavpack"
    assert avpack.main(["build", "--engine", "eset", "--from", str(src / "dll"), "--key", str(key), "-o", str(bad)]) == 0
    with pytest.raises(updates.PackRejected, match="update.ver"):
        updates.verify_pack(bad, "eset", None)


# ------------------------------------------------------------------------------------------ root helper
def _servers_xml(url: str = "AUTOSELECT", auto: str = "1") -> str:
    srv = "".join(f'<ITEM NAME="{w}"><NODE NAME="UseAutomatically" TYPE="number" VALUE="{auto}" />'
                  f'<NODE NAME="Url" TYPE="string" VALUE="{url}" /></ITEM>' for w in ("Primary", "Secondary"))
    return ('<?xml version="1.0"?><ESET><PRODUCT NAME="efs_unix" VERSION="13.2.58"><ITEM NAME="Settings">'
            '<ITEM NAME="Updated"><ITEM NAME="Servers">' + srv + '</ITEM></ITEM>'
            '<ITEM NAME="LiveGrid"><NODE NAME="LiveGridEnabled" TYPE="number" VALUE="1" /></ITEM></ITEM></PRODUCT></ESET>')


FAKE_CFG = r"""#!PY
import shutil, sys
state = sys.argv[0] + ".xml"
arg = sys.argv[1]
if arg.startswith("--export-xml="):
    shutil.copyfile(state, arg.split("=", 1)[1])
elif arg.startswith("--import-xml="):
    shutil.copyfile(arg.split("=", 1)[1], state)
else:
    sys.exit(64)
"""
# the fake upd fetches update.ver from the configured Primary Url, like ESET's updater does (HEAD/GET <url>/update.ver)
FAKE_UPD = r"""#!PY
import sys, urllib.request, xml.etree.ElementTree as ET
cfg = sys.argv[0].replace("/bin/upd", "/sbin/cfg") + ".xml"
url = ET.parse(cfg).getroot().find(".//ITEM[@NAME='Primary']/NODE[@NAME='Url']").get("VALUE")
if url == "AUTOSELECT":
    print("Update is not necessary"); sys.exit(1)
try:
    body = urllib.request.urlopen(url + "/update.ver", timeout=5).read()
except Exception as exc:
    print(f"Update failed: {exc}"); sys.exit(1)
if b"BROKEN" in body:
    print("Update failed: Invalid update file"); sys.exit(1)
print("Modules update succeeded"); sys.exit(0)
"""


@pytest.fixture()
def eset_box(tmp_path, monkeypatch):
    w = _load(ROOT / "system" / "libexec" / "eset-wrapper", f"kmav_eset_wrapper_292_{os.getpid()}")
    root = tmp_path / "opt" / "eset" / "efs"
    (root / "sbin").mkdir(parents=True)
    (root / "bin").mkdir()
    for path, body in ((root / "sbin" / "cfg", FAKE_CFG), (root / "bin" / "upd", FAKE_UPD)):
        path.write_text(body.replace("#!PY", f"#!{sys.executable}"), encoding="utf-8")
        path.chmod(0o755)
    (root / "sbin" / "cfg.xml").write_text(_servers_xml(), encoding="utf-8")
    mirror_root = tmp_path / "kiosk-mav-eset"
    packs = tmp_path / "av-packs"
    (packs / "eset").mkdir(parents=True)
    # nginx stand-in: serves mirror_root/current under /eset/
    handler = partial(SimpleHTTPRequestHandler, directory=str(mirror_root))
    handler.log_message = lambda *a, **k: None  # type: ignore[attr-defined]
    mirror_root.mkdir()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    (mirror_root / "eset").symlink_to("current")
    monkeypatch.setattr(w, "product", lambda: ("efs", str(root), "ESET Server Security for Linux"))
    monkeypatch.setattr(w, "ENV", {**w.ENV, "PATH": os.environ.get("PATH", "")})
    monkeypatch.setattr(w, "MIRROR_ROOT", str(mirror_root))
    monkeypatch.setattr(w, "STATE_FILE", str(mirror_root / "source.json"))
    monkeypatch.setattr(w, "PACK_ROOT", str(packs / "eset"))
    monkeypatch.setattr(w, "LOCAL_URL", f"http://127.0.0.1:{srv.server_address[1]}/eset")
    yield w, root, packs / "eset", mirror_root
    srv.shutdown()


def _servers(root: Path) -> dict:
    n = ET.parse(root / "sbin" / "cfg.xml").getroot()
    return {w: (n.find(f".//ITEM[@NAME='{w}']/NODE[@NAME='UseAutomatically']").get("VALUE"),
                n.find(f".//ITEM[@NAME='{w}']/NODE[@NAME='Url']").get("VALUE")) for w in ("Primary", "Secondary")}


def _staged(packs: Path, name: str, body: bytes = b"[HOSTS]\n") -> Path:
    d = packs / name
    (d / "dll").mkdir(parents=True)
    (d / "update.ver").write_bytes(body)
    (d / "dll" / "m.nup").write_bytes(b"mod")
    return d


@pytest.mark.skipif(sys.platform == "win32", reason="needs POSIX executables and symlinks")
def test_wrapper_package_mirror_and_back_to_vendor(eset_box, capsys):
    w, root, packs, mirror_root = eset_box
    assert w.cmd_update("--from-dir", str(_staged(packs, "p1"))) == 0
    out = capsys.readouterr().out
    assert "KMAV-ESET-SOURCE package" in out and "Modules update succeeded" in out
    assert _servers(root)["Primary"] == ("0", w.LOCAL_URL) and _servers(root)["Secondary"] == ("0", w.LOCAL_URL)
    assert json.loads((mirror_root / "source.json").read_text())["original"]["Primary"] == {"auto": "1", "url": "AUTOSELECT"}
    first = os.path.realpath(mirror_root / "current")
    assert (Path(first) / "dll" / "m.nup").read_bytes() == b"mod" and oct(os.stat(first).st_mode & 0o777) == "0o755"
    # a package ESET refuses: the previous one is served again
    assert w.cmd_update("--from-dir", str(_staged(packs, "p2", b"BROKEN"))) != 0
    assert "KMAV-ESET-PACK-FAILED" in capsys.readouterr().out
    assert os.path.realpath(mirror_root / "current") == first
    # a company mirror, then vendor: ESET's own values come back and the state file goes
    assert w.cmd_update("--mirror", w.LOCAL_URL + "/") == 0
    assert _servers(root)["Primary"] == ("0", w.LOCAL_URL)
    assert w.cmd_update("--vendor") == 0
    assert _servers(root) == {"Primary": ("1", "AUTOSELECT"), "Secondary": ("1", "AUTOSELECT")}
    assert not (mirror_root / "source.json").exists()
    other = ET.parse(root / "sbin" / "cfg.xml").getroot().find(".//NODE[@NAME='LiveGridEnabled']")
    assert other is not None and other.get("VALUE") == "1"  # nothing else changed
    assert w.cmd_update("--console") == 0  # never changed: left alone
    assert "unchanged" in capsys.readouterr().out


@pytest.mark.skipif(sys.platform == "win32", reason="needs POSIX executables and symlinks")
def test_wrapper_refuses_outside_folders_bad_urls_and_a_dead_local_address(eset_box, tmp_path, monkeypatch, capsys):
    w, root, packs, _mirror_root = eset_box
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (outside / "update.ver").write_bytes(b"x")
    assert w.cmd_update("--from-dir", str(outside)) == 2
    (packs / "link").symlink_to(outside)
    assert w.cmd_update("--from-dir", str(packs / "link")) == 2
    assert w.cmd_update("--mirror", "file:///srv/eset") == 2
    assert w.cmd_update("--mirror", "http://x/$(reboot)") == 2
    noupd = packs / "noupd"
    noupd.mkdir()
    assert w.cmd_update("--from-dir", str(noupd)) == 1
    assert "update.ver" in capsys.readouterr().out
    monkeypatch.setattr(w, "LOCAL_URL", "http://127.0.0.1:9/eset")
    assert w.cmd_update("--from-dir", str(_staged(packs, "p9"))) == 32
    assert "KMAV-ESET-LOCAL-MIRROR-DOWN" in capsys.readouterr().out
    assert _servers(root)["Primary"] == ("1", "AUTOSELECT")  # ESET untouched
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert w.main(["--update", "--mirror"]) == 64
    assert w.main(["--update", "--rm", "x"]) == 64


def test_ui_guide_and_docs():
    app = (ROOT / "frontend" / "app.js").read_text(encoding="utf-8")
    for needle in ('const AV_NAMES = { clamav: "ClamAV", kesl: "Kaspersky (KESL)", eset: "ESET" };', 'UPDATE_SOURCES(e.engine_type)',
                   "کنسول مدیریت ESET (ESET PROTECT)", "Build an ESET update package", "mirror/eset_upd/LinuxServer"):
        assert needle in app, needle
    guide = (ROOT / "backend" / "app" / "admin_guide.js").read_text(encoding="utf-8")
    for needle in ("http://127.0.0.1:8447/eset", "--updateServer http://update.eset.com/eset_upd/serverlinux",
                   "«ESET فایل‌های این بسته را نپذیرفت»", "**ESET PROTECT** (ESET)", "ESET Mirror Tool"):
        assert needle in guide, needle
    assert "## ESET for Linux (2.9.2)" in (ROOT / "docs" / "AV-UPDATES.md").read_text(encoding="utf-8")
    assert "# Upgrading to 2.9.2" in (ROOT / "docs" / "UPGRADE.md").read_text(encoding="utf-8")
