"""2.8.2: native ESET for Linux driver (ESET Server Security / Endpoint Antivirus 8.x-13.x).

The scan outputs below are real ``cls`` 1.6.0.0 outputs from ESET Server Security 13.2.53.0 on Saeed's test kiosk
(2026-12-12). Before 2.8.2 the preset ran ``odscan --clean-mode=none`` (unknown option, rc 2: every scan an error),
looked for ``threat="..."`` (cls prints ``result="..."``) and ESET real-time protection deleted the EICAR test file
in the scratch area before Kiosk-MAV could scan, quarantine and report it.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from backend.app.scanners import eset_scanner as es
from backend.app.scanners.base import EICAR_TEST_STRING, ScanVerdict
from backend.app.scanners.presets import ENGINE_PRESETS

ROOT = Path(__file__).resolve().parents[1]

HEADER = """
ECLS Command-line scanner, version 1.6.0.0, Copyright (c) 1992-2026 ESET, spol. s r. o. All rights reserved.
Module loader, version 1088 (20250708), build 1162
Module perseus, version 1641 (20261029), build 2513
Module scanner, version 34312 (20261211), build 71689
Module archiver, version 1364.1 (20261118), build 1497
Module advheur, version 1241 (20261105), build 1281
Module pegasus, version 29439 (20261211), build 46872

Command line: --clean-mode=none --no-quarantine {path}

Scan started at:   Sat 12 Dec 2026 11:42:05 AM +0330
"""
CLEAN_OUT = HEADER + """
Scan completed at: Sat 12 Dec 2026 11:39:04 AM +0330
Scan time:         0 sec (0:00:00)
Total:             files - 1, objects 1
Detected:          files - 0, objects 0
Cleaned:           files - 0, objects 0
"""
EICAR_OUT = HEADER + """name="/var/lib/kiosk-mav/scratch/zz_eicar_test.com", result="Eicar test file", action="retained", info=""

Scan completed at: Sat 12 Dec 2026 11:42:05 AM +0330
Scan time:         0 sec (0:00:00)
Total:             files - 1, objects 1
Detected:          files - 1, objects 1
Cleaned:           files - 0, objects 0
"""
GONE_OUT = HEADER + """name="/tmp/kt/e.com", result="", action="", info="unable to open"

Scan completed at: Sat 12 Dec 2026 11:39:31 AM +0330
Scan time:         0 sec (0:00:00)
Total:             files - 1, objects 0
Detected:          files - 0, objects 0
Cleaned:           files - 0, objects 0
"""


# ------------------------------------------------------------------------------------------ output parsing
def test_clean_needs_exit_zero_and_explicit_counters():
    assert es.parse_scan_output(0, CLEAN_OUT)[0] == ScanVerdict.CLEAN
    assert es.parse_scan_output(0, "")[0] == ScanVerdict.ERROR  # no summary: never clean
    assert es.parse_scan_output(0, HEADER + "Total:             files - 0, objects 0\nDetected: files - 0, objects 0")[0] == ScanVerdict.ERROR
    assert es.parse_scan_output(0, HEADER + "Total:             files - 1, objects 1\n")[0] == ScanVerdict.ERROR  # no detection counter
    assert es.parse_scan_output(100, "error")[0] == ScanVerdict.ERROR
    assert es.parse_scan_output(2, "Unknown option '--clean-mode=none'")[0] == ScanVerdict.ERROR  # the 2.8.1 odscan failure


def test_detection_takes_the_result_field_as_threat_name():
    v, threat, details = es.parse_scan_output(50, EICAR_OUT)
    assert v == ScanVerdict.INFECTED and threat == "Eicar test file" and "Eicar test file" in details
    # rc 1 (ESET says it cleaned the object) is still a detection
    assert es.parse_scan_output(1, EICAR_OUT)[0] == ScanVerdict.INFECTED
    # a detection line wins even with a confusing exit code
    assert es.parse_scan_output(0, EICAR_OUT)[0] == ScanVerdict.INFECTED
    # no detail line, only the counter
    assert es.parse_scan_output(50, HEADER + "Detected:          files - 1, objects 1")[1] == "ESET.Detected"


def test_unscanned_file_is_an_error_or_quarantined_and_names_real_time_protection():
    v, _t, details = es.parse_scan_output(10, GONE_OUT, "error", file_exists=False)
    assert v == ScanVerdict.ERROR and "real-time protection" in details and "unable to open" in details
    v, t, _d = es.parse_scan_output(10, GONE_OUT, "infected")
    assert v == ScanVerdict.INFECTED and t == "ESET.NotScanned"
    pw = HEADER + 'name="/x/a.zip", result="", action="", info="archive is password protected"\nTotal: files - 1, objects 0\n'
    v, _t, details = es.parse_scan_output(10, pw)
    assert v == ScanVerdict.ERROR and "password protected" in details and "real-time" not in details


def test_version_header():
    cls_ver, engine, when = es.parse_version(CLEAN_OUT)
    assert (cls_ver, engine) == ("1.6.0.0", "34312")
    assert when is not None and (when.year, when.month, when.day) == (2026, 12, 11)
    # `cls --version` alone gives no module versions (it also exits with 100)
    assert es.parse_version("/opt/eset/efs/sbin/cls/cls 1.6.0.0")[:2] == ("1.6.0.0", "")


# ------------------------------------------------------------------------------------------ options
def test_report_only_options_are_always_there():
    for cfg in ({}, {"clean_mode": "delete", "args": ["--clean-mode=delete"]}, ENGINE_PRESETS["eset"]["defaults"]["config"]):
        args = es.build_args(cfg)
        assert args[:5] == es.FORCED_ARGS
        assert "--clean-mode=delete" not in args and "--quarantine" not in args
        assert all(a.startswith("--") for a in args)


def test_settings_map_to_cls_options_and_numbers_are_clamped():
    a = es.build_args({"scan_archives": False, "heuristics": "false", "detect_unwanted": True, "detect_unsafe": 1,
                       "max_object_mb": 100, "max_archive_level": 999, "archive_timeout_seconds": 30})
    assert "--no-arch" in a and "--no-heur" in a and "--unwanted" in a and "--unsafe" in a
    assert "--max-obj-size=100" in a
    assert not any(x.startswith(("--max-arch-level", "--scan-timeout")) for x in a)  # archives off
    b = es.build_args({"max_archive_level": 999, "archive_timeout_seconds": 30, "max_archive_file_mb": "abc"})
    assert "--max-arch-level=20" in b and "--scan-timeout=30" in b and not any(x.startswith("--max-arch-size") for x in b)
    d = es.build_args({})
    assert "--arch" in d and "--heur" in d and "--adv-heur" in d and "--no-unwanted" in d and "--suspicious" in d


def test_legacy_odscan_engines_move_to_cls():
    assert es.resolve_cls("/opt/eset/efs/bin/odscan") == "/opt/eset/efs/sbin/cls/cls"
    assert es.resolve_cls("/opt/eset/eea/bin/odscan") == "/opt/eset/eea/sbin/cls/cls"
    assert es.resolve_cls("/opt/eset/eea/sbin/cls/cls") == "/opt/eset/eea/sbin/cls/cls"
    assert es.resolve_cls("auto") in es.CLS_PATHS and es.resolve_cls(None) in es.CLS_PATHS


def test_preset_fields_are_the_driver_settings():
    p = ENGINE_PRESETS["eset"]
    assert p["category"] == "native"
    keys = {f["key"] for f in p["fields"]}
    assert keys == set(es.DEFAULTS)
    assert p["defaults"]["config"] == es.DEFAULTS
    for f in p["fields"]:
        assert f.get("label_fa"), f["key"]  # every setting is explained in Persian too
        if f["type"] == "select":
            assert set(f["option_labels"]) == set(f["options"])
    from backend.app.scanners.cli_scanner import BUILTIN_SCANNER_BINARIES

    assert set(es.CLS_PATHS) <= BUILTIN_SCANNER_BINARIES


def test_registry_builds_the_native_driver_for_an_old_row():
    from backend.app.db import ScannerEngine
    from backend.app.scanners.registry import build_scanner_instance

    row = ScannerEngine(id=4, name="ESET Server Security for Linux", engine_type="eset", enabled=True, required=False,
                        max_file_size_mb=0, oversize_policy="skip_with_log", timeout_seconds=300, max_db_age_hours=72,
                        config_json=json.dumps({"binary_path": "/opt/eset/efs/bin/odscan"}))
    s = build_scanner_instance(row)
    assert isinstance(s, es.EsetScanner)
    assert s._cls() == "/opt/eset/efs/sbin/cls/cls"


# ------------------------------------------------------------------------------------------ driver with a fake cls
FAKE_CLS = r"""#!/bin/sh
for a in "$@"; do last="$a"; done
for a in "$@"; do case "$a" in --clean-mode=none|--no-quarantine) ;; --clean-mode=*|--quarantine) echo "unsafe option $a"; exit 100;; esac; done
cat <<EOF
ECLS Command-line scanner, version 1.6.0.0, Copyright (c) 1992-2026 ESET, spol. s r. o. All rights reserved.
Module scanner, version 34312 (DATE), build 71689
EOF
if [ ! -r "$last" ]; then
  printf 'name="%s", result="", action="", info="unable to open"\n' "$last"
  echo "Total:             files - 1, objects 0"; echo "Detected:          files - 0, objects 0"; exit 10
fi
if grep -q EICAR-STANDARD-ANTIVIRUS-TEST-FILE "$last"; then
  printf 'name="%s", result="Eicar test file", action="retained", info=""\n' "$last"
  echo "Total:             files - 1, objects 1"; echo "Detected:          files - 1, objects 1"; exit 50
fi
echo "Total:             files - 1, objects 1"; echo "Detected:          files - 0, objects 0"; exit 0
"""


@pytest.fixture
def fake_cls(tmp_path, monkeypatch):
    from datetime import datetime, timezone

    def make(date: str | None = None) -> Path:
        d = date or datetime.now(timezone.utc).strftime("%Y%m%d")
        p = tmp_path / "bin" / "cls"
        p.parent.mkdir(exist_ok=True)
        p.write_text(FAKE_CLS.replace("DATE", d), encoding="utf-8")
        p.chmod(0o755)
        return p

    monkeypatch.setenv("KIOSK_MAV_DEV_MODE", "1")
    monkeypatch.setenv("KIOSK_MAV_EXTRA_BIN_DIR", str(tmp_path / "bin"))
    from backend.app import privileged

    monkeypatch.setattr(privileged, "HELPER_SOCKET", str(tmp_path / "no-helper.sock"))
    es.clear_info_cache()
    return make


def _scanner(path: Path, **cfg) -> es.EsetScanner:
    return es.EsetScanner(engine_id=9, name="ESET", engine_type="eset", config={"binary_path": str(path), **cfg},
                          required=True, max_file_size_mb=0, oversize_policy="skip_with_log", timeout_seconds=30,
                          max_db_age_hours=72)


@pytest.mark.skipif(sys.platform == "win32", reason="shell fake")
def test_scan_clean_eicar_and_vanished_file(fake_cls, tmp_path, monkeypatch):
    from backend.app import privileged

    monkeypatch.setattr(privileged, "LEGACY_COMMANDS", {})  # no helper at all
    s = _scanner(fake_cls())
    clean = tmp_path / "a.txt"
    clean.write_text("hello")
    eicar = tmp_path / "e.com"
    eicar.write_text(EICAR_TEST_STRING)
    assert s.scan_file(clean).verdict == ScanVerdict.CLEAN
    r = s.scan_file(eicar)
    assert r.verdict == ScanVerdict.INFECTED and r.threat_name == "Eicar test file"
    gone = s.scan_file(tmp_path / "deleted-by-rtp.com")
    assert gone.verdict == ScanVerdict.ERROR and "real-time protection" in gone.details
    assert _scanner(fake_cls(), unscanned_action="infected").scan_file(tmp_path / "x.com").verdict == ScanVerdict.INFECTED


@pytest.mark.skipif(sys.platform == "win32", reason="shell fake")
def test_health_reads_the_detection_engine_date_and_staleness(fake_cls, monkeypatch):
    from backend.app import privileged

    monkeypatch.setattr(privileged, "LEGACY_COMMANDS", {})
    h = _scanner(fake_cls()).check_health()
    assert h.healthy and "detection engine 34312" in h.db_version and "no root helper" in h.message
    old = _scanner(fake_cls("20200101")).check_health()
    assert not old.healthy and old.status == "degraded" and "ESET database is stale" in old.message
    missing = _scanner(Path("/opt/eset/eea/sbin/cls/cls-not-there")).check_health()
    assert not missing.healthy


@pytest.mark.skipif(sys.platform == "win32", reason="shell fake")
def test_health_uses_licence_and_exclusions_from_the_helper(fake_cls, monkeypatch):
    base = {"installed": True, "product": "efs", "version": "13.2.53.0", "service": "active", "managed": False,
            "license": {"status": "Activated", "validity": "2027-01-06", "expired": False},
            "exclusions": {"ok": True, "missing": [], "wanted": ["/var/lib/kiosk-mav/scratch/*"]}}
    cls = fake_cls()
    for info, healthy, needle in (
        (base, True, "is healthy"),
        ({**base, "license": {"status": "Not activated"}}, False, "ESET is not activated"),
        ({**base, "license": {"status": "Activated", "validity": "2020-01-01", "expired": True}}, False, "licence expired"),
        ({**base, "exclusions": {"ok": False, "missing": ["/var/lib/kiosk-mav/scratch/*"]}}, False, "does not exclude"),
        ({**base, "service": "inactive"}, True, "ESET service is inactive"),
    ):
        monkeypatch.setattr(es, "helper_info", lambda force=False, _i=info: _i)
        h = _scanner(cls).check_health()
        assert h.healthy is healthy and needle in h.message, (info, h.message)
    # the exclusion check can be turned off by the admin
    monkeypatch.setattr(es, "helper_info", lambda force=False: {**base, "exclusions": {"ok": False, "missing": ["x"]}})
    assert _scanner(cls, require_rtp_exclusions=False).check_health().healthy


# ------------------------------------------------------------------------------------------ root helper
def _load(path: Path, name: str):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def test_helperd_eset_operations():
    h = _load(ROOT / "system" / "bin" / "kiosk-mav-helperd", "kmav_helperd_eset")
    assert h.check_request("eset.info", [], None) is None
    assert h.check_request("eset.info", ["x"], None)
    assert h.check_request("eset.exclusions", ["apply"], None) is None
    assert h.check_request("eset.exclusions", ["remove"], None) is None
    assert h.check_request("eset.exclusions", ["/etc"], None)
    assert h.check_request("eset.exclusions", [], None)
    assert h.check_request("eset.update", [], None) is None
    assert h.check_request("eset.update", ["--perform-app-update"], None)
    assert h.OPS["eset.exclusions"][0][0] == "/usr/local/libexec/kiosk-mav/eset-wrapper"


def _xml(entries: list[tuple[str, str]]) -> str:
    items = "".join(f'<ITEM NAME="{i}"><NODE NAME="Path" TYPE="string" VALUE="{p}" /><NODE NAME="Description" TYPE="string" VALUE="{d}" /></ITEM>'
                    for i, (p, d) in enumerate(entries, 1))
    return ('<?xml version="1.0"?><ESET><PRODUCT NAME="efs_unix" VERSION="13.2.53"><ITEM NAME="Settings">'
            '<ITEM NAME="ExclusionsManagement"><ITEM NAME="PerformanceExclusions" DELETE="1">' + items +
            '</ITEM><ITEM NAME="DetectionExclusions" DELETE="1" /></ITEM>'
            '<ITEM NAME="LiveGrid"><NODE NAME="LiveGridEnabled" TYPE="number" VALUE="1" /></ITEM></ITEM></PRODUCT></ESET>')


FAKE_CFG = r"""#!/usr/bin/env python3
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


@pytest.mark.skipif(sys.platform == "win32", reason="needs a POSIX executable")
def test_wrapper_adds_and_removes_only_its_own_exclusions(tmp_path, monkeypatch):
    w = _load(ROOT / "system" / "libexec" / "eset-wrapper", "kmav_eset_wrapper")
    root = tmp_path / "opt" / "eset" / "efs"
    (root / "sbin").mkdir(parents=True)
    cfg = root / "sbin" / "cfg"
    cfg.write_text(FAKE_CFG.replace("#!/usr/bin/env python3", f"#!{sys.executable}"), encoding="utf-8")
    cfg.chmod(0o755)
    (root / "sbin" / "cfg.xml").write_text(_xml([("/srv/backup/*", "admin's own"), ("/var/lib/kiosk-mav/*", "Kiosk-MAV work area (old)")]),
                                           encoding="utf-8")
    conf = tmp_path / "config.yaml"
    conf.write_text("paths:\n  data_dir: /var/lib/kiosk-mav\n  scratch_dir: /data/kmav/scratch\n  mount_root: /run/kiosk-mav/mounts\n"
                    "policy:\n  scratch_dir: /should/not/count\n", encoding="utf-8")
    monkeypatch.setattr(w, "product", lambda: ("efs", str(root), "ESET Server Security for Linux"))
    monkeypatch.setattr(w, "CONFIG_FILE", str(conf))
    monkeypatch.setattr(w, "BACKUP_DIR", str(tmp_path / "backups"))
    monkeypatch.setattr(w, "BACKUP_FILE", str(tmp_path / "backups" / "eset-config-before-kiosk-mav.xml"))
    monkeypatch.setattr(w, "ENV", {**w.ENV, "PATH": os.environ.get("PATH", "")})

    assert w.wanted_patterns() == ["/data/kmav/scratch/*", "/run/kiosk-mav/mounts/*", "/var/lib/kiosk-mav/staging/*"]

    def current() -> list[tuple[str, str]]:
        return w.entries(w.perf_node(ET.parse(root / "sbin" / "cfg.xml")))

    assert w.cmd_exclusions("apply") == 0
    paths = [p for p, _d in current()]
    assert paths[0] == "/srv/backup/*"  # the admin's own exclusion is kept, first
    assert "/var/lib/kiosk-mav/*" not in paths  # an older Kiosk-MAV entry is replaced
    assert set(paths[1:]) == set(w.wanted_patterns())
    assert (tmp_path / "backups" / "eset-config-before-kiosk-mav.xml").is_file()
    other = ET.parse(root / "sbin" / "cfg.xml").getroot().find(".//NODE[@NAME='LiveGridEnabled']")
    assert other is not None and other.get("VALUE") == "1"  # every other setting stays
    before = (root / "sbin" / "cfg.xml").read_bytes()
    assert w.cmd_exclusions("apply") == 0
    assert (root / "sbin" / "cfg.xml").read_bytes() == before  # idempotent: nothing imported again
    assert w.cmd_exclusions("remove") == 0
    assert current() == [("/srv/backup/*", "admin's own")]


def test_wrapper_never_excludes_shallow_or_odd_folders(tmp_path, monkeypatch):
    w = _load(ROOT / "system" / "libexec" / "eset-wrapper", "kmav_eset_wrapper2")
    conf = tmp_path / "config.yaml"
    conf.write_text("paths:\n  scratch_dir: /\n  staging_local_dir: /var\n  mount_root: /run/../etc/x\n", encoding="utf-8")
    monkeypatch.setattr(w, "CONFIG_FILE", str(conf))
    assert w.wanted_patterns() == []
    conf.write_text("paths:\n  scratch_dir: \"/var/lib/kiosk mav/x\"\n  mount_root: '/srv/kmav/mounts'  # comment\n", encoding="utf-8")
    # a path with a space is dropped (never cut short to /var/lib/kiosk); quotes and comments are handled
    assert w.wanted_patterns() == ["/srv/kmav/mounts/*", "/var/lib/kiosk-mav/staging/*"]
    assert w.main(["--exclusions", "anything"]) in (1, 64)


def test_install_harden_and_uninstall_ship_the_wrapper():
    install = (ROOT / "system" / "deploy" / "install-system.sh").read_text(encoding="utf-8")
    assert "/system/libexec/eset-wrapper\" /usr/local/libexec/kiosk-mav/eset-wrapper" in install
    assert "eset-wrapper" in (ROOT / "system" / "bin" / "kiosk-mav-ctl").read_text(encoding="utf-8")
    assert "eset-wrapper --exclusions remove" in (ROOT / "uninstall.sh").read_text(encoding="utf-8")
    from backend.app.hardening import HELPERS

    assert "/usr/local/libexec/kiosk-mav/eset-wrapper" in HELPERS


def test_guide_explains_eset_in_both_languages():
    text = (ROOT / "backend" / "app" / "admin_guide.js").read_text(encoding="utf-8")
    assert 'id: "eset"' in text and 'id: "p-eset-deleted"' in text
    assert "مستثنا کردن محل کار کیوسک از محافظت بلادرنگ ESET" in text
    assert "Exclude the kiosk work area from ESET real-time protection" in text
    app = (ROOT / "frontend" / "app.js").read_text(encoding="utf-8")
    assert "/eset-exclusions" in app and "esetNeedsExclusion" in app
