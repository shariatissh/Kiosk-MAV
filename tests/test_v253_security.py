"""2.5.3: kernel check fix, hardening baseline, software inventory, offline OSV vulnerability assessment on the
central console, and the "new Kiosk-MAV release needed" verdict."""

from __future__ import annotations

import gzip
import json
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from backend.app import hardening, hostsec, inventory
from backend.app.central import vulndb
from backend.app.config import get_config_manager

ROOT = Path(__file__).resolve().parents[1]


# ------------------------------------------------------------------------------------------------ kernel check
def _gz(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(path, "wt") as f:
        f.write(text)


def test_ubuntu_signed_stub_changelog_no_longer_hides_the_real_one(tmp_path):
    """The 2.5.2 bug: linux-image (linux-signed) has only "Main version"; the CVE list is in linux-modules."""
    rel = "7.0.0-44-generic"
    _gz(tmp_path / f"linux-image-{rel}/changelog.Debian.gz",
        "linux-signed (7.0.0-44.44) resolute; urgency=medium\n\n  * Main version: 7.0.0-44.44\n")
    _gz(tmp_path / f"linux-modules-{rel}/changelog.Debian.gz",
        "linux (7.0.0-44.44) resolute; urgency=medium\n  * scsi: core: fix CDL probe (CVE-2026-98232)\n  * CVE-2026-1111\n")
    text = hostsec._changelog_text(rel, tmp_path)
    st = hostsec.kernel_usb_cve_status(rel, changelog=text)
    assert st["ok"] and st["verified"] and st["findings"][0]["state"] == "patched"


def test_stub_only_is_unknown_not_unpatched(tmp_path):
    rel = "7.0.0-44-generic"
    _gz(tmp_path / f"linux-image-{rel}/changelog.Debian.gz", "linux-signed (7.0.0-44.44)\n  * Main version: 7.0.0-44.44\n")
    st = hostsec.kernel_usb_cve_status(rel, changelog=hostsec._changelog_text(rel, tmp_path))
    assert st["findings"][0]["state"] == "unknown"
    assert st["ok"] and not st["verified"] and "could not be checked" in st["advice"]
    st2 = hostsec.kernel_usb_cve_status(rel, changelog="")
    assert st2["findings"][0]["state"] == "unknown"


def test_real_changelog_without_the_fix_is_vulnerable(tmp_path):
    rel = "6.8.0-50-generic"
    _gz(tmp_path / f"linux-modules-{rel}/changelog.Debian.gz", "linux (6.8.0-50.51)\n  * CVE-2025-0001 other\n")
    st = hostsec.kernel_usb_cve_status(rel, changelog=hostsec._changelog_text(rel, tmp_path))
    assert not st["ok"] and st["findings"][0]["state"] == "vulnerable" and "CVE-2026-98232" in st["advice"]


# ------------------------------------------------------------------------------------------------ hardening
def _fake_host(root: Path) -> None:
    (root / "etc/sysctl.d").mkdir(parents=True)
    conf = (ROOT / "system/sysctl/80-kiosk-mav-hardening.conf").read_text()
    (root / "etc/sysctl.d/80-kiosk-mav-hardening.conf").write_text(conf)
    for k, v in hardening.parse_sysctl_conf(conf).items():
        p = root / "proc/sys" / k.replace(".", "/")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(v + "\n")
    (root / "etc/udev/rules.d").mkdir(parents=True)
    (root / "etc/udev/rules.d/99-kiosk-mav-usb.rules").write_text((ROOT / "system/udev/99-kiosk-mav-usb.rules").read_text())
    for h in hardening.HELPERS:
        p = root / h.lstrip("/")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("#!/bin/sh\n")
        p.chmod(0o755)
    (root / "etc/kiosk-mav/credentials").mkdir(parents=True)
    (root / "etc/kiosk-mav/credentials").chmod(0o700)
    (root / "sys/module/apparmor/parameters").mkdir(parents=True)
    (root / "sys/module/apparmor/parameters/enabled").write_text("Y\n")
    (root / "etc/ssh").mkdir(parents=True)
    (root / "etc/ssh/sshd_config").write_text("Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\n")


def _by_id(results):
    return {r["id"]: r for r in results}


def test_hardening_baseline_passes_and_detects_drift(tmp_path):
    root = tmp_path / "host"
    _fake_host(root)
    units = {"kiosk-mav-helperd": "active", "kiosk-mav-net-guard": "inactive", "usbguard": "active", "ssh": "active"}
    ctx = hardening.Ctx(root, role="kiosk", systemctl=units.get)
    k = {"kernel": "6.8.0-90-generic", "findings": [{"cve": "CVE-2026-98232", "name": "USB2Shell", "state": "patched"}],
         "usb_authorization": {"usbguard_active": True, "approved_media_mode": False}}
    r = _by_id(hardening.run_checks(ctx, kernel=k))
    for cid in ("sysctl_file", "sysctl_live", "udev_media_rule", "services", "usbguard", "kernel_usb_cves",
                "reboot_pending", "apparmor", "ssh", "no_v1_sudoers"):
        assert r[cid]["state"] == "pass", (cid, r[cid])
    assert r["usb_deny_before_bind"]["state"] == "fail" and r["usb_deny_before_bind"]["category"] == "recommended"
    assert r["app_code_readonly"]["state"] == "na"  # fake root: not judged
    # every result has both languages, and a failed one carries its fix and command
    assert all(set(x["title"]) == {"fa", "en"} for x in r.values())

    # drift: a sysctl changed at run time, the udev rule edited, a helper made group-writable, sudoers back,
    # SSH allows root with a password, a reboot is pending
    (root / "proc/sys/kernel/kptr_restrict").write_text("0\n")
    (root / "etc/udev/rules.d/99-kiosk-mav-usb.rules").write_text("# emptied\n")
    (root / "usr/local/bin/kiosk-mav-mount").chmod(0o775)
    (root / "etc/sudoers.d").mkdir(parents=True)
    (root / "etc/sudoers.d/kiosk-mav").write_text("kiosk-mav ALL=(ALL) NOPASSWD: ALL\n")
    (root / "etc/ssh/sshd_config.d").mkdir()
    (root / "etc/ssh/sshd_config.d/10-x.conf").write_text("PermitRootLogin yes\n")  # Include comes first: wins
    (root / "var/run").mkdir(parents=True)
    (root / "var/run/reboot-required").write_text("")
    k2 = dict(k, findings=[{"cve": "CVE-2026-98232", "name": "USB2Shell", "state": "vulnerable"}])
    r = _by_id(hardening.run_checks(ctx, kernel=k2))
    assert r["sysctl_live"]["state"] == "fail" and "kernel.kptr_restrict=0" in r["sysctl_live"]["observed"]
    assert r["udev_media_rule"]["state"] == "fail"
    assert r["helpers_root_owned"]["state"] == "fail" and "kiosk-mav-mount" in r["helpers_root_owned"]["observed"]
    assert r["no_v1_sudoers"]["state"] == "fail" and r["no_v1_sudoers"]["severity"] == "critical"
    assert r["ssh"]["state"] == "fail" and "PermitRootLogin yes" in r["ssh"]["observed"]
    assert r["reboot_pending"]["state"] == "fail"
    assert r["kernel_usb_cves"]["state"] == "fail"
    assert r["sysctl_live"]["command"] == "sudo kiosk-mav-ctl harden" and r["sysctl_live"]["fix"]["fa"]
    s = hardening.summary(list(r.values()))
    assert s["critical"] >= 2 and hardening.worst(list(r.values())) == "critical"
    facts = hardening.compact(list(r.values()))
    assert len(json.dumps(facts, ensure_ascii=False)) < 24 * 1024


def test_usb_checks_do_not_apply_to_a_console(tmp_path):
    root = tmp_path / "host"
    _fake_host(root)
    r = _by_id(hardening.run_checks(hardening.Ctx(root, role="central", systemctl=lambda u: None),
                                    kernel={"findings": [], "usb_authorization": {}}))
    assert r["usbguard"]["state"] == r["udev_media_rule"]["state"] == r["kernel_usb_cves"]["state"] == "na"


def test_sysctl_file_has_sysrq_and_ctl_has_harden():
    assert hardening.parse_sysctl_conf((ROOT / "system/sysctl/80-kiosk-mav-hardening.conf").read_text())["kernel.sysrq"] == "0"
    ctl = (ROOT / "system/bin/kiosk-mav-ctl").read_text()
    assert "\n  harden)" in ctl and "host-check [--json]" in ctl


# ------------------------------------------------------------------------------------------------ inventory
DPKG = """Package: linux-modules-7.0.0-44-generic
Status: install ok installed
Architecture: amd64
Source: linux
Version: 7.0.0-44.44

Package: linux-image-7.0.0-44-generic
Status: install ok installed
Architecture: amd64
Source: linux-signed (7.0.0-44.44)
Version: 7.0.0-44.44

Package: linux-modules-6.8.0-40-generic
Status: install ok installed
Source: linux
Version: 6.8.0-40.40

Package: ntfs-3g
Status: install ok installed
Version: 1:2022.10.3-1.2ubuntu3
Description: read/write NTFS driver
 continuation line: Package: fake

Package: libssl3t64
Status: install ok installed
Source: openssl
Version: 3.0.13-0ubuntu3.4

Package: removed-thing
Status: deinstall ok config-files
Version: 1.0
"""


def _fake_inventory_root(tmp_path: Path) -> Path:
    root = tmp_path / "inv"
    (root / "etc").mkdir(parents=True)
    (root / "var/lib/dpkg").mkdir(parents=True)
    (root / "etc/os-release").write_text('ID=ubuntu\nVERSION_ID="26.04"\nVERSION_CODENAME=resolute\nPRETTY_NAME="Ubuntu 26.04 LTS"\n')
    (root / "var/lib/dpkg/status").write_text(DPKG)
    return root


def test_inventory_reads_dpkg_and_marks_use(tmp_path):
    inv = inventory.collect(_fake_inventory_root(tmp_path), kernel="7.0.0-44-generic", with_python=False)
    pk = {p["name"]: p for p in inventory.expand(inv)}
    assert "removed-thing" not in pk and "fake" not in pk
    assert pk["linux-modules-7.0.0-44-generic"]["use"] == "running_kernel"
    assert pk["linux-image-7.0.0-44-generic"]["source"] == "linux-signed"
    assert pk["linux-modules-6.8.0-40-generic"]["use"] == "old_kernel"
    assert pk["ntfs-3g"]["use"] == "media" and pk["libssl3t64"]["use"] == "network"
    assert inv["os"]["version_id"] == "26.04" and inv["hash"] == inventory.inventory_hash(inv)
    assert any(b["name"] == "@xterm/xterm" for b in inv["bundled"])


# ------------------------------------------------------------------------------------------------ versions + OSV
def test_version_comparison():
    assert vulndb.dpkg_cmp("7.0.0-44.44", "7.0.0-45.45") < 0
    assert vulndb.dpkg_cmp("1.0~rc1", "1.0") < 0 and vulndb.dpkg_cmp("1:1.0", "9.0") > 0
    assert vulndb.dpkg_cmp("3.0.13-0ubuntu3.4", "3.0.13-0ubuntu3.10") < 0
    assert vulndb.pep440_cmp("2.32.3", "2.32.10") < 0 and vulndb.pep440_cmp("1.0", "1.0.0") == 0
    assert vulndb.pep440_cmp("1.0rc1", "1.0") < 0 and vulndb.pep440_cmp("1.0.post1", "1.0") > 0
    assert vulndb.semver_cmp("6.0.0-beta.1", "6.0.0") < 0
    assert vulndb.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8


# a fixed date would turn "stale" (vuln_feed_max_age_days) as time passes and fail this test on its own
def _FRESH() -> str:  # three days ago: recent enough to never be stale, old enough for "newer file" tests
    return (datetime.now(timezone.utc) - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _osv(id_, eco, name, events, sev=None, cves=()):
    rec = {"id": id_, "modified": _FRESH(), "summary": f"{name} issue", "aliases": list(cves),
           "affected": [{"package": {"ecosystem": eco, "name": name}, "ranges": [{"type": "ECOSYSTEM", "events": events}]}]}
    if sev:
        rec["severity"] = sev
    return rec


def _feed_zip(path: Path, recs: list[dict]) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        for r in recs:
            zf.writestr(f"{r['id']}.json", json.dumps(r))
    return path


RECS = [
    _osv("UBUNTU-CVE-2026-1", "Ubuntu:26.04:LTS", "linux", [{"introduced": "0"}, {"fixed": "7.0.0-46.46"}],
         [{"type": "Ubuntu", "score": "high"}], ["CVE-2026-0001"]),
    _osv("UBUNTU-CVE-2026-2", "Ubuntu:26.04:LTS", "linux", [{"introduced": "0"}], [{"type": "Ubuntu", "score": "medium"}], ["CVE-2026-0002"]),
    _osv("UBUNTU-CVE-2026-3", "Ubuntu:26.04:LTS", "openssl", [{"introduced": "0"}, {"fixed": "3.0.13-0ubuntu3.2"}],
         [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}], ["CVE-2026-0003"]),  # already fixed
    _osv("UBUNTU-CVE-2026-4", "Ubuntu:Pro:26.04:LTS", "ntfs-3g", [{"introduced": "0"}, {"fixed": "1:2022.10.3-1.2ubuntu3+esm1"}]),
    _osv("UBUNTU-CVE-2026-5", "Ubuntu:24.04:LTS", "ntfs-3g", [{"introduced": "0"}, {"fixed": "1:9"}]),  # other release
    _osv("GHSA-aaaa", "PyPI", "Jinja2", [{"introduced": "0"}, {"fixed": "3.1.6"}], [{"type": "CVSS_V3",
         "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}], ["CVE-2026-0009"]),
    _osv("KMAV-2026-1", "Kiosk-MAV", "kiosk-mav", [{"introduced": "2.5.0"}, {"fixed": "2.5.3"}], [{"type": "Ubuntu", "score": "high"}]),
    _osv("NUGET-x", "NuGet", "Foo", [{"introduced": "0"}]),
]


def test_osv_index_and_evaluation_classify_fix_paths(tmp_path, env_ctx):
    feed = _feed_zip(tmp_path / "all.zip", RECS)
    info = vulndb.describe_feed(feed)
    assert info["records"] == 7 and info["families"]["ubuntu"] == 5 and "nuget" not in info["families"]
    inv = inventory.collect(_fake_inventory_root(tmp_path), kernel="7.0.0-44-generic", with_python=False)
    inv["bundled"] = [{"ecosystem": "PyPI", "name": "jinja2", "version": "3.1.4"}]
    inv["kiosk_mav"] = "2.5.2"
    idx = vulndb.build_index([feed], vulndb.wanted_from_inventories([inv]))
    assert not any("ntfs-3g" in k for k in idx["entries"] if k.startswith("ubuntu|26.04"))  # Pro left out by default
    from backend.app.central import vulnscan

    findings, summ = vulnscan.evaluate_inventory(inv, idx)
    by = {(f["package"], f["version"]): f for f in findings}
    kern = by[("linux", "7.0.0-44.44")]
    assert kern["use"] == "running_kernel" and kern["fixed"] == "7.0.0-46.46" and kern["unfixed"] == 1
    assert set(kern["cves"]) == {"CVE-2026-0001", "CVE-2026-0002"} and kern["fix_path"] == "os_update"
    assert sorted(kern["binaries"]) == ["linux-modules-7.0.0-44-generic"]
    old = by[("linux", "6.8.0-40.40")]
    assert old["use"] == "old_kernel"
    assert ("openssl", "3.0.13-0ubuntu3.4") not in by  # fixed version already installed
    jin = by[("jinja2", "3.1.4")]
    assert jin["fix_path"] == "kiosk_mav_release" and jin["severity"] == "critical" and jin["fixed"] == "3.1.6"
    km = by[("kiosk-mav", "2.5.2")]
    assert km["fix_path"] == "kiosk_mav_upgrade" and km["fixed"] == "2.5.3"
    assert summ["action_needed"] >= 2 and "linux" in summ["action_top"]
    assert {c["package"] for c in summ["release_needed"]} == {"jinja2", "kiosk-mav"}
    # an old kernel alone never makes "action needed"
    assert old["fixed"] and summ["action_needed"] == 3  # running kernel, jinja2, kiosk-mav; not the old 6.8 kernel
    # Ubuntu Pro fixes are counted when the organisation has Pro
    idx2 = vulndb.build_index([feed], vulndb.wanted_from_inventories([inv]), include_pro=True)
    f2, _ = vulnscan.evaluate_inventory(inv, idx2)
    assert any(f["package"] == "ntfs-3g" for f in f2)


def test_monitor_hardening_alert_severity(env_ctx):
    from backend.app.central import monitor
    from backend.app.db import CentralAlert, CentralDevice, get_session_factory

    get_config_manager().update_section("deployment", {"role": "central"})
    db = get_session_factory()()
    dev = CentralDevice(device_id="kmav-0000bbbb", name="Hardened?", status="active")
    db.add(dev)
    db.commit()
    facts = {"hardening": [{"id": "sysctl_live", "state": "fail", "severity": "warning"},
                           {"id": "secure_boot", "state": "fail", "severity": "info"},
                           {"id": "kernel_usb_cves", "state": "fail", "severity": "critical"}]}
    monitor.evaluate(db, dev, facts, {})
    monitor.commit(db)
    a = db.query(CentralAlert).filter(CentralAlert.device_pk == dev.id, CentralAlert.kind == "hardening").one()
    assert a.severity == "warning" and json.loads(a.detail_json)["checks"] == ["sysctl_live"]
    facts["hardening"].append({"id": "helpers_root_owned", "state": "fail", "severity": "critical"})
    monitor.evaluate(db, dev, facts, {})
    monitor.commit(db)
    db.refresh(a)
    assert a.severity == "critical"
    monitor.evaluate(db, dev, {"hardening": [{"id": "sysctl_live", "state": "pass", "severity": "warning"}]}, {})
    monitor.commit(db)
    db.refresh(a)
    assert a.status == "resolved"
    db.close()


# ------------------------------------------------------------------------------------------------ end to end
def test_device_reports_and_console_assesses(env_ctx, tmp_path, monkeypatch, tmp_path_factory):
    """A kiosk connects; its check-in carries the hardening results, the console asks for the inventory, an
    uploaded OSV file finds a bundled Python library -> "new Kiosk-MAV release needed"."""
    from importlib import metadata

    from backend.app.central import agent as ag
    from tests.central_support import Central, HeaderTransport, free_port
    from tests.test_kiosk_mav import _login

    central = Central(tmp_path_factory.mktemp("central253"), free_port())
    try:
        monkeypatch.setattr(ag, "transport", HeaderTransport(central))
        monkeypatch.setenv("KIOSK_MAV_DISABLE_AGENT", "1")
        h = _login(env_ctx["client"], "admin", "AdminPass123!")
        code = central.ok("POST", "/api/central/connect-codes", json={"name": "Sec 1", "group_id": None})["connect_code"]
        r = env_ctx["client"].post("/api/admin/agent/connect", json={"connect_code": code}, headers=h)
        assert r.status_code == 200, r.text
        ag.run_once()  # second check-in: the console has asked for the inventory by now
        sec = central.ok("GET", "/api/central/security")
        dev = [d for d in sec["devices"] if d["name"] == "Sec 1"][0]
        assert dev["hardening_reported"] and dev["inventory"], dev
        assert sec["feeds"] == []
        # no database yet: the console says so
        central.ok("POST", "/api/central/security/recheck")
        assert any(a["kind"] == "vuln_feed" for a in central.ok("GET", "/api/central/alerts"))

        fastapi_ver = metadata.version("fastapi")
        recs = [_osv("GHSA-test-fastapi", "PyPI", "fastapi", [{"introduced": "0"}, {"fixed": "999.0"}],
                     [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}], ["CVE-2026-0777"])]
        feed = _feed_zip(tmp_path / "PyPI-all.zip", recs)
        bad = central.api("POST", "/api/central/security/feeds", files={"file": ("x.zip", b"not a zip", "application/zip")})
        assert bad.status_code == 400
        up = central.ok("POST", "/api/central/security/feeds", files={"file": ("PyPI-all.zip", feed.read_bytes(), "application/zip")})
        assert up["records"] == 1 and up["families"] == {"pypi": 1}
        assert central.ok("POST", "/api/central/security/recheck")["evaluated"] >= 1
        sec = central.ok("GET", "/api/central/security")
        rel = [c for c in sec["release"] if c["package"] == "fastapi"]
        assert rel and rel[0]["version"] == fastapi_ver and rel[0]["fixed"] == "999.0" and rel[0]["devices"] == 1
        d = central.ok("GET", f"/api/central/devices/{dev['id']}/security")
        f = [x for x in d["findings"] if x["package"] == "fastapi"][0]
        assert f["fix_path"] == "kiosk_mav_release" and "CVE-2026-0777" in f["cves"]
        assert d["hardening"] and all("title" in x for x in d["hardening"])
        kinds = {a["kind"] for a in central.ok("GET", "/api/central/alerts") if a["device"] == "Sec 1"}
        assert {"release_needed", "vulnerable"} <= kinds
        assert not any(a["kind"] == "vuln_feed" for a in central.ok("GET", "/api/central/alerts"))
        # settings round trip; only https URLs
        s = central.ok("PUT", "/api/central/security/settings", json={"vuln_check_hours": 12, "vuln_alert_min_severity": "critical"})
        assert s["vuln_check_hours"] == 12
        assert central.api("PUT", "/api/central/security/settings", json={"vuln_feed_urls": ["http://x/all.zip"]}).status_code == 400
        # deleting the file
        fid = central.ok("GET", "/api/central/security")["feeds"][0]["id"]
        central.ok("DELETE", f"/api/central/security/feeds/{fid}")
        assert central.ok("GET", "/api/central/security")["feeds"] == []
        # an unchanged inventory is not sent again
        t = ag.transport
        t.calls.clear()
        ag.run_once()
        assert "POST /api/agent/v1/inventory" not in t.calls
    finally:
        central.stop()


def test_security_api_is_admin_only_and_hidden_on_a_kiosk(env_ctx):
    from tests.test_kiosk_mav import _login

    h = _login(env_ctx["client"], "admin", "AdminPass123!")
    assert env_ctx["client"].get("/api/central/security", headers=h).status_code == 404


@pytest.mark.skipif(not Path("/var/lib/dpkg/status").exists(), reason="needs a Debian/Ubuntu host")
def test_real_host_inventory_is_small_enough():
    inv = inventory.collect()
    assert inv["packages"] and len(json.dumps(inv)) < 4 * 1024 * 1024
