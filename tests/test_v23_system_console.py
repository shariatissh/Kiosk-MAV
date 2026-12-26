"""2.3: the local admin's System & network console.

Health, network status and changes with automatic undo, ping/traceroute, the reachability check, restart /
shut down, the diagnostic bundle on the admin's secure storage, break-glass sign-in at the kiosk screen and the
admin terminal (off unless root allows it, kiosk screen only, password again, a login prompt, audited)."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import io
import json
import os
import pty
import socket
import subprocess
import tarfile
import threading
import time
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from backend.app import privileged, sysdiag
from backend.app.main import create_app
from backend.app.privileged import HelperResult
from tests.test_kiosk_mav import _login

ROOT = Path(__file__).resolve().parents[1]

ADDR = json.dumps([
    {"ifname": "lo", "flags": ["LOOPBACK", "UP"], "link_type": "loopback", "addr_info": []},
    {"ifname": "enp1s0", "flags": ["BROADCAST", "UP", "LOWER_UP"], "mtu": 1500, "operstate": "UP", "address": "52:54:00:12:34:56",
     "addr_info": [{"family": "inet", "local": "192.168.10.25", "prefixlen": 24, "dynamic": True},
                   {"family": "inet6", "local": "fe80::1", "prefixlen": 64, "scope": "link"},
                   {"family": "inet6", "local": "2001:db8::25", "prefixlen": 64, "scope": "global"}]},
    {"ifname": "enp2s0", "flags": ["BROADCAST", "UP"], "mtu": 1500, "operstate": "DOWN", "address": "52:54:00:ab:cd:ef", "addr_info": []},
])
ROUTE = json.dumps([{"dst": "default", "gateway": "192.168.10.1", "dev": "enp1s0", "protocol": "dhcp", "metric": 100},
                    {"dst": "192.168.10.0/24", "dev": "enp1s0"}])


def _load(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _audit(client, admin, action):
    return [e for e in client.get("/api/admin/audit-logs?limit=500", headers=admin).json() if e["action"] == action]


@pytest.fixture
def fake_net(monkeypatch):
    """``ip -j`` answers and a fake root helper that records every call."""
    calls: list[tuple[str, list[str]]] = []
    state: dict = {"pending": None}
    orig = sysdiag._run

    def run(argv, timeout=10):
        if argv[:3] == ["ip", "-j", "addr"]:
            return 0, ADDR
        if argv[:3] == ["ip", "-j", "route"]:
            return 0, ROUTE
        if argv[0] in ("ip", "ss", "resolvectl", "timedatectl", "systemctl", "lsblk", "df", "uname"):
            return 0, ""
        return orig(argv, timeout)

    def helper(op, args, timeout=60, stdin=None):
        calls.append((op, list(args)))
        if op == "net.status":
            return HelperResult(0, json.dumps({"backend": "netplan", "pending": state["pending"], "last_rollback": None,
                                               "interfaces": {"enp1s0": {"backend": "netplan", "mode": "dhcp", "file": "50-cloud-init.yaml"}}}), "")
        if op == "net.apply":
            state["pending"] = {"iface": args[0], "deadline": int(time.time()) + int(args[5])}
            return HelperResult(0, json.dumps({"ok": True, "backend": "netplan", "deadline": state["pending"]["deadline"]}), "")
        if op == "net.confirm":
            ok = state["pending"] is not None
            state["pending"] = None
            return HelperResult(0 if ok else 3, json.dumps({"ok": ok}), "")
        if op == "net.rollback":
            done = state["pending"] is not None
            state["pending"] = None
            return HelperResult(0, json.dumps({"ok": True, "rolled_back": done}), "")
        if op == "net.ping":
            return HelperResult(0, "4 packets transmitted, 4 received, 0% packet loss\nrtt min/avg/max/mdev = 0.3/0.42/0.5/0.1 ms\n", "")
        if op == "net.trace":
            return HelperResult(0, " 1  192.168.10.1  0.4 ms\n", "")
        if op == "sys.power":
            return HelperResult(0, json.dumps({"ok": True}), "")
        if op == "sys.journal":
            return HelperResult(0, "Dec 05 kiosk-mav[1]: started\n", "")
        return HelperResult(64, "", "unknown")

    monkeypatch.setattr(sysdiag, "_run", run)
    monkeypatch.setattr(privileged, "run_privileged", helper)
    return calls, state


def _remote(env_ctx) -> tuple[TestClient, dict]:
    env_ctx["cm"].update_section("auth", {"admin_allowed_networks": ["127.0.0.0/8", "10.20.0.0/16"]})
    c = TestClient(create_app(), client=("10.20.0.7", 50000))
    return c, _login(c, "admin", "AdminPass123!")


# --------------------------------------------------------------------------------------------- pure helpers
def test_parse_interfaces_and_dns():
    ifaces, defaults = sysdiag.parse_interfaces(ADDR, ROUTE)
    assert [i["name"] for i in ifaces] == ["enp1s0", "enp2s0"]  # loopback left out
    e1 = ifaces[0]
    assert e1["ipv4"] == ["192.168.10.25/24"] and e1["ipv6"] == ["2001:db8::25/64"] and e1["carrier"] and e1["dhcp_lease"]
    assert e1["gateway"] == "192.168.10.1" and not ifaces[1]["carrier"]
    assert defaults == [{"gateway": "192.168.10.1", "dev": "enp1s0", "metric": 100, "proto": "dhcp"}]
    assert sysdiag.parse_resolv("nameserver 10.0.0.53\nnameserver 10.0.0.54\nsearch corp.local\n") == {
        "servers": ["10.0.0.53", "10.0.0.54"], "search": ["corp.local"]}
    assert sysdiag.parse_interfaces("garbage", "") == ([], [])


@pytest.mark.parametrize("kw,msg", [
    ({"address": "192.168.10.25", "prefix": 24, "gateway": "192.168.11.1"}, "دروازه"),
    ({"address": "192.168.10.0", "prefix": 24}, "broadcast"),
    ({"address": "192.168.10.255", "prefix": 24}, "broadcast"),
    ({"address": "127.0.0.5", "prefix": 8}, "قابل استفاده"),
    ({"address": "2001:db8::1", "prefix": 64}, "IPv4"),
    ({"address": "10.0.0.5", "prefix": 4}, "پیشوند"),
    ({"address": "not-an-ip", "prefix": 24}, "IP"),
    ({"address": "10.0.0.5", "prefix": 24, "dns": ["1.1.1.1", "x"]}, "DNS"),
    ({"address": "10.0.0.5", "prefix": 24, "dns": ["1.1.1.1", "1.0.0.1", "8.8.8.8", "9.9.9.9"]}, "سه"),
])
def test_network_change_validation_refuses(kw, msg):
    with pytest.raises(sysdiag.DiagError) as exc:
        sysdiag.validate_network_change("enp1s0", "static", **kw)
    assert msg in str(exc.value)


def test_network_change_validation_accepts():
    ok = sysdiag.validate_network_change("enp1s0", "static", "192.168.10.25", 24, "192.168.10.1", ["10.0.0.53", "10.0.0.53"])
    assert ok == {"iface": "enp1s0", "mode": "static", "cidr": "192.168.10.25/24", "gateway": "192.168.10.1", "dns": ["10.0.0.53"]}
    assert sysdiag.validate_network_change("enp1s0", "dhcp", dns=["9.9.9.9"])["dns"] == ["9.9.9.9"]
    assert sysdiag.mask_to_prefix("255.255.255.0") == 24
    with pytest.raises(sysdiag.DiagError):
        sysdiag.validate_network_change("eth0;reboot", "dhcp")
    with pytest.raises(sysdiag.DiagError):
        sysdiag.mask_to_prefix("255.0.255.0")


def test_hosts_and_targets():
    assert sysdiag.valid_host("192.168.10.1") == "192.168.10.1"
    assert sysdiag.valid_host("update.example.local") == "update.example.local"
    for bad in ("-oProxyCommand=x", "a b", "host;id", "", "a..b", "x" * 300):
        with pytest.raises(sysdiag.DiagError):
            sysdiag.valid_host(bad)
    assert sysdiag._target_from("https://mirror.corp:8443/clam")["port"] == 8443
    assert sysdiag._target_from("ldaps://dc.corp")["port"] == 636
    assert sysdiag._target_from("ksc.corp:13000") == {"host": "ksc.corp", "port": 13000, "scheme": "tcp", "url": ""}
    assert sysdiag._target_from("") is None


def test_redaction_never_leaks_secrets():
    out = sysdiag._redact({"auth": {"ldap": {"bind_password_secret": "ldap_bind_password", "password": "Hunter2!"}},
                           "x": [{"token": "abc", "auth_header_value": "Bearer s3cret", "host": "h"}]})
    assert out["auth"]["ldap"]["bind_password_secret"] == "ldap_bind_password"  # a reference, not a secret
    assert out["auth"]["ldap"]["password"] == "<redacted>"
    assert out["x"][0] == {"token": "<redacted>", "auth_header_value": "<redacted>", "host": "h"}


# --------------------------------------------------------------------------------------------- root helpers
def test_helper_daemon_rules_for_the_console():
    h = _load("kmav_helperd_23", ROOT / "system/bin/kiosk-mav-helperd")
    assert h.check_request("net.apply", ["enp1s0", "static", "192.168.10.25/24", "192.168.10.1", "10.0.0.53", "90"], None) is None
    assert h.check_request("net.apply", ["enp1s0", "dhcp", "-", "-", "-", "90"], None) is None
    assert h.check_request("net.apply", ["enp1s0", "dhcp", "-", "-", "$(reboot)", "90"], None) == "argument not allowed"
    assert h.check_request("net.apply", ["en p1", "dhcp", "-", "-", "-", "90"], None) == "argument not allowed"
    assert h.check_request("net.ping", ["192.168.10.1", "4"], None) is None
    assert h.check_request("net.ping", ["-f", "4"], None) == "argument not allowed"
    assert h.check_request("net.ping", ["10.0.0.1", "1000"], None) == "argument not allowed"
    assert h.check_request("net.trace", ["--help"], None) == "argument not allowed"
    assert h.check_request("sys.power", ["reboot"], None) is None
    assert h.check_request("sys.power", ["halt"], None) == "argument not allowed"
    assert h.check_request("sys.journal", ["x"], None) == "invalid arguments"
    assert h.check_request("net.status", [], "secret") == "stdin not allowed for this operation"
    assert "console.open" not in h.OPS  # handled separately, never a generic command


def test_helper_console_needs_roots_flag(tmp_path, monkeypatch):
    h = _load("kmav_helperd_23b", ROOT / "system/bin/kiosk-mav-helperd")
    monkeypatch.setattr(h, "SHELL_FLAG", str(tmp_path / "flag"))
    assert "admin terminal is off" in h.check_console(["30", "100"])
    (tmp_path / "flag").touch()
    assert h.check_console(["30"]) == "invalid arguments"
    assert h.check_console(["30", "100; sh"]) == "invalid arguments"
    monkeypatch.setattr(h, "LOGIN_BIN", "/bin/true")
    assert h.check_console(["30", "100"]) is None
    h._consoles.add(os.getpid())  # an open console that is still alive
    assert h.check_console(["30", "100"]) == "a terminal is already open"
    h._consoles.clear()


@pytest.fixture
def netctl(tmp_path, monkeypatch):
    monkeypatch.setenv("KIOSK_MAV_NETCTL_TEST", "1")
    monkeypatch.setenv("KIOSK_MAV_NETCTL_STATE", str(tmp_path / "state"))
    monkeypatch.setenv("KIOSK_MAV_NETPLAN_DIR", str(tmp_path / "netplan"))
    (tmp_path / "netplan").mkdir()
    mod = _load("kmav_netctl", ROOT / "system/bin/kiosk-mav-netctl")
    cmds: list[list[str]] = []

    def run(argv, timeout=60, check=True):
        cmds.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(mod, "run", run)
    monkeypatch.setattr(mod, "backend_for", lambda iface=None: "netplan")
    return mod, cmds, tmp_path


def test_netctl_validation():
    mod = _load("kmav_netctl_v", ROOT / "system/bin/kiosk-mav-netctl")
    assert mod.validate_change("static", "192.168.10.25/24", "192.168.10.1", "10.0.0.53")["gateway"] == "192.168.10.1"
    for args in (("static", "192.168.10.25/24", "10.1.1.1", "-"), ("static", "192.168.10.0/24", "-", "-"),
                 ("bogus", "-", "-", "-"), ("dhcp", "-", "-", "1.1.1.1,nope")):
        with pytest.raises(mod.NetError):
            mod.validate_change(*args)
    with pytest.raises(mod.NetError):
        mod.valid_iface("lo")
    with pytest.raises(mod.NetError):
        mod.valid_host("-c1")


def test_netplan_plan_keeps_the_rest_of_the_interface(netctl):
    mod, _, _ = netctl
    cloud = yaml.safe_dump({"network": {"version": 2, "ethernets": {
        "eth0": {"match": {"macaddress": "52:54:00:12:34:56"}, "set-name": "eth0", "dhcp4": True, "mtu": 9000, "dhcp6": True},
        "eth1": {"dhcp4": True}}}})
    plan = mod.netplan_plan({"50-cloud-init.yaml": cloud}, "eth0",
                            mod.validate_change("static", "10.1.2.3/24", "10.1.2.1", "10.0.0.53,10.0.0.54"))
    left = yaml.safe_load(plan["50-cloud-init.yaml"])
    assert "eth0" not in left["network"]["ethernets"] and "eth1" in left["network"]["ethernets"]
    own = yaml.safe_load(plan[mod.OWN_NETPLAN])["network"]["ethernets"]["eth0"]
    assert own["match"] == {"macaddress": "52:54:00:12:34:56"} and own["set-name"] == "eth0" and own["mtu"] == 9000 and own["dhcp6"]
    assert own["dhcp4"] is False and own["addresses"] == ["10.1.2.3/24"]
    assert own["routes"] == [{"to": "default", "via": "10.1.2.1"}]
    assert own["nameservers"] == {"addresses": ["10.0.0.53", "10.0.0.54"]}
    # a second change rewrites only our own file
    plan2 = mod.netplan_plan(plan, "eth0", mod.validate_change("dhcp", "-", "-", "9.9.9.9"))
    assert plan2["50-cloud-init.yaml"] == plan["50-cloud-init.yaml"]
    own2 = yaml.safe_load(plan2[mod.OWN_NETPLAN])["network"]["ethernets"]["eth0"]
    assert own2["dhcp4"] is True and own2["dhcp4-overrides"] == {"use-dns": False} and "addresses" not in own2 and own2["mtu"] == 9000


def test_netctl_apply_schedules_undo_and_rollback_restores(netctl, capsys):
    mod, cmds, tmp = netctl
    original = yaml.safe_dump({"network": {"version": 2, "ethernets": {"eth0": {"dhcp4": True}}}})
    (tmp / "netplan" / "50-cloud-init.yaml").write_text(original)
    assert mod.main(["apply", "eth0", "static", "10.1.2.3/24", "10.1.2.1", "-", "90"]) == 0
    assert ["netplan", "generate"] in cmds and ["netplan", "apply"] in cmds
    timer = next(c for c in cmds if c[0] == "systemd-run")
    assert "--on-active=90" in timer and timer[-2:] == ["rollback", "timeout"]
    assert (tmp / "state" / "pending.json").exists() and (tmp / "netplan" / mod.OWN_NETPLAN).exists()
    assert oct((tmp / "netplan" / mod.OWN_NETPLAN).stat().st_mode & 0o777) == "0o600"
    # a second change is refused while the first waits
    assert mod.main(["apply", "eth0", "dhcp", "-", "-", "-", "90"]) == 2
    assert "waiting for confirmation" in capsys.readouterr().err
    # nobody pressed "Keep": the timer's rollback brings the old files back
    assert mod.main(["rollback", "timeout"]) == 0
    assert not (tmp / "netplan" / mod.OWN_NETPLAN).exists()
    assert (tmp / "netplan" / "50-cloud-init.yaml").read_text() == original
    assert not (tmp / "state" / "pending.json").exists()
    assert json.loads((tmp / "state" / "last-rollback.json").read_text())["reason"] == "timeout"
    # keep: the change stays and the timer is stopped
    assert mod.main(["apply", "eth0", "dhcp", "-", "-", "9.9.9.9", "60"]) == 0
    assert mod.main(["confirm"]) == 0
    assert (tmp / "netplan" / mod.OWN_NETPLAN).exists() and not (tmp / "state" / "pending.json").exists()
    assert ["systemctl", "stop", "kiosk-mav-net-rollback.timer"] in cmds
    assert mod.main(["boot-check"]) == 0  # nothing pending: nothing happens
    assert (tmp / "netplan" / mod.OWN_NETPLAN).exists()
    assert mod.main(["apply", "eth0", "dhcp", "-", "-", "-", "5"]) == 2  # confirmation time 30-600 s


def test_netctl_power_and_ping_arguments(netctl):
    mod, cmds, _ = netctl
    assert mod.main(["power", "reboot"]) == 0
    assert any(c[0] == "systemd-run" and c[-2:] == ["/usr/bin/systemctl", "reboot"] for c in cmds)
    assert mod.main(["power", "halt"]) == 2
    mod.main(["ping", "10.0.0.1", "3"])
    assert cmds[-1] == ["ping", "-n", "-c", "3", "-W", "2", "10.0.0.1"]
    assert mod.main(["ping", "10.0.0.1", "99"]) == 2


# --------------------------------------------------------------------------------------------------- API
def test_health_and_network_status(env_ctx, fake_net):
    client: TestClient = env_ctx["client"]
    admin = _login(client, "admin", "AdminPass123!")
    h = client.get("/api/admin/system/health", headers=admin).json()
    assert h["cpu"]["count"] >= 1 and "memory" in h and h["disks"] and "time" in h and h["active_transfers"] == 0
    n = client.get("/api/admin/system/network", headers=admin).json()
    assert n["backend"] == "netplan" and n["helper"] and n["local"] and n["can_change"]
    e1 = next(i for i in n["interfaces"] if i["name"] == "enp1s0")
    assert e1["configured"]["mode"] == "dhcp" and e1["gateway"] == "192.168.10.1"
    oper = _login(client, "operator", "OperPass123!")
    assert client.get("/api/admin/system/network", headers=oper).status_code == 403


def test_network_change_with_keep_and_undo(env_ctx, fake_net):
    calls, state = fake_net
    client: TestClient = env_ctx["client"]
    admin = _login(client, "admin", "AdminPass123!")
    bad = client.post("/api/admin/system/network/apply", headers=admin, json={
        "iface": "enp1s0", "mode": "static", "address": "192.168.10.30", "prefix": "24", "gateway": "10.9.9.1"})
    assert bad.status_code == 400 and "دروازه" in bad.json()["detail"]
    assert client.post("/api/admin/system/network/apply", headers=admin, json={"iface": "wlan9", "mode": "dhcp"}).status_code == 400
    r = client.post("/api/admin/system/network/apply", headers=admin, json={
        "iface": "enp1s0", "mode": "static", "address": "192.168.10.30", "prefix": "255.255.255.0", "gateway": "192.168.10.1",
        "dns": ["10.0.0.53"]})
    assert r.status_code == 200, r.text
    assert r.json()["seconds"] == 90 and r.json()["deadline"]
    assert ("net.apply", ["enp1s0", "static", "192.168.10.30/24", "192.168.10.1", "10.0.0.53", "90", "keep", "-", "-"]) in calls
    ev = _audit(client, admin, "system.network_changed")
    assert ev and ev[0]["severity"] == "WARNING"
    assert client.get("/api/admin/system/network", headers=admin).json()["pending"]["iface"] == "enp1s0"
    assert client.post("/api/admin/system/network/confirm", headers=admin).status_code == 200
    assert _audit(client, admin, "system.network_kept")
    assert client.post("/api/admin/system/network/confirm", headers=admin).status_code == 409
    client.post("/api/admin/system/network/apply", headers=admin, json={"iface": "enp1s0", "mode": "dhcp"})
    assert client.post("/api/admin/system/network/rollback", headers=admin).json()["rolled_back"] is True
    assert _audit(client, admin, "system.network_rolled_back")


def test_remote_network_changes_are_off_by_default(env_ctx, fake_net):
    c, admin = _remote(env_ctx)
    n = c.get("/api/admin/system/network", headers=admin).json()
    assert n["local"] is False and n["can_change"] is False
    r = c.post("/api/admin/system/network/apply", headers=admin, json={"iface": "enp1s0", "mode": "dhcp"})
    assert r.status_code == 403
    local = _login(env_ctx["client"], "admin", "AdminPass123!")
    env_ctx["client"].put("/api/admin/system/settings", headers=local, json={"allow_remote_network_changes": True})
    assert c.post("/api/admin/system/network/apply", headers=admin, json={"iface": "enp1s0", "mode": "dhcp"}).status_code == 200


def test_ping_traceroute_and_reachability(env_ctx, fake_net):
    calls, _ = fake_net
    client: TestClient = env_ctx["client"]
    admin = _login(client, "admin", "AdminPass123!")
    r = client.post("/api/admin/system/ping", headers=admin, json={"host": "192.168.10.1", "count": 4}).json()
    assert r["ok"] and r["received"] == 4 and r["avg_ms"] == 0.42
    assert client.post("/api/admin/system/ping", headers=admin, json={"host": "-oProxyCommand=id"}).status_code == 400
    assert client.post("/api/admin/system/traceroute", headers=admin, json={"host": "10.0.0.1"}).json()["ok"]
    assert ("net.trace", ["10.0.0.1"]) in calls and _audit(client, admin, "system.ping")

    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]
    threading.Thread(target=lambda: [srv.accept() for _ in range(3)], daemon=True).start()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        closed = s.getsockname()[1]
    env_ctx["cm"].update_section("fleet", {"avpack_url": "https://does-not-exist.invalid/{engine}.kmavpack"})
    r = client.put("/api/admin/system/settings", headers=admin, json={"extra_targets": [f"127.0.0.1:{port}", f"127.0.0.1:{closed}"]})
    assert r.status_code == 200, r.text
    assert client.put("/api/admin/system/settings", headers=admin, json={"extra_targets": ["bad host:1"]}).status_code == 400
    rep = client.post("/api/admin/system/reachability", headers=admin).json()
    by = {(x["group"], x["name"]): x for x in rep["results"]}
    assert by[("extra", f"127.0.0.1:{port}")]["ok"] and by[("extra", f"127.0.0.1:{port}")]["step"] == "tcp"
    assert by[("extra", f"127.0.0.1:{closed}")]["step"] == "tcp" and not by[("extra", f"127.0.0.1:{closed}")]["ok"]
    assert by[("central", "avpacks")]["step"] == "dns" and not by[("central", "avpacks")]["ok"]
    assert rep["gateway"]["address"] == "192.168.10.1" and rep["gateway"]["ok"] and rep["link_up"]
    ev = _audit(client, admin, "system.reachability_checked")
    assert ev and ev[0]["severity"] == "WARNING"
    srv.close()


def test_power_actions(env_ctx, fake_net):
    calls, _ = fake_net
    from backend.app.db import TransferSession, get_session_factory

    client: TestClient = env_ctx["client"]
    admin = _login(client, "admin", "AdminPass123!")
    db = get_session_factory()()
    db.add(TransferSession(id="tx-run-1", username="operator", status="running", project_name="p", destination_id=env_ctx["dest_id"]))
    db.commit()
    r = client.post("/api/admin/system/power", headers=admin, json={"action": "reboot"})
    assert r.status_code == 409 and r.json()["detail"]["code"] == "TRANSFERS_RUNNING"
    assert not any(op == "sys.power" for op, _ in calls)
    assert client.post("/api/admin/system/power", headers=admin, json={"action": "reboot", "force": True}).status_code == 200
    assert ("sys.power", ["reboot"]) in calls
    ev = _audit(client, admin, "system.reboot")
    assert ev and ev[0]["severity"] == "WARNING"
    db.query(TransferSession).delete()
    db.commit()
    db.close()
    client.put("/api/admin/system/settings", headers=admin, json={"allow_power_actions": False})
    assert client.post("/api/admin/system/power", headers=admin, json={"action": "poweroff"}).status_code == 403
    assert client.post("/api/admin/system/power", headers=admin, json={"action": "halt"}).status_code == 422


def test_diagnostic_export_to_secure_storage_and_download(env_ctx, fake_net):
    from backend.app.db import SecureStorageAssignment, get_session_factory

    client: TestClient = env_ctx["client"]
    admin = _login(client, "admin", "AdminPass123!")
    assert client.get("/api/admin/system/export", headers=admin).json()["secure"] is None
    r = client.post("/api/admin/system/export", headers=admin, json={"target": "secure", "reachability": False})
    assert r.status_code == 409
    db = get_session_factory()()
    db.add(SecureStorageAssignment(username="admin", kind="folder", destination_id=env_ctx["dest_id"], folder="{username}"))
    db.commit()
    db.close()
    assert client.get("/api/admin/system/export", headers=admin).json()["secure"]["available"]
    r = client.post("/api/admin/system/export", headers=admin, json={"target": "secure", "reachability": False})
    assert r.status_code == 200, r.text
    out = r.json()
    files = list(Path(env_ctx["staging_dir"]).rglob(out["file"]))
    assert len(files) == 1 and "admin/Diagnostics" in str(files[0])
    assert (files[0].parent / "SHA256SUMS").read_text().startswith(out["sha256"])
    with tarfile.open(files[0]) as tar:
        names = {n.split("/", 1)[1] for n in tar.getnames()}
        assert {"system-health.json", "network.json", "config-redacted.json", "audit-recent.json", "journal.txt", "README.json"} <= names
        assert "reachability.json" not in names
        cfg = tar.extractfile(next(m for m in tar.getmembers() if m.name.endswith("config-redacted.json"))).read()
    assert b"jwt_secret" not in cfg
    ev = _audit(client, admin, "system.diagnostics_exported")
    assert ev
    details = json.loads(ev[0]["details"]) if isinstance(ev[0]["details"], str) else ev[0]["details"]
    assert details["sha256"] == out["sha256"] and details["target"] == "secure"

    d = client.post("/api/admin/system/export", headers=admin, json={"target": "download", "reachability": False})
    assert d.status_code == 200 and d.headers["content-type"] == "application/gzip"
    assert "attachment" in d.headers["content-disposition"] and len(d.headers["x-content-sha256"]) == 64
    with tarfile.open(fileobj=io.BytesIO(d.content)) as tar:
        assert any(n.endswith("README.json") for n in tar.getnames())


# --------------------------------------------------------------------------------------------- break-glass
def test_breakglass_local_admin_when_local_accounts_are_off(env_ctx):
    client: TestClient = env_ctx["client"]
    env_ctx["cm"].update_section("auth", {"local_enabled": False, "admin_allowed_networks": ["127.0.0.0/8", "10.20.0.0/16"]})
    assert client.get("/api/auth/providers").json()["breakglass"] is True
    admin = _login(client, "admin", "AdminPass123!")
    assert client.get("/api/auth/me", headers=admin).json()["username"] == "admin"
    assert _audit(client, admin, "auth.breakglass_login")
    # an operator gets nothing from break-glass
    assert client.post("/api/auth/login", json={"username": "operator", "password": "OperPass123!"}).status_code == 401
    # never from the network
    remote = TestClient(create_app(), client=("10.20.0.7", 50000))
    assert remote.get("/api/auth/providers").json()["breakglass"] is False
    assert remote.post("/api/auth/login", json={"username": "admin", "password": "AdminPass123!"}).status_code == 401
    # and the admin can switch it off
    env_ctx["cm"].update_section("auth", {"local_admin_breakglass": False})
    assert client.post("/api/auth/login", json={"username": "admin", "password": "AdminPass123!"}).status_code == 401


def test_auth_config_keeps_breakglass_setting(env_ctx):
    client: TestClient = env_ctx["client"]
    admin = _login(client, "admin", "AdminPass123!")
    cfg = client.get("/api/auth/config", headers=admin).json()
    assert cfg["local_admin_breakglass"] is True
    body = {k: cfg[k] for k in ("local_enabled", "session_ttl_minutes", "idle_timeout_minutes", "ldap", "oidc")}
    assert client.put("/api/auth/config", headers=admin, json={**body, "local_admin_breakglass": False}).status_code == 200
    assert client.get("/api/auth/config", headers=admin).json()["local_admin_breakglass"] is False
    assert client.put("/api/auth/config", headers=admin, json=body).status_code == 200  # omitted = unchanged
    assert client.get("/api/auth/config", headers=admin).json()["local_admin_breakglass"] is False


# --------------------------------------------------------------------------------------------- terminal
@pytest.fixture
def shell_flag(tmp_path, monkeypatch):
    flag = tmp_path / "allow-admin-shell"
    monkeypatch.setenv("KIOSK_MAV_SHELL_FLAG", str(flag))
    return flag


def test_terminal_is_off_remote_and_needs_the_password(env_ctx, shell_flag):
    client: TestClient = env_ctx["client"]
    admin = _login(client, "admin", "AdminPass123!")
    st = client.get("/api/admin/system/shell", headers=admin).json()
    assert st["enabled"] is False and st["local"] is True
    r = client.post("/api/admin/system/shell/ticket", headers=admin, json={"password": "AdminPass123!"})
    assert r.status_code == 409 and r.json()["detail"]["code"] == "SHELL_OFF"
    shell_flag.touch()
    assert client.post("/api/admin/system/shell/ticket", headers=admin, json={"password": "wrong"}).status_code == 401
    assert _audit(client, admin, "system.shell_reauth_failed")
    assert client.post("/api/admin/system/shell/ticket", headers=admin, json={"password": "AdminPass123!"}).json()["ticket"]
    c, radmin = _remote(env_ctx)
    assert c.post("/api/admin/system/shell/ticket", headers=radmin, json={"password": "AdminPass123!"}).status_code == 403
    oper = _login(client, "operator", "OperPass123!")
    assert client.post("/api/admin/system/shell/ticket", headers=oper, json={"password": "OperPass123!"}).status_code == 403


def test_terminal_bridge_uses_a_one_time_ticket(env_ctx, shell_flag, monkeypatch):
    shell_flag.touch()
    procs = []

    def fake_console(rows, cols, timeout=15):  # stands in for the helper's /bin/login on a PTY
        master, slave = pty.openpty()
        p = subprocess.Popen(["cat"], stdin=slave, stdout=slave, stderr=slave, close_fds=True)
        os.close(slave)
        procs.append(p)
        return master, p.pid

    monkeypatch.setattr(privileged, "open_console", fake_console)
    client: TestClient = env_ctx["client"]
    admin = _login(client, "admin", "AdminPass123!")
    ticket = client.post("/api/admin/system/shell/ticket", headers=admin, json={"password": "AdminPass123!"}).json()["ticket"]
    with client.websocket_connect(f"/api/admin/system/shell/ws?ticket={ticket}&rows=24&cols=80") as ws:
        ws.send_text(json.dumps({"t": "r", "r": 30, "c": 100}))
        ws.send_text(json.dumps({"t": "i", "d": "kiosk-hello\n"}))
        got = b""
        for _ in range(10):
            got += ws.receive_bytes()
            if b"kiosk-hello" in got:
                break
        assert b"kiosk-hello" in got
        assert client.get("/api/admin/system/shell", headers=admin).json()["active"] is True
    for p in procs:
        p.wait(timeout=5)
    ev = _audit(client, admin, "system.shell_opened")
    assert ev and ev[0]["severity"] == "WARNING"
    for _ in range(20):
        if _audit(client, admin, "system.shell_closed"):
            break
        time.sleep(0.1)
    assert _audit(client, admin, "system.shell_closed")
    # the ticket was used up
    from starlette.websockets import WebSocketDisconnect

    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(f"/api/admin/system/shell/ws?ticket={ticket}") as ws:
            ws.receive_bytes()


def test_installer_ships_the_console(env_ctx):
    inst = (ROOT / "system/deploy/install-system.sh").read_text()
    assert 'kiosk-mav-netctl" /usr/local/sbin/kiosk-mav-netctl' in inst and "kiosk-mav-net-guard.service" in inst
    up = (ROOT / "system/deploy/upgrade.sh").read_text()
    assert up.count("usr/local/sbin/kiosk-mav-netctl") >= 2 and up.count("kiosk-mav-net-guard.service") >= 2
    un = (ROOT / "uninstall.sh").read_text()
    assert "kiosk-mav-netctl" in un and "kiosk-mav-net-guard.service" in un
    ctl = (ROOT / "system/bin/kiosk-mav-ctl").read_text()
    assert "admin-shell)" in ctl and "allow-admin-shell" in ctl and "diagnostics)" in ctl and "network)" in ctl
    guard = (ROOT / "system/systemd/kiosk-mav-net-guard.service").read_text()
    assert "boot-check" in guard and "ConditionPathExists=/var/lib/kiosk-mav-netctl/pending.json" in guard
    for f in ("xterm.js", "xterm.css", "addon-fit.js", "LICENSE-xterm-MIT.txt"):
        assert (ROOT / "frontend/vendor/xterm" / f).is_file()  # offline: nothing is fetched at run time


def test_layout_hidden_and_width_rules():
    """2.3.2: [hidden] beats display rules (DHCP hides the static fields); admin pages use the full width."""
    root = Path(__file__).resolve().parents[1]
    css = (root / "frontend" / "styles.css").read_text(encoding="utf-8")
    js = (root / "frontend" / "app.js").read_text(encoding="utf-8")
    assert "[hidden] { display: none !important; }" in css
    assert ".admin .actionbar { inset-inline-start: 272px;" in css
    assert "max-width:920px" not in js
    assert 'id="nw-dhcp"' in js and '$("#nw-dhcp", s.el).hidden = mode !== "dhcp"' in js
