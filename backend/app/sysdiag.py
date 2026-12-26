"""System & network console (2.3): what the local administrator needs when the kiosk is cut off.

Everything here works without the network and without the internet: it reads the kernel (``ip -j``, /proc,
/sys), systemd and the kiosk's own database. Anything that needs root (changing the network, ping/traceroute
through the sandbox, power, the system journal) is a named operation of kiosk-mav-helperd
(``system/bin/kiosk-mav-netctl``); the web service never runs a shell.

* :func:`network_status`     interfaces, addresses, link, gateway, DNS, how each interface is configured;
* :func:`validate_network_change` the same rules kiosk-mav-netctl checks again as root;
* :func:`ping` / :func:`trace`;
* :func:`reachability`       AV update sources, central management, SIEM, LDAP/SSO, destinations, extra targets;
* :func:`system_health`      CPU, memory, disks, temperature, services, time and NTP;
* :func:`build_bundle`       the diagnostic bundle (tar.gz, no secrets) for the admin's secure drive.
"""

from __future__ import annotations

import io
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import ssl
import subprocess
import tarfile
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from backend.app import __version__
from backend.app.config import get_config_manager, is_dev_mode

HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.\-:]{0,252})$")
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
SERVICES = (
    ("kiosk-mav", True), ("kiosk-mav-helperd", True), ("kiosk-mav-display", False), ("nginx", False),
    ("clamav-daemon", False), ("clamav-freshclam", False), ("usbguard", False), ("kesl", False),
    ("NetworkManager", False), ("systemd-networkd", False), ("systemd-resolved", False),
    ("systemd-timesyncd", False), ("chrony", False),
)
# vendor update servers (only names; the check resolves and connects, it never downloads)
VENDOR_TARGETS = {
    "clamav": [("ClamAV (database.clamav.net)", "https://database.clamav.net/")],
    "kesl": [("Kaspersky (dnl-01.geo.kaspersky.com)", "https://dnl-01.geo.kaspersky.com/"),
             ("Kaspersky (dnl-02.geo.kaspersky.com)", "https://dnl-02.geo.kaspersky.com/")],
}


class DiagError(ValueError):
    pass


def _run(argv: list[str], timeout: float = 10) -> tuple[int, str]:
    if not shutil.which(argv[0]):
        return 127, ""
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=ENV, shell=False)
        return p.returncode, (p.stdout or "") + (p.stderr or "" if p.returncode else "")
    except (OSError, subprocess.TimeoutExpired):
        return 124, ""


def _read(path: str, default: str = "") -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return default


def _helper(op: str, args: list[str] | None = None, timeout: float = 60):
    """Runs a helper operation; None when no helper is installed (development, tests)."""
    from backend.app import privileged

    try:
        return privileged.run_privileged(op, args or [], timeout=timeout)
    except privileged.HelperUnavailable:
        return None


# ------------------------------------------------------------------------------------------------ network
def _sys_net(name: str, key: str) -> str:
    return _read(f"/sys/class/net/{name}/{key}")


def parse_interfaces(addr_json: str, route_json: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Pure (tested): ``ip -j addr`` + ``ip -j route`` -> interfaces and default routes."""
    try:
        addrs = json.loads(addr_json or "[]")
    except ValueError:
        addrs = []
    try:
        routes = json.loads(route_json or "[]")
    except ValueError:
        routes = []
    defaults = [{"gateway": r.get("gateway", ""), "dev": r.get("dev", ""), "metric": r.get("metric", 0),
                 "proto": r.get("protocol", "")} for r in routes if r.get("dst") == "default"]
    out = []
    for a in addrs:
        name = a.get("ifname", "")
        if not name or name == "lo" or a.get("link_type") == "loopback":
            continue
        flags = a.get("flags") or []
        v4 = [f"{x['local']}/{x['prefixlen']}" for x in a.get("addr_info", []) if x.get("family") == "inet"]
        v6 = [f"{x['local']}/{x['prefixlen']}" for x in a.get("addr_info", []) if x.get("family") == "inet6"
              and x.get("scope") != "link"]
        dyn = any(x.get("dynamic") for x in a.get("addr_info", []) if x.get("family") == "inet")
        out.append({
            "name": name, "mac": a.get("address", ""), "state": (a.get("operstate") or "").lower(),
            "up": "UP" in flags, "carrier": "LOWER_UP" in flags, "mtu": a.get("mtu"),
            "ipv4": v4, "ipv6": v6, "dhcp_lease": dyn,
            "gateway": next((d["gateway"] for d in defaults if d["dev"] == name), ""),
            "kind": "wifi" if os.path.isdir(f"/sys/class/net/{name}/wireless") else
                    ("virtual" if not os.path.exists(f"/sys/class/net/{name}/device") and not is_dev_mode() else "ethernet"),
        })
    return out, defaults


def parse_resolv(text: str) -> dict[str, list[str]]:
    servers, search = [], []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            servers.append(parts[1])
        elif parts and parts[0] in ("search", "domain"):
            search += parts[1:]
    return {"servers": servers, "search": search}


def dns_info() -> dict[str, Any]:
    main = parse_resolv(_read("/etc/resolv.conf"))
    stub = main["servers"] == ["127.0.0.53"]
    upstream = parse_resolv(_read("/run/systemd/resolve/resolv.conf")) if stub else main
    per_link: dict[str, list[str]] = {}
    rc, out = _run(["resolvectl", "dns"], timeout=5)
    if rc == 0:
        for line in out.splitlines():
            m = re.match(r"^Link \d+ \(([^)]+)\):\s*(.*)$", line.strip())
            if m and m.group(2).strip():
                per_link[m.group(1)] = m.group(2).split()
    return {"servers": upstream["servers"], "search": upstream["search"] or main["search"], "stub_resolver": stub,
            "per_link": per_link}


def network_status() -> dict[str, Any]:
    _, addr = _run(["ip", "-j", "addr", "show"])
    _, route = _run(["ip", "-j", "route", "show"])
    ifaces, defaults = parse_interfaces(addr, route)
    for i in ifaces:
        speed = _sys_net(i["name"], "speed")
        i["speed_mbps"] = int(speed) if speed.lstrip("-").isdigit() and int(speed) > 0 else None
    helper: dict[str, Any] = {}
    res = _helper("net.status", timeout=60)
    if res is not None and res.ok:
        try:
            helper = json.loads(res.stdout or "{}")
        except ValueError:
            helper = {}
    configured = helper.get("interfaces") or {}
    for i in ifaces:
        c = configured.get(i["name"]) or {}
        i["configured"] = {k: c.get(k) for k in ("backend", "mode", "addresses", "gateway", "dns", "connection", "file",
                                                 "error", "v6", "ssid", "wifi") if c.get(k) not in (None, "", [])}
    cfg = get_config_manager().config.system_console
    return {
        "hostname": socket.gethostname(),
        "interfaces": ifaces,
        "default_routes": defaults,
        "dns": dns_info(),
        "backend": helper.get("backend") or ("unknown" if res is None else "none"),
        "helper": res is not None,
        "pending": helper.get("pending"),
        "last_rollback": helper.get("last_rollback"),
        "rollback_seconds": cfg.network_rollback_seconds,
        "allow_remote_changes": cfg.allow_remote_network_changes,
    }


def validate_network_change(iface: str, mode: str, address: str = "", prefix: int | None = None, gateway: str = "",
                            dns: list[str] | None = None) -> dict[str, Any]:
    """Checks a change before it goes to root. Messages are for the screen (Persian)."""
    if not re.match(r"^[A-Za-z0-9_.:-]{1,15}$", iface or "") or iface == "lo":
        raise DiagError("کارت شبکه نامعتبر است.")
    if mode not in ("dhcp", "static"):
        raise DiagError("روش باید «خودکار (DHCP)» یا «دستی (IP ثابت)» باشد.")
    servers: list[str] = []
    for item in dns or []:
        item = str(item).strip()
        if not item:
            continue
        try:
            a = ipaddress.ip_address(item)
        except ValueError:
            raise DiagError(f"نشانی DNS «{item}» درست نیست؛ مثال: 192.168.10.1") from None
        if a.is_unspecified or a.is_multicast:
            raise DiagError(f"نشانی DNS «{item}» قابل استفاده نیست.")
        if str(a) not in servers:
            servers.append(str(a))
    if len(servers) > 3:
        raise DiagError("حداکثر سه سرور DNS.")
    out: dict[str, Any] = {"iface": iface, "mode": mode, "cidr": "", "gateway": "", "dns": servers}
    if mode == "dhcp":
        return out
    try:
        ip = ipaddress.ip_address(str(address).strip())
    except ValueError:
        raise DiagError("نشانی IP درست نیست؛ مثال: 192.168.10.25") from None
    if ip.version != 4:
        raise DiagError("اینجا نشانی IPv4 لازم است؛ نشانی IPv6 را در بخش IPv6 بنویسید.")
    if prefix is None or not 8 <= int(prefix) <= 32:
        raise DiagError("طول پیشوند (ماسک) باید بین ۸ و ۳۲ باشد؛ مثال: 24 یعنی 255.255.255.0")
    net = ipaddress.ip_interface(f"{ip}/{int(prefix)}").network
    if ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_link_local:
        raise DiagError("این نشانی روی کارت شبکه قابل استفاده نیست.")
    if net.prefixlen < 31 and ip in (net.network_address, net.broadcast_address):
        raise DiagError("این نشانی، نشانی شبکه یا broadcast همان زیرشبکه است؛ نشانی دیگری انتخاب کنید.")
    out["cidr"] = f"{ip}/{int(prefix)}"
    if gateway:
        try:
            gw = ipaddress.ip_address(str(gateway).strip())
        except ValueError:
            raise DiagError("نشانی دروازه (Gateway) درست نیست.") from None
        if gw.version != 4 or gw not in net or gw == ip:
            raise DiagError(f"دروازه باید نشانی دیگری داخل همان زیرشبکه ({net}) باشد.")
        out["gateway"] = str(gw)
    return out


def validate_v6_change(mode: str, address: str = "", prefix: int | None = None, gateway: str = "") -> dict[str, str]:
    """2.17: the IPv6 part of a change; "keep" leaves it alone."""
    if mode not in ("keep", "auto", "static", "off"):
        raise DiagError("روش IPv6 باید «بدون تغییر»، «خودکار»، «دستی» یا «خاموش» باشد.")
    out = {"mode6": mode, "cidr6": "", "gateway6": ""}
    if mode != "static":
        return out
    try:
        ip = ipaddress.IPv6Address(str(address).strip())
    except ValueError:
        raise DiagError("نشانی IPv6 درست نیست؛ مثال: 2001:db8::25") from None
    if prefix is None or not 16 <= int(prefix) <= 128:
        raise DiagError("طول پیشوند IPv6 باید بین ۱۶ و ۱۲۸ باشد؛ بیشتر شبکه‌ها 64 است.")
    if ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_link_local or ip.ipv4_mapped is not None:
        raise DiagError("این نشانی IPv6 روی کارت شبکه قابل استفاده نیست.")
    net = ipaddress.IPv6Interface(f"{ip}/{int(prefix)}").network
    out["cidr6"] = f"{ip}/{int(prefix)}"
    if gateway:
        try:
            gw = ipaddress.IPv6Address(str(gateway).strip())
        except ValueError:
            raise DiagError("نشانی دروازه IPv6 درست نیست؛ مثال: fe80::1") from None
        if gw == ip or not (gw.is_link_local or gw in net):
            raise DiagError(f"دروازه IPv6 باید نشانی دیگری داخل همان زیرشبکه ({net}) یا یک نشانی fe80 باشد.")
        out["gateway6"] = str(gw)
    return out


def mask_to_prefix(mask: str) -> int:
    """'255.255.255.0' -> 24 (the screen accepts both forms)."""
    try:
        return ipaddress.ip_network(f"0.0.0.0/{mask}").prefixlen
    except ValueError:
        raise DiagError("ماسک زیرشبکه درست نیست؛ مثال: 255.255.255.0 یا 24") from None


# ------------------------------------------------------------------------------------------ ping / trace
def valid_host(host: str) -> str:
    h = (host or "").strip()
    try:
        return str(ipaddress.ip_address(h))
    except ValueError:
        pass
    if not HOST_RE.match(h) or ".." in h or len(h) > 253:
        raise DiagError("نام یا نشانی مقصد درست نیست؛ مثال: 192.168.10.1 یا update.example.local")
    return h


def _local_tool(argv: list[str], timeout: float) -> tuple[int, str]:
    rc, out = _run(argv, timeout=timeout)
    if rc == 127:
        return rc, f"{argv[0]} is not installed"
    return rc, out


def ping(host: str, count: int = 4) -> dict[str, Any]:
    host = valid_host(host)
    count = max(1, min(int(count), 10))
    res = _helper("net.ping", [host, str(count)], timeout=45)
    if res is not None:
        rc, out = res.returncode, (res.stdout or "") + (res.stderr or "")
    else:
        rc, out = _local_tool(["ping", "-n", "-c", str(count), "-W", "2", host], timeout=40)
    out = out.replace("kiosk-mav-netctl: ", "")
    m = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received", out)
    rtt = re.search(r"= [\d.]+/([\d.]+)/", out)
    return {"host": host, "ok": rc == 0, "output": out[-20000:], "sent": int(m.group(1)) if m else count,
            "received": int(m.group(2)) if m else 0, "avg_ms": float(rtt.group(1)) if rtt else None}


def trace(host: str) -> dict[str, Any]:
    host = valid_host(host)
    res = _helper("net.trace", [host], timeout=90)
    if res is not None:
        rc, out = res.returncode, (res.stdout or "") + (res.stderr or "")
    elif shutil.which("traceroute"):
        rc, out = _local_tool(["traceroute", "-n", "-q", "1", "-w", "2", "-m", "20", host], timeout=75)
    else:
        rc, out = _local_tool(["tracepath", "-n", "-m", "20", host], timeout=75)
    return {"host": host, "ok": rc == 0, "output": out.replace("kiosk-mav-netctl: ", "")[-30000:]}


# ------------------------------------------------------------------------------------------- reachability
def _target_from(value: str, default_port: int = 443) -> dict[str, Any] | None:
    """'https://h:8443/x', 'ldaps://h', 'h:636', 'h' -> {host, port, scheme, url}; None when empty/invalid."""
    v = (value or "").strip()
    if not v:
        return None
    if "://" in v:
        u = urlsplit(v)
        scheme = u.scheme.lower()
        if scheme == "file":
            return {"host": "", "port": 0, "scheme": "file", "url": v}
        ports = {"https": 443, "http": 80, "ldaps": 636, "ldap": 389, "ssh": 22, "smb": 445, "sftp": 22}
        try:
            port = u.port or ports.get(scheme, default_port)
        except ValueError:
            return None
        if not u.hostname:
            return None
        return {"host": u.hostname, "port": port, "scheme": scheme, "url": v}
    host, _, port_s = v.rpartition(":") if v.count(":") == 1 else (v, "", "")
    if not port_s.isdigit():
        host, port_s = v, str(default_port)
    return {"host": host.strip("[]"), "port": int(port_s), "scheme": "tcp", "url": ""}


def reachability_targets() -> list[dict[str, Any]]:
    """Every outside service this kiosk depends on, from its own settings."""
    from backend.app.db import ScannerEngine, StorageDestination, get_session_factory
    from backend.app.scanners import updates

    cfg = get_config_manager().config
    out: list[dict[str, Any]] = []

    def add(group: str, name: str, value: str, default_port: int = 443, note: str = "") -> None:
        t = _target_from(value, default_port)
        if t is not None:
            out.append({"group": group, "name": name, "note": note, **t})

    db = get_session_factory()()
    try:
        for e in db.query(ScannerEngine).filter(ScannerEngine.enabled.is_(True)).all():
            try:
                c = json.loads(e.config_json or "{}")
            except ValueError:
                c = {}
            s = updates.load_settings(e.update_json)
            src = s.get("source", "vendor") if updates.supports_sources(e.engine_type) else ""
            if src == "vendor":
                for label, url in VENDOR_TARGETS.get(e.engine_type, []):
                    add("updates", f"{e.name}: {label}", url)
            elif src == "mirror":
                add("updates", f"{e.name}: mirror", s.get("mirror_url", ""))
            elif src == "central":
                add("updates", f"{e.name}: central", updates.central_pack_url(e.engine_type))
            elif src == "console":
                out.append({"group": "updates", "name": f"{e.name}: Kaspersky Security Center", "host": "", "port": 0,
                            "scheme": "unknown", "url": "", "note": "ksc"})
            if e.engine_type == "icap":
                add("engines", e.name, f"{c.get('host', '')}:{c.get('port', 1344)}", 1344)
            elif e.engine_type == "rest" or c.get("scan_url"):
                add("engines", e.name, str(c.get("health_url") or c.get("scan_url") or ""))
            elif c.get("mode") == "tcp" and c.get("tcp_host"):
                add("engines", e.name, f"{c.get('tcp_host')}:{c.get('tcp_port', 3310)}", 3310)
        for d in db.query(StorageDestination).filter(StorageDestination.enabled.is_(True)).all():
            try:
                c = json.loads(d.config_json or "{}")
            except ValueError:
                c = {}
            if d.driver == "smb" and c.get("host"):
                add("destinations", d.name, f"{c['host']}:{c.get('port', 445)}", 445)
            elif d.driver == "sftp" and c.get("host"):
                add("destinations", d.name, f"{c['host']}:{c.get('port', 22)}", 22)
            elif d.driver == "nfs" and ":" in str(c.get("nfs_export", "")):
                add("destinations", d.name, f"{str(c['nfs_export']).split(':', 1)[0]}:2049", 2049)
    finally:
        db.close()
    f = cfg.fleet
    if f.enabled or f.policy_url:
        add("central", "policy", f.policy_url)
        add("central", "heartbeat", f.heartbeat_url)
        if f.avpack_url:
            add("central", "avpacks", f.avpack_url.replace("{engine}", "clamav"))
    if cfg.siem.enabled and cfg.siem.host:
        add("siem", f"SIEM ({cfg.siem.protocol.upper()})", f"{cfg.siem.host}:{cfg.siem.port}", 6514,
            note="udp" if cfg.siem.protocol == "udp" else "")
    if cfg.auth.ldap.enabled and cfg.auth.ldap.server_url:
        add("signin", "LDAP / Active Directory", cfg.auth.ldap.server_url, 636)
    if cfg.auth.oidc.enabled and cfg.auth.oidc.issuer_url:
        add("signin", "SSO (OIDC)", cfg.auth.oidc.issuer_url)
    for x in cfg.system_console.extra_targets:
        add("extra", x, x)
    seen, uniq = set(), []
    for t in out:
        k = (t["group"], t["name"], t["host"], t["port"])
        if k not in seen:
            seen.add(k)
            uniq.append(t)
    return uniq


def check_target(t: dict[str, Any], timeout: float = 4.0) -> dict[str, Any]:
    """DNS -> TCP -> TLS (https/ldaps). Never sends a request body and never downloads anything."""
    r: dict[str, Any] = {**t, "dns": None, "tcp": None, "tls": None, "ms": None, "ok": False, "step": "", "error": ""}
    if t["scheme"] == "file":
        r.update(ok=Path(urlsplit(t["url"]).path).exists(), step="file", error="" if Path(urlsplit(t["url"]).path).exists() else "not found")
        return r
    if not t["host"]:
        r.update(step="config", error="address unknown")
        return r
    try:
        infos = socket.getaddrinfo(t["host"], t["port"], type=socket.SOCK_STREAM)
        r["dns"] = sorted({i[4][0] for i in infos})[:4]
    except (OSError, UnicodeError) as exc:
        r.update(step="dns", error=str(exc)[:200])
        return r
    if t.get("note") == "udp":
        r.update(ok=True, step="dns", error="udp")
        return r
    start = time.monotonic()
    try:
        sock = socket.create_connection((t["host"], t["port"]), timeout=timeout)
    except OSError as exc:
        r.update(step="tcp", tcp=False, error=(exc.strerror or str(exc))[:200])
        return r
    r["tcp"] = True
    r["ms"] = round((time.monotonic() - start) * 1000, 1)
    try:
        if t["scheme"] in ("https", "ldaps"):
            ctx = ssl.create_default_context()
            try:
                with ctx.wrap_socket(sock, server_hostname=t["host"]) as tls:
                    r["tls"] = {"ok": True, "version": tls.version()}
            except ssl.SSLCertVerificationError as exc:
                r["tls"] = {"ok": False, "error": (exc.verify_message or str(exc))[:200]}
            except (ssl.SSLError, OSError) as exc:
                r["tls"] = {"ok": False, "error": str(exc)[:200]}
            r["ok"] = bool(r["tls"]["ok"])
            r["step"] = "tls"
            if not r["ok"]:
                r["error"] = r["tls"]["error"]
        else:
            r.update(ok=True, step="tcp")
    finally:
        try:
            sock.close()
        except OSError:
            pass
    return r


def reachability(extra: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    targets = reachability_targets() + (extra or [])
    started = time.monotonic()
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(check_target, targets))
    st = network_status()
    gw = next((d["gateway"] for d in st["default_routes"] if d.get("gateway")), "")
    gateway = ping(gw, 2) if gw else None
    dns = st["dns"]["servers"]
    return {"results": results, "gateway": ({"address": gw, "ok": gateway["ok"], "avg_ms": gateway["avg_ms"]} if gateway else None),
            "dns_servers": dns, "has_default_route": bool(gw),
            "link_up": any(i["carrier"] and i["ipv4"] for i in st["interfaces"]),
            "seconds": round(time.monotonic() - started, 1),
            "at": datetime.now(timezone.utc).isoformat()}


# ---------------------------------------------------------------------------------------------- health
def _meminfo() -> dict[str, int]:
    out: dict[str, int] = {}
    for line in _read("/proc/meminfo").splitlines():
        k, _, v = line.partition(":")
        parts = v.split()
        if parts and parts[0].isdigit():
            out[k] = int(parts[0]) * 1024
    return out


def _cpu_percent(sample: float = 0.25) -> float | None:
    def snap() -> tuple[int, int] | None:
        line = _read("/proc/stat").splitlines()[:1]
        if not line:
            return None
        v = [int(x) for x in line[0].split()[1:]]
        idle = v[3] + (v[4] if len(v) > 4 else 0)
        return sum(v), idle
    a = snap()
    time.sleep(sample)
    b = snap()
    if not a or not b or b[0] == a[0]:
        return None
    return round(100.0 * (1 - (b[1] - a[1]) / (b[0] - a[0])), 1)


def _temperatures() -> list[dict[str, Any]]:
    temps = []
    for z in sorted(Path("/sys/class/thermal").glob("thermal_zone*")) if Path("/sys/class/thermal").is_dir() else []:
        t = _read(str(z / "temp"))
        if t.lstrip("-").isdigit():
            temps.append({"name": _read(str(z / "type")) or z.name, "celsius": round(int(t) / 1000, 1)})
    return temps[:8]


def _service_states() -> list[dict[str, Any]]:
    names = [n for n, _ in SERVICES]
    rc, out = _run(["systemctl", "show", "--no-pager", "-p", "Id,ActiveState,SubState,LoadState",
                    *[f"{n}.service" for n in names]], timeout=8)
    found: dict[str, dict[str, str]] = {}
    cur: dict[str, str] = {}
    for line in (out.splitlines() + [""]) if rc == 0 else []:
        if not line.strip():
            if cur.get("Id"):
                found[cur["Id"].removesuffix(".service")] = cur
            cur = {}
            continue
        k, _, v = line.partition("=")
        cur[k] = v
    res = []
    for name, essential in SERVICES:
        f = found.get(name)
        if f is None or f.get("LoadState") == "not-found":
            if essential:
                res.append({"name": name, "state": "unknown" if rc != 0 else "missing", "essential": True})
            continue
        res.append({"name": name, "state": f.get("ActiveState", ""), "sub": f.get("SubState", ""), "essential": essential})
    return res


def _time_info() -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    info: dict[str, Any] = {"utc": now.isoformat(), "local": datetime.now().astimezone().isoformat(),
                            "timezone": _read("/etc/timezone") or time.strftime("%Z")}
    rc, out = _run(["timedatectl", "show", "-p", "NTPSynchronized", "-p", "NTP", "-p", "Timezone"], timeout=5)
    if rc == 0:
        kv = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
        info.update(ntp_enabled=kv.get("NTP") == "yes", ntp_synced=kv.get("NTPSynchronized") == "yes",
                    timezone=kv.get("Timezone") or info["timezone"])
    return info


def system_health() -> dict[str, Any]:
    cfg = get_config_manager().config
    mem = _meminfo()
    load = _read("/proc/loadavg").split()
    disks = []
    for label, path in (("system", "/"), ("data", cfg.paths.data_dir), ("scratch", cfg.paths.scratch_dir)):
        try:
            u = shutil.disk_usage(path)
            disks.append({"label": label, "path": path, "total": u.total, "free": u.free,
                          "used_percent": round(u.used * 100 / u.total, 1) if u.total else 0})
        except OSError:
            continue
    uniq, seen = [], set()
    for d in disks:
        k = (d["total"], d["free"])
        if k not in seen:
            seen.add(k)
            uniq.append(d)
    os_name = ""
    for line in _read("/etc/os-release").splitlines():
        if line.startswith("PRETTY_NAME="):
            os_name = line.split("=", 1)[1].strip('"')
    up = _read("/proc/uptime").split()
    total, avail = mem.get("MemTotal", 0), mem.get("MemAvailable", 0)
    return {
        "version": __version__, "hostname": socket.gethostname(), "os": os_name, "kernel": platform.release(),
        "arch": platform.machine(), "uptime_seconds": int(float(up[0])) if up else None,
        "cpu": {"count": os.cpu_count() or 1, "percent": _cpu_percent(), "load": [float(x) for x in load[:3]] if len(load) >= 3 else []},
        "memory": {"total": total, "available": avail,
                   "used_percent": round((total - avail) * 100 / total, 1) if total else None,
                   "swap_total": mem.get("SwapTotal", 0), "swap_free": mem.get("SwapFree", 0)},
        "disks": uniq, "temperatures": _temperatures(), "services": _service_states(), "time": _time_info(),
    }


# ------------------------------------------------------------------------------------- diagnostic bundle
_SECRETISH = re.compile(r"(password|secret|token|key|passphrase|auth_header_value)", re.I)


def _redact(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: ("<redacted>" if _SECRETISH.search(str(k)) and isinstance(v, str) and v
                    and not str(k).endswith(("_secret", "_ref", "_path", "_file", "_attribute", "_name")) else _redact(v))
                for k, v in obj.items()}
    if isinstance(obj, list):
        return [_redact(x) for x in obj]
    return obj


def build_bundle(actor: str, include_reachability: bool = True) -> tuple[str, bytes, dict[str, Any]]:
    """The diagnostic bundle: a tar.gz with health, network, reachability, the kiosk's settings (no secrets),
    recent audit events and the system journal. Returns (file name, bytes, summary)."""
    from backend.app.db import AuditLog, get_session_factory
    from backend.app.main import collect_health

    host = re.sub(r"[^A-Za-z0-9_.-]", "_", socket.gethostname())[:40] or "kiosk"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%SZ")
    name = f"kiosk-mav-diag-{host}-{stamp}.tar.gz"
    files: dict[str, bytes] = {}

    def put(fname: str, data: Any) -> None:
        if isinstance(data, (dict, list)):
            data = json.dumps(data, ensure_ascii=False, indent=2, default=str)
        files[fname] = data.encode("utf-8") if isinstance(data, str) else data

    put("system-health.json", system_health())
    put("service-health.json", collect_health())
    put("network.json", network_status())
    if include_reachability:
        put("reachability.json", reachability())
    for argv, fname in ((["ip", "addr"], "ip-addr.txt"), (["ip", "route"], "ip-route.txt"), (["ip", "-6", "route"], "ip6-route.txt"),
                        (["ip", "neigh"], "ip-neigh.txt"), (["resolvectl", "status", "--no-pager"], "resolvectl.txt"),
                        (["ss", "-tunap"], "sockets.txt"), (["lsblk", "-o", "NAME,SIZE,TYPE,FSTYPE,TRAN,MOUNTPOINTS"], "lsblk.txt"),
                        (["df", "-h"], "df.txt"), (["timedatectl"], "timedatectl.txt"), (["uname", "-a"], "uname.txt")):
        rc, out = _run(argv, timeout=10)
        if rc != 127:
            put(f"commands/{fname}", out)
    put("config-redacted.json", _redact(get_config_manager().config.model_dump(mode="json")))
    db = get_session_factory()()
    try:
        rows = db.query(AuditLog).order_by(AuditLog.id.desc()).limit(2000).all()
        put("audit-recent.json", [{"id": r.id, "at": r.timestamp, "action": r.action, "actor": r.actor, "severity": r.severity,
                                   "resource": f"{r.resource_type}:{r.resource_id}", "ip": r.source_ip} for r in rows])
    finally:
        db.close()
    res = _helper("sys.journal", timeout=120)
    put("journal.txt", (res.stdout if res is not None and res.ok else
                        "(the system journal is only available through the privileged helper on the appliance)\n"))
    summary = {"product": "Kiosk-MAV", "version": __version__, "host": socket.gethostname(), "created_utc": stamp,
               "created_by": actor, "files": sorted(files), "secrets": "none (passwords, keys and tokens are never included)"}
    put("README.json", summary)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for fname, data in sorted(files.items()):
            info = tarfile.TarInfo(f"{name[:-7]}/{fname}")
            info.size, info.mtime, info.mode = len(data), int(time.time()), 0o640
            tar.addfile(info, io.BytesIO(data))
    return name, buf.getvalue(), summary
