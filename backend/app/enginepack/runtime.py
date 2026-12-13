"""Where an antivirus engine runs, behind one interface (2.6).

* ``host``      – on this machine: the classic engines (ClamAV daemon, Kaspersky KESL, YARA, vendor command
  lines) and Engine Packs whose shim runs as a host process;
* ``container`` – an Engine Pack in a Podman container (``Network=none``, read-only, memory limit), started
  from a Quadlet unit; the image is pinned to the digest in the signed manifest;
* ``network``   – an engine on another machine (ICAP, REST, a clamd on another host).

``describe(row)`` gives the admin panel, per engine: runtime, source (OS package, Engine Pack, network
service), engine version and a digest (the image digest of a pack, or the SHA-256 of the engine program on
this machine, so an admin can see which build actually scans).

2.10: containers run with Incus (``kiosk-mav-engine`` through the root helper, see containers.py); the socket path
is the same. The Quadlet renderer below is the earlier Podman design, kept for reference only.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from backend.app.enginepack.contract import Manifest

ENGINE_SOCKET_DIR = os.environ.get("KIOSK_MAV_ENGINE_SOCKET_DIR", "/run/kiosk-mav-engines")
RUNTIME_KINDS = ("host", "container", "network")

# engine type -> (Ubuntu package, default program) for the engines installed from the OS
NATIVE: dict[str, tuple[str, str]] = {
    "clamav": ("clamav-daemon", "/usr/sbin/clamd"),
    "kesl": ("kesl", "/opt/kaspersky/kesl/bin/kesl-control"),
    "yara": ("yara", "/usr/bin/yara"),
    "mdatp": ("mdatp", "/usr/bin/mdatp"),
    "eset": ("efs", "/opt/eset/efs/sbin/cls/cls"),  # 2.8.2: eea is picked in describe() when that is installed
    "sophos": ("sophos-av", "/opt/sophos-spl/plugins/av/bin/avscanner"),
    "bitdefender": ("bitdefender-security-tools", "/opt/bitdefender-security-tools/bin/bduitool"),
}
_CACHE_TTL = 300.0
_cache: dict[tuple, tuple[float, Any]] = {}
_lock = threading.Lock()
MAX_DIGEST_BYTES = 512 * 1024 * 1024


def _cached(key: tuple, fn):
    now = time.monotonic()
    with _lock:
        hit = _cache.get(key)
        if hit and now - hit[0] < _CACHE_TTL:
            return hit[1]
    val = fn()
    with _lock:
        _cache[key] = (now, val)
    return val


def clear_cache() -> None:
    with _lock:
        _cache.clear()


def package_version(pkg: str) -> str:
    """The installed version of an OS package ("" when not installed or not a dpkg system)."""
    def run() -> str:
        if not shutil.which("dpkg-query"):
            return ""
        try:
            p = subprocess.run(["dpkg-query", "-W", "-f=${Status}|${Version}", pkg], capture_output=True, text=True,
                               timeout=10, shell=False)
        except (OSError, subprocess.TimeoutExpired):
            return ""
        status, _, ver = p.stdout.partition("|")
        return ver.strip() if p.returncode == 0 and "installed" in status and "not-installed" not in status else ""

    return _cached(("pkg", pkg), run)


def file_digest(path: str) -> str:
    """sha256:<hex> of a program on this machine ("" when it is missing or too large)."""
    try:
        st = os.stat(path)
    except OSError:
        return ""
    if not os.path.isfile(path) or st.st_size > MAX_DIGEST_BYTES:
        return ""

    def run() -> str:
        h = hashlib.sha256()
        try:
            with open(path, "rb") as fh:
                for block in iter(lambda: fh.read(1024 * 1024), b""):
                    h.update(block)
        except OSError:
            return ""
        return "sha256:" + h.hexdigest()

    return _cached(("digest", path, st.st_size, st.st_mtime_ns), run)


# ----------------------------------------------------------------------------------------- runtimes
@dataclass
class EngineRuntime:
    kind: str
    pack_id: str = ""
    manifest: Manifest | None = None

    @property
    def socket_path(self) -> str:
        if self.kind == "container":
            return os.path.join(ENGINE_SOCKET_DIR, self.pack_id, "engine.sock")
        return os.path.join(ENGINE_SOCKET_DIR, f"{self.pack_id}.sock")

    @property
    def expected_digest(self) -> str:
        """Only a container is pinned to an image; a host shim reports no digest."""
        return self.manifest.image_digest if self.kind == "container" and self.manifest else ""

    def status(self) -> dict[str, Any]:
        s = self.socket_path
        return {"kind": self.kind, "socket": s, "listening": os.path.exists(s)}

    def quadlet(self) -> str:
        if self.kind != "container" or not self.manifest:
            raise ValueError("only a container pack has a Quadlet unit")
        return render_quadlet(self.manifest)


def runtime_for_pack(config: dict[str, Any], manifest: Manifest | None) -> EngineRuntime:
    kind = str((config or {}).get("runtime") or (manifest.runtimes[0] if manifest else "container"))
    if kind not in ("host", "container"):
        kind = "container"
    return EngineRuntime(kind=kind, pack_id=str((config or {}).get("pack_id") or (manifest.pack_id if manifest else "")),
                         manifest=manifest)


def render_quadlet(m: Manifest, uid_map: str = "") -> str:
    """The Quadlet ``.container`` unit for a pack (Podman 4.9+, Ubuntu 24.04 / 26.04).

    No network, read-only root, no capabilities, no new privileges, a small tmpfs for scratch, the hard
    memory and CPU limits from the signed manifest (also as systemd ``MemoryMax`` so the unit as a whole can
    never exceed it), and the image pinned by digest so only the signed build can start. The only thing
    shared with the kiosk is the folder holding the shim's socket.
    """
    image = m.image_ref if "@" in m.image_ref else f"{m.image_ref}@{m.image_digest}"
    sock_dir = os.path.join(ENGINE_SOCKET_DIR, m.pack_id)
    lines = [
        "# Generated by Kiosk-MAV from the signed manifest of this Engine Pack. Do not edit: it is rewritten.",
        "[Unit]",
        f"Description=Kiosk-MAV antivirus engine pack {m.pack_id} ({m.engine_name} {m.engine_version}, db {m.db_version or '-'})",
        "",
        "[Container]",
        f"Image={image}",
        f"ContainerName=kmav-engine-{m.pack_id}",
        "Network=none",
        "ReadOnly=true",
        "NoNewPrivileges=true",
        "DropCapability=all",
        f"Tmpfs=/tmp:rw,size={m.tmpfs_mb}m,mode=1777,nosuid,nodev,noexec",
        f"Volume={sock_dir}:/run/kmav:rw,Z",
        f"Environment=KMAV_IMAGE_DIGEST={m.image_digest}",
        f"Environment=KMAV_PACK_ID={m.pack_id}",
        f"PodmanArgs=--memory={m.memory_mb}m --memory-swap={m.memory_mb}m --cpus={m.cpus:g} --pids-limit=256",
    ]
    if uid_map:
        lines.append(f"UIDMap={uid_map}")
    lines += [
        "",
        "[Service]",
        "Restart=on-failure",
        "RestartSec=5",
        f"MemoryMax={m.memory_mb + 64}M",
        "TimeoutStartSec=300",
        "",
        "[Install]",
        "WantedBy=default.target",
        "",
    ]
    return "\n".join(lines)


# ----------------------------------------------------------------------------------------- describe
def describe(engine_type: str, config: dict[str, Any] | None, manifest: Manifest | None = None,
             pack_message: str = "") -> dict[str, Any]:
    """Runtime, source, version and digest of one engine, for the engines page and the central console."""
    cfg = config or {}
    if engine_type == "pack":
        rt = runtime_for_pack(cfg, manifest)
        return {"runtime": rt.kind, "source": "pack", "source_detail": rt.pack_id,
                "version": manifest.engine_version if manifest else "", "engine": manifest.engine_name if manifest else "",
                "digest": manifest.image_digest if manifest else "", "db_version": manifest.db_version if manifest else "",
                "serial": manifest.serial if manifest else None, "memory_mb": manifest.memory_mb if manifest else None,
                "verified": manifest is not None, "message": pack_message, "socket": rt.socket_path}
    if engine_type in ("icap", "rest"):
        where = (f"{cfg.get('host', '')}:{cfg.get('port', '')}" if engine_type == "icap"
                 else (urlparse(str(cfg.get("url") or cfg.get("endpoint") or "")).netloc or ""))
        return {"runtime": "network", "source": "network", "source_detail": where, "version": "", "digest": ""}
    if engine_type == "clamav" and cfg.get("mode") == "tcp" and str(cfg.get("tcp_host", "")) not in ("127.0.0.1", "localhost", "::1", ""):
        return {"runtime": "network", "source": "network", "source_detail": f"{cfg.get('tcp_host')}:{cfg.get('tcp_port', 3310)}",
                "version": "", "digest": ""}
    pkg, default_bin = NATIVE.get(engine_type, ("", ""))
    binary = default_bin if engine_type == "clamav" else str(cfg.get("binary_path") or default_bin)
    if engine_type == "eset":  # 2.8.2: Server Security (efs) or Endpoint Antivirus (eea), scanned with cls
        from backend.app.scanners.eset_scanner import PRODUCT_OF, resolve_cls

        binary = resolve_cls(cfg.get("binary_path"))
        pkg = PRODUCT_OF.get(binary, ("efs", ""))[0]
    ver = package_version(pkg) if pkg else ""
    return {"runtime": "host", "source": "os_package" if ver else "program", "source_detail": pkg if ver else binary,
            "version": ver, "digest": file_digest(binary) if binary else "", "program": binary}


def describe_json(engine_type: str, config_json: str | None) -> dict[str, Any]:
    try:
        cfg = json.loads(config_json or "{}")
    except (ValueError, TypeError):
        cfg = {}
    if engine_type == "pack":
        from backend.app.enginepack.contract import load_installed

        inst = load_installed(str(cfg.get("pack_id") or ""))
        return describe(engine_type, cfg, inst.manifest if inst.verified else None, inst.message)
    return describe(engine_type, cfg)


def socket_allowed(path: str) -> bool:
    """A pack socket is always under the engine socket folder (the kiosk never connects elsewhere)."""
    try:
        return Path(path).resolve().is_relative_to(Path(ENGINE_SOCKET_DIR).resolve())
    except (OSError, ValueError):
        return False
