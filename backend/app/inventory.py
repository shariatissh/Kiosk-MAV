"""2.5.3: software inventory of this device, for the central console's vulnerability assessment.

A device connected to a central console sends this when it changes (the check-in carries only its hash; the
console asks for the full inventory when the hash is new). The console compares it with its offline
vulnerability database (central/vulndb.py). Nothing here is personal: operating system, kernel, installed
Debian/Ubuntu packages, the Python libraries and vendored web libraries shipped inside Kiosk-MAV.

Packages are read straight from /var/lib/dpkg/status (no subprocess, works without root). Each package has a
``use`` mark so the console can rank findings by real exposure:

* ``running_kernel`` – a package of the kernel that is running now;
* ``old_kernel``     – a kernel package installed but not running (matters only after a reboot into it);
* ``media``          – handles untrusted drives or files (file systems, archives, antivirus, video, crypto…);
* ``network``        – listens on or talks to the network (nginx, OpenSSL, SSH…);
* ``""``             – everything else that is installed.
"""

from __future__ import annotations

import hashlib
import json
import platform
import re
from pathlib import Path
from typing import Any

RELEASE_DIR = Path(__file__).resolve().parents[2]

# source package names (Debian/Ubuntu) that touch untrusted media or files on a kiosk / MAV server
MEDIA_SOURCES = {
    "ntfs-3g", "exfatprogs", "fuse-exfat", "exfat-utils", "dosfstools", "e2fsprogs", "util-linux", "apfs-fuse",
    "jmtpfs", "gphotofs", "libmtp", "libgphoto2",
    "dislocker", "cryptsetup", "libarchive", "7zip", "p7zip", "p7zip-rar", "unrar-nonfree", "clamav", "ffmpeg",
    "file", "libmagic", "bubblewrap", "fuse3", "fuse", "udisks2", "mtools", "libxml2", "libpng1.6", "libjpeg-turbo",
    "tiff", "libwebp", "poppler", "libexif", "usbguard", "systemd", "glibc", "zlib", "xz-utils", "bzip2", "lz4",
    "zstd", "libzip", "unzip", "gzip", "tar", "libyaml", "yara", "libheif", "libde265", "libsndfile", "exiv2",
}
NETWORK_SOURCES = {"nginx", "openssl", "openssh", "gnutls28", "curl", "libssh", "wayvnc", "x11vnc", "nftables",
                   "iptables", "network-manager", "netplan.io", "isc-dhcp", "dhcpcd", "sudo", "libnl3", "ca-certificates"}
PYTHON_SOURCES = re.compile(r"^python3\.\d+$")

# web libraries vendored in frontend/vendor (npm names; versions from their VERSIONS/LICENSE notes)
VENDORED = [
    {"ecosystem": "npm", "name": "@xterm/xterm", "version": "6.0.0"},
    {"ecosystem": "npm", "name": "@xterm/addon-fit", "version": "0.11.0"},
]


def parse_os_release(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def parse_dpkg_status(text: str) -> list[dict[str, str]]:
    """Installed packages from /var/lib/dpkg/status: name, version, source, source_version, arch."""
    pkgs = []
    for block in text.split("\n\n"):
        fields: dict[str, str] = {}
        key = ""
        for line in block.splitlines():
            if line[:1] in (" ", "\t"):
                continue  # continuation lines (descriptions, conffiles)
            if ":" in line:
                key, val = line.split(":", 1)
                fields[key.strip().lower()] = val.strip()
        if not fields.get("package") or not fields.get("version"):
            continue
        if fields.get("status", "").split()[-1:] != ["installed"]:
            continue
        src, src_ver = fields["package"], fields["version"]
        if fields.get("source"):
            m = re.match(r"^(\S+)(?:\s+\(([^)]+)\))?", fields["source"])
            if m:
                src = m.group(1)
                src_ver = m.group(2) or fields["version"]
        pkgs.append({"name": fields["package"], "version": fields["version"], "source": src, "source_version": src_ver,
                     "arch": fields.get("architecture", "")})
    return pkgs


def kernel_release_of(pkg: str) -> str | None:
    m = re.match(r"^linux-(?:image|modules|modules-extra|image-unsigned|headers|tools)-(\d+\.\d+[^\s]*)$", pkg)
    return m.group(1) if m else None


def use_of(pkg: dict[str, str], running_kernel: str) -> str:
    rel = kernel_release_of(pkg["name"])
    if rel:
        return "running_kernel" if rel == running_kernel else "old_kernel"
    src = pkg["source"]
    if src in MEDIA_SOURCES or PYTHON_SOURCES.match(src):
        return "media"
    if src in NETWORK_SOURCES:
        return "network"
    return ""


def python_packages() -> list[dict[str, str]]:
    """Libraries of the Python environment Kiosk-MAV runs in (they ship with Kiosk-MAV: fixing one needs a new
    Kiosk-MAV release, not an operating system update)."""
    from importlib import metadata

    seen: dict[str, str] = {}
    for d in metadata.distributions():
        name = (d.metadata["Name"] or "").strip()
        if name and name.lower() not in seen:
            seen[name.lower()] = d.version
    return [{"ecosystem": "PyPI", "name": n, "version": v} for n, v in sorted(seen.items())]


def collect(root: Path | str = "/", kernel: str | None = None, with_python: bool = True) -> dict[str, Any]:
    from backend.app import __version__

    root = Path(root)
    try:
        osr = parse_os_release((root / "etc/os-release").read_text())
    except OSError:
        try:
            osr = parse_os_release((root / "usr/lib/os-release").read_text())
        except OSError:
            osr = {}
    kernel = kernel or platform.release()
    try:
        pkgs = parse_dpkg_status((root / "var/lib/dpkg/status").read_text(errors="replace"))
    except OSError:
        pkgs = []
    rows = []
    for p in sorted(pkgs, key=lambda x: x["name"]):
        u = use_of(p, kernel)
        # compact rows: [name, version, source ("" = same as name), source version ("" = same), use]
        rows.append([p["name"], p["version"], "" if p["source"] == p["name"] else p["source"],
                     "" if p["source_version"] == p["version"] else p["source_version"], u])
    inv = {
        "schema": 1,
        "os": {"id": osr.get("ID", ""), "version_id": osr.get("VERSION_ID", ""), "codename": osr.get("VERSION_CODENAME", ""),
               "id_like": osr.get("ID_LIKE", ""), "pretty": osr.get("PRETTY_NAME", "")},
        "kernel": kernel, "arch": platform.machine(),
        "kiosk_mav": __version__,
        "packages": rows,
        "bundled": (python_packages() if with_python else []) + VENDORED,
    }
    inv["hash"] = inventory_hash(inv)
    return inv


def inventory_hash(inv: dict[str, Any]) -> str:
    body = {k: v for k, v in inv.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def expand(inv: dict[str, Any]) -> list[dict[str, str]]:
    """Compact package rows back to dicts (used by the console)."""
    out = []
    for r in inv.get("packages") or []:
        if not isinstance(r, list) or len(r) < 2:
            continue
        name, ver = str(r[0]), str(r[1])
        src = str(r[2]) if len(r) > 2 and r[2] else name
        sver = str(r[3]) if len(r) > 3 and r[3] else ver
        use = str(r[4]) if len(r) > 4 else ""
        out.append({"name": name, "version": ver, "source": src, "source_version": sver, "use": use})
    return out
