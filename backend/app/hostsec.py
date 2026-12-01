"""Host security posture checks that the application itself cannot fix (kernel CVEs, USB authorization).

A media kiosk *must* load usb-storage/uas, so kernel bugs reachable by merely plugging in a USB stick are the
most important host risk. Example: CVE-2026-98232 "USB2Shell" – SCSI core Command Duration Limits (CDL)
probing copies device-supplied lengths into a stack buffer; a malicious device that claims to be an ATA disk
with CDL support gets kernel stack read/write at plug time (before login, before mount). Introduced in Linux
6.5; fixed upstream by stable commit 3d676e458fe0. Nothing inside Kiosk-MAV runs before that probe, so the
mitigations are: a patched kernel, and USB authorization (USBGuard approved-media mode / authorized_default=0)
so untrusted devices never get a driver bound.

``kernel_usb_cve_status()`` is reported in /api/admin/health, /metrics, the admin overview and the self-test.
Detection is a heuristic: the distribution kernel changelog is searched for the CVE id (Ubuntu and Debian list
fixed CVEs there); "unknown" means the operator must confirm with the vendor advisory.
"""

from __future__ import annotations

import gzip
import os
import platform
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class KernelCve:
    cve: str
    name: str
    introduced: tuple[int, int]
    fixed_in_stable_commit: str
    summary: str


USB_KERNEL_CVES: tuple[KernelCve, ...] = (
    KernelCve(
        cve="CVE-2026-98232",
        name="USB2Shell",
        introduced=(6, 5),
        fixed_in_stable_commit="3d676e458fe0c566f5a62753dc696b6a862fc412",
        summary="SCSI CDL probe stack overflow reachable by plugging a malicious USB storage device",
    ),
)


def _kernel_version(release: str) -> tuple[int, int]:
    m = re.match(r"(\d+)\.(\d+)", release)
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


def _changelog_text(release: str) -> str:
    candidates = [
        Path(f"/usr/share/doc/linux-image-{release}/changelog.Debian.gz"),
        Path(f"/usr/share/doc/linux-modules-{release}/changelog.Debian.gz"),
    ]
    for p in candidates:
        try:
            if p.is_file():
                with gzip.open(p, "rt", encoding="utf-8", errors="replace") as fh:
                    return fh.read(64 * 1024 * 1024)
        except OSError:
            continue
    return ""


def reboot_pending() -> bool:
    return Path("/var/run/reboot-required").exists()


def kernel_usb_cve_status(release: str | None = None, changelog: str | None = None) -> dict:
    release = release or platform.release()
    ver = _kernel_version(release)
    text = _changelog_text(release) if changelog is None else changelog
    findings = []
    for c in USB_KERNEL_CVES:
        if ver < c.introduced:
            state = "not_affected"
        elif c.cve in text:
            state = "patched"
        else:
            state = "vulnerable_or_unknown"
        findings.append({"cve": c.cve, "name": c.name, "state": state, "summary": c.summary,
                         "introduced": f"{c.introduced[0]}.{c.introduced[1]}", "fix_commit": c.fixed_in_stable_commit[:12]})
    exposed = [f for f in findings if f["state"] == "vulnerable_or_unknown"]
    return {
        "ok": not exposed,
        "kernel": release,
        "reboot_pending": reboot_pending(),
        "findings": findings,
        "usb_authorization": usb_authorization_status(),
        "advice": (
            "Install the vendor kernel update that fixes "
            + ", ".join(f["cve"] for f in exposed)
            + " and reboot; until then enable USBGuard approved-media mode (kiosk-mav-usbguard-policy --approved-media)."
        ) if exposed else "",
    }


def usb_authorization_status() -> dict:
    """Is a new USB device blocked *before* a driver binds? (USBGuard AuthorizedDefault / authorized_default)."""
    roots = sorted(Path("/sys/bus/usb/devices").glob("usb*")) if Path("/sys/bus/usb/devices").is_dir() else []
    defaults = set()
    for r in roots:
        try:
            defaults.add((r / "authorized_default").read_text().strip())
        except OSError:
            pass
    usbguard_active = False
    if shutil.which("systemctl"):
        try:
            usbguard_active = subprocess.run(["systemctl", "is-active", "--quiet", "usbguard"], timeout=5).returncode == 0
        except Exception:
            usbguard_active = False
    approved_mode = False
    try:
        approved_mode = "kiosk-mav approved-media" in Path("/etc/usbguard/rules.conf").read_text(errors="replace")
    except OSError:
        pass
    deny_by_default = bool(defaults) and defaults <= {"0", "2"}
    return {
        "usbguard_active": usbguard_active,
        "kernel_authorized_default": sorted(defaults),
        "deny_before_driver_bind": deny_by_default and usbguard_active,
        "approved_media_mode": approved_mode and usbguard_active,
        "boot_cmdline_deny": "usbcore.authorized_default=0" in _cmdline(),
    }


def _cmdline() -> str:
    try:
        return Path("/proc/cmdline").read_text()
    except OSError:
        return os.environ.get("KIOSK_MAV_FAKE_CMDLINE", "")
