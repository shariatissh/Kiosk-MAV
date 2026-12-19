"""Host security posture checks that the application itself cannot fix (kernel CVEs, USB authorization).

A media kiosk *must* load usb-storage/uas, so kernel bugs reachable by merely plugging in a USB stick are the
most important host risk. Example: CVE-2026-98232 "USB2Shell" – SCSI core Command Duration Limits (CDL)
probing copies device-supplied lengths into a stack buffer; a malicious device that claims to be an ATA disk
with CDL support gets kernel stack read/write at plug time (before login, before mount). Introduced in Linux
6.5; fixed upstream by stable commit 3d676e458fe0. Nothing inside Kiosk-MAV runs before that probe, so the
mitigations are: a patched kernel, and USB authorization (USBGuard approved-media mode / authorized_default=0)
so untrusted devices never get a driver bound.

``kernel_usb_cve_status()`` is reported in /api/admin/health, /metrics, the admin overview and the self-test.
Detection is a heuristic: the distribution kernel changelogs are searched for the CVE id (Ubuntu and Debian list
fixed CVEs there) and, since 2.12.2, for the title of the fixing patch (Ubuntu often lists only the title), and the
running kernel's package number is compared with the first fixed one of its distribution release. States: ``not_affected`` (older than the bug), ``patched`` (the CVE is in a changelog),
``vulnerable`` (changelogs were read and do not list the fix), ``unknown`` (no kernel changelog could be read, e.g.
/usr/share/doc excluded by dpkg: the operator must confirm with the vendor advisory or let the central console
check the kernel package against its vulnerability database).

2.5.3 fix: on Ubuntu ``linux-image-<release>`` is built from the ``linux-signed`` source, whose changelog only says
"Main version: …" and never lists a CVE. Up to 2.5.2 that file was read *instead of* the real kernel changelog
(``linux-modules-<release>``), so every Ubuntu kernel was reported as "not patched". Now every kernel changelog
of the running release is read, and "could not be checked" is no longer shown as "not patched".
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
    # 2.12.2: Ubuntu often lists a kernel fix in the changelog by its patch title only, without the CVE id; up to
    # 2.12.0 that made every patched Ubuntu kernel "vulnerable". Titles of the fixing patch(es), matched too:
    fix_subjects: tuple[str, ...] = ()
    # first fixed distribution kernel package version per OS release (from the vendor's OSV records); a running
    # kernel of that release at or above it is patched even if no changelog can be read
    fixed_versions: tuple[tuple[str, str], ...] = ()


USB_KERNEL_CVES: tuple[KernelCve, ...] = (
    KernelCve(
        cve="CVE-2026-98232",
        name="USB2Shell",
        introduced=(6, 5),
        fixed_in_stable_commit="3d676e458fe0c566f5a62753dc696b6a862fc412",
        summary="SCSI CDL probe stack overflow reachable by plugging a malicious USB storage device",
        fix_subjects=("scsi: core: Validate MODE SENSE lengths in scsi_cdl_enable()",),
        fixed_versions=(("ubuntu-24.04", "6.8.0-149"), ("ubuntu-26.04", "7.0.0-42")),
    ),
)


def os_release_id(path: Path = Path("/etc/os-release")) -> str:
    """``ubuntu-24.04`` style id of the running distribution ("" when unknown)."""
    try:
        kv = dict(line.split("=", 1) for line in path.read_text(encoding="utf-8").splitlines() if "=" in line)
    except OSError:
        return ""
    return f"{kv.get('ID', '').strip(chr(34))}-{kv.get('VERSION_ID', '').strip(chr(34))}".lower().strip("-")


def _pkg_version(release: str) -> tuple[int, ...] | None:
    """``7.0.0-48-generic`` -> (7, 0, 0, 48); None for a kernel without a distribution ABI number."""
    m = re.match(r"(\d+)\.(\d+)\.(\d+)-(\d+)", release)
    return tuple(int(x) for x in m.groups()) if m else None


def _fixed_by_version(c: KernelCve, release: str, distro: str) -> bool:
    have = _pkg_version(release)
    for d, ver in c.fixed_versions:
        if d == distro and have is not None:
            need = _pkg_version(ver)
            # only a kernel of the same upstream series can be compared by its package number
            if need is not None and have[:3] == need[:3] and have >= need:
                return True
            if need is not None and have[:2] > need[:2]:
                return True
    return False


def _kernel_version(release: str) -> tuple[int, int]:
    m = re.match(r"(\d+)\.(\d+)", release)
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


DOC_ROOT = Path("/usr/share/doc")
# every package that can carry the kernel changelog of one release (Ubuntu: linux-modules is built from the real
# "linux" source; linux-image is linux-signed and only says "Main version"; Debian: linux-image-<release>)
CHANGELOG_PACKAGES = ("linux-modules-{r}", "linux-image-{r}", "linux-image-unsigned-{r}", "linux-modules-extra-{r}",
                      "linux-image-{r}-unsigned")
_CL_CACHE: dict[tuple, str] = {}


def changelog_paths(release: str, doc_root: Path | None = None) -> list[Path]:
    root = doc_root or DOC_ROOT
    out = []
    for pat in CHANGELOG_PACKAGES:
        d = root / pat.format(r=release)
        for name in ("changelog.Debian.gz", "changelog.gz"):
            p = d / name
            if p.is_file():
                out.append(p)
                break
    return out


def _changelog_text(release: str, doc_root: Path | None = None) -> str:
    """All kernel changelogs of ``release`` joined (cached by path and modification time: health runs often and
    an Ubuntu kernel changelog is tens of megabytes)."""
    paths = changelog_paths(release, doc_root)
    key = tuple((str(p), p.stat().st_mtime_ns) for p in paths)
    if key in _CL_CACHE:
        return _CL_CACHE[key]
    parts = []
    for p in paths:
        try:
            with gzip.open(p, "rt", encoding="utf-8", errors="replace") as fh:
                parts.append(fh.read(64 * 1024 * 1024))
        except (OSError, EOFError):
            continue
    text = "\n".join(parts)
    _CL_CACHE.clear()
    _CL_CACHE[key] = text
    return text


def _lists_cves(text: str) -> bool:
    """A changelog that lists at least one CVE id is a real kernel changelog (not a linux-signed stub)."""
    return bool(re.search(r"CVE-\d{4}-\d{4,}", text))


def reboot_pending() -> bool:
    return Path("/var/run/reboot-required").exists()


def kernel_usb_cve_status(release: str | None = None, changelog: str | None = None, distro: str | None = None) -> dict:
    release = release or platform.release()
    distro = os_release_id() if distro is None else distro
    ver = _kernel_version(release)
    text = _changelog_text(release) if changelog is None else changelog
    findings = []
    readable = _lists_cves(text)
    for c in USB_KERNEL_CVES:
        if ver < c.introduced:
            state = "not_affected"
        elif c.cve in text or any(sub in text for sub in c.fix_subjects) or _fixed_by_version(c, release, distro):
            state = "patched"
        elif readable:
            state = "vulnerable"
        else:
            state = "unknown"
        findings.append({"cve": c.cve, "name": c.name, "state": state, "summary": c.summary,
                         "introduced": f"{c.introduced[0]}.{c.introduced[1]}", "fix_commit": c.fixed_in_stable_commit[:12]})
    exposed = [f for f in findings if f["state"] == "vulnerable"]
    unknown = [f for f in findings if f["state"] == "unknown"]
    return {
        # "unknown" is not "not patched": it is shown as "could not be checked" (and the central console can still
        # check the kernel package against its vulnerability database)
        "ok": not exposed,
        "verified": not unknown,
        "changelog_found": readable,
        "unknown": [f["cve"] for f in unknown],
        "kernel": release,
        "reboot_pending": reboot_pending(),
        "findings": findings,
        "usb_authorization": usb_authorization_status(),
        "advice": (
            "Install the vendor kernel update that fixes "
            + ", ".join(f["cve"] for f in exposed)
            + " and reboot; until then enable USBGuard approved-media mode (kiosk-mav-usbguard-policy --approved-media)."
        ) if exposed else (
            "The kernel changelog could not be read (is /usr/share/doc excluded by dpkg?), so "
            + ", ".join(f["cve"] for f in unknown)
            + " could not be checked. Confirm with the vendor advisory, or let the central console check the kernel"
            " package; until then enable USBGuard approved-media mode."
        ) if unknown else "",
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
            usbguard_active = subprocess.run(["systemctl", "is-active", "--quiet", "usbguard"], timeout=5,
                                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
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
