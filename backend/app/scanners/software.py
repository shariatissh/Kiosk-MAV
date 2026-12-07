"""2.7: software and other high-risk files (installers, programs, scripts, disk images, firmware).

These files run code by design, so a content check can only prove *what kind* of file it is, never that it is
safe. Saeed's decision (2026-12-07): they may be transferred only with strict guards, all of them required:

1. the user's role has "Software: only approved files" switched on (off by default; the formats below can
   not be ticked for any other role);
2. every antivirus that scanned the file says clean (not just the policy's minimum number);
3. the file's exact SHA-256 is on the **approved software** list;
4. an entry joins that list only after two different administrators agreed (one proposes, another confirms;
   neither may be the person who brought the file);
5. every step is audited (WARNING), and the signed transfer manifest names both approvers.

When a user brings an unapproved file, the transfer leaves it out and the kiosk records an approval request
with the file's code (SHA-256), name, size and antivirus results, so the administrators do not need to
type a hash by hand.
"""

from __future__ import annotations

import re
import struct
from pathlib import Path

# ext -> kind
WINDOWS_PE = {"exe", "dll", "sys", "ocx", "efi"}
WINDOWS_PACKAGES = {"msi", "msp", "msix", "appx", "cab"}
SCRIPTS = {"ps1", "psm1", "bat", "cmd", "vbs", "sh", "py"}
LINUX_PACKAGES = {"deb", "rpm", "appimage"}
JAVA_ANDROID = {"jar", "apk"}
DISK_IMAGES = {"iso", "img", "vhd", "vhdx", "vmdk", "qcow2", "ova"}
FIRMWARE = {"bin", "hex", "fw", "rom", "cap"}

SOFTWARE_EXTS = WINDOWS_PE | WINDOWS_PACKAGES | SCRIPTS | LINUX_PACKAGES | JAVA_ANDROID | DISK_IMAGES | FIRMWARE

# Formats where the bytes have no fixed signature: the approved SHA-256 is the only proof of identity.
HASH_ONLY = {"img", "bin", "fw", "rom", "cap"}

OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_SCRIPT_TEXT = SCRIPTS | {"hex"}


def _is_text(head: bytes) -> bool:
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        return True  # UTF-16 text has NUL bytes by nature
    return b"\x00" not in head


def header_ok(ext: str, head: bytes) -> tuple[bool, str]:  # noqa: C901 - one table of formats
    if ext in WINDOWS_PE:
        if not head.startswith(b"MZ") or len(head) < 64:
            return False, "Expected a Windows program (MZ header)"
        pe = struct.unpack("<I", head[60:64])[0]
        if pe + 4 <= len(head) and head[pe:pe + 4] != b"PE\x00\x00":
            return False, "MZ header without a PE signature"
        return True, ""
    if ext in ("msi", "msp"):
        return head.startswith(OLE_MAGIC), "Expected a Windows Installer package (OLE2)"
    if ext in ("msix", "appx", "jar", "apk"):
        return head.startswith(b"PK\x03\x04"), f"Expected a ZIP-based .{ext} package"
    if ext == "cab":
        return head.startswith(b"MSCF"), "Expected a Microsoft cabinet (MSCF)"
    if ext in _SCRIPT_TEXT:
        if not _is_text(head):
            return False, "Binary data in a script/text file"
        if ext == "hex":
            return head.lstrip().startswith(b":"), "Expected Intel HEX records (':' lines)"
        return True, ""
    if ext == "deb":
        return head.startswith(b"!<arch>\ndebian-binary"), "Expected a Debian package (ar archive with debian-binary)"
    if ext == "rpm":
        return head.startswith(b"\xed\xab\xee\xdb"), "Expected an RPM package"
    if ext == "appimage":
        return head.startswith(b"\x7fELF"), "Expected an AppImage (ELF program)"
    if ext == "vhdx":
        return head.startswith(b"vhdxfile"), "Expected a Hyper-V VHDX disk"
    if ext == "vmdk":
        return head.startswith(b"KDMV") or head.lstrip().startswith(b"# Disk DescriptorFile"), "Expected a VMware VMDK disk"
    if ext == "qcow2":
        return head.startswith(b"QFI\xfb"), "Expected a QEMU qcow2 disk"
    if ext == "ova":
        return len(head) >= 262 and head[257:262] == b"ustar", "Expected an OVA appliance (tar)"
    if ext in ("iso", "vhd") or ext in HASH_ONLY:
        return True, ""  # signature lies beyond the first 1 KiB, or there is none: checked on the copy / by hash
    return False, f"No content validator exists for '.{ext}'"


def check_structure(ext: str, path: Path) -> str | None:
    size = path.stat().st_size
    if size == 0:
        return "Empty file"
    try:
        with path.open("rb") as f:
            if ext == "iso":
                if size < 0x8006:
                    return "Too small for a disc image"
                f.seek(0x8001)
                ident = f.read(5)
                if ident not in (b"CD001", b"BEA01"):
                    return "Expected an ISO 9660 / UDF disc image (CD001 at 0x8001)"
            elif ext == "vhd":
                f.seek(max(0, size - 512))
                tail = f.read(512)
                f.seek(0)
                if not (tail.startswith(b"conectix") or f.read(8) == b"conectix"):
                    return "Expected a VHD disk (conectix footer)"
            elif ext == "hex":
                for raw in f:
                    line = raw.strip()
                    if line and not re.fullmatch(rb":[0-9A-Fa-f]{10,}", line):
                        return "Not an Intel HEX file (each line must be a ':' record)"
    except OSError as exc:
        return f"Structural validation failed: {exc}"
    return None
