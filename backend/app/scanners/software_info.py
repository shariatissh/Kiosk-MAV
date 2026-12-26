"""2.15: what an administrator needs to decide about a held software file, read offline from the file itself.

* ``kind``: the real kind in plain words (Windows program, Windows installer, script, disk image, ...);
* Windows programs: product, company, version and description from the version resource, and the Authenticode
  signature, checked since 2.17 (authenticode.py): whether the file is unchanged, who signed it, which authority
  certified them and when;
* scripts: the first lines, so the administrator can read what it does.

Everything here is best effort and bounded (it never reads more than READ_LIMIT bytes); a damaged file just gives
fewer details.
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any

from backend.app.scanners.software import (
    DISK_IMAGES,
    FIRMWARE,
    JAVA_ANDROID,
    LINUX_PACKAGES,
    SCRIPTS,
    WINDOWS_PACKAGES,
    WINDOWS_PE,
)

READ_LIMIT = 64 * 1024 * 1024
SCRIPT_PREVIEW_LINES = 40
SCRIPT_PREVIEW_BYTES = 4096
VERSION_KEYS = ("ProductName", "CompanyName", "FileVersion", "ProductVersion", "FileDescription", "OriginalFilename")

KINDS = {
    "pe": ("برنامه ویندوز", "Windows program"),
    "win_pkg": ("بسته نصب ویندوز", "Windows installer package"),
    "script": ("اسکریپت (متن دستورها)", "Script (text commands)"),
    "linux_pkg": ("بسته نصب لینوکس", "Linux package"),
    "java": ("برنامه جاوا یا اندروید", "Java or Android app"),
    "disk": ("ایمیج دیسک", "Disk image"),
    "firmware": ("فرم‌ور (نرم‌افزار داخلی دستگاه)", "Firmware"),
}


def _kind(ext: str) -> str:
    for key, group in (("pe", WINDOWS_PE), ("win_pkg", WINDOWS_PACKAGES), ("script", SCRIPTS),
                       ("linux_pkg", LINUX_PACKAGES), ("java", JAVA_ANDROID), ("disk", DISK_IMAGES),
                       ("firmware", FIRMWARE)):
        if ext in group:
            return key
    return "firmware" if ext == "hex" else ""


def _utf16_at(data: bytes, start: int, max_chars: int) -> str:
    end = start
    limit = min(len(data), start + max_chars * 2)
    while end + 1 < limit and data[end:end + 2] != b"\x00\x00":
        end += 2
    try:
        return data[start:end].decode("utf-16-le", errors="replace").strip()
    except Exception:
        return ""


def version_strings(data: bytes) -> dict[str, str]:
    """Values of the StringFileInfo entries (each is a String struct: wLength, wValueLength, wType, key, value)."""
    out: dict[str, str] = {}
    for key in VERSION_KEYS:
        needle = key.encode("utf-16-le") + b"\x00\x00"
        pos = data.find(needle)
        while pos >= 6 and key not in out:
            struct_start = pos - 6
            w_len, w_val, w_type = struct.unpack_from("<HHH", data, struct_start)
            if w_type == 1 and 0 < w_len < 4096 and 0 < w_val < 1024:
                val_start = pos + len(needle)
                val_start += (4 - (val_start - struct_start) % 4) % 4
                value = _utf16_at(data, val_start, w_val)
                if value:
                    out[key] = value[:200]
                    break
            pos = data.find(needle, pos + 2)
    return out


def _pe_security_dir(data: bytes) -> tuple[int, int] | None:
    if len(data) < 64 or not data.startswith(b"MZ"):
        return None
    pe = struct.unpack_from("<I", data, 60)[0]
    if pe + 24 > len(data) or data[pe:pe + 4] != b"PE\x00\x00":
        return None
    opt = pe + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    dirs = opt + (96 if magic == 0x10B else 112 if magic == 0x20B else -1)
    if dirs < opt:
        return None
    entry = dirs + 4 * 8  # IMAGE_DIRECTORY_ENTRY_SECURITY
    if entry + 8 > len(data):
        return None
    off, size = struct.unpack_from("<II", data, entry)
    return (off, size) if off and size else None


def _name_of(cert: Any) -> str:
    from cryptography.x509.oid import NameOID

    for oid in (NameOID.ORGANIZATION_NAME, NameOID.COMMON_NAME):
        attrs = cert.subject.get_attributes_for_oid(oid)
        if attrs:
            return str(attrs[0].value)[:200]
    return cert.subject.rfc4514_string()[:200]


def signature_publisher(path: Path, data: bytes) -> dict[str, str] | None:
    """The publisher named by the leaf certificate of the Authenticode signature (not verified)."""
    sec = _pe_security_dir(data)
    if not sec:
        return None
    off, size = sec
    try:
        with path.open("rb") as fh:  # the certificate table is at the end of the file, often past READ_LIMIT
            fh.seek(off)
            blob = fh.read(min(size, 1024 * 1024))
        if len(blob) < 8:
            return None
        length, _rev, cert_type = struct.unpack_from("<IHH", blob, 0)
        if cert_type != 0x0002:  # WIN_CERT_TYPE_PKCS_SIGNED_DATA
            return None
        from cryptography.hazmat.primitives.serialization import pkcs7

        from backend.app.scanners.authenticode import read

        body = blob[8:length]
        certs = pkcs7.load_der_pkcs7_certificates(body[:read(body, 0, len(body)).end])  # without the padding zeros
    except Exception:
        return {"publisher": "", "state": "unreadable"}
    if not certs:
        return {"publisher": "", "state": "unreadable"}
    issuers = {c.issuer.rfc4514_string() for c in certs}
    leaves = [c for c in certs if c.subject.rfc4514_string() not in issuers] or certs
    leaf = leaves[0]
    try:
        until = leaf.not_valid_after_utc.date().isoformat()
    except Exception:
        until = ""
    return {"publisher": _name_of(leaf), "issuer": _name_of_issuer(leaf), "valid_until": until, "state": "named"}


def _name_of_issuer(cert: Any) -> str:
    from cryptography.x509.oid import NameOID

    for oid in (NameOID.ORGANIZATION_NAME, NameOID.COMMON_NAME):
        attrs = cert.issuer.get_attributes_for_oid(oid)
        if attrs:
            return str(attrs[0].value)[:200]
    return ""


def script_preview(path: Path) -> str:
    try:
        with path.open("rb") as fh:
            raw = fh.read(SCRIPT_PREVIEW_BYTES)
    except OSError:
        return ""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = raw.decode("utf-16", errors="replace")
    else:
        text = raw.decode("utf-8", errors="replace")
    return "\n".join(text.splitlines()[:SCRIPT_PREVIEW_LINES])


def describe(path: Path, ext: str) -> dict[str, Any]:
    ext = ext.lower().lstrip(".")
    kind = _kind(ext)
    info: dict[str, Any] = {"kind": kind, "ext": ext}
    try:
        if kind == "pe":
            with path.open("rb") as fh:
                data = fh.read(READ_LIMIT)
            info["version"] = version_strings(data)
            sig = signature_publisher(path, data)
            info["signature"] = sig or {"publisher": "", "state": "none"}
            if sig:
                from backend.app.scanners import authenticode

                checked = authenticode.verify(path)
                info["signature"] = {**sig, "check": checked.as_dict()}
                if checked.state == "valid":
                    info["signature"]["publisher"] = checked.publisher
        elif kind == "script":
            info["preview"] = script_preview(path)
    except OSError:
        pass
    return info
