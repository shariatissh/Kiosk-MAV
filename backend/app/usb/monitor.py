"""USB Block Device Detection, Safe Read-Only Mount/Eject, and Read-Only File Browser."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from backend.app.config import get_config_manager, is_dev_mode
from backend.app.privileged import HelperUnavailable, run_privileged

MAX_FILES_PER_SELECTION = 200_000
MAX_DIRECTORY_DEPTH = 48


@dataclass
class UsbDeviceInfo:
    id: str  # e.g., sdb1 or mock_drive
    device_path: str  # /dev/sdb1 or mock://...
    name: str
    vendor: str
    model: str
    serial: str
    filesystem: str
    label: str
    size_bytes: int
    mountpoint: str
    is_mock: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "device_path": self.device_path,
            "name": self.name,
            "vendor": self.vendor,
            "model": self.model,
            "serial": self.serial,
            "filesystem": self.filesystem,
            "label": self.label,
            "size_bytes": self.size_bytes,
            "mountpoint": self.mountpoint,
            "is_mounted": bool(self.mountpoint),
            "is_mock": self.is_mock,
        }


def _extract_partitions(dev: dict[str, Any], parent_meta: dict[str, str]) -> list[UsbDeviceInfo]:
    results: list[UsbDeviceInfo] = []
    children = dev.get("children") or []
    vendor = (dev.get("vendor") or parent_meta.get("vendor") or "").strip()
    model = (dev.get("model") or parent_meta.get("model") or "").strip()
    serial = (dev.get("serial") or parent_meta.get("serial") or "").strip()

    if children:
        for child in children:
            results.extend(_extract_partitions(child, {"vendor": vendor, "model": model, "serial": serial}))
        return results

    fstype = (dev.get("fstype") or "").strip()
    dev_name = str(dev.get("name") or "")
    if not dev_name:
        return results
    # Skip swap / extended / unformatted partitions with no filesystem
    if not fstype or fstype.lower() in ("swap", "lvm2_member"):
        return results

    size_val = dev.get("size") or 0
    try:
        size_bytes = int(size_val)
    except Exception:
        size_bytes = 0

    label = (dev.get("label") or "").strip()
    mp = (dev.get("mountpoint") or "").strip()
    display_name = label or f"{vendor} {model}".strip() or dev_name

    results.append(
        UsbDeviceInfo(
            id=dev_name,
            device_path=f"/dev/{dev_name}",
            name=display_name,
            vendor=vendor or "Unknown",
            model=model or "USB Storage",
            serial=serial or f"NOSERIAL-{dev_name}",
            filesystem=fstype,
            label=label,
            size_bytes=size_bytes,
            mountpoint=mp,
            is_mock=False,
        )
    )
    return results


def list_usb_devices() -> list[UsbDeviceInfo]:
    """Discovers connected USB Mass Storage partitions via lsblk (+ optional Mock USB in test mode)."""
    devices: list[UsbDeviceInfo] = []

    lsblk_bin = shutil.which("lsblk")
    if lsblk_bin:
        cmd = [
            lsblk_bin,
            "-J",
            "-b",
            "-o",
            "NAME,TYPE,TRAN,RM,HOTPLUG,VENDOR,MODEL,SERIAL,FSTYPE,LABEL,SIZE,MOUNTPOINT",
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10, shell=False)
            if proc.returncode == 0:
                data = json.loads(proc.stdout or "{}")
                for blk in data.get("blockdevices", []):
                    tran = str(blk.get("tran") or "").lower()
                    # C8: only USB-transport disks. The old "hotplug+removable" heuristic also matched
                    # SD/MMC readers and some internal bays; the mount helper re-checks ID_BUS=usb anyway.
                    if tran == "usb":
                        devices.extend(_extract_partitions(blk, {}))
        except Exception:
            pass

    # Optional Mock USB folder for lab/dev testing without physical hardware (KIOSK_MAV_DEV_MODE=1 only)
    ui_cfg = get_config_manager().config.ui
    if is_dev_mode() and ui_cfg.allow_mock_usb and ui_cfg.mock_usb_root:
        mock_path = Path(ui_cfg.mock_usb_root)
        if mock_path.is_dir():
            usage = shutil.disk_usage(mock_path)
            devices.append(
                UsbDeviceInfo(
                    id="mock_usb0",
                    device_path="mock://usb0",
                    name=f"Simulated USB ({mock_path.name})",
                    vendor="Kiosk-MAV",
                    model="Virtual Test Drive",
                    serial="MOCK-USB-0001",
                    filesystem="local-mock",
                    label=mock_path.name,
                    size_bytes=usage.total,
                    mountpoint=str(mock_path.resolve()),
                    is_mock=True,
                )
            )

    return devices


def find_usb_device(device_id: str) -> UsbDeviceInfo | None:
    for dev in list_usb_devices():
        if dev.id == device_id:
            return dev
    return None


def _validate_dev_name(device_id: str) -> str:
    if not re.fullmatch(r"[a-zA-Z0-9_-]{2,32}", device_id):
        raise ValueError(f"Invalid device identifier: {device_id}")
    return device_id


def mount_usb_readonly(device_id: str) -> Path:
    """Mounts a USB partition strictly read-only (ro,noexec,nosuid,nodev + journal replay disabled)
    through the privileged helper, which independently verifies the device is a USB disk."""
    dev = find_usb_device(device_id)
    if not dev:
        raise ValueError(f"USB device '{device_id}' not found or disconnected")

    if dev.is_mock:
        return Path(dev.mountpoint)

    mount_root = Path(get_config_manager().config.paths.mount_root)
    safe_id = _validate_dev_name(dev.id)
    target = mount_root / safe_id
    if dev.mountpoint:
        if Path(dev.mountpoint).resolve() == target.resolve():
            return target
        # Mounted elsewhere (desktop automounter, possibly read-write): refuse instead of reusing it.
        raise RuntimeError(
            f"{dev.device_path} is already mounted at {dev.mountpoint} by another component; "
            "disable automounting (udisks2) on the kiosk"
        )

    try:
        res = run_privileged("usb.mount", [dev.device_path, str(target)], timeout=60)
    except HelperUnavailable as exc:
        raise RuntimeError(f"Privileged mount helper unavailable: {exc}") from exc
    if not res.ok:
        raise RuntimeError(f"Safe USB mount failed: {(res.stderr or res.stdout).strip()[:300]}")
    return target


def unmount_usb(device_id: str) -> None:
    """Best-effort unmount after a transfer (keeps the device attached)."""
    dev = find_usb_device(device_id)
    if not dev or dev.is_mock or not dev.mountpoint:
        return
    mount_root = Path(get_config_manager().config.paths.mount_root)
    target = mount_root / _validate_dev_name(dev.id)
    try:
        run_privileged("usb.unmount", [dev.device_path, str(target)], timeout=60)
    except Exception:
        pass


def safe_eject_usb(device_id: str) -> dict[str, Any]:
    """Unmounts and safely powers off a USB drive."""
    dev = find_usb_device(device_id)
    if not dev:
        return {"ok": True, "message": "Device already disconnected"}
    if dev.is_mock:
        return {"ok": True, "message": "Simulated USB safely ejected"}

    mount_root = Path(get_config_manager().config.paths.mount_root)
    target = mount_root / _validate_dev_name(dev.id)
    try:
        res = run_privileged("usb.eject", [dev.device_path, str(target)], timeout=60)
    except HelperUnavailable as exc:
        return {"ok": False, "message": f"Privileged helper unavailable for safe eject: {exc}"}
    if not res.ok:
        return {"ok": False, "message": f"Safe eject failed: {(res.stderr or res.stdout).strip()[:300]}"}
    return {"ok": True, "message": f"Device {dev.name} ({dev.device_path}) safely unmounted and ready to remove"}


def browse_readonly_directory(
    mount_root: Path,
    subpath: str = "",
    role_name: str = "user",
) -> dict[str, Any]:
    """Safely lists a single directory level inside a mounted USB drive (read-only, traversal-safe)."""
    from backend.app.roles import apply_role_to_policy, check_file_size_quota
    from backend.app.scanners.validator import is_benign_junk

    effective_policy, role_pol = apply_role_to_policy(role_name)
    allowed_exts = {e.strip().lower().lstrip(".") for e in effective_policy.allowed_extensions}

    root_resolved = mount_root.resolve()
    clean_parts = [p for p in subpath.replace("\\", "/").split("/") if p and p not in (".", "..")]
    current = root_resolved.joinpath(*clean_parts) if clean_parts else root_resolved
    if root_resolved not in current.resolve().parents and current.resolve() != root_resolved:
        raise ValueError("Path traversal blocked")
    if not current.is_dir():
        raise FileNotFoundError("Directory not found on USB drive")

    entries: list[dict[str, Any]] = []
    for entry in sorted(current.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
        # Never follow symlinks on untrusted USB drives!
        if entry.is_symlink():
            continue
        try:
            st = entry.lstat()
        except OSError:
            continue
        rel = str(entry.relative_to(root_resolved)).replace("\\", "/")
        is_dir = entry.is_dir()
        ext = "" if is_dir else entry.suffix.lstrip(".").lower()
        junk = is_benign_junk(rel, effective_policy.junk_patterns)
        size_bytes = 0 if is_dir else st.st_size
        deny_reason = ""
        if is_dir or junk:
            allowed = True
        elif ext not in allowed_exts:
            allowed = False
            deny_reason = f"فرمت .{ext or 'نامشخص'} برای نقش شما مجاز نیست"
        else:
            sz_ok, sz_msg = check_file_size_quota(size_bytes, role_pol)
            allowed = sz_ok
            deny_reason = sz_msg
        entries.append(
            {
                "name": entry.name,
                "relative_path": rel,
                "is_dir": is_dir,
                "extension": ext,
                "is_junk": junk,
                "allowed": allowed,
                "deny_reason": deny_reason,
                "size_bytes": size_bytes,
                "modified_ts": int(st.st_mtime),
            }
        )
    return {
        "current_path": "/".join(clean_parts),
        "entries": entries,
    }


def collect_selected_files(mount_root: Path, selected_paths: list[str] | None = None) -> list[tuple[Path, str, int]]:
    """Collects (absolute_path, relative_path, size_bytes) from a USB mount without following symlinks."""
    root_resolved = mount_root.resolve()
    targets: list[Path] = []
    if not selected_paths:
        targets = [root_resolved]
    else:
        for raw in selected_paths:
            parts = [p for p in raw.replace("\\", "/").split("/") if p and p not in (".", "..")]
            cand = root_resolved.joinpath(*parts) if parts else root_resolved
            if root_resolved not in cand.resolve().parents and cand.resolve() != root_resolved:
                continue
            if cand.exists() and not cand.is_symlink():
                targets.append(cand)

    seen: set[str] = set()
    files: list[tuple[Path, str, int]] = []

    def _add_file(fp: Path) -> None:
        if fp.is_symlink() or not fp.is_file():
            return
        if len(files) >= MAX_FILES_PER_SELECTION:
            raise ValueError(f"Selection contains more than {MAX_FILES_PER_SELECTION} files")
        rel = str(fp.relative_to(root_resolved)).replace("\\", "/")
        if rel in seen:
            return
        seen.add(rel)
        try:
            sz = fp.lstat().st_size
        except OSError:
            return
        files.append((fp, rel, sz))

    for target in targets:
        if target.is_file():
            _add_file(target)
        elif target.is_dir():
            for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
                # Skip symlink directories and refuse pathological nesting (directory bombs)
                if len(Path(dirpath).relative_to(root_resolved).parts) > MAX_DIRECTORY_DEPTH:
                    raise ValueError(f"Directory nesting deeper than {MAX_DIRECTORY_DEPTH} levels")
                dirnames[:] = [d for d in sorted(dirnames) if not (Path(dirpath) / d).is_symlink()]
                for fn in sorted(filenames):
                    _add_file(Path(dirpath) / fn)

    return files
