"""USB Block Device Detection, Safe Read-Only Mount/Eject, and Read-Only File Browser."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from backend.app.config import get_config_manager, is_dev_mode
from backend.app.privileged import HelperUnavailable, run_privileged
from backend.app.usb import archives

MAX_FILES_PER_SELECTION = 200_000
MAX_DIRECTORY_DEPTH = 48


# Filesystems the mount helper can open read-only, with a name people recognise.
SUPPORTED_FILESYSTEMS: dict[str, str] = {
    "vfat": "FAT32", "msdos": "FAT", "exfat": "exFAT", "ntfs": "NTFS (Windows)", "ntfs3": "NTFS (Windows)",
    "ext2": "ext2 (Linux)", "ext3": "ext3 (Linux)", "ext4": "ext4 (Linux)", "xfs": "XFS (Linux)",
    "btrfs": "Btrfs (Linux)", "hfsplus": "HFS+ (Mac OS Extended)", "hfs": "HFS (old Mac)", "apfs": "APFS (Mac)",
    "iso9660": "CD/DVD (ISO 9660)", "udf": "DVD/Blu-ray (UDF)", "mtp": "MTP / PTP",
}
ENCRYPTED_FILESYSTEMS: dict[str, str] = {"bitlocker": "BitLocker", "crypto_luks": "LUKS"}
# Partitions people never mean to open: EFI system, Microsoft reserved / recovery, Apple boot/recovery.
HIDDEN_PARTTYPES = {
    "c12a7328-f81f-11d2-ba4b-00a0c93ec93b", "e3c9e316-0b5c-4db8-817d-f92df00215ae",
    "de94bba4-06d1-4d40-a16a-bfd50179d6ac", "426f6f74-0000-11aa-aa11-00306543ecac",
    "5265636f-7665-11aa-aa11-00306543ecac", "0xef", "0x27",
}
_CARD_MODEL = re.compile(r"card|reader|crw|\bsd\b|sd/?mmc|sdxc|sdhc|micro ?sd|\bcf\b|cfast|cfexpress|xqd|ms/?pro|multi|xd-?picture", re.I)
_NVME_BRIDGE = re.compile(r"nvme|rtl9210|rtl9220|asm236|asm246|jms58|jms583|usb4|thunderbolt", re.I)
MIN_PARTITION_BYTES = 16 * 1024 * 1024


@dataclass
class UsbDeviceInfo:
    id: str  # e.g., sdb1, mmcblk0p1, nvme1n1p2 or mock_usb0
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
    # 2.2: what kind of device it is and whether it can be opened
    kind: str = "flash"  # flash | ssd | nvme | hdd | card | optical | phone | camera | mock
    transport: str = "usb"  # usb | mmc | nvme | mtp | mock
    disk_id: str = ""
    disk_size_bytes: int = 0
    encryption: str = ""  # bitlocker | luks | "" (APFS FileVault is found when it is opened)
    status: str = "ready"  # ready | locked | unsupported
    reason: str = ""

    @property
    def filesystem_label(self) -> str:
        fs = (self.filesystem or "").lower()
        return SUPPORTED_FILESYSTEMS.get(fs) or ENCRYPTED_FILESYSTEMS.get(fs) or (self.filesystem or "")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "device_path": self.device_path,
            "name": self.name,
            "vendor": self.vendor,
            "model": self.model,
            "serial": self.serial,
            "filesystem": self.filesystem,
            "filesystem_label": self.filesystem_label,
            "label": self.label,
            "size_bytes": self.size_bytes,
            "mountpoint": self.mountpoint,
            "is_mounted": bool(self.mountpoint),
            "is_mock": self.is_mock,
            "kind": self.kind,
            "transport": self.transport,
            "disk_id": self.disk_id,
            "disk_size_bytes": self.disk_size_bytes,
            "encryption": self.encryption,
            "status": self.status,
            "reason": self.reason,
        }


# Volumes unlocked in this run (BitLocker/LUKS via a read-only mapping, FileVault APFS mounted directly).
_unlocked: set[str] = set()


def _is_unlocked(dev_name: str) -> bool:
    return dev_name in _unlocked or os.path.exists(f"/dev/mapper/kmav-{dev_name}")


def _sysfs_read(path: str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def _pci_external(disk_name: str) -> bool:
    """NVMe disk behind a removable PCIe port (Thunderbolt / USB4 enclosure)."""
    try:
        p = Path(f"/sys/class/block/{disk_name}/device").resolve()
    except OSError:
        return False
    for parent in [p, *p.parents]:
        if str(parent) in ("/", "/sys"):
            break
        if "/thunderbolt/" in str(parent) or _sysfs_read(f"{parent}/removable") == "removable":
            return True
    return False


def classify_disk(blk: dict[str, Any], transport: str) -> str:
    model = f"{blk.get('vendor') or ''} {blk.get('model') or ''}"
    if str(blk.get("type") or "") == "rom":
        return "optical"
    if transport == "mmc":
        return "card"
    if transport == "nvme" or _NVME_BRIDGE.search(model):
        return "nvme"
    if _CARD_MODEL.search(model):
        return "card"
    rota = str(blk.get("rota")).lower() in ("1", "true")
    rm = str(blk.get("rm")).lower() in ("1", "true")
    if rota:
        return "hdd"
    return "flash" if rm else "ssd"


def _behind_usb_controller(name: str) -> bool:
    """True when the disk's sysfs path runs through a USB host controller (.../usbN/...). Some bridges and the
    UAS driver make lsblk report TRAN=scsi/sata/empty although the drive is plugged into a USB port."""
    try:
        real = os.path.realpath(f"/sys/block/{name}")
    except OSError:
        return False
    return bool(re.search(r"/usb\d+/", real))


def _external_transport(blk: dict[str, Any], allow_external_nvme: bool) -> str | None:
    """Which external transport a top-level disk uses, or None when it is internal storage."""
    name = str(blk.get("name") or "")
    tran = str(blk.get("tran") or "").lower()
    if tran == "usb":
        return "usb"
    if re.match(r"(sd[a-z]+|sr\d+)$", name) and tran in ("", "scsi", "sata", "ata", "sas") and _behind_usb_controller(name):
        return "usb"
    if name.startswith("mmcblk") and not re.search(r"boot\d|rpmb", name):
        # SD card in a built-in reader; eMMC (type MMC) is internal storage
        return "mmc" if _sysfs_read(f"/sys/block/{name}/device/type") == "SD" else None
    if (tran == "nvme" or name.startswith("nvme")) and allow_external_nvme and _pci_external(name):
        return "nvme"
    return None


def parse_lsblk(data: dict[str, Any], allow_external_nvme: bool = False,
                transport_of=None, root_disks: set[str] | None = None) -> list[UsbDeviceInfo]:
    """Turns ``lsblk -J`` output into the list of partitions the operator can pick (2.2: every external
    device kind; unsupported and locked partitions are listed too, with the reason, instead of hidden)."""
    transport_of = transport_of or (lambda b: _external_transport(b, allow_external_nvme))
    root_disks = root_disks or set()
    devices: list[UsbDeviceInfo] = []
    for blk in data.get("blockdevices", []):
        disk_name = str(blk.get("name") or "")
        if not disk_name or disk_name in root_disks:
            continue
        transport = transport_of(blk)
        if not transport:
            continue
        kind = classify_disk(blk, transport)
        vendor = (blk.get("vendor") or "").strip()
        model = (blk.get("model") or "").strip()
        serial = (blk.get("serial") or "").strip()
        disk_size = _int(blk.get("size"))
        leaves: list[dict[str, Any]] = []
        _collect_leaves(blk, leaves)
        for part in leaves:
            name = str(part.get("name") or "")
            fstype = (part.get("fstype") or "").strip()
            fs_low = fstype.lower()
            size = _int(part.get("size"))
            parttype = str(part.get("parttype") or "").lower()
            if parttype in HIDDEN_PARTTYPES:
                continue
            if not size and not part.get("children"):
                continue  # empty card-reader slot or optical drive with no disc
            if fs_low in ("swap", "linux_raid_member") or (size and size < MIN_PARTITION_BYTES and kind != "optical"):
                continue
            label = (part.get("label") or part.get("partlabel") or "").strip()
            status, reason, encryption = "ready", "", ""
            if fs_low in ENCRYPTED_FILESYSTEMS:
                encryption = "bitlocker" if fs_low == "bitlocker" else "luks"
                if not _is_unlocked(name):
                    status, reason = "locked", f"{ENCRYPTED_FILESYSTEMS[fs_low]}: رمز یا کلید بازیابی لازم است"
            elif not fs_low:
                status, reason = "unsupported", "این حافظه خوانده نشد (قالب‌بندی نشده یا آسیب دیده)"
            elif fs_low == "lvm2_member":
                status, reason = "unsupported", "دیسک LVM لینوکس خوانده نمی‌شود"
            elif fs_low not in SUPPORTED_FILESYSTEMS:
                status, reason = "unsupported", f"نوع حافظه {fstype} خوانده نمی‌شود"
            display_name = label or f"{vendor} {model}".strip() or name
            devices.append(UsbDeviceInfo(
                id=name, device_path=f"/dev/{name}", name=display_name, vendor=vendor or "Unknown",
                model=model or "USB Storage", serial=serial or f"NOSERIAL-{disk_name}", filesystem=fstype,
                label=label, size_bytes=size, mountpoint=(part.get("mountpoint") or "").strip(), kind=kind,
                transport=transport, disk_id=disk_name, disk_size_bytes=disk_size, encryption=encryption,
                status=status, reason=reason,
            ))
    return devices


def _collect_leaves(node: dict[str, Any], out: list[dict[str, Any]]) -> None:
    """Partitions (or a whole disk without a partition table). Our own unlocked mappings are not listed."""
    kids = [k for k in (node.get("children") or []) if not str(k.get("name") or "").startswith("kmav-")]
    if kids and (node.get("fstype") or "").lower() not in ENCRYPTED_FILESYSTEMS:
        for k in kids:
            _collect_leaves(k, out)
    else:
        out.append(node)


def _int(v: Any) -> int:
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


def _root_disks() -> set[str]:
    out: set[str] = set()
    try:
        src = subprocess.run(["findmnt", "-no", "SOURCE", "/"], capture_output=True, text=True, timeout=5).stdout.strip()
        if src.startswith("/dev/"):
            pk = subprocess.run(["lsblk", "-ndo", "PKNAME", src], capture_output=True, text=True, timeout=5).stdout.strip()
            out.add(pk or src[5:])
    except (OSError, subprocess.SubprocessError):
        pass
    return out


def list_usb_devices() -> list[UsbDeviceInfo]:
    """Connected external media (USB, built-in SD reader, optional Thunderbolt NVMe) + mock drive in dev mode."""
    devices: list[UsbDeviceInfo] = []
    cfg = get_config_manager().config
    lsblk_bin = shutil.which("lsblk")
    if lsblk_bin:
        cmd = [lsblk_bin, "-J", "-b", "-o",
               "NAME,TYPE,TRAN,RM,HOTPLUG,ROTA,VENDOR,MODEL,SERIAL,FSTYPE,LABEL,PARTLABEL,PARTTYPE,SIZE,MOUNTPOINT"]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10, shell=False)
            if proc.returncode == 0:
                devices = parse_lsblk(json.loads(proc.stdout or "{}"), allow_external_nvme=external_nvme_allowed(),
                                      root_disks=_root_disks())
        except Exception:
            pass

    devices += list_phones()

    # Optional Mock USB folder for lab/dev testing without physical hardware (KIOSK_MAV_DEV_MODE=1 only)
    ui_cfg = cfg.ui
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
                    kind="flash",
                    transport="mock",
                    disk_id="mock_usb0",
                    disk_size_bytes=usage.total,
                )
            )
    if is_dev_mode() and ui_cfg.allow_mock_usb and ui_cfg.mock_orgdrive_root:
        org_path = Path(ui_cfg.mock_orgdrive_root)
        if org_path.is_dir():
            usage = shutil.disk_usage(org_path)
            devices.append(UsbDeviceInfo(
                id="mock_usb1", device_path="mock://usb1", name=f"Simulated org drive ({org_path.name})",
                vendor="Kiosk-MAV", model="Virtual Org Drive", serial="MOCK-ORG-0001", filesystem="local-mock",
                label=org_path.name, size_bytes=usage.total, mountpoint=str(org_path.resolve()), is_mock=True,
                kind="flash", transport="mock", disk_id="mock_usb1", disk_size_bytes=usage.total))

    return devices


_CAMERA = re.compile(r"canon|nikon|fuji|olympus|om digital|panasonic|lumix|leica|pentax|ricoh|gopro|dji|insta360|\beos\b|ilce|\bdsc", re.I)


def phones_allowed() -> bool:
    """2.17: phones and cameras by cable are off until root turns them on with ``kiosk-mav-ctl phones on`` (USBGuard and
    the mount helper check the same flag file)."""
    return os.path.exists("/etc/kiosk-mav/allow-phones")


def list_phones(sysfs: Path = Path("/sys/bus/usb/devices")) -> list[UsbDeviceInfo]:
    """Phones in file-transfer mode and cameras: devices whose only interface is "still image" (PTP / MTP)."""
    if not phones_allowed() or not sysfs.is_dir():
        return []
    out = []
    for d in sorted(sysfs.iterdir()):
        if ":" in d.name or not (d / "busnum").exists():
            continue
        faces = [f"{_sysfs_read(f'{i}/bInterfaceClass')}{_sysfs_read(f'{i}/bInterfaceSubClass')}{_sysfs_read(f'{i}/bInterfaceProtocol')}"
                 for i in sysfs.glob(f"{d.name}:*")]
        if "060101" not in faces:
            continue
        vendor, model = _sysfs_read(f"{d}/manufacturer")[:64] or "Unknown", _sysfs_read(f"{d}/product")[:64] or "Phone"
        did = "ph-" + re.sub(r"[^0-9-]", "_", d.name)
        target = Path(get_config_manager().config.paths.mount_root) / did
        only = faces == ["060101"]
        out.append(UsbDeviceInfo(
            id=did, device_path=f"/dev/bus/usb/{_int(_sysfs_read(f'{d}/busnum')):03d}/{_int(_sysfs_read(f'{d}/devnum')):03d}",
            name=model, vendor=vendor, model=model, serial=_sysfs_read(f"{d}/serial")[:64] or f"NOSERIAL-{did}", filesystem="mtp", label="",
            size_bytes=0, mountpoint=str(target) if _mounted(target) else "", kind="camera" if _CAMERA.search(f"{vendor} {model}") else "phone",
            transport="mtp", disk_id=did, status="ready" if only else "unsupported",
            reason="" if only else "اشکال‌زدایی USB یا اشتراک اینترنت گوشی روشن است؛ در تنظیمات گوشی خاموشش کنید و کابل را دوباره وصل کنید"))
    return out


def external_nvme_allowed() -> bool:
    """Thunderbolt/USB4 NVMe is a PCIe (DMA-capable) device: off unless root turned it on with
    ``kiosk-mav-ctl external-nvme on`` (the mount helper checks the same flag file)."""
    return os.path.exists("/etc/kiosk-mav/allow-external-nvme")


def _kernel_fs(name: str) -> bool:
    try:
        if any(line.split()[-1] == name for line in Path("/proc/filesystems").read_text().splitlines() if line.strip()):
            return True
    except OSError:
        pass
    rel = os.uname().release
    for root in (f"/lib/modules/{rel}", f"/usr/lib/modules/{rel}"):
        for sub in ("kernel/fs", "updates/dkms", "extra", "updates"):
            base = Path(root, sub)
            if base.is_dir() and any(base.rglob(f"{name}.ko*")):
                return True
    return False


def media_capabilities() -> list[dict[str, Any]]:
    """Which drive formats this kiosk can open (2.2). Shown on the admin overview so a missing optional
    package is noticed before a user brings a Mac drive or a BitLocker stick."""
    which = shutil.which

    def item(key: str, ok: bool, how: str) -> dict[str, Any]:
        return {"key": key, "ok": bool(ok), "how": how if not ok else ""}

    return [
        item("fat_exfat", _kernel_fs("vfat") or _kernel_fs("exfat") or bool(which("mount.exfat-fuse")), "exfat-fuse"),
        item("ntfs", _kernel_fs("ntfs3") or bool(which("ntfs-3g")), "ntfs-3g"),
        item("hfsplus", _kernel_fs("hfsplus"), "linux-modules-extra"),
        item("apfs", _kernel_fs("apfs") or bool(which("apfs-fuse")), "apfs-fuse"),
        item("bitlocker", bool(which("cryptsetup")) or bool(which("dislocker-fuse")), "cryptsetup-bin / dislocker"),
        item("luks", bool(which("cryptsetup")), "cryptsetup-bin"),
        item("ext_xfs_btrfs", _kernel_fs("ext4"), ""),
        item("optical", _kernel_fs("iso9660") or _kernel_fs("udf"), "linux-modules-extra"),
        {"key": "external_nvme", "ok": external_nvme_allowed(), "how": "sudo kiosk-mav-ctl external-nvme on", "optional": True},
        {"key": "phones", "ok": phones_allowed() and bool(which("jmtpfs") or which("gphotofs")), "how": "sudo kiosk-mav-ctl phones on",
         "optional": True},
    ]


def find_usb_device(device_id: str) -> UsbDeviceInfo | None:
    for dev in list_usb_devices():
        if dev.id == device_id:
            return dev
    return None


def _validate_dev_name(device_id: str) -> str:
    if not re.fullmatch(r"[a-zA-Z0-9_-]{2,32}", device_id):
        raise ValueError(f"Invalid device identifier: {device_id}")
    return device_id


class DriveLockedError(RuntimeError):
    """The volume is encrypted (BitLocker / LUKS / FileVault) and has to be unlocked first."""


class WrongPassphraseError(RuntimeError):
    pass


def mount_usb_readonly(device_id: str) -> Path:
    """Mounts a USB partition strictly read-only (ro,noexec,nosuid,nodev + journal replay disabled)
    through the privileged helper, which independently verifies the device is a USB disk."""
    dev = find_usb_device(device_id)
    if not dev:
        raise ValueError(f"USB device '{device_id}' not found or disconnected")

    if dev.is_mock:
        return Path(dev.mountpoint)
    if dev.status == "locked":
        raise DriveLockedError(dev.reason or "This drive is encrypted: unlock it first")
    if dev.status == "unsupported":
        raise ValueError(dev.reason or "This partition cannot be opened")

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
    if res.returncode == 17:
        raise ValueError("گوشی هنوز فایلی نشان نمی‌دهد: قفل صفحه‌اش را باز کنید، در اعلان USB «انتقال فایل» را انتخاب کنید و دوباره امتحان کنید")
    if res.returncode == 30:
        raise DriveLockedError((res.stderr or "").replace("kiosk-mav-mount: ", "").strip()[:300])
    if not res.ok:
        raise RuntimeError(f"Safe USB mount failed: {(res.stderr or res.stdout).strip()[:300]}")
    return target


def unlock_usb(device_id: str, secret: str) -> None:
    """Opens an encrypted volume read-only. The secret goes to the helper on stdin only."""
    dev = find_usb_device(device_id)
    if not dev or dev.is_mock:
        raise ValueError(f"USB device '{device_id}' not found or disconnected")
    secret = secret.rstrip("\r\n")
    if not secret or len(secret) > 1024 or "\n" in secret or "\x00" in secret:
        raise ValueError("Invalid passphrase")
    mount_root = Path(get_config_manager().config.paths.mount_root)
    target = mount_root / _validate_dev_name(dev.id)
    try:
        res = run_privileged("usb.unlock", [dev.device_path, str(target)], timeout=180, stdin=secret)
    except HelperUnavailable as exc:
        raise RuntimeError(f"Privileged helper unavailable: {exc}") from exc
    if res.returncode == 31:
        raise WrongPassphraseError("wrong passphrase")
    if not res.ok:
        raise RuntimeError((res.stderr or res.stdout).replace("kiosk-mav-mount: ", "").strip()[:300])
    _unlocked.add(dev.id)


def unmount_usb(device_id: str) -> None:
    """Best-effort unmount after a transfer (keeps the device attached)."""
    dev = find_usb_device(device_id)
    if dev is None:
        _unmount_vanished(device_id)
        return
    forget_archives(dev)
    if dev.is_mock or (not dev.mountpoint and dev.id not in _unlocked and not dev.encryption):
        return
    mount_root = Path(get_config_manager().config.paths.mount_root)
    target = mount_root / _validate_dev_name(dev.id)
    try:
        run_privileged("usb.unmount", [dev.device_path, str(target)], timeout=60)
    except Exception:
        pass
    _unlocked.discard(dev.id)


def _unmount_vanished(device_id: str) -> None:
    """2.17: a drive pulled out without "Eject" leaves its mount (and the opened mapping of an encrypted one)
    behind; the next drive with the same name would find the place taken."""
    try:
        name = _validate_dev_name(device_id)
    except ValueError:
        return
    target = Path(get_config_manager().config.paths.mount_root) / name
    try:
        archives.forget(scope=str(target.resolve()))
    except (OSError, ValueError):
        pass
    phone = bool(re.fullmatch(r"ph-[0-9_-]+", name))
    if not (phone or re.fullmatch(r"(sd|sr|mmcblk|nvme)[a-z0-9]+", name)) or not (
            name in _unlocked or _mounted(target) or _is_unlocked(name)):
        return
    try:
        run_privileged("usb.unmount", ["/dev/bus/usb/000/000" if phone else f"/dev/{name}", str(target)], timeout=60)
    except Exception:
        pass
    _unlocked.discard(name)


def _mounted(target: Path) -> bool:
    try:
        with open("/proc/self/mounts", encoding="utf-8", errors="replace") as fh:
            return any(line.split()[1] == str(target) for line in fh if len(line.split()) > 1)
    except OSError:
        return False


def open_drives() -> set[str]:
    """2.17: ids of the drives the kiosk has mounted or unlocked, also of ones that were pulled out."""
    root = Path(get_config_manager().config.paths.mount_root)
    out = {d.id for d in list_usb_devices() if not d.is_mock and (d.mountpoint or _is_unlocked(d.id))} | set(_unlocked)
    try:
        out |= {c.name for c in root.iterdir()}
    except OSError:
        pass
    return out


def release_drives(ids: set[str]) -> list[str]:
    """2.17: closes these drives (encrypted ones are locked again, opened archives deleted) without switching them
    off; they stay in the list. Returns the ones that really were open."""
    opened = open_drives()
    for d in sorted(ids):
        unmount_usb(d)
    return sorted(ids & opened)


def forget_archives(dev: UsbDeviceInfo) -> None:
    """2.2: archives opened from this drive are removed from the kiosk's sandbox (also passwords' results)."""
    try:
        if dev.is_mock:
            scope = Path(dev.mountpoint).resolve()
        else:
            scope = (Path(get_config_manager().config.paths.mount_root) / _validate_dev_name(dev.id)).resolve()
        archives.forget(scope=str(scope))
    except (OSError, ValueError):
        pass


def safe_eject_usb(device_id: str) -> dict[str, Any]:
    """Unmounts and safely powers off a USB drive."""
    dev = find_usb_device(device_id)
    if not dev:
        return {"ok": True, "message": "Device already disconnected"}
    forget_archives(dev)
    if dev.is_mock:
        return {"ok": True, "message": "Simulated USB safely ejected"}

    mount_root = Path(get_config_manager().config.paths.mount_root)
    target = mount_root / _validate_dev_name(dev.id)
    _unlocked.discard(dev.id)
    try:
        res = run_privileged("usb.eject", [dev.device_path, str(target)], timeout=60)
    except HelperUnavailable as exc:
        return {"ok": False, "message": f"Privileged helper unavailable for safe eject: {exc}"}
    if not res.ok:
        return {"ok": False, "message": f"Safe eject failed: {(res.stderr or res.stdout).strip()[:300]}"}
    return {"ok": True, "message": f"Device {dev.name} ({dev.device_path}) safely unmounted and ready to remove"}


def _resolve_virtual(mount_root: Path, parts: list[str], expand: bool, actor: str = "system") -> tuple[Path, Path, list[str], int]:
    """Walks a browse/selection path. A segment ``<archive>::`` steps into the archive's sandbox folder
    (2.2). Returns (current path, current base folder, display parts, archive nesting)."""
    root = mount_root.resolve()
    disp: list[str] = []
    base, cur, nesting = root, root, 0
    for part in parts:
        if expand and not part.endswith(archives.VIRTUAL_MARK) and cur.is_dir() and not (cur / part).exists():
            # 2.17: the review names files by the folder shown on the screen ("a-extracted/x.pdf"), so that name
            # must lead into the archive as well as "a.zip::" does
            shown = archives.virtual_folder_names([p.name for p in cur.iterdir()])
            part = next((n + archives.VIRTUAL_MARK for n, v in shown.items() if v == part), part)
        if part.endswith(archives.VIRTUAL_MARK):
            name = part[: -len(archives.VIRTUAL_MARK)]
            arch = cur / name
            if not expand or not archives.archive_kind(name) or arch.is_symlink() or not arch.is_file():
                raise FileNotFoundError("Directory not found on USB drive")
            nesting += 1
            folder = archives.virtual_folder_name(cur, name)
            base = cur = archives.ensure_extracted(arch, "/".join([*disp, name]), scope=str(root), actor=actor,
                                                   nesting=nesting).resolve()
            disp.append(folder)
            continue
        nxt = cur / part
        if nxt.is_symlink():
            raise ValueError("Path traversal blocked")
        res = nxt.resolve()
        if base not in res.parents and res != base:
            raise ValueError("Path traversal blocked")
        cur = res
        disp.append(part)
    return cur, base, disp, nesting


def _clean_parts(path: str) -> list[str]:
    return [p for p in path.replace("\\", "/").split("/") if p and p not in (".", "..")]


def browse_readonly_directory(
    mount_root: Path,
    subpath: str = "",
    role_name: str = "user",
    actor: str = "system",
) -> dict[str, Any]:
    """Safely lists a single directory level inside a mounted USB drive (read-only, traversal-safe).
    2.2: an archive also shows as a new folder next to it; its content comes from the kiosk's sandbox."""
    from backend.app.roles import apply_role_to_policy, check_file_size_quota
    from backend.app.scanners.validator import is_benign_junk

    effective_policy, role_pol = apply_role_to_policy(role_name)
    allowed_exts = {e.strip().lower().lstrip(".") for e in effective_policy.allowed_extensions}
    expand = role_pol.archive_action == "extract"

    clean_parts = _clean_parts(subpath)
    current, _base, disp, nesting = _resolve_virtual(mount_root, clean_parts, expand, actor)
    if not current.is_dir():
        raise FileNotFoundError("Directory not found on USB drive")

    folder_names = archives.virtual_folder_names([p.name for p in current.iterdir()]) if expand else {}
    entries: list[dict[str, Any]] = []
    for entry in sorted(current.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
        # Never follow symlinks on untrusted USB drives!
        if entry.is_symlink() or entry.name.endswith(archives.VIRTUAL_MARK):
            continue
        try:
            st = entry.lstat()
        except OSError:
            continue
        rel = "/".join([*clean_parts, entry.name])
        shown = "/".join([*disp, entry.name])
        is_dir = entry.is_dir()
        ext = "" if is_dir else entry.suffix.lstrip(".").lower()
        junk = is_benign_junk(shown, effective_policy.junk_patterns)
        size_bytes = 0 if is_dir else st.st_size
        deny_reason = ""
        is_archive = bool(not is_dir and not junk and expand and archives.archive_kind(entry.name))
        if is_dir or junk:
            allowed = True
        elif ext not in allowed_exts:
            allowed = False
            deny_reason = ("خود فایل فشرده منتقل نمی‌شود؛ پوشه باز شده آن را انتخاب کنید" if is_archive
                           else f"فرمت .{ext or 'نامشخص'} برای نقش شما مجاز نیست")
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
        if is_archive and nesting < archives.MAX_NESTING:
            entries.append({
                "name": folder_names[entry.name],
                "relative_path": rel + archives.VIRTUAL_MARK,
                "is_dir": True,
                "is_archive": True,
                "archive_name": entry.name,
                "extracted": archives.cached_dir(entry) is not None,
                "extension": "",
                "is_junk": False,
                "allowed": True,
                "deny_reason": "",
                "size_bytes": 0,
                "modified_ts": int(st.st_mtime),
            })
    crumbs = [{"name": disp[i], "path": "/".join(clean_parts[: i + 1]),
               "archive": clean_parts[i].endswith(archives.VIRTUAL_MARK)} for i in range(len(clean_parts))]
    return {
        "current_path": "/".join(clean_parts),
        "display_path": "/".join(disp),
        "crumbs": crumbs,
        "entries": entries,
    }


def unlock_archive(mount_root: Path, archive_path: str, password: str, actor: str = "system") -> dict[str, Any]:
    """Extracts a password-protected archive (the path ends with ``::``) into its sandbox folder."""
    parts = _clean_parts(archive_path)
    if not parts or not parts[-1].endswith(archives.VIRTUAL_MARK):
        raise ValueError("Not an archive path")
    parent, _base, disp, nesting = _resolve_virtual(mount_root, parts[:-1], True, actor)
    name = parts[-1][: -len(archives.VIRTUAL_MARK)]
    arch = parent / name
    if not archives.archive_kind(name) or arch.is_symlink() or not arch.is_file():
        raise FileNotFoundError("Archive not found on USB drive")
    archives.ensure_extracted(arch, "/".join([*disp, name]), scope=str(mount_root.resolve()), password=password,
                              actor=actor, nesting=nesting + 1)
    return {"ok": True, "path": "/".join(parts)}


def collect_selected_files(
    mount_root: Path,
    selected_paths: list[str] | None = None,
    expand_archives: bool = False,
    allowed_exts: list[str] | set[str] | None = None,
    actor: str = "system",
    progress: Any = None,
    quiet: bool = False,
    missing: list[str] | None = None,
) -> list[tuple[Path, str, int]]:
    """Collects (absolute_path, relative_path, size_bytes) from a USB mount without following symlinks.
    2.2: with ``expand_archives`` the content of archives counts as folders (taken from the kiosk's sandbox;
    the relative path uses the new folder name). An archive whose content was taken is itself left out
    unless the role allows its format; one that cannot be opened (password, damaged) stays a plain file.
    2.8: ``progress`` (optional) gets ``folder(path)``, ``archive(path)`` and ``found(rel, size)`` calls as the walk
    goes, for the live review screen; ``found`` may raise to stop the walk (cancel).
    2.17: a selected path that is no longer there is added to ``missing`` so the transfer can say so.
    2.13: ``quiet`` opens archives without audit records (the admin's file test writes one line of its own)."""
    root_resolved = mount_root.resolve()
    allowed = {e.strip().lower().lstrip(".") for e in (allowed_exts or [])}
    targets: list[tuple[Path, list[str], int]] = []
    if not selected_paths:
        targets = [(root_resolved, [], 0)]
    else:
        for raw in selected_paths:
            parts = _clean_parts(raw)
            if any(p.endswith(archives.VIRTUAL_MARK) for p in parts):
                # an archive folder the user picked: errors (password, zip bomb) are reported, not skipped
                cand, _base, disp, nesting = _resolve_virtual(mount_root, parts, expand_archives, actor)
            else:
                try:
                    cand, _base, disp, nesting = _resolve_virtual(mount_root, parts, expand_archives, actor)
                except (ValueError, FileNotFoundError):
                    if missing is not None:
                        missing.append("/".join(parts))
                    continue
            if cand.exists() and not cand.is_symlink():
                targets.append((cand, disp, nesting))
            elif missing is not None:
                missing.append("/".join(disp))

    seen: dict[str, Path] = {}
    folder_names: dict[str, dict[str, str]] = {}
    files: list[tuple[Path, str, int]] = []

    def _add_file(fp: Path, rel: str) -> None:
        if fp.is_symlink() or not fp.is_file():
            return
        if len(files) >= MAX_FILES_PER_SELECTION:
            raise ValueError(f"Selection contains more than {MAX_FILES_PER_SELECTION} files")
        if rel.lower() in seen:
            if seen[rel.lower()] == fp:
                return  # the same file picked twice (itself and its folder)
            # 2.17: two different files never share a name in the transfer, also not in upper/lower case only (a
            # Windows share would write one over the other); the second gets a number
            p, i = PurePosixPath(rel), 2
            while str(p.with_name(f"{p.stem} ({i}){p.suffix}")).lower() in seen:
                i += 1
            rel = str(p.with_name(f"{p.stem} ({i}){p.suffix}"))
        seen[rel.lower()] = fp
        try:
            sz = fp.lstat().st_size
        except OSError:
            return
        files.append((fp, rel, sz))
        if progress is not None:
            progress.found(rel, sz)

    def _maybe_archive(fp: Path, disp: list[str], nesting: int) -> bool:
        """Adds an archive's content; True when the archive file itself should be left out."""
        if not expand_archives or nesting >= archives.MAX_NESTING or not archives.archive_kind(fp.name):
            return False
        if progress is not None:
            progress.archive("/".join([*disp, fp.name]))
        try:
            inner = archives.ensure_extracted(fp, "/".join([*disp, fp.name]), scope=str(root_resolved), actor=actor,
                                              nesting=nesting + 1, quiet=quiet)
        except archives.ArchiveError:
            return False
        here = str(fp.parent)
        if here not in folder_names:
            folder_names[here] = archives.virtual_folder_names([p.name for p in fp.parent.iterdir()])
        _walk(inner.resolve(), [*disp, folder_names[here][fp.name]], nesting + 1)
        return fp.suffix.lstrip(".").lower() not in allowed

    def _walk(top: Path, disp: list[str], nesting: int) -> None:
        for dirpath, dirnames, filenames in os.walk(top, followlinks=False):
            sub = list(Path(dirpath).relative_to(top).parts)
            # Skip symlink directories and refuse pathological nesting (directory bombs)
            if len(disp) + len(sub) > MAX_DIRECTORY_DEPTH:
                raise ValueError(f"Directory nesting deeper than {MAX_DIRECTORY_DEPTH} levels")
            dirnames[:] = [d for d in sorted(dirnames) if not (Path(dirpath) / d).is_symlink()]
            if progress is not None:
                progress.folder("/".join([*disp, *sub]))
            for fn in sorted(filenames):
                fp = Path(dirpath) / fn
                if fn.endswith(archives.VIRTUAL_MARK) or fp.is_symlink():
                    continue
                if not _maybe_archive(fp, [*disp, *sub], nesting):
                    _add_file(fp, "/".join([*disp, *sub, fn]))

    for target, disp, nesting in targets:
        if target.is_file():
            if not _maybe_archive(target, disp[:-1], nesting):
                _add_file(target, "/".join(disp))
        elif target.is_dir():
            _walk(target, disp, nesting)

    return files
