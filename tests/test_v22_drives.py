"""2.2: every external drive kind (SSD, NVMe enclosure, HDD, flash, card readers, optical), Mac and Windows
filesystems, encrypted drives (BitLocker / LUKS / FileVault) opened read-only with a throttled password."""

from __future__ import annotations

import importlib.machinery
import importlib.util
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app.config import DEFAULT_JUNK_PATTERNS, LEGACY_JUNK_PATTERNS_21
from backend.app.usb import monitor
from backend.app.usb import router as usb_router
from backend.app.usb.monitor import UsbDeviceInfo, parse_lsblk
from tests.test_kiosk_mav import _login

GB = 1024**3
EFI = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
APFS_TYPE = "7c3457ef-0000-11aa-aa11-00306543ecac"


def _disk(name, tran="usb", vendor="", model="", rota=False, rm=False, size=500 * GB, children=None, **kw):
    d = {"name": name, "type": kw.pop("type", "disk"), "tran": tran, "rm": rm, "hotplug": True, "rota": rota,
         "vendor": vendor, "model": model, "serial": f"SN-{name}", "size": size, "fstype": kw.pop("fstype", None),
         "label": kw.pop("label", None), "mountpoint": None}
    if children is not None:
        d["children"] = children
    return d


def _part(name, fstype, size=100 * GB, label=None, parttype=None):
    return {"name": name, "type": "part", "fstype": fstype, "size": size, "label": label, "parttype": parttype,
            "mountpoint": None}


def _transport(blk):
    tran = blk.get("tran")
    if tran == "usb":
        return "usb"
    if str(blk["name"]).startswith("mmcblk"):
        return "mmc" if blk.get("sd") else None
    return None


def _parse(disks):
    return parse_lsblk({"blockdevices": disks}, transport_of=_transport, root_disks={"sda"})


def test_every_external_device_kind_is_recognised():
    devs = _parse([
        _disk("sda", tran="sata", children=[_part("sda1", "ext4")]),  # system disk: never listed
        _disk("sdb", vendor="Samsung", model="Portable SSD T7", children=[
            _part("sdb1", "vfat", size=200 * 1024 * 1024, parttype=EFI),  # EFI: hidden
            _part("sdb2", "apfs", label="Shoot", parttype=APFS_TYPE)]),
        _disk("sdc", vendor="Realtek", model="RTL9210B NVME", children=[_part("sdc1", "exfat", label="Edit")]),
        _disk("sdd", vendor="WD", model="My Passport", rota=True, children=[_part("sdd1", "ntfs", label="Archive")]),
        _disk("sde", vendor="SanDisk", model="Cruzer Blade", rm=True, size=32 * GB, fstype="vfat", label="STICK"),
        _disk("sdf", vendor="Generic", model="USB3.0 CRW-SD", rm=True, size=128 * GB,
              children=[_part("sdf1", "exfat", label="EOS_DIGITAL")]),
        _disk("sdg", vendor="Generic", model="USB3.0 CRW-CF", rm=True, size=0),  # empty card slot: hidden
        {**_disk("mmcblk0", tran=None, size=64 * GB, children=[_part("mmcblk0p1", "exfat", label="SONY")]), "sd": True},
        _disk("mmcblk1", tran=None, size=32 * GB, children=[_part("mmcblk1p1", "ext4")]),  # eMMC: internal
        _disk("sr0", type="rom", vendor="ASUS", model="BW-16D1HT", size=25 * GB, fstype="udf", label="DISC"),
        _disk("sdh", vendor="Seagate", model="Expansion", rota=True, children=[_part("sdh1", "hfsplus", label="Old Mac")]),
    ])
    by_id = {d.id: d for d in devs}
    assert set(by_id) == {"sdb2", "sdc1", "sdd1", "sde", "sdf1", "mmcblk0p1", "sr0", "sdh1"}
    assert by_id["sdb2"].kind == "ssd" and by_id["sdb2"].filesystem_label.startswith("APFS")
    assert by_id["sdc1"].kind == "nvme"
    assert by_id["sdd1"].kind == "hdd" and by_id["sdh1"].kind == "hdd"
    assert by_id["sde"].kind == "flash" and by_id["sde"].disk_id == "sde"
    assert by_id["sdf1"].kind == "card" and by_id["mmcblk0p1"].kind == "card"
    assert by_id["mmcblk0p1"].transport == "mmc"
    assert by_id["sr0"].kind == "optical"
    assert all(d.status == "ready" for d in devs)
    assert by_id["sdb2"].disk_id == "sdb" and by_id["sdb2"].disk_size_bytes == 500 * GB


def test_locked_and_unsupported_partitions_are_shown_with_a_reason(monkeypatch):
    monkeypatch.setattr(monitor, "_unlocked", set())
    devs = _parse([
        _disk("sdb", vendor="Kingston", model="DataTraveler", children=[
            _part("sdb1", "BitLocker", label="WORK"),
            _part("sdb2", "crypto_LUKS"),
            _part("sdb3", "LVM2_member"),
            _part("sdb4", None),
            _part("sdb5", "zfs_member"),
            _part("sdb6", "swap"),  # never listed
        ]),
    ])
    by_id = {d.id: d for d in devs}
    assert set(by_id) == {"sdb1", "sdb2", "sdb3", "sdb4", "sdb5"}
    assert by_id["sdb1"].status == "locked" and by_id["sdb1"].encryption == "bitlocker"
    assert by_id["sdb2"].status == "locked" and by_id["sdb2"].encryption == "luks"
    for i in ("sdb3", "sdb4", "sdb5"):
        assert by_id[i].status == "unsupported" and by_id[i].reason
    # a locked drive cannot be mounted before it is unlocked
    monkeypatch.setattr(monitor, "find_usb_device", lambda _id: by_id["sdb1"])
    with pytest.raises(monitor.DriveLockedError):
        monitor.mount_usb_readonly("sdb1")


def _encrypted_dev():
    return UsbDeviceInfo(id="sdz1", device_path="/dev/sdz1", name="WORK", vendor="Kingston", model="DT",
                         serial="SN-LOCKED-1", filesystem="BitLocker", label="WORK", size_bytes=64 * GB,
                         mountpoint="", kind="flash", disk_id="sdz", encryption="bitlocker", status="locked")


def test_unlock_is_throttled_audited_and_never_logs_the_secret(env_ctx, monkeypatch):
    client: TestClient = env_ctx["client"]
    hdr = _login(client, "operator", "OperPass123!")
    dev = _encrypted_dev()
    secrets_seen: list[str] = []

    def fake_unlock(_id, secret):
        secrets_seen.append(secret)
        if secret != "right-one":
            raise monitor.WrongPassphraseError("wrong")

    monkeypatch.setattr(usb_router, "find_usb_device", lambda _id: dev)
    monkeypatch.setattr(usb_router, "unlock_usb", fake_unlock)
    usb_router._unlock_failures.clear()

    r = client.post("/api/usb/devices/sdz1/unlock", headers=hdr, json={"secret": "nope-1"})
    assert r.status_code == 403 and "4" in r.json()["detail"]
    assert client.post("/api/usb/devices/sdz1/unlock", headers=hdr, json={"secret": "right-one"}).status_code == 200
    # success resets the counter
    for i in range(5):
        assert client.post("/api/usb/devices/sdz1/unlock", headers=hdr, json={"secret": f"bad-{i}"}).status_code == 403
    r = client.post("/api/usb/devices/sdz1/unlock", headers=hdr, json={"secret": "right-one"})
    assert r.status_code == 429  # locked for 15 minutes, even with the right password
    assert secrets_seen[-1] == "bad-4"

    admin = _login(client, "admin", "AdminPass123!")
    logs = client.get("/api/admin/audit-logs?limit=200", headers=admin).text
    assert "usb.unlock_failed" in logs and "usb.unlocked_ro" in logs
    assert "right-one" not in logs and "bad-3" not in logs
    usb_router._unlock_failures.clear()


def test_locked_drive_answers_423_on_browse(env_ctx, monkeypatch):
    client: TestClient = env_ctx["client"]
    hdr = _login(client, "operator", "OperPass123!")

    def locked(_id):
        raise monitor.DriveLockedError("locked")

    monkeypatch.setattr(usb_router, "mount_usb_readonly", locked)
    assert client.get("/api/usb/devices/sdz1/browse", headers=hdr).status_code == 423
    assert client.post("/api/usb/devices/sdz1/preflight", headers=hdr, json={"selected_paths": []}).status_code == 423


def _load_helperd():
    path = Path(__file__).resolve().parents[1] / "system" / "bin" / "kiosk-mav-helperd"
    loader = importlib.machinery.SourceFileLoader("kiosk_mav_helperd", str(path))
    spec = importlib.util.spec_from_loader("kiosk_mav_helperd", loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def test_helper_daemon_accepts_secrets_only_on_stdin_of_unlock():
    h = _load_helperd()
    ok = ["/dev/sdb1", "/run/kiosk-mav/media/sdb1"]
    assert h.check_request("usb.unlock", ok, "correct horse") is None
    assert h.check_request("usb.unlock", ok, None)  # the secret is required
    assert h.check_request("usb.mount", ok, "secret")  # no other op takes stdin
    assert h.check_request("usb.unlock", ok, "a\nb")
    assert h.check_request("usb.unlock", ok, "x" * 2000)
    assert h.check_request("usb.unlock", ok + ["extra-pw"], None)  # never as an argument
    assert h.check_request("usb.probe", ok, None) is None
    assert h.check_request("usb.format", ok, None)


def test_mac_and_windows_junk_is_hidden_and_old_config_is_upgraded():
    for pat in (".Trashes/*", ".DocumentRevisions-V100/*", "$Recycle.Bin/*"):
        assert any(p.rstrip("/*") == pat.rstrip("/*") or p == pat for p in DEFAULT_JUNK_PATTERNS), pat
    assert set(LEGACY_JUNK_PATTERNS_21) <= set(DEFAULT_JUNK_PATTERNS)
    assert "*.CHK" not in DEFAULT_JUNK_PATTERNS  # FOUND.000 recovered files may be real data elsewhere


def test_mount_helper_is_read_only_everywhere():
    src = (Path(__file__).resolve().parents[1] / "system" / "bin" / "kiosk-mav-mount").read_text()
    assert 'BASE_OPTS="ro,noexec,nosuid,nodev,nosymfollow,noatime"' in src
    assert "--readonly" in src  # cryptsetup bitlk / luks
    assert "remove_hiberfile" not in src  # would write to the drive
    for fs in ("apfs", "hfsplus", "ntfs", "exfat", "udf", "iso9660"):
        assert fs in src


def test_uas_and_odd_bridges_count_as_usb_when_behind_a_usb_controller(monkeypatch):
    from backend.app.usb import monitor

    usb_path = "/sys/devices/pci0000:00/0000:00:14.0/usb1/1-7/1-7:1.0/host6/target6:0:0/6:0:0:0/block/sdd"
    sata_path = "/sys/devices/pci0000:00/0000:00:17.0/ata1/host0/target0:0:0/0:0:0:0/block/sda"
    monkeypatch.setattr(monitor.os.path, "realpath", lambda p: usb_path if p.endswith("sdd") else sata_path)
    # UAS reports TRAN=scsi (or empty) on some kernels/bridges
    assert monitor._external_transport({"name": "sdd", "tran": "scsi"}, False) == "usb"
    assert monitor._external_transport({"name": "sdd", "tran": ""}, False) == "usb"
    assert monitor._external_transport({"name": "sdd", "tran": "usb"}, False) == "usb"
    # an internal SATA disk never is
    assert monitor._external_transport({"name": "sda", "tran": "sata"}, False) is None
    assert monitor._external_transport({"name": "sda", "tran": ""}, False) is None


def test_usbguard_policy_covers_multi_interface_storage_and_hubs():
    from pathlib import Path

    body = (Path(__file__).resolve().parents[1] / "system/bin/kiosk-mav-usbguard-policy").read_text()
    assert "equals { 08:*:* 08:*:* 08:*:* }" in body and "equals { 09:00:* 09:00:* }" in body
