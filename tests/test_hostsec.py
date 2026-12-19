from backend.app.hostsec import kernel_usb_cve_status


def test_old_kernel_not_affected():
    st = kernel_usb_cve_status("5.15.0-130-generic", changelog="", distro="")
    assert st["ok"] and st["findings"][0]["state"] == "not_affected"


def test_affected_kernel_without_fix_is_flagged():
    st = kernel_usb_cve_status("6.8.0-50-generic", changelog="  * CVE-2025-0001 something else\n", distro="")
    assert not st["ok"] and st["findings"][0]["state"] == "vulnerable"
    assert "CVE-2026-98232" in st["advice"]


def test_vendor_changelog_marks_patched():
    st = kernel_usb_cve_status("6.12.22-amd64", changelog="  - scsi: core: Fix CDL buffer overflow (CVE-2026-98232)\n", distro="")
    assert st["ok"] and st["findings"][0]["state"] == "patched"


def test_ubuntu_lists_the_fix_by_patch_title_only():
    """2.12.3: the kiosk's kernel 7.0.0-48 has the fix, but Ubuntu's changelog names only the patch title."""
    log = "linux (7.0.0-41.41) resolute\n  * scsi: core: Validate MODE SENSE lengths in scsi_cdl_enable()\n  * CVE-2026-1111\n"
    st = kernel_usb_cve_status("7.0.0-48-generic", changelog=log, distro="")
    assert st["ok"] and st["findings"][0]["state"] == "patched"


def test_fixed_package_version_of_the_distribution():
    # no changelog readable at all: the package number decides on a known distribution release
    assert kernel_usb_cve_status("7.0.0-48-generic", changelog="", distro="ubuntu-26.04")["findings"][0]["state"] == "patched"
    assert kernel_usb_cve_status("6.8.0-155-generic", changelog="", distro="ubuntu-24.04")["findings"][0]["state"] == "patched"
    st = kernel_usb_cve_status("6.8.0-147-generic", changelog="  * CVE-2025-0001\n", distro="ubuntu-24.04")
    assert st["findings"][0]["state"] == "vulnerable"
    # another release's numbers are never compared
    assert kernel_usb_cve_status("6.8.0-155-generic", changelog="", distro="debian-13")["findings"][0]["state"] == "unknown"


def test_os_release_id(tmp_path):
    from backend.app.hostsec import os_release_id

    p = tmp_path / "os-release"
    p.write_text('NAME="Ubuntu"\nVERSION_ID="26.04"\nID=ubuntu\n')
    assert os_release_id(p) == "ubuntu-26.04"
    assert os_release_id(tmp_path / "missing") == ""
