from backend.app.hostsec import kernel_usb_cve_status


def test_old_kernel_not_affected():
    st = kernel_usb_cve_status("5.15.0-130-generic", changelog="")
    assert st["ok"] and st["findings"][0]["state"] == "not_affected"


def test_affected_kernel_without_fix_is_flagged():
    st = kernel_usb_cve_status("6.8.0-50-generic", changelog="  * CVE-2025-0001 something else\n")
    assert not st["ok"] and st["findings"][0]["state"] == "vulnerable_or_unknown"
    assert "CVE-2026-98232" in st["advice"]


def test_vendor_changelog_marks_patched():
    st = kernel_usb_cve_status("6.12.22-amd64", changelog="  - scsi: core: Fix CDL buffer overflow (CVE-2026-98232)\n")
    assert st["ok"] and st["findings"][0]["state"] == "patched"
