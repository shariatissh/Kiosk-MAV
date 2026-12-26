"""2.5.3: host hardening baseline of this device (kiosk, MAV server or central console).

Every check is read-only and runs as the unprivileged service account, so it can be called from the health
check, the local admin panel and every central check-in. It verifies what the installer applies
(``system/deploy/install-system.sh``: kernel sysctls, udev media isolation, root-owned helpers, private
credentials, the root helper service, USBGuard on a kiosk) and a few recommendations the installer cannot apply
by itself (Secure Boot, AppArmor, SSH). Each result carries a Persian and English title and a fix, and most a
command: ``sudo kiosk-mav-ctl harden`` re-applies everything the installer owns in one step.

Result fields: ``id``, ``category`` (``baseline`` = applied by Kiosk-MAV, a failure means drift or tampering;
``recommended`` = good practice), ``severity`` (critical | warning | info), ``state`` (pass | fail | unknown |
na), ``observed`` (short, never a secret), ``title``/``fix`` ({fa, en}) and ``command``.

New checks are added to ``run_checks()``; the central console shows whatever a device reports, so an older console
shows a newer kiosk's checks without an upgrade.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
from pathlib import Path
from typing import Any
from collections.abc import Callable

RELEASE_DIR = Path(__file__).resolve().parents[2]
HARDEN_CMD = "sudo kiosk-mav-ctl harden"

HELPERS = ("/usr/local/bin/kiosk-mav-mount", "/usr/local/bin/kiosk-mav-av-update", "/usr/local/bin/kiosk-mav-ctl",
           "/usr/local/bin/kiosk-mav-verify", "/usr/local/bin/kiosk-mav-release", "/usr/local/bin/kiosk-mav-policy", "/usr/local/bin/kiosk-mav-avpack",
           "/usr/local/bin/kiosk-mav-remote", "/usr/local/bin/kiosk-mav-usb-diagnose",
           "/usr/local/sbin/kiosk-mav-usbguard-policy", "/usr/local/sbin/kiosk-mav-helperd",
           "/usr/local/sbin/kiosk-mav-netctl", "/usr/local/sbin/kiosk-mav-backup", "/usr/local/sbin/kiosk-mav-host",
           "/usr/local/libexec/kiosk-mav/kesl-wrapper",
           "/usr/local/libexec/kiosk-mav/eset-wrapper")
SECURE_BOOT_VAR = "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"


def T(fa: str, en: str) -> dict[str, str]:
    return {"fa": fa, "en": en}


class Ctx:
    """Where to look (``root`` is "/" on a device; tests point it at a fake tree) and what this install is."""

    def __init__(self, root: Path | str = "/", role: str = "kiosk", dev_mode: bool = False,
                 systemctl: Callable[[str], str | None] | None = None, release_dir: Path | None = None):
        self.root = Path(root)
        self.role = role
        self.dev_mode = dev_mode
        self.release_dir = release_dir or RELEASE_DIR
        self._systemctl = systemctl

    def p(self, path: str) -> Path:
        return self.root / path.lstrip("/")

    def service(self, unit: str) -> str | None:
        """active | inactive | failed | … ; None when it cannot be asked (no systemd)."""
        if self._systemctl is not None:
            return self._systemctl(unit)
        if self.root != Path("/") or not shutil.which("systemctl"):
            return None
        try:
            r = subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True, timeout=5)
            out = (r.stdout or "").strip()
            return None if out in ("", "offline") else out  # "offline": systemd is not running (container)
        except Exception:
            return None


def _result(cid: str, category: str, severity: str, state: str, observed: str, title: dict, fix: dict,
            command: str = "") -> dict[str, Any]:
    return {"id": cid, "category": category, "severity": severity, "state": state, "observed": observed[:300],
            "title": title, "fix": fix if state in ("fail", "unknown") else T("", ""),
            "command": command if state in ("fail", "unknown") else ""}


def parse_sysctl_conf(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = " ".join(v.split())
    return out


# ------------------------------------------------------------------------------------------------ checks
def check_sysctl_file(c: Ctx) -> dict[str, Any]:
    title = T("فایل تنظیمات امنیتی هسته (sysctl) نصب است", "The kernel hardening file (sysctl) is installed")
    fix = T("فایل ‎/etc/sysctl.d/99-zz-kiosk-mav-hardening.conf حذف شده یا تغییر کرده است. دستور زیر دوباره نصب و اجرایش می‌کند.",
            "/etc/sysctl.d/99-zz-kiosk-mav-hardening.conf is missing or changed. The command below installs and applies it again.")
    try:
        want = parse_sysctl_conf((c.release_dir / "system/sysctl/99-zz-kiosk-mav-hardening.conf").read_text())
    except OSError:
        return _result("sysctl_file", "baseline", "warning", "unknown", "shipped file not found", title, fix, HARDEN_CMD)
    try:
        have = parse_sysctl_conf(c.p("/etc/sysctl.d/99-zz-kiosk-mav-hardening.conf").read_text())
    except FileNotFoundError:
        return _result("sysctl_file", "baseline", "warning", "fail", "missing", title, fix, HARDEN_CMD)
    except OSError as exc:
        return _result("sysctl_file", "baseline", "warning", "unknown", exc.__class__.__name__, title, fix, HARDEN_CMD)
    diff = sorted(k for k, v in want.items() if have.get(k) != v)
    return _result("sysctl_file", "baseline", "warning", "fail" if diff else "pass",
                   ("changed: " + ", ".join(diff)) if diff else "as shipped", title, fix, HARDEN_CMD)


def check_sysctl_live(c: Ctx) -> dict[str, Any]:
    title = T("تنظیمات امنیتی هسته الان فعال‌اند", "The kernel hardening settings are in effect")
    fix = T("مقدار فعلی این تنظیمات هسته با مقدار امن فرق دارد (کسی با sysctl عوضش کرده یا فایل تنظیمات خوانده نشده). دستور زیر دوباره درستشان می‌کند.",
            "These running kernel settings differ from the safe values (changed with sysctl, or the file was not loaded). The command below applies them again.")
    try:
        want = parse_sysctl_conf((c.release_dir / "system/sysctl/99-zz-kiosk-mav-hardening.conf").read_text())
    except OSError:
        return _result("sysctl_live", "baseline", "warning", "unknown", "shipped file not found", title, fix, HARDEN_CMD)
    bad, unread = [], 0
    for key, value in want.items():
        try:
            cur = " ".join(c.p("/proc/sys/" + key.replace(".", "/")).read_text().split())
        except OSError:
            unread += 1  # a key this kernel does not have (or hides) is not a failure
            continue
        if cur != value:
            bad.append(f"{key}={cur} (want {value})")
    if unread == len(want):
        return _result("sysctl_live", "baseline", "warning", "unknown", "/proc/sys not readable", title, fix, HARDEN_CMD)
    return _result("sysctl_live", "baseline", "warning", "fail" if bad else "pass",
                   "; ".join(bad) if bad else f"{len(want) - unread} settings as expected", title, fix, HARDEN_CMD)


def check_udev_rule(c: Ctx) -> dict[str, Any]:
    title = T("قانونی که نمی‌گذارد حافظه‌ها خودکار باز شوند (udev) نصب است", "The rule that stops drives mounting on their own (udev) is installed")
    fix = T("بدون این قانون، محیط گرافیکی یا udisks ممکن است حافظه USB را خودکار و با اجازه نوشتن باز کند. دستور زیر دوباره نصبش می‌کند.",
            "Without this rule the desktop or udisks may mount a USB drive automatically and writable. The command below installs it again.")
    if c.role != "kiosk":
        return _result("udev_media_rule", "baseline", "warning", "na", "not a kiosk", title, fix)
    try:
        want = (c.release_dir / "system/udev/99-kiosk-mav-usb.rules").read_text()
        have = c.p("/etc/udev/rules.d/99-kiosk-mav-usb.rules").read_text()
    except FileNotFoundError:
        return _result("udev_media_rule", "baseline", "warning", "fail", "missing", title, fix, HARDEN_CMD)
    except OSError as exc:
        return _result("udev_media_rule", "baseline", "warning", "unknown", exc.__class__.__name__, title, fix, HARDEN_CMD)
    return _result("udev_media_rule", "baseline", "warning", "pass" if have == want else "fail",
                   "as shipped" if have == want else "changed", title, fix, HARDEN_CMD)


def check_helpers(c: Ctx) -> dict[str, Any]:
    title = T("ابزارهای سیستمی Kiosk-MAV فقط در اختیار root هستند", "Kiosk-MAV's system tools belong to root only")
    fix = T("ابزاری که با دسترسی root اجرا می‌شود ولی دیگران می‌توانند تغییرش دهند، راهی برای گرفتن کنترل کل دستگاه است. دستور زیر مالکیت و دسترسی‌ها را درست می‌کند؛ اگر خودتان تغییری نداده‌اید، احتمال نفوذ را بررسی کنید.",
            "A tool that runs as root but that others can change is a way to take over the device. The command below puts owner and permissions right; if nobody here changed them, check the device for intrusion.")
    bad, missing, seen = [], [], 0
    for h in HELPERS:
        p = c.p(h)
        try:
            st = p.lstat()
        except FileNotFoundError:
            missing.append(h)
            continue
        except OSError:
            continue
        seen += 1
        if stat.S_ISLNK(st.st_mode):
            bad.append(f"{h} is a link")
        elif st.st_uid != 0 or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            bad.append(f"{h} uid={st.st_uid} mode={oct(st.st_mode & 0o7777)}")
    if not seen:
        return _result("helpers_root_owned", "baseline", "critical", "na" if c.dev_mode else "unknown",
                       "helpers not installed", title, fix, HARDEN_CMD)
    obs = "; ".join(bad + [f"{m} missing" for m in missing[:3]]) or f"{seen} tools root-owned"
    return _result("helpers_root_owned", "baseline", "critical", "fail" if bad else "pass", obs, title, fix, HARDEN_CMD)


SERVICE_USER = "kiosk-mav"


def _service_can_write(p: Path) -> bool:
    """Can the service account write p? As the service, os.access answers directly. As root (sudo kiosk-mav-ctl
    host-check) os.access is always true, which was a false "writable" alarm in 2.12.2: read the owner and mode instead."""
    if os.geteuid() != 0:
        return os.access(p, os.W_OK)
    import grp
    import pwd

    try:
        st = p.stat()
    except OSError:
        return False
    try:
        pw = pwd.getpwnam(SERVICE_USER)
    except KeyError:
        return bool(st.st_mode & 0o002)
    groups = {pw.pw_gid} | {g.gr_gid for g in grp.getgrall() if SERVICE_USER in g.gr_mem}
    return ((st.st_uid == pw.pw_uid and bool(st.st_mode & 0o200))
            or (st.st_gid in groups and bool(st.st_mode & 0o020))
            or bool(st.st_mode & 0o002))


def check_app_code(c: Ctx) -> dict[str, Any]:
    title = T("سرویس نمی‌تواند کد برنامه خودش را تغییر دهد", "The service cannot change its own program code")
    fix = T("پوشه برنامه باید مال root باشد تا اگر برنامه وب آلوده شد، نتواند کد خودش را عوض کند و آلودگی را ماندگار کند. دستور زیر مالکیت پوشه نسخه را درست می‌کند.",
            "The program folder must belong to root, so a compromised web service cannot change its own code to stay. The command below puts the release folder's owner right.")
    if c.dev_mode or c.root != Path("/"):
        return _result("app_code_readonly", "baseline", "warning", "na", "development mode", title, fix)
    writable = [str(p) for p in (c.release_dir / "backend/app", c.release_dir / "frontend") if _service_can_write(p)]
    return _result("app_code_readonly", "baseline", "warning", "fail" if writable else "pass",
                   ("writable: " + ", ".join(writable)) if writable else "read-only for the service", title, fix, HARDEN_CMD)


def check_no_v1_sudoers(c: Ctx) -> dict[str, Any]:
    title = T("دسترسی sudo قدیمی نسخه ۱ پاک شده است", "The old version 1 sudo grant is gone")
    fix = T("فایل ‎/etc/sudoers.d/kiosk-mav به حساب سیستمی برنامه اجازه اجرای فرمان با root می‌دهد و از نسخه ۲ لازم نیست. دستور زیر پاکش می‌کند.",
            "/etc/sudoers.d/kiosk-mav lets the service account run commands as root and is not needed since version 2. The command below removes it.")
    p = c.p("/etc/sudoers.d/kiosk-mav")
    try:
        p.lstat()
        return _result("no_v1_sudoers", "baseline", "critical", "fail", "present", title, fix, HARDEN_CMD)
    except FileNotFoundError:
        return _result("no_v1_sudoers", "baseline", "critical", "pass", "absent", title, fix)
    except PermissionError:
        # /etc/sudoers.d is root-only: the service account cannot look inside, which is itself what we want
        return _result("no_v1_sudoers", "baseline", "critical", "pass", "sudoers.d not readable by the service", title, fix)


def check_private_files(c: Ctx) -> dict[str, Any]:
    title = T("کلیدها، تنظیمات و پایگاه داده خصوصی‌اند", "Keys, settings and the database are private")
    fix = T("این فایل‌ها رمزها و کلیدهای امضا را دارند و نباید برای کاربران دیگر دستگاه خواندنی باشند. دستور زیر دسترسی‌ها را درست می‌کند.",
            "These files hold passwords and signing keys and must not be readable by other users of the device. The command below puts the permissions right.")
    want = [("/etc/kiosk-mav/credentials", 0o077, 0), ("/var/lib/kiosk-mav", 0o007, None),
            ("/etc/kiosk-mav/config.yaml", 0o077, None), ("/etc/kiosk-mav/secrets.json", 0o077, None)]
    bad, seen = [], 0
    for path, forbidden, uid in want:
        try:
            st = c.p(path).stat()
        except FileNotFoundError:
            continue
        except OSError:
            continue
        seen += 1
        if st.st_mode & forbidden or (uid is not None and st.st_uid != uid):
            bad.append(f"{path} mode={oct(st.st_mode & 0o7777)} uid={st.st_uid}")
    if not seen:
        return _result("private_files", "baseline", "critical", "na" if c.dev_mode else "unknown", "not found",
                       title, fix, HARDEN_CMD)
    return _result("private_files", "baseline", "critical", "fail" if bad else "pass",
                   "; ".join(bad) or f"{seen} paths private", title, fix, HARDEN_CMD)


def check_services(c: Ctx) -> dict[str, Any]:
    title = T("سرویس‌های امنیتی Kiosk-MAV روشن‌اند", "Kiosk-MAV's security services are running")
    fix = T("برنامه کمکی سیستم (باز کردن امن و فقط‌خواندنی حافظه‌ها) و نگهبان شبکه (برگرداندن خودکار تغییر شبکه) باید روشن باشند. دستور زیر آن‌ها را روشن می‌کند.",
            "The helper (safe, read-only mounting) and the network guard (automatic network rollback) must run. The command below starts them.")
    units = ["kiosk-mav-helperd", "kiosk-mav-net-guard"]
    states = {u: c.service(u) for u in units}
    if all(v is None for v in states.values()):
        return _result("services", "baseline", "warning", "na" if c.dev_mode else "unknown", "systemd not reachable",
                       title, fix, HARDEN_CMD)
    # the net guard is a one-shot that exits after a boot-time check: "inactive" is normal for it
    bad = [f"{u}={s}" for u, s in states.items() if s not in ("active", "activating", None)
           and not (u == "kiosk-mav-net-guard" and s == "inactive")]
    return _result("services", "baseline", "warning", "fail" if bad else "pass",
                   "; ".join(bad) or "running", title, fix, HARDEN_CMD)


def check_usbguard(c: Ctx, usb: dict[str, Any]) -> dict[str, Any]:
    title = T("USBGuard روشن است (فقط حافظه قبول می‌شود، نه صفحه‌کلید یا کارت شبکه جعلی)", "USBGuard is on (drives only, no fake keyboards or network cards)")
    fix = T("بدون USBGuard یک «حافظه» جعلی می‌تواند خودش را صفحه‌کلید معرفی کند و فرمان تایپ کند. بسته usbguard را نصب و دستور زیر را اجرا کنید.",
            "Without USBGuard a fake “drive” can present itself as a keyboard and type commands. Install the usbguard package and run the command below.")
    if c.role != "kiosk":
        return _result("usbguard", "baseline", "warning", "na", "not a kiosk", title, fix)
    if usb.get("usbguard_active"):
        return _result("usbguard", "baseline", "warning", "pass", "active", title, fix)
    known = c.service("usbguard")
    return _result("usbguard", "baseline", "warning", "fail" if known is not None or not c.dev_mode else "na",
                   f"usbguard={known or 'not running'}", title, fix, "sudo apt install usbguard && " + HARDEN_CMD)


def check_usb_before_driver(c: Ctx, usb: dict[str, Any]) -> dict[str, Any]:
    title = T("حافظه ناشناس پیش از آنکه سیستم با آن کار کند مسدود می‌شود", "An unknown drive is blocked before a driver loads")
    fix = T("در حالت «فقط حافظه‌های مجاز» سیستم فقط با حافظه‌های ثبت‌شده کار می‌کند و حمله‌هایی که لحظه وصل کردن انجام می‌شوند (مثل USB2Shell) به هسته نمی‌رسند. فهرست حافظه‌های مجاز را بسازید و دستور زیر را اجرا کنید. برای کیوسک عمومی که هر حافظه‌ای را قبول می‌کند اختیاری است.",
            "In approved-media mode only enrolled drives get a driver, so plug-time attacks (like USB2Shell) never reach the kernel. Make the approved list and run the command below. Optional for a public kiosk that takes any drive.")
    if c.role != "kiosk":
        return _result("usb_deny_before_bind", "recommended", "info", "na", "not a kiosk", title, fix)
    ok = bool(usb.get("approved_media_mode")) or bool(usb.get("boot_cmdline_deny"))
    return _result("usb_deny_before_bind", "recommended", "info", "pass" if ok else "fail",
                   "approved-media mode" if usb.get("approved_media_mode") else "boot deny" if ok else "any drive gets a driver",
                   title, fix, "sudo kiosk-mav-ctl usb-approved-media /etc/kiosk-mav/approved-media.list")


def check_kernel_cves(c: Ctx, k: dict[str, Any]) -> dict[str, Any]:
    title = T("وصله امنیتی هسته برای حمله‌های لحظه وصل کردن USB نصب است", "The kernel is patched against plug-time USB attacks")
    if c.role != "kiosk":
        return _result("kernel_usb_cves", "baseline", "critical", "na", "not a kiosk", title, T("", ""))
    bad = [f for f in k.get("findings", []) if f["state"] == "vulnerable"]
    unk = [f for f in k.get("findings", []) if f["state"] == "unknown"]
    if bad:
        return _result("kernel_usb_cves", "baseline", "critical", "fail",
                       f"{k.get('kernel')}: " + ", ".join(f"{f['cve']} ({f['name']})" for f in bad), title,
                       T("به‌روزرسانی هسته را نصب کنید و دستگاه را دوباره راه بیندازید؛ تا آن زمان حالت «فقط حافظه‌های مجاز» USBGuard را روشن کنید.",
                         "Install the vendor kernel update and reboot; until then turn on USBGuard approved-media mode."),
                       "sudo apt update && sudo apt install --only-upgrade 'linux-image-*' 'linux-modules-*' && sudo reboot")
    if unk:
        return _result("kernel_usb_cves", "baseline", "critical", "unknown",
                       f"{k.get('kernel')}: changelog not readable", title,
                       T("فهرست تغییرات هسته روی دستگاه نیست، پس نمی‌شود فهمید وصله نصب است یا نه (این به آن معنا نیست که نصب نیست). در کنسول مرکزی بانک آسیب‌پذیری را بارگذاری کنید تا هسته از آنجا بررسی شود، یا نسخه هسته را با اطلاعیه امنیتی سازنده مقایسه کنید.",
                         "The kernel changelog is not on the device, so the patch cannot be checked (this does not mean unpatched). Load the vulnerability database on the central console so the kernel package is checked there, or compare with the vendor advisory."),
                       "kiosk-mav-ctl host-check")
    return _result("kernel_usb_cves", "baseline", "critical", "pass", f"{k.get('kernel')}: patched or not affected", title, T("", ""))


def check_reboot(c: Ctx, k: dict[str, Any]) -> dict[str, Any]:
    title = T("به‌روزرسانی‌های نصب‌شده فعال‌اند (راه‌اندازی مجدد لازم نیست)", "Installed updates are active (no reboot needed)")
    fix = T("هسته یا کتابخانه تازه نصب شده، ولی تا دستگاه دوباره راه نیفتد نسخه قدیمی و آسیب‌پذیر در حال اجراست. در زمانی که کسی کار نمی‌کند دستگاه را دوباره راه بیندازید.",
            "A new kernel or library is installed but the old, vulnerable one runs until a reboot. Reboot the device at a quiet time.")
    pending = c.p("/var/run/reboot-required").exists() if c.root != Path("/") else bool(k.get("reboot_pending"))
    return _result("reboot_pending", "baseline", "warning", "fail" if pending else "pass",
                   "reboot required" if pending else "no reboot pending", title, fix, "sudo reboot")


def check_secure_boot(c: Ctx) -> dict[str, Any]:
    title = T("Secure Boot روشن است", "Secure Boot is on")
    fix = T("بدون Secure Boot کسی که به خود دستگاه دسترسی دارد می‌تواند سیستم‌عامل دیگری را راه بیندازد یا هسته را عوض کند. در تنظیمات UEFI/BIOS روشنش کنید و برای تنظیمات BIOS رمز بگذارید.",
            "Without Secure Boot someone with physical access can boot another system or replace the kernel. Turn it on in the UEFI/BIOS settings and set a BIOS password.")
    if not c.p("/sys/firmware/efi").is_dir():
        return _result("secure_boot", "recommended", "info", "unknown", "legacy BIOS boot (no UEFI)", title, fix)
    try:
        data = c.p(SECURE_BOOT_VAR).read_bytes()
    except OSError:
        return _result("secure_boot", "recommended", "info", "unknown", "SecureBoot variable not readable", title, fix)
    on = bool(data) and data[-1] == 1
    return _result("secure_boot", "recommended", "info", "pass" if on else "fail", "on" if on else "off", title, fix)


def check_apparmor(c: Ctx) -> dict[str, Any]:
    title = T("AppArmor روشن است", "AppArmor is on")
    fix = T("AppArmor برنامه‌های سیستم (مثل مرورگر و nginx) را محدود می‌کند. آن را خاموش نکنید؛ اگر خاموش است، پارامتر apparmor=0 را از خط فرمان بوت بردارید.",
            "AppArmor confines system programs (such as the browser and nginx). Keep it on; if it is off, remove apparmor=0 from the boot command line.")
    try:
        v = c.p("/sys/module/apparmor/parameters/enabled").read_text().strip()
    except OSError:
        return _result("apparmor", "recommended", "info", "unknown", "not available", title, fix)
    return _result("apparmor", "recommended", "info", "pass" if v.upper().startswith("Y") else "fail", v, title, fix)


def _sshd_values(c: Ctx, path: Path, seen: set[str], depth: int = 0) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if depth > 4 or str(path) in seen:
        return out
    seen.add(str(path))
    try:
        lines = path.read_text(errors="replace").splitlines()
    except OSError:
        return out
    for line in lines:
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split(None, 1)
        key, val = parts[0].lower(), parts[1].strip() if len(parts) > 1 else ""
        if key == "match":
            break  # options after Match apply only to some connections; the global values are above
        if key == "include":
            for pat in val.split():
                base = pat if pat.startswith("/") else "/etc/ssh/" + pat
                for inc in sorted(c.root.glob(base.lstrip("/"))):
                    out += _sshd_values(c, inc, seen, depth + 1)
            continue
        out.append((key, val.lower()))
    return out


def check_ssh(c: Ctx) -> dict[str, Any]:
    title = T("SSH اجازه ورود مستقیم root با رمز را نمی‌دهد", "SSH does not allow root to sign in with a password")
    fix = T("اگر SSH لازم نیست خاموشش کنید (sudo systemctl disable --now ssh). اگر لازم است در ‎/etc/ssh/sshd_config مقدار PermitRootLogin no و PasswordAuthentication no بگذارید و فقط با کلید وارد شوید.",
            "If SSH is not needed turn it off (sudo systemctl disable --now ssh). If it is, set PermitRootLogin no and PasswordAuthentication no in /etc/ssh/sshd_config and sign in with keys only.")
    cfg = c.p("/etc/ssh/sshd_config")
    if not cfg.exists():
        return _result("ssh", "recommended", "info", "pass", "SSH server not installed", title, fix)
    if c.service("ssh") not in ("active", None) and c.service("sshd") not in ("active", None):
        return _result("ssh", "recommended", "info", "pass", "SSH server not running", title, fix)
    vals: dict[str, str] = {}
    for k, v in _sshd_values(c, cfg, set()):
        vals.setdefault(k, v)  # sshd uses the first value it reads
    root = vals.get("permitrootlogin", "prohibit-password")
    pw = vals.get("passwordauthentication", "yes")
    bad = root == "yes"  # root may sign in with a password (prohibit-password, the default, allows keys only)
    obs = f"PermitRootLogin {root}, PasswordAuthentication {pw}"
    return _result("ssh", "recommended", "warning" if bad else "info", "fail" if bad else "pass", obs, title, fix)


# ------------------------------------------------------------------------------------------------ run
def run_checks(ctx: Ctx | None = None, kernel: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    from backend.app.hostsec import kernel_usb_cve_status, usb_authorization_status

    if ctx is None:
        from backend.app.config import get_config_manager, is_dev_mode

        ctx = Ctx(role=get_config_manager().config.deployment.role, dev_mode=is_dev_mode())
    k = kernel if kernel is not None else kernel_usb_cve_status()
    usb = k.get("usb_authorization") or (usb_authorization_status() if ctx.root == Path("/") else {})
    out = []
    for fn in (check_sysctl_file, check_sysctl_live, check_udev_rule, check_helpers, check_app_code, check_no_v1_sudoers,
               check_private_files, check_services):
        out.append(_safe(fn, ctx))
    out.append(_safe(lambda c: check_usbguard(c, usb), ctx, "usbguard"))
    out.append(_safe(lambda c: check_kernel_cves(c, k), ctx, "kernel_usb_cves"))
    out.append(_safe(lambda c: check_reboot(c, k), ctx, "reboot_pending"))
    out.append(_safe(lambda c: check_usb_before_driver(c, usb), ctx, "usb_deny_before_bind"))
    for fn in (check_secure_boot, check_apparmor, check_ssh):
        out.append(_safe(fn, ctx))
    return out


_CACHE: dict[str, Any] = {}


def cached_checks(max_age: float = 60.0) -> list[dict[str, Any]]:
    """run_checks() at most once a minute (health is polled; the checks ask systemd and read files)."""
    import time

    now = time.monotonic()
    if _CACHE.get("at") is not None and now - _CACHE["at"] < max_age:
        return _CACHE["results"]
    results = run_checks()
    _CACHE.update(at=now, results=results)
    return results


def _safe(fn: Callable[[Ctx], dict[str, Any]], ctx: Ctx, cid: str | None = None) -> dict[str, Any]:
    try:
        return fn(ctx)
    except Exception as exc:  # one broken check never hides the others
        name = cid or fn.__name__.replace("check_", "")
        return _result(name, "baseline", "info", "unknown", f"check failed: {exc.__class__.__name__}",
                       T(name, name), T("این بررسی اجرا نشد.", "This check could not run."))


def summary(results: list[dict[str, Any]]) -> dict[str, Any]:
    fails = [r for r in results if r["state"] == "fail"]
    return {
        "total": len([r for r in results if r["state"] != "na"]),
        "passed": len([r for r in results if r["state"] == "pass"]),
        "failed": len(fails),
        "unknown": len([r for r in results if r["state"] == "unknown"]),
        "critical": len([r for r in fails if r["severity"] == "critical"]),
        "warning": len([r for r in fails if r["severity"] == "warning"]),
        "info": len([r for r in fails if r["severity"] == "info"]),
    }


def worst(results: list[dict[str, Any]]) -> str:
    """ok | info | warning | critical: the most serious failed baseline check."""
    order = {"critical": 3, "warning": 2, "info": 1}
    w = max((order.get(r["severity"], 0) for r in results if r["state"] == "fail"), default=0)
    return {3: "critical", 2: "warning", 1: "info"}.get(w, "ok")


_ID_RE = re.compile(r"^[a-z0-9_]{1,40}$")


def compact(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """What a check-in carries: every result; texts only for those that need a fix (fits the 64 KB facts limit)."""
    out = []
    for r in results:
        if not _ID_RE.match(r["id"]):
            continue
        item = {k: r[k] for k in ("id", "category", "severity", "state", "observed")}
        if r["state"] in ("fail", "unknown"):
            item.update(title=r["title"], fix=r["fix"], command=r["command"])
        else:
            item["title"] = r["title"]
        out.append(item)
    return out
