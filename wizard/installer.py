#!/usr/bin/env python3
"""Kiosk-MAV installer.

2.5: the installer asks ONE question, the role of this installation (or takes ``--role``; without a terminal it
is a kiosk): **kiosk** (USB import kiosk), **central** (central management console for kiosks and MAV servers)
or **mav** (web multi-antivirus scan service). The role decides which packages and lock-downs are installed and
which steps the browser setup console shows.

2.4: apart from that the installer asks NO questions. It lays down the base system (packages, service account,
helper daemon, hardened units, USB lock-down, TLS, services), then opens first-run setup and prints a one-time
setup code. Everything else (first administrator with two-step sign-in, management network, antivirus engines,
policy, roles and formats, destinations, sign-in methods) is done step by step in the browser setup console.

    installer.py                       base install + open the setup console (default, used by install.sh)
      --role kiosk|central|mav         2.5: the role of this installation (asked when not given)
      --no-usbguard                    do not switch USBGuard on (e.g. remote install over a USB network adapter)
      --kiosk-screen [--touch] [--rotate normal|left|right|inverted]   full-screen kiosk on the monitor
    installer.py --classic             the old all-in-the-terminal wizard (no setup console)
    installer.py --reconfigure         the terminal wizard without the package step (kiosk-mav-ctl reconfigure)
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import pwd
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

APP_ROOT = Path(__file__).resolve().parents[1]
if str(APP_ROOT) not in sys.path:
    sys.path.insert(0, str(APP_ROOT))

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, IntPrompt, Prompt

from backend.app.auth.ldap_auth import test_ldap_connection
from backend.app.auth.local_auth import ensure_local_user
from backend.app.auth.oidc_auth import test_oidc_discovery
from backend.app.config import get_config_manager
from backend.app.db import ScannerEngine, StorageDestination, get_session_factory, init_db
from backend.app.scanners.presets import ENGINE_PRESETS
from backend.app.storage.factory import build_storage_driver

console = Console()


def run_cmd(cmd: list[str], check: bool = False, quiet: bool = False) -> subprocess.CompletedProcess:
    if quiet:
        return subprocess.run(cmd, capture_output=True, text=True, check=check)
    return subprocess.run(cmd, check=check)


def header(step: int, total: int, title: str) -> None:
    console.print()
    console.print(Panel(f"[bold cyan]Step {step}/{total}:[/bold cyan] [bold white]{title}[/bold white]", expand=False))


def get_primary_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def ensure_system_user_and_dirs() -> None:
    try:
        pwd.getpwnam("kiosk-mav")
    except KeyError:
        run_cmd(["useradd", "--system", "--shell", "/usr/sbin/nologin", "--home-dir", "/var/lib/kiosk-mav", "kiosk-mav"], check=True)

    for d in ("/etc/kiosk-mav", "/etc/kiosk-mav/tls", "/etc/kiosk-mav/yara", "/var/lib/kiosk-mav/staging"):
        Path(d).mkdir(parents=True, exist_ok=True)


# 2.5: what each role needs. A central console scans nothing, so it gets no antivirus, media or USB tools.
CENTRAL_PACKAGES = ["nginx", "openssl", "curl", "sqlite3", "acl"]
MAV_SKIP = {"usbguard", "smbclient", "cifs-utils", "nfs-common", "rsync"}

ROLES = {
    "kiosk": ("Kiosk", "کیوسک", "USB import kiosk: users bring a drive, files are scanned and delivered."),
    "central": ("Central management console", "کنسول مدیریت مرکزی",
                "Manages kiosks and MAV servers: profiles, monitoring, alerts and antivirus updates. Scans nothing."),
    "mav": ("Web MAV", "سرور بررسی فایل تحت وب (MAV)", "Web multi-antivirus scan service: users upload a file in the browser."),
}


def choose_role(args: argparse.Namespace) -> str:
    """The one question of the installer (2.5). ``--role`` answers it; without a terminal the answer is kiosk."""
    if args.role:
        return args.role
    if not sys.stdin.isatty():
        console.print("[yellow]![/yellow] No terminal to ask on: installing as a [bold]kiosk[/bold] (use --role to choose).")
        return "kiosk"
    console.print(Panel(
        "[bold]What is this installation? / نقش این نصب چیست؟[/bold]\n\n" + "\n".join(
            f"  [bold cyan]{i}[/bold cyan]  {en} / {fa}\n     [dim]{why}[/dim]"
            for i, (key, (en, fa, why)) in enumerate(ROLES.items(), 1)),
        border_style="cyan"))
    pick = IntPrompt.ask("Role / نقش", choices=["1", "2", "3"], default=1)
    return list(ROLES)[pick - 1]


def install_os_packages(role: str = "kiosk") -> None:
    pkgs = [
        "ffmpeg",
        "libimage-exiftool-perl",
        "libmagic1",
        "smbclient",
        "cifs-utils",
        "nfs-common",
        "rsync",
        "nginx",
        "openssl",
        "yara",
        "usbguard",
        "clamav",
        "clamav-daemon",
        "clamav-freshclam",
        "acl",
        "bubblewrap",
        "curl",
        "sqlite3",
    ]
    if role == "central":
        pkgs = list(CENTRAL_PACKAGES)
    elif role == "mav":
        pkgs = [p for p in pkgs if p not in MAV_SKIP]
    console.print("[cyan]Installing required Ubuntu enterprise packages...[/cyan]")
    env = os.environ.copy()
    env["DEBIAN_FRONTEND"] = "noninteractive"
    # never wait for a question (stdin closed, existing config files kept) and wait for a busy apt lock
    # (for example unattended-upgrades) instead of failing
    opts = ["-y", "-q", "-o", "DPkg::Lock::Timeout=600", "-o", "Dpkg::Options::=--force-confdef",
            "-o", "Dpkg::Options::=--force-confold"]
    subprocess.run(["apt-get", "update", "-qq"], env=env, check=False, stdin=subprocess.DEVNULL)
    if subprocess.run(["apt-get", "install", *opts, *pkgs], env=env, check=False, stdin=subprocess.DEVNULL).returncode == 0:
        return
    # 2.17: one package apt cannot find must not leave out all the others
    failed = [p for p in pkgs if subprocess.run(["apt-get", "install", *opts, p], env=env, check=False, stdin=subprocess.DEVNULL,
                                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode != 0]
    if failed:
        console.print(f"[bold red]These Ubuntu packages could not be installed: {', '.join(failed)}[/bold red]\n"
                      "  Without internet, use the offline release (kiosk-mav-...-offline-ubuntu....tar.gz).")


def deploy_system_integration(role: str = "kiosk") -> None:
    """v2: one idempotent script installs helpers, helper daemon, hardened units, tmpfiles, nginx and the
    credentials, and removes the v1 sudoers grant (no sudo rights for the service account at all)."""
    script = APP_ROOT / "system" / "deploy" / "install-system.sh"
    proc = run_cmd(["bash", str(script), str(APP_ROOT), "--skip-usbguard", "--role", role], check=False)
    if proc.returncode != 0:
        console.print("[bold red]System integration failed (see the lines above).[/bold red]\n"
                      + "\n".join(x for x in (proc.stdout, proc.stderr) if x))
        sys.exit(1)
    default_yar = APP_ROOT / "system" / "yara" / "default_media_threats.yar"
    if default_yar.exists():
        shutil.copy2(default_yar, "/etc/kiosk-mav/yara/default_media_threats.yar")


def step_usb_hardening() -> None:
    header(2, 8, "USB Hardening (Disable Desktop Auto-Mount & USBGuard Anti-BadUSB)")

    # 1. Disable desktop auto-mount via udev rule
    udev_src = APP_ROOT / "system" / "udev" / "99-kiosk-mav-usb.rules"
    shutil.copy2(udev_src, "/etc/udev/rules.d/99-kiosk-mav-usb.rules")
    run_cmd(["udevadm", "control", "--reload-rules"], quiet=True)
    console.print("[green]✓[/green] Installed udev rule to block desktop auto-mount on USB storage drives.")

    # 2. Configure USBGuard safely
    if shutil.which("usbguard"):
        if Confirm.ask(
            "Enable USBGuard (blocks BadUSB keyboards/network adapters; allows ONLY current keyboard/mouse + Mass Storage USB)?",
            default=True,
        ):
            run_cmd([str(APP_ROOT / "system" / "bin" / "kiosk-mav-usbguard-policy")], quiet=True)
            console.print("[green]✓[/green] USBGuard enabled with baseline keyboard/mouse + Mass Storage only rule.")
        else:
            console.print("[yellow]![/yellow] Skipped USBGuard activation (you can enable it later).")

    # 3. Optional Full-Screen Kiosk Monitor Mode (works on headless Ubuntu Server too!)
    cm = get_config_manager()
    if Confirm.ask("Enable locked Full-Screen Kiosk UI on physical monitor (tty1, SSH remains open)?", default=False):
        kiosk_cmd = [str(APP_ROOT / "system" / "kiosk" / "kiosk-mav-kiosk"), "enable"]
        if Confirm.ask("  Is it a touch screen (show the on-screen FA/EN keyboard)?", default=False):
            kiosk_cmd.append("--touch")
        rotate = Prompt.ask("  Panel rotation", choices=["normal", "left", "right", "inverted"], default="normal")
        kiosk_cmd += ["--rotate", rotate]
        run_cmd(kiosk_cmd, check=False)
        cm.update_section("ui", {"kiosk_mode": True})
        console.print("[green]✓[/green] Full-Screen Kiosk Monitor configured on tty1.")


def _upsert_engine(db, name: str, engine_type: str, config: dict, enabled: bool = True, required: bool = True, max_mb: int = 0, timeout: int = 300, max_db_age: int = 72) -> None:
    row = db.query(ScannerEngine).filter(ScannerEngine.name == name).first()
    if row:
        row.engine_type = engine_type
        row.config_json = json.dumps(config, ensure_ascii=False)
        row.enabled = enabled
        row.required = required
        row.max_file_size_mb = max_mb
        row.timeout_seconds = timeout
        row.max_db_age_hours = max_db_age
    else:
        db.add(
            ScannerEngine(
                name=name,
                engine_type=engine_type,
                enabled=enabled,
                required=required,
                max_file_size_mb=max_mb,
                timeout_seconds=timeout,
                max_db_age_hours=max_db_age,
                config_json=json.dumps(config, ensure_ascii=False),
            )
        )
    db.commit()


def step_antivirus_setup(db) -> None:
    header(3, 8, "Antivirus Engines Setup (ClamAV + Kaspersky KESL + YARA)")
    console.print(
        "[dim]Note: You can add, edit, test (EICAR), or remove any AV engine later from the Web Admin Panel with ZERO code.[/dim]\n"
    )

    # --- 1. ClamAV ---
    if Confirm.ask("Configure & enable ClamAV Daemon (recommended as independent 2nd AV engine)?", default=True):
        mirror = Prompt.ask(
            "ClamAV signature source (leave blank for official online mirror, or enter internal cvdupdate URL/IP)",
            default="",
        ).strip()
        if mirror:
            fc = Path("/etc/clamav/freshclam.conf")
            if fc.exists():
                txt = fc.read_text(encoding="utf-8")
                txt += f"\nPrivateMirror {mirror}\nScriptedUpdates no\n"
                fc.write_text(txt, encoding="utf-8")

        # Tune clamd.conf for large media files
        clamd_conf = Path("/etc/clamav/clamd.conf")
        if clamd_conf.exists():
            run_cmd([str(APP_ROOT / "system" / "libexec" / "clamd-limits"), str(clamd_conf)], quiet=True)

        # Allow kiosk-mav user to access clamd socket
        run_cmd(["usermod", "-aG", "clamav", "kiosk-mav"], quiet=True)
        run_cmd(["usermod", "-aG", "kiosk-mav", "clamav"], quiet=True)

        if Confirm.ask("Run ClamAV signature update (freshclam) now?", default=True):
            console.print("[cyan]Updating ClamAV signatures (this may take 1-2 minutes on first run)...[/cyan]")
            run_cmd(["systemctl", "stop", "clamav-freshclam"], quiet=True)
            run_cmd(["freshclam"], quiet=False)
            run_cmd(["systemctl", "enable", "--now", "clamav-freshclam"], quiet=True)

        run_cmd(["systemctl", "enable", "--now", "clamav-daemon"], quiet=True)
        clam_cfg = dict(ENGINE_PRESETS["clamav"]["defaults"]["config"])
        _upsert_engine(
            db,
            name="ClamAV Daemon",
            engine_type="clamav",
            config=clam_cfg,
            enabled=True,
            required=True,
            max_mb=2048,
            timeout=300,
            max_db_age=72,
        )
        console.print("[green]✓[/green] ClamAV configured (2048MB cap for giant videos) and registered in Kiosk-MAV.")

    # --- 2. Kaspersky Endpoint Security for Linux (KESL) ---
    console.print()
    kesl_installed = Path("/usr/bin/kesl-control").exists()
    if kesl_installed:
        console.print("[green]✓[/green] Kaspersky Endpoint Security for Linux (kesl-control) is already installed!")
        if Confirm.ask("Register Kaspersky KESL as Primary Unlimited-Size AV Engine in Kiosk-MAV?", default=True):
            _upsert_engine(
                db,
                name="Kaspersky Endpoint Security (KESL)",
                engine_type="kesl",
                config=dict(ENGINE_PRESETS["kesl"]["defaults"]["config"]),
                enabled=True,
                required=True,
                max_mb=0,
                timeout=600,
                max_db_age=72,
            )
            console.print("[green]✓[/green] Kaspersky KESL registered in Kiosk-MAV.")
    else:
        if Confirm.ask("Do you have the Kaspersky KESL .deb installer ready to install now?", default=True):
            pkg_dir = APP_ROOT / "packages"
            found_debs = sorted(pkg_dir.glob("kesl*.deb")) if pkg_dir.is_dir() else []
            default_deb = str(found_debs[0]) if found_debs else ""
            deb_path = Prompt.ask("Enter full path to Kaspersky KESL .deb package", default=default_deb).strip()
            if deb_path and Path(deb_path).is_file():
                console.print(f"[cyan]Installing {deb_path}...[/cyan]")
                run_cmd(["dpkg", "-i", deb_path], check=False)
                run_cmd(["apt-get", "-f", "install", "-y", "-qq"], check=False)

                # Optional KSC Network Agent
                if Confirm.ask("Install Kaspersky Network Agent (klnagent) for KSC management/offline updates?", default=False):
                    nagent_deb = Prompt.ask("Enter full path to klnagent64 .deb package").strip()
                    if nagent_deb and Path(nagent_deb).is_file():
                        run_cmd(["dpkg", "-i", nagent_deb], check=False)
                        console.print("[cyan]Running Kaspersky Network Agent postinstall...[/cyan]")
                        run_cmd(["/opt/kaspersky/klnagent64/lib/bin/setup/postinstall.pl"], check=False)

                # Unattended KESL Auto-Install (Zero interactive prompts!)
                if Path("/opt/kaspersky/kesl/bin/kesl-setup.pl").exists():
                    console.print("\n[bold cyan]Kaspersky KESL Express Unattended Setup[/bold cyan]")
                    key_or_code = Prompt.ask(
                        "Enter Kaspersky Activation Code (serial) or path to .key file (leave blank if activated via KSC)",
                        default="",
                    ).strip()
                    update_source = Prompt.ask(
                        "Kaspersky update source (KLServers | SCServer | custom mirror URL)",
                        default="KLServers",
                    ).strip() or "KLServers"
                    update_now = Confirm.ask("Download Kaspersky AV databases now?", default=True)

                    auto_lines = [
                        "EULA_AGREED=yes",
                        "PRIVACY_POLICY_AGREED=yes",
                        "USE_KSN=no",
                        "USE_GUI=no",
                        "USE_SYSTEMD=yes",
                        "KERNEL_SRCS_INSTALL=no",
                        "ADMIN_LOGIN=kiosk-mav",
                        f"UPDATER_SOURCE={update_source}",
                        f"UPDATE_EXECUTE={'yes' if update_now else 'no'}",
                    ]
                    if key_or_code:
                        auto_lines.append(f"INSTALL_LICENSE={key_or_code}")

                    import tempfile

                    fd, auto_file = tempfile.mkstemp(prefix="kesl_auto_", suffix=".ini")
                    try:
                        os.fchmod(fd, 0o600)
                        with os.fdopen(fd, "w", encoding="utf-8") as fh:
                            fh.write("\n".join(auto_lines) + "\n")
                        console.print("[cyan]Running unattended KESL setup (no manual prompts)...[/cyan]")
                        proc = run_cmd(["/opt/kaspersky/kesl/bin/kesl-setup.pl", f"--autoinstall={auto_file}"], check=False)
                        if proc.returncode != 0:
                            console.print(
                                "[yellow]! Unattended KESL setup returned non-zero; falling back to interactive setup...[/yellow]"
                            )
                            run_cmd(["/opt/kaspersky/kesl/bin/kesl-setup.pl"], check=False)
                    finally:
                        Path(auto_file).unlink(missing_ok=True)

                    # Ensure kiosk-mav has KESL admin role and license applied cleanly
                    if Path("/usr/bin/kesl-control").exists():
                        if key_or_code:
                            run_cmd(["/usr/bin/kesl-control", "-L", "--add-active-key", key_or_code], quiet=True)
                        # v2: keep real-time protection ON for the host; only the scratch area (scanned on demand
                        # by every engine) is excluded. Quarantine is AES-GCM encrypted and needs no exclusion.
                        ex = run_cmd(["/usr/bin/kesl-control", "--set-settings", "File_Threat_Protection",
                                      "--add-exclusion", "/var/lib/kiosk-mav/scratch"], quiet=True)
                        if ex.returncode != 0:
                            console.print("[yellow]! Add a KESL real-time exclusion for /var/lib/kiosk-mav/scratch manually.[/yellow]")

                _upsert_engine(
                    db,
                    name="Kaspersky Endpoint Security (KESL)",
                    engine_type="kesl",
                    config=dict(ENGINE_PRESETS["kesl"]["defaults"]["config"]),
                    enabled=True,
                    required=True,
                    max_mb=0,
                    timeout=600,
                    max_db_age=72,
                )
                console.print("[green]✓[/green] Kaspersky KESL installed & registered in Kiosk-MAV!")
            else:
                console.print("[yellow]![/yellow] KESL .deb file not found. You can install KESL later and add it in Admin Panel with 1 click.")
        else:
            console.print("[yellow]![/yellow] Skipped KESL for now. After installing KESL, enable it in Web Admin Panel -> AV Engines (zero code).")

    # --- 2b. 2.8.2: ESET for Linux (Server Security / Endpoint Antivirus), installed beforehand from ESET's package ---
    eset_cls = next((p for p in ("/opt/eset/efs/sbin/cls/cls", "/opt/eset/eea/sbin/cls/cls") if Path(p).exists()), "")
    if eset_cls:
        console.print()
        console.print("[green]✓[/green] ESET for Linux is installed.")
        if Confirm.ask("Register ESET as an AV engine in Kiosk-MAV (report-only scans, Kiosk-MAV quarantines)?", default=True):
            _upsert_engine(
                db,
                name="ESET for Linux",
                engine_type="eset",
                config=dict(ENGINE_PRESETS["eset"]["defaults"]["config"]),
                enabled=True,
                required=True,
                max_mb=0,
                timeout=600,
                max_db_age=72,
            )
            # ESET real-time protection would delete files in the work area before Kiosk-MAV scans them
            wrapper = Path("/usr/local/libexec/kiosk-mav/eset-wrapper")
            src = wrapper if wrapper.exists() else APP_ROOT / "system" / "libexec" / "eset-wrapper"
            ex = run_cmd(["/usr/bin/python3", "-I", str(src), "--exclusions", "apply"], quiet=True, check=False)
            if ex.returncode == 0:
                console.print("[green]✓[/green] Kiosk work area excluded from ESET real-time protection.")
            else:
                console.print("[yellow]! Could not add the ESET real-time exclusions; use the engine menu in the admin panel.[/yellow]")

    # --- 3. YARA Engine ---
    console.print()
    if shutil.which("yara") and Confirm.ask("Enable built-in YARA Media Threat Rules as an additional layer?", default=True):
        _upsert_engine(
            db,
            name="YARA Media Threat Rules",
            engine_type="yara",
            config=dict(ENGINE_PRESETS["yara"]["defaults"]["config"]),
            enabled=True,
            required=False,
            max_mb=0,
            timeout=120,
            max_db_age=0,
        )
        console.print("[green]✓[/green] YARA rules engine registered (/etc/kiosk-mav/yara).")


def step_paths_and_policy() -> None:
    header(4, 8, "NVMe Scratch Buffer, Quarantine & Security Policy")
    cm = get_config_manager()
    cfg = cm.config

    scratch = Prompt.ask("NVMe Scratch temporary scan buffer directory", default=cfg.paths.scratch_dir).strip()
    quarantine = Prompt.ask("Quarantine evidence vault directory", default=cfg.paths.quarantine_dir).strip()
    Path(scratch).mkdir(parents=True, exist_ok=True)
    Path(quarantine).mkdir(parents=True, exist_ok=True)

    console.print("\n[bold]Threat Handling Best Practice:[/bold]")
    console.print("  [green]1. strict_abort_rollback[/green] (Recommended NIST/Enterprise standard — aborts & wipes staged files if ANY malware/spoof found)")
    console.print("  [yellow]2. per_file_quarantine[/yellow] (Quarantines infected file only, continues clean files)")
    choice = Prompt.ask("Select Malware Policy", choices=["strict_abort_rollback", "per_file_quarantine"], default=cfg.policy.malware_action)
    min_engines = IntPrompt.ask("Minimum required active AV engines (Fail-Closed guard)", default=max(1, cfg.policy.min_required_engines))

    cm.update_section("paths", {"scratch_dir": scratch, "quarantine_dir": quarantine})
    cm.update_section(
        "policy",
        {
            "malware_action": choice,
            "spoof_action": choice,
            "min_required_engines": min_engines,
        },
    )
    console.print("[green]✓[/green] Storage paths and security policy saved.")


def step_authentication(db) -> None:
    header(5, 8, "Unified Authentication (Local Admin + LDAP/AD + OAuth2/OIDC)")
    cm = get_config_manager()

    # 1. Local Break-Glass Admin
    console.print("[bold]1. Local Break-Glass Admin Account (always available even offline)[/bold]")
    admin_user = Prompt.ask("Admin username", default="admin").strip()
    while True:
        pw1 = getpass.getpass("Admin password (min 12 chars, mixed character classes): ")
        from backend.app.auth.security import password_policy_errors

        errs = password_policy_errors(pw1, admin_user)
        if errs:
            console.print("[red]" + " ".join(errs) + "[/red]")
            continue
        pw2 = getpass.getpass("Confirm admin password: ")
        if pw1 != pw2:
            console.print("[red]Passwords do not match.[/red]")
            continue
        break
    ensure_local_user(db, username=admin_user, password=pw1, role="admin", display_name="System Administrator")
    console.print(f"[green]✓[/green] Local Admin '{admin_user}' configured.")

    # 1b. Which networks may the administrator sign in from (web panel)? The kiosk itself is always allowed.
    from backend.app.config import normalize_networks

    console.print("\n[bold]Management network[/bold] - from which computers may admins open the web panel?")
    console.print("  The kiosk's own screen is always allowed. Enter an IP range such as 192.168.101.0/24, a single")
    console.print("  address such as 10.0.0.5, or several separated by commas. Leave empty to allow the kiosk screen only.")
    current = [n for n in cm.config.auth.admin_allowed_networks if n not in ("127.0.0.0/8", "::1/128")]
    while True:
        answer = Prompt.ask("Management IP range(s)", default=",".join(current)).strip()
        try:
            mgmt = normalize_networks(answer)
            break
        except ValueError as exc:
            console.print(f"[red]Not a valid IP range ({exc}). Example: 192.168.101.0/24[/red]")
    cm.update_section("auth", {"admin_allowed_networks": ["127.0.0.0/8", "::1/128", *mgmt]})
    console.print("[green]✓[/green] Admins may sign in from: " + (", ".join(mgmt) if mgmt else "the kiosk screen only"))

    # 2. LDAP / Active Directory
    ldap_cfg = cm.config.auth.ldap
    if Confirm.ask("\nEnable LDAP / Active Directory authentication?", default=ldap_cfg.enabled):
        ldap_cfg.enabled = True
        ldap_cfg.server_url = Prompt.ask("LDAP Server URL (e.g. ldaps://dc01.corp.local:636)", default=ldap_cfg.server_url or "ldaps://dc01.corp.local:636").strip()
        ldap_cfg.use_ssl = ldap_cfg.server_url.lower().startswith("ldaps://")
        ldap_cfg.base_dn = Prompt.ask("Base DN (e.g. DC=corp,DC=local)", default=ldap_cfg.base_dn or "DC=corp,DC=local").strip()
        ldap_cfg.bind_dn = Prompt.ask("Service Bind DN (e.g. CN=kiosk-bind,OU=Services,DC=corp,DC=local)", default=ldap_cfg.bind_dn).strip()
        bind_pw = getpass.getpass("Service Bind Password: ")
        if bind_pw:
            cm.set_secret(ldap_cfg.bind_password_secret, bind_pw)
        ldap_cfg.admin_group_dn = Prompt.ask("Admin Group DN (optional, grants Admin role)", default=ldap_cfg.admin_group_dn).strip()
        ldap_cfg.verify_tls = Confirm.ask("Verify LDAP TLS certificate?", default=True)

        console.print("[cyan]Testing live LDAP connection...[/cyan]")
        res = test_ldap_connection(cfg=ldap_cfg, bind_password=bind_pw or None)
        if res["ok"]:
            console.print(f"[green]✓ {res['message']}[/green]")
        else:
            console.print(f"[yellow]! {res['message']} (settings saved — you can refine in Admin Panel)[/yellow]")
    else:
        ldap_cfg.enabled = False

    # 3. OAuth2 / OIDC
    oidc_cfg = cm.config.auth.oidc
    if Confirm.ask("\nEnable OAuth2 / OIDC SSO authentication (Keycloak, Authentik, Azure AD, etc.)?", default=oidc_cfg.enabled):
        oidc_cfg.enabled = True
        oidc_cfg.provider_name = Prompt.ask("SSO Button Label", default=oidc_cfg.provider_name or "Corporate SSO").strip()
        oidc_cfg.issuer_url = Prompt.ask("OIDC Issuer URL", default=oidc_cfg.issuer_url).strip()
        oidc_cfg.client_id = Prompt.ask("Client ID", default=oidc_cfg.client_id).strip()
        csec = getpass.getpass("Client Secret (leave blank for public PKCE client): ")
        if csec:
            cm.set_secret(oidc_cfg.client_secret_ref, csec)
        ip = get_primary_ip()
        oidc_cfg.redirect_uri = Prompt.ask("Redirect URI", default=oidc_cfg.redirect_uri or f"https://{ip}/api/auth/oidc/callback").strip()
        groups_str = Prompt.ask("Admin Group Names (comma separated)", default=",".join(oidc_cfg.admin_groups))
        oidc_cfg.admin_groups = [g.strip() for g in groups_str.split(",") if g.strip()]

        console.print("[cyan]Testing live OIDC Discovery endpoint...[/cyan]")
        res = test_oidc_discovery(cfg=oidc_cfg)
        if res["ok"]:
            console.print(f"[green]✓ {res['message']} (issuer={res.get('issuer')})[/green]")
        else:
            console.print(f"[yellow]! {res['message']} (settings saved — you can refine in Admin Panel)[/yellow]")
    else:
        oidc_cfg.enabled = False

    cm.update_section(
        "auth",
        {
            "local_enabled": True,
            "session_ttl_minutes": cm.config.auth.session_ttl_minutes,
            "ldap": ldap_cfg.model_dump(),
            "oidc": oidc_cfg.model_dump(),
        },
    )


def step_destinations(db) -> None:
    header(6, 8, "Archive Staging Destinations (Windows SMBv3 / Linux SFTP / NFSv4 / Local)")
    cm = get_config_manager()

    existing = db.query(StorageDestination).count()
    if existing > 0:
        console.print(f"[green]Currently configured destinations: {existing}[/green]")
        if not Confirm.ask("Add another destination now?", default=False):
            return

    while True:
        driver = Prompt.ask(
            "Choose destination protocol",
            choices=["smb", "sftp", "nfs", "local"],
            default="smb",
        )
        name = Prompt.ask("Display Name for this destination", default=f"Archive-{driver.upper()}").strip()
        tpl = Prompt.ask("Folder naming template", default="{date}/{username}/{project}_{transfer_id}").strip()
        cfg: dict = {}

        if driver == "local":
            cfg["base_path"] = Prompt.ask("Local Staging Directory Path", default="/var/lib/kiosk-mav/staging").strip()
        elif driver == "smb":
            cfg["host"] = Prompt.ask("Windows / NAS Host or IP").strip()
            cfg["share"] = Prompt.ask("SMB Share Name", default="ArchiveStaging").strip()
            cfg["base_subpath"] = Prompt.ask("Subfolder inside share (optional)", default="").strip()
            cfg["domain"] = Prompt.ask("AD Domain (optional)", default="").strip()
            cfg["username"] = Prompt.ask("Write-Only Service Username").strip()
            pw = getpass.getpass("Service Password: ")
            ref = f"dest_pw_{secrets.token_hex(8)}"
            cm.set_secret(ref, pw)
            cfg["password_secret_ref"] = ref
            cfg["min_protocol"] = "SMB3"
            cfg["encrypt"] = Confirm.ask("Require SMBv3 transport encryption (seal)?", default=True)
        elif driver == "sftp":
            cfg["host"] = Prompt.ask("NAS / Linux Archive Host or IP").strip()
            cfg["port"] = IntPrompt.ask("SSH Port", default=22)
            cfg["username"] = Prompt.ask("SSH Username", default="kiosk-ingest").strip()
            cfg["base_path"] = Prompt.ask("Remote Staging Path", default="/archive/staging").strip()
            cfg["private_key_path"] = Prompt.ask("SSH Private Key Path (leave blank to use password)", default="").strip()
            if not cfg["private_key_path"]:
                pw = getpass.getpass("SSH Password: ")
                ref = f"dest_pw_{secrets.token_hex(8)}"
                cm.set_secret(ref, pw)
                cfg["password_secret_ref"] = ref
        elif driver == "nfs":
            cfg["mount_point"] = Prompt.ask("Local NFS Mountpoint", default="/mnt/archive-staging").strip()
            cfg["require_nfs_mount"] = Confirm.ask("Verify path is an active NFS mount?", default=True)

        console.print("[cyan]Running live write + SHA-256 verification test...[/cyan]")
        drv = build_storage_driver(driver, name, cfg)
        res = drv.test_connection()
        if res["ok"]:
            console.print(f"[green]✓ {res['message']}[/green]")
        else:
            console.print(f"[yellow]! {res['message']}[/yellow]")

        is_first = db.query(StorageDestination).count() == 0
        row = StorageDestination(
            name=name,
            driver=driver,
            enabled=True,
            is_default=is_first,
            path_template=tpl,
            config_json=json.dumps(cfg, ensure_ascii=False),
            last_test_status="ok" if res["ok"] else "error",
            last_test_message=str(res.get("message", "")),
        )
        db.add(row)
        db.commit()
        console.print(f"[green]✓[/green] Destination '{name}' saved.")

        if not Confirm.ask("Add another destination (e.g. second NAS or Local fallback)?", default=False):
            break


def step_services_tls_siem() -> None:
    header(7, 8, "HTTPS TLS Certificate, SIEM Syslog & Systemd Services")
    cm = get_config_manager()

    # Optional SIEM Syslog
    if Confirm.ask("Configure Syslog / SIEM forwarding (Splunk, Elastic, Wazuh, QRadar)?", default=cm.config.siem.enabled):
        host = Prompt.ask("SIEM Server IP / Hostname", default=cm.config.siem.host).strip()
        port = IntPrompt.ask("SIEM Port", default=cm.config.siem.port or 514)
        proto = Prompt.ask("Protocol (tls recommended: RFC 5425 on 6514)", choices=["tls", "tcp", "udp"], default=cm.config.siem.protocol)
        cm.update_section("siem", {"enabled": True, "host": host, "port": port, "protocol": proto})
    tls_ownership_and_services()


def tls_ownership_and_services() -> None:
    """TLS certificate, file ownership and (re)start of the services. No questions."""
    # TLS Cert
    crt_path = Path("/etc/kiosk-mav/tls/kiosk-mav.crt")
    key_path = Path("/etc/kiosk-mav/tls/kiosk-mav.key")
    if not (crt_path.exists() and key_path.exists()):
        console.print("[cyan]Making the HTTPS certificate of this computer...[/cyan]")
        # 2.17: for every address and the name, valid 800 days (browsers refuse longer ones) and renewed by itself
        run_cmd([sys.executable, str(APP_ROOT / "system" / "bin" / "kiosk-mav-host"), "tls", "self-signed"], quiet=True)
        if not (crt_path.exists() and key_path.exists()):
            console.print("[red]✗ The HTTPS certificate could not be made.[/red] See: sudo kiosk-mav-ctl host tls self-signed")
            sys.exit(1)
        console.print("[green]✓[/green] TLS certificate ready at /etc/kiosk-mav/tls/.")

    # Ownership: the service may rewrite config/secrets; credentials and TLS keys stay root-only.
    for f in ("/etc/kiosk-mav/config.yaml", "/etc/kiosk-mav/secrets.json", "/etc/kiosk-mav/setup-code.json"):
        if Path(f).exists():
            run_cmd(["chown", "kiosk-mav:kiosk-mav", f], quiet=True)
            os.chmod(f, 0o600)
    run_cmd(["chown", "-R", "kiosk-mav:kiosk-mav", "/var/lib/kiosk-mav"], quiet=True)
    run_cmd(["chown", "root:root", str(key_path), str(crt_path)], quiet=True)
    os.chmod(key_path, 0o600)

    # Units and nginx were installed by install-system.sh; (re)start with the final configuration.
    run_cmd(["systemctl", "restart", "kiosk-mav-helperd.service"], quiet=True)
    run_cmd(["systemctl", "restart", "kiosk-mav.service"], quiet=True)
    if shutil.which("nginx"):
        run_cmd(["systemctl", "enable", "--now", "nginx"], quiet=True)
        done = run_cmd(["bash", str(APP_ROOT / "system" / "deploy" / "install-system.sh"), str(APP_ROOT), "--only-nginx"], quiet=True)
        if done.returncode != 0:
            console.print((done.stderr or done.stdout or "").strip(), markup=False)
    wait_until_running()


def answers(url: str) -> bool:
    # this computer's own address: never through a proxy; the certificate is the self-signed one made just now
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                         urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
    try:
        with opener.open(url, timeout=3) as r:
            return r.status == 200
    except (OSError, ValueError):
        return False


def wait_until_running(seconds: int = 60) -> None:
    """2.17: "running" is said only after both the service and the web page have answered; otherwise the reason."""
    page = "https://127.0.0.1/api/health" if shutil.which("nginx") else ""
    end = time.monotonic() + seconds
    service = web = False
    while time.monotonic() < end and not (service and web):
        service = service or answers("http://127.0.0.1:8440/api/health")
        web = service and (not page or answers(page))
        if not (service and web):
            time.sleep(1)
    if service and web:
        console.print("[green]✓[/green] Kiosk-MAV and its HTTPS web page are running.")
        return
    unit = "nginx" if service else "kiosk-mav"
    what = "the web page (nginx) does not answer" if service else "the Kiosk-MAV service does not start"
    log = run_cmd(["journalctl", "-u", unit, "-n", "15", "--no-pager", "-o", "cat"], quiet=True)
    console.print(f"[bold red]✗ The installation is not finished: {what}.[/bold red] Its last messages:")
    console.print((log.stdout or "").strip(), markup=False)
    again = ("sudo systemctl restart kiosk-mav" if unit == "kiosk-mav" else
             f"sudo bash {APP_ROOT}/system/deploy/install-system.sh {APP_ROOT} --only-nginx")
    console.print(f"Look at: systemctl status {unit}\nOnce it is solved: {again}\n"
                  "Then the setup code for the browser: sudo kiosk-mav-ctl setup-code", markup=False)
    sys.exit(1)


def base_usb_and_screen(args: argparse.Namespace) -> None:
    """USB lock-down and (optionally) the full-screen kiosk monitor, without questions."""
    udev_src = APP_ROOT / "system" / "udev" / "99-kiosk-mav-usb.rules"
    shutil.copy2(udev_src, "/etc/udev/rules.d/99-kiosk-mav-usb.rules")
    run_cmd(["udevadm", "control", "--reload-rules"], quiet=True)
    console.print("[green]✓[/green] Desktop auto-mount of USB drives is blocked.")
    if shutil.which("usbguard") and not args.no_usbguard:
        run_cmd([str(APP_ROOT / "system" / "bin" / "kiosk-mav-usbguard-policy")], quiet=True)
        time.sleep(1)
        if run_cmd(["systemctl", "is-active", "--quiet", "usbguard"], quiet=True).returncode == 0:
            console.print("[green]✓[/green] USBGuard on: the keyboard/mouse plugged in now + USB storage only (anti-BadUSB).")
        else:
            console.print("[yellow]![/yellow] USBGuard did not start; see: journalctl -u usbguard. Then: sudo kiosk-mav-ctl usb-open-media")
    elif args.no_usbguard:
        # the Ubuntu package switches itself on and then blocks every device plugged in later
        run_cmd(["systemctl", "disable", "--now", "usbguard.service"], quiet=True)
        console.print("[yellow]![/yellow] USBGuard left off (--no-usbguard). Turn it on later: sudo kiosk-mav-ctl usb-open-media")
    if args.kiosk_screen:
        kiosk_cmd = [str(APP_ROOT / "system" / "kiosk" / "kiosk-mav-kiosk"), "enable", "--rotate", args.rotate]
        if args.touch:
            kiosk_cmd.append("--touch")
        run_cmd(kiosk_cmd, check=False)
        get_config_manager().update_section("ui", {"kiosk_mode": True})
        console.print("[green]✓[/green] Full-screen kiosk on the monitor (tty1); SSH stays available.")


def base_clamav_prep() -> None:
    """Root-only ClamAV preparation the browser cannot do: large-file limits, socket groups, services.
    Signatures come later (online freshclam, an internal mirror, or an offline update package in the setup console)."""
    if not Path("/etc/clamav/clamd.conf").exists():
        console.print("[yellow]![/yellow] ClamAV is not installed; the setup console will show which engines are available.")
        return
    run_cmd([str(APP_ROOT / "system" / "libexec" / "clamd-limits"), "/etc/clamav/clamd.conf"], quiet=True)
    run_cmd(["usermod", "-aG", "clamav", "kiosk-mav"], quiet=True)
    run_cmd(["usermod", "-aG", "kiosk-mav", "clamav"], quiet=True)
    run_cmd(["systemctl", "enable", "--now", "clamav-freshclam"], quiet=True)
    run_cmd(["systemctl", "enable", "--now", "clamav-daemon"], quiet=True)
    # 2.6: database A/B slots (atomic switch with automatic rollback); on < 6 GB RAM clamd reloads with one copy
    av_update = APP_ROOT / "system" / "bin" / "kiosk-mav-av-update"
    if Path("/var/lib/clamav").is_dir():
        run_cmd([str(av_update), "clamav", "--init-slots"], quiet=True)
    console.print("[green]✓[/green] ClamAV prepared (2 GB file limit, service account access, database A/B slots).")


def base_open_setup(db) -> str | None:
    from backend.app.setup import open_setup

    try:
        return open_setup(db)
    except RuntimeError as exc:
        console.print(f"[yellow]![/yellow] Setup console not opened: {exc}.")
        return None


def finish_classic_setup() -> None:
    """The terminal wizard did the whole setup: mark it completed so the browser setup console stays closed."""
    from datetime import datetime, timezone

    from backend.app.setup import code_file

    get_config_manager().update_section("setup", {"completed": True, "completed_by": "terminal-wizard",
                                                  "completed_at": datetime.now(timezone.utc).isoformat()})
    if code_file().exists():
        code_file().write_text("{}", encoding="utf-8")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Kiosk-MAV installer (base install + browser setup console)")
    parser.add_argument("--reconfigure", action="store_true", help="terminal wizard without the package step")
    parser.add_argument("--classic", action="store_true", help="the old all-in-the-terminal wizard")
    parser.add_argument("--no-usbguard", action="store_true", help="do not switch USBGuard on")
    parser.add_argument("--kiosk-screen", action="store_true", help="full-screen kiosk on the physical monitor")
    parser.add_argument("--touch", action="store_true", help="touch screen: on-screen FA/EN keyboard")
    parser.add_argument("--rotate", choices=["normal", "left", "right", "inverted"], default="normal")
    parser.add_argument("--role", choices=list(ROLES), default=None,
                        help="2.5: kiosk | central | mav (asked when not given; kiosk without a terminal)")
    parser.add_argument("--agent-port", type=int, default=None, metavar="PORT",
                        help="2.8.3: central console only: the TCP port devices connect to (default 8443; 1024-65535)")
    return parser.parse_args(argv)


def set_role(role: str) -> None:
    from datetime import datetime, timezone

    get_config_manager().update_section("deployment", {"role": role,
                                                       "role_set_at": datetime.now(timezone.utc).isoformat()})


def central_init() -> None:
    """2.5: the console's own CA, the agent-port certificate and nginx's secret (once)."""
    from backend.app.manage import _central_init

    if _central_init(get_config_manager()) != 0:
        console.print("[bold red]The central console's certificate authority could not be created.[/bold red]")
        sys.exit(1)
    port = get_config_manager().config.central.agent_port
    console.print(f"[green]✓[/green] Central console certificate authority ready (devices connect on port {port}).")


def main_base(args: argparse.Namespace) -> None:
    role = choose_role(args)
    title, title_fa, _ = ROLES[role]
    if args.agent_port is not None:
        from backend.app.config import check_agent_port

        try:
            check_agent_port(args.agent_port)
        except ValueError as exc:
            console.print(f"[bold red]--agent-port: {exc}[/bold red]")
            sys.exit(2)
        if role != "central":
            console.print("[bold red]--agent-port is only for the central console (--role central).[/bold red]")
            sys.exit(2)
    console.print(Panel.fit(
        f"[bold cyan]Kiosk-MAV — base installation: {title} / {title_fa}[/bold cyan]\n"
        "[white]No more questions: the rest is done step by step in the browser setup console.[/white]",
        border_style="cyan"))
    if role != "kiosk" and args.kiosk_screen:
        console.print("[yellow]![/yellow] --kiosk-screen is only for a kiosk; ignored for this role.")
        args.kiosk_screen = False
    header(1, 4, "Packages, service account, helper daemon and hardened services")
    install_os_packages(role)
    ensure_system_user_and_dirs()
    deploy_system_integration(role)
    _env_for_root()
    cm = get_config_manager(Path("/etc/kiosk-mav/config.yaml"))
    cm.load()
    set_role(role)
    init_db(cm.config.paths.database_url)
    if role == "kiosk":
        header(2, 4, "USB lock-down and antivirus preparation")
        base_usb_and_screen(args)
        base_clamav_prep()
    elif role == "mav":
        header(2, 4, "Antivirus preparation (no USB lock-down: this is a server)")
        base_clamav_prep()
    else:
        header(2, 4, "Central console certificate authority (mutual TLS for devices)")
        if args.agent_port is not None:
            cm.update_section("central", {"agent_port": args.agent_port})
        central_init()
    header(3, 4, "Open the setup console")
    db = get_session_factory()()
    try:
        code = base_open_setup(db)
    finally:
        db.close()
    header(4, 4, "TLS certificate and services")
    tls_ownership_and_services()
    ip = get_primary_ip()
    extra = {
        "kiosk": "administrator + two-step sign-in, network, antivirus, policy,\n     roles and formats, destinations, sign-in methods, final check.",
        "central": "administrator + two-step sign-in, network, name, console address,\n     final check. Then add devices with a one-time connect code.",
        "mav": "administrator + two-step sign-in, network, antivirus engines,\n     policy, sign-in methods, final check.",
    }[role]
    port_note = (f"\n  Devices (kiosks, MAV servers) reach this console on TCP port [bold]{cm.config.central.agent_port}[/bold]: "
                 "allow it in the firewall.\n  Another port later: [bold]sudo kiosk-mav-ctl central-port N[/bold]"
                 if role == "central" else "")
    if code:
        console.print(Panel(
            f"[bold green]Base installation complete ({title}).[/bold green]\n\n"
            f"  1. On a computer in the same network open  [bold cyan]https://{ip}/[/bold cyan]\n"
            "     (or use this machine's own screen). Accept the self-signed certificate warning once.\n"
            f"  2. Type this one-time setup code:  [bold yellow]{code}[/bold yellow]\n"
            f"  3. Follow the steps: {extra}\n\n"
            "  The code works once and for 72 hours. Lost it? [bold]sudo kiosk-mav-ctl setup-code[/bold]\n"
            f"  Setup closes itself for good when you press Finish.{port_note}",
            border_style="green"))
    else:
        console.print(Panel(f"[bold green]Base installation complete ({title}).[/bold green]  Admin panel: https://{ip}/{port_note}",
                            border_style="green"))


def _env_for_root() -> None:
    # Secrets written as root are encrypted with the vault key, like the service does.
    os.environ.setdefault("KIOSK_MAV_SECRETS_KEY_FILE", "/etc/kiosk-mav/credentials/secrets_key")
    os.environ.setdefault("KIOSK_MAV_MANIFEST_KEY_FILE", "/etc/kiosk-mav/credentials/manifest_signing_key")
    os.environ["KIOSK_MAV_CONFIG"] = "/etc/kiosk-mav/config.yaml"
    os.environ["KIOSK_MAV_SECRETS"] = "/etc/kiosk-mav/secrets.json"


def main() -> None:
    args = parse_args()

    if os.geteuid() != 0:
        console.print("[bold red]Please run this wizard as root (sudo ./install.sh).[/bold red]")
        sys.exit(1)
    if not (args.classic or args.reconfigure):
        main_base(args)
        return
    if args.role not in (None, "kiosk"):
        console.print("[bold red]The terminal wizard sets up a kiosk only; leave out --classic for other roles.[/bold red]")
        sys.exit(2)
    if args.reconfigure and Path("/etc/kiosk-mav/config.yaml").exists():
        _env_for_root()
        current = get_config_manager(Path("/etc/kiosk-mav/config.yaml")).config.deployment.role
        if current != "kiosk":
            console.print(f"[bold red]This installation is a {current}, not a kiosk: manage it in its web panel.[/bold red]")
            sys.exit(2)

    console.print(
        Panel.fit(
            "[bold cyan]Kiosk-MAV — Enterprise Multi-AV Media Sanitization Kiosk[/bold cyan]\n"
            "[white]Step-by-Step Guided Setup for Ubuntu 24.04 / 26.04 LTS[/white]",
            border_style="cyan",
        )
    )

    header(1, 8, "System Prerequisites, Service User & Privilege Separation")
    if not args.reconfigure:
        install_os_packages()
    ensure_system_user_and_dirs()
    deploy_system_integration()
    console.print("[green]✓[/green] Base packages, service user, helper daemon, credentials and hardened units installed.")
    # Secrets written by this wizard are encrypted with the vault key, like the service does.
    os.environ.setdefault("KIOSK_MAV_SECRETS_KEY_FILE", "/etc/kiosk-mav/credentials/secrets_key")
    os.environ.setdefault("KIOSK_MAV_MANIFEST_KEY_FILE", "/etc/kiosk-mav/credentials/manifest_signing_key")

    # Initialize config & DB in /etc/kiosk-mav
    os.environ["KIOSK_MAV_CONFIG"] = "/etc/kiosk-mav/config.yaml"
    os.environ["KIOSK_MAV_SECRETS"] = "/etc/kiosk-mav/secrets.json"
    cm = get_config_manager(Path("/etc/kiosk-mav/config.yaml"))
    cm.load()
    init_db(cm.config.paths.database_url)
    db = get_session_factory()()

    try:
        step_usb_hardening()
        step_antivirus_setup(db)
        step_paths_and_policy()
        step_authentication(db)
        step_destinations(db)
        step_services_tls_siem()
        finish_classic_setup()
    finally:
        db.close()

    header(8, 8, "Automated 7-Point Post-Install Acceptance Self-Test")
    time.sleep(2)
    from wizard.selftest import run_all_selftests

    run_all_selftests()

    ip = get_primary_ip()
    console.print(
        Panel(
            f"[bold green]Kiosk-MAV Installation Complete![/bold green]\n\n"
            f"  Web UI & Admin Panel : [bold cyan]https://{ip}[/bold cyan]\n"
            f"  Management CLI       : [bold]sudo kiosk-mav-ctl status | selftest | reconfigure | logs[/bold]\n"
            f"  Config File          : /etc/kiosk-mav/config.yaml\n"
            f"  Add/Remove AV Engines: Admin Panel -> AV Engines (No-Code + Live EICAR Test)\n",
            border_style="green",
        )
    )


if __name__ == "__main__":
    main()
