# Installing Kiosk-MAV (2.17.1)

One package, three install roles. The command line does the base system and asks a single question (the role);
everything else is done step by step in the browser **first-run setup**.

> Before you start, read [STATUS.md](STATUS.md): it says what has run on real hardware and what has not.

## 1. What you need

| | |
| :--- | :--- |
| Operating system | Ubuntu Server/Desktop **24.04 or 26.04 LTS**. A fresh machine. Since 2.6 the installer refuses 22.04 (its Python and packages are too old); `--allow-unsupported-os` installs anyway, for tests only. Other distributions get a warning and are not tested. |
| Python | 3.11 or newer (24.04 has 3.12). |
| Memory (kiosk) | 4 GB works with ClamAV and one more local engine; 8 GB for three or more local engines. The engines page shows the memory budget ([ENGINE-PACKS.md](ENGINE-PACKS.md#memory-4-gb-and-8-gb-kiosks)). |
| Network | A fixed IP address, set while installing Ubuntu. The admin's computer must reach TCP 443. |
| Package sources | None with the **offline** file `kiosk-mav-<version>-offline-ubuntu<24.04\|26.04>.tar.gz` (2.17): it carries the Ubuntu packages, the Python packages and the kiosk browser. The plain file needs an apt mirror and PyPI. |
| Disk (kiosk) | A fast scratch disk (NVMe recommended) for `/var/lib/kiosk-mav/scratch`; files are copied there one by one, so it does not need the size of the whole source drive. ClamAV keeps two copies of its database since 2.6 (about 700 MB). |
| Kiosk screen (optional) | A monitor (touch works) on the kiosk itself. |

## 2. Choose the role

| Role | Choose it for | Installs |
| :--- | :--- | :--- |
| `kiosk` (default) | the USB import kiosk: a person brings a drive, files are checked by several antivirus engines and delivered | everything: media tools (ffmpeg, exiftool), ClamAV, YARA, USBGuard, SMB/NFS/SFTP clients, nginx |
| `central` | the **central management console** for many kiosks and MAV servers (see [CENTRAL.md](CENTRAL.md)) | only nginx, openssl, curl, sqlite3, acl; no antivirus, no USB lock-down; opens TCP 8443 for devices and makes the console certificate authority |
| `mav` | the **web file check server**: people upload a file in the browser and see every engine's verdict | as the kiosk, without USBGuard and the SMB/NFS/rsync clients |

The role is stored in `/etc/kiosk-mav/config.yaml` (`deployment.role`). It is never changed from the web;
`sudo kiosk-mav-ctl role` prints it. To change the role, reinstall the machine.

## 3. Run the installer

```bash
tar -xzf kiosk-mav-2.17.1.tar.gz && cd kiosk-mav-2.17.1
sha256sum -c ../kiosk-mav-2.17.1.tar.gz.sha256      # check the download first
sudo ./install.sh                                  # asks: 1 kiosk / 2 central console / 3 web MAV
```

| Option | Effect |
| :--- | :--- |
| `--agent-port PORT` | central console only (2.8.3): the TCP port devices connect to (1024-65535, default 8443; not 8440). Change it later with `sudo kiosk-mav-ctl central-port PORT`. |
| `--role kiosk\|central\|mav` | answers the role question (for scripts). Without a terminal and without `--role` the install is a **kiosk**. |
| `--kiosk-screen` | locks the local monitor to the full-screen kiosk (kiosk role only) |
| `--touch` | with `--kiosk-screen`: touch mode with the on-screen Persian/English keyboard |
| `--rotate left\|right\|inverted` | with `--kiosk-screen`: rotate the screen |
| `--no-usbguard` | do not switch USBGuard on (needed when you install remotely over a USB network adapter) |
| `--classic` | the old all-in-the-terminal wizard instead of the browser setup (kiosk role only) |
| `--upgrade …` | the same as `./upgrade.sh` (see [UPGRADE.md](UPGRADE.md)) |

If `/opt/kiosk-mav` already holds an installation, `install.sh` stops and points to `upgrade.sh`.

What the installer does: bootstrap packages and Python; copies the release to `/opt/kiosk-mav/releases/<version>`
and points `/opt/kiosk-mav/current` at it; builds the virtual environment from the hash-locked
`requirements.lock`; installs the role's Ubuntu packages, the service account `kiosk-mav`, the root helper daemon,
the hardened systemd units, nginx, (kiosk) the USB lock-down and ClamAV preparation, (central) the certificate
authority; opens first-run setup and starts the services.

At the end a green box shows:

- the address, `https://<IP>/` (the certificate is self-signed; accept the warning once, or install your own later
  under *System & network › Name, clock, HTTPS*), and
- a 16-character **one-time setup code** (valid 72 hours, one use, 10 wrong tries).

Lost the code or it expired? `sudo kiosk-mav-ctl setup-code` prints a new one (only while setup is open and no
administrator exists). `sudo kiosk-mav-ctl setup-status` says `open` or `completed`.

### Kaspersky (KESL)

Installing the KESL `.deb` and activating its licence needs root and stays on the command line: copy the files into
`packages/` and run `sudo kiosk-mav-ctl reconfigure`. Then add KESL as an engine in the setup step **Antivirus
engines** (or later in the admin panel).

## 4. First-run setup in the browser

Open the address on a computer in the same network, or on the kiosk's own screen. Each step shows what it needs
and whether it is done; steps 4 onwards embed the normal admin pages, so every value can be changed later in the
same place. The **?** button on each step opens its guide section.

| Step | kiosk | central | mav | Required |
| :--- | :---: | :---: | :---: | :--- |
| Welcome: language and setup code | ✓ | ✓ | ✓ | yes |
| First administrator: user name, strong password (rules shown live), management network | ✓ | ✓ | ✓ | yes |
| Two-step sign-in: scan the **QR code** with an authenticator app (other steps stay locked until done) | ✓ | ✓ | ✓ | yes |
| Management network: which computers may open the admin panel (the kiosk's own screen always may) | ✓ | ✓ | ✓ | |
| Name and look: name, default language, touch mode, logo and colour | ✓ | ✓ | ✓ | |
| Console address: the name or fixed IP devices use to reach the console | | ✓ | | yes |
| Antivirus engines: add and test (health + EICAR); enough healthy engines for the policy | ✓ | | ✓ | yes |
| Scan policy (the defaults are safe) | ✓ | | ✓ | |
| Roles and formats: which formats each role may transfer, size, destinations | ✓ | | | |
| Destinations: SMBv3, SFTP, NFS or local, with a write test; at least one | ✓ | | | yes |
| Users and company sign-in: LDAP/Active Directory, SSO (OIDC) or local accounts | ✓ | ✓ | ✓ | |
| Final check and **Finish** | ✓ | ✓ | ✓ | yes |

**Finish** needs the administrator's two-step sign-in, enough healthy engines and (kiosk) one enabled destination.
It turns on *Two-step sign-in required for administrators* and closes setup for good: every `/api/setup` call answers
404 afterwards. While setup is open only administrators can sign in. Details: [SECURITY.md](SECURITY.md#first-run-setup-console-24).

No internet on the kiosk? ClamAV cannot download its database from its CDN in Iran (HTTP 403). Use a company mirror
or upload the official `.cvd` files in the engine's **Update source…** dialog: see [AV-UPDATES.md](AV-UPDATES.md).

## 5. After setup

```bash
sudo kiosk-mav-ctl status          # services, version, role, health
sudo kiosk-mav-ctl selftest        # acceptance tests (EICAR, spoofed file, storage, USB, kiosk screen)
sudo kiosk-mav-ctl host-check      # kernel exposure to plug-time USB bugs (USB2Shell)
sudo kiosk-mav-ctl signing-key     # pin this public key on the archive side (kiosk-mav-verify)
sudo kiosk-mav-ctl create-admin NAME   # a second local administrator: the way in when the network is down
sudo kiosk-mav-ctl backup-config kiosk.kmavbak   # an encrypted copy to take away (daily backups on the device run by themselves)
```

- Kiosk screen later: `sudo kiosk-mav-ctl enable-monitor [--touch] [--rotate …]`; back to the text console:
  `sudo kiosk-mav-ctl disable-monitor`. Company sign-in (SSO) at that screen needs `--sso-site`, see
  [CONFIG.md](CONFIG.md#auth--sign-in-methods).
- Phones and cameras by cable (off by default): `sudo kiosk-mav-ctl phones on`.
- USB: by default any pure mass-storage device may connect. To allow only enrolled drives:
  `sudo kiosk-mav-ctl usb-list-present` then `sudo kiosk-mav-ctl usb-approved-media /etc/kiosk-mav/approved-media.list`.
- Host hardening checklist (BIOS password, boot order, Secure Boot, GRUB password): [SECURITY.md](SECURITY.md#host-checklist).
- Connect the device to a central console (optional): [CENTRAL.md](CENTRAL.md#enrolment-and-trust).

## 6. Firewall

| From → to | Port | Why |
| :--- | :--- | :--- |
| Admin computers → kiosk / console / MAV | TCP 443 (80 redirects) | web UI and admin panel |
| Users → MAV server | TCP 443 | upload files to check |
| Kiosk → SMB server / NAS | TCP 445 | SMBv3 destination (encrypted) |
| Kiosk → SFTP server | TCP 22 | SFTP destination |
| Kiosk → NFS server | TCP 2049 | NFSv4 destination |
| Kiosk / MAV → Kaspersky Security Center | TCP 13000 / 14000 | KESL updates from KSC |
| Kiosk / MAV → company ClamAV mirror | TCP 80 / 443 | ClamAV signatures (`database.clamav.net` refuses Iran) |
| Kiosk / MAV / console → LDAP / Active Directory | TCP 636 (LDAPS) or 389 (StartTLS) | company sign-in |
| Kiosk / MAV / console → SSO provider | TCP 443 | OIDC sign-in |
| Kiosk / MAV / console → SIEM | TCP 6514 (TLS, default) or 514 TCP/UDP | audit events and alerts (syslog) |
| Kiosk / MAV → central console | TCP 8443 by default, or the console's own device port (`--agent-port`, 2.8.3) (mutual TLS) | check-in, profiles, antivirus packages; nothing goes from the console to devices |
| Kiosk / MAV / console → time server | UDP 123 | correct clock (NTP) |
| Console → mail server, SMS or webhook address | TCP 587 / 465 / 443 | messages about alerts (2.17, optional) |
| Admin computer → kiosk (optional) | TCP 5900 | remote support in "VNC program" mode only; browser mode uses 443 |

Put kiosks in their own VLAN without direct internet access and open only what you use.

## 7. Moving to another computer

Install the same or a newer version on the new computer, finish the first administrator, then restore the backup:
*System & network › Backups › Restore from a file*, or `sudo kiosk-mav-ctl restore-config FILE.kmavbak`. Users, roles,
destinations, keys, the console connection and the HTTPS certificate come back; quarantined files and virus databases
do not. Switch the old computer off first: two devices with the same keys confuse the console.

## 8. Remove everything (clean reinstall)

```bash
sudo ./uninstall.sh            # type WIPE; a final backup goes to /root first; files delivered to a folder on this
                               # computer inside /var/lib/kiosk-mav are moved to /srv
sudo ./uninstall.sh --yes --no-backup --purge-backups   # unattended, nothing kept
```

Ubuntu packages and files already delivered to destinations are not removed. A new install makes a **new manifest
signing key**; pin it again on the archive side. See [UPGRADE.md](UPGRADE.md#clean-reinstall-remove-everything-install-again).
