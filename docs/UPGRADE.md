# Clean reinstall (remove everything, install again)

```bash
cd Kiosk-MAV && git pull                  # or unpack the release tarball
sudo ./uninstall.sh                       # type WIPE; a final backup goes to /root
sudo reboot
cd Kiosk-MAV && sudo ./install.sh         # base install (no questions), then the browser setup console
```

A new installation creates a **new manifest signing key**; pin it again on the archive side
(`sudo kiosk-mav-ctl signing-key`). Keep `/root/kiosk-mav-final-backup-*.tar.gz` until you are sure.

# Upgrading to 2.5.0 (install roles, central console)

`sudo ./upgrade.sh` as below. An upgraded installation stays a **kiosk** (no `deployment` section means kiosk) and the
database gets migration `0005_v25` (new tables only). Nothing changes for an upgraded kiosk until you connect it to a
central console under **Settings › Central console**. To build a console, install a fresh machine with
`sudo ./install.sh --role central` (see docs/CENTRAL.md); open TCP 8443 from the kiosks to it.

# Upgrading to 2.4.0 (first-run setup console)

Nothing to do: `sudo ./upgrade.sh` as below. An upgraded installation never enters setup mode (its config.yaml has
no `setup` section, which means "completed", and it already has an administrator). New in this version for existing
kiosks: the two-step sign-in sheet shows a QR code, and **Sign-in methods › General** has **Two-step sign-in required
for administrators** (before, `auth.require_totp_for_admins` could only be set in config.yaml). Only fresh installs
use the new flow: `sudo ./install.sh` asks nothing and prints the address and a one-time setup code.

# Upgrading 2.2.x → 2.3.0

```bash
tar -xzf kiosk-mav-2.3.0.tar.gz && cd kiosk-mav-2.3.0
sudo ./upgrade.sh --check && sudo ./upgrade.sh
```

- **No database migration.** New config section `system_console` and `auth.local_admin_breakglass` (default on)
  get their defaults on load.
- **New system files** (installed by the upgrade, removed again by a rollback): `/usr/local/sbin/kiosk-mav-netctl`,
  `kiosk-mav-net-guard.service` (enabled; only runs when an unconfirmed network change exists),
  `/var/lib/kiosk-mav-netctl` (root, 0700). `kiosk-mav-helperd` gains the `net.*`, `sys.*` and `console.open`
  operations and is restarted by the upgrade.
- **Nothing to download**: ping/tracepath/iproute2/systemd are part of Ubuntu; xterm.js is in the package.
  `traceroute` is used when installed, `tracepath` otherwise.
- The admin terminal stays **off**; turn it on only if you need it: `sudo kiosk-mav-ctl admin-shell on`.
- Make sure every kiosk has at least one **local admin account** (`sudo kiosk-mav-ctl create-admin NAME`): it is
  the way in when the network is down.

# Upgrading 2.x → 2.2.0

```bash
tar -xzf kiosk-mav-2.2.0.tar.gz && cd kiosk-mav-2.2.0
sha256sum -c ../kiosk-mav-2.2.0.tar.gz.sha256
sudo ./upgrade.sh --check
sudo ./upgrade.sh
```

Same steps, backup and health gate as below. What 2.2 adds on the way:
- **Migration `0004_v22`**: role `active_content_action` and `archive_action`, antivirus engine `update_json`,
  tables `custom_formats`, `org_drives`, `secure_storage_assignments` and `support_requests`. Rollback
  downgrades it.
- **Optional packages** (installed one by one, a missing one only disables its feature): bubblewrap,
  cryptsetup-bin, dislocker, apfs-fuse, exfat-fuse, ntfs-3g, libarchive-tools, 7zip, 7zip-rar, wayvnc, x11vnc,
  nftables, openssl.
  `KIOSK_MAV_NO_APT=1` skips them.
- **Config**: new sections `branding` and `remote_support` get their defaults; a config that
  still has the 2.1 default ignore list gets the new one. Nothing else changes.
- **Off by default, root only**: remote sessions (`kiosk-mav-ctl remote-support on`) and Thunderbolt/USB4
  NVMe (`kiosk-mav-ctl external-nvme on`).
- After the upgrade: check Overview › "Drives this kiosk can read" for formats that still need a package, and
  open each engine's **Update source** once if the kiosk has no internet.

# Upgrading v1.x → v2.0.0

```bash
tar -xzf kiosk-mav-2.0.0.tar.gz && cd kiosk-mav-2.0.0
sha256sum -c ../kiosk-mav-2.0.0.tar.gz.sha256   # verify the download first
sudo ./upgrade.sh --check     # pre-flight only: version, Python 3.11+, disk, active transfers
sudo ./upgrade.sh             # backup -> stop -> deploy -> migrate -> start -> health gate
```

What happens:
1. **Pre-flight**: refuses while transfers are running (use `--force` only if you accept aborting them).
2. **Backup** to `/var/backups/kiosk-mav/<timestamp>`: online SQLite backup, `/etc/kiosk-mav`, units, helpers.
3. **Deploy** into `/opt/kiosk-mav/releases/2.0.0`; the old v1 tree is kept as `/opt/kiosk-mav.v1-<ts>`.
4. **System integration**: service user, credentials, secrets encryption, DB migration, nginx, USBGuard, sudoers removal.
5. **Health gate**: the new version must report ready; otherwise everything is restored automatically.

Rollback (any time later): `sudo kiosk-mav-ctl rollback` (or `sudo ./upgrade.sh --rollback [backup-dir]`) –
downgrades the DB to the v1 schema, restores files and units, removes what only v2 created.

After the upgrade:
- `sudo kiosk-mav-ctl host-check` – kernel CVE / USB authorization status.
- `sudo kiosk-mav-ctl signing-key` – pin the manifest key on the archive side for `kiosk-mav-verify`.
- `sudo kiosk-mav-ctl enable-monitor` – full-screen kiosk on the local monitor.
