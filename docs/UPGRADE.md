# Upgrading Kiosk-MAV

Every upgrade uses the same command from an extracted release; it backs up, migrates, runs a health gate and rolls
back automatically on failure:

```bash
tar -xzf kiosk-mav-<version>.tar.gz && cd kiosk-mav-<version>
sha256sum -c ../kiosk-mav-<version>.tar.gz.sha256
sudo ./upgrade.sh --check      # pre-flight only (version, Python 3.11+, disk, running transfers)
sudo ./upgrade.sh              # options: --yes, --force (abort running transfers), --skip-usbguard
```

Or in one step: `sudo kiosk-mav-ctl upgrade kiosk-mav-<version>.tar.gz` (since 2.17 it checks every file and the
signature inside the release; before that only the `.sha256` next to it).
Going back: `sudo kiosk-mav-ctl rollback [backup-dir]`. An upgrade keeps the install role and never opens first-run
setup. Read the sections below for every version between yours and the new one.

**Without internet**: use `kiosk-mav-<version>-offline-ubuntu<24.04|26.04>.tar.gz`; the commands are the same. It carries
the Ubuntu packages, the Python packages and the kiosk's browser. The plain file needs an apt mirror and PyPI.

**Many devices**: from 2.17 on, the central console upgrades them (*Devices › Upgrade devices*, [CENTRAL.md](CENTRAL.md#upgrading-the-devices-217)).

# Upgrading to 2.17.1

- Nothing to do: no migration and no setting changes. Take this version for a device without internet, because 2.17.0 was
  published without the offline packages. Coming from 2.16 or older, read the section below.

# Upgrading to 2.17.0

Install it by hand once on every device (the console can do it from the next version on). **Upgrade the console first**,
then the devices.

- Database migration `0014_v217` (runs by itself, with a downgrade).
- **Signed releases.** Releases carry `RELEASE.sums` and `RELEASE.sig`. A device takes over the release key when it
  installs its first signed release; from then on `upgrade` refuses an unsigned or changed one
  (`--allow-unsigned` for a release you built yourself). See `system/release-keys/README.md`.
- **ClamAV** now answers "not checked" instead of "clean" for a file it gave up on (larger than 2 GB, or too slow).
  Such a file is refused unless another engine checks it, so a kiosk with ClamAV alone no longer passes files over 2 GB.
- **Optional engines** with an old database no longer count as a "clean" vote. If *Fewest “clean” verdicts per file* is
  higher than the number of engines that are up to date, files are refused: update them or lower the number.
- **Sandbox**: videos and 7z/rar archives are opened only inside bubblewrap. A device where it does not work keeps
  its earlier behaviour with a warning on Overview; `policy.require_sandbox: true` closes it.
- **LDAP administrators** get two-step sign-in too: with *Two-step sign-in required for administrators* on, they
  register their phone at the next sign-in. Local and LDAP accounts with the same name are two people now; org storage
  assignments go to the local account of that name, otherwise to the way that person last signed in.
- **Destination folders** use the kiosk's local date, not UTC, and can carry the Persian calendar (`{jdate}`).
- **Backups** run every day at 02:30 on the device's own disk (7 kept). Set a destination for a copy under *System &
  network › Backups*.
- **USB**: a kiosk that allowed only registered drives stays in that mode (upgrades before 2.17 opened it to any drive).
- **Removed**: the signed policy bundles of 2.0 (`fleet.enabled`, `fleet.policy_url`) and `kiosk-mav-policy`. The
  settings stay as they are; use the central console. The old Podman renderer of 2.6 is gone too (never used).
- Going back to 2.16 with `rollback` restores the database backup, so what was recorded since is lost, as always.

# Upgrading to 2.16.0

- Nothing to do: no database migration and no setting changes. *File protection › File test* now takes several
  files at once (up to 100, 500 MB together), tested as one transfer. A page left open from 2.15 still works (one
  file per test); reload it to drop several.

# Upgrading to 2.15.0

- Database migration `0013_v215` (runs by itself): table `software_requests`, column
  `role_profiles.software_approvals`, column `approved_software.roles_json`.
- "Software and programs: Only approved files" is now **With an administrator's approval** ("hold and release"): a
  clean software file waits on the kiosk, encrypted, and is delivered by itself after approval; the user no longer
  transfers it again. Nothing gets weaker silently: a role that already had software on keeps **two different
  administrators**; set it to one in the role editor if that is enough. New roles default to one.
- Files approved before stay approved for every role with software on. Old open requests (a user brought a file,
  nobody approved it yet) are closed, because no copy of those files was kept: the user brings the file once more
  and it waits on the kiosk from then on.
- Held files are stored in `<quarantine_dir>/_software/` (deleted after approval, rejection or 7 days).
- Menu: *File protection › Approved software* is now **Software approval**.

# Upgrading to 2.12.6

- `/etc/sysctl.d/80-kiosk-mav-hardening.conf` is replaced by `/etc/sysctl.d/99-zz-kiosk-mav-hardening.conf` (same
  values, read last so Ubuntu's `99-protect-links.conf` no longer resets `fs.protected_fifos` at boot), and Ubuntu's
  crash reporter `apport` is disabled (it set `fs.suid_dumpable=2` at every boot). Rollback puts the old file back;
  apport stays off until `sudo systemctl enable --now apport`.
- For up to two minutes after an engine container starts, scans can end "still starting" (files won't transfer;
  nothing is quarantined) until the engine passes a clean test file.

# Upgrading to 2.11.0

- **Nothing changes by itself.** Every destination that exists at upgrade time (and the org-drive setting, if secure
  org storage was in use) keeps writing the two receipt files (`_SCAN_MANIFEST.json` and `_SCAN_MANIFEST.json.sig`)
  next to the transferred files, exactly as before. Migration `0012_v211` sets `write_manifest: true` on them and adds
  `transfer_sessions.manifest_sig_json`.
- Destinations you **add** from now on write only the files. To stop the two files on an existing destination, open
  **Destinations › Manage › Edit** and turn off **Also save the signed receipt next to the files**; for org drives,
  the switch is under **Secure org storage › Signed receipt**. Leave it on where the archive checks folders with
  `kiosk-mav-verify` or an audit expects the files there.
- The receipt is always stored on the kiosk: **Reports › Transfers › a transfer › Download signed receipt** (zip).
  On the archive side: `kiosk-mav-verify <folder> --pubkey kiosk.pem --receipt receipt.zip`. Update the copy of
  `kiosk-mav-verify` on archive servers to use `--receipt`.
- Rolling back to 2.10.x: those versions write the receipt to every destination again.

# Upgrading to 2.9.2

- ESET for Linux gets update sources (vendor, mirror, ESET PROTECT, offline package, central). Nothing changes for ESET
  until you choose a source: until then the kiosk leaves ESET's own update server setting alone, as before.
- The nginx site (`kiosk-mav.conf`) gets a second server on **127.0.0.1:8447** (loopback only) that serves ESET update
  files from a package. Port 8447 can no longer be the central console's agent port. The files live in
  `/var/lib/kiosk-mav-eset`; `uninstall.sh` gives ESET its own update server setting back and removes it.
- Rolling back to a version older than 2.9.2: first choose **Vendor servers** (or ESET PROTECT) as ESET's update source,
  so ESET does not keep pointing at 127.0.0.1:8447, which the older nginx site does not serve.

# Upgrading to 2.9.1

- Central console only: **Monitoring › Dashboard** is new (period, group, status history, availability without
  planned shutdowns). No migration and no setting. `GET /api/central/monitoring` answers in a new shape
  (`range`, `group`, `summary`, `rows[].slices`, `chart`); a script that read the 2.8.8 fields must be adapted.
- Availability now leaves out time a device was shut down on purpose, so kiosks switched off at night show higher
  (truer) figures than in 2.8.8 / 2.9.0.

# Upgrading to 2.9.0

- Central console: **Antivirus updates › Build a package** builds a signed `.kmavpack` in the panel. The upgrade
  installs the new nginx site, which lets `/api/central/updates/build` take uploads up to 3 GB; no migration.
- Packages kept for download live in `<data_dir>/central/packs/builds/` (the last five) and count towards the
  console's disk; the console's low-disk alert covers it.
# Upgrading to 2.8.9

- Central console: migration `0011_v289` adds the tables `central_support` and `central_commands`. It runs by itself
  when the service starts. Nothing changes in nginx: the long poll uses the existing agent port and its timeout.
- Upgrade the console first. A 2.8.9 device with an older console finds no command channel and asks again only every
  10 minutes; a device older than 2.8.9 gets no commands (the console says "The device did not answer") and its
  support alert has no details.
- Each connected device now keeps one HTTPS request open to the console's agent port; the console runs one service
  process, so plan for one open connection per device (nginx and the service handle thousands).
- Remote sessions started from the console still need root on each device to allow them
  (`sudo kiosk-mav-ctl remote-support on`); nothing turns that on for you.
# Upgrading to 2.8.8

- Central console: migration `0010_v288` adds the tables `central_events` and `central_transfers` and the column
  `central_devices.power_json`. It runs by itself when the service starts.
- New console settings: **Transfer reports from kiosks** (`central.transfer_reports`: `full` by default, `anonymous`,
  `off`) and **Keep events and transfer reports** (`central.report_days`, 180). Check the first one against your
  privacy rules before upgrading the kiosks: from 2.8.8 a kiosk reports its finished transfers of the last 7 days at its
  first check-in, with user names unless the console says `anonymous` or `off`.
- Upgrade the console first. Kiosks older than 2.8.8 keep working and simply send no events or reports; a 2.8.8 kiosk
  with an older console keeps its events waiting (at most 100) and sends no reports.
- The agent now wakes every minute (to record that the device is alive); it still checks in every few minutes.

# Upgrading to 2.8.7

- Central console: database migration `0009_v287` adds `central_devices.overrides_json` (empty for every device, so
  every device keeps following its group exactly as before). It runs by itself when the service starts.
- Devices need no upgrade for this: the signed state carries the group settings with the device's own settings
  already applied.
- The device sheet is now a page: links and bookmarks to **Devices** are unchanged.

# Upgrading to 2.8.6

- Central console: database migration `0008_v286` adds five columns to `central_connect_codes` (`closed_by`,
  `closed_at`, `late_tries`, `last_try_at`, `last_try_ip`). Existing codes keep their status; it runs by itself
  when the service starts. Kiosks: the migration only adds the empty columns.
- `GET /api/central/connect-codes` without `scope` returns the same list as before, with extra fields.

# Upgrading to 2.8.5

- Kiosk only, panel change only: no database migration and no configuration change. Engines keep all their
  values; the engine sheet now has the **Base settings** and engine tabs ([ENGINE-SETTINGS.md](ENGINE-SETTINGS.md)).
- API clients: `GET /api/scanners/presets` fields gain `label_fa`, `advanced` and `show_if`; nothing was removed.

# Upgrading to 2.8.4

- Central console only. The upgrade re-renders nginx, so uploads of large OSV files (Ubuntu `all.zip` is ~1 GB) no
  longer fail with **HTTP 413**. Without upgrading, `sudo kiosk-mav-ctl vuln-import FILE` loads a file copied onto
  the server.
- `central.vuln_online_refresh` becomes `central.vuln_update_mode` (`true` → `auto`, `false` → `off`). The
  configuration is migrated when it is read and saved in the new form at the next change; nothing to do by hand.
  Scripts that send `vuln_online_refresh` to `PUT /api/central/security/settings` keep working.
- `POST /api/central/security/refresh` now starts a background download and answers 202 with the job; poll
  `GET /api/central/security/refresh`. No database migration.

# Upgrading to 2.8.3

- Central console only: the device port (8443 by default) can now be changed, with `sudo ./install.sh --role central
  --agent-port N` at install time or `sudo kiosk-mav-ctl central-port N` later ([CENTRAL.md](CENTRAL.md), "Changing the
  device port"). Nothing changes on its own: an upgraded console keeps listening on 8443, kiosks and MAV servers need
  nothing.
- The upgrade re-renders the console's nginx file from the saved `central.agent_port`; no database migration, no new
  setting in the web panel (Settings › Console shows the port and the command).
- Changing the port later means devices must be connected again with a new connect code, see CENTRAL.md.

# Upgrading to 2.8.2

- Makes the **ESET** engine work with current ESET for Linux (ESET Server Security `efs` and ESET Endpoint
  Antivirus `eea`). An existing ESET engine that points at `/opt/eset/*/bin/odscan` is moved to the matching `cls`
  scanner automatically; no database migration is needed. Before 2.8.2 every scan with that engine failed with
  `Unknown option` while **Test** still showed it healthy.
- The ESET engine sheet now has 17 settings (archives, packers, e-mail files, heuristics, potentially unwanted /
  unsafe / suspicious applications, what to do with files ESET could not scan). Open **Antivirus engines â†’ ESET â†’
  Settings** once and save to see them.
- New root-helper operations `eset.info`, `eset.exclusions` and `eset.update` (program `eset-wrapper`). The upgrade
  installs them; nothing is downloaded.
- **Important:** ESET's real-time protection deletes infected files the moment they are written, before Kiosk-MAV can
  quarantine and report them. After the upgrade, open **Antivirus engines** and tap **Exclude the kiosk work area
  from ESET real-time protection** (or **Check health**: the line turns yellow while the exclusion is missing). It adds
  only the kiosk's own folders (scratch, staging, mounts) to ESET's performance exclusions, keeps every exclusion an
  admin made and backs up the original ESET configuration to `/var/backups/kiosk-mav/`. Kiosk-MAV's own `cls` scan
  ignores those exclusions, so the files are still scanned by ESET. If ESET PROTECT manages the kiosk, add the same
  exclusion in the console policy instead.
- `uninstall.sh` removes the kiosk's exclusions again. Reload an open admin page once after the upgrade.

# Upgrading to 2.8.1

- Fixes **Update database** for ClamAV from the vendor servers or a company mirror, which failed in 2.6.0 to 2.8.0
  with `Can't open/parse the config file /run/kiosk-mav-freshclam….conf` (exit code 2) because AppArmor does not let
  freshclam read `/run` ([AV-UPDATES.md](AV-UPDATES.md), "The temporary freshclam config").
- Only the root helper `kiosk-mav-av-update`, the panel and the guide change. No database migration, no new setting,
  no AppArmor change; nothing is downloaded. Reload an open admin page once after the upgrade.
- After the upgrade, tap **Update database** once on the ClamAV engine to confirm it says "Database updated" (or
  "already up to date").

# Upgrading to 2.8.0

- No database migration, no new setting, no new system package; nothing is downloaded.
- The new live review and live scan need the new page: a browser that stayed open during the upgrade should be
  reloaded once (sign in again). A review that was running is lost; press **Check files** again.
- Scripts that call the API keep working: `POST /api/usb/devices/{id}/preflight` and `POST /api/transfers/start`
  with `selected_paths` behave as before. New: `POST /api/usb/devices/{id}/review`, `GET /api/usb/reviews/{id}`,
  and `review_id` / `excluded` on the start ([ARCHITECTURE.md](ARCHITECTURE.md), "Live progress").

# Upgrading to 2.7.0

- Database migration `0007_v27`: a new column `role_profiles.software_action` (every existing role gets `block`) and
  a new table `approved_software`. It runs with the upgrade; rollback downgrades it.
- **Every role keeps exactly the formats it had.** The 62 new formats (CAD, GIS, science, DICOM, e-mail, certificates,
  IT, databases, design, templates) start unticked; tick them per role or use a role template.
- A custom format whose extension is now built in (for example a `dwg` you defined yourself) is marked
  "Now built in": the built-in check applies and roles keep their tick. Delete the custom definition only if you then
  tick the format again in the roles (deleting it unticks it).
- Software (programs, installers, scripts, disk images, firmware) stays impossible until you turn on "Software: only
  approved files" for a role; see the guide section *Approved software*. Make sure at least two administrator
  accounts exist before you rely on it. (Since 2.15 the option is called "With an administrator's approval"; see the
  2.15.0 notes below.)
- Nothing is downloaded; no new system packages.

# Upgrading to 2.6.0

No reinstall and no database migration. During the upgrade `install-system.sh` runs
`kiosk-mav-av-update clamav --init-slots`: the existing ClamAV database is moved into `/var/lib/clamav/slot-a`,
`/var/lib/clamav/current` points at it, `clamd.conf` and `freshclam.conf` get `DatabaseDirectory /var/lib/clamav/current`
(and `ConcurrentDatabaseReload no` below 6 GB of RAM), and clamd restarts once. Nothing is downloaded. From then on
every ClamAV update switches atomically and rolls back by itself if the new database fails its live test
([AV-UPDATES.md](AV-UPDATES.md#atomic-switch-and-rollback-26)). Keep about 700 MB free for the second copy.

All existing engines keep working unchanged; the engines page now shows where each runs, its source, version and
digest. Engine Packs are new and optional ([ENGINE-PACKS.md](ENGINE-PACKS.md)).

**Ubuntu**: 24.04 and 26.04 are the supported systems. On 22.04 the upgrade prints a warning and goes ahead (2.6.0
runs there); 2.6.1 (engine containers with Podman) will need 24.04 or newer, so plan the move.

**Rollback**: `sudo kiosk-mav-ctl rollback` to a version before 2.6 first moves the active ClamAV database back to
`/var/lib/clamav` and restores the old `DatabaseDirectory` (`--undo-slots`), then restores the old version.

# Upgrading to 2.5.3

- Database migration `0006_v253` (two new tables on the console; nothing changes on a kiosk's data). It runs with the
  upgrade; rollback downgrades it.
- The kernel check now reads the right changelog: many Ubuntu kiosks that showed "Kernel … is not patched" show no
  banner (patched) or a blue "cannot be checked" banner after the upgrade.
- `80-kiosk-mav-hardening.conf` gains `kernel.sysrq = 0` (applied by the upgrade): the magic SysRq keys no longer work on
  the kiosk keyboard.
- New console settings (`central.vuln_*`) have defaults; the vulnerability check stays idle until a database file is
  uploaded (**Device security › Vulnerability database**). Upgrade the console first, then the devices: a device on
  2.5.3 sends hardening results and its inventory; older devices show "Not reporting".
- The agent port gets a 4 MB location for `/api/agent/v1/inventory`; the upgrade reinstalls the nginx file on a console.

# Upgrading to 2.5.2

Nothing to do. No migration, no new settings. On a **web MAV server** standard users can now sign in from their own
computers (before, only administrators could, unless `auth.allow_remote_operator_login` was set by hand). Kiosks are
unchanged. The documentation in `docs/` was completed.

# Upgrading to 2.5.1

Nothing to do. No migration, no new settings. The admin menu is regrouped (see [ADMIN-GUIDE.md](ADMIN-GUIDE.md));
page addresses are unchanged. Tell administrators that **Secure org storage** moved from *Users* to its own page
under *Transfer*, the System & network tab *Settings* is now *Safety rules*, and language and look moved into the
menu under their name.

# Clean reinstall (remove everything, install again)

```bash
cd Kiosk-MAV && git pull                  # or unpack the release tarball
sudo ./uninstall.sh                       # type WIPE; a final backup goes to /root
sudo reboot
cd Kiosk-MAV && sudo ./install.sh         # base install (asks only the role), then the browser setup console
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
use the new flow: `sudo ./install.sh` asks nothing (since 2.5 only the role) and prints the address and a one-time setup code.

# Upgrading to 2.3.1 – 2.3.3

No migration. 2.3.1 moves the administrators' guide behind sign-in (`GET /api/guide/admin.js`); 2.3.2 fixes the DHCP
form and the admin layout; 2.3.3 replaces the nginx site (AV update uploads up to 3 GB) and the ClamAV update
helper (CDN refusal detection, official `.cvd` upload). After 2.3.3, a kiosk in Iran should switch ClamAV to a
company mirror or offline files ([AV-UPDATES.md](AV-UPDATES.md)).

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
