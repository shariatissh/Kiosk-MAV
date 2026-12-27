# Security notes

## USB2Shell (CVE-2026-98232)
The SCSI CDL probe bug (Linux ≥ 6.5) is reachable at plug time, before Kiosk-MAV runs. Mitigations:
1. Install the vendor kernel that fixes it and reboot. `sudo kiosk-mav-ctl host-check` shows the state
   (`patched` / `vulnerable` / `unknown` / `not_affected` – the check searches every distribution kernel changelog of
   the running release: on Ubuntu `linux-modules-<release>`, because `linux-image-<release>` is built from
   `linux-signed` and its changelog only says "Main version"; up to 2.5.2 that stub was read instead and every Ubuntu
   kernel was reported unpatched). `unknown` (no changelog readable) is shown as "cannot be checked", not as
   unpatched; a device connected to a central console has its kernel package checked against the console's
   vulnerability database instead. 2.12.2: Ubuntu often lists the fix by its patch title only ("scsi: core: Validate
   MODE SENSE lengths in scsi_cdl_enable()"), so that title is matched too, and the running kernel's package number
   is compared with the first fixed one of its release (Ubuntu 24.04: 6.8.0-149, 26.04: 7.0.0-42, from Ubuntu's
   OSV records); before, every patched Ubuntu kernel was reported vulnerable. The advice is shown on kiosks only.
2. Until then: `sudo kiosk-mav-usbguard-policy --approved-media FILE` (only enrolled sticks get a driver)
   and optionally `--boot-deny` (`usbcore.authorized_default=0`).

## Host checklist
- BIOS/UEFI: admin password, boot only from internal disk, Secure Boot on, disable unused ports.
- GRUB: password-protect editing (`sudo kiosk-mav-ctl grub-password set`, 2.12.6: normal boot entries stay `--unrestricted`, the Advanced/recovery submenu and the GRUB console need user `kioskadmin`; refuses to finish if the normal entry would ask for a password), `kernel.sysrq=0` (installed by `99-zz-kiosk-mav-hardening.conf` since 2.5.3; the
  file and this note disagreed before).
- `sudo kiosk-mav-ctl host-check` lists the hardening baseline (2.5.3); `sudo kiosk-mav-ctl harden` puts it back.
- Kernel sysctls (2.12.6): installed as `/etc/sysctl.d/99-zz-kiosk-mav-hardening.conf` so no distribution file read
  later can override them at boot (Ubuntu's `99-protect-links.conf` did with the old `80-` name); Ubuntu's crash
  reporter `apport` is disabled because it sets `fs.suid_dumpable=2` whenever it starts.

## Hardening baseline and vulnerability assessment (2.5.3)
- The baseline checks are read-only and run as the service account: they cannot change the host. A check the account
  cannot see (systemd absent, a root-only directory) is `unknown`, never `pass`, except `/etc/sudoers.d` being
  unreadable, which is itself the expected state.
- The inventory a device sends holds no personal data: OS, kernel, package names and versions, bundled library
  versions. It goes only to the console the device enrolled with, over the existing mutual-TLS agent port.
- The vulnerability database is offline by default: uploaded by an authenticated administrator (audited
  `central.vuln_feed_imported` with its SHA-256) and parsed as data only (JSON in a zip, 20 MB per entry, 2 GB per
  file). OSV files are not signed by their publishers; download them over HTTPS from the official bucket or your
  mirror. Online updates (`vuln_update_mode`, 2.8.4) are off by default and accept only `https://` addresses; a
  download runs in a background thread, stops at 2 GB, refuses to start without the file size + 512 MB free, and is
  audited (`central.vuln_feed_refreshed`, `central.vuln_feed_download_cancelled`). `kiosk-mav-ctl vuln-import` is
  root-only, copies the file (the original stays) and audits it the same way with `via: cli`.
- Kiosk display: `kiosk-mav-kiosk enable` (no VT switch, no Ctrl+Alt+Del, locked Chromium policies).

## Drives (2.2)
- Every filesystem is mounted `ro,noexec,nosuid,nodev,nosymfollow,noatime`, the block device is set
  read-only first (`blockdev --setro`) and journals are never replayed (ext `noload`, XFS `norecovery`,
  Btrfs `nologreplay`, ntfs-3g `norecover`). A hibernated or dirty NTFS volume is not "fixed".
- BitLocker/LUKS open through a read-only device-mapper mapping (`kmav-<dev>`), closed on unmount/eject.
  The passphrase or recovery key travels backend → helper daemon → `kiosk-mav-mount` on stdin only
  (`STDIN_OPS`, one line, ≤ 1024 bytes), is never on a command line or in syslog, and is not stored.
  5 wrong tries per drive serial in 15 minutes are refused (429) and audited.
- Thunderbolt/USB4 NVMe is PCIe with DMA access; it is refused unless `/etc/kiosk-mav/allow-external-nvme`
  exists (`kiosk-mav-ctl external-nvme on`) and the controller is external (removable or behind
  Thunderbolt). Keep the IOMMU on (`intel_iommu=on` / `amd_iommu=on`) and Thunderbolt security at
  "user" or "secure" before turning it on. USB-attached NVMe enclosures are ordinary USB mass storage.
- Built-in SD readers are accepted only for `mmcblk` devices whose type is `SD` (eMMC system storage is
  never listed or mounted).

## Archives (2.2)
- Archives are never extracted onto the drive. zip/tar are parsed by Python (`zipfile`/`tarfile`, regular
  files only); 7z, rar and AES zip by 7-Zip inside bubblewrap (no network, archive read-only, only the
  target folder writable). Install `bubblewrap`; without it 7-Zip runs unsandboxed (shown in health). Where a fresh `/proc` cannot be mounted (systemd `ProtectKernelTunables`), the sandbox runs without `/proc` (2.12.5).
- The listing is checked before anything is written (traversal, links, device files, entry count, declared
  size, ratio) and the real bytes are counted while writing. Archive passwords are passed to 7-Zip as an
  argument inside the kiosk service; they are never logged or stored.

## What a file really is, and how much a wrong name matters (2.12)

`backend/app/scanners/filetype.py` decides; libmagic only labels the MIME type in reports.

- **Identify** (`identify`): definite signatures only (PE with its `PE\0\0` header, ELF, Mach-O/Java, DEX, LNK, CAB,
  deb/rpm, ZIP/RAR/7z/gzip/bzip2/xz/zstd/tar, PDF within the first KiB, RTF, images, ISO-BMFF by brand, Matroska,
  RIFF, AIFF, FLAC, Ogg, ASF, MP3/AAC/MPEG/TS sync bytes as weak hints). ZIP and OLE2 containers are refined by
  their inner structure (OOXML main part through `_rels/.rels`, ODF/EPUB `mimetype`, JAR `META-INF`, APK
  `classes.dex`, MSIX manifest; OLE stream names: Word, Excel, PowerPoint, Visio, Outlook, else "installer or unknown
  OLE"). Text is detected for UTF-8, UTF-16/32 with or without BOM and Windows-1256; Ctrl-Z, ESC, form feed are
  text. Text is then split into script (`#!/…`), web page / SVG / XML (active when it holds scripts, handlers,
  `<object>`/`<embed>`/`<iframe>`, XSLT, refresh, `ActiveXObject`), Office 2003 XML, CSV/TSV table or plain text.
- **Decide** (`decide`): *match* (the format or an equivalent extension) → *harmless* (another inert format of the
  same kind, or a format the role allows: validated as that real format and transferred with a note) → *other*
  (an inert format of another kind the role does not allow: left out) → *disguised* (program, script, shortcut,
  installer, archive, active page, unknown OLE, or a PDF/Office document the role does not allow under another
  kind's extension) → *damaged* (nothing recognisable). Only *disguised* is `SPOOFED` (quarantine, CRITICAL audit,
  `spoof_action`); *damaged* and *other* are left out and never stop the transfer (audit
  `transfer.file_not_transferred`). Software extensions keep their own check (2.7).
- **After the end** (`inspect_tail`): known data is accepted (more JPEGs, motion-photo MP4 box chains, Samsung SEF
  trailer, RIFF/AIFF chunks incl. OpenDML `AVIX`, ID3/APE tags, zero/0xFF/blank padding); the unknown remainder is
  scanned (up to 256 MiB) for strong signatures (PE header, ELF, Mach-O, ZIP local header, RAR, 7z, OLE2, `%PDF-`,
  CAB, `<script`/`<html`/`<?php`): a hit is a polyglot (disguised). Unknown data up to 64 KiB gets a note; more is
  damaged when `reject_trailing_data` is on (default), a note when it is off.
- **JPEG without an end marker** (messengers, editors, a save cut off inside the image data): stray bytes between
  segments are skipped like libjpeg does; with no EOI the image data from the first SOS on is searched for the same
  strong signatures (a hit = disguised), otherwise the file is transferred with the note `image_end`. A file cut off
  before its image data is still damaged.
- Measured on `tests/filetype_corpus.py` (real files from ffmpeg, LibreOffice, Pillow, python-pptx plus renamed,
  damaged, other-format and disguised variants): 2.10.2 called 22 of 79 genuine files and 30 of 33 harmless renames
  disguised; 2.12.0 gets every case right (`tests/test_v212_filetype.py` fails on any false alarm or miss).

## File test (2.13)

*File protection › File test* lets an administrator see what the kiosk would do with one or more files (2.16). It is built so that it
cannot become a way around the rules or a place where files pile up:

- Administrators only (`require_admin`: admin role, management network, two-step sign-in and lockdown rules), and
  only on an install with role `kiosk` (404 elsewhere). `POST /api/admin/file-test` takes one raw file
  per request (`X-File-Name`); with several files the first request takes the slot and the next ones must name its
  `test_id`, which works only for the administrator who started it and only while it is still receiving files.
  `GET /api/admin/file-test/{id}` and `POST …/cancel` work only for that administrator.
- The file is never transferred, quarantined, recorded as a transfer or turned into a software approval request; it
  runs through the same code as a transfer (`collect_selected_files`, `evaluate_preflight`, `validate_media_file`,
  `scan_many`, `evaluate_scan_results`, the software and CDR rules) but stops before any write.
- It is written only to `<scratch_dir>/filetest/<id>/` (0700), with the kiosk's scratch limit checked first, and the
  folder and any archive content opened from it are removed when the test ends, fails or is cancelled; a folder left
  by a restart is removed at start-up.
- At most 500 MB for all the files of a test together (`filetest.MAX_MB`, counted across requests; nginx
  `client_max_body_size 510m` on that one location) and at most 100 files (`MAX_UPLOADS`), and one test at a time on
  the whole kiosk, so a test cannot fill the scratch disk or starve transfers of engines. Any refused file ends the
  whole test; an upload left half way gives the slot back after `IDLE_SECONDS` (2 minutes) and its files are
  deleted. File names are reduced to a plain name (`safe_name`), duplicates become `name (2).ext`.
- The only record is one `admin.file_test` audit event per test with the file name(s), verdict, role and destination
  id; no hash or content. Opening an archive in a test writes no `usb.archive_*` events (`quiet=True`).

## Enterprise formats and software (2.7)

- Every format still needs a positive content validator (`backend/app/scanners/formats.py`, `documents.py`,
  `enterprise.py`, `software.py`); an extension without one is never accepted. Display groups, risk levels, names
  and role templates live in `scanners/catalog.py` (display only).
- Length-declaring formats must tile the file exactly (Shapefile, dBASE, STL, SQLite, Parquet, glTF, WOFF, DER,
  pcap/pcapng, evtx), so appended payloads are refused. ZIP-based formats (3mf, kmz, epub) are walked with the same
  bomb limits as Office files and refused when a member is a program or another archive. A DICOM preamble that
  starts with a program signature is treated as a polyglot (disguised). 2.12: a declared length that does not fit
  (cut short or bytes added) makes the file *damaged*: never transferred, but not "disguised".
- Risky but genuine contents (private keys, PKCS#12, Access/VBA, NumPy pickles, dangerous e-mail attachments,
  scripts in EPUB, remote glTF URIs, SQL that runs commands) are *active content*: blocked unless the role allows it.
- Software (programs, installers, scripts, disk images, firmware) is never selectable by default and never part of a
  template. With "Software and programs: With an administrator's approval" on a role, a software file is considered
  only when every enabled engine returned CLEAN (errors and size skips count as not clean). It is released at once
  only if its SHA-256 is `approved` in `approved_software` for the user's role (`roles_json`, "[]" = every software
  role, the meaning of every approval before 2.15). Otherwise (2.15, "hold and release") it is kept encrypted
  (AES-256-GCM per-file key wrapped by the vault key, as the quarantine) and needs 1 or 2 approvals (a role setting;
  upgraded roles keep 2) from different administrator accounts; the requester may approve only when there are not
  enough other active administrators, audited as `software.self_approved`. Before delivery the file's SHA-256 is
  checked and every engine scans it again; a detection sends it to the quarantine instead. Held copies are deleted on
  rejection, after 7 days undecided, and when the transfer is rolled back. Every step is audited and the delivered
  file's signed receipt names the approvers. Removing a file from the approved list takes effect immediately.
- The publisher shown for a Windows program is the subject of the leaf certificate in its Authenticode blob, read
  offline without chain or digest verification; the UI and guide say so and point to comparing the SHA-256 with the
  vendor's published value.
- For formats without a fixed signature (img, bin, fw, rom, cap) the approved SHA-256 is the only identity proof.
  Authenticode/GPG signature verification (and auto-release for trusted publishers) is a possible later addition.

## ESET (2.8.2)
- The web service runs ESET's `cls` scanner itself, always with `--clean-mode=none --no-quarantine --no-symlink`,
  so ESET never deletes or moves a file; Kiosk-MAV's own encrypted quarantine and report decide. Only `/opt/eset/efs`
  and `/opt/eset/eea` programs are allowed.
- Three root-helper operations run `eset-wrapper`: `eset.info` (read-only: package version, licence, service state,
  ESET PROTECT management, exclusion state), `eset.exclusions apply|remove` and `eset.update` (`upd --update`). The
  wrapper takes no paths from the web service: it reads the work folders from `/etc/kiosk-mav/config.yaml`, accepts
  only absolute paths at least three levels deep without `..`, and only adds or removes entries whose description
  starts with "Kiosk-MAV work area". The ESET configuration is backed up (mode 0600) before the first change.
- The exclusions are ESET *performance* exclusions: only on-access scanning skips the work area. Files there are still
  scanned by Kiosk-MAV's own `cls` run, which ignores performance exclusions.

## Antivirus update packages (2.2)
- Offline and central packages must be signed by a key in `fleet.trusted_public_keys` (set only in
  config.yaml on the appliance, never from the web UI), carry exactly the files listed in the signed
  `pack.json` with matching SHA-256, target the right engine and be newer than the last applied package.
  ClamAV database files are verified again with `sigtool --info`; KESL verifies Kaspersky's own signatures.
- The root helper only takes package folders under `/var/lib/kiosk-mav/av-packs/<engine>` and only http(s)
  mirror URLs of a strict shape.
- 2.3.3, official ClamAV files: with the offline source an admin may upload `*.cvd` files without an
  organisation key. They are accepted only as `.cvd` (Cisco Talos signs every CVD; `.cld`/`.cud` are unsigned and
  still need a signed package), with a valid `ClamAV-VDB` header, a version not older than the installed database
  of the same name (anti-rollback) and no build date in the future. The backend stages them under
  `av-packs/clamav/cvd-*`; the root helper verifies each with `sigtool --info` (Talos signature) before installing.
  Uploads are audited (`scanner.update_cvd_applied|rejected|failed`). nginx allows bodies up to 3 GB only for
  `/api/scanners/<id>/update-(pack|cvd)`; every other request keeps the 2 MB limit.
- 2.3.3, CDN cool-down: a freshclam run that hit the ClamAV CDN's 403/429 or its cool-down exits 30 from the helper
  instead of 0. A company-mirror run that meets the cool-down deletes `freshclam.dat` once (it holds only the
  cool-down and a random UUID) and retries; vendor runs never clear it, so the CDN's rate limit is respected.

## Engine Packs and engine isolation (2.6)

- A pack is used only if its manifest is signed (Ed25519, purpose `kiosk-mav-enginepack-v1`, domain-separated from
  update packages and manifests) by a key in `fleet.trusted_public_keys` or the pinned central-console key, its
  serial is newer than the installed one (anti-rollback), and it allows the chosen runtime.
- A container pack is pinned to the signed image digest and the shim
  must report the same digest, otherwise the engine is an error.
- The file is streamed to the shim over a `0660` Unix socket under `/run/kiosk-mav-engines` (group `kiosk-mav`); it
  is never mounted into the container. The container gets `Network=none`, a read-only root, `DropCapability=all`,
  `NoNewPrivileges`, a `noexec` tmpfs, memory = memory+swap limit, a CPU and a PID limit.
- Fail-closed end to end: a crashed or stopped shim, a cut-off stream, a malformed or unknown answer, a timeout or
  an over-size file is `ERROR`, never `CLEAN`. An `infected` answer without a threat name still counts as infected.
- PackScanner refuses any socket outside the engine socket folder.

## ClamAV database switch (2.6)

- Updates are written into the inactive slot, checked with `sigtool --info`, switched with an atomic symlink rename
  and tested live through clamd (new daily version loaded, EICAR caught, clean file passes); any failure switches
  back at once (exit 40). A damaged download can never become the active database.
- The web service may only request `--rollback` (`MODE_RULES` in `kiosk-mav-helperd`); slot set-up and undo are
  root-only. One database change at a time (`flock`).
- 2.8.1: freshclam stays inside Ubuntu's AppArmor profile. Its temporary config is written to `/var/lib/clamav`
  (which the profile allows) instead of widening the profile to `/run`; the profile is not changed by Kiosk-MAV.

## Secure org storage (2.2)
- An org drive is the only device the kiosk ever mounts writable. The root helper's `mount-rw` accepts only
  vfat/exfat/ntfs/ext4, mounts with `nosuid,nodev,noexec,nosymfollow` under the kiosk mount root, and the
  service mounts it only for one transfer after the serial, a non-retired registration and the signed marker
  (`kiosk-mav-orgdrive-v1`, the kiosk's own key; drive id, serial and a random token) all match; on any
  mismatch it unmounts before writing anything. A copied marker fails on the serial, an edited one on the
  signature, and a retired drive's token no longer matches.
- A registered drive can never be the source of a transfer (browse, mount and start refuse it), so the
  user's source drives stay read-only as before.
- A personal folder is a sub-path of an existing destination; the folder template allows only letters,
  digits, space, `-_./` and `{username}` (sanitised, no `..`, at most four levels).

## Remote support (2.2)
- Off unless root creates `/etc/kiosk-mav/allow-remote-support` (`kiosk-mav-ctl remote-support on`); the web
  UI cannot turn it on. `off` also ends a running session.
- A session can only be started by an admin (admin networks, TOTP if required) from a computer other than the
  kiosk. The helper accepts exactly minutes (1–120), view-only (0/1) and an IP address; the one-time password
  (8 characters, about 46 bits, valid for one session only) arrives on stdin and is written only to a 0600 file
  under `/run/kiosk-mav-remote`, removed when the session ends. It is shown to the admin once and never stored
  or logged.
- The VNC server runs as the unprivileged display user under systemd (`NoNewPrivileges`, `RuntimeMaxSec`),
  with TLS (self-signed P-256 certificate in `/etc/kiosk-mav/remote`, fingerprint shown to the admin) and an
  nftables table that accepts port 5900 only from the admin's address and drops it from loopback and anyone
  else. Without nftables the session is refused.
- Browser mode (noVNC, the default): the helper gets a fourth argument `web`; the VNC server then listens on
  127.0.0.1 only, without its own login or TLS, and nftables accepts the port from loopback only. The backend
  bridges it to the administrator's browser over `/api/admin/remote/ws` (through nginx, HTTPS). The bridge needs
  the administrator's own session cookie (live admin role, admin network, mandatory 2FA if set), a same-origin
  request, a running browser-mode session started by that same administrator and the same client address; it
  closes when the session ends or expires. Residual risk: while a browser-mode session runs, a local process on
  the kiosk could also reach the loopback port; the display user's Chromium cannot (URL allow-list).
  noVNC (MPL-2.0) is vendored in `frontend/vendor/novnc`.
- The kiosk shows a banner for the whole session and the person at the kiosk can end it; start, end, expiry and
  failures are audited.

## Branding (2.2)
- Only admins change it; every change is audited. Text is plain (no markup or control characters, length capped)
  and inserted with escaping; the browser title is escaped server-side.
- Uploaded images are never served as received. SVG is parsed with defusedxml (DTDs and entities refused) and
  rebuilt from an allow-list of drawing elements and attributes; `href` may only point inside the file (`#id`),
  `url()` only to `#id`; scripts, event handlers, `foreignObject`, `style` elements, `image`, `a` and any
  external or `data:` reference are dropped. PNG/JPEG/WebP are decoded with Pillow (pixel limit 40 MP) and saved
  again, which drops metadata and anything appended. Size limits: logo 1 MB, background 4 MB.
- Images are served same-origin with `Content-Security-Policy: sandbox; default-src 'none'`, `nosniff` and a
  fixed slot name (no path from the request reaches the file system).
- Red is refused as the organisation colour so it never competes with threat warnings. Remote clients no longer
  see the product name or version in `/api/health`.

## In-app guide (2.3.1)

- `frontend/guide.js` (static, readable before sign-in) holds only what every user may read. The administrators'
  guide (`backend/app/admin_guide.js`: admin chapters, which setting or command is behind a rule) is outside the
  static folder and served only by `GET /api/guide/admin.js` behind `require_admin`, with `Cache-Control: no-store`;
  the app drops it on sign-out. A user therefore cannot learn from the guide, its search or the static files what to
  ask an administrator to change to get round a rule. `tests/test_guide_roles.py` enforces this.

## System & network console (2.3)
- Admin only (live role, admin networks, 2FA if required); every action is audited (`system.*`,
  `auth.breakglass_login`, `admin.system_console_settings_updated`) and goes to the SIEM.
- **Break-glass sign-in**: with `auth.local_admin_breakglass` (default on) a LOCAL account with an admin role can
  sign in at the kiosk's own screen (loopback) even when `auth.local_enabled` is off. Never from the network;
  operators get nothing from it; brute-force throttling applies as usual. Turn it off to forbid this.
- **Network changes** go through `kiosk-mav-helperd` op `net.apply` → `/usr/local/sbin/kiosk-mav-netctl`, which
  re-validates everything (interface name, IPv4 address/prefix, gateway inside the subnet, ≤3 DNS servers,
  30–600 s). One change at a time; the previous configuration is backed up (NetworkManager values or the whole
  `/etc/netplan` directory, root-only `/var/lib/kiosk-mav-netctl`) and a transient systemd timer restores it
  unless the admin keeps it. `kiosk-mav-net-guard.service` rolls back an unconfirmed change at boot. From
  another computer changes are refused unless `system_console.allow_remote_network_changes` is on.
- **Ping / traceroute** run as root through the helper with a strict host pattern (no leading `-`, no shell),
  ≤10 packets / ≤20 hops. The **reachability check** only resolves, connects and does a TLS handshake (system
  CA store, hostname checked); it sends no request and downloads nothing.
- **Power**: `sys.power reboot|poweroff` via a 4 s systemd timer; refused while transfers run unless confirmed
  again; can be switched off (`system_console.allow_power_actions`).
- **Diagnostic bundle**: health, network, reachability, `ip`/`ss`/`lsblk` output, redacted config (keys whose
  name contains password/secret/token/key are replaced; `secrets.json` and credentials are never read), the last
  2000 audit events and the journal of the kiosk's units (`sys.journal`, capped at 900 KB). Written only to the
  admin's own secure org storage (same pipeline as transfers, end-to-end SHA-256) or downloaded by that admin.
- **Admin terminal — deliberate trade-off.** A shell is full control of the appliance and contradicts the
  design rule that the web service never runs a shell. It is therefore:
  off unless root creates `/etc/kiosk-mav/allow-admin-shell` (`kiosk-mav-ctl admin-shell on`), the web UI
  cannot turn it on; only at the kiosk's own screen (loopback WebSocket, same origin); after re-entering the
  admin password (+ TOTP; SSO accounts cannot re-authenticate and are refused) which yields a one-time ticket
  valid 60 s and bound to that session; one terminal at a time; closed after `shell_idle_minutes` /
  `shell_max_minutes` or when root removes the flag. The helper does **not** start a shell: it starts
  `/bin/login` on a new PTY and passes only the master fd back (SCM_RIGHTS), so the operating system asks for a
  Linux account (PAM, faillock, `login.defs` timeouts apply). A compromised web service therefore gains a login
  prompt, not a shell. Residual risks: a Linux account with sudo is as powerful as root; keystrokes are not
  recorded by the app (they may contain passwords) – use auditd/`pam_tty_audit` if session recording is
  required; anyone at the unlocked kiosk screen during an admin session could use an open terminal (idle
  timeout). Alternatives with less risk: no terminal at all (SSH from the admin network with keys, the vendor's
  usual model), or a local text console (`kiosk-mav-ctl disable-monitor`). xterm.js (MIT) is vendored in
  `frontend/vendor/xterm`.

## First-run setup console (2.4)

The installer asks one question only (the install role, 2.5; none with `--role`); the rest of the setup runs in the browser. Takeover protection:

- Setup is open only on a fresh install: `setup.completed` defaults to true, only the base installer (or
  `kiosk-mav-ctl setup-code` on a kiosk that has no administrator and never opened setup) writes false. Upgraded
  installations never enter setup mode.
- The only public action is the **claim** (create the first local administrator). It needs the one-time setup code:
  16 characters from a 32-symbol alphabet (~80 bits), stored only as a SHA-256 hash in `/etc/kiosk-mav/setup-code.json`
  (service-owned, 0600), valid 72 hours, burnt after 10 wrong tries (each logged as `setup.code_failed`), burnt on
  success. A new code can be issued only by root on the kiosk (`sudo kiosk-mav-ctl setup-code`), only while setup is
  open and no administrator exists.
- After the claim the public part is closed (409 for further claims); the remaining steps use the normal admin API
  with the new administrator's session (`require_admin`: role, management network). While setup is open a local
  administrator must turn on two-step sign-in before any other admin call is accepted (`SETUP_TOTP_FIRST`).
- A claim from another computer must keep that computer inside `admin_allowed_networks` (refused otherwise), so the
  claimer is not locked out and nobody else's network is added silently.
- While setup is open only administrators may sign in (local, LDAP and OIDC).
- **Finish** (admin) needs the administrator's two-step sign-in, enough healthy engines for the policy and one enabled
  destination; it sets `auth.require_totp_for_admins` (default on) and `setup.completed: true`. From then on every
  `/api/setup` action answers 404 and `status` says only `{"open": false}`; nothing in the web API reopens setup.
  Events: `setup.admin_created`, `setup.access_updated`, `setup.completed` (all WARNING, also sent to the SIEM).
- The TOTP QR code is rendered server-side as an SVG by an in-house encoder (`backend/app/auth/qr.py`, no extra
  package, works offline); the secret is shown only to the account that is enrolling.

## Central console and lockdown (2.5)

Details in docs/CENTRAL.md. Summary of the security choices:

- Devices pull; the console never connects to a device. Port 8443 only serves `/api/agent/v1/*` and needs a client
  certificate from the console's CA for everything except fetching the CA and enrolling. nginx passes a shared secret
  with the verified certificate; the backend re-verifies the certificate and its fingerprint per device. Port 443
  answers 404 for `/api/agent/`.
- Enrolment needs a one-time connect code (hashed, expiring, throttled) whose fingerprint pins the console CA; a
  mismatch is refused and logged CRITICAL (`agent.connect_ca_mismatch`).
- Desired state is signed (Ed25519, pinned at enrolment) with a strictly increasing serial and checked against an
  allow-list and the production lock; identity wiring, the local break-glass login and remote network changes can never
  be set centrally, and loopback always stays in the management networks. 2.17: roles, destinations, custom formats and
  which antivirus is on or required can come from a group, in the same signed state; they are checked with the same rules
  as in the device's own panel, matched by name and never deleted.
- Lockdown is optional; it never affects ordinary users, root on the device can always leave (`central-leave`,
  CRITICAL), and a removed or disconnected device is fully local at once. Emergency codes are per device and per
  request (HMAC with a per-device secret kept encrypted), 30 minutes, 5 tries, audited CRITICAL on both sides.
- The console CA key is encrypted with the vault key (HKDF) and readable only by root and the service group.
- Web MAV uploads are deleted right after the scan; the fail-closed gate runs before every scan.
- 2.5.2: on the `mav` role standard users may sign in from any network (that is what the server is for); on a kiosk
  they still sign in only at the kiosk's own screen unless `auth.allow_remote_operator_login` is set. Administrators
  are limited to `auth.admin_allowed_networks` on every role. Put a MAV server behind your usual network controls and
  use LDAP/SSO groups to decide who may sign in.

## Keys
- Manifest signing key: systemd credential `manifest_signing_key`; public key via `kiosk-mav-ctl signing-key`.
- Release key (2.17): `system/release-keys/README.md`. The private half exists only as a GitHub secret and in the
  organisation's safe; devices keep the public half in `/etc/kiosk-mav/release-keys` (root only).
- Antivirus package key: generated offline with `kiosk-mav-avpack keygen`; kiosks only hold the public key
  (`fleet.trusted_public_keys`).

## Added in 2.17

- **Releases** are checked file by file against a signed list before anything of them runs; no links out of the
  archive, no extra files. A device that knows a release key refuses unsigned releases. An upgrade started from the
  console goes through the root helper, which checks the signature again and accepts only a newer version.
- **Trusted antivirus keys** are read by the root helper from a file only root can write, no longer from the service's
  configuration.
- **"Clean" means checked**: ClamAV's "gave up" (size, time) is an error, an engine with an old database gives no clean
  vote, and hidden active content (compressed PDF streams, embedded files, DDE, remote templates) is found.
- **Sandbox**: ffprobe, 7-Zip and unrar run only inside bubblewrap (`policy.require_sandbox`).
- **Uploads** are refused before their body is read when the session is missing or the role may not send them
  (`request_guard.py`).
- **People** are (sign-in method, name). LDAP accounts have two-step sign-in; a two-step code works once; an SSO
  sign-in is tied to the browser that started it. An LDAP outage is no longer counted as a wrong password.
- **Event log**: a signed checkpoint of the last event shows when the end of the log was cut; the console raises
  `audit_cut` when a device's log goes backwards.
- **Quarantine release** needs two different administrators within 14 days and a new check with today's databases.
  While one antivirus still reports the file it stays where it is, whoever approved it.
- **Trusted publishers**: the Authenticode signature is verified offline (hash, chain to the pinned issuer, code-signing
  use, time stamp). Every antivirus still has to say clean, and an administrator adds the publisher by hand. Revocation
  is not checked, because the kiosk is offline: remove a publisher when its key is reported stolen.
- **Backups** hold every secret. They leave the device only encrypted (scrypt and AES-256-GCM); a restore asks for the
  administrator's password and two-step code again.
- **Phones** (off by default) are read through MTP/PTP by a process of a user without rights; USBGuard admits only that
  interface, no debugging or tethering.
- **SSO at the kiosk's own screen** is off until root allows the server's address; the password is asked every time.

## Reporting
Report vulnerabilities privately to the repository owner, not in public issues.
