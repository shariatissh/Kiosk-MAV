# Security notes

## USB2Shell (CVE-2026-98232)
The SCSI CDL probe bug (Linux ≥ 6.5) is reachable at plug time, before Kiosk-MAV runs. Mitigations:
1. Install the vendor kernel that fixes it and reboot. `kiosk-mav-ctl host-check` shows the state
   (`patched` / `vulnerable_or_unknown` – the check searches the distribution kernel changelog).
2. Until then: `sudo kiosk-mav-usbguard-policy --approved-media FILE` (only enrolled sticks get a driver)
   and optionally `--boot-deny` (`usbcore.authorized_default=0`).

## Host checklist
- BIOS/UEFI: admin password, boot only from internal disk, Secure Boot on, disable unused ports.
- GRUB: password-protect editing, `kernel.sysrq=0` (installed by `80-kiosk-mav-hardening.conf`).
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
  target folder writable). Install `bubblewrap`; without it 7-Zip runs unsandboxed (shown in health).
- The listing is checked before anything is written (traversal, links, device files, entry count, declared
  size, ratio) and the real bytes are counted while writing. Archive passwords are passed to 7-Zip as an
  argument inside the kiosk service; they are never logged or stored.

## Antivirus update packages (2.2)
- Offline and central packages must be signed by a key in `fleet.trusted_public_keys` (set only in
  config.yaml on the appliance, never from the web UI), carry exactly the files listed in the signed
  `pack.json` with matching SHA-256, target the right engine and be newer than the last applied package.
  ClamAV database files are verified again with `sigtool --info`; KESL verifies Kaspersky's own signatures.
- The root helper only takes package folders under `/var/lib/kiosk-mav/av-packs/<engine>` and only http(s)
  mirror URLs of a strict shape.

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

## In-app guide (2.2.10)

- `frontend/guide.js` (static, readable before sign-in) holds only what every user may read. The administrators'
  guide (`backend/app/admin_guide.js`: admin chapters, which setting or command is behind a rule) is outside the
  static folder and served only by `GET /api/guide/admin.js` behind `require_admin`, with `Cache-Control: no-store`;
  the app drops it on sign-out. A user therefore cannot learn from the guide, its search or the static files what to
  ask an administrator to change to get round a rule. `tests/test_guide_roles.py` enforces this.

## First-run setup console (2.4)

The installer asks no questions; the rest of the setup runs in the browser. Takeover protection:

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

## Keys
- Manifest signing key: systemd credential `manifest_signing_key`; public key via `kiosk-mav-ctl signing-key`.
- Fleet policy key: generated offline with `kiosk-mav-policy keygen`; kiosks only hold the public key
  (`fleet.trusted_public_keys`). Bundles must carry a strictly increasing `serial`, cannot touch identity
  wiring (`auth.ldap/oidc/local_enabled`) and cannot weaken production-locked settings.

## Reporting
Report vulnerabilities privately to the repository owner, not in public issues.
