# Administrator guide (2.17.0)

This file is the map. Step-by-step help for every screen is in the app: the **?** button on a page opens its
section of the administrators' guide (Persian and English; it is only sent to signed-in administrators), and
**Guide** in the account menu opens all of it. The admin search (magnifier in the top bar, `/` or Ctrl+K) finds pages,
settings, records and guide sections.

## Signing in

- The admin panel opens only from the **management networks** (`auth.admin_allowed_networks`, set in setup or
  under **Administration › Sign-in methods › General**; `sudo kiosk-mav-ctl admin-networks` from the shell). The
  kiosk's own screen (loopback) is always allowed.
- Two-step sign-in (TOTP, scanned as a QR code) is required for administrators after setup, for local and LDAP
  accounts. Everyone gets 10 recovery codes; for a lost phone, **Users › Reset two-step sign-in** (2.17).
- **Break-glass**: a *local* account with an admin role can always sign in at the kiosk's own screen, even when local
  sign-in is turned off and only LDAP/SSO is used (`auth.local_admin_breakglass`, default on). Keep at least one
  local administrator on every device: `sudo kiosk-mav-ctl create-admin NAME`.

## Top bar

- The **Transfer / Admin** switch sits in its own centre column and never moves between the two views.
- Administrators find **language** and **light/dark look** in the menu under their name (standard users still
  have them in the bar). Below 1400 px **My transfers** and **Request support** show as round icon buttons.
- The hand icon turns on touch mode for this session.

## Side menu by role (2.5.1)

Grouped by the job at hand; each page shows "group › page" above its title. Page ids are stable, so guide links
and bookmarks keep working.

**Kiosk**

| Group | Pages |
| :--- | :--- |
| (daily, no title) | Overview · Support requests |
| File protection | Antivirus engines · Scan policy · File test (2.13) · Quarantine · Software approval (2.15) |
| Transfer | Roles & formats · Destinations · Secure org storage |
| Reports | Monthly report (2.17) · Transfers · File checks · System events |
| Administration | Users · Sign-in methods · System & network · Settings |

**Central console** (see [CENTRAL.md](CENTRAL.md))

| Group | Pages |
| :--- | :--- |
| (daily) | Overview · Monitoring · Alerts · Messages (2.17) · Support requests |
| Devices | Devices · Groups & profiles · Upgrade devices (2.17) · Engine containers · Antivirus updates · Device security |
| Administration | Administrators · Sign-in methods · Monthly report · System events · System & network · Settings |

**Web MAV server**

| Group | Pages |
| :--- | :--- |
| (daily) | Overview · Checked files · Monthly report |
| File protection | Antivirus engines · Scan policy |
| Administration | Users · Sign-in methods · System events · System & network · Settings |

Tabs worth knowing:

- **Users**: Accounts of this device · LDAP and SSO users (2.17) · Signed-in sessions.
- **Sign-in methods**: General (lock-out, password length, *Two-step sign-in required for administrators*,
  management networks) · LDAP / Active Directory · SSO (OIDC).
- **System & network**: Status · Network · Name, clock, HTTPS (2.17) · Backups (2.17) · Troubleshoot · Maintenance · Terminal · **Safety rules** (renamed from
  "Settings" in 2.5.1).
- **Settings**: General · Branding (not on the console) · Event forwarding (SIEM) · File checks (MAV only) ·
  Central console (kiosk and MAV) or Console (central).

## Daily work

1. **Overview**: health of engines, databases, disk, services and the transfer gate. Every problem and the red
   *Transfers are blocked* banner has a **Fix** button that opens the screen where it is solved; the four tiles open
   engines, system, transfers and quarantine.
2. **Support requests**: requests sent from the kiosk's **Request support** button (also before sign-in). Remote
   sessions (browser/noVNC or a VNC program) are off until root runs `sudo kiosk-mav-ctl remote-support on`.
3. **Quarantine**: evidence of blocked files, kept `policy.quarantine_retention_days` (30) days and at most
   `policy.quarantine_max_gb`. A false alarm can be given back (2.17): two different administrators approve it within
   14 days, the file is checked again with today's databases and written to `released-<n>` in the transfer's folder.
4. **Monthly report** (2.17): transfers, stopped files, sign-ins and administrator actions of any period, to print or
   save as PDF. **Reports**: every list has pages, a date filter and CSV; transfers with per-file verdicts and **Download signed receipt** (`_SCAN_MANIFEST.json` + `.sig`
   as a zip; administrators only, logged as `transfer.receipt_downloaded`), file checks, and the
   tamper-evident system events (`sudo kiosk-mav-ctl audit-verify` checks the hash chain).

## Rules that decide what passes

**File test (2.13, kiosk only, *File protection › File test*)**: drop one or more files (2.16: up to 100 files,
500 MB together), pick a role and a destination, and the kiosk runs the transfer's own checks on them in a dry run: archives opened as the role says, real
type against the extension, the role's formats, size, macro and software rules, the structure check, every enabled
engine and YARA (each shown live with its time and database), and the scan policy's decisions. The result shows the
verdict (Goes through / Will not be transferred / Disguised / Has a virus / Stops the transfer / Ignored / The
transfer would not start), what happens to the rest of the transfer, the rule that decided with a button that opens
and lights up that setting, numbered "What to do" lines and the SHA-256 under *Technical details*. **Change role or
destination** tests the same files again. Several files are tested together **as one transfer** (the role's file
count and total size limits apply; one file that stops the transfer stops it for all): the page first shows the
transfer's verdict and one row per file (worst first, a clean file in a stopping transfer says *Fine*); a row opens
that file's own details page, **All N files** goes back. Nothing is transferred, quarantined, reported as a transfer or
requested for approval; the files live only in `<scratch>/filetest/` and are deleted when the test ends (leftovers at
start-up; an upload left half way after 2 minutes). One test runs at a time on the kiosk; the only record is one
`admin.file_test` audit event per test (file names, verdict, role, destination). Use it to answer "why was my file refused?" and to try a role before changing it.

- **Allowed formats live on roles only** (Roles & formats). There is no global list since 2.1; each role also has
  size limits, destinations, and what to do with active content (macros, scripts), archives and software.
- **Format families (2.7)**: over 200 formats grouped by use (media, documents and Office, e-mail, text and data,
  design, engineering and CAD, maps and GIS, scientific data, DICOM, certificates, IT, databases, software). Each
  carries a risk level (low / medium / high); high asks for confirmation and is audited. **Role templates** (Media,
  Office work, Engineering and CAD, Maps and GIS, IT and operations, Research and science, Medical) tick the usual
  formats for a kind of work and never a high-risk one. The format search also finds program names (AutoCAD, Excel).
- **Software (2.7, redesigned in 2.15 as "hold and release")**: programs, installers, scripts, disk images and
  firmware only for a role with "Software and programs: With an administrator's approval", and only when every
  antivirus says clean. A file not on the approved list for that role is kept on the kiosk, encrypted, while the rest
  of the transfer finishes; the user gets a tracking code (R-xxxxxx) and may write why it is needed. On *File
  protection › Software approval* the administrator sees who brought it, destination, reason, real kind, product and
  version, the publisher named in its Authenticode signature (read, not verified), every antivirus result, history
  and the SHA-256, and approves **This once** or **this exact file for this role from now on**. With enough approvals
  (one or two different administrators, per role; the requester only when there are not enough others) the file is
  scanned again with today's databases and written to `<transfer folder>/approved-<code>/` on the same destination.
  **Turn down and delete** removes the held copy; undecided requests are deleted after 7 days. **Add by file code**
  approves a file in advance for chosen roles.
- **Scan policy**: action on malware and on disguised files (stop the whole session and roll back, or quarantine the
  file), fail-closed on engine errors and on stale databases, minimum healthy engines, minimum clean verdicts per
  file, deep media validation (ffprobe), large unknown data after a file's end.
- **Disguised-file detection (2.12)**: the kiosk identifies what each file really is. Only really dangerous content
  (programs, scripts, shortcuts, installers, archives, pages with scripts, a disallowed document named as another
  kind, polyglots) is *disguised*. A harmless file of the same kind under a wrong extension (PNG named .jpg, docx
  named .doc, a bank's HTML/CSV export named .xls, MKV named .mp4) is checked as what it is and transferred with a
  note (`content_note` in the manifest); a broken file is *damaged* and an inert file of a disallowed kind is
  *another format*; both are left out without stopping the transfer. Equivalent extensions (.jpg/.jpeg/.jpe/.jfif,
  .tif/.tiff, .aif/.aiff, .mpg/.mpeg, .yml/.yaml, .heic/.heif…) follow each other in a role.
- **Destinations**: SMBv3 (encrypted), SFTP, NFSv4, local staging; each has a write test. **Also save the signed
  receipt next to the files** (2.11, off for new destinations; destinations from before 2.11 keep it on) writes
  `_SCAN_MANIFEST.json` and `.sig` into every transfer folder. Turn it on only where the archive runs
  `kiosk-mav-verify` or an audit needs the files there; everyday users (photographers, office staff) only see clutter.
  The receipt is always kept on the kiosk either way. A local folder or a mounted NFS share must be under `/srv`,
  `/mnt` or `/var/lib/kiosk-mav` and belong to the service (`sudo chown kiosk-mav: /srv/archive`); the service can
  write nowhere else.
- **Secure org storage** (kiosk only, under Transfer): a registered organisation drive per user (serial + marker
  signed with the kiosk key, writable only during that user's transfer) or a personal folder on a destination.
  One switch decides whether org drives also get the signed receipt; personal folders follow their destination.

## System & network console

For the local administrator when the network or the remote panel does not work. All actions are audited.

| Tab | What it does |
| :--- | :--- |
| Status | CPU, memory, disk, services, clock/NTP |
| Network | current addresses; change to DHCP or a fixed IP, gateway, DNS, IPv6 and Wi-Fi (2.17). The change is **undone automatically** after `system_console.network_rollback_seconds` (90 s) unless you press **Keep**, also after a power cut (`kiosk-mav-net-guard.service`). From another computer only if *remote network changes* are allowed in Safety rules. |
| Name, clock, HTTPS (2.17) | host name, time zone, time servers (NTP) or the clock by hand; certificate request (CSR), installing your organisation's certificate, a new self-made one |
| Backups (2.17) | daily or weekly backup, encrypted copy to a destination or as a download, restore on this or a new computer (goes back by itself when the program does not come up) |
| Troubleshoot | ping, traceroute, **reachability check** of update sources, the central console, SIEM, LDAP/SSO and destinations, with a plain reason per failure |
| Maintenance | diagnostic bundle (no passwords or keys) to the admin's own secure storage or as a download; reboot / power off (refused while transfers run unless confirmed again) |
| Terminal | Linux **login prompt** at the kiosk's own screen only, after re-entering the admin password; off until `sudo kiosk-mav-ctl admin-shell on` |
| Safety rules | rollback time, remote network changes, power actions, extra reachability targets, terminal time limits |

Shell equivalents: `sudo kiosk-mav-ctl network status|undo|keep`, `sudo kiosk-mav-ctl diagnostics [DIR]`.

## Antivirus engines

Every engine's **Settings** (2.8.5) has the same two tabs: **Base settings**, identical for every engine (name, on/off,
**Required** or **Advisory**, time limit per file, oldest database allowed, largest file and what happens to a bigger
one, update source), and the engine's own tab, with the rarely changed options under a folded **Advanced settings**.
The standard every engine type follows: [ENGINE-SETTINGS.md](ENGINE-SETTINGS.md).

Built in: ClamAV (daemon), YARA rules, Kaspersky KESL, ESET (2.8.2: ESET Server Security `efs` and ESET Endpoint
Antivirus `eea`, scanned with `cls`, 17 settings, licence/module age in the health line and a one-click
**Exclude the kiosk work area from ESET real-time protection** so ESET does not delete files before Kiosk-MAV
quarantines and reports them); presets for Microsoft Defender (mdatp), Sophos, Bitdefender; ICAP servers (RFC 3507), REST services and a safe custom command line (`shell=False`). Each engine has
**Test** (health + EICAR) and **Update source…** (vendor, company mirror, Kaspersky Security Center, signed offline
package or official ClamAV `.cvd` files, central). Signatures older than 72 hours stop transfers when
*fail-closed on stale database* is on. Full detail: [AV-UPDATES.md](AV-UPDATES.md).

2.6: under each engine a line says **where it runs** (on this machine, in an isolated container, on a network
server), its **source** (OS package, Engine Pack with serial, program, network service), the engine **version** and
a **digest** (SHA-256 of the program or the pack's image). ClamAV also shows its **active database** slot (A/B) and
the previous one; **Use the previous database** in its **Manage** menu goes back with a live test. A **Memory** line
above the list (a yellow banner when it does not fit) shows what the engines need against the kiosk's RAM and how
many check a file at once (2 on 4 GB, 3 on 8 GB). The **Engine Pack** type appears only when a signed pack is
installed. Details: [ENGINE-PACKS.md](ENGINE-PACKS.md).

## Command line reference (`sudo kiosk-mav-ctl …`)

| Command | Purpose |
| :--- | :--- |
| `status` | services, version, role and health |
| `grub-password [status\|set\|remove]` | password for changing the boot settings (GRUB); normal start-up stays automatic (2.12.6) |
| `selftest` | acceptance tests (EICAR, spoofed file, storage, USB, kiosk screen lock-down); checks that do not apply to the role (engines and destinations on a central console, secure org storage that belongs to a signed-in user) show N/A (2.12.2) |
| `logs [N]` · `restart` | follow the service log · restart helper, service and nginx |
| `backup-config [FILE.kmavbak]` · `list-backups` · `restore-config FILE\|NAME [--yes]` | settings, keys, certificate and database (store it like a key); with a file name also an encrypted copy · the backups on this computer · put one back (2.17) |
| `host status\|hostname\|timezone\|ntp\|clock\|tls …` | name, clock and HTTPS certificate (2.17) |
| `reset-2fa USER` | take away a person's two-step sign-in (lost phone); they set it up again (2.17) |
| `phones on\|off` | read files from Android phones and cameras by cable, read-only (2.17) |
| `diagnostics [DIR]` | diagnostic bundle without secrets |
| `host-check [--json]` | hardening baseline (each check with its fix) and kernel exposure to plug-time USB CVEs (USB2Shell) |
| `harden` | put back the hardening the installer applies: sysctls, udev drive rule, root-owned tools and program, private files, services, USBGuard (2.5.3) |
| `upgrade <dir\|tar.gz>` · `rollback [backup-dir]` · `cleanup` | upgrade with backup and automatic rollback (2.17: signature checked; `--allow-unsigned` for an own build) · go back · remove old backups (keeps 5) |
| `migrate` | apply database migrations |
| `audit-verify` | verify the audit hash chain |
| `signing-key` | manifest signing public key, for `kiosk-mav-verify` on the archive side |
| `admin-networks [NETS]` | show / set the management networks |
| `create-admin USER` | create or reset a local break-glass administrator |
| `setup-code` · `setup-status` | first-run setup: new one-time code · open/completed |
| `role` | kiosk, central or mav |
| `central-init [--force]` | console: certificate authority and device-port certificate (`--force`: every device must re-enrol) |
| `central-connect CODE` · `central-status` · `central-leave` | device: connect to a console · show the connection · leave, whatever the lockdown (audited CRITICAL) |
| `external-nvme on\|off` | allow NVMe drives in Thunderbolt/USB4 enclosures (USB enclosures always work) |
| `remote-support on\|off` | allow remote support sessions started from the admin panel |
| `admin-shell on\|off` | allow the admin terminal at the kiosk's own screen |
| `network status\|undo\|keep` | network state; undo or keep a change made in the panel |
| `usb-open-media` · `usb-approved-media [FILE]` · `usb-list-present` · `usb-diagnose` | USBGuard: any pure mass-storage drive · only listed drives · list plugged drives · why a drive is not offered |
| `enable-monitor [opts]` (`--sso-site URL` allows the SSO server on that screen, 2.17) · `disable-monitor` | full-screen kiosk on the monitor · back to the text console |
| `reconfigure` | classic text wizard (root jobs such as installing KESL) |

ClamAV database slots (root, normally run for you): `sudo kiosk-mav-av-update clamav --init-slots` (set up the
A/B slots; the installer and upgrade do it), `--rollback` (previous database, same as the panel), `--undo-slots`
(back to the flat layout; an upgrade rollback to < 2.6 does it).

Other tools: `kiosk-mav-verify` (check a delivered folder against its signed manifest; add `--receipt receipt.zip`
when the destination does not keep the receipt in the folder), `kiosk-mav-avpack`
(make the signing key, build and verify signed antivirus packages).

## Where things are on disk

| Path | Content |
| :--- | :--- |
| `/opt/kiosk-mav/releases/<version>`, `/opt/kiosk-mav/current` | code and virtual environment (root-owned) |
| `/etc/kiosk-mav/config.yaml` | configuration ([CONFIG.md](CONFIG.md)) |
| `/etc/kiosk-mav/credentials/` | vault key and manifest signing key (systemd credentials) |
| `/var/lib/kiosk-mav/` | database `kiosk_mav.db`, `scratch/`, `quarantine/`, `staging/`, `av-packs/`, branding |
| `/var/backups/kiosk-mav/` | upgrade backups, config backups, diagnostic bundles |
| `journalctl -u kiosk-mav -u kiosk-mav-helperd` | logs |
