# Architecture (2.17.1)

A complete picture with diagrams (kiosk, console, the link between them, network, engine containers, updates) is in
[ARCHITECTURE-OVERVIEW.md](ARCHITECTURE-OVERVIEW.md) (Persian, Mermaid) and the offline
[architecture-overview.html](architecture-overview.html) (coloured SVG, light and dark).


## Processes on one appliance

```
 browser (admin PC, user, kiosk screen)
        │ HTTPS 443 (80 → 301)
        ▼
 nginx ──────────────► uvicorn / FastAPI  (kiosk-mav.service, user kiosk-mav, 127.0.0.1:8440)
  │ 8443 mTLS (central role only)         │  SQLite /var/lib/kiosk-mav/kiosk_mav.db
  └──► /api/agent/v1/* ──────────────────►│  config /etc/kiosk-mav/config.yaml
                                          │ one JSON line per request, SO_PEERCRED
                                          ▼
                    kiosk-mav-helperd.service (root, /run/kiosk-mav-helper/helper.sock)
                    fixed named operations → hardened helpers, never a shell:
                    kiosk-mav-mount (usb.*), kiosk-mav-av-update (av.update), kesl-wrapper (kesl.*), eset-wrapper (eset.*),
                    kiosk-mav-remote (remote.*), kiosk-mav-netctl (net.*, sys.power, sys.journal),
                    console.open (/bin/login on a new PTY for the admin terminal)
```

- **kiosk-mav.service**: the only long-running application process. Runs as the unprivileged `kiosk-mav` user with
  systemd hardening (`ProtectSystem=strict`, `NoNewPrivileges`, write access only to `/var/lib/kiosk-mav` and
  `/etc/kiosk-mav`). Secrets arrive as systemd credentials (`secrets_key` = vault key for encrypted settings,
  `manifest_signing_key` = Ed25519 key that signs transfer manifests). Background threads: transfer workers, the AV
  update scheduler, the janitor (retention), the backup schedule (2.17), the central-console agent (devices) or monitor and message sender (console).
- **kiosk-mav-helperd.service**: the root side. Accepts only the operations listed in `OPS` in
  `system/bin/kiosk-mav-helperd`; every helper re-validates its arguments. Secrets (drive passwords, VNC one-time
  passwords) go over stdin only.
- **Engine Packs** (2.6, optional): an antivirus engine with its database behind a shim on a Unix socket under
  `/run/kiosk-mav-engines`, as a host process or (from 2.10) an Incus system container with no network device and
  memory, CPU and process limits. The web service only streams files to the socket
  ([ENGINE-PACKS.md](ENGINE-PACKS.md), [ENGINE-CONTAINERS.md](ENGINE-CONTAINERS.md)). Podman/Quadlet, planned in 2.6,
  was replaced by Incus and is not used.
- **ClamAV database slots** (2.6): `/var/lib/clamav/slot-a|slot-b` with `current` as the symlink clamd reads; the
  root helper switches it atomically and rolls back on a failed live test ([AV-UPDATES.md](AV-UPDATES.md)).
- **kiosk-mav-net-guard.service**: at boot, rolls back an unconfirmed network change.
- **kiosk-mav-display.service** (kiosk screen, optional): Chromium in kiosk mode with locked policies
  (`system/kiosk/`).
- **nginx**: TLS, body-size limits (2 MB everywhere except AV update uploads and MAV uploads, up to 3 GB), WebSockets
  for transfer progress and remote support; on a console also the mutual-TLS device port 8443
  (`system/nginx/kiosk-mav-agent.conf`).
- Kiosk only: **USBGuard** (only pure mass-storage devices or an approved list), a udev rule that stops desktop
  auto-mount, sysctl hardening.

## Code layout

| Path | Content |
| :--- | :--- |
| `backend/app/main.py` | FastAPI app, routers, health, Prometheus `/metrics` (loopback or management network only) |
| `backend/app/config.py` | `config.yaml` model (pydantic) and the config manager ([CONFIG.md](CONFIG.md)) |
| `backend/app/db.py`, `migrations/` | SQLAlchemy models; Alembic migrations `0001`…`0014` (with downgrades for rollback) |
| `backend/app/auth/` | local (Argon2), LDAP, OIDC, sessions, throttling, TOTP, in-house QR encoder |
| `backend/app/usb/` | drive detection, browsing, archives as virtual folders |
| `backend/app/pipeline/` | pre-flight, the transfer engine, worker pool |
| `backend/app/scanners/` | engine drivers (ClamAV, YARA, KESL, ICAP, REST, CLI presets, `pack_scanner.py` for Engine Packs), deep validator, verdict rules, update sources (with the ClamAV slot view and rollback) |
| `backend/app/enginepack/` | 2.6 Engine Packs: `contract.py` (signed manifest), `protocol.py` + `shim.py` + `client.py` (`kmav-shim/1`), `runtime.py` (host/container/network, describe), `resources.py` (RAM budget, parallel engines) |
| `backend/app/storage/` | destination drivers (SMB, SFTP, NFS, local) and secure org storage |
| `backend/app/central/` | 2.5 console (`console.py`, `ca.py`, `profile.py`, `state.py`, `monitor.py`, `packs.py`) and device agent (`agent.py`) |
| `backend/app/mav.py` | web MAV upload and scan (role mav) |
| `backend/app/filetest.py` | 2.13 administrator's File test: dry run of the transfer checks on one or more uploaded files (2.16: as one transfer), live job API |
| `backend/app/setup.py` | first-run setup API |
| `backend/app/system_router.py`, `sysdiag.py` | system & network console, diagnostics |
| `backend/app/audit.py` | hash-chained audit log, SIEM forwarding |
| `backend/app/admin_guide.js` | administrators' guide, served only by `GET /api/guide/admin.js` |
| `frontend/` | the whole UI: `app.js` (no build step, no framework), `guide.js` (public guide), `styles.css`, vendored fonts, icons, xterm.js, noVNC |
| `system/` | helpers, units, nginx, udev, sysctl, tmpfiles, YARA rules, kiosk screen, deploy scripts |
| `wizard/` | base installer (`installer.py`), classic terminal wizard, self-test |
| `tests/` | pytest suite (simulated drives and engines) |

## A kiosk transfer

1. **Gate (fail-closed)**: enough healthy engines with fresh databases and the deep validator available, otherwise
   nothing starts ("Transfers are paused").
2. **Mount**: the helper sets the block device read-only and mounts it `ro,noexec,nosuid,nodev,nosymfollow` without
   journal replay; encrypted volumes through a read-only device-mapper mapping.
3. **Pre-flight**: junk files are skipped; a file whose format the user's role does not allow is blocked by its name
   alone and never opened (2.8); every other file is identified by its content, not by name (2.12:
   `scanners/filetype.py`: match, harmless rename with a note, other format, damaged, or disguised), with a few files
   read in parallel. Nothing is copied before this. The review screen runs the same check as a live job (below), and the
   worker runs it again right before copying (the drive may have changed).
4. **Per file**, streamed one at a time: copy to scratch with SHA-256 → structure validation (ffprobe for media,
   trailing data) → optional image CDR → scan by every enabled engine in parallel → coverage decision (enough clean
   verdicts, no detection, no engine error) → upload into the destination's hidden `.inflight` folder → read back and
   compare SHA-256. A damaged or other-format file found here is left out and the session goes on (2.12). A software file (2.7) is released only if every engine said clean and its SHA-256 is on
   the approved list for the user's role (`backend/app/software_gate.py`). Since 2.15 any other clean software file
   is **held**: encrypted into `<quarantine_dir>/_software/` with the quarantine vault format, and turned into a
   `software_requests` row only if the transfer completes (a rolled-back transfer deletes it). On approval
   (`backend/app/software_release.py`) a background thread decrypts it, checks the SHA-256, scans it again with every
   engine, writes it through the destination's driver into `<transfer folder>/approved-<code>/` (staged, read back and
   verified like every file, with its own signed receipt) and deletes the held copy. The janitor expires undecided
   requests after 7 days.
5. **Finish**: the signed receipt, `_SCAN_MANIFEST.json` (hash of every file, drive serial, engine database
   versions) with a detached Ed25519 signature, is stored in the database (`transfer_sessions.manifest_json`,
   `manifest_sig_json`) and, only when the destination has `write_manifest` on (2.11; org drives: the setting on
   **Secure org storage**, personal folders: their server destination), also written into the folder; then an
   atomic promote. On malware or a disguised file in strict mode the whole session is
   rolled back (`.inflight` deleted), evidence goes to quarantine and an alert to the SIEM.
6. **Always**: scratch cleanup, unmount, connection close, audit records.

`kiosk-mav-verify` checks a delivered folder against its manifest and the pinned public key. When the folder does not
hold the receipt, an administrator downloads it (`GET /api/transfers/{id}/receipt.zip`, Reports › Transfers ›
**Download signed receipt**) and passes it with `--receipt receipt.zip`.

### Live progress (2.8)

- **Review**: `POST /api/usb/devices/{id}/review` starts a background job (`backend/app/pipeline/review.py`) and answers
  with its id; the screen polls `GET /api/usb/reviews/{id}?since=<seq>` about three times a second. The answer has
  the phase (`walk`, `check`, `done`, `failed`, `cancelled`), exact counters (folders, files found, files to read,
  read, allowed, left out, disguised, system files), the folder or file being read, a file that has been read for
  more than 4 s (`slow_file`), the measured speed and a time estimate only once it is honest (the total is known,
  at least 20 files and 2 s measured). New decisions come with a sequence number; at most 80 per answer, older ones
  are only counted. `POST /api/usb/reviews/{id}/cancel` stops it; a new review by the same user cancels the old
  one. Jobs belong to their user and are kept 15 minutes after they finish. The old one-shot
  `POST /api/usb/devices/{id}/preflight` still works.
- **Start**: `POST /api/transfers/start` with `review_id` and `excluded` (unticked files) takes "every file the
  review allowed, minus `excluded`" (no 10 000-path limit) and does not read every file again; the worker still
  re-checks every file before copying. A missing or old review answers 409 `REVIEW_EXPIRED` (never "the whole drive").
- **Transfer**: every WebSocket / polling message carries `stage` (`prepare`, `list`, `precheck`, `copy`, `content`,
  `antivirus`, `save`, `done`), the engines in use, list and quick-check counts, and the latest 40 decisions of every
  kind (`events`, each with `seq`). Speed and time left count only the scan itself and appear after 3 finished files
  and 3 s. Cancel works while listing and during the quick check too.
- **Screen**: the live panel (`liveBuild`/`liveRender` in `app.js`) and the file-flow picture (`frontend/livescan.js`,
  a plain canvas; every dot is a reported event).

### File test (2.13)

`POST /api/admin/file-test?role=…&destination_id=…` (raw body, name in `X-File-Name`) takes the kiosk's single test
slot, streams the file into `<scratch>/filetest/<id>/drive/` and starts a thread. 2.16, several files: the first
request (`last=0`, optional `count`/`total` checked up front) takes the slot, the next ones add a file to the same
folder (`test_id=…`), the one with `last=1` starts the thread; `MAX_MB` counts all files, `MAX_UPLOADS` limits their
number, a test idle in `upload` for `IDLE_SECONDS` is released by the next `reserve()`. In `open` each dropped file is
walked on its own (`collect_selected_files(drive, [name])`) so every file found knows which dropped file it came from
(`upload` index; a clash of archive folder names gets `-2`); the whole set then goes through the later phases as one
transfer (role quotas included). The result keeps the first file's fields at the top and adds `uploads` (per dropped
file: verdict, counts, paths, per-engine answers via `_engines_of`); the page polls
`GET /api/admin/file-test/{id}` every 0.4 s. Phases: `open` (archives as the role says, `collect_selected_files`
with `quiet=True`), `type` (`evaluate_preflight`), `content` (`validate_media_file`), `antivirus` (each engine's
`scan_many` in parallel within the RAM limit; each engine's row goes `wait` → `run` → `done` when it really does),
`decide` (`evaluate_scan_results`, software approval read-only, CDR). The result lists every file with its outcome
and the rule code that decided (`role_format`, `format`, `other`, `damaged`, `trailing`, `size`, `active_content`,
`software`, `spoof_action`, `malware_action`, `votes`, `scan_error`, `deep`, `junk`, `name`, `unsupported`,
`archive`) plus start problems (`gate`, `dest_off`, `dest_role`, `quota`); the page turns each code into words and a
link to the setting. The folder is deleted when the thread ends; finished results (no file) are kept 15 minutes.

## Roles

`deployment.role` (`kiosk` | `central` | `mav`) is set only by the installer. It decides the packages, the routers
that answer, setup steps, health checks, the admin menu (`KIOSK_NAV` / `CENTRAL_NAV` / `MAV_NAV` in `app.js`), guide
chapters (`roles` on chapters and sections) and search entries.

## Central console and devices

Devices pull: the agent checks in every `agent.checkin_minutes` (5) over mutual TLS, sends facts, receives the
signed desired state (Ed25519, increasing serial) and applies it all-or-nothing against the allow-list in
`central/profile.py`. Lockdown (off / normal / strict) is evaluated on the device by `agent.admin_lockdown_denial`.
Emergency codes are HMACs with a per-device secret and work offline. Since 2.5.3 the facts also carry the hardening
baseline (`hardening.py`) and the hash of the software inventory (`inventory.py`), which the device sends separately
when the console asks; the console's minute timer checks inventories against the uploaded OSV files
(`central/vulndb.py`, `central/vulnscan.py`). Details: [CENTRAL.md](CENTRAL.md).

## Database tables

Roles (`RoleProfile`, `CustomFormat`, `ApprovedSoftware`), users and sessions (`User`, `AuthSession`, `LoginThrottle`, `OidcState`),
engines and destinations (`ScannerEngine`, `StorageDestination`), transfers (`TransferSession`, `TransferFile`,
`QuarantineRecord`), secure storage (`OrgDrive`, `SecureStorageAssignment`), support (`SupportRequest`), audit
(`AuditLog`, hash-chained), central (`CentralGroup`, `CentralDevice`, `CentralConnectCode`, `CentralAlert`,
`CentralCheckin`, since 2.5.3 `CentralInventory`, `CentralVulnFeed`, since 2.17 `CentralNotification`) and MAV
(`MavScan`). 2.17 also adds `ExternalAccount` (two-step sign-in of LDAP and SSO people) and `TrustedPublisher`.

## Added in 2.17

| Part | Where |
| :--- | :--- |
| Signed, complete releases | `system/bin/kiosk-mav-release` (check before anything runs), `scripts/release-sign.py`, `system/release-keys/`; offline package: `scripts/offline-bundle.sh`, `system/deploy/offline-repo.sh` |
| Upgrades from the console | `central/rollouts.py` (order, trial devices, batches, stop at a failure), `central/upgrade.py` (on the device: signed download, start through the root helper, result) |
| Shared setup of a group | `central/shared.py`: roles, destinations, custom formats and antivirus choices, matched by name, never deleted |
| Messages | `central/notify.py`: table `central_notifications` is the queue; retries for a day |
| Backups | `backend/app/backups.py` (schedule, copies) and `system/bin/kiosk-mav-backup` (root: create, encrypt, restore, go back) |
| Name, clock, certificate | `system/bin/kiosk-mav-host`; network, IPv6 and Wi-Fi: `kiosk-mav-netctl` |
| Rebuilt documents | `docclean.py` (Office, PDF, RTF, CSV without active content), next to the photo rebuilding in `cdr.py` |
| Trusted publishers | `scanners/authenticode.py`: offline check of the signature, chain and time stamp; the publisher is pinned with its issuer's key |
| Release from quarantine | `quarantine_release.py` |
| Check only, monthly report | `pipeline/check.py`, `period_report.py` |
| Upload limits before sign-in | `request_guard.py` |
| Pages | `frontend/`: `messages.js` (server messages in both languages), `lists.js` (paged reports), `account.js` (sign-in, users), `reports.js`, `upkeep.js` (backup, name, clock, network), `fleet.js` (console: upgrades, messages, shared setup) |
