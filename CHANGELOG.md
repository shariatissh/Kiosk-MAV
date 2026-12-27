# Changelog

## 2.17.1

- The packages for devices **without internet** (`kiosk-mav-<version>-offline-ubuntu24.04.tar.gz` and `…26.04`) are part of
  the release: building them failed for 2.17.0, which has only the package that needs a network. Every one is now
  installed in a container without a network before it is published, and a second attempt adds a missing one to
  its release.
- Two changes of the settings at the same moment (a console applying its profile while an administrator saves a page) no
  longer undo each other, and a setting that could not be written to the disk is not in use until the next restart either.
- Coming from 2.17.0: no migration, no setting changes.

## 2.17.0

**Everything found in the full review of 2.16.** The numbers are those of the review report (1 to 99). See
[docs/UPGRADE.md](docs/UPGRADE.md#upgrading-to-2170) before upgrading. Migration `0014_v217`.

**Checking files**
- 1: ClamAV said "clean" about files over 2 GB and about files it gave up on after 120 s. It now says so
  (`AlertExceedsMax`, `libexec/clamd-limits`), and such a file counts as *not checked*.
- 2: `a.zip` and `a.rar` in one folder were both opened as `a-extracted` and files got lost; every archive has its own folder.
- 3: an optional antivirus with an old database or a fault no longer counts as a "clean" vote.
- 4, 26: active content in more hiding places (compressed and object-stream PDF scripts, macro files inside documents,
  DDE, remote templates, programs attached to e-mail), read piece by piece instead of 2 GB in memory.
- 11, 45: a missing ffprobe shows as a fault. Videos and 7z/rar archives are opened only inside the sandbox.
- 16 to 18: photo rebuilding keeps every page and frame, accepts harmless wrong extensions, and runs in *File test* too.
- 93: Office, PDF, RTF and CSV files can be delivered **without** their macros, scripts and links instead of being
  refused (a role's choice for active content).
- 97: **trusted publishers**: software with a really verified Authenticode signature needs no approval of its own.

**Transfers and drives**
- Fixed besides the report: files *inside* archives chosen on the review screen were counted but never delivered; FUSE drivers kept the
  drive locked, so ejecting waited 60 s and failed.
- 15, 19 to 25, 27: File test is no longer cleaned away while it runs, long names, cancelling in the queue, the right
  result after a late error, local date in folder names, drives are locked and unmounted at sign-out and when pulled
  out, drives without a serial number cannot become org drives, free space is checked before the start, limits for the
  quarantine and held software, names differing only in case on SMB, reconnecting SMB, empty files.
- 86: **release from quarantine** by two administrators after a new check.
- 92: **check only**, without a transfer.
- 94: `{jdate}`, `{jyear}`, `{jmonth}` and `{time}` in folder names (Persian calendar, local time).
- 96: Android phones and cameras by cable, read-only, off until `kiosk-mav-ctl phones on`.

**Sign-in and security**
- 5, 6, 95: the on-screen keyboard has every symbol, the missing Persian letters and works in number and e-mail
  fields; an eye button shows a password.
- 8, 38: lost phone: ten recovery codes, *Reset two-step sign-in* and `reset-2fa`; a code works once.
- 9, 10, 12, 31 to 33: an LDAP outage is not a wrong password; the forced password change is enforced by the server;
  people are (sign-in method, name); two-step sign-in for LDAP administrators; optional proof of a second step from SSO.
- 28, 44: uploads are refused before they are read; engine details only for administrators.
- 29, 30, 39: the event log notices when its end is cut (signed checkpoint, console alert), a large event no longer
  blocks the SIEM queue, test button, changed limits and addresses are logged.
- 34, 35, 42: a second approver cannot widen the approval; LDAP administrators count; roles and destinations in use
  cannot be deleted silently.
- 36, 37: SSO errors in plain words, bound to the browser. SSO at the kiosk's own screen: `enable-monitor --sso-site`.
- 40, 41, 46: keys only root can write, only external disks can be ejected, installers only over https or with a fingerprint.

**Console**
- 47, 48, 55 to 58: leaving the console resets update sources; emergency codes and check-in during a long download;
  CVSS 4; free space before an engine is installed; damaged reports; device identity replaced in one step.
- 49, 87: **messages** by e-mail, SMS or webhook. 88: **upgrades of every device from the console**. 99: **shared roles,
  destinations and antivirus choices** of a group. Fixed besides: cancelled and stopped transfers were counted as clean.

**Installing and running**
- Found by installing it for real, besides the report: the installer says "running" only after the service and the web
  page answered; the web page also starts where IPv6 is switched off; `--no-usbguard` really leaves USBGuard off (the
  Ubuntu package switched itself on and blocked new drives) and an upgrade does not switch it on; the uninstaller gets
  the rules from before Kiosk-MAV back and moves files delivered to a folder inside `/var/lib/kiosk-mav` to `/srv`
  instead of deleting them; a failed upgrade loses no event and raises no false "event log was cut" alarm; a destination on this computer or on NFS can be under `/srv` or `/mnt` (the
  service could not write there at all).
- 13, 53, 54, 61: `upgrade --force` no longer deletes the running release; rollback checks its target first; old backups
  go; clearer commands. An upgrade no longer switches a kiosk with registered drives back to "any drive".
- 50, 51, 89: **offline and signed releases**.
- 52, 90: **scheduled backups and restore**. 59, 60, 98: **HTTPS certificate, name, time zone, NTP, Wi-Fi and IPv6** from the panel.

**Pages**
- 7, 62 to 79: no false "restarting" screen, phone layout, cards instead of tables, every server message in both languages,
  contrast, texts for each role, question before unsaved changes, paged reports with dates and CSV, upload progress with
  cancel, clear messages where the kiosk's own screen cannot choose files, deleting a stored password, user search and
  editing, focus kept when a drive is plugged in, and the two promises on the screen are kept or gone.
- 91: printable receipt and **monthly report**.

**Guide, documents, tests**
- 80 to 82: new and corrected guide sections in both languages, new pictures, every file in `docs/`.
- 83: tests of the pages in a real browser (`tests/ui`) and a server with example data. 84: CI checks every script and
  fails on vulnerable libraries. 85: the old Podman renderer and the signed policy of 2.0 are removed.

Needs a person: 14 (the ESET licence ends on 2027-01-05) and the release signing key
(`system/release-keys/README.md`).

## 2.16.0

**File test takes several files at once** (Saeed, 2026-12-21: "why does File test accept only one file per run?")
- Why it was one file: only the 2.13 design (one big verdict, one "name says / real content", the raw-body upload
  carried one file). The checks themselves already handled many files (an archive's content, up to 1,000).
- Now one test takes up to **100 files, 500 MB together**: drop or choose several (the box takes many; empty items and
  folders are left out with a message). They are tested together **as one transfer**, as if a user picked them
  together from a drive: the role's file count and total size limits for one transfer apply (start problem `quota`),
  and one file that stops the transfer stops it for all of them.
- Result for several files: the transfer's verdict (worst among the files), how many files get which verdict and
  whether the transfer goes on or stops; **Each file's verdict** lists one row per file (worst first) with a short
  reason; tapping a row opens the same details page as a single-file test for that file (its real type, its
  engines, the rule that decided, what to do) with **All N files** to go back. A clean file in a transfer that stops
  is shown as **Fine** rather than "Transferred". One file still gets the 2.13 screen.
- Same-named files from two folders are both tested (`name (2).ext`); two archives that would open into the same
  folder name stay apart. **Change role or destination** retests the same set of files.
- Upload: the files go one after another to the same address (`POST /api/admin/file-test`); the first takes the
  kiosk's single test slot (optional `count` and `total` refuse a test that cannot fit before a byte is written), the
  next name it (`test_id`), the one with `last=1` (default, so a 2.13 client still works) starts it. A refused file
  ends the whole test. An upload left half way frees the slot after 2 minutes (`IDLE_SECONDS`) and deletes its files;
  **Stop the test** between two files ends it at once. `GET /api/admin/file-test/options` gains `max_files`.
- Result API: `uploads` (one entry per dropped file: name, size, SHA-256, real type, match, archive, verdict, counts,
  paths, per-engine answers), `count`, `total_size`; each entry in `files` names its `upload`. The top-level single-file
  fields stay, describing the first file. Audit: still one `admin.file_test` event per test, now with `files` and
  `count` when there are several names (no hash, no content).
- Guide (fa/en): admin section **file-test** (steps, two new tips, four new troubles, keywords), a new picture
  `admin-filetest-many` and the two existing pictures retaken; the File test word and search entry. Docs: ADMIN-GUIDE,
  ARCHITECTURE, SECURITY, UPGRADE. Tests: `tests/test_v213_file_test.py` (three new tests). nginx unchanged (each file is
  its own request; same location). No settings or database migration.

## 2.15.0

**Software approval redesigned: "hold and release"** (Saeed, 2026-12-20: the approval step for executable files
"has become very stupid; propose a more logical and correct way"; chose the proposal with one administrator by default)
- What was wrong in 2.7: an unapproved software file was dropped and the user had to come back with the drive and
  transfer it again after approval; two administrators were always required (a one-administrator site could never
  bring software; an IT administrator who brought the file needed two others); administrators approved a bare name,
  size and hash without knowing who, why or where; an approval counted for every role forever; nobody was told; and
  it was set up in three places.
- Now a software file every antivirus calls clean and that is not on the approved list for the user's role is
  **held**: encrypted on the kiosk (quarantine vault format) while the rest of the transfer finishes. It becomes a
  request only if the transfer completes. The user gets a **tracking code** (R-xxxxxx) on the result screen and can
  write **why it is needed**; *My transfers* shows its state (waiting, approved and delivered with its folder, turned
  down with the administrator's note, expired).
- New admin page **File protection › Software approval** (was *Approved software*): each request shows who brought it
  and their role, destination and project, reason, real kind, product / version / maker from the Windows version
  resource, the publisher named in the Authenticode signature (read offline, not verified, and said so), every
  antivirus result, history of the same file, the SHA-256 and, for scripts, the first 40 lines. **This once** or
  **this exact file for this role from now on**; **Approve and send**, **Turn down and delete** (with a note for the
  user), **Send again** after a delivery error.
- On the last approval the file is decrypted, its SHA-256 checked, scanned again by every engine with today's
  databases and written through the destination's driver to `<transfer folder>/approved-<code>/` (staged, read back,
  signed receipt naming the approvers). A detection at that moment sends it to the quarantine instead.
- **Approvals per role**: one administrator (default) or two different administrators, set under the role's
  *Software and programs*. The requester cannot approve unless there are not enough other active administrators
  (audited as `software.self_approved`).
- The approved list is per role (`roles_json`); **Add by file code** picks roles and counts at once unless one of
  them needs two administrators. Revoking still takes effect immediately.
- Undecided requests are deleted after 7 days by the janitor (also copies a crash left behind).
- File test: new verdict **Waits for an administrator** for clean software not yet approved for the role.
- Audit: `software.held`, `software.reason`, `software.approved`, `software.self_approved`, `software.delivered`,
  `software.delivery_failed`, `software.delivery_retry`, `software.rejected`, `software.expired`,
  `software.malware_on_release`. Transfer manifest summary gains `held_for_approval_files`.
- Guide (fa/en): admin section **approved-software** rewritten (title *Software approval*), new user section
  **software-wait**, *My transfers*, *My file was left out*, roles and format sections, File test, words, search
  entries. Docs: ADMIN-GUIDE, ARCHITECTURE, ARCHITECTURE-OVERVIEW, SECURITY, UPGRADE, README.
- Upgrade: migration `0013_v215`. Roles that already had software keep two administrators; old open requests are
  closed (no copy of those files existed). See docs/UPGRADE.md.

## 2.14.0

**Engine licences and installers without manual work** (Saeed, 2026-12-20: "the system itself must do this, for
Kaspersky and ESET; I must not be told to hand over a file or do something")
- Kept build inputs are **slots** (recipe `inputs`): an upload replaces only the slot of each file it brings, so a
  new licence never drops the installer. The engine card lists **Files the console keeps** and what is missing.
- **Refresh builds** (`kiosk-mav-engine refresh`, recipe `refresh.sh` for ESET and KESL): a new image from the last
  published one that only runs the vendor's update (and activates a licence the console hands it). No installer,
  no reinstall, no new activation (no licence seat used each night). Scheduled ESET/KESL builds are refreshes; a
  failed scheduled refresh is followed by one full build. New button **Update now**; new route `…/rebuild` builds
  from scratch with the kept files.
- **Licence status** read at every build (`KMAV-LICENCE` lines: ESET `lic -s`, KESL `kesl-control -L --query`) and
  kept with the published engine; the engine card shows Valid / N days left / Ended / Not activated, the end date
  and the vendor's report.
- **Alerts** `engine_licence` 30, 14, 7 and 1 days ahead and after the end (critical from 7 days), opened again at
  each step after an acknowledgement, resolved when the new date is read; also to the SIEM through the audit chain.
- **Next licence** given ahead of time: KESL takes it as its reserve key and switches by itself; for ESET the console
  activates it a day before the end. **New licence** activates a licence at once in a refresh. Without a next
  licence the console refreshes once a day before the end, so a renewal under the same key is read by itself.
- **Installer from the vendor's site** (`central/vendorfetch.py`): ESET's official "latest" address by default,
  changeable (internal mirror) or off; checked (HEAD) before every scheduled build and downloaded only when it
  changed, then a full build. The download shows stage, bytes of total, percent, speed and time left, and has
  **Cancel** (partial file deleted, previous installer kept); size and file type are checked before use.
- **Cancel** for running builds and updates (the build container is deleted; nothing is published).
- Helper operations `engine.refresh`, `engine.cancel-build`; audit `central.engine_licence_set`,
  `central.engine_licence_switched`, `central.engine_licence_reminder`, `central.engine_installer_downloaded`,
  `central.engine_build_cancelled`.
- Guide (fa/en): new admin section **engine-licences**, problem **p-engine-licence**, updated **central-engines**
  (automatic build, Update now, slots, cancel), ESET "not activated" note, two words, a "How do I…" entry and admin
  search entries. docs/ENGINE-CONTAINERS.md: "Licences, installers and refresh builds".
- Upgrade: nothing to do. Kept inputs from 2.13 are read as slots as they are; the first scheduled ESET/KESL build
  after the upgrade is a refresh, and the licence shows after it (or after **Update now**).

## 2.13.0

**File test for administrators** (Saeed, 2026-12-19: approved the mockups; "a file dropped on the admin panel should
show what the kiosk would do with it and why")
- New page *File protection › File test* (kiosk only, after Scan policy, flask icon). Pick a role
  (**Test with which role's rules?**) and a destination (**To which destination?**), drop one file (up to 500 MB).
- The file runs through the transfer's own code in a dry run (`backend/app/filetest.py`): archives opened as the role
  says, quick check (names, role formats, real type against the extension, size limit), deep content check
  (structure, ffprobe, macros), every enabled antivirus and YARA, and the transfer's decisions (scan coverage,
  required engines, approved software read-only, CDR, `malware_action` / `spoof_action`). Start conditions are
  checked too (healthy engines, destination on, destination allowed for the role, role quotas).
- Live screen with the 2.8 live-panel parts: phases (sending, real type and rules, content check, antivirus, verdict),
  the upload bar with speed and time left, an elapsed clock and one row per engine that turns from waiting to
  checking to its answer when that engine really finishes. **Stop the test** at any time.
- Result: a big verdict (Goes through, Will not be transferred, Disguised, Has a virus, Stops the transfer, Ignored,
  The transfer would not start) with one sentence and what happens to the rest of the transfer; real type against
  the extension (= / ≠); each engine with its threat name, database and time; **The rule that decided** with a
  button that opens and lights up that setting (role, scan policy option, approved software, engines, destinations,
  or the guide section); numbered **What to do**; technical details (SHA-256, time, policy values); for an archive,
  every file inside with its own verdict. **Change role or destination** tests the same file again;
  **Test another file** starts over.
- Safety: administrators only; the file is written only to `<scratch>/filetest/<id>/` and deleted when the test ends
  (and at start-up after a restart); one test at a time on the whole kiosk (the page names who is testing);
  nothing is transferred, quarantined, reported as a transfer or requested for approval; the only record is one
  `admin.file_test` audit event (file name, verdict, role, destination). nginx: `location = /api/admin/file-test`
  with `client_max_body_size 510m`. Opening archives can now be done without audit records (`quiet`) for the test.
- Guide (fa/en): admin section **file-test** with two pictures (`admin-filetest`, `admin-filetest-result`), links
  from **content-check**, problem notes (**p-disguised**, **p-format**), a word and a "How do I…" entry; admin search
  finds the page and its fields. Docs: ADMIN-GUIDE, SECURITY, ARCHITECTURE, STATUS. Tests:
  `tests/test_v213_file_test.py`. No settings or database migration needed.

## 2.12.6

**GRUB password in one command** (Saeed, 2026-12-19: not on the test kiosk now, but explain how in the guide, simply,
with pictures)
- `sudo kiosk-mav-ctl grub-password set|status|remove`: asks the password twice (at least 8 characters), stores only
  its PBKDF2 hash in `/etc/grub.d/01_kiosk-mav-password` (user `kioskadmin`), marks the normal Ubuntu entries
  `--unrestricted` so the kiosk still starts by itself, keeps the Advanced options submenu (recovery mode = root
  shell) and the GRUB console behind the password, backs up `/etc/grub.d` and `grub.cfg` first, and puts everything
  back if `update-grub` fails or the normal entry would need a password.
- Guide (admin, fa/en): new section **GRUB password: stop changes to the boot settings** with two pictures (the
  command, and what start-up looks like), test step, forgotten-password and failure answers. The kiosk screen test's
  warning names the command. Docs: SECURITY, ADMIN-GUIDE.

**Fixes found by the after-reboot check on the test kiosk and the console (2.12.2 installed)**
- **Engines prove themselves after every start.** About two minutes after a reboot Kaspersky called a clean file
  "infected" while it was still loading. `PackScanner` now scans a clean test text file first whenever an engine's
  socket is new (path, inode, mtime: a new socket per container start); until that comes back clean every scan is an
  error "Engine Pack X is still starting" (fail-closed: files "won't transfer", never quarantined). Retried every 5 s
  for up to 120 s (`KIOSK_MAV_ENGINE_READY_WAIT`). Engine errors or no answer are not delayed. Tests:
  `tests/test_v2126_engine_ready.py`.
- **Kernel settings stay after a reboot.** The sysctl file is now `/etc/sysctl.d/99-zz-kiosk-mav-hardening.conf`
  (read last): as `80-...` Ubuntu's `99-protect-links.conf` put `fs.protected_fifos` back to 1 at every boot. The
  installer and `kiosk-mav-ctl harden` remove the old file and switch off Ubuntu's crash reporter (apport), which
  set `fs.suid_dumpable=2` at every start. Rollback restores the old file; apport stays off (turn it on with
  `sudo systemctl enable --now apport` if wanted).
- **host-check "program code writable" false alarm.** As root (`sudo kiosk-mav-ctl host-check`) `os.access` is
  always true; the check now reads owner, group and mode for the service account.
- Guide (fa/en): user "My file was left out" answer for "still starting"; admin engine-containers trouble entry and
  two hardening tips. Docs: SECURITY, ENGINE-CONTAINERS, UPGRADE.

**Complete architecture overview** (Saeed, 2026-12-13: one clear, accurate picture of the current version for the kiosks,
the central console, the link between them, data flows, network, engine containers and the container management)
- New `docs/ARCHITECTURE-OVERVIEW.md` (Persian, Mermaid diagrams, shown on GitHub) and `docs/architecture-overview.html`
  (one offline file, coloured SVG diagrams, right-to-left, light and dark). Both are built from one source by
  `python3 scripts/architecture-overview/build.py`; every statement is taken from the code and the other documents of
  this version, and the page lists what does not exist (Podman, an image registry, Ansible) and what is not tested yet.
- `docs/ARCHITECTURE.md` and `docs/README.md` point to it; `ARCHITECTURE.md` no longer says the engine runtime is Podman.
- Documentation only: no behaviour, screen or setting changed, so the in-app guide needs no change.

## 2.12.5

**Every video was refused as damaged on real kiosks** (Saeed, 2026-12-19: four good videos in the test kiosk's
quarantine with "Invalid or corrupted video container (ffprobe failed): bwrap: Can't mount proc on /newroot/proc:
Operation not permitted"). Reproduced on the kiosk: ffprobe runs inside bubblewrap with a fresh `/proc`, but
kiosk-mav.service has `ProtectKernelTunables=yes`/`ProtectKernelLogs=yes`, which lay read-only parts over the
service's `/proc`, and the kernel then refuses a new proc mount. The start-up sandbox check did not mount `/proc`, so
it reported "bubblewrap sandbox active" while every real run failed. The four videos (h264 + aac, SHA-256 matching
the quarantine records) open fine with ffprobe in a working sandbox.
- `sandbox.py`: the check uses the same mounts as a real run; when `/proc` is refused, the sandbox runs without it
  (ffprobe and 7-Zip do not need it); no network, read-only `/usr`, no capabilities and the namespaces stay. Health
  detail says "without /proc". 7z/rar/AES-zip archives (same sandbox) are fixed too.
- `validator.py`: when bwrap itself fails, the video is "could not be verified" (unverifiable), not "damaged".
- Guide (Persian and English): Quarantine trouble entry. Tests: `tests/test_v2125_sandbox_proc.py`.
- Files already refused: transfer them again after the upgrade.

## 2.12.3

**Scan groups start small and grow** (Saeed, 2026-12-14, after testing 2.11.1 on the test kiosk: "slow at the start,
faster after"; groups should grow step by step with size, time and count). In 2.11.1 the first group waited for up to
64 files or 15 s of copying before ESET's 5 s start, so the first verdicts came late. Now the first group closes at
8 files, 32 MB or 3 s of copying and each next group doubles (16/64 MB/6 s, 32/128 MB/12 s, then 64/256 MB/15 s);
the disk-based byte limit still applies to every group. Engines that do not check groups still get one file at a
time.
- Measured on the test kiosk with 2.11.1 (ESET rebuilt): 20 small files 108.4 s one by one -> 5.1 s in a group;
  62 files (53 MB) 317.5 s -> 7.4 s; the install self-test's mixed group named only the EICAR file.
- Guide (Persian and English): scan screen, engine containers scan-speed step, "Checking files is very slow" tip.
- Docs: ENGINE-PACKS.md. Tests: `test_groups_start_small_and_grow`, pipeline grouping case `[1, 2, 2]`.

## 2.12.2

**What a reboot of the test kiosk and console showed** (Saeed, 2026-12-19: "fix every fault you see, reboot, and check
that everything is right; check that the status checks actually work")
- **Engine containers did not come back after a reboot.** `/run` is emptied at boot, the pack's socket folder
  (`/run/kiosk-mav-engines/<pack>`, the container's disk device source) was gone and Incus refused to start the
  container ("Missing source path"): after every reboot the kiosk had no container engine. `kiosk-mav-engine`
  now keeps `/etc/tmpfiles.d/kiosk-mav-engines.conf` (one line per installed pack, written at install/remove/prepare),
  `start`/`restart`/rollback create the folder first, and the installer/upgrade runs the new `kiosk-mav-engine
  prepare` (folders + starts a `current` container that is down) and removes the hand-made workaround file
  `/etc/tmpfiles.d/kiosk-mav-engines-local.conf`.
- **CVE-2026-98232 (USB2Shell) was reported on patched Ubuntu kernels** (kiosk 7.0.0-48 on 26.04, console 6.8.0-155):
  Ubuntu lists the fix by its patch title ("scsi: core: Validate MODE SENSE lengths in scsi_cdl_enable()") without the
  CVE id. The title is matched too, and the kernel package number is compared with the first fixed one per release
  (24.04: 6.8.0-149, 26.04: 7.0.0-42). Health was "degraded" for nothing.
- `kiosk-mav-ctl host-check` stopped with "Secrets file is encrypted but no key is available": it now needs sudo and
  gets the vault key like the service; the USB advice is printed on kiosks only (health already said n/a elsewhere).
- `kiosk-mav-ctl selftest` stopped at the secure org storage destination (it belongs to a signed-in user) before
  showing its table; it now shows N/A for it, and for engines/destinations/USB on a central console instead of FAIL.
  One broken destination no longer hides the other checks.
- Test date bomb: the console vulnerability test used a fixed feed date and failed two weeks later.
- CI: ShellCheck 0.12 (SC2337) flags `cmd | grep -q` under `pipefail` (grep may exit before the writer finishes and
  the pipe then fails): the six places now feed grep with a here-string (dpkg status in the installer, the upgrade's
  health wait, the kiosk's snap check and group check, `kiosk-mav-ctl central-port`'s ufw hint). main was red since.
- Guide (admin): engine containers trouble "After a reboot an engine container is not running", kernel article tips;
  `sudo` added to host-check commands. Docs: SECURITY, ENGINE-CONTAINERS, ADMIN-GUIDE, CENTRAL.

## 2.12.0

**Precise disguised-file detection** (Saeed, 2026-12-14: detection of disguised files was inaccurate and called many
genuine files disguised; asked for a professional, near error-free solution)
- Measured first: on a corpus of real files (ffmpeg, LibreOffice, Pillow, python-pptx) 2.10.2 called 22 of 79 genuine
  files and 30 of 33 harmless renames "disguised", and one disguised file stops the whole drive by default. Causes:
  libmagic guesses (a .txt with Python code = "script"), case-insensitive signatures ("Mzansi…" = EXE, "BZh…" = bzip2),
  strict text rules (UTF-16 without BOM, Ctrl-Z, ANSI colours, JSON with comments), every trailing byte = polyglot
  (Samsung/Google motion photos, WAV ID3 chunks, AVIs over 1 GB, mailer bytes after a PDF), fixed Office part names
  (word/document2.xml), ODF `mimetype` order, the zip-bomb ratio on small members, and every content/extension
  difference treated as an attack (PNG named .jpg, docx named .doc, bank HTML/CSV exports named .xls).
- New `scanners/filetype.py`: **identify** what the bytes really are (strong signatures, ZIP/OLE refined by inner
  structure, careful text detection), **decide** what a difference means (match / harmless: checked as the real
  format and transferred with a note / other format: left out / damaged: left out / disguised: quarantine and
  `spoof_action`), and **inspect what follows the end** of a file (known camera and media data accepted, programs,
  archives, documents and scripts glued after it = polyglot, unknown data ≤ 64 KiB noted, more = damaged when
  `reject_trailing_data` is on).
- JPEG read like every viewer reads it (Saeed, 2026-12-14: a photo saved from Telegram still failed): stray bytes
  between segments are skipped, and a picture without the 2-byte EOI end marker (messengers, editors, a save cut off
  inside the image data) is transferred with a note instead of being called damaged. The image data of such a file is
  searched for programs, archives, documents and scripts, since glued data would hide there (= disguised).
- Equivalent extensions: a role that allows .jpg also allows .jpeg/.jpe/.jfif (also .tif/.tiff, .aif/.aiff,
  .mpg/.mpeg, .yml/.yaml, .heic/.heif and a few engineering/science pairs). The format picker lists them in the
  tooltip and finds them by search; .jpe and .jfif are not separate formats.
- Damaged and other-format files found during the transfer no longer abort it (audit `transfer.file_not_transferred`).
- Review screen: a note under harmless renames ("Really a PNG image; checked as what it is, and safe"), a "wrong name,
  but safe" counter, and **disguised / damaged / another format** tags on files that will not be transferred. The live
  feed and the file-by-file report show the note; the manifest stores it as `content_note`.
- Scan policy: the trailing-data switch is now **Reject large unknown data after a file's end** (glued programs,
  archives and scripts are always disguised).
- Tests: `tests/filetype_corpus.py` + `tests/fixtures/filetype/` (real files) and `tests/test_v212_filetype.py`
  (every case must get the expected verdict; prints the error rate). Older tests updated where the verdict is now
  damaged/other instead of disguised.
- Guide (fa/en): user sections **p-renamed**, **p-damaged**, updated **p-disguised**, review steps and troubles, words;
  admin section **content-check**, notes, policy and custom-format texts. Docs: SECURITY, ARCHITECTURE, ADMIN-GUIDE,
  USER-GUIDE, CONFIG, STATUS, FA-STYLE glossary. No settings or database migration needed.

## 2.11.1

**Scanning was unusably slow: ESET started once per file** (Saeed, 2026-12-14: "how long can streaming a file into a
container take?"). Measured on the test kiosk with a read-only probe: streaming a file to an engine container takes
1-2 ms for 1 MB and under 30 ms for 20 MB; ClamAV and Kaspersky about 70 ms a file; YARA about 6 ms; but ESET's
command-line scanner `cls` 5.1 s every time it starts (it reports "Scan time: 0 sec"), the same for one file, four
files or a folder. A transfer of 62 files (7.2 MB) took 5 min 20 s, 317 s of it ESET. CPU 94% idle, 12 GB free.
- **Files reach the engines in adaptive groups** (Saeed: large photos and videos must not fill the kiosk's disk; make it
  adaptive): groups are built only when an active engine starts once per group (ESET; shim feature `one_start`),
  otherwise every file is its own group as before. A group closes at whichever comes first: 64 files, 256 MB, a
  quarter of the scratch folder's free space, half of the room left below the policy's scratch usage limit (measured
  again for every group), or about 15 s of copying from a slow stick; a larger file is a group of its own. Group files
  are deleted as soon as the group is saved (and inside the ESET container right after the scan). Files are
  still copied and content-checked one by one, then every engine checks the group, then each file is decided and
  saved in order. Every file keeps its own verdict and its own result row.
- **Shim protocol `scan_batch`** (`kmav-shim/1`, additive, announced as `features` in the version reply): several
  files in one request. The ESET recipe gets `--batch-command` (`kmav-scan --batch`): one `cls` run per group; a group
  answer is taken only when `cls` counted every file and found nothing, or named each detection for exactly one file;
  otherwise the shim rescans those files one by one. Older images (no `scan_batch`) keep working file by file.
- ESET installed on the kiosk itself (`engine_type eset`) checks groups with one `cls` run the same way.
- **Kiosk disk** (Saeed: "why does the kiosk's disk keep filling?"): measured read-only on the test kiosk, 32 of 98 GB
  used, transfer folders empty (scratch 16 KB, staging 844 KB, quarantine 12 KB), no steady growth (86 KB a minute of
  logs). The engines took 15 GB: on Incus' `dir` pool each container is a full copy of its image, and the image was
  kept next to it. Engine images are now deleted once their container exists; per engine the disk keeps the running
  container and the previous one for rollback.
- Kaspersky container log flood: KESL's wdserver checks ~10 times a second whether processes exist (`kill(pid, 0)`);
  AppArmor refused each check and logged it (147,000 lines, ~100 MB of kern.log + syslog a day on the test kiosk).
  Engine containers now allow only that harmless signal (`signal (send) set=(exists)`); applies to containers
  created by 2.11.1 (the next install of each engine).
- Install self-test of a new engine image also sends `[clean, EICAR, clean]` as a group when the shim supports it.
- Reports › File checks: each engine's details (for example "checked together with 12 other file(s)") show under it.
- To take effect for the ESET container: upgrade the console and the kiosk, then build ESET once more on the console.
- Guide (fa/en): new problem article "Checking files is very slow", scan-speed notes in Engine containers and ESET,
  the live scan screen's groups. Docs: ENGINE-PACKS (protocol), ENGINE-CONTAINERS (recipe, self-test). Read-only probe
  used for the numbers was run by hand and is not shipped.

## 2.11.0

**No more unexplained .json files next to the user's files** (Saeed, 2026-12-14: two json files were copied next to
every transfer, useless and confusing for photographers, camera crews and office staff)
- The two files are the transfer's **signed receipt**: `_SCAN_MANIFEST.json` (every file with its SHA-256 and each
  antivirus verdict, the USB drive's serial, the operator, the policy and the antivirus database versions) and
  `_SCAN_MANIFEST.json.sig` (the kiosk's Ed25519 signature over it). They let an archive prove with `kiosk-mav-verify`
  that the files were not changed or added to after the scan.
- Writing them next to the files is now a per-destination switch, **Also save the signed receipt next to the files**
  (Destinations › Edit), **off for new destinations**. Org drives have one switch under **Secure org storage › Signed
  receipt**; personal folders follow their server destination. Changes are logged (`admin.destination_updated` with
  `write_manifest_was`, `admin.secure_storage_settings`).
- **Upgrade: no hidden change.** Destinations that exist when you upgrade (and org drives, if used) keep writing the
  receipt until an administrator turns it off (migration `0012_v211`). See docs/UPGRADE.md.
- The receipt is always kept on the kiosk: **Reports › Transfers › Download signed receipt** (zip, administrators only,
  logged as `transfer.receipt_downloaded`). The transfer details show whether it is also in the destination folder.
  `kiosk-mav-verify --receipt receipt.zip` checks a folder that does not hold it. The manifest records
  `destination.receipt_in_folder`.
- Guide (fa/en): destinations, secure org storage, reports, the user's "My secure org storage" and the glossary; new
  problem entry "Two .json files next to the transferred files".

## 2.10.2

- Central console, engines: the automatic build hour shows the console's time zone (servers often run UTC). Guide (fa/en) updated.
- Engine details (kiosk): the command and log outputs were squeezed to a single clipped line in the sheet; every
  block in a sheet now keeps its height and the sheet itself scrolls.

## 2.10.1

**Troubleshooting engine containers from the panel** (Saeed, 2026-12-13: a way into each engine for status and
troubleshooting, command and web; nothing hard-coded for one vendor, and the engines' settings must stay consistent)
- **⋯ › Details and troubleshooting**: health, RAM/CPU/processes, no network card, the kmav-shim service, the last 200
  log lines and the engine's own status commands, read inside the container (`kiosk-mav-engine diag`, helper op
  `engine.diag`).
- **⋯ › Terminal inside the container**: the admin terminal (same gates: root's flag, kiosk screen only, password again,
  audited) opens `incus exec <container> -- bash -l` instead of a login prompt.
- Each recipe declares `diag` (status commands) and an optional `web` (scheme, port, path); the build writes them to
  `/etc/kmav/engine.json` in the image. Per engine, the administrator can replace them (**⋯ › Status commands and web
  UI…**); stored next to the engine row, never touching scan settings. Opening a vendor web UI in the panel follows.
**A tidy Antivirus engines page** (Saeed, 2026-12-13: the kiosk's engines page was cluttered and confusing)
- One list, one row per engine: name, state, an Advisory label when not required, one short line (where it runs,
  database, when updated) and only when something is wrong one orange line with one button that fixes it.
- Tap a row for **Details** (role, runtime, version, database, update source, container serial and RAM, previous
  version, digest, database slots). The ⋯ menu is grouped: check/test, database, container, settings, delete.
- Container engines are no longer listed twice (the separate "Engine containers" section is gone; bundles without an
  engine row still show in the list). **Install a bundle (.kmavengine)** moved to the page header.

**Build progress and automatic builds** (Saeed, 2026-12-13: a manual build must show its steps so it never looks stuck;
agreed to scheduled builds)
- `kiosk-mav-engine` writes `<folder>/.progress.log` as it goes (its own steps, the recipe's `KMAV-STEP` lines and every
  line the vendor installer prints, streamed). The console's engine page shows **Build steps** live (every 4 s):
  finished steps, the running one, elapsed time, the time of the last output and the last lines.
- **Rebuild automatically with a fresh database**: per engine, an hour (console clock) and an interval (1-14 days).
  ESET, Kaspersky and Defender reuse the files of the last manual build (kept under `central/engines/inputs/<pack>`,
  0600, replaced by each manual build, removed with the engine). A scheduled ClamAV build whose daily database did not
  change publishes nothing.
- ClamAV from the official image: the image is pushed on releases, so its databases were two weeks old; freshclam now
  runs inside it first (the image's databases stay when the ClamAV mirror refuses).
- KESL in a system container: setup no longer refuses (its fanotify checker answers "available" only during setup);
  File Threat Protection stays stopped and off at start; databases are checked before the image is made.
- KESL on Ubuntu 26.04 (kernel 7): KESL reads the namespaces of the processes in its own container, which the
  container's AppArmor profile refuses there, so KESL never answered and the install self-test failed. A pack's
  recipe can now ask for read-only ptrace (`"container": {"ptrace_read": true}`, KESL only); it travels in the signed
  manifest and is applied to that pack's container alone. The scan adapter also waits for KESL right after a start.
- A bundle that failed to install is no longer downloaded again at every check-in: the same bundle is tried again
  after 24 hours or right after the kiosk is upgraded; a new build is tried at once.
- Builds: the build folders are handed back to the service so they are cleaned up; ESET's module update has a time
  limit, and an optional modules.tgz (ESET's signed em*_64.dat from any updated ESET for Linux) seeds the
  modules so the build fetches only the changes instead of ~500 MB; a build without a detection engine fails clearly; KESL autoinstall gets `GROUP_CLEAN` and server mode. Guide (fa/en) updated.

## 2.10.0

**Antivirus engine containers with Incus, phase 1: ClamAV, YARA, ESET, Kaspersky, Microsoft Defender** (Saeed,
2026-12-13: every engine containerised for no interference, one structure and unified management; real-time
protection not needed, the kiosk hands the engine a file and gets the answer; Incus)
- Each engine runs in its own Incus system container (Ubuntu 24.04 + systemd + the vendor's own package, real-time
  protection and every other module off): no network device, unprivileged, memory/CPU/process limits from the signed
  manifest, only the socket folder shared. The 2.6 Engine Pack contract, `kmav-shim/1` and `PackScanner` are reused;
  Incus replaces the planned Podman/Quadlet runtime.
- New root tool `kiosk-mav-engine` (helper ops `engine.install|rollback|ctl|status|build|fetch-clamav`): imports an
  image only when its SHA-256 equals the signed digest, checks the signature again as root, starts the new container
  next to the current one and switches only after health + EICAR/clean self-test, otherwise starts the current one
  again; keeps the previous container for one-click rollback. The shim reports the fingerprint the container was
  really created from.
- Engine bundle `.kmavengine` (manifest + signature + image). Kiosk: **Antivirus engines › Engine containers**
  (install by hand, self-test, restart, rollback, stop/start, remove); the engine row is created automatically.
- Central console: **Devices › Engine containers** builds each engine from its recipe (`system/engines/<pack>`) in the
  background with a build log, signs it, offers it after each check-in (devices that run it; optionally every
  device), and lets it be downloaded. ClamAV databases from the official `clamav/clamav` image on Docker Hub (Incus
  6.3+), from the console's .cvd files, or uploaded. Recipes for ESET (installer + .lf/key), Kaspersky (.deb +
  key, autoinstall with protection off) and Defender (onboarding script, passive, no eBPF).
- Shim: `--socket-mode`; the clamd driver falls back to `PING` when clamd's `VERSION` is disabled.
- Install: Incus from the Ubuntu archive when missing (skopeo, umoci on a console); uninstall removes the engine
  containers; nginx allows the large uploads.
- Tested on the test VM (Incus 7.0 LTS): ClamAV 1.5.5 and YARA 4.5 built, installed, upgraded (35 s), rolled back
  (19 s); EICAR caught, clean file clean, no network in the containers. ESET, Kaspersky and Defender recipes wait for
  their installers and licences to be validated.
- Guide (fa/en): new "Engine containers (Incus)", "Building engine containers", "An engine container does not install
  or run"; "Engine Packs" updated. Docs: ENGINE-CONTAINERS.

## 2.9.2

**ESET for Linux: update sources and update packages** (Saeed, 2026-12-12: build `.kmavpack` for ESET like ClamAV and
Kaspersky)
- ESET gets the five update sources: vendor servers, company mirror (ESET Mirror Tool / ESET Bridge), ESET PROTECT,
  offline package, central console. The root helper changes ESET's own update server setting
  (`Updated/Servers/Primary|Secondary`) through `cfg --import-xml`, reads it back, and keeps ESET's original values to
  put them back when vendor or ESET PROTECT is chosen again (`/var/lib/kiosk-mav-eset/source.json`).
- ESET for Linux updates only over HTTP, so an offline or central package is copied to `/var/lib/kiosk-mav-eset` and
  served by nginx on `http://127.0.0.1:8447/eset` (loopback only); if ESET refuses it, the previous package is served
  again. Port 8447 is reserved (not usable as the console's agent port).
- Packages: `update.ver` must be at the top (Mirror Tool's `mirror/eset_upd/LinuxServer`). `kiosk-mav-avpack build
  --engine eset`, and **Antivirus updates › ESET › Build a package** on the console, which finds the LinuxServer folder
  in a whole Mirror Tool output.
- Clear messages for: ESET refused the package, the local update address does not answer, ESET kept its setting (ESET
  PROTECT policy). `uninstall.sh` gives ESET its own update server back.
- Guide (fa/en): "ESET for Linux", "Antivirus update source" and "Antivirus updates from the console". Docs: AV-UPDATES,
  UPGRADE, STATUS.

## 2.9.1

**Central console: a new monitoring dashboard** (Saeed, 2026-12-13: the 2.8.8 dashboard was hard to read and not
useful; a clear, professional one)
- **Monitoring › Dashboard** rebuilt (`central/dashboard.py`): period **24 hours / 7 days / 30 days** and a group
  filter, refreshed every minute.
- **Right now**: devices in contact out of all, with online and ready / online but not ready / offline / shut down /
  not yet seen; each one filters the list below.
- Four cards for the period, each compared with the period before: availability (with a trend line), outages and
  total time out of contact, unexpected shutdowns and service crashes, transfers and transfers with a threat.
- **Device status history**: one strip per device, one cell per hour / 4 hours / day in the viewer's own clock
  (in contact, not ready, partly out, out, shut down on purpose, not connected yet), details on hover, devices with
  problems first.
- Availability no longer counts time a device was shut down on purpose (a reboot or service stop only up to the
  offline delay); check-ins are counted per slice in SQL.
- A stacked transfers chart with axes and details on hover, and the incidents of the period.
- Fixed: a merge-conflict marker left in `styles.css` since 2.8.0 dropped three CSS rules (the old dashboard's chart,
  the live panel card and the risky-format chip); a test now refuses conflict markers anywhere.
- Guide (fa/en) "Monitoring" rewritten for the new dashboard (steps, availability, example, troubleshooting);
  admin search finds the dashboard, events and transfer reports tabs. Docs: CENTRAL, UPGRADE, STATUS.

## 2.9.0

**Central console: build antivirus update packages in the panel** (Saeed, 2026-12-12: build `.kmavpack` from the
console UI; until now only the `kiosk-mav-avpack` command line could)
- **Antivirus updates › Build a package** for ClamAV (`.cvd`/`.cld`/`.cud`, header checked, `daily` required) and
  Kaspersky KESL (an update folder picked in the browser, or one `.zip` / `.tar` / `.tar.gz`), with upload progress.
- Files are checked by the kiosk's own package rules before signing (names, depth, at most 50,000 files and 3 GB;
  links, special files, absolute paths and `..` refused, also inside archives). Signed with the console key.
- **Send to the connected devices** and/or **Keep for download** (the last five) for kiosks and file check servers
  that are not connected; the console's public key is shown with a copy button for their `fleet.trusted_public_keys`.
- nginx: `/api/central/updates/build` takes up to 3 GB. Audit: `central.avpack_built`, `central.avpack_downloaded`,
  `central.avpack_build_deleted`.
- Guide (fa/en): "Antivirus updates from the console" has the builder steps, rules and troubleshooting. Docs:
  CENTRAL, UPGRADE, STATUS.
## 2.8.9

**Central console: support requests from kiosks and a fast command channel** (Saeed, 2026-12-12: kiosk support
requests visible and alerted on the console; one click to open the kiosk's panel and to start a remote session)
- **Support requests** reach the console within seconds: the device pushes them when one is made, cancelled or
  handled and after every check-in (`POST /api/agent/v1/support`, table `central_support`). New page **Support
  requests** (Waiting / History) and a **Support** tab on the device page; the `support_waiting` alert now names the
  user, the message and the time. **Done** on the console closes the request on the device too.
- **Command channel**: each device keeps one long poll open on the existing mTLS agent port
  (`GET /api/agent/v1/commands`); the console answers it as soon as something is queued, so commands arrive in a second
  or two, and the console still never connects to a device. Commands: check in now, start / end a remote session,
  handle a support request. Unanswered commands expire after 2-3 minutes. Results come back on
  `POST /api/agent/v1/commands/{id}` (table `central_commands`).
- **Remote session from the console**, with the rules of the device's own Support page (root's switch on the device,
  only the administrator's computer, time-limited, kiosk banner, the user can end it). Browser viewer through the
  device's own panel (`https://<device>/#support` opens straight on Support); VNC app with a one-time password shown
  once to the administrator who asked.
- Guide: new topic "Kiosk support requests and remote help" (fa/en); Support, Alerts updated. Docs: CENTRAL, UPGRADE,
  STATUS.
## 2.8.8

**Central console: monitoring of power, availability and transfers** (Saeed, 2026-12-12: separate alerts for a clean
shutdown, a power cut, a reboot, a lost connection and coming back; transfer reports from kiosks on the console; one
fleet dashboard)
- **Power events** from the device (`central/power.py`): reboot / power off / service stop is reported to the console
  right away; a power cut, hard reset, freeze or service crash is found at the next start from the kernel boot id and a
  per-minute alive marker (like Windows event 6008), with the down time; time the console could not be reached is
  reported when it can be again. Events wait on the device (at most 100) and are never sent twice.
- **Console**: device timeline (`central_events`), new state **Shut down** (a device that said it powers off raises
  the info alert "The device was shut down" instead of the critical "offline"), "did not come back after a restart",
  alerts `unexpected_shutdown` and `service_crash`, "back online" with how long it was away.
- **Transfer reports** (`central/reports.py`, `central_transfers`): finished transfers with user, project,
  destination, drive, counts, size, and the stopped files with threat names, engine and SHA-256; console setting
  **Transfer reports from kiosks** full / anonymous / off (the console also drops names if set to anonymous), kept
  **report_days** (180). File contents are never sent.
- **Monitoring page**: dashboard (states, unexpected shutdowns, transfers and threats, 14-day chart, availability over
  24 h / 7 days per device, latest events), Events tab with filters, Transfer reports tab with search, details and
  CSV export; the device page gets Events and Transfers tabs; the kiosk's Central console page shows what it reports.
- Migration `0010_v288`. In-app guide (fa + en): new topic "Monitoring"; console settings, alerts and the kiosk's
  connection topic updated. Tests: `tests/test_v288_monitoring.py`.
## 2.8.7

**Central console: a full page per device, and per-setting inheritance from the group** (Saeed, 2026-12-12: a page per
device instead of the pop-up; group settings inherited, changing one asks to break the inheritance, the page says
"inherited from group X", and a way back; like ESET PROTECT / KSC)
- **Device page** with **Summary**, **Settings**, **Antivirus** and **Alerts** tabs, **Back** to where it was opened
  from; the security sheet, emergency code, re-apply and remove are on the page.
- **Settings tab**: every manageable setting with its value and source (**From group "X"**, **Set on this device**,
  **Local**, **Not managed**), filters (All / Managed / This device only). **Change…** on an inherited setting first asks
  to change it for this device only; then a value for this device or **Local**. **Use the group's value** and **All
  back to the group** undo. Lockdown and "put local changes back automatically" can differ per device too.
- Groups list and group page name the devices with own settings; the devices list shows "N own setting(s)".
- Backend: `central/inherit.py` (same allow-list as group profiles), `GET/PUT /api/central/devices/{id}/settings`,
  `POST …/settings/reset`, audit `central.device_setting`; the signed state carries group + overrides, so devices need
  no change. **Migration** `0009_v287`: `central_devices.overrides_json`.
- In-app guide (fa + en): new topic "One device's settings: inherited from the group or its own"; the devices and
  lockdown topics describe the page. Tests: `tests/test_v287_device_settings.py`.

## 2.8.6

**Central console: connect codes have a history** (Saeed, 2026-12-12: used codes looked "ready", there should be a
separate history)
- **Devices › Connect codes** has two lists: **Codes waiting to be used** (only codes that still work, with the time
  left, **Cancel** and a new **Cancel all waiting codes**) and **Code history** (used, expired, cancelled). The status
  "Ready" is now "Waiting", and an expired code is moved to the history at once.
- A used code names its device (opens the device) and that device's state now; **Has not checked in yet** shows a
  device that was registered but never received the answer. Cancelled codes show who cancelled them.
- A code tried after it closed (used, expired, cancelled) is counted on its row with the last time and address;
  the audit event `central.connect_refused` now names the code.
- API: `GET /api/central/connect-codes?scope=active|history|all`, `POST /api/central/connect-codes/cancel-open`.
- **Migration** `0008_v286`: `central_connect_codes.closed_by`, `closed_at`, `late_tries`, `last_try_at`, `last_try_ip`.
- In-app guide (fa + en): the connect topic explains both lists, the tries note and the "wrong, expired or already used"
  message. Tests: `tests/test_v286_connect_codes.py`.

## 2.8.5

**Kiosk: one settings layout for every antivirus** (Saeed, 2026-12-12: the base settings should be the same for every
engine, for example whether it is required, which he could not find for ESET; the rest in a separate tab or a folded
`Advanced settings`, and the standard documented)
- **Base settings tab**, the same for every engine: name, on/off, **Role in the decision** (Required / Advisory, two
  explained choices instead of a switch), time limit, oldest database allowed, largest file and, new in the panel,
  **what happens to a bigger file** (`oversize_policy`, which the API had but the panel never showed), and the update
  source for ClamAV and KESL.
- **Engine tab** (e.g. `ESET settings`): the settings an administrator decides on top, the rest under a folded
  **Advanced settings** with a count; options that do not apply are hidden (`show_if`: the clamd port only in TCP mode,
  ESET archive depth only when archives are scanned). Every field of every preset now has a Persian label.
- A **Settings** button next to each engine (it was only in the Manage menu as `Edit`).
- **The standard** is [docs/ENGINE-SETTINGS.md](docs/ENGINE-SETTINGS.md); `presets.check_standard()` enforces it and
  `tests/test_v285_engine_settings.py` runs it on every preset and changes the base settings of ESET, KESL, ClamAV and
  ICAP the same way.
- In-app guide (fa + en): the engines topic, the ESET topic and the glossary describe the two tabs; the glossary entry
  for Advisory is corrected (an advisory engine's `infected` still keeps the file out).

## 2.8.4

**Central console: the vulnerability database downloads and uploads are usable with real files** (Saeed, 2026-12-12:
the OSV download showed no progress, stage or error, the separately downloaded files failed with HTTP 413, and the
automatic download had to be a choice "like Windows Update")
- **HTTP 413 fixed.** nginx gave `/api/central/security/feeds` the 2 MB default; it now has the same 3 GB limit and
  streaming as the antivirus package uploads. The page sends the file as the raw body with a progress bar (percent,
  speed, time left, then "the console is checking the file"); the backend streams it into the feed folder instead of a
  multipart copy in `/tmp`, checks the free space from `Content-Length` first (HTTP 507) and still accepts multipart.
- **Background download with progress.** "Download now" no longer holds the request for minutes: one background job
  with stages (checking disk space, connecting, downloading, reading, preparing the database and re-checking devices),
  bytes, speed, time left, file *n* of *m*, Cancel, and a readable error per source (no access/DNS/firewall, timeout,
  HTTP status, disk). The last result stays on the page. The monitor's minute timer is no longer blocked by a download.
- **Three update modes** (`central.vuln_update_mode`, replaces `vuln_online_refresh`): Off, Check and notify only
  (HEAD request every `vuln_check_hours`, info alert `vuln_feed_update`, download on a click) and Download and apply
  automatically. A source is downloaded again only when its file changed and is at least 12 hours newer than the loaded
  one; the row's Download button forces it. The last check is kept on disk (`vulnfeed/online.json`), so a restart does
  not download again.
- **The page shows what is loaded and what is published** per source: newest change, load time, size and records on
  the console; Last-Modified and size on the server; status Up to date / Update available / Download failed / Could not
  check; last and next check; free disk space.
- **Console disk alert** `console_disk` (warning under 10 % or 2 GB free, critical under 3 % or 512 MB) and a banner on
  the Overview: a full disk had stopped the test console with SQLite "disk I/O error". Downloads and uploads refuse to
  start without the file size + 512 MB free.
- `sudo kiosk-mav-ctl vuln-import FILE…` loads OSV files copied onto the console (scp or a drive).
- Guide (Persian and English): new topic "Keeping the vulnerability database up to date from the internet", updated
  "Device security" and the problem "No vulnerability database is loaded / is old" (413, disk space, network reasons);
  search entry. Docs: CENTRAL, CONFIG, SECURITY, UPGRADE, STATUS. Tests: `tests/test_v284_vuln_online.py`.

## 2.8.3

**Central console: the device port can be changed** (Saeed, 2026-12-12: the test VM for the console already ran another
application on 8443, and the port was fixed in nginx's file)
- The console's mutual-TLS device port is no longer hard-coded: `install.sh --role central --agent-port N` sets it at
  install time, `sudo kiosk-mav-ctl central-port [N [--yes]]` shows or changes it later (checks that the port is free,
  rewrites nginx from `central.agent_port`, reloads, and goes back to the old port if nginx cannot start). Allowed
  1024-65535 except 8440; the setting is validated in the configuration too. 8443 stays the default and an upgraded
  console keeps it.
- The port is part of the connect code, so after a change connected devices must be connected again with a new code;
  the command and the guide say so before anything is changed.
- Guide (Persian and English): Settings › Console topic, "console setup" and "connect" texts, problem "The device does
  not connect to the central console" now speak of the console's device port instead of a fixed 8443; the Settings ›
  Console page and the setup step show the command. Docs: CENTRAL, INSTALL, CONFIG, UPGRADE, STATUS, README.
  Tests: `tests/test_v283_agent_port.py`.

## 2.8.2

**ESET "practically doesn't work" on the test kiosk** (Saeed, 2026-12-12: kiosk with ESET Server Security 13.2.53.0;
the ESET settings were for old versions and too few, and ESET's automatic scan deleted files such as EICAR at once,
which broke Kiosk-MAV's own scan, quarantine and report)
- **Causes.** (1) The ESET preset ran `odscan --clean-mode=none FILE`; current `odscan` only talks to the daemon,
  needs `--profile` and root and rejects `--clean-mode`, so every scan failed with `Unknown option`, while the health
  check ran `odscan --version` (exit 0) and showed the engine healthy. (2) The standalone `cls` scanner prints
  `result="â€¦"`, not `threat="â€¦"`, and `cls --version` exits 100, so switching the path alone would still not work.
  (3) ESET real-time protection cleaned (deleted) infected files in the kiosk's scratch folder as soon as they were
  written or opened, so Kiosk-MAV found nothing to quarantine or report.
- **Fix: native ESET engine.** New `EsetScanner` runs `/opt/eset/efs|eea/sbin/cls/cls` as the service user, always
  with `--clean-mode=none --no-quarantine`, parses its exit codes (0, 1, 10, 50, 100) and detection lines, and treats
  a file that vanished during the scan as infected (another antivirus removed it). Old `odscan` paths are mapped to
  `cls` automatically. 17 settings with Persian and English labels and hints: archives (depth, size, timeout), SFX,
  runtime packers, e-mail files and mailboxes, heuristics and advanced heuristics, potentially unwanted / unsafe /
  suspicious applications, maximum object size and what to do with files ESET could not scan.
- **Health.** The engine line shows product and version, detection engine module and date; a missing or expired
  licence or unloaded modules are an error, modules older than the stale limit and missing work-area exclusions are
  degraded (yellow). **Update database** runs ESET's `upd` through the helper.
- **Fix: real-time exclusions.** New root helper `eset-wrapper` (`eset.info`, `eset.exclusions apply|remove`,
  `eset.update`) adds the kiosk's scratch, staging and mount folders to ESET's performance exclusions, keeps the
  admin's own entries, backs up the original configuration and verifies the result. It runs when an ESET engine is
  added, from the install wizard when ESET is found, from a new button and menu item on the engine, and `uninstall.sh`
  removes it again. The kiosk's own `cls` scan ignores these exclusions.
- **Guide.** New topic "ESET for Linux" and problem "ESET deletes files before Kiosk-MAV reports them" (Persian and
  English); UPGRADE, ADMIN-GUIDE, ARCHITECTURE, SECURITY and STATUS updated. Tests: `tests/test_v282_eset.py`.

## 2.8.1

**ClamAV "Update database" failed with "Can't open/parse the config file"** (Saeed, 2026-12-07: the panel showed
`ERROR: Can't open/parse the config file /run/kiosk-mav-freshclam.19wQWa.conf` and `freshclam failed with exit code 2`
while the database version was from the same morning)
- **Cause.** Since 2.6.0 every vendor or mirror update from the panel runs freshclam with a temporary config. The
  helper created it in `/run`, but Ubuntu enforces an AppArmor profile for freshclam that only allows
  `/etc/clamav/*.conf` and `/var/lib/clamav/**`, so freshclam could not open it. The background `clamav-freshclam`
  service kept the database fresh, which hid the problem. The tests rewrote the `/run` path, so they never saw it.
- **Fix.** The temporary config is now created in `/var/lib/clamav` (next to the A/B slots; leftovers removed after an
  hour) and parsed with `freshclam --config-file=… --version` before anything is downloaded.
- **Clear message.** A config freshclam cannot read stops the update with `KMAV-FC-CONFIG <reason>` (exit 31): the
  exact parse line from freshclam (`Parse error at <file>:<line>: Unknown option …`), an AppArmor denial from the
  kernel log, or a permission problem. The panel shows "The update did not start: freshclam could not read its
  settings file" with that reason (code `config_error`).
- Tests: the fake freshclam now enforces the same AppArmor rule (the old code fails), the generated vendor and mirror
  configs are checked line by line and, where present, parsed by the real freshclam; parse-error and cleanup cases.
- Guide (FA/EN): new problem entry "The update did not start: freshclam could not read its settings file" with each
  reason and what to do, linked from the engines and update-source troubleshooting and the old-database steps.
  Docs: AV-UPDATES (new section and troubleshooting row), UPGRADE, STATUS.

## 2.8.0

**Live review and live scan** (Saeed, 2026-12-07: with many folders or "All allowed files" the review took long and
nothing showed what was happening, so users thought the kiosk froze)
- **The review is a live job.** `POST /api/usb/devices/{id}/review` starts it and the screen polls
  `GET /api/usb/reviews/{id}`. The screen shows the four stages (walking folders, sorting out allowed formats,
  checking file contents, result) with their real counts, a file-flow picture (every dot is a real file passing the
  check gate into allowed / won't transfer / disguised), the folder or file being read, an elapsed clock, files per
  second, a time estimate only once the total is known and enough was measured, exact counters, and each file's
  result with its reason (All / Left out / Threats). A file read for more than 4 seconds is named ("reading a big or
  slow file"). **Stop the check** cancels it.
- **Faster review.** A file whose format the role does not allow is decided by its name and never opened (most files
  on a big drive); the allowed ones are read four at a time. Big folders in the review list build their rows only when
  opened (at most 1000 rows each).
- **Faster start.** **Scan and transfer** reuses the review (`review_id` + unticked `excluded`) instead of reading every
  file again, and no longer stops at 10 000 files or 5 000 listed files. The transfer itself still re-checks every
  file right before copying. An old or missing review answers `REVIEW_EXPIRED` and the screen checks again; it never
  falls back to the whole drive.
- **Live scan & transfer.** Stages (listing, quick re-check, scan and transfer, finishing) and, per file, safe copy →
  content check → antivirus (named) → save and verify; every outcome (clean, left out, disguised, infected, system
  file) reaches the feed, not only clean files. Speed and time left now count the scan only and wait for 3 files.
  Cancel also works while listing and during the quick re-check (it used to end as "failed").
- Touch mode, phone, light/dark, Persian/English and "reduce motion" (a still picture) are covered; offline, a plain
  canvas (`frontend/livescan.js`).
- Guide (FA/EN): steps 4 and 5 rewritten, new picture of the live review, steps 4 and 5 pictures retaken, new
  "takes long / is it frozen?" answers, admin note on review reuse. Docs: ARCHITECTURE (live progress API),
  DESIGN-LANGUAGE ("Live work"), USER-GUIDE, FA-STYLE words, UPGRADE, STATUS.

## 2.7.0

**Formats for every kind of organisation, not only media** (Saeed, 2026-12-07: the formats a role can pick were
media-centric; the kiosk is a general enterprise file-import kiosk)
- **Over 200 formats, grouped by use**: 62 new formats with their own content checks, in new families
  Engineering and CAD (dwg, dxf, dwf, step/stp/p21, iges/igs, ifc, stl, obj, 3mf, ply, fbx, glb, gltf, Gerber,
  Excellon), Maps and GIS (shp, shx, dbf, prj, cpg, kml, kmz, gpx, gpkg, mbtiles; geojson moved here), Scientific
  data (HDF5, NetCDF, FITS, MATLAB, NumPy), Medical images (DICOM), E-mail, calendar and contacts (eml, mbox, ics,
  vcf; msg moved here), Certificates and keys (pem, crt, cer, der, csr, crl, p7b/p7c, p12/pfx), IT (pcap, pcapng,
  evtx, sql), Databases (SQLite, Access), Design and layout (Illustrator, InDesign, ttf/otf/woff/woff2; psd/psb moved
  here), plus EPUB, JSON Lines, Parquet, Avro, AVIF, JPEG 2000, JPEG XL, ICO, OpenEXR, DPX and the Office/LibreOffice
  templates (dot, xlt, pot, pps, potx, xlsb, ott, ots, otp). Declared lengths must match the file (Shapefile, dBASE,
  STL, SQLite, Parquet, glTF, WOFF, DER, pcap/pcapng, evtx), containers (3mf, kmz, epub) are walked and refused
  when they hold a program, and a DICOM file whose preamble is a program (PE/ELF polyglot) is disguised.
- **Risky contents follow the role's "active content" rule**: a private key in a PEM file, a PKCS#12 bundle, an
  Access database (VBA), Python objects (pickle) in a NumPy file, a dangerous e-mail attachment or script, scripts in
  an EPUB, a glTF that loads from the internet, SQL that runs OS commands or reads/writes server files.
- **Risk level per format** (low / medium / high), shown on each format chip; adding a high-risk format to a role asks
  for confirmation and logs `admin.role_high_risk_formats` (WARNING).
- **Role templates**: Media, Office work, Engineering and CAD, Maps and GIS, IT and operations, Research and science,
  Medical. A template only ticks formats (never a high-risk one).
- **Format search by program name** in English and Persian (AutoCAD / اتوکد, Excel / اکسل, Wireshark…); hover a format
  for its full name and risk.
- **Software only with strict guards** (Saeed chose this on 2026-12-07): programs, installers, scripts, disk images
  and firmware (exe, dll, sys, msi, msix, cab, ps1, bat, sh, py, deb, rpm, jar, apk, iso, img, vhd/vhdx, vmdk, qcow2,
  ova, bin, hex, fw, rom, cap…) can be ticked only for a role with "Software: only approved files". Such a file is
  released only when **every** enabled antivirus says clean and its exact SHA-256 is on the **approved software**
  list, which needs two different administrators (one proposes, another confirms; neither may be the person who
  brought it). An unapproved file is held and an approval request is recorded automatically with its name, size,
  code and antivirus results. New page *File protection › Approved software*, an overview banner for waiting
  requests, audit events `admin.software_*`, `transfer.software_held`, `transfer.software_released`, and both
  approvers in the signed manifest.
- **Custom formats that are now built in** are marked "Now built in" (the built-in, fuller check applies).
- **Migration** `0007_v27`: `role_profiles.software_action` (default `block`) and table `approved_software`.
  Existing roles keep exactly their formats; every new format starts unticked.
- In-app guide (Persian and English): new sections *Format families and role templates*, *Format risk levels* and
  *Approved software*; the roles, custom formats and "my file was left out" sections, glossary and search updated.

## 2.6.0

**Engine separation foundation** (Saeed approved the 2.6 plan on 2026-12-06: 2.6.0 engine separation, Pack contract
and PackScanner; Podman in 2.6.1, build pipeline in 2.6.2, Kaspersky pack in 2.6.3)
- **Engine Pack contract** (`backend/app/enginepack/`): a signed manifest `kiosk-mav-enginepack/1` (Ed25519, purpose
  `kiosk-mav-enginepack-v1`, same trusted keys as updates; a downgrade is refused) and the shim protocol
  `kmav-shim/1` over a local Unix socket (one JSON line, the file in length-prefixed chunks, one JSON reply). Every
  problem is reported as an error, never as clean. A reference shim wraps clamd or a command-line engine.
- **PackScanner** (engine type `pack`): talks to a shim socket under `/run/kiosk-mav-engines/`; it only appears in
  the "add engine" list when a verified pack is installed. No pack ships with 2.6.0.
- **Runtime abstraction**: each engine reports where it runs (host package, Engine Pack on the host, or container),
  its engine version (dpkg) and the digest of its binary or image. A Quadlet unit template (no network, read-only,
  all capabilities dropped, image pinned by digest, memory limit) is ready for 2.6.1.
- **RAM budget** for 4 GB and 8 GB kiosks: 1.5 GB reserved for the system, at most 2 engines in parallel per file
  on 4 GB and 3 on 8 GB; a pack whose memory does not fit is refused. `GET /api/scanners/resources`.
- **Atomic ClamAV database switch with rollback**: signatures live in `/var/lib/clamav/slot-a` and `slot-b` behind a
  `current` link. An update is written to the inactive slot, checked with `sigtool`, switched atomically, reloaded
  and tested live (new version loaded, EICAR detected, a clean file passes); on failure the previous slot is
  restored automatically (`rolled_back`). Administrators can also return to the previous database from the Engines
  page ("Use the previous database"). Machines under 6 GB RAM reload without a second copy in memory.
- **Engines page**: source, engine version, short digest, the A/B slot in use and a memory note; the central
  console's device page shows the same facts.
- **Supported OS**: Ubuntu 24.04 and 26.04. `install.sh` refuses older releases (override with
  `--allow-unsupported-os`); `upgrade.sh` only warns on 22.04.
- **Upgrade without reinstall**: `upgrade.sh` moves the existing ClamAV database into slot A; a rollback to an older
  version undoes the slots first. No database schema migration.
- **Pictures in the guide** (Saeed: use pictures in the guide): sections about a screen show screenshots of it in the
  reader's language (Persian or English), tap to enlarge. User screens (sign-in, the five transfer steps, the
  file-by-file report, a disguised file, My transfers, the guide) are public files in `frontend/guide-img/`;
  pictures of admin screens (overview, engines, quarantine, transfers, events, roles, users, destinations, policy,
  settings, system) are sent only to administrators by `GET /api/guide/img/<name>`, like the admin guide text.
  `docs/GUIDE.md` rule 7 says how to add and retake them.
- Guide (users and administrators, Persian and English), `docs/ENGINE-PACKS.md` (new), `AV-UPDATES.md`,
  `INSTALL.md`, `UPGRADE.md`, `ADMIN-GUIDE.md`, `ARCHITECTURE.md`, `SECURITY.md`, `STATUS.md` and tests updated.
- Not yet tested on real hardware.

**Plain Persian everywhere** (Saeed: titles, descriptions and the guides read like literal translations and
sometimes miss the meaning)
- Every Persian text was rewritten from the meaning for a non-technical operator: all screens, messages and
  confirmations in `frontend/app.js`, both in-app guides (user and admin), backend messages and the group-setting
  labels the central console sends, the installer role names, `README.md` and `docs/USER-GUIDE.md`. Behaviour,
  keys and the English text are unchanged.
- One word per concept (`docs/FA-STYLE.md`): «آنتی‌ویروس» instead of «موتور», «بانک ویروس» instead of «دیتابیس»,
  «تنظیمات بررسی» instead of «سیاست»، «تنظیمات گروه» instead of «پروفایل»، «ارتباط» instead of «تماس»،
  «ایمن‌سازی» instead of «هاردنینگ»، «قدیمی» instead of «کهنه»، «قطع» instead of «بی‌ارتباط», and jargon
  explained the first time (gateway, digest, fail-closed, manifest). Users see «طبق قوانین سازمان» where a scan
  policy stopped a transfer.
- Renamed Persian labels (English unchanged), for example «بررسی دست‌نخوردگی سوابق» (Verify chain), «سرور
  به‌روزرسانی داخلی سازمان (آینه)» (Company mirror), «بارگذاری و نصب بسته», «بازنشسته کردن حافظه», «خارج کردن
  کاربر از همه جا», «خروج خودکار اگر کاری انجام نشود», «همین حالا به کنسول وصل شو». Every bold button name in both
  guides was checked against the screen.
- Old words still find things: guide keywords keep them, and the admin search maps them (`OLD_WORDS`).
- The admin guide section about the older signed-policy method described a settings tab that no longer exists; it
  now describes the collapsed «تنظیمات امضاشده روش قدیمی» box in Settings › Central console (both languages).
- New rule 8 in `docs/GUIDE.md`; new `docs/FA-STYLE.md` (rule and glossary).

## 2.5.3

**The kernel USB check was wrong on Ubuntu; fixed** (Saeed: "kernel 7.0.0-44-generic is not patched" was the only
finding and the check did not really check)
- `hostsec.kernel_usb_cve_status` read the first changelog it found. On Ubuntu that is `linux-image-<release>`, built
  from `linux-signed`, whose changelog only says "Main version: …" and never lists a CVE, so every Ubuntu kernel was
  reported unpatched while the real list in `linux-modules-<release>` was never read. Every kernel changelog of the
  running release is now read (cached by modification time). States: `patched`, `vulnerable` (a real changelog without
  the fix), `unknown` (no changelog readable: shown as a blue "cannot be checked" banner, not as unpatched),
  `not_affected`. The check only knew one CVE; the vulnerability assessment below covers all of them.

**Hardening baseline on every device** (`backend/app/hardening.py`)
- Read-only checks of what the installer applies (sysctls live and on disk, udev drive rule, root-owned tools and
  program code, no v1 sudo grant, private keys/settings, helper services, USBGuard, kernel USB patch, pending reboot)
  and recommendations (approved-media mode, Secure Boot, AppArmor, SSH root login), each with a Persian and English
  explanation, fix and command. Shown in health (`hardening`), the kiosk overview (banner + "See the problems and
  fixes"), `GET /api/admin/hardening`, `kiosk-mav-ctl host-check [--json]`, and sent in every check-in.
- `sudo kiosk-mav-ctl harden` puts back everything the installer owns (an approved-media list is kept).
- `80-kiosk-mav-hardening.conf` gains `kernel.sysrq = 0`, which `SECURITY.md` already claimed was installed.

**Central console: device security** (menu Devices › Device security)
- Devices send their software inventory (`backend/app/inventory.py`: OS, kernel, dpkg packages with a use mark, the
  Python and vendored web libraries inside Kiosk-MAV) when it changes; the check-in carries only its hash.
- Offline vulnerability database: OSV `all.zip` files (Ubuntu, Debian, PyPI) or Kiosk-MAV advisories are uploaded by an
  administrator; optional online refresh (off by default). The console indexes only what its devices run and matches
  with Debian, PEP 440 and semver version rules and CVSS 3.x (`central/vulndb.py`).
- Findings per package with severity, CVEs, the version that fixes them and the fix path: OS update, no fix yet,
  a new Kiosk-MAV release (library inside the package) or a Kiosk-MAV upgrade. A red card says when **a new Kiosk-MAV
  release is needed** and for which components (`central/vulnscan.py`).
- Re-checked on every inventory or database change, every `central.vuln_check_hours` (24) and on demand. New alerts:
  `hardening`, `vulnerable`, `release_needed`, `vuln_feed` (critical where a critical item is involved).
- Device sheet: **Hardening and vulnerabilities**. Settings on the **Vulnerability database** tab (`central.vuln_*`).
- API: `GET /api/central/security`, `GET /api/central/devices/{id}/security`, `POST|DELETE /api/central/security/feeds`,
  `POST /api/central/security/refresh|recheck`, `PUT /api/central/security/settings`, agent `POST /api/agent/v1/inventory`
  (nginx agent port: 4 MB for it). Migration `0006_v253` (`central_inventory`, `central_vuln_feeds`).
- Guide (FA/EN): new "Device security: hardening and vulnerabilities", problems "system hardening item(s) have a problem"
  and "No vulnerability database is loaded / is old", rewritten "Kernel is not patched / cannot be checked", alerts list,
  device sheet, glossary (hardening, CVE/USN/DSA/GHSA, OSV, new release needed), quick links and admin search.
- Docs: `CENTRAL.md`, `SECURITY.md`, `CONFIG.md`, `ADMIN-GUIDE.md`, `ARCHITECTURE.md`, `UPGRADE.md`, `STATUS.md`, `README.md`.
- Tests: `tests/test_v253_security.py` (kernel changelog cases, hardening on a fake host tree, dpkg inventory, version
  ordering, OSV matching and fix paths, alerts, end to end with a real console process).

## 2.5.2

**Complete, up-to-date documentation** (Saeed: complete the documentation and Markdown files on GitHub)
- `README.md` rewritten for 2.5: the three install roles, central console, web MAV, setup console, 2.5.1 menus, a
  documents table, an English summary, and a status note (not yet tested on real hardware; the offline package is
  still planned). The banner no longer says 2.0.0, and the SIEM port is the real default (6514/TLS).
- New in `docs/`: `README.md` (index), `INSTALL.md` (roles, options, setup steps per role, firewall), `ADMIN-GUIDE.md`
  (menus per role, system & network console, full CLI reference, paths), `USER-GUIDE.md` (Persian and English),
  `AV-UPDATES.md` (update sources, the ClamAV CDN block in Iran, `.cvd` upload, cvdupdate mirror, `.kmavpack`),
  `ARCHITECTURE.md`, `CONFIG.md` (every `config.yaml` section and the production lock), `DEVELOPMENT.md` (tests,
  dev mode, project rules, releases) and `STATUS.md` (what is verified, what is not, what the installer still needs).
- `UPGRADE.md` gains a common procedure and sections for 2.3.1–2.3.3, 2.5.1 and 2.5.2; `CENTRAL.md` a step-by-step
  console setup and the console menu; `GUIDE.md` the rule that guide and `docs/` must state the same facts.
- Since 2.5 the installer asks one question (the role). The administrators' guide (Installation and first-run setup),
  `SECURITY.md`, `UPGRADE.md` and the installer's progress line still said "no questions"; they now say so correctly,
  and the guide no longer claims that an install without a terminal keeps a role (it becomes a kiosk).
- The administrators' guide (setup) points to `docs/README.md` in the package for the full documentation.

**Fix: users of a web MAV server can sign in from their own computers**
- Found while checking the documents against the code: on the `mav` role, standard users signing in from the network
  were refused with "Operator sign-in is only allowed at the kiosk terminal" (the kiosk rule), unless
  `auth.allow_remote_operator_login` was set by hand in config.yaml, which no screen or document mentioned. On a MAV
  server standard users may now always sign in over the network (local, LDAP and SSO); administrators still need the
  management networks; kiosks are unchanged. Guide ("Running and reporting on the file check server") updated.
  Test: `test_mav_users_sign_in_from_their_own_computers`.
- No migration, no new settings.

## 2.5.1

**Clearer admin menus, categories and flows** (Saeed: menus, placement, categories and flows needed a more
professional, user-friendly design)
- The side menu is grouped by the job at hand and fits on one screen without scrolling: an untitled daily group
  (Overview, Support requests), **File protection** (antivirus engines, scan policy, quarantine), **Transfer** (roles
  & formats, destinations, secure org storage), **Reports** (transfers, file checks, system events) and
  **Administration** (users, sign-in methods, system & network, settings). The central console and the file check
  server use the same scheme (Devices + Administration; File protection + Administration). Items are more compact;
  touch mode keeps large targets.
- Every page shows "group › page" above its title.
- **Secure org storage** moved from a tab of Users to its own page under Transfer (it is a destination, not an
  account setting). It is no longer shown on the central console or the file check server, which have no USB drives.
- System & network: the tab "Settings" is now **Safety rules** (network-change rollback time, remote changes, power,
  reachability targets), so it no longer reads like a second Settings page.
- Overview: each health problem and the red "Transfers are blocked" banner have a **Fix** button that opens the
  screen where the problem is solved; the four tiles open their screens (engines, system, transfers, quarantine).
- Guide (Persian and English) and the admin search follow every move (secure storage, safety rules, support
  requests, overview steps); page ids are unchanged, so existing guide links keep working.

**Top bar: the Transfer / Admin switch stays in the middle**
- The section switch now has its own centre column in the top bar, so it no longer jumps from the middle to the side
  when an administrator moves between Transfer and Admin (the two views have different buttons on the side).
- For administrators, language and light/dark look moved into the menu under their name (as on phones), and the
  "My transfers" / "Request support" buttons show only their icons (as round buttons) below 1400 px, so the bar stays short.
  Standard users still see language and look in the bar.
- Guide (Persian and English): "Language, light and dark look" and the admin "Overview" section describe the new places.

## 2.5.0

**Install roles and the central management console (vCenter/ESXi model, optional lockdown)** — see docs/CENTRAL.md
- The installer asks one question: the **role** of this installation — kiosk (default), **central management console**
  or **web file check server (MAV)**; `--role kiosk|central|mav` skips it, a non-interactive install is a kiosk, and
  upgrades keep the current role (`deployment.role`, never changed from the web; `kiosk-mav-ctl role`). The console
  skips USBGuard and the media packages, opens the device port 8443 and makes its certificates (`central-init`).
- **Central console** (role central): overview, devices (state, engines and database age, compliance, alerts, rename,
  group, re-apply, remove, delete), one-time **connect codes**, **groups with a settings profile** (allow-listed
  policy, sign-in, SIEM, language, branding, support and system settings) and **optional lockdown per group**: off
  (default; local changes reported as *not compliant*, re-apply or automatic remediation), normal (managed settings
  locked, admin panel only on the device's own screen or for exception users, drift corrected), strict (panel closed
  except exception users or an emergency code). Alerts (also audit/SIEM), antivirus packages for devices (.cvd or
  signed .kmavpack, re-signed by the console), console settings, and a role-aware setup with a "Console address" step.
- Trust: internal CA, device certificates over **mutual TLS** on port 8443 (nginx `kiosk-mav-agent.conf`), CA pinned by
  the connect code's fingerprint, **signed desired state** with a monotonic serial, all-or-nothing apply against the
  allow-list and the production lock, automatic certificate renewal.
- Device side (kiosk and MAV): **Settings › Central console** (connect, status, managed settings with compliance,
  check in now, leave), a lock screen when lockdown closes the panel, banners on pages whose settings the console
  manages, and **emergency codes** (request/answer, works offline; open the panel 1–24 h or disconnect).
- CLI: `kiosk-mav-ctl role`, `central-init`, `central-connect`, `central-status`, `central-leave`; status shows the role.
- **Web MAV** (role mav): upload in the browser (progress, up to 3 GB), every engine checks the file in parallel with the
  kiosk's fail-closed rules, per-engine verdicts; the file is deleted after the check. Admin overview, **Checked files**
  report and **Settings › File checks** (`mav.max_upload_mb`, `mav.history_days`).
- Health, setup steps, admin menu, guide and search follow the role. The system page says "server" off a kiosk.
- nginx: the console's update uploads get the large-body location (they were limited to 2 MB).
- Guide: new admin chapters `admin-central`, `admin-agent`, `admin-mav`, sections `setup-roles`, `setup-console`,
  problems `p-agent-connect`, `p-device-offline`, public chapter `mav-use`; chapters/sections can name their roles.
- Database migration `0005_v25` (central groups, devices, connect codes, alerts, check-ins; MAV scans). Config:
  new `deployment`, `central`, `agent`, `mav` sections with safe defaults.

## 2.4.0

**Step-by-step first-run setup in the browser; the installer asks nothing**
- `sudo ./install.sh` now does the base system only and asks no questions (packages, service account, helper daemon,
  hardened units, USB lock-down, ClamAV preparation, TLS, services). At the end it prints the kiosk address and a
  one-time **setup code**. Options: `--kiosk-screen [--touch] [--rotate …]`, `--no-usbguard`, `--classic` (the old
  terminal wizard, which now marks setup as completed).
- New **first-run setup** console in the web UI (11 steps, Persian/English, desktop/touch/phone): welcome + setup
  code, first administrator (live password rules, management network pre-filled with the browser's network),
  **two-step sign-in with a QR code** (required, before anything else), management network, name and look,
  antivirus engines, scan policy, roles and formats, destinations, users and company sign-in, final check. Steps
  4–10 embed the normal admin pages, so every setting is the same one the admin panel shows later. Each step shows
  what is required and its status; the final check lists blockers and system health warnings.
- Secure lock: one-time code (hashed, 72 h, 10 tries, root-only re-issue), public part closes after the claim,
  Finish closes `/api/setup` for good (404). Users cannot sign in until setup is finished. See docs/SECURITY.md.
- New CLI: `kiosk-mav-ctl setup-code`, `kiosk-mav-ctl setup-status`; `python -m backend.app.manage setup-code|setup-status`.
- **QR code for every user's two-step sign-in**: the "Turn on two-step sign-in" sheet shows a scannable QR code (the
  text key stays as a fallback under "No camera?"). In-house encoder, no new dependency (offline install).
- Enabling two-step sign-in now marks the current session as verified (no sign-out needed before
  `require_totp_for_admins` lets the administrator continue).
- **Sign-in methods › General** gets **Two-step sign-in required for administrators** (`auth.require_totp_for_admins`,
  previously config.yaml only); refused from a session without the second factor so nobody locks themselves out.
- Guide: new public section `setup-start`, new admin chapter `admin-setup` (`setup-install`, `setup-first-admin`,
  `setup-config`, `setup-finish`), updated `password` (QR) and notes; admin search finds setup steps while setup is open.
- Config: new `setup` section (`completed` defaults to true, so upgrades are unaffected). No database migration.

## 2.3.3

**ClamAV updates on a kiosk the ClamAV servers refuse (seen on a real kiosk in Iran)**
- The ClamAV CDN (`database.clamav.net`) answers HTTP 403 to Iran and some other countries and 429 to busy
  networks; freshclam then waits ("cool-down", usually 24 h) and, while waiting, **exits with success**. The kiosk
  showed "Update failed" with the contradictory text "update done but the engine is not healthy: database is stale".
- The update helper now reads freshclam's output: a refusal or cool-down exits 30 with `KMAV-CDN-BLOCKED` and the
  cool-down end. The panel says **"The ClamAV servers refuse the download"**, explains why trying again does not
  help, shows until when freshclam waits and offers **Update source…** (company mirror or offline files).
- A company-mirror run is no longer held back by the CDN's cool-down: the helper clears `freshclam.dat` once and
  retries. A mirror that itself answers 403/429 is reported as "The company mirror refused the request".
- The update result has four distinct titles: updated; refused by the CDN; failed; ran but the engine is still not
  healthy (the source has an old database too). The **Full output** keeps the last 4,000 characters instead of
  the first 1,000 (the old one cut the log before the useful lines).

**Official ClamAV files without an organisation key** (Antivirus engines › Update source… › Offline package)
- Upload `main.cvd`, `daily.cvd` and `bytecode.cvd` as they come from a cvdupdate mirror or another computer
  (for example from a USB stick, through the panel on the admin's own computer). Every CVD carries Cisco Talos'
  signature, checked with `sigtool` by the root helper before install; `.cld`/`.cud` (unsigned) and files older
  than the installed database are refused. Audited as `scanner.update_cvd_*`.
- nginx: uploads of `.kmavpack` and `.cvd` from another computer were cut at 2 MB (HTTP 413); these two endpoints
  now take up to 3 GB.

**Database version and age**
- clamd answers `COMMAND UNAVAILABLE` to VERSION when clamd.conf has `EnableVersionCommand no`; that text was
  stored and shown as the database version. The kiosk now reads the version from the database files' headers
  (`ClamAV DB/<daily version>/<date>`) when clamd does not give it.
- The signature age is taken from the build time in the database header (the file time only as a fallback), so a
  freshly copied but old file no longer looks fresh.

**Clearer "database too old" warning**
- Antivirus engines: "Database too old: the newest signatures were built 73 hours ago (about 3 days), more than the
  72-hour limit…", with **Update source…** and **Update database** buttons right under the engine.
- Overview: a yellow banner names every engine held back only by an old database, says whether it stops
  transfers and links to the engines page (`scanners_stale` in `/api/admin/overview`).

**Guide** (admin, Persian and English): new problems "Database too old" and "The ClamAV servers refuse the
download (403 / 429)"; the update-source section explains the CDN block, building a cvdupdate mirror, where the
official .cvd files come from, the cool-down and the new errors; engines section explains the version and age;
"For administrators" note on "Transfers are paused"; new words ".cvd file" and "CDN and cool-down".

## 2.3.2

**Network form and admin layout**
- System & network › Network › Change: with **Automatic (DHCP)** the IP address, mask and gateway boxes could still be
  edited (the global CSS did not hide `[hidden]` elements that have their own `display`). They are now hidden, the form
  shows the current DHCP address instead, and the app never sends static values in DHCP mode. A global
  `[hidden] { display: none !important; }` fixes the same flaw anywhere else.
- Admin panel: the save bar no longer covers the end of the menu (it spans only the content column and its button lines
  up with the content); the menu's scrollbar is thin and only shows while the pointer is over the menu; settings pages
  use the full content width instead of a fixed 920 px column.

## 2.3.1

**The guide no longer tells users how to get round a rule**
- The in-app guide had the administrators' chapters and hints ("ask the admin to change X under Settings ›
  General", `kiosk-mav-ctl` commands) in the same static `frontend/guide.js` every user, even on the sign-in
  screen, downloads. The client hid admin sections, but the text was in the file and in the guide search.
- Now `frontend/guide.js` holds only what every user may read; user-facing texts say "ask your administrator"
  without naming the screen, setting or command. Everything for administrators (admin chapters, the admin
  problems, admin words, admin "How do I…" links and new **For administrators** notes under the user sections,
  e.g. which setting is behind a rule) lives in `backend/app/admin_guide.js`, outside the static folder.
- `GET /api/guide/admin.js` sends it only to an administrator who passes the same checks as the admin API (admin
  role, management network, two-step sign-in if required), with `Cache-Control: no-store`. The app loads it after an
  administrator signs in, merges it into the guide and its search, and forgets it on sign-out, so the next person on
  a shared kiosk gets the public guide only. Nothing changes for administrators: they see the full guide as before, including the 2.3.0 chapter
  "System, network and troubleshooting" and its problem, which moved to the admin file with their words.
- Tests (`tests/test_guide_roles.py`): anonymous and operator requests are refused, the static mount cannot reach the
  file, the public guide contains no admin section, link, command or admin screen path, and both files fit together.

## 2.3.0

**System & network console for the local administrator** (admin panel › System › System & network)
- For a kiosk that is cut off: sign in with a local admin at the kiosk's own screen and see health, network and
  services; fix the network; find out what is unreachable; export a report; restart or shut down.
- **Status**: CPU, memory, disks, temperature, uptime, the state of every kiosk service, the clock and NTP
  sync, plus a one-line network verdict with "Full network check".
- **Network**: every card with link, IP, gateway, DNS, MAC, speed and how it is configured; change between
  automatic (DHCP) and a static IPv4 address, gateway and DNS (validated: gateway inside the subnet, no network/
  broadcast address, ≤3 DNS). A change must be **kept** within 90 s (configurable) or it is undone by a systemd
  timer, even if the browser, the connection or the power is lost (`kiosk-mav-net-guard.service` at boot).
  NetworkManager and netplan are supported; netplan keeps the card's other settings (match, set-name, MTU,
  IPv6). From another computer changes are off by default.
- **Troubleshoot**: ping and traceroute (as root through the helper, strict host check) and a **reachability
  check** of everything the kiosk depends on, taken from its own settings: antivirus update sources (vendor,
  company mirror, central; KSC via "other targets"), central management, SIEM, LDAP, SSO, SMB/SFTP/NFS
  destinations and extra targets. DNS → TCP → TLS with a plain-language reason, and one sentence that says where
  the chain breaks (cable, gateway, DNS, a service).
- **Maintenance**: a diagnostic bundle (tar.gz; health, network, reachability, redacted config, recent events,
  service journal; no passwords or keys) saved to the admin's own **secure org storage** (or downloaded), with
  SHA-256; restart / shut down with confirmation and a second question while transfers run.
- **Admin terminal**: off by default; root turns it on with `kiosk-mav-ctl admin-shell on`; only at the kiosk's
  own screen; password again (one-time ticket); opens Linux's own **login prompt** on a PTY (the helper passes the
  PTY to the web service, which never starts a shell); idle and total time limits; audited. xterm.js vendored.
- **Break-glass sign-in**: a local admin can always sign in at the kiosk screen, even when local accounts are off
  (LDAP/SSO only) and the network is down (`auth.local_admin_breakglass`, on by default, switch in Sign-in
  methods › General; audited as `auth.breakglass_login`). Never from the network.
- Every action is audited (`system.network_changed/kept/rolled_back`, `system.ping`, `system.traceroute`,
  `system.reachability_checked`, `system.reboot/poweroff`, `system.diagnostics_exported`, `system.shell_*`).
- CLI: `kiosk-mav-ctl network status|undo|keep`, `kiosk-mav-ctl diagnostics [DIR]`, `kiosk-mav-ctl admin-shell on|off`.
- Guide: new chapter "System, network and troubleshooting" (six sections) and "The kiosk's network is down"
  in Problems, in Persian and English; admin search knows every new screen and setting.

## 2.2.9

**Mouse pointer invisible in remote support**
- wayvnc only sends the pointer when asked to draw it into the picture; it is now started with `--render-cursor`.
  The browser viewer also shows a dot cursor when the server sends no cursor image.

## 2.2.8

**Browser viewer did not connect; cleanup after a remote session never ran**
- The nginx locations for WebSockets set their own `Upgrade`/`Connection` headers, and nginx then drops the
  server-level `Host`, `X-Real-IP` and `X-Forwarded-For`: the backend saw Host `127.0.0.1:8440` and the proxy's
  address, so the same-origin and admin-network checks refused the viewer socket (and the transfer-progress
  socket had the same flaw). Both locations now repeat the headers.
- `kiosk-mav-remote cleanup` (firewall table and run directory after a session) ran as the display user and failed
  with "must run as root"; it now runs with full privileges (`ExecStopPost=+...`).

## 2.2.7

**Starting a remote session failed with "invalid arguments"**
- The root helper daemon still allowed exactly three arguments for `remote.start`, so the new browser mode of 2.2.6
  (fourth argument `web`) was refused. It now allows `web` as an optional fourth argument and nothing else; a test
  runs the real helper rules against the call the backend makes.

## 2.2.6

**Remote support in the browser (noVNC) and a clearer selected option**
- A remote session can now be watched (and, if allowed, controlled) in the administrator's own browser: nothing to
  install, no separate password. noVNC is vendored (`frontend/vendor/novnc`, MPL-2.0), so it works offline. The
  VNC server listens on loopback only and the backend bridges it over the normal HTTPS port after checking the
  administrator's session, address and the running session (see docs/SECURITY.md). "VNC app" (TLS + one-time
  password) stays available. nginx needs the new WebSocket location: an upgrade installs it.
- In every choice group ("Access", "Protocol", "Default language" ...) the selected option was not highlighted
  (the style only knew `aria-pressed`, radio groups use `aria-checked`). The chosen option is now filled with the
  accent colour.

## 2.2.5

**Chromium shortcuts on the kiosk display (F1, Ctrl+T, Shift+Esc)**
- The snap Chromium reads its managed policy (URL allow-list, no new pages, no task manager) from
  `/var/snap/chromium/current/policies/managed`, not from `/etc/chromium/...`, so on Ubuntu 26.04 the lock-down was
  not applied and the shortcuts let a user open other pages. `kiosk-mav-kiosk enable` now installs the policy there
  too (and the display self-test checks it).
- F1 and Shift+Esc are also swallowed by the page. F5 and Alt+F4 keep working.

## 2.2.4

**Drive recognition hardened for every kind of USB storage**
- The disk list also accepts drives for which `lsblk` reports a transport of `scsi`/`sata`/empty (UAS, odd bridges)
  as long as the device sits behind a USB controller in sysfs; internal disks never do.
- USBGuard rules also allow storage drives with 2 or 3 storage interfaces and hubs with a second interface.
- New `sudo kiosk-mav-ctl usb-diagnose`: for each USB device and disk it prints the USBGuard verdict, bus,
  transport, filesystem and whether the kiosk offers it, with the fix for a blocked drive.

**USB hard disks refused as "non-USB block device (ID_BUS=scsi)"**
- Drives that use the UAS driver (most external hard disks and SSDs) report `ID_BUS=scsi`, so the mount helper
  refused them although they sit behind a USB port. The check now accepts `usb` or `scsi` as long as the device's
  sysfs path runs through the USB controller (internal SATA disks never do). The udev rule that stops desktop
  auto-mounting also covers such drives.

**Saving settings in the admin panel failed with "Internal Server Error"**
- `config.yaml` belongs to the service user, but its directory `/etc/kiosk-mav` is `root:kiosk-mav 0750`, so the
  service could not create the temporary file for an atomic save. Settings and secrets are now rewritten in place
  when that happens (and still replaced atomically, keeping owner and mode, when the directory allows it).

**External hard disks blocked by USBGuard**
- A USB hard disk usually exposes two storage interfaces (classic 08:06:50 and UAS 08:06:62). The generated rule
  `allow with-interface equals { 08:*:* }` matched a single interface only, so such disks were blocked while plain
  sticks worked. Open-media mode and approved-media mode now also allow exactly that pair. After upgrading run
  `sudo kiosk-mav-ctl usb-open-media` (or `usb-approved-media`) once to regenerate the rules.

**Saving the configuration as root keeps its owner and mode**
- Saving `config.yaml` from a root tool (the wizard, `kiosk-mav-ctl admin-networks`) created a new root-only file
  (`0600`), so the service could no longer read it and failed to start (nginx 502). The save now keeps the owner
  and mode of the file it replaces.

**On-screen keyboard on a non-touch kiosk**
- The physical display always opened the page with `?kiosk=1`, and that alone switched touch mode (and its keyboard)
  on, so a monitor with mouse and keyboard still got the on-screen keyboard at every text field. Now only
  `?osk=1` (added by the kiosk display only when you said it is a touch screen) or the "Start in touch mode" setting
  turns it on; the hand button in the top bar still switches it for one session.

**Management network (web sign-in refused for admins)**
- By default admins could sign in only from the kiosk itself, so the web panel showed the sign-in page but refused
  every administrator coming from the network. The installer wizard now asks for the **management IP range(s)**
  (e.g. `192.168.101.0/24`, a single address, or several separated by commas; the kiosk screen is always allowed).
- New `sudo kiosk-mav-ctl admin-networks [NETS]` shows or changes the range later (then `sudo kiosk-mav-ctl restart`).

**Kiosk display with the snap browser (Ubuntu 26.04)**
- The display unit got `NoNewPrivileges=yes`, `ProtectSystem=full` and `PrivateTmp=yes` because the installer did
  not recognise the snap Chromium, so `snap-confine` failed ("required permitted capability cap_dac_override
  not found"), Chromium exited at once and the monitor stayed black while the web UI worked. Snap detection is
  now generous (`/snap/...`, a link that ends in `snap`/`snapd`, or a stub script that hands over to snap), and
  re-running `kiosk-mav-kiosk enable` (upgrade.sh does it) rewrites the unit.
- If the browser exits, the last lines of its output are written to the journal
  (`journalctl -t kiosk-mav-display`) instead of being discarded.
- `TimeoutStopSec=15`: stopping the display used to wait 90 seconds for `cage`.

## 2.2.3

- `kiosk-mav-ctl selftest` failed with "Secrets file is encrypted but no key is available" because it did not
  pass the credential files to the self-test. It now does (and needs root, like the credentials).

## 2.2.2

**Fresh installation fixes (found on a real kiosk)**
- `install.sh` read `/etc/os-release` into its own shell, whose `VERSION` ("26.04.1 LTS ...") replaced the
  Kiosk-MAV version, so `/opt/kiosk-mav/current` pointed at a release that does not exist and the service never
  started (nginx 502, black kiosk screen). It is read in a subshell now and the install stops at once if
  `current` does not point to a working release. Upgrades with `upgrade.sh` were not affected.
- The post-install self-test "Spoofed File Guard" failed on every installation since 2.1 ("format .mp4 is not
  allowed for your role"): the global policy has no format list. It now checks with a policy that allows mp4,
  so it judges the disguised content only.

## 2.2.1

**Installer no longer waits silently on apt**
- The optional 2.2 packages are announced one by one (`[3/13] dislocker...`) with the reason when one is
  skipped; apt output goes to `/var/log/kiosk-mav-install-apt.log`.
- A held apt/dpkg lock (for example unattended-upgrades) is reported and waited for at most 10 minutes;
  packages that are not in the package sources are skipped at once; a download that takes longer than
  5 minutes skips the package; dpkg is never killed half-way and never asks a question (stdin closed,
  existing config files kept, so an "insert the CD-ROM" or any other prompt ends at once instead of waiting).
- Fixes the 2.2.0 hang: apt ran under `timeout` in a background process group, so a prompt stopped it with
  SIGTTIN and the time limit could not end it. apt now runs in the foreground group (`timeout --foreground`)
  with stdin closed, and a download that ignores the limit is killed.
- The setup wizard and `install.sh` use the same apt options (stdin closed, existing config files kept, busy
  apt lock waited for).

**`uninstall.sh`: complete removal for a clean reinstall**
- `sudo ./uninstall.sh` removes services, units, kiosk display profile, remote-support firewall table, web
  server site, helpers, all releases, configuration, credentials, database, quarantine and the service user.
  You must type WIPE (or pass `--yes`); a final backup of configuration, credentials and database is written to
  `/root` first (`--no-backup` skips it); `/var/backups/kiosk-mav` is kept unless `--purge-backups`.
  Ubuntu packages and files already delivered to archive destinations are left alone.

## 2.2.0

**Any file type, not only media**
- New format families with full content validators: PDF, RTF, Office (docx/xlsx/pptx/vsdx and the legacy
  OLE2 doc/xls/ppt/vsd/msg), OpenDocument (odt/ods/odp/odg), plain text, CSV/TSV and JSON. Each one checks
  the real structure (an installer renamed to .doc or a JAR renamed to .docx is a disguised file).
- Active content in documents: VBA/XLM macros, ActiveX, embedded executables/OLE objects, remote templates,
  DDE, PDF JavaScript/Launch/embedded files (also inside compressed object streams and hex-escaped names),
  CSV formula injection and password-protected documents. Each role decides: block (default) or allow and
  log (findings go to the audit log and the manifest). Small documents are already checked on the review step.
- Custom formats (Roles & formats › Custom formats): an admin defines an extension with a leading byte
  signature or "plain text" for a customer's own file type; roles then tick it like any format.
  Executables, scripts, installers, disk images and HTML can never be defined.
- Camera card index files (AVCHD .bdm/.mpl/.cpi) and GoPro/DJI .lrv proxies are verifiable formats, so a
  normal camera card no longer stops a strict transfer.
- Upgrade: migration `0004_v22` (role `active_content_action` and `archive_action`, `custom_formats` table).

**Every external drive, Mac and Windows formats, encrypted drives**
- Device kinds: USB flash, external HDD (old or new), external SSD, NVMe in a USB enclosure, USB card
  readers (SD/microSD/CFexpress/CFast/XQD/CF), built-in SD readers (`mmcblk`, eMMC stays excluded) and
  optical data discs. Thunderbolt/USB4 NVMe is a DMA-capable PCIe device and stays off unless root runs
  `kiosk-mav-ctl external-nvme on`.
- Filesystems, all strictly read-only (block device set ro, no journal replay, `nosymfollow`): FAT/exFAT
  (exfat-fuse fallback), NTFS (ntfs3, then ntfs-3g; a hibernated Windows volume opens read-only instead of
  being "fixed"), HFS+/HFS, APFS (kernel module or apfs-fuse), ext2/3/4, XFS, Btrfs, ISO9660, UDF.
- Encrypted drives: BitLocker (password or 48-digit recovery key, via `cryptsetup --type bitlk --readonly`
  with a dislocker fallback), LUKS and APFS FileVault. The secret goes to the root helper on stdin only
  (never argv, logs or disk); 5 wrong tries per drive serial lock it for 15 minutes; `usb.unlocked_ro` and
  `usb.unlock_failed` (critical on the last try) are audited. `POST /api/usb/devices/{id}/unlock`; a locked
  drive answers 423 on browse/review/start.
- The drive step shows the device kind, friendly format name and size, groups the partitions of one disk,
  hides EFI/MSR/recovery/Apple boot partitions and empty card slots, shows locked partitions with an unlock
  sheet and unreadable ones greyed out with the reason.
- Admin overview: "Drives this kiosk can read" lists each format as ready or with the package to install.
  `install-system.sh` installs the optional packages one by one (`KIOSK_MAV_NO_APT=1` skips them).
- More Mac/Windows/camera junk is ignored (.Trashes, .DocumentRevisions-V100, .apdisk, $Recycle.Bin,
  FOUND.000, Sony/Canon index files…); a config that still has the 2.1 default list gets the new one.
- Guide: new sections "Which drives can I plug in?", "Opening an encrypted drive", "Drive and format
  support" (admin) and "The drive appears but won't open"; step 1 and "The drive doesn't appear" updated.

**Archives open like folders**
- zip, 7z, rar, tar (.tar.gz/.tgz/.tar.bz2/.tar.xz) show a new folder "<name>-extracted" next to the
  archive. The drive stays read-only: the content is extracted into the kiosk's sandbox
  (`<scratch>/_archives`), removed on unmount/eject and after 12 hours at the latest.
- Every file inside goes through the normal pipeline (role formats, preflight, deep check, AV, CDR); the
  manifest records `source_archive` (path on the drive and SHA-256). "All allowed files" expands archives too;
  an archive whose content was taken is left out unless the role allows its own format.
- Fail-closed: absolute paths, `..`, links and device entries, more than 20,000 entries or 8 GB (or the free
  scratch space minus 2 GB), a compression ratio over 250:1 and nesting deeper than 3 refuse the archive;
  real written bytes are counted. zip/tar use Python's parsers; 7z, rar and AES zip use 7-Zip inside
  bubblewrap. Duplicate names get " (2)"; nothing is ever overwritten.
- Passwords: `POST /api/usb/devices/{id}/archive-unlock`; a wrong password extracts nothing. Audit events
  `usb.archive_extracted`, `usb.archive_rejected`, `usb.archive_password_failed`.
- Per role: "Archives" open like folders (default) or stay closed (`role_profiles.archive_action`,
  migration `0004_v22`).
- Installer adds bubblewrap and 7zip-rar (optional).

**Antivirus update source per engine** (Antivirus › Manage › Update source…)
- ClamAV and Kaspersky KESL: vendor servers (as before), company mirror (ClamAV `PrivateMirror`, KESL custom
  source), Kaspersky Security Center (KESL), signed offline package, or "from central management" (the kiosk
  pulls the same package from `<policy folder>/avpacks/<engine>.kmavpack`, or `fleet.avpack_url`).
  Mirror and central sources update automatically every N hours (default 4); with them ClamAV's own
  freshclam daemon is turned off so it cannot overwrite the organisation's database.
- Packages: `kiosk-mav-avpack build|verify` (new tool). Ed25519-signed with the organisation key
  (`fleet.trusted_public_keys`, purpose `kiosk-mav-avpack-v1`); every file hash-checked, no extra files,
  engine must match, anti-rollback (newer than the last applied), ClamAV files re-checked with `sigtool`.
  `PUT /api/scanners/{id}/update-settings`, `POST /api/scanners/{id}/update-pack`.
- Helper: `kiosk-mav-av-update <engine> [--vendor | --mirror URL | --console | --from-dir DIR]`; the helper
  daemon accepts only these modes and the folder must be under `/var/lib/kiosk-mav/av-packs/<engine>`.
- Audit: `admin.scanner_update_source`, `scanner.update_pack_applied|rejected|failed`.
- Upgrade: migration `0004_v22` adds `scanner_engines.update_json`.
- Guide: new section "Antivirus update source"; inline `commands` render as code.

**Secure org storage per user** (Users › Secure org storage)
- The admin gives each user their own protected destination: a registered **org drive** (USB stick or disk)
  or a **personal folder** on one of the organisation's servers (any SMB/SFTP/NFS/local destination,
  `<server>/<folder>/…`, `{username}` by default, at most four levels). Only that user sees "My secure org
  storage" in the Destination step; role destination limits don't apply, formats and quotas do.
- Org drives: registered from the kiosk (exFAT, FAT32, NTFS or ext4 with a serial number); the kiosk writes
  `.kiosk-mav-orgdrive.json` + `.sig` signed with its own manifest key (purpose `kiosk-mav-orgdrive-v1`).
  A transfer mounts the drive writable (new helper action `usb.mount_rw` / `kiosk-mav-mount mount-rw`,
  `nosuid,nodev,noexec,nosymfollow`) only for that transfer and only after the serial, the registration and
  the marker match; files go to `Kiosk-MAV/` with the same atomic staging and SHA-256 read-back. One drive
  belongs to one user; a registered drive is listed in step 1 as destination-only and can never be a source;
  it cannot be ejected while a transfer writes to it. Retiring a drive unassigns it and invalidates its marker.
- API: `GET /api/admin/secure-storage`, `POST /api/admin/org-drives`, `PATCH /api/admin/org-drives/{id}`,
  `POST /api/admin/org-drives/{id}/retire`, `PUT /api/admin/secure-storage/{username}` (kind
  none|drive|folder), `POST /api/admin/secure-storage/{username}/test`. `/api/destinations` adds the
  user's own entry with `secure: {kind, label, available, reason}`; `/api/usb/devices` marks `org_drive`.
- Audit: `admin.org_drive_registered|renamed|retired`, `admin.secure_storage_assigned|removed|tested`.
- Upgrade: migration `0004_v22` adds `org_drives` and `secure_storage_assignments`; a single system
  destination row with driver `secure_storage` is created on first use and hidden from Destinations.
- Dev mode: `ui.mock_orgdrive_root` adds a second simulated drive to try it without hardware.
- Guide: new sections "My secure org storage" and "Users' secure org storage"; steps 1 and 3, Users and
  Destinations updated.
- The "nothing to transfer" message no longer talks about photos and videos only.

**Remote support, phase 1** (Support page; "Request support" on the kiosk)
- "Request support" in the kiosk top bar (also on the sign-in screen) notifies the administrators with the
  kiosk name and address, the user, the time, the screen they were on and the last error, plus an optional
  message: Support page, a banner on Overview and the audit/SIEM event `support.requested` (WARNING). One open
  request per user; `remote_support.support_requests_per_hour` (default 6) per kiosk address.
- Remote session: the admin starts it from their own computer (never from the kiosk itself) with view only
  (default) or view and control, for 5–120 minutes (`remote_support.max_minutes`, default 60). New root helper
  `kiosk-mav-remote` runs wayvnc (cage) or x11vnc (Xorg) as the display user with TLS, a one-time password
  (stdin only, shown once, never stored), an nftables rule that admits only the admin's address, and
  `RuntimeMaxSec` so systemd ends it even without the service. The kiosk shows a yellow bar with who is
  viewing and until when; the person at the kiosk can end it. Off unless root runs
  `kiosk-mav-ctl remote-support on`.
- API: `POST /api/support/request`, `GET /api/support/mine`, `POST /api/support/{id}/cancel`,
  `GET /api/support/remote-status`, `POST /api/support/remote/stop`, `GET /api/admin/support`,
  `POST /api/admin/support/{id}/handle`, `POST /api/admin/remote/start|stop`.
- Audit: `support.requested|cancelled|handled`, `remote.session_started|ended|expired|failed`.
- Upgrade: migration `0004_v22` adds `support_requests`; installer adds wayvnc, x11vnc, nftables (optional).
- Guide: new sections "Requesting support" and "Support and remote sessions"; the top bar subtitle now says
  "Secure file transfer from external drives".

**Branding** (Settings › Branding)
- The organisation's display name (≤40 characters) and tagline (≤80), logo, a logo for dark mode and a sign-in
  background replace the product name on the public layer only: sign-in, the transfer screens, the guide's
  top bar and the browser title. There the product name and version are not shown (`/api/health` gives
  `service`/`version` to the appliance itself only). The admin panel, logs, audit/SIEM events and manifests
  keep the real name Kiosk-MAV.
- Organisation colour for buttons, selections and marks, with a live contrast check: red and near-red are
  refused (red means danger on the kiosk), very light/dark colours and colours close to the green/amber status
  colours get a warning; light and dark variants and the text colour on buttons are computed to reach 4.5:1.
- Images are rebuilt, never served as uploaded: SVG through an element/attribute allow-list (no scripts, event
  handlers, `foreignObject`, `style` elements, external or `data:` links; DTDs refused); PNG/JPEG/WebP
  re-encoded with Pillow (metadata dropped, size capped). Logo: SVG or transparent PNG, ≥512 px, ≤1 MB; a
  warning when a raster logo has no transparency. Background: ≥1280 px wide, ≤4 MB, saved as JPEG. Served from
  `/branding/<slot>` with a `sandbox` CSP and `nosniff`.
- Live preview of the sign-in screen while editing; "Back to default" resets everything.
- API: `GET /branding/theme.css`, `GET /branding/{logo|logo_dark|background}`, `GET|PUT /api/admin/branding`,
  `POST /api/admin/branding/check-accent`, `POST|DELETE /api/admin/branding/{slot}`; `/api/auth/providers`
  returns `brand`. Audit: `admin.branding_updated`, `admin.branding_image_set`, `admin.branding_image_removed`.
- Config: new `branding` section (images live in `<data_dir>/branding`). No migration.
- Guide: new section "Branding: name, logo and colour"; "General settings" updated; two new words.

## 2.1.0

**Allowed formats are set per role only**
- The global `policy.allowed_extensions` is gone (config, API, fleet bundles, UI). Each role's own list is
  the only whitelist; an unknown role or an empty list allows nothing.
- Upgrade: migration `0003_role_formats` folds an old global list into the roles (a role that relied on the
  global list gets it; an explicit role list is narrowed by it), then the key is removed from config.yaml.
- A role may only allow formats the validator can verify (`GET /api/admin/formats`) and needs at least one.
- `PUT /api/admin/policy`, `/siem` and `/ui` are partial updates: fields not sent keep their value
  (the old UI reset `min_clean_verdicts_per_file`, SIEM TLS settings and LDAP/OIDC group maps).

**New web UI** (design rules in `docs/DESIGN-LANGUAGE.md`, adapted from the 360 home panel)
- Operator flow as five steps, one question per screen: drive, files, destination, review, scan & transfer,
  then a plain result with eject / new transfer / sign out.
- Review screen blocks a start that the policy would abort (disguised files under the strict policy, quotas).
- Admin panel with a grouped sidebar: overview, engines, scan policy, quarantine, roles & formats (grouped
  format picker), users & sessions, sign-in methods, destinations, transfers, file checks, system events,
  settings (general, SIEM with TLS, central management).
- Waiting states use the thinking-orbs engine (MIT, vendored); Vazirmatn (OFL) and Lucide icons (ISC) are
  bundled, so the kiosk stays fully offline. Light and dark, phone to desktop.
- Touch mode for the kiosk screen: a hand button in the top bar switches it for the session; "Start in
  touch mode" (`ui.kiosk_mode`) or `?kiosk=1` / `?osk=1` make it the start state. Bigger text and targets,
  no sticky hover, the on-screen keyboard, pages and sheets stay above it, ↵ moves to the next empty field.
- Guide (`frontend/guide.js`, `docs/GUIDE.md`): about 40 sections in Persian and English, each with
  numbered steps, an example, "if something goes wrong" and keywords; chapters for operators (getting
  started, the transfer step by step, results, receipts), admins (daily work, roles and formats, users,
  sign-in methods, destinations, policy, settings), problems and a dictionary. "?" in the top bar opens the
  section of the current screen; "Go to this screen" opens it and lights up the spot. Operators see only
  their chapters; the sign-in screen has the guide too.
- Admin search (magnifier, `/` or Ctrl+K): pages, tabs and every setting (opens the page and lights up the
  field), users, roles, formats (which roles allow them), destinations, engines, transfers and the guide.
- Format search in the role sheet (extension or family name, "Ticked" filter, tick/untick all matches) and
  "Is my format allowed?" on the operator's files step.
- Disabled destinations are no longer offered to admins in the operator flow; the new-user password hint
  matches the server rule.

## 2.0.1

Fixes found while upgrading a real v1 kiosk (Ubuntu 26.04, Python 3.14):
- Upgrade: when neither cage nor a complete Xorg stack is present, the kiosk display is re-locked with
  cage and the packages are installed (previously Xorg was chosen with `--no-install` and the display
  service crash-looped).
- Upgrade: v1 kiosk leftovers (`kiosk-mav-ui`, `kiosk-mav-display-session` with
  `--ignore-certificate-errors`, desktop autostart entry) are removed.
- `kiosk-mav-kiosk` is installed in PATH (`/usr/local/sbin`).
- Visible progress for the Python dependency and display package steps; `apt-get update` has timeouts
  so a dead mirror no longer hangs the kiosk setup; a failed dependency install triggers the automatic
  rollback.
- No "Permission denied" noise for read-only `consoleblank`.

## 2.0.0 – first production release

**Security**
- Server-side sessions (HttpOnly cookie + CSRF), TOTP, lockout, idle timeout; tokens never in query strings.
- Per-user transfer ownership, device/user locks, WebSocket origin + session checks.
- Tamper-evident audit hash chain (`kiosk-mav-ctl audit-verify`).
- AES-GCM encrypted quarantine vault; secrets encrypted at rest (systemd credentials).
- Ed25519-signed transfer manifests + standalone `kiosk-mav-verify` for the archive side.
- Privilege separation: root helper daemon (SO_PEERCRED), no sudoers grant, hardened systemd units.
- USBGuard deny-by-default + approved-media mode; host check for CVE-2026-98232 "USB2Shell".

**Reliability**
- Worker pool, crash recovery of interrupted transfers, janitor (sessions, scratch, retention, audit pruning).
- Alembic migrations with v1 baseline stamping and downgrade to the exact v1 schema.
- `/api/admin/health`, `/metrics`, structured JSON logs.

**Kiosk**
- Full-screen kiosk on a physical monitor (cage/Wayland, Xorg fallback), locked Chromium policies,
  on-screen keyboard (FA/EN), outage overlay, rotation/touch support (`kiosk-mav-kiosk enable`).

**Fleet (Phase 4)**
- Centrally managed, Ed25519-signed policy bundles with anti-rollback serials (`kiosk-mav-policy`),
  signed heartbeats, `/api/admin/fleet`.

**Operations**
- Releases layout `/opt/kiosk-mav/releases/<v>`, hash-locked dependencies, Python 3.11+.
- `upgrade.sh`: v1 → v2 migration with backup, health gate and automatic rollback; `--rollback` to v1.
- CI (ruff, mypy, shellcheck, pytest on 3.11/3.12) and tag-driven release tarball + sha256.
