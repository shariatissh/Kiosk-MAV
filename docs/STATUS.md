# Status and known limitations (2.17.0) / وضعیت و محدودیت‌های شناخته‌شده

Read this before a customer installation. این صفحه را پیش از نصب برای مشتری بخوانید.

## What is verified / چه چیزی آزموده شده

- **Automated tests**: about 1000 tests (API, pipeline, policy, roles, guide split, setup, central console,
  MAV, installer scripts, security regressions, and since 2.17 the pages in a real Chromium) run on every change in GitHub Actions. They use simulated drives,
  a simulated antivirus engine and no systemd, so they prove the logic, not the hardware integration.
- **Real installations of 2.17** (Ubuntu 24.04 with systemd and nginx in containers, 2026-12-27): fresh installs of a
  kiosk, a console and a web scan server; 2.16.0 upgraded to a signed 2.17.0, rolled back and upgraded again;
  `--force`; an encrypted backup downloaded, uploaded and restored; a kiosk connected to the console through nginx
  mTLS on 8443 and upgraded from the console; a release that cannot start (the kiosk went back by itself, the console
  stopped the upgrade); File test with a real clamd; the uninstaller. Not there: USB, USBGuard, a screen, Incus containers.
- **On a real kiosk**: the base kiosk of 2.2–2.3 has run on real hardware; issues found there were fixed
  (2.2.2 fresh-install problems, 2.3.3 ClamAV CDN refusal in Iran, 2.8.1 freshclam blocked by AppArmor from reading
  the update helper's temporary config).

## Not yet tested on real hardware / هنوز روی سخت‌افزار واقعی آزموده نشده

| Area | Since | Note |
| :--- | :--- | :--- |
| Phones and cameras by cable (MTP, PTP) | 2.17 | tested with fake jmtpfs/gphotofs programs and a fake USB tree; try an Android phone and a camera on a real kiosk before turning it on for people |
| Company sign-in (SSO) at the kiosk's own screen, LDAP two-step sign-in | 2.17 | tested with a fake LDAP server and a fake SSO server; try them with your own servers |
| Wi-Fi and IPv6 from the panel, clock and host name | 2.17 | the files and commands for NetworkManager and netplan are tested, not a real wireless card |
| Upgrades from the console, shared setup of a group, messages by e-mail, SMS and webhook | 2.17 | the upgrade ran for real between a console and a kiosk (above); messages with a local mail server and web server, shared setup with a real console process and the kiosk agent |
| Trusted publishers (Authenticode), rebuilt Office and PDF files | 2.17 | tested with programs signed by test certificates and documents made by LibreOffice; try files your organisation really receives |
| Install role question and browser first-run setup | 2.4 / 2.5 | the installer with `--role` and the first-run setup ran for real in 2.17 (above); the role question on a terminal only in tests |
| Central console: connect codes, mTLS on 8443 through nginx, signed profiles, lockdown, emergency codes, AV package distribution | 2.5 | connecting through nginx mTLS ran for real in 2.17 (above); the certificate renewal and lockdown only in tests |
| Hardening baseline and vulnerability assessment (central console) | 2.5.3 | checks run against a fake host tree and a sample OSV file in tests; not yet run with the full Ubuntu/Debian `all.zip` files or on a real kiosk with systemd |
| Web MAV server (role mav) | 2.5 | upload limits through nginx (3 GB) not tried with real large files |
| 2.5.1 menu and top-bar layout | 2.5.1 | checked in screenshots, not on the touch screen of a real kiosk |
| Network change with automatic rollback, power actions, admin terminal | 2.3 | depend on NetworkManager/netplan and systemd on the target |
| Encrypted drives (BitLocker, FileVault/APFS, LUKS), Thunderbolt NVMe, optical discs | 2.2 | depend on dislocker, apfs-fuse, cryptsetup and the exact hardware |
| Remote support (noVNC in the browser, VNC with TLS) | 2.2 | depends on wayvnc/x11vnc and nftables |
| ClamAV database A/B switch, live test and automatic rollback | 2.6.0 | the helper is tested with fake clamd/freshclam/sigtool; the real clamd reload timing, AppArmor with the `current` symlink and the 4 GB `ConcurrentDatabaseReload no` behaviour need a real 24.04 kiosk |
| Panel ClamAV update with the temporary freshclam config in `/var/lib/clamav` | 2.8.1 | the AppArmor rule is reproduced by the test's fake freshclam and the generated config is parsed by the real freshclam 1.5.4 of Ubuntu 24.04; confirm **Update database** on Saeed's kiosk after the upgrade |
| Enterprise formats (CAD, GIS, science, DICOM, certificates, IT, databases) and approved software | 2.7.0 | validators are tested with hand-built sample files; try real files from the customer's own programs (AutoCAD, ArcGIS/QGIS, PACS, Wireshark…) before roll-out, and one approved installer end to end |
| Engine containers after a reboot (`kiosk-mav-engine prepare`, tmpfiles.d) | 2.12.2 | the hand-made fix with the same tmpfiles entry was rebooted on the test kiosk once and the console twice (all engines came back, EICAR passed); the packaged version is covered by tests with a fake Incus: reboot the kiosk once after upgrading |
| Disguised-file detection (content identification, harmless renames, damaged/other format, trailing data) | 2.12.0 | measured on a corpus of real files made by ffmpeg, LibreOffice, Pillow and python-pptx plus renamed, damaged and disguised variants (0 false alarms, 0 misses); still try one drive of the customer's real files (phone photos, bank exports, scanner PDFs) and read the notes on the review screen |
| Administrator's File test (dry run of every transfer check on one or more files as one transfer, live engines, verdict per file with the rule behind it) | 2.13.0, several files 2.16.0 | automated tests with a simulated engine (pass, disguised, virus, archive, start problems, limits, nothing kept) and a dev-mode run with three simulated engines; still try it on a real kiosk with ClamAV, ESET and Kaspersky and a 500 MB file |
| Engine licences and installers without manual work (refresh builds, licence alerts, next licence, installer download with cancel) | 2.14.0 | automated tests with a fake helper, a local download server and the real alert path; on the real console still confirm: the ESET download address answers from the console's network, a refresh build of ESET and KESL publishes and the kiosk installs it, KESL's licence report wording, and the seat count in ESET Business Account after a few nightly refreshes |
| Group scanning (`scan_batch`, ESET once per group) | 2.11.1 | the ESET adapter's parsing follows the real `cls` output measured on Saeed's kiosk (ECLS 1.6, 2026-12-14) and is tested with a fake `cls` printing it; confirm on the kiosk after building ESET again: a transfer's files show "checked together with … other file(s)" and an EICAR in a group is named on the right file |
| Growing scan groups (8 → 64 files, 3 → 15 s) | 2.12.3 | ESET group speed measured on the test kiosk with 2.11.1 (62 files 317.5 s → 7.4 s); the smaller first group is tested in the pipeline, not yet timed on the kiosk |
| Live review and live scan screens | 2.8.0 | measured with simulated drives (a few thousand files, header reads slowed on purpose); check speed and the "slow file" note with a real slow USB 2 stick and a drive with tens of thousands of files |
| Central console device port other than 8443 (`--agent-port`, `kiosk-mav-ctl central-port`) | 2.8.3 | nginx rendering, validation and the install options are tested; the live port change on a console with devices already connected needs those devices connected again with a new code |
| Package builder in the console (ClamAV files, KESL folder or archive; publish and/or download) | 2.9.0 | tested with generated ClamAV-header files and a KESL-like folder, ZIP and tar (links and `..` refused), the built package verified by the kiosk's own `verify_pack`; a real Kaspersky Update Utility folder of several GB should be tried once through the browser before roll-out |
| Support requests from devices on the console; command channel (check in now, start / end a remote session, handle a request) | 2.8.9 | tested end to end with a real console process and the kiosk agent (long poll, result, expiry, support push); the VNC start itself needs a kiosk with wayvnc/x11vnc and remote support switched on, which the tests stub. Behind NAT or a proxy the device may see another address for the admin than the console did; then the browser viewer does not open (use the VNC app from the same network) |
| ESET update sources (vendor, mirror, ESET PROTECT, offline `.kmavpack`, central) and ESET packages built on the console | 2.9.2 | setting ESET's update server through `cfg --import-xml` and back, and ESET asking `<url>/update.ver`, were tried on a kiosk with ESET Server Security 13.2.58; helper, package rules and builder unit-tested. A full update from real ESET Mirror Tool output is not tested yet (Mirror Tool needs an offline licence file). ESET Endpoint Antivirus (`eea`) has a different Mirror Tool folder (BusinessLinux) and is not covered by the builder's folder choice |
| Monitoring dashboard: 24 h / 7 days / 30 days and group filter, state now, availability without planned shutdowns, status history per device, comparison with the period before, transfers chart, incidents | 2.9.1 | computed from check-ins and events in SQL; tested with generated check-ins (an outage and a planned shutdown), groups, ranges and the viewer's time zone. The 30-day view and comparisons need the check-in history (`central.history_days`, 30 by default); earlier time shows as unknown, not as down |
| Monitoring: power cut / reboot / shutdown / service crash / console unreachable / back online events, "shut down" state, availability, transfer reports (full / anonymous / off), CSV export | 2.8.8 | power logic unit-tested with a fake boot id; end to end with a real console process and the kiosk agent. A power cut is known only at the next start (like Windows event 6008); hard reset, freeze and kernel crash look the same. File check servers (role mav) send no transfer reports |
| Device page and per-device settings (inheritance: from the group, own value, local, back to the group) | 2.8.7 | tested end to end with a real console process and the kiosk agent; the device needs no change (the signed state carries the result) |
| Connect codes: waiting codes apart from the history, device of a used code, tries after a code closed | 2.8.6 | tested end to end with a real console process; the `Has not checked in yet` case (answer lost on the way) is shown but a kiosk in that state still needs a new code |
| Antivirus panel standard: same base settings for every engine, engine tab with folded advanced settings | 2.8.5 | every preset is checked by a test; the sheet itself was checked by syntax and markup tests, look at it once with each engine type you use |
| Vulnerability database online updates (off / notify / auto, background download with progress) and large uploads | 2.8.4 | tested with a local HTTP server and fake OSV files; the live download from storage.googleapis.com depends on the console's network (blocked in many places, the page then says why) |
| ESET Server Security / Endpoint Antivirus (`cls` scanner, licence and module age, real-time exclusions) | 2.8.2 | verified on Saeed's test kiosk with ESET Server Security 13.2.53.0 (health, EICAR self-test, exclusions apply/remove, module update); ESET Endpoint Antivirus (`eea`) uses the same `cls` and is covered by tests only. If the kiosk is managed by ESET PROTECT, a policy from the console can overwrite the exclusions |
| Kaspersky KESL, Microsoft Defender, Sophos, Bitdefender presets | 2.0+ | need the vendors' products and licences; ClamAV, YARA and custom CLI are covered by tests |

Recommendation: before a production roll-out, run `sudo kiosk-mav-ctl selftest` on the target hardware, try one
real transfer per destination type and per drive format you expect, and for a central console connect one kiosk,
apply a profile in each lockdown level and use an emergency code once.

## Installing without internet / نصب بدون اینترنت

- Since 2.17 every release also comes as `kiosk-mav-<version>-offline-ubuntu<24.04|26.04>.tar.gz` with the Ubuntu packages,
  the Python packages and the kiosk's browser. Installing and upgrading from it needs no internet and no mirror.
- What it does not bring: **virus databases** (they would be old on the day of installation; load them from the console,
  a mirror or the official files, [AV-UPDATES.md](AV-UPDATES.md); the ClamAV CDN refuses Iran) and the programs of
  commercial antivirus vendors.
- `apfs-fuse`, `dislocker` and `jmtpfs` are in the offline file as far as Ubuntu ships them for that version.
- The plain release file still uses an apt mirror and PyPI.
- Ubuntu 24.04 or 26.04 is required for a fresh install (22.04 only for upgrades, with a warning).

## Other limitations / محدودیت‌های دیگر

- The install role cannot be changed after installation; reinstall to change it.
- Users, Active Directory and SSO are set on each device; roles, destinations and antivirus choices can come from a
  group since 2.17.
- iPhones and phones with USB debugging or tethering switched on are not read. Files on a phone cannot be locked
  against changes by the phone itself while it is connected.
- Rebuilding (removing macros and scripts) works for docx/xlsx/pptx families, PDF, RTF and CSV, not for the old doc, xls
  and ppt formats or encrypted files; those follow the role's rule for active content.
- The signature check of software works offline and does not see revoked certificates.
- Networks that need a user name (802.1X) cannot be set up from the panel.
- The admin terminal is a Linux login prompt; keystrokes are not recorded by the app (use auditd/`pam_tty_audit`).
- While a browser-mode remote session runs, a local process on the kiosk could also reach the loopback VNC port
  (see [SECURITY.md](SECURITY.md#remote-support-22)).
- On a device upgraded from an older version where `bubblewrap` does not work, videos and 7z/rar archives are still
  opened outside the sandbox, with a warning on Overview; new installations refuse them instead.
