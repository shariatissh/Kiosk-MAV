# Central management console and install roles (2.5)

One package, three roles. The installer asks a single question (or takes `--role`):

| Role | What it is | Has | Does not have |
| :--- | :--- | :--- | :--- |
| `kiosk` (default) | the transfer kiosk | everything before 2.5 | — |
| `central` | central management console | devices, connect codes, groups with settings profiles and optional lockdown, alerts (SIEM), antivirus packages for devices, emergency codes | transfers, antivirus engines, roles, destinations, USBGuard |
| `mav` | web multi-antivirus check | users upload a file in the browser, every enabled engine checks it, per-engine verdicts, admin report | transfers, roles' formats, destinations |

`deployment.role` is set by the installer only (`--role`, the interactive question, or kiosk for a non-interactive
install). It is never changed from the web; `sudo kiosk-mav-ctl role` prints it. Upgrades keep it (installations
from before 2.5 have no `deployment` section, which means `kiosk`). Setup steps, health checks, the admin menu,
the guide and the search all follow the role.

## Setting up a console (step by step)

1. Install a fresh machine (a VM is fine): `sudo ./install.sh --role central`. The installer makes the console
   certificate authority (`central-init`) and opens TCP 8443 in nginx. Allow 8443 from the kiosks and 443 from
   administrators in the network firewall.
2. Open `https://<console>/`, type the setup code and go through the console's setup: first administrator,
   two-step sign-in (QR), management network, name, **Console address** (the name or fixed IP devices reach the
   console at; empty = the main IP), final check. There are no antivirus, policy, roles or destinations steps.
3. **Devices › Add device** makes a one-time connect code. On each kiosk or MAV server paste it under
   **Settings › Central console** (or `sudo kiosk-mav-ctl central-connect 'kmav://…'`).
4. **Groups & profiles**: make a group, choose its managed settings, lockdown level and exception users, then put
   devices in it. A device without a group is only monitored.
5. Optional: **Antivirus updates** to hand out ClamAV `.cvd` files or signed packages to the groups that take them.

Console menu (2.5.1): *(daily)* Overview, Alerts · **Devices**: Devices, Groups & profiles, Antivirus updates ·
**Administration**: Administrators, Sign-in methods, System events, System & network, Settings (tab **Console** holds
the `central.*` settings). Ordinary users who sign in to a console see only "This console is for administrators only".

## Model: vCenter and ESXi

* Devices (kiosks and MAV servers) **pull**: every `central.checkin_minutes` (default 5, with jitter) the device's
  agent calls the console, sends facts (version, health, engines and database age, 24 h counts, compliance,
  last drift, emergency override), fetches its **signed desired state** if the serial changed, applies it, and
  reports the result. The console never connects to a device.
* **Groups** carry a settings profile (an allow-list in `backend/app/central/profile.py`), a lockdown level,
  exception users, auto-remediation and "antivirus updates from this console". A device without a group is only
  monitored.
* **Lockdown is optional** (per group):
  * `off` (default): the local panel works fully. A local change to a managed setting is reported as
    *not compliant*; the console can re-apply, or the group puts it back automatically (`auto_remediate`).
  * `normal`: managed settings are locked on the device (`CENTRALLY_MANAGED`), the device's admin panel opens only on
    its own screen (like the DCUI) or for exception users; drift in the files is corrected at each check-in.
  * `strict`: the device's admin panel is closed (`LOCKDOWN_STRICT`) except for exception users or after an
    emergency code.
* A device removed from the console, disconnected with an emergency code, or by root
  (`kiosk-mav-ctl central-leave`) is at once fully local; its settings keep their current values.

## Enrolment and trust

1. The console's installer runs `kiosk-mav-ctl central-init`: an internal CA (EC P-256; key encrypted with the vault
   key), the agent-port server certificate for the fixed name `central.kiosk-mav.internal`, a random secret shared
   with nginx, and `nginx-agent.conf`. The agent port is `8443` by default (`system/nginx/kiosk-mav-agent.conf`); since 2.8.3 it can be another port, see "Changing the device port" below.
2. **Devices › Add device** makes a one-time connect code `kmav://HOST:8443/CODE#<CA SHA-256>` (hashed in the
   database, default 24 h, 20 failed tries per IP per hour). **Devices › Connect codes** (2.8.6) lists the codes
   that still work (**Codes waiting to be used**, with the time left, **Cancel** and **Cancel all waiting codes**)
   apart from the **Code history**: used (with the device it connected and that device's state now: online,
   offline, has not checked in yet, removed), expired and cancelled (with who cancelled). A closed code that is
   tried again is counted on its row (`late_tries`, last time and address) and logged as `central.connect_refused`.
   API: `GET /api/central/connect-codes?scope=active|history|all` (default `all`, the 2.5 list) and
   `POST /api/central/connect-codes/cancel-open`.
3. The device fetches the CA from `/api/agent/v1/ca`, refuses it unless its SHA-256 equals the code's fingerprint,
   makes its own key and CSR, and enrols. It receives a client certificate (CN = device id, clientAuth, 365 days,
   renewed automatically), the console's Ed25519 state key (pinned) and a per-device emergency secret (stored
   encrypted with the device's vault key).
4. Every later call goes through nginx on 8443 with mutual TLS; nginx adds the secret and the verified certificate;
   the backend re-verifies the certificate against the CA and matches its fingerprint to the device (or its previous
   certificate during renewal). The SNI/host name check uses the fixed name, so a new console IP needs no new
   certificate. Port 443 answers 404 for `/api/agent/`.

## Desired state

`kiosk-mav-state/1`, signed with the console key (purpose `kiosk-mav-state-v1`), with a strictly increasing serial.
The device checks the signature, device id and serial, cleans every setting against the same allow-list and the
production lock, and applies all or nothing; a refused state raises the console alert `profile_rejected`.
Never manageable: LDAP/OIDC wiring, local accounts and the break-glass login, remote network changes, engine
connection details, roles, destinations. `auth.admin_allowed_networks` always keeps loopback.

## Device page and per-device settings (2.8.7)

Each device opens as a full page (**Devices › a device**) with the tabs **Summary**, **Settings**, **Antivirus**
and **Alerts**; **Back** returns to the page it was opened from. The **Settings** tab works like ESET PROTECT policies
or KSC locks: every setting of the allow-list (plus **Lockdown** and **Put local changes back automatically**) is
listed with its value on the device and its source:

| Source | Meaning | Stored |
|---|---|---|
| From group "X" | inherited from the device's group | nothing |
| Set on this device | the console applies another value on this device only | `{"mode": "value", "value": …}` |
| Local | the group manages it, this device does not; its local administrator decides | `{"mode": "local"}` |
| Not managed | neither the group nor the device manages it | nothing |

Changing an inherited setting first asks to break the inheritance for that one setting; **Use the group's value**
and **All back to the group** undo it. Overrides live in `central_devices.overrides_json` (migration `0009_v287`),
are cleaned with the same allow-list as group profiles (`central/inherit.py`), survive a change of group, and work for
a device with no group. The signed state carries the effective result (group + overrides), so devices need no
change. Every change is audited as `central.device_setting` (key, before, after, group). The groups list and a
group's page name the devices that have own settings; the devices list shows "N own setting(s)".
API: `GET /api/central/devices/{id}/settings`, `PUT …/settings {key, mode: value|local|inherit, value}`,
`POST …/settings/reset`.

## Monitoring: power, availability and transfer reports (2.8.8)

**Monitoring** (side menu) has three tabs: **Dashboard**, **Events** (the timeline of every device, filterable) and
**Transfer reports** (search, filters, details, CSV export). The device page has the same **Events** and **Transfers** tabs.

**Dashboard (2.9.1, `central/dashboard.py`).** A period (24 hours, 7 days, 30 days) and a group filter (all, one
group, no group) on top; it refreshes every minute. **Right now**: devices in contact out of all, and the split
online and ready / online but not ready (the device's own `ready` is false) / offline / shut down / not yet seen; a
tap filters the history below. Four cards for the period, each with the difference to the period of the same length
before it: fleet availability (with a trend line), outages (console `offline` events, total time out of contact),
unexpected shutdowns and service crashes, transfers (with the number that had a threat). **Device status history**: one
strip per device, oldest left to **now** right, one cell per hour (24 h), 4 hours (7 days) or day (30 days), cut at
the viewer's own hours and days (`tz` = the browser's `getTimezoneOffset`); devices with problems first; hovering a
cell gives its time and shares. Below: a stacked transfers chart (one bar per hour or day: clean / failed / with a
threat) and the incidents of the period.

**Power events** (`central/power.py` on the device). A device cannot report a power cut while it happens, so it is
found at the next start, as Windows does with event 6008:

| On the device | Console event | Alert |
|---|---|---|
| every minute: `agent/alive.json` = boot id + time | — | — |
| service stops: `agent/shutdown.json` = how (`reboot`, `poweroff`, `shutdown` from systemd's queued target, or `service_stop`); told to the console at once (≤ 4 s) | `shutdown` | — |
| next start, new boot id, shutdown marker of the previous boot | `startup` (previous: reboot / poweroff, down time) | — |
| next start, new boot id, no marker | `startup` previous `unexpected` (power cut, hard reset, freeze, kernel crash), down time = last alive → boot | `unexpected_shutdown` (warning, event) |
| next start, same boot id, no marker | `service_start` previous `service_crash` | `service_crash` (warning, event) |
| check-in fails, then works | `console_unreachable` (since, until, tries) | — |

The console adds `offline`, `powered_off` and `online` (with the time it was away). A device whose last event is a
`poweroff`/`shutdown` shows as **Shut down** with the info alert `powered_off` instead of the critical `offline`; one
that went to `reboot` and did not come back is offline. Events wait on the device (`pending_events`, at most 100) and
are sent after each check-in to `POST /api/agent/v1/events`; every event has a uid, repeats are ignored.

**Availability** = time in contact / (time since connected − time shut down on purpose). Each check-in in a slice
counts as `checkin_minutes` in contact (at most the slice); the current slice also counts the time since the last
check-in while the device is online. "Shut down on purpose" runs from a `shutdown` event to the next `startup` /
`service_start`; for `reboot` and `service_stop` only up to `offline_after_minutes` (one that does not come back is
an outage, as for the device state). A slice is **up** (≥ 75 % in contact; **not ready** when the device said not
ready in most check-ins), **partial**, **down** (≤ 15 %), **off** (half or more shut down on purpose) or **none**
(not connected yet). Check-ins are counted per slice in SQL, and kept `central.history_days` (30) days, so the 30-day
view is complete only with the default or more.

**Transfer reports** (`central/reports.py`). The check-in answer carries `transfer_reports` (console setting
`central.transfer_reports`): `full` (user, project, destination, drive, counts, sizes, and for each stopped file its
path, status, threat names, engines and SHA-256), `anonymous` (no user, project or paths; the console also drops them
if a device sends them) or `off`. The device sends what finished since `transfer_cursor` (first time: 7 days back) to
`POST /api/agent/v1/transfers`, in batches of 100. File contents are never sent. File check servers (role `mav`)
send none. Events and reports are kept `central.report_days` (180) days.

Admin API: `GET /api/central/monitoring?range=24h|7d|30d&group=&tz=`, `GET /api/central/events?device=&kind=&days=`,
`GET /api/central/transfers?device=&status=threats|completed|failed&q=&days=&limit=&offset=&format=csv`,
`GET /api/central/transfers/{id}`.

## Support requests and the command channel (2.8.9)

**Support requests** (side menu) shows what people asked for on the kiosks ("Request support", see the kiosk's own
Support page): who, when, which kiosk and address, which screen or step, the message or error. A 2.8.9 device pushes
its requests to `POST /api/agent/v1/support` the moment one is made, cancelled or handled, and again after every
check-in (open ones plus those of the last 7 days); the console keeps its copy in `central_support` (device + the
request's id on the device), raises `support_waiting` with the user, message and time, and audits
`central.support_requested`. **Done** on the console marks it handled and tells the device, which closes it there too.
An older device only reports the number of open requests in its facts, and the alert has no details.

**Commands.** The console still never opens a connection to a device. A connected device keeps one long poll open on
the agent port: `GET /api/agent/v1/commands?wait=25` (mutual TLS like every agent call; nginx's `proxy_read_timeout`
on `/api/agent/v1/` is already 1200 s). The console answers it as soon as an administrator queues a command
(`POST /api/central/devices/{id}/commands`, kept in `central_commands`), otherwise with an empty list after 25 s, and
the device asks again at once. The device runs the command and posts the result to `POST /api/agent/v1/commands/{id}`;
the admin page follows it with `GET /api/central/commands/{id}`. A command not picked up within 2 minutes, or not
answered within 3, expires; nothing runs later by surprise. The long poll holds no database connection while it
waits. A device whose console is older than 2.8.9 (404) asks again only every 10 minutes.

| Command | On the device |
|---|---|
| `checkin` | checks in now (takes new settings at once) |
| `support.handle` | marks the request handled (`central:<admin>`) |
| `remote.start` | the remote session of the device's own Support page (`support.py`), with every rule it has: only if root ran `kiosk-mav-ctl remote-support on`, only for the address of the administrator's computer as the console saw it, at most the device's `remote_support.max_minutes`, banner on the kiosk screen, the user can end it. Browser viewer: opens for an administrator of the device signed in from that same address (the console's administrators are not users of the device); VNC app: the one-time password is shown once, to the administrator who asked |
| `remote.stop` | ends the running session |

The device page has a **Support** tab (its requests and the **Help this device** card: remote support on/off as the
device reports it, the running session, **Open the device panel** (`https://<address>/#support`), **Check in now**,
**Start / End a remote session**); the same actions are in **More**. Audit: `central.command`, `central.command_done`,
`central.support_handled` on the console; `agent.command`, `remote.session_started` / `remote.session_ended` (marked
`from: central`) on the device.
## Emergency codes

On the device: **Emergency code › Get a request code** (8 characters, 30 minutes, 5 tries). In the console:
**Devices › device › More › Emergency code for this device** with action *open the panel* (1–24 h) or
*disconnect*, and a reason. The answer `U02-XXXX-XXXX-XXXX` / `D01-…` is an HMAC of the device id, request code,
action and hours with the device's secret, so it works with no network. Issuing and using are CRITICAL audit events.

## Alerts

One open alert per device and kind. Critical: `offline`, `not_ready`, `profile_rejected`. Warning: `stale_db`,
`engine_problem`, `not_compliant`, `emergency_open`, `cert_expiring`, `kernel_usb`, `support_waiting`, and since
2.5.3 `hardening` and `vulnerable` (critical when a critical item is involved), `release_needed`, and the console-level
`vuln_feed` (no vulnerability database, or an old one). 2.8.4 console-level: `console_disk` (warning below 10 % or
2 GB free on the data disk, critical below 3 % or 512 MB: SQLite fails with "disk I/O error" when it is full) and
`vuln_feed_update` (info, `notify` mode: a newer vulnerability database is published).
2.14 console-level: `engine_licence` (an engine licence has 30 days or less, has ended or is not activated;
critical from 7 days; opened again at 30, 14, 7, 1 and 0 days even after an acknowledgement; see
[ENGINE-CONTAINERS.md](ENGINE-CONTAINERS.md#licences-installers-and-refresh-builds-214)).
2.17: `audit_cut` (critical: a device's event log got shorter or was changed), `engine_build_failed`, `backup_failed`
(also for the console's own backup) and `rollout_stopped`. The list has pages, a date filter and CSV.
Info events (closed with "Seen"): `threats_blocked`, `drift_corrected`, `device_left`. Every alert is an audit
record, so it reaches the SIEM when forwarding is on.

### Messages about alerts (2.17)

Menu **Messages** (`/api/central/notify`, `central/notify.py`): e-mail through your own mail server, SMS through the HTTP
address of your provider (`{to}`, `{text}`, `{token}`), and a webhook (JSON, signed with HMAC-SHA256 in
`X-Kiosk-MAV-Signature` when a key is set). Choose critical only or warnings too, the language, kinds that are never sent
and whether the end of an alert is reported. A message that fails is sent again after 1, 5, 15 and 60 minutes and then
every three hours for a day. **Save and send a test** shows the server's answer in plain words.

## Upgrading the devices (2.17)

Menu **Devices › Upgrade devices** (`/api/central/rollout`, `central/rollouts.py`).

1. Upload `kiosk-mav-<version>.tar.gz`. The console checks the signature and keeps one release.
2. **Start upgrading…**: choose the devices, mark trial devices, how many at a time, the wait between groups and, if you
   like, the hours (each device's own clock).
3. A device downloads the release over its mTLS connection, checks the signature again, waits for a running transfer,
   makes a backup, upgrades, and goes back by itself if the new version does not start. The console counts it as done
   when the device reports the new version.
4. The first failure stops everything and raises `rollout_stopped`. Then: try again, skip that device, or cancel.

A device needs 2.17 and a release key, so its first upgrade to 2.17 is by hand. Upgrade the console itself first, by hand.

## Shared roles, destinations and antivirus choices (2.17)

**Groups & profiles › a group › Shared roles, destinations and antivirus choices** (`central/shared.py`). Set up one device,
**Take from a device…**, look through the list, **Save and apply**. The items travel in the signed desired state and are
matched by name: missing ones are created, those with the same name are made equal, nothing is deleted. Passwords of
destinations come along only when asked for, encrypted for the console and then for each device. Users never come along.

## Device security: hardening and vulnerabilities (2.5.3)

Menu **Devices › Device security** (`/api/central/security`). Two parts:

**Hardening baseline** (`backend/app/hardening.py`, runs on every device, read-only, as the service account). Each
check-in carries every result (`facts.hardening`: id, category, severity, state, observed; title/fix/command in Persian
and English for failed and unknown items). Checks: `sysctl_file`, `sysctl_live` (the values of
`99-zz-kiosk-mav-hardening.conf` in `/proc/sys`), `udev_media_rule`, `helpers_root_owned`, `app_code_readonly`,
`no_v1_sudoers`, `private_files`, `services`, `usbguard`, `kernel_usb_cves`, `reboot_pending` (baseline) and
`usb_deny_before_bind`, `secure_boot`, `apparmor`, `ssh` (recommended; no alert). Failed baseline checks of level
warning/critical raise the `hardening` alert (except `kernel_usb_cves`, which keeps its own `kernel_usb` alert). On the
device: `kiosk-mav-ctl host-check [--json]` shows the same list, `sudo kiosk-mav-ctl harden` puts back everything the
installer owns. New checks are added to `run_checks()`; the console shows whatever a
device reports, so an older console shows a newer device's checks.

**Vulnerability assessment** (`backend/app/inventory.py` on the device, `central/vulndb.py` + `central/vulnscan.py`
on the console).

1. The device builds its software inventory: `/etc/os-release`, running kernel, every installed package from
   `/var/lib/dpkg/status` (name, version, source package and version) with a `use` mark (`running_kernel`,
   `old_kernel`, `media` = handles untrusted drives/files, `network`), and the libraries bundled in Kiosk-MAV
   (Python environment, vendored npm libraries). The check-in carries only its SHA-256; the console answers
   `inventory_wanted` when it differs and the device sends it to `POST /api/agent/v1/inventory` (nginx: 4 MB).
2. The administrator uploads OSV files (**Vulnerability database** tab, `POST /api/central/security/feeds`, ≤ 2 GB):
   `https://storage.googleapis.com/osv-vulnerabilities/{Ubuntu,Debian,PyPI}/all.zip`, or a JSON/zip with Kiosk-MAV's own
   advisories (ecosystem `Kiosk-MAV`, package `kiosk-mav`). Files stay in `<data_dir>/vulnfeed/`; a new file for the
   same ecosystems replaces the old one. 2.8.4: the page sends the file as the raw request body
   (`application/octet-stream`, name in `X-File-Name`) with a progress bar; it is streamed straight into
   `vulnfeed/` (no multipart copy in `/tmp`) after the free space is checked from `Content-Length`. nginx gives this
   path the same 3 GB body limit as the antivirus package uploads (before 2.8.4 it had the 2 MB default: **HTTP 413**).
   A multipart form with a `file` field still works. Files copied onto the server: `sudo kiosk-mav-ctl vuln-import FILE…`.
   See *Online updates of the vulnerability database* below for the download modes.
3. The console builds an index of only the (ecosystem, release, package) pairs its devices have and matches each
   device: Debian version ordering (`dpkg --compare-versions` rules), PEP 440 for PyPI, semver for npm/Kiosk-MAV; OSV
   `ECOSYSTEM`/`SEMVER` ranges (`introduced`/`fixed`/`last_affected`). Ubuntu Pro (ESM) ranges count only with
   `vuln_include_ubuntu_pro`. Severity: the record's own rating (Ubuntu priority, GHSA level) or the CVSS 3.x base score.
4. Findings are grouped per source package and version, with the version that closes every fixable advisory and a
   fix path: `os_update`, `no_fix_yet`, `kiosk_mav_release` (a library inside the Kiosk-MAV package: only a new
   Kiosk-MAV release fixes it) or `kiosk_mav_upgrade` (a Kiosk-MAV advisory with a fixed version). The fleet view sums
   the last two up as **A new Kiosk-MAV release is needed** with the components, fixed versions and device counts.
5. Devices are re-checked when their inventory changes, when a database file is added or removed, every
   `vuln_check_hours` (24) and with **Check all again**. Alerts: `vulnerable` when a fix exists for something of at least
   `vuln_alert_min_severity` (high) that is not an old, non-running kernel; `release_needed`; `vuln_feed` when no file is
   loaded while devices report, or the newest change in it is older than `vuln_feed_max_age_days` (14).

Only Ubuntu and Debian are matched for the operating system; on any other OS only the bundled libraries are.

### Online updates of the vulnerability database (2.8.4)

`central.vuln_update_mode` (the **Updates from the internet** card) replaces the old boolean `vuln_online_refresh`
(`true` → `auto`, `false` → `off`, migrated when the configuration is read):

| Mode | What the console does every `vuln_check_hours` |
|---|---|
| `off` (default) | nothing; **Download now** and uploads still work |
| `notify` | `HEAD` on each of `vuln_feed_urls`; a newer file raises the info alert `vuln_feed_update`; downloading waits for a click (like Windows Update) |
| `auto` | downloads and loads newer files by itself, then re-checks the devices |

* A download is one background job at a time (`vulnscan.start_download`), so a 1 GB file never holds a request or the
  monitor's minute timer. Stages: `queued` → `checking_space` → `connecting` → `downloading` (bytes, size, speed) →
  `reading` (the OSV file is checked and loaded) → `indexing` (the index is rebuilt and devices re-checked) →
  `done` / `failed` / `cancelled`. API: `POST /api/central/security/refresh` (`{urls?, force?}`, 202; 409 while one runs),
  `GET /api/central/security/refresh` (job + per-address state + free disk), `POST /api/central/security/refresh/cancel`,
  `POST /api/central/security/check` (no download).
* Per address the console keeps in `<data_dir>/vulnfeed/online.json` what the server published (ETag,
  Last-Modified, size), what was downloaded from it, the last check and the last error, with a readable reason
  (no route/DNS/firewall, timeout, HTTP status, disk). The time of the last check survives restarts.
* A file counts as an update when nothing is loaded for that source, or when it is not the file downloaded last time
  and is at least 12 hours newer than the loaded one (OSV rebuilds its files many times a day). An unchanged source is
  skipped by **Download now** and by `auto`; the row's **Download** button forces it.
* Free space: the file's size plus 512 MB must be free before a download or upload starts (HTTP 507 for an upload).

## Antivirus packages from the console

Upload official ClamAV `.cvd` files (Talos signature checked, older versions refused) or a `.kmavpack` signed with
an organisation key the console trusts. The console re-signs the package with its own key; devices in groups with
"antivirus updates from this console" switch their engines to the `central` update source and fetch the package
over mTLS, trusting the console key they pinned at enrolment.

### Building a package in the console (2.9.0)

**Antivirus updates › Build a package** (next to ClamAV or Kaspersky) does what `kiosk-mav-avpack build` does, from
files sent from the administrator's browser (`POST /api/central/updates/build`, multipart `engine`, `label`,
`publish`, `keep`, `files` + `paths`):

* ClamAV: `main`/`daily`/`bytecode` `.cvd`/`.cld`/`.cud` (a `.cvd`/`.cld` must have a ClamAV header; `daily` is
  required); KESL: a Kaspersky Update Utility / KSC update folder, picked as a folder or sent as one `.zip`,
  `.tar` or `.tar.gz`; ESET (2.9.2): the ESET Mirror Tool output for ESET Server Security for Linux, folder or archive;
  the folder that holds `update.ver` becomes the package's top (`LinuxServer` when there are several), see
  [AV-UPDATES.md](AV-UPDATES.md#eset-for-linux-292);
* checked by the kiosk's own package rules before anything is signed (safe names, depth 8, at most 50,000 files and
  3 GB; no links, special files, absolute paths or `..`, also inside an archive); the folder's own name is dropped;
* signed with the console key (purpose `kiosk-mav-avpack-v1`), then **published** to the devices (as an upload
  would) and/or **kept for download** (`packs/builds/`, the last five; `GET /api/central/updates/builds/{id}/download`,
  `DELETE …/builds/{id}`). A device not connected to this console takes a downloaded package only if it has the
  console's public key (shown on the page, `console_public_key` in `GET /api/central/updates`) in
  `fleet.trusted_public_keys`.

nginx lets `/api/central/updates/build` take 3 GB like the other package uploads. Audit: `central.avpack_built`,
`central.avpack_published` (when published), `central.avpack_downloaded`, `central.avpack_build_deleted`.
## Web MAV (role `mav`)

`POST /api/mav/scan` (multipart, up to `mav.max_upload_mb`, at most 3 running per user). The kiosk's fail-closed gate
runs first; every enabled engine scans in parallel; `evaluate_scan_results` decides clean / infected / error /
insufficient. The file is deleted right after the scan; name, size, SHA-256 and verdicts are kept for
`mav.history_days`. Admin: **Checked files**, **Settings › File checks**. Standard users sign in from their own
computers on any network (2.5.2; on a kiosk they may only sign in at its screen); administrators only from the
management networks. A MAV server can be connected to a console like a kiosk.

## CLI

```
sudo kiosk-mav-ctl role                      # kiosk | central | mav
sudo kiosk-mav-ctl central-init [--force]    # console: CA + agent-port certificate (--force: all devices re-enrol)
sudo kiosk-mav-ctl central-connect 'kmav://…'  # device: connect
sudo kiosk-mav-ctl central-status            # device: connection, group, lockdown, compliance (JSON)
sudo kiosk-mav-ctl vuln-import FILE…         # console: load OSV all.zip/JSON files copied onto the server (2.8.4)
sudo kiosk-mav-ctl central-leave             # device: back to fully local, whatever the lockdown (CRITICAL event)
sudo kiosk-mav-ctl host-check [--json]       # any role: hardening baseline + kernel USB CVE state (2.5.3)
sudo kiosk-mav-ctl harden                    # any role: put back the installer's hardening (2.5.3)
```

## Changing the device port (2.8.3)

Devices connect to the console on one TCP port, `8443` by default. If another program on the console's server already
uses 8443 (a reverse proxy, another web app) or your network allows other ports only, choose another one:

- at install time: `sudo ./install.sh --role central --agent-port 9443`;
- later: `sudo kiosk-mav-ctl central-port` shows the port, `sudo kiosk-mav-ctl central-port 9443` changes it
  (add `--yes` to skip the question). It checks that nothing else listens on the new port, rewrites nginx, reloads it
  and goes back to the old port if nginx cannot start.

Allowed: 1024-65535 except `8440` (the service's own port behind nginx). The port is part of every connect code
(`kmav://HOST:9443/CODE#…`), so after a change devices that are already connected keep trying the old port and show as
**offline**: make a new code under **Devices › Add device** and connect them again (on the device: **Leave the
console**, then connect with the new code, or `sudo kiosk-mav-ctl central-leave` and `central-connect`). Connect codes
made before the change stop working. Open the new port in every firewall between the devices and the console. The
Settings › Console page shows the current port and the command.

## Firewall

Kiosks / MAV servers → console: `TCP 8443` (or the device port you chose, see below). Administrators → console: `TCP 443`. Nothing from the console to devices.
