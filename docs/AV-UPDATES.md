# Antivirus signature updates (2.6.0)

Transfers stop when an engine's signatures are older than **72 hours** and *fail-closed on stale database* is on
(the default). On an isolated network, or in a country the vendor blocks, choose an update source that works there.

## Update sources (per engine)

**Antivirus engines › engine › Manage › Update source…**

| Source | ClamAV | KESL | ESET | How it works |
| :--- | :---: | :---: | :---: | :--- |
| Vendor servers | ✓ | ✓ | ✓ | freshclam / Kaspersky / ESET servers. Needs internet and a country the vendor does not block. |
| Company mirror | ✓ | ✓ | ✓ | an internal HTTP(S) mirror (ClamAV private mirror, KESL custom source, ESET Mirror Tool / ESET Bridge). Automatic every N hours (4 suggested, at least 1; 0 = by hand). |
| Management console | | ✓ | ✓ | the vendor's management server the kiosk is registered with: Kaspersky Security Center (TCP 13000/14000) or ESET PROTECT. |
| Offline package | ✓ | ✓ | ✓ | upload a signed `.kmavpack`, or (ClamAV only, 2.3.3) the official `.cvd` files without an organisation key. |
| From central management | ✓ | ✓ | ✓ | the signed package from the central console this device is connected to (2.5, mutual TLS), or from the older fleet server (`fleet.avpack_url`). |

With a mirror, package or central source, ClamAV's own vendor updates are turned off so they do not overwrite the
organisation's database. Every source change and every accepted or refused package is audited
(`admin.scanner_update_source`, `scanner.update_pack_applied|rejected`, `scanner.update_cvd_applied|rejected|failed`).

## ClamAV in Iran: the CDN answers 403

`database.clamav.net` (Cloudflare) answers **HTTP 403** to Iran and some other countries, and **429** to busy
networks. freshclam then enters a *cool-down* (usually 24 hours) and, while waiting, exits with success. Since
2.3.3 the kiosk reads freshclam's output and shows **"The ClamAV servers refuse the download"** with the cool-down end,
instead of a misleading "update failed / database stale". Trying again does not help; choose one of these:

### A. Official `.cvd` files, no key needed (simplest)

1. On a computer that can reach ClamAV (or from a cvdupdate mirror), take `main.cvd`, `daily.cvd` and `bytecode.cvd`
   (from `/var/lib/clamav` of a machine kept current with freshclam, or from the mirror folder).
2. On the kiosk's admin panel: **Update source… › Offline package › or: official ClamAV files (.cvd)**, choose the
   files together and upload.
3. The root helper checks each file's Cisco Talos signature with `sigtool` before installing. Refused: `.cld`/`.cud`
   (not signed by Talos; build a signed package from them instead), files older than the installed database
   (anti-rollback), a build date in the future. Up to 10 files, 1 GB each; nginx accepts up to 3 GB on this endpoint.

### B. A company mirror with cvdupdate

```bash
# on an internal web server that itself can reach ClamAV (proxy or unblocked network)
pip install cvdupdate
cvd update                     # at most once an hour; every 4 hours is enough
# publish ~/.cvdupdate/database with the web server, e.g. http://av-mirror.corp.local/clamav
```

Set **Company mirror** to that folder's address. A mirror run is not held back by the CDN's cool-down: the helper
clears `freshclam.dat` once and retries (vendor runs never clear it, so the CDN's rate limit is respected). A mirror
that itself answers 403/429 is reported as "The company mirror refused the request".

### C. Signed packages (`.kmavpack`), for ClamAV and KESL

Built and signed on a machine that has the signatures, with the organisation's offline Ed25519 key (the same key
type as fleet policy bundles):

```bash
kiosk-mav-policy keygen org.pem                 # once: Ed25519 key (0600), prints the base64 public key
kiosk-mav-avpack build --engine clamav --from /var/lib/clamav --key org.pem -o clamav.kmavpack
kiosk-mav-avpack build --engine kesl --from /srv/kesl-updates --key org.pem --label "KESL 2026-12-01"
kiosk-mav-avpack build --engine eset --from /srv/mirror/eset_upd/LinuxServer --key org.pem
kiosk-mav-avpack verify clamav.kmavpack --pubkey <base64 public key or PEM file>
```

The kiosk trusts only keys in `fleet.trusted_public_keys` (set in `config.yaml` on the appliance, never from the web).
A package is applied only if the signature is trusted, every file matches the SHA-256 in `pack.json`, nothing else is
in it, the engine matches and it is newer than the last one applied. ClamAV files are checked again with `sigtool`,
KESL with Kaspersky's own updater, ESET with ESET's own updater (`upd`). Upload it under **Offline package**, or give it to the central console.

### D. From the central console (2.5)

Upload `.cvd` files or a `.kmavpack` once under **Antivirus updates** on the console. The console re-signs the package
with its own key; devices in groups with *antivirus updates from this console* switch their engines to the
**central** source and fetch it over mutual TLS, trusting the console key they pinned at enrolment. See
[CENTRAL.md](CENTRAL.md#antivirus-packages-from-the-console).

## ESET for Linux (2.9.2)

ESET for Linux takes updates only from an HTTP server (ESET's Mirror Tool documentation: Linux products can be
updated remotely "only using HTTP"); a plain folder path is refused ("Bad link to update server", tried on ESET Server
Security 13.2.58). Kiosk-MAV therefore changes ESET's own update server setting, `Updated/Servers/Primary` and
`Secondary` (`UseAutomatically`, `Url`), through ESET's `cfg --export-xml` / `--import-xml`, and reads it back.

| Source | What the root helper (`eset-wrapper --update …`) does |
| :--- | :--- |
| Vendor servers | puts back ESET's values from before Kiosk-MAV's first change (kept in `/var/lib/kiosk-mav-eset/source.json`; normally `AUTOSELECT`), then `upd --update`. If Kiosk-MAV never changed it, nothing is changed. |
| Company mirror | the full address of the folder that holds `update.ver`, e.g. `http://av-mirror.corp.local/mirror/eset_upd/LinuxServer` (ESET Mirror Tool) or ESET Bridge; then `upd --update`. ESET asks for `<address>/update.ver`. |
| ESET PROTECT | like *vendor*: gives ESET its own setting back; the ESET PROTECT policy decides. |
| Offline package / central | the verified package (``update.ver`` at its top) is copied to `/var/lib/kiosk-mav-eset/m-*`; `current` is switched to it in one step; nginx serves it on **`http://127.0.0.1:8447/eset`** (loopback only, GET/HEAD, `kiosk-mav.conf`); ESET is pointed there; `upd --update`. If `upd` fails, `current` goes back to the previous package and ESET keeps its modules. |

Making the package (on a computer with internet access):

```bash
sudo ./MirrorTool --mirrorType regular --intermediateUpdateDirectory /tmp/mt \
  --offlineLicenseFilename offline.lf \
  --updateServer http://update.eset.com/eset_upd/serverlinux --outputDirectory /srv/mirror
# -> /srv/mirror/eset_upd/LinuxServer (update.ver at its top)
kiosk-mav-avpack build --engine eset --from /srv/mirror/eset_upd/LinuxServer --key org.pem
```

Mirror Tool needs an offline licence file (`.lf`, ESET Business Account with *Include Username and Password*, or ESET
PROTECT Hub). On the central console, **Antivirus updates › ESET › Build a package** takes the LinuxServer folder or the
whole Mirror Tool output (folder or one archive) and keeps the folder that holds `update.ver` (`LinuxServer` when there
are several). ESET checks its own signature on every module it downloads.

Markers the helper prints: `KMAV-ESET-SOURCE <source> <url>` (done), `KMAV-ESET-SOURCE-FAILED <why>` (ESET kept its
setting, e.g. an ESET PROTECT policy locks it), `KMAV-ESET-LOCAL-MIRROR-DOWN` (nginx does not answer on 8447: run
`sudo kiosk-mav-ctl harden` or upgrade again), `KMAV-ESET-PACK-FAILED` (ESET did not take the files). Not verified with
real Mirror Tool output yet: the update path (`HEAD <url>/update.ver`) and the setting change were checked on a kiosk with
ESET Server Security 13.2.58; a full update from a Mirror Tool folder needs an offline licence file.

## Atomic switch and rollback (2.6)

ClamAV's databases live in two slots, `/var/lib/clamav/slot-a` and `slot-b`; `/var/lib/clamav/current` is a symlink
to the active one and is the `DatabaseDirectory` of clamd and freshclam. Every update, from every source (vendor,
mirror, `.kmavpack`, `.cvd` upload, central), runs the same way in `kiosk-mav-av-update`:

1. the active database is copied into the other slot (`cp --reflink=auto`; at least the database size + 100 MB must
   be free, otherwise the update stops before anything changes);
2. freshclam writes into that copy (a temporary config with `DatabaseDirectory <other slot>` and no `NotifyClamd`),
   or the package files are installed into it; freshclam's "already up to date" switches nothing. Since 2.8.1 the
   temporary config is `/var/lib/clamav/kiosk-mav-freshclam.XXXXXX.conf` (see "The temporary freshclam config"
   below) and is checked with `freshclam --config-file=… --version` (parses it, no network) before the download;
3. every `.cvd`/`.cld` in the new slot is checked with `sigtool --info`; a damaged file stops here and the active
   database is not touched;
4. the symlink is switched in one step (`ln -sfn` + `mv -T`), clamd reloads;
5. **live test** through clamd: clamd must report the new daily version within 180 s, catch the EICAR test file and
   pass a clean file;
6. if 4 or 5 fails, the symlink goes straight back, clamd reloads the previous database, the helper prints
   `KMAV-ROLLED-BACK <reason>` and exits 40. The panel says **“The new database was refused; the previous one stays”**.

The previous database stays in the other slot: **Use the previous database** in the engine's **Manage** menu
(`POST /api/scanners/{id}/rollback-db`, helper `--rollback`, audited as `scanner.db_rollback`) switches back with
the same live test. The engines page shows the active and previous slot with their daily versions.

* `kiosk-mav-av-update clamav --init-slots` (installer and every `install-system.sh` run, idempotent) moves an
  existing database into `slot-a`, points `clamd.conf` and `freshclam.conf` at `current`, and on machines below
  6 GB of RAM sets `ConcurrentDatabaseReload no` (one database in memory during a reload). Nothing is downloaded.
* `--undo-slots` restores the flat layout; an upgrade rollback to a version before 2.6 runs it automatically.
* The web service may only ask for `--rollback`; `--init-slots` and `--undo-slots` are root-only.
* The `clamav-freshclam` service (vendor source only) keeps updating the active slot directly; freshclam tests what
  it downloads itself (`TestDatabases`).
* Disk: about twice the database (roughly 700 MB for ClamAV).

## The temporary freshclam config (2.8.1)

Ubuntu enforces an AppArmor profile for freshclam (`/etc/apparmor.d/usr.bin.freshclam`): it may read
`/etc/clamav/*.conf` and read/write `/var/lib/clamav/**`, nothing else of the system. In 2.6.0 to 2.8.0 the helper
wrote its temporary config to `/run/kiosk-mav-freshclam.XXXXXX.conf`, which freshclam was not allowed to open, so
**every vendor or mirror update started from the panel failed** with
`ERROR: Can't open/parse the config file /run/kiosk-mav-freshclam.XXXXXX.conf` and `freshclam failed with exit code 2`.
The `clamav-freshclam` service, which uses `/etc/clamav/freshclam.conf`, kept the database fresh, which is why the
version still looked current. Offline packages and `.cvd` uploads were not affected (they do not run freshclam).

Since 2.8.1:

* the config is created in the database folder, next to the slots (clamd reads only `current/`, and
  `--init-slots`/`--undo-slots` move database files only); leftovers older than an hour are removed;
* before the download it is parsed with `freshclam --config-file=… --version`; a config freshclam cannot read stops
  the update before anything is downloaded, the helper prints `KMAV-FC-CONFIG <reason>` and exits **31**;
* the reason is freshclam's own `Parse error at <file>:<line>: …` line, else `AppArmor blocked freshclam from reading
  <file>` when the kernel log has the denial, else `… is missing or not readable` / `(AppArmor or file permissions)`;
* the panel shows **"The update did not start: freshclam could not read its settings file"** with that reason (code
  `config_error`), and the guide's problem entry *p-fc-config* explains each case.

Check by hand on a kiosk: `sudo kiosk-mav-av-update clamav` (look for `KMAV-FC-CONFIG`) and
`sudo journalctl -k -n 50 | grep -i 'apparmor.*freshclam'`.

## Database version and age

clamd may answer `COMMAND UNAVAILABLE` to `VERSION` (`EnableVersionCommand no`); the kiosk then reads the version from
the database headers. The age is taken from the build time in the header, so a freshly copied old file does not look
fresh. The Overview shows a yellow banner for every engine held back only by an old database, with a **Fix** button.

## Troubleshooting

| Message | Fix |
| :--- | :--- |
| The ClamAV servers refuse the download (403/429) | use A, B, C or D above |
| The company mirror refused the request | check the mirror address (the folder that holds `main.cvd`) and the web server's access rules |
| No trusted public key is configured | add the organisation public key to `fleet.trusted_public_keys` in `/etc/kiosk-mav/config.yaml`, then restart |
| The package signature is not valid | signed with another key or changed on the way; `kiosk-mav-avpack verify` |
| This package is not newer than the one already applied | build a newer package |
| … has no ClamAV digital signature | a `.cld`/`.cud` was chosen; use `.cvd` or a signed package |
| … is older than the installed database | bring a newer file |
| HTTP 413 when uploading from another computer | the kiosk's nginx configuration is older than 2.3.3; upgrade |
| The new database was refused; the previous one stays (`KMAV-ROLLED-BACK`) | read the reason: damaged file (refresh the source), clamd did not load it (RAM/disk, ClamAV version), EICAR not caught (bad database); scanning continues on the previous database |
| The update did not start: freshclam could not read its settings file (`KMAV-FC-CONFIG`, exit 31; before 2.8.1 `Can't open/parse the config file /run/kiosk-mav-freshclam….conf`, exit code 2) | before 2.8.1: upgrade. Otherwise read the reason: `Parse error at …:<line>` = fix that line in `/etc/clamav/freshclam.conf`; `AppArmor blocked …` = check `/etc/apparmor.d/local/usr.bin.freshclam`; permissions = `ls -ld /var/lib/clamav`. Offline packages and `.cvd` uploads still work meanwhile |
| not enough disk space for a second copy of the ClamAV database | free disk space on the kiosk (quarantine, old reports) and update again |
| there is no previous database to go back to | the other slot is empty (no update since 2.6 yet) |

Reachability of the update sources can be tested under **System & network › Troubleshoot**.
