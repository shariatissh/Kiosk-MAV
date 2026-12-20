# Antivirus engine containers (Incus), 2.10

Every antivirus engine can run in its own **Incus system container**: Ubuntu 24.04 with systemd, the vendor's own
unmodified package, real-time protection, firewall, web protection and every other module off. The kiosk hands it a
file and gets the verdict back. One model for all engines: ClamAV, YARA, ESET Server Security for Linux, Kaspersky
Endpoint Security for Linux and Microsoft Defender for Endpoint.

Why: engines cannot interfere with each other (kernel modules, real-time hooks, shared libraries, update agents),
they all look the same to the kiosk, and an engine together with its database is one signed, versioned unit that is
switched atomically and rolled back with one action.

## How it fits the 2.6 Engine Pack contract

| Piece | Where | Unchanged from 2.6 |
|---|---|---|
| Manifest `kiosk-mav-enginepack/1`, Ed25519, purpose `kiosk-mav-enginepack-v1`, serial anti-rollback | `backend/app/enginepack/contract.py` | yes |
| Shim protocol `kmav-shim/1` over a Unix socket, file streamed, fail-closed | `protocol.py`, `shim.py` | yes (`--socket-mode`, clamd `VERSION` fallback) |
| Kiosk adapter `engine_type: "pack"`, `runtime: "container"`, digest check | `scanners/pack_scanner.py` | yes |
| Container runtime | **Incus** (`system/libexec/kiosk-mav-engine`) | replaces the planned Podman/Quadlet runtime |
| Engine bundle `.kmavengine` (manifest + signature + image) | `enginepack/containers.py` | new |
| Recipes | `system/engines/<pack>/recipe.json` + `build.sh` | new |
| Console builder | `central/engines.py`, page **Devices › Engine containers** | new |

## The container

Created by `kiosk-mav-engine install` with `--no-profiles`, so it has:

* **no network device** (only `lo`);
* unprivileged (user namespace), `security.nesting=false`, no mknod interception;
* `limits.memory` (hard, no swap), `limits.cpu`, `limits.processes=1024` from the signed manifest;
* one disk device: `/run/kiosk-mav-engines/<pack>` → `/kmav/sock` (`shift=true`). The host folder is
  `0750 root:kiosk-mav`, so only root and the kiosk service reach the socket (the socket itself is 0666 inside);
* labels `user.kmav.pack`, `user.kmav.role` (`current` | `previous` | `candidate`), `user.kmav.serial`;
  only `current` has `boot.autostart=true`. `/run` is emptied at boot and Incus refuses to start a container whose
  disk source is missing, so (2.12.2) `kiosk-mav-engine install|remove|prepare` keeps
  `/etc/tmpfiles.d/kiosk-mav-engines.conf` listing every pack's folder (created by systemd before Incus autostarts),
  `start`/`restart`/rollback create the folder first, and the installer runs `prepare` (also starts a `current`
  container that is down). Before 2.12.2 no engine container came back after a reboot.

**Readiness (2.12.6).** An engine can answer before it has finished loading (Kaspersky called a clean file
"infected" about two minutes after a reboot). `PackScanner` therefore scans a built-in clean text file first whenever
the engine's socket is new (path, inode and mtime change at every container start); until it comes back `clean`,
every scan returns ERROR "Engine Pack X is still starting" (fail-closed, never a quarantine), retried every 5 s for
up to `KIOSK_MAV_ENGINE_READY_WAIT` seconds (default 120). A probe that errors or gets no answer does not hold scans:
the real scan reports that error itself.

The shim (`kmav-shim.service` inside) gets `KMAV_IMAGE_DIGEST=sha256:<volatile.base_image>` from
`/etc/kmav/shim.env`: the fingerprint of the image the container really was created from. An Incus image
fingerprint is the SHA-256 of its unified tarball, which is exactly `image.digest` in the manifest, so
`PackScanner` compares the running image with the signed one on every health check.

## Install, upgrade, rollback (kiosk)

1. The web service unpacks the `.kmavengine` (exactly three regular files, size limits) into
   `/var/lib/kiosk-mav/engine-packs/.incoming/<id>`, checks the signature, `runtimes`, newer serial and the image
   SHA-256 (`containers.verify_dir`).
2. Root helper `engine.install` → `kiosk-mav-engine install`: copies the three files with `O_NOFOLLOW` into
   `/var/lib/kiosk-mav-engines/stage-*` (0700 root) and checks the **signature again** with the application's Python
   (`/opt/kiosk-mav/current/.venv`), reading the trusted keys from `config.yaml` (`fleet.trusted_public_keys`) and the
   pinned console key from `<data_dir>/agent/state.json`, plus the newer serial.
3. `incus image import` (only when that fingerprint is not there), a new container `kmav-<pack>-<serial>-<rand>`
   (role `candidate`), stop the current one, start the new one, wait for `health`, then the self-test: a clean
   payload must come back `clean` and EICAR `infected`. From 2.11.1, when the shim announces `scan_batch`, the
   self-test also sends the groups `[clean, clean]` and `[clean, EICAR, clean]` and needs exactly
   `clean, clean` and `clean, infected, clean`.
4. Success: the old `previous` is deleted, `current` becomes `previous` (stopped), the new one `current`; the
   manifest is written to `<data_dir>/engine-packs/<pack>/` (the old one to `.previous/<pack>`); the
   `kmav-engine-*` images are deleted (2.11.1: on the `dir` pool every container is a full copy, so a kept image only
   doubled the engine on disk). Per engine the disk holds at most two containers: `current` and `previous`. Failure: the new container is deleted and the current one started again
   (`KMAV-ENGINE-KEPT`).
5. A scan engine row `engine_type: "pack"`, `config {"pack_id", "runtime": "container"}` is created once
   (`max_db_age_hours` 168, YARA 0).

`kiosk-mav-engine rollback <pack>` swaps `current` and `previous` (with the same health check) and swaps the
manifests; running it twice switches back. Measured on the test VM (4 vCPU, no KVM): ClamAV 1.5.5 upgrade 35 s,
rollback 19 s, ~1 GB RAM; YARA 4.5 31 MB RAM.

Helper operations (`kiosk-mav-helperd`): `engine.install <dir>`, `engine.rollback <pack>`,
`engine.ctl start|stop|restart|selftest|remove <pack>`, `engine.status`, `engine.build <pack> <out> [<in>]`,
`engine.fetch-clamav <out>`. Directory arguments must be below `/var/lib/kiosk-mav/engine-packs/.incoming/` or
`/var/lib/kiosk-mav/central/engines/`; the tool re-checks every path (no symlinks).

## Build (central console)

`kiosk-mav-engine build <pack> <out> [<in>]`:

1. `incus launch images:ubuntu/24.04 kmav-build-*` (default profile: the `incusbr0` bridge, created if missing).
   If Docker's `DOCKER-USER` chain exists, the bridge is accepted there (Incus documentation, "Prevent connectivity
   issues with Incus and Docker"); Docker sets FORWARD to DROP.
2. Pushes the shim (`backend/app/enginepack/{protocol,shim}.py`), `/etc/kmav/shim-args.json` from the recipe, the
   `kmav-shim.service` unit, the recipe's `build.sh` and the inputs (`/root/kmav-input`).
3. Runs `build.sh`; it prints `KMAV-ENGINE-VERSION`, `KMAV-DB-VERSION`, `KMAV-DB-BUILT`.
4. Removes the inputs, apt lists and the machine-id, enables the shim, stops, `incus publish`, `incus image export`
   (one unified tarball), verifies the tarball's SHA-256 equals the fingerprint, deletes the local image.

The console then writes the manifest (serial = last + 1; a counter file `<pack>.serial` keeps serials growing
after a removal), signs it with its own key and writes `<data_dir>/central/engines/<pack>.kmavengine`. Check-in
answers carry `engines: [{pack_id, serial, sha256, size, auto_install}]`; a device downloads
`GET /api/agent/v1/engines/<pack>` (mutual TLS) when the serial is newer and it already runs that engine in a
container, or `auto_install` is on.

### Recipes

| Pack | Inputs | Scan | Notes |
|---|---|---|---|
| `clamav` | `main`, `daily`, `bytecode` (`.cvd`/`.cld`, optional `.sign`) | clamd `INSTREAM` (no file on disk) | Ubuntu's clamd.conf has `EnableVersionCommand false` and `FIPSCryptoHashLimits true`; the recipe turns VERSION on and FIPS limits off when no `.sign` files exist (the `.cvd` RSA signature is still checked). |
| `yara` | `*.yar` / `*.yara` | `yara -C` on compiled rules | An EICAR rule is always added for the self-test. A rule that does not compile fails the build. |
| `eset` | `efs*.bin` (downloaded from ESET from 2.14), `*.lf` or `key.txt` | `cls --clean-mode=none --no-quarantine`; from 2.11.1 one `cls` run per group (`kmav-scan --batch`, `--batch-command`): exit 0 only when `Total: files - N` equals the files given and nothing was detected, exit 1 with one `MATCH` line per infected file, exit 2 on any doubt | `cls` needs about 5 s to start, whatever it scans, so a group costs what one file used to. Needs the internet at build time for activation and modules. The `eset_rtp` kernel module cannot load in an unprivileged container; on-demand scanning does not need it. |
| `kesl` | `kesl*.deb`, `*.key` or `key.txt` | `kesl-control --scan-file` | `kesl-setup.pl --autoinstall` with `DISABLE_PROTECTION=yes`, `DISABLE_FILEAV_ACTIONS=yes`, `USE_KSN=no`. KESL wants `kernel.yama.ptrace_scope=0`, a host-wide setting: check it on the kiosk. |
| `mdatp` | `MicrosoftDefenderATPOnboardingLinuxServer.py`, optional `mdatp*.deb` | `mdatp scan custom --path` | `enforcementLevel: passive`, eBPF sensor off, no sample submission. Each mdatp version is supported for 9 months. Containers from one image may show as one device in the portal. |

The ESET, Kaspersky and Defender recipes follow the vendors' documentation and are validated on a real installer
before they are recommended; ClamAV and YARA were built, installed, upgraded and rolled back on the test VM.

ClamAV databases: `kiosk-mav-engine fetch-clamav-db <out>` launches `docker:clamav/clamav:stable` (OCI) with
`CLAMAV_NO_CLAMD` and `CLAMAV_NO_FRESHCLAMD`, pulls `/var/lib/clamav` and deletes the container and image. It needs
**Incus 6.3+ with skopeo and umoci**. Useful where `database.clamav.net` answers 403 but Docker Hub is reachable.

## Licences, installers and refresh builds (2.14)

Nothing has to be handed over again once an engine has been built:

- **Input slots.** Each recipe declares `inputs` (`installer`, `licence`, `seed`, `rules`, `databases`). The console
  keeps the last inputs in `<data_dir>/central/engines/inputs/<pack>/`; an upload replaces only the slot of each
  file it brings, and a full build always gets every kept input. File names `reserve-*` and `reserve.txt` are
  reserved for the console.
- **Refresh.** `kiosk-mav-engine refresh <pack> <out> <base> [<in>]` imports the published image
  (`<base>/image.tar.gz`, taken from the bundle), launches it with the build network, pushes the current shim and
  the recipe's `refresh.sh`, runs it, then publishes exactly like a build. ESET's `refresh.sh` only runs
  `upd --update` (and `lic -f` / `lic -k` when the console hands it a licence); KESL's runs task 6 and
  `--add-active-key` / `--add-reserve-key`. Nothing is installed and no new activation is made, so scheduled
  builds need no installer and use no licence seat. Scheduled builds of ESET and KESL are refreshes; a failed
  scheduled refresh is followed by one full build when the console holds the installer and the licence.
- **Licence status.** `build.sh` and `refresh.sh` print the vendor's own report as `KMAV-LICENCE <line>` (ESET
  `lic -s`, KESL `kesl-control -L --query`). `kiosk-mav-engine` puts the lines in `build.json`
  (`licence_status`); `central/licences.py` parses state, expiry and reserve key and keeps them with the published
  engine (`<pack>.json` → `licence`).
- **Alerts.** Once an hour the console opens one console alert `engine_licence` when a licence has 30 days or less
  (warning; critical from 7 days, after the end or when not activated). It opens again at each step (30, 14, 7, 1,
  0 days) even after an acknowledgement (`central.engine_licence_reminder`) and resolves when the new date is read.
- **Next licence.** `POST /api/central/engines/<pack>/licence` with `which=next` stores it in
  `inputs/<pack>.next/`. KESL (`reserve: vendor`) gets it at once as its reserve key (refresh) and switches by
  itself; once a later build shows the switch, the console moves it to the licence slot. ESET (`reserve: console`)
  has no reserve key: a day before the end (or when ESET reports it is not activated) the console moves it to the
  licence slot and activates it in a refresh (`central.engine_licence_switched`). Without a next licence, a day
  before the end the console runs one more refresh so a renewal under the same key (ESET with a key) is read.
- **New licence.** `which=current` replaces the licence slot and starts a refresh that activates it at once.
- **Installer download.** `installer_download` in the recipe (`url`, `name`, `magic`, `min_mb`; ESET:
  `https://download.eset.com/com/eset/apps/business/efs/linux/latest/efs.x86_64.bin`, KESL and Defender: no public
  address). `central/vendorfetch.py` asks the address with HEAD (ETag, else Last-Modified and size), downloads in
  the background with stage, bytes, speed and cancel, checks size and magic bytes, then replaces the installer
  slot. Before every scheduled build it downloads a newer installer and builds from scratch; otherwise it refreshes.
  The console's proxy settings (`HTTPS_PROXY`) apply. Routes: `PUT …/installer`, `POST …/installer/check`,
  `POST …/installer/download`.
- **Cancel.** `POST /api/central/engines/<pack>/cancel` cancels the installer download or the build
  (`kiosk-mav-engine cancel-build <pack>` deletes the `kmav-build-<pack>-*` container; the job ends "cancelled",
  nothing is published).

Not yet verified on a real console: the official ESET address above (confirm it returns the installer from the
console's network), KESL's exact `-L --query` wording for active and reserve keys (the parser accepts the common
forms and the raw report is shown), and the seat count after refreshes in ESET Business Account.

## Installing Incus

`install-system.sh` installs `incus` from the Ubuntu archive when it is missing (24.04: 6.0 LTS), plus `skopeo` and
`umoci` on a central console, and creates `/var/lib/kiosk-mav-engines` (0700 root) and
`/var/lib/kiosk-mav/engine-packs/.incoming`. A kiosk needs no `incus admin init`: the tool creates a `dir` storage
pool named `default` when there is none, and kiosks never get a bridge.

For OCI images on the console, install Incus from Zabbly (official upstream packages):

```
sudo mkdir -p /etc/apt/keyrings
sudo curl -fsSL https://pkgs.zabbly.com/key.asc -o /etc/apt/keyrings/zabbly.asc
printf 'Enabled: yes\nTypes: deb\nURIs: https://pkgs.zabbly.com/incus/lts-7.0\nSuites: noble\nComponents: main\nArchitectures: amd64\nSigned-By: /etc/apt/keyrings/zabbly.asc\n' | sudo tee /etc/apt/sources.list.d/zabbly-incus-lts-7.0.sources
sudo apt update && sudo apt install incus skopeo umoci
```

`uninstall.sh` removes the engine containers and their images; Incus stays installed.
