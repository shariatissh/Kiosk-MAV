# Engine Packs and engine runtimes (2.6)

From 2.6 an antivirus engine can run **separated from the kiosk application**: as an *Engine Pack* (the engine
together with its signature database, described by a signed manifest) behind a small *shim* that speaks one fixed
protocol over a Unix socket. The kiosk talks to every pack the same way, whether the pack runs as a process on the
host or inside a Podman container. The existing engines (ClamAV daemon, Kaspersky KESL, YARA, vendor command lines,
ICAP, REST) keep working exactly as before.

Release plan (approved by Saeed, 2026-12-06):

| Version | What it brings |
| :--- | :--- |
| **2.6.0** (this) | pack contract and shim protocol, `PackScanner` (`engine_type: "pack"`), host / container / network runtime abstraction, RAM budget, atomic ClamAV database switch with rollback (A/B), runtime facts on the engines page and in the central console |
| 2.6.1 | Podman runtime: root helper operations `engine.load/start/stop/status/rollback`, Quadlet units, seccomp and AppArmor profiles, rootless details, official ClamAV and YARA packs, tests on real 24.04 / 26.04 |
| 2.6.2 | build pipeline on the central console (engine + database image after each update, canary with EICAR and a clean corpus, signing, rings test / pilot / all, delta packages, auto-update and rollback on the kiosk) |
| 2.6.3 | commercial packs (Kaspersky Scan Engine first), built on the customer's console from the customer's own installer and licence |

Supported systems from 2.6: **Ubuntu 24.04 LTS and 26.04 LTS** (Podman 4.9+ with Quadlet). A fresh install on
22.04 is refused (`--allow-unsupported-os` for testing only); an upgrade of a 22.04 kiosk to 2.6.0 goes ahead with a
warning because 2.6.0 does not run containers yet.

## The manifest (`kiosk-mav-enginepack/1`)

A pack is installed in `<data_dir>/engine-packs/<pack_id>/` as `manifest.json` plus `manifest.sig`:

```json
{"schema": "kiosk-mav-enginepack/1", "api": "kmav-shim/1",
 "pack_id": "clamav", "serial": 12, "created_at": "2026-12-06T08:00:00+00:00",
 "engine": {"name": "ClamAV", "vendor": "Cisco Talos", "version": "1.4.1"},
 "db": {"version": "27450", "built_at": "2026-12-06T04:10:00+00:00"},
 "image": {"ref": "localhost/kiosk-mav/engine-clamav:27450", "digest": "sha256:<64 hex>"},
 "runtimes": ["container"],
 "resources": {"memory_mb": 1536, "cpus": 1.0, "tmpfs_mb": 256, "max_scan_mb": 2048, "concurrency": 2}}
```

* **Signature**: `manifest.sig` is the usual Kiosk-MAV signature document (Ed25519) with the purpose
  `kiosk-mav-enginepack-v1`. Domain separation: an antivirus update package (`kiosk-mav-avpack-v1`) or a fleet
  policy signature can never be replayed as a pack signature. Trusted keys are the same as for update packages:
  `fleet.trusted_public_keys` and the key of the central console the device is connected to.
* **Anti-rollback**: `serial` must be higher than the installed pack's serial (`contract.check_newer`).
* **Engine and database are one unit**: a new database is a new pack (new serial, new image digest).
* `image` is required when `runtimes` contains `container`; the kiosk only runs that digest.
* `resources` are hard limits (ranges: memory 64–8192 MB, CPUs 0.1–16, tmpfs 16–4096 MB, concurrency 1–8).
* Code: `backend/app/enginepack/contract.py` (`parse_manifest`, `verify_manifest`, `load_installed`, `list_installed`).

## The shim protocol (`kmav-shim/1`)

Unix stream socket, one request per connection. Request: one JSON line (≤ 4 KB):
`{"op": "scan" | "health" | "version" | "reload", "id": "…", "size": <bytes>, "name": "…"}`. For `scan` the file
follows as length-prefixed chunks (4-byte big-endian length, ≤ 1 MB each) ending with a zero length. The file is
**streamed, never mounted** into the pack. Reply: one JSON line (≤ 64 KB), see `backend/app/enginepack/protocol.py`.

Fail-closed rules (all give `ERROR`, never `CLEAN`): no reply, connection closed half-way (engine crash), malformed
JSON, unknown verdict, `ok` not true, timeout, a stream shorter or longer than announced, a file over the pack's
`max_scan_mb`, the engine busy for more than 120 s. An `infected` answer without a name still counts as infected.

**Groups (`scan_batch`, 2.11.1).** A shim whose `version` reply has `"features": ["scan_batch"]` also takes
`{"op": "scan_batch", "files": [{"size": …, "name": "…"}, …]}` (≤ 256 files, header ≤ 96 KB): each file follows
as its own chunk stream (chunks, then a zero length), in order. The reply (≤ 1 MB) is
`{"ok": true, "mode": "batch" | "single", "results": [{"verdict", "threat", "details", "db_version", "duration_ms"}, …]}`,
one result per file in order. Anything wrong with the request or the stream (sizes, total over `max_scan_mb`, a
short stream, the engine busy) is `ok: false` and the kiosk records `ERROR` for every file of the group. The
kiosk asks `version` once per socket and engine start; an older shim keeps getting one `scan` per file. A shim
whose driver starts the engine once per group also lists `one_start`; the transfer pipeline only builds groups
(up to 64 files) when at least one active engine has it (or is the kiosk's own ESET), otherwise each file is alone.
Group bytes adapt per group: min(256 MB, free scratch / 4, (policy scratch limit − used) / 2), at least 16 MB;
a group also closes after about 15 s of copying. Since 2.11.2 groups start small and double: 8, 16, 32, 64 files;
32, 64, 128, 256 MB; 3, 6, 12, 15 s (`SCAN_GROUP_FIRST_*` in `pipeline/engine.py`), so the first verdicts show within
seconds. Measured on the test kiosk: ESET 62 files (53 MB) 317.5 s one by one, 7.4 s in groups.

Why: measured on the test kiosk (2026-12-14), streaming costs 1-2 ms for 1 MB and under 30 ms for 20 MB, ClamAV
and KESL about 70 ms a file, but ESET's `cls` 5.1 s at every start (it reports "Scan time: 0 sec"), the same for one
file, four files or a folder. A 62-file transfer took 5 min 20 s, 317 s of it ESET.

The reference shim is `python -m backend.app.enginepack.shim` with two drivers: `clamd` (forwards the stream to
clamd INSTREAM, nothing on disk) and `command` (writes the stream to a scratch file in the container's tmpfs, runs
the engine's command line, maps exit codes). The socket is created `0660`.

For a group, `clamd` forwards the files one after the other (nothing on disk). `command` with `--batch-command`
(a JSON list containing `{paths}`) writes the group to a scratch folder and starts the engine **once**. Its exit
code in `--clean-codes` means "every file was scanned and none had anything": all clean. In `--infected-codes`
with lines `MATCH<TAB><file><TAB><threat>` naming only files of the group: those files infected, the others
clean. Anything else (an error, a timeout, a detection the adapter cannot attribute, a name that is not one of the
files) and the shim scans each file of the group again with the normal `--command`, so every verdict stays exact.
Without `--batch-command` the group is scanned file by file inside the shim.

## `PackScanner` and runtimes

`engine_type: "pack"` with `config: {"pack_id": "...", "runtime": "container" | "host"}`. It returns the same
`ScanResult` as every engine, so the pipeline, the fail-closed gate, verdicts and result screens are unchanged.
Health checks: manifest signed by a trusted key, runtime allowed by the manifest, socket under
`/run/kiosk-mav-engines`, `version` reports the same `pack_id`, a container reports the **signed image digest**,
`health` is healthy, database not older than the engine's *Oldest database allowed*.

Sockets: host pack `/run/kiosk-mav-engines/<pack_id>.sock`; container pack
`/run/kiosk-mav-engines/<pack_id>/engine.sock` (the folder is the only volume shared with the container).

`backend/app/enginepack/runtime.py` also describes **every** engine for the engines page and the central console:
runtime (`host`, `container`, `network`), source (`os_package` with the package name, `pack` with serial,
`program`, `network`), engine version (dpkg) and digest (SHA-256 of the program, or the pack's image digest).

### Quadlet unit (rendered in 2.6.0, started by the helper from 2.6.1)

`render_quadlet(manifest)` gives `Network=none`, `ReadOnly=true`, `NoNewPrivileges=true`, `DropCapability=all`,
a `noexec` tmpfs of `tmpfs_mb`, `--memory` = `--memory-swap` = `memory_mb`, `--cpus`, `--pids-limit=256`,
systemd `MemoryMax=memory_mb+64M`, and `Image=<ref>@<digest>` so only the signed build starts.

## Memory (4 GB and 8 GB kiosks)

`backend/app/enginepack/resources.py`. About 1.5 GB is kept for the system, the web service, the kiosk browser and
nginx. Estimates for local engines: ClamAV 1300 MB, KESL 900, Defender 1000, Sophos/Bitdefender 700, ESET 600,
YARA 150, custom CLI 300; network engines 0; a pack its manifest's `memory_mb`.

* **Parallel engines per file**: 2 on ≤ 4.5 GB, 3 on ≤ 8.5 GB, up to 6 above. The others wait for a slot; none is
  skipped (`scan_file_multi_engine`).
* **Adding or enabling a pack** that does not fit next to the enabled engines is refused (HTTP 409). Older engine
  types only get the warning banner.
* **ClamAV** on a machine below 6 GB is set to `ConcurrentDatabaseReload no` by `kiosk-mav-av-update --init-slots`:
  one database in memory during a reload (about 1 GB less); scans wait a few seconds instead of failing.
* `GET /api/scanners/resources` returns the budget; the engines page shows it.

## API (admin only)

| Endpoint | Purpose |
| :--- | :--- |
| `GET /api/scanners` | each engine now has `runtime` (runtime, source, version, digest; ClamAV also `db_slots`) |
| `GET /api/scanners/packs` | installed packs with their signature check |
| `GET /api/scanners/resources` | memory budget and parallel engines |
| `POST /api/scanners` with `engine_type: "pack"` | refused (400) if the pack is not installed and verified or the runtime is not allowed, (409) if it does not fit in RAM |
| `POST /api/scanners/{id}/rollback-db` | ClamAV: back to the previous database slot ([AV-UPDATES.md](AV-UPDATES.md#atomic-switch-and-rollback-26)) |

## Tests

`tests/test_v26_engine_packs.py` (contract, signatures, shim and client with a fake pack, crash and malformed
replies, PackScanner host/container, digest pinning, RAM budget, Quadlet, API) and `tests/test_v26_clamav_slots.py`
(the helper with fake clamd/freshclam/sigtool: switch, live test, automatic rollback, manual rollback, undo, API).
