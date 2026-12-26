"""2.10: the central console builds the antivirus engine containers for the whole fleet.

For each engine there is a recipe in ``system/engines/<pack>/`` (``recipe.json`` + ``build.sh``). A build
(root helper ``engine.build`` → ``kiosk-mav-engine build``) starts a fresh Ubuntu 24.04 build container, installs
the vendor's package with its real-time protection and every other module off, puts the inputs in (signature
databases, rules, installer, licence), runs the recipe and publishes the result as one Incus image file. The
console then writes the manifest (next serial, image digest), signs it with its own key (the key devices pinned
when they connected) and packs ``manifest.json`` + ``manifest.sig`` + ``image.tar.gz`` into ``<pack>.kmavengine``.

Devices fetch it over mutual TLS (``GET /api/agent/v1/engines/<pack>``) after a check-in when the serial is
newer than theirs: every device that already runs that engine in a container, and every device when
"install on all devices" is on. The bundle can also be downloaded and installed by hand on an offline kiosk.

Builds take minutes, so they run in the background; ``status()`` reports the running build, its steps and the
last lines it printed (2.10.1: read live from ``.progress.log`` that ``kiosk-mav-engine`` writes as it goes).

2.10.1, scheduled builds: the bundled engine database ages, so each engine can be rebuilt on a schedule (hour of
day on the console's clock, every N days). The last uploaded inputs (installer, licence, optional seed) are kept
in ``inputs/<pack>/`` (only the service reads them) and reused; ClamAV uses its database source. A scheduled
ClamAV build whose daily database did not change publishes nothing, so devices do not download the same thing.

2.14, nothing to hand over again:
* the kept inputs are **slots** (recipe ``inputs``: installer, licence, seed, ...). An upload replaces only the slot
  of each file it brings: a new licence never drops the installer;
* a **refresh** (``kiosk-mav-engine refresh``) starts from the last published image and only runs the vendor's own
  update (and activates a licence the console hands it). Nothing is reinstalled and no new activation is made, so
  scheduled builds no longer need the installer and no longer use a licence seat each night. A full build is made
  only for a new installer, when there is no image yet, or when the administrator asks for one;
* the licence the vendor reports at every build is kept with the published engine (central/licences.py shows it,
  warns 30/14/7/1 days ahead and switches to the **next licence** in time);
* the installer can come from the vendor's own download address (central/vendorfetch.py, with progress and cancel);
* a running build can be cancelled (the build container is deleted; nothing is published).
"""

from __future__ import annotations

import io
import json
import re
import secrets
import shutil
import tarfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fnmatch import fnmatch

from backend.app.config import get_config_manager
from backend.app.enginepack import containers, contract

APP_ROOT = Path(__file__).resolve().parents[3]
INPUT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")
MAX_INPUT_BYTES = 4 * 1024 ** 3
_lock = threading.Lock()
_alert_lock = threading.Lock()
_running: dict[str, threading.Thread] = {}


class BuildRejected(ValueError):
    pass


def root() -> Path:
    return Path(get_config_manager().config.paths.data_dir) / "central" / "engines"


def recipes_dir() -> Path:
    return APP_ROOT / "system" / "engines"


def recipes() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    d = recipes_dir()
    if not d.is_dir():
        return out
    for p in sorted(d.iterdir()):
        try:
            r = json.loads((p / "recipe.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if r.get("pack_id") == p.name and (p / "build.sh").is_file():
            out.append(r)
    return out


def recipe(pack_id: str) -> dict[str, Any]:
    for r in recipes():
        if r["pack_id"] == pack_id:
            return r
    raise BuildRejected("unknown engine")


def bundle_file(pack_id: str) -> Path:
    return root() / f"{pack_id}{containers.BUNDLE_SUFFIX}"


def _meta_file(pack_id: str) -> Path:
    return root() / f"{pack_id}.json"


def _job_file(pack_id: str) -> Path:
    return root() / f"{pack_id}.build.json"


def _schedule_file(pack_id: str) -> Path:
    return root() / f"{pack_id}.schedule.json"


def kept_inputs_dir(pack_id: str) -> Path:
    return root() / "inputs" / pack_id


def kept_inputs(pack_id: str) -> list[str]:
    d = kept_inputs_dir(pack_id)
    return sorted(p.name for p in d.iterdir() if p.is_file()) if d.is_dir() else []


def next_licence_dir(pack_id: str) -> Path:
    """2.14: the licence that follows the current one (given ahead of time)."""
    return root() / "inputs" / f"{pack_id}.next"


def next_licence(pack_id: str) -> list[str]:
    d = next_licence_dir(pack_id)
    return sorted(p.name for p in d.iterdir() if p.is_file()) if d.is_dir() else []


def slot_of(r: dict[str, Any], name: str) -> str:
    """Which input slot a file name belongs to (recipe ``inputs``); a name no pattern matches is its own slot."""
    for slot, pats in (r.get("inputs") or {}).items():
        if any(fnmatch(name, pat) for pat in pats):
            return slot
    return "file:" + name


def inputs_by_slot(pack_id: str) -> dict[str, list[str]]:
    r = recipe(pack_id)
    out: dict[str, list[str]] = {}
    for n in kept_inputs(pack_id):
        out.setdefault(slot_of(r, n), []).append(n)
    return out


def can_refresh(pack_id: str) -> bool:
    """A refresh needs the recipe's refresh step and a published image to start from."""
    return (recipes_dir() / pack_id / "refresh.sh").is_file() and info(pack_id) is not None and bundle_file(pack_id).exists()


DEFAULT_SCHEDULE = {"enabled": False, "hour": 3, "every_days": 1, "source": "official"}


def schedule(pack_id: str) -> dict[str, Any]:
    s = dict(DEFAULT_SCHEDULE)
    s.update({k: v for k, v in (_read(_schedule_file(pack_id)) or {}).items() if k in (*DEFAULT_SCHEDULE, "last_run")})
    return s


def set_schedule(pack_id: str, enabled: bool, hour: int, every_days: int, source: str) -> dict[str, Any]:
    recipe(pack_id)
    if not 0 <= int(hour) <= 23 or not 1 <= int(every_days) <= 30:
        raise BuildRejected("hour must be 0-23 and the interval 1-30 days")
    if pack_id == "clamav" and source not in ("official", "console"):
        raise BuildRejected("ClamAV builds on a schedule from the official image or the console's databases")
    if enabled and pack_id not in ("clamav", "yara") and not kept_inputs(pack_id) and not can_refresh(pack_id):
        raise BuildRejected("build this engine once by hand first: the schedule reuses the files of the last build")
    s = schedule(pack_id)
    s.update(enabled=bool(enabled), hour=int(hour), every_days=int(every_days), source=source if pack_id == "clamav" else "kept")
    _write(_schedule_file(pack_id), s)
    return s


def _due(s: dict[str, Any], now: datetime) -> bool:
    if not s.get("enabled") or now.hour != int(s.get("hour", 3)):
        return False
    last = s.get("last_run")
    if not last:
        return True
    try:
        prev = datetime.fromisoformat(last)
    except ValueError:
        return True
    return (now - prev).total_seconds() >= int(s.get("every_days", 1)) * 86400 - 2 * 3600


def tick(now: datetime | None = None) -> list[str]:
    """Called every minute by the console's monitor: starts the scheduled builds that are due."""
    now = now or datetime.now().astimezone()
    started = []
    for r in recipes():
        pid = r["pack_id"]
        s = schedule(pid)
        if pid in _running or not _due(s, now):
            continue
        s["last_run"] = now.isoformat(timespec="seconds")
        _write(_schedule_file(pid), s)
        try:
            src = s.get("source", "official") if pid == "clamav" else "kept"
            if src == "kept":
                from backend.app.central import vendorfetch

                # 2.14: a newer installer at the vendor's address is downloaded first (then a full build);
                # otherwise the last published image is refreshed (no installer, no new activation)
                if vendorfetch.auto_url(pid):
                    vendorfetch.start(pid, "schedule", then_build=True)
                    started.append(pid)
                    continue
                if can_refresh(pid):
                    start_build(pid, None, "kept", "schedule", mode="refresh")
                    started.append(pid)
                    continue
            start_build(pid, kept_copy(pid) if src == "kept" else None, src, "schedule")
            started.append(pid)
        except BuildRejected as exc:
            _build_alert(pid, str(exc))
            continue
    return started


def kept_copy(pack_id: str) -> Path:
    """A fresh build input folder holding every kept input (a full build)."""
    inp = root() / f".in-{pack_id}-{secrets.token_hex(4)}"
    inp.mkdir(parents=True, mode=0o750)
    d = kept_inputs_dir(pack_id)
    for p in d.iterdir() if d.is_dir() else []:
        if p.is_file():
            shutil.copyfile(p, inp / p.name)
    for n in next_licence(pack_id) if recipe(pack_id).get("reserve") == "vendor" else []:
        shutil.copyfile(next_licence_dir(pack_id) / n, inp / reserve_name(n))
    return inp


def reserve_name(name: str) -> str:
    """How a next licence is handed to a recipe whose vendor keeps a reserve key (KESL)."""
    return "reserve.txt" if name == "key.txt" else "reserve-" + name


def _read(p: Path) -> dict[str, Any] | None:
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _write(p: Path, doc: dict[str, Any]) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(f".{p.name}.{secrets.token_hex(3)}")
    tmp.write_text(json.dumps(doc, ensure_ascii=False, indent=1), encoding="utf-8")
    tmp.replace(p)


def info(pack_id: str) -> dict[str, Any] | None:
    return _read(_meta_file(pack_id))


def _progress(job: dict[str, Any]) -> dict[str, Any]:
    """The steps and the last lines of a running build, from the progress logs of its folders."""
    lines: list[str] = []
    for key in ("input", "work"):
        p = Path(job.get(key) or "")
        if job.get(key) and (p / ".progress.log").is_file():
            try:
                with (p / ".progress.log").open("rb") as fh:
                    fh.seek(max(0, (p / ".progress.log").stat().st_size - 256 * 1024))
                    lines += fh.read().decode("utf-8", "replace").splitlines()
            except OSError:
                pass
    steps = [ln.split("KMAV-STEP ", 1)[1].strip() for ln in lines if "KMAV-STEP " in ln]
    at = [ln[:8] for ln in lines if "KMAV-STEP " in ln]
    tail = [ln for ln in lines if ln.strip() and "KMAV-STEP " not in ln][-15:]
    return {"steps": [{"text": s, "at": a} for s, a in zip(steps, at, strict=False)][-30:], "tail": tail,
            "last_line_at": lines[-1][:8] if lines else ""}


def status() -> list[dict[str, Any]]:
    out = []
    for r in recipes():
        pid = r["pack_id"]
        job = _read(_job_file(pid))
        if job and job.get("state") == "building" and pid not in _running:
            job.update(state="failed", message="the build was interrupted (the service restarted)")
            _write(_job_file(pid), job)
        if job and job.get("state") == "building":
            job["progress"] = _progress(job)
        if job:
            job.pop("input", None)
            job.pop("work", None)
        from backend.app.central import licences, vendorfetch

        pub = info(pid)
        out.append({"pack_id": pid, "engine": r.get("engine", {}), "needs": r.get("needs", {}),
                    "resources": r.get("resources", {}), "published": pub, "build": job,
                    "schedule": schedule(pid), "kept_inputs": kept_inputs(pid), "inputs": inputs_by_slot(pid),
                    "slots": sorted((r.get("inputs") or {}).keys()), "can_refresh": can_refresh(pid),
                    "licensed": bool((r.get("needs") or {}).get("licence")), "reserve": r.get("reserve", ""),
                    "next_licence": next_licence(pid), "licence": licences.view(pub),
                    "installer": vendorfetch.view(pid) if r.get("installer_download") else None})
    return out


def offers() -> list[dict[str, Any]]:
    """What a device is told after each check-in (installed when newer than its own)."""
    out = []
    for r in recipes():
        m = info(r["pack_id"])
        if m and bundle_file(r["pack_id"]).exists():
            out.append({"pack_id": r["pack_id"], "serial": m["serial"], "sha256": m["sha256"], "size": m["size"],
                        "auto_install": bool(m.get("auto_install"))})
    return out


def set_auto_install(pack_id: str, on: bool) -> dict[str, Any]:
    m = info(pack_id)
    if not m:
        raise BuildRejected("this engine has not been built yet")
    m["auto_install"] = bool(on)
    _write(_meta_file(pack_id), m)
    return m


def _check_names(files: list[tuple[str, Path]]) -> list[tuple[str, Path]]:
    out = []
    for name, path in files:
        base = Path(name or "").name
        if not INPUT_NAME_RE.match(base) or base.startswith("reserve-") or base == "reserve.txt":
            raise BuildRejected(f"file name not allowed: {base[:60] or '?'}")
        out.append((base, path))
    return out


def keep_inputs(pack_id: str, files: list[tuple[str, Path]]) -> list[str]:
    """2.14: puts uploaded files into the kept inputs, replacing only the slot of each file (a new licence keeps
    the installer, a new installer keeps the licence). Returns the slots that changed."""
    r = recipe(pack_id)
    files = _check_names(files)
    k = kept_inputs_dir(pack_id)
    tmp = k.with_name(f".{pack_id}.{secrets.token_hex(3)}")
    tmp.mkdir(parents=True, mode=0o700)
    new_slots = {slot_of(r, n) for n, _ in files}
    for n in kept_inputs(pack_id):
        if slot_of(r, n) not in new_slots:
            shutil.copyfile(k / n, tmp / n)
    for n, path in files:
        shutil.copyfile(path, tmp / n)
    for p in tmp.iterdir():
        p.chmod(0o600)
    old = k.with_name(f".{pack_id}.old-{secrets.token_hex(3)}")
    if k.exists():
        k.replace(old)
    tmp.replace(k)
    shutil.rmtree(old, ignore_errors=True)
    return sorted(new_slots)


def save_inputs(pack_id: str, files: list[tuple[str, Path]], keep: bool = True) -> Path:
    """Puts uploaded inputs (databases, rules, installer, licence) in a fresh build input folder. 2.10.1: a copy
    is kept for scheduled builds (ClamAV databases are not kept, they age). 2.14: the copy replaces only the slots
    of the uploaded files, and the build gets every kept input, so an upload of one file is enough."""
    recipe(pack_id)
    files = _check_names(files)
    if keep and pack_id != "clamav":
        keep_inputs(pack_id, files)
        for _, path in files:
            Path(path).unlink(missing_ok=True)
        return kept_copy(pack_id)
    d = root() / f".in-{pack_id}-{secrets.token_hex(4)}"
    d.mkdir(parents=True, mode=0o750)
    for name, path in files:
        shutil.move(str(path), d / name)
    return d


def missing_slots(pack_id: str) -> list[str]:
    """Slots a full build needs and the console does not hold (installer and licence of licensed engines)."""
    r = recipe(pack_id)
    have = inputs_by_slot(pack_id)
    need = [x for x in ("installer", "licence") if x in (r.get("inputs") or {})]
    return [x for x in need if x not in have]


def _cvd_version(d: Path) -> str:
    """The version in the header of daily.cvd / daily.cld ("ClamAV-VDB:<date>:<version>:...")."""
    for n in ("daily.cvd", "daily.cld"):
        try:
            head = (d / n).read_bytes()[:512].decode("ascii", "replace")
        except OSError:
            continue
        parts = head.split(":")
        if len(parts) > 2 and parts[0] == "ClamAV-VDB":
            return parts[2].strip()
    return ""


def clamav_from_console(dest: Path) -> list[str]:
    """The ClamAV databases the console already holds for its update packages (2.5)."""
    from backend.app.central import packs

    keep = packs.root() / "clamav-files"
    names = []
    for p in sorted(keep.glob("*.c?d")) if keep.is_dir() else []:
        shutil.copyfile(p, dest / p.name)
        names.append(p.name)
    return names


def start_build(pack_id: str, input_dir: Path | None, source: str, actor: str, mode: str = "full") -> dict[str, Any]:
    """``mode`` "full": install from the inputs in a fresh Ubuntu container; "refresh" (2.14): start from the last
    published image and only run the vendor's update (plus a licence in ``input_dir``, if any)."""
    r = recipe(pack_id)
    if mode not in ("full", "refresh"):
        raise BuildRejected("unknown build mode")
    if mode == "refresh" and not can_refresh(pack_id):
        raise BuildRejected("there is no published image to refresh yet; build this engine from scratch once")
    with _lock:
        if pack_id in _running:
            raise BuildRejected("a build of this engine is already running")
        job = {"state": "building", "started_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
               "actor": actor, "source": source, "mode": mode, "message": "", "log": "",
               "input": str(input_dir) if input_dir else "", "work": ""}
        _write(_job_file(pack_id), job)
        t = threading.Thread(target=_build, args=(r, input_dir, source, actor, mode), daemon=True, name=f"engine-build-{pack_id}")
        _running[pack_id] = t
        t.start()
    return job


def cancel_build(pack_id: str, actor: str) -> bool:
    """2.14: stops a running build: the build container is deleted, the recipe stops, nothing is published."""
    recipe(pack_id)
    if pack_id not in _running:
        return False
    from backend.app.privileged import run_privileged

    job = _read(_job_file(pack_id)) or {}
    job["cancel_by"] = actor
    _write(_job_file(pack_id), job)
    _cancelled.add(pack_id)
    run_privileged("engine.cancel-build", [pack_id], timeout=300)
    return True


_cancelled: set[str] = set()


def _extract_base(pack_id: str) -> Path:
    """The image of the published bundle, for a refresh."""
    base = root() / f".base-{pack_id}-{secrets.token_hex(4)}"
    base.mkdir(parents=True, mode=0o750)
    with tarfile.open(bundle_file(pack_id)) as tf:
        m = tf.getmember("image.tar.gz")
        if not m.isreg():
            raise BuildRejected("the published bundle is damaged")
        src = tf.extractfile(m)
        assert src is not None
        with (base / "image.tar.gz").open("wb") as fh:
            shutil.copyfileobj(src, fh, 1024 * 1024)
    return base


def _build(r: dict[str, Any], input_dir: Path | None, source: str, actor: str, mode: str = "full") -> None:
    from backend.app.audit import record_audit
    from backend.app.privileged import run_privileged

    pack_id = r["pack_id"]
    job = _read(_job_file(pack_id)) or {}
    work = root() / f".build-{pack_id}-{secrets.token_hex(4)}"
    base: Path | None = None
    fallback = False
    _cancelled.discard(pack_id)
    try:
        if input_dir is None:
            input_dir = root() / f".in-{pack_id}-{secrets.token_hex(4)}"
            input_dir.mkdir(parents=True, mode=0o750)
        job.update(input=str(input_dir), work=str(work))
        _write(_job_file(pack_id), job)
        if pack_id == "clamav" and source == "official":
            res = run_privileged("engine.fetch-clamav", [str(input_dir)], timeout=3600)
            job["log"] = (res.stdout + res.stderr)[-4000:]
            if not res.ok:
                raise BuildRejected("the official ClamAV image could not be downloaded: "
                                    + (containers.parse_output(res.stdout).get("engine_error") or res.stderr.strip()[-300:]))
        elif pack_id == "clamav" and source == "console":
            if not clamav_from_console(input_dir):
                raise BuildRejected("the console holds no ClamAV databases yet (upload them on the updates page)")
        if pack_id == "clamav" and actor == "schedule":
            have, prev = _cvd_version(input_dir), (info(pack_id) or {}).get("db", {}).get("version", "")
            if have and have == str(prev):
                job.update(state="done", message=f"no new database (daily {have}); nothing to publish",
                           finished_at=datetime.now(timezone.utc).isoformat(timespec="seconds"), unchanged=True)
                return
        if mode == "refresh":
            base = _extract_base(pack_id)
            res = run_privileged("engine.refresh", [pack_id, str(work), str(base), str(input_dir)], timeout=3600)
        else:
            res = run_privileged("engine.build", [pack_id, str(work), str(input_dir)], timeout=3600)
        job["log"] = (job.get("log", "") + res.stdout + res.stderr)[-12000:]
        info_ = containers.parse_output(res.stdout)
        if pack_id in _cancelled:
            raise _Cancelled()
        if not res.ok or "build" not in info_:
            raise BuildRejected(info_.get("engine_error") or res.stderr.strip()[-500:] or "the build failed")
        built = json.loads((work / "build.json").read_text(encoding="utf-8"))
        job["log"] += "\n" + datetime.now().strftime("%H:%M:%S") + " KMAV-STEP sign and publish for the devices\n"
        meta = publish(pack_id, built, work / "image.tar.gz", actor, mode=mode)
        job.update(state="done", message=f"serial {meta['serial']}", finished_at=meta["published_at"])
        record_audit(action="central.engine_built", actor=actor, severity="WARNING", resource_type="engine_pack",
                     resource_id=pack_id, details={"serial": meta["serial"], "version": meta["engine"]["version"],
                                                   "db": meta["db"]["version"], "digest": meta["digest"], "source": source,
                                                   "mode": mode, "licence_expires": (meta.get("licence") or {}).get("expires", "")})
    except _Cancelled:
        job.update(state="cancelled", message="cancelled; nothing was published and the devices keep their version",
                   finished_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
        record_audit(action="central.engine_build_cancelled", actor=job.get("cancel_by") or actor, severity="WARNING",
                     resource_type="engine_pack", resource_id=pack_id, details={"source": source, "mode": mode})
    except Exception as exc:  # the build reports every failure to the admin
        job.update(state="failed", message=str(exc)[:600], finished_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
        record_audit(action="central.engine_build_failed", actor=actor, severity="ERROR", resource_type="engine_pack",
                     resource_id=pack_id, details={"message": str(exc)[:300], "source": source, "mode": mode})
        # 2.14: a scheduled refresh that fails (an image the vendor's update cannot handle) is followed by one full
        # build from the kept inputs, when the console holds them
        fallback = mode == "refresh" and actor == "schedule" and not missing_slots(pack_id)
    finally:
        job.pop("input", None)
        job.pop("work", None)
        _write(_job_file(pack_id), job)
        shutil.rmtree(work, ignore_errors=True)
        if base is not None:
            shutil.rmtree(base, ignore_errors=True)
        if input_dir is not None:
            shutil.rmtree(input_dir, ignore_errors=True)
        _cancelled.discard(pack_id)
        with _lock:
            _running.pop(pack_id, None)
    if fallback:
        try:
            start_build(pack_id, kept_copy(pack_id), source, actor, mode="full")
            return
        except BuildRejected:
            pass
    if job.get("state") == "done" or (job.get("state") == "failed" and actor == "schedule"):
        _build_alert(pack_id, "" if job["state"] == "done" else str(job.get("message", "")))


def _build_alert(pack_id: str, problem: str) -> None:
    """2.17: a nightly build that fails is not seen by anybody unless somebody opens the page. One alert for the
    console, listing the engines whose last scheduled build failed; it closes when they build again."""
    from backend.app.central import monitor
    from backend.app.db import CentralAlert, get_session_factory

    with _alert_lock, get_session_factory()() as db:
        row = db.query(CentralAlert).filter(CentralAlert.kind == "engine_build_failed",
                                            CentralAlert.status.in_(["open", "acknowledged"])).first()
        known = {e["name"]: e for e in (json.loads(row.detail_json or "{}").get("engines") or [])} if row else {}
        if problem:
            known[pack_id] = {"name": pack_id, "message": problem[:300]}
        elif known.pop(pack_id, None) is None:
            return
        if known:
            monitor.open_alert(db, None, "engine_build_failed", {"engines": list(known.values())})
        else:
            monitor.resolve_console(db, {"engine_build_failed"})
        monitor.commit(db)


class _Cancelled(Exception):
    pass


def publish(pack_id: str, built: dict[str, Any], image: Path, actor: str, mode: str = "full") -> dict[str, Any]:
    """Signs the manifest of a finished build and writes the bundle devices download."""
    prev = info(pack_id)
    # serials only ever grow (devices refuse an older or equal one), also after the published bundle was removed
    counter = root() / f"{pack_id}.serial"
    try:
        last = int(counter.read_text(encoding="ascii").strip() or 0)
    except (OSError, ValueError):
        last = 0
    serial = max(last, int(prev["serial"]) if prev else 0) + 1
    counter.parent.mkdir(parents=True, exist_ok=True)
    counter.write_text(str(serial), encoding="ascii")
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    manifest = {"schema": contract.SCHEMA, "pack_id": pack_id, "serial": serial, "created_at": now,
                "engine": built["engine"], "db": {k: v for k, v in built.get("db", {}).items() if v},
                "image": {"ref": built["image"]["ref"], "digest": built["image"]["digest"]},
                "api": "kmav-shim/1", "runtimes": ["container"], "resources": built.get("resources", {})}
    if (built.get("container") or {}).get("ptrace_read") is True:  # 2.10.1: see kiosk-mav-engine _create
        manifest["container"] = {"ptrace_read": True}
    data = json.dumps(manifest, ensure_ascii=False, indent=1).encode("utf-8")
    contract.parse_manifest(data)  # the console never signs a manifest a kiosk would refuse
    if "sha256:" + containers.sha256_file(image) != manifest["image"]["digest"]:
        raise BuildRejected("the image file does not match the digest of the build")
    sig = json.dumps(contract.sign_manifest(data)).encode("utf-8")
    dest = bundle_file(pack_id)
    tmp = dest.with_name(f".{dest.name}.{secrets.token_hex(3)}")
    with tarfile.open(tmp, "w") as tf:
        for name, blob in (("manifest.json", data), ("manifest.sig", sig)):
            ti = tarfile.TarInfo(name)
            ti.size, ti.mode, ti.mtime = len(blob), 0o644, int(datetime.now().timestamp())
            tf.addfile(ti, io.BytesIO(blob))
        tf.add(str(image), arcname="image.tar.gz", recursive=False)
    tmp.replace(dest)
    meta = {"pack_id": pack_id, "serial": serial, "published_at": now, "actor": actor, "engine": manifest["engine"],
            "db": manifest["db"], "digest": manifest["image"]["digest"], "resources": manifest["resources"],
            "sha256": containers.sha256_file(dest), "size": dest.stat().st_size,
            "auto_install": bool(prev.get("auto_install")) if prev else False, "mode": mode}
    from backend.app.central import licences

    lic = licences.parse(pack_id, built.get("licence_status") or [])
    if lic:
        meta["licence"] = lic
    elif prev and prev.get("licence"):
        meta["licence"] = prev["licence"]  # the recipe reported nothing this time: keep what is known
    _write(_meta_file(pack_id), meta)
    licences.after_publish(pack_id, prev, meta)
    return meta


def remove(pack_id: str) -> None:
    recipe(pack_id)
    for p in (bundle_file(pack_id), _meta_file(pack_id), _job_file(pack_id), _schedule_file(pack_id)):
        p.unlink(missing_ok=True)
    shutil.rmtree(kept_inputs_dir(pack_id), ignore_errors=True)
    shutil.rmtree(next_licence_dir(pack_id), ignore_errors=True)
    from backend.app.central import vendorfetch

    vendorfetch.forget(pack_id)
