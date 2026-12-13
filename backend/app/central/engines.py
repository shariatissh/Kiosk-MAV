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

Builds take minutes, so they run in the background; ``status()`` reports the running build and its log.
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

from backend.app.config import get_config_manager
from backend.app.enginepack import containers, contract

APP_ROOT = Path(__file__).resolve().parents[3]
INPUT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")
MAX_INPUT_BYTES = 4 * 1024 ** 3
_lock = threading.Lock()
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


def status() -> list[dict[str, Any]]:
    out = []
    for r in recipes():
        pid = r["pack_id"]
        job = _read(_job_file(pid))
        if job and job.get("state") == "building" and pid not in _running:
            job.update(state="failed", message="the build was interrupted (the service restarted)")
            _write(_job_file(pid), job)
        out.append({"pack_id": pid, "engine": r.get("engine", {}), "needs": r.get("needs", {}),
                    "resources": r.get("resources", {}), "published": info(pid), "build": job})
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


def save_inputs(pack_id: str, files: list[tuple[str, Path]]) -> Path:
    """Puts uploaded inputs (databases, rules, installer, licence) in a fresh build input folder."""
    recipe(pack_id)
    d = root() / f".in-{pack_id}-{secrets.token_hex(4)}"
    d.mkdir(parents=True, mode=0o750)
    for name, path in files:
        base = Path(name or "").name
        if not INPUT_NAME_RE.match(base):
            shutil.rmtree(d, ignore_errors=True)
            raise BuildRejected(f"file name not allowed: {base[:60] or '?'}")
        shutil.move(str(path), d / base)
    return d


def clamav_from_console(dest: Path) -> list[str]:
    """The ClamAV databases the console already holds for its update packages (2.5)."""
    from backend.app.central import packs

    keep = packs.root() / "clamav-files"
    names = []
    for p in sorted(keep.glob("*.c?d")) if keep.is_dir() else []:
        shutil.copyfile(p, dest / p.name)
        names.append(p.name)
    return names


def start_build(pack_id: str, input_dir: Path | None, source: str, actor: str) -> dict[str, Any]:
    r = recipe(pack_id)
    with _lock:
        if pack_id in _running:
            raise BuildRejected("a build of this engine is already running")
        job = {"state": "building", "started_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
               "actor": actor, "source": source, "message": "", "log": ""}
        _write(_job_file(pack_id), job)
        t = threading.Thread(target=_build, args=(r, input_dir, source, actor), daemon=True, name=f"engine-build-{pack_id}")
        _running[pack_id] = t
        t.start()
    return job


def _build(r: dict[str, Any], input_dir: Path | None, source: str, actor: str) -> None:
    from backend.app.audit import record_audit
    from backend.app.privileged import run_privileged

    pack_id = r["pack_id"]
    job = _read(_job_file(pack_id)) or {}
    work = root() / f".build-{pack_id}-{secrets.token_hex(4)}"
    try:
        if input_dir is None:
            input_dir = root() / f".in-{pack_id}-{secrets.token_hex(4)}"
            input_dir.mkdir(parents=True, mode=0o750)
        if pack_id == "clamav" and source == "official":
            res = run_privileged("engine.fetch-clamav", [str(input_dir)], timeout=3600)
            job["log"] = (res.stdout + res.stderr)[-4000:]
            if not res.ok:
                raise BuildRejected("the official ClamAV image could not be downloaded: "
                                    + (containers.parse_output(res.stdout).get("engine_error") or res.stderr.strip()[-300:]))
        elif pack_id == "clamav" and source == "console":
            if not clamav_from_console(input_dir):
                raise BuildRejected("the console holds no ClamAV databases yet (upload them on the updates page)")
        res = run_privileged("engine.build", [pack_id, str(work), str(input_dir)], timeout=3600)
        job["log"] = (job.get("log", "") + res.stdout + res.stderr)[-12000:]
        info_ = containers.parse_output(res.stdout)
        if not res.ok or "build" not in info_:
            raise BuildRejected(info_.get("engine_error") or res.stderr.strip()[-500:] or "the build failed")
        built = json.loads((work / "build.json").read_text(encoding="utf-8"))
        meta = publish(pack_id, built, work / "image.tar.gz", actor)
        job.update(state="done", message=f"serial {meta['serial']}", finished_at=meta["published_at"])
        record_audit(action="central.engine_built", actor=actor, severity="WARNING", resource_type="engine_pack",
                     resource_id=pack_id, details={"serial": meta["serial"], "version": meta["engine"]["version"],
                                                   "db": meta["db"]["version"], "digest": meta["digest"], "source": source})
    except Exception as exc:  # the build reports every failure to the admin
        job.update(state="failed", message=str(exc)[:600], finished_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
        record_audit(action="central.engine_build_failed", actor=actor, severity="ERROR", resource_type="engine_pack",
                     resource_id=pack_id, details={"message": str(exc)[:300], "source": source})
    finally:
        _write(_job_file(pack_id), job)
        shutil.rmtree(work, ignore_errors=True)
        if input_dir is not None:
            shutil.rmtree(input_dir, ignore_errors=True)
        with _lock:
            _running.pop(pack_id, None)


def publish(pack_id: str, built: dict[str, Any], image: Path, actor: str) -> dict[str, Any]:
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
            "auto_install": bool(prev.get("auto_install")) if prev else False}
    _write(_meta_file(pack_id), meta)
    return meta


def remove(pack_id: str) -> None:
    recipe(pack_id)
    for p in (bundle_file(pack_id), _meta_file(pack_id), _job_file(pack_id)):
        p.unlink(missing_ok=True)
