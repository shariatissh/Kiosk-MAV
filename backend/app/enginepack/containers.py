"""Antivirus engine containers (2.10): every engine in its own Incus system container, one model for all.

An *engine bundle* (``<pack>.kmavengine``) is a plain tar with exactly three files:

* ``manifest.json`` – the Engine Pack manifest (``kiosk-mav-enginepack/1``, see ``contract.py``) with
  ``runtimes: ["container"]`` and ``image.digest`` = SHA-256 of the image file;
* ``manifest.sig`` – its Ed25519 signature (purpose ``kiosk-mav-enginepack-v1``) by a key this kiosk trusts:
  the central console it is connected to, or a key in ``fleet.trusted_public_keys``;
* ``image.tar.gz`` – the Incus image (unified tarball) the central console built from the engine's recipe
  (``system/engines/<pack>/``): Ubuntu 24.04 + the vendor's own package + the shim, real-time protection,
  firewall and every other module off, the signature database inside.

The web service unpacks and checks a bundle (signature, newer serial, image digest), then the root helper
(``engine.install`` → ``kiosk-mav-engine install``) copies it to a root-only folder, checks the signature again,
imports the image, starts a *new* container next to the running one, and keeps it only when it is healthy and
detects EICAR while passing a clean file; otherwise the previous container is started again (automatic
rollback). The kiosk then scans through ``PackScanner`` exactly as through every other engine.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import shutil
import tarfile
from pathlib import Path
from typing import Any

from backend.app.enginepack import contract

BUNDLE_SUFFIX = ".kmavengine"
BUNDLE_FILES = {"manifest.json": 64 * 1024, "manifest.sig": 16 * 1024, "image.tar.gz": 8 * 1024 ** 3}
MAX_BUNDLE = sum(BUNDLE_FILES.values()) + 1024 * 1024
ACTIONS = ("start", "stop", "restart", "selftest", "remove")
_LINE = re.compile(r"^(KMAV-[A-Z-]+) ?(.*)$")
# default policy of the scan engine row created for a newly installed container pack
ROW_DEFAULTS: dict[str, dict[str, Any]] = {
    "clamav": {"priority": 10, "max_db_age_hours": 168},
    "yara": {"priority": 50, "max_db_age_hours": 0},
    "eset": {"priority": 20, "max_db_age_hours": 168},
    "kesl": {"priority": 20, "max_db_age_hours": 168},
    "mdatp": {"priority": 20, "max_db_age_hours": 168},
}


class BundleRejected(ValueError):
    pass


def incoming_root() -> Path:
    return contract.packs_root() / ".incoming"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while b := fh.read(1024 * 1024):
            h.update(b)
    return h.hexdigest()


def unpack(bundle: Path, dest: Path) -> None:
    """Exactly the three bundle files, regular files only, each within its size limit."""
    seen: set[str] = set()
    try:
        with tarfile.open(bundle, "r:") as tf:
            for ti in tf:
                if ti.name not in BUNDLE_FILES or ti.name in seen:
                    raise BundleRejected(f"unexpected entry in the engine bundle: {ti.name[:80]}")
                if not ti.isreg():
                    raise BundleRejected(f"{ti.name} is not a regular file")
                if ti.size > BUNDLE_FILES[ti.name]:
                    raise BundleRejected(f"{ti.name} is too large")
                seen.add(ti.name)
                src = tf.extractfile(ti)
                assert src is not None
                with (dest / ti.name).open("wb") as out:
                    shutil.copyfileobj(src, out, 1024 * 1024)
    except tarfile.TarError as exc:
        raise BundleRejected(f"not an engine bundle ({exc.__class__.__name__})") from None
    missing = set(BUNDLE_FILES) - seen
    if missing:
        raise BundleRejected(f"the engine bundle has no {', '.join(sorted(missing))}")


def verify_dir(d: Path, keys: list[bytes] | None = None, installed_serial: int | None = -1) -> tuple[contract.Manifest, str]:
    """Signature (trusted key, pack purpose), container runtime, newer serial, and the image digest."""
    data = (d / "manifest.json").read_bytes()
    try:
        sig = json.loads((d / "manifest.sig").read_text(encoding="utf-8"))
        man, kid = contract.verify_manifest(data, sig, contract.trusted_keys() if keys is None else keys)
    except (ValueError, contract.ManifestError) as exc:
        raise BundleRejected(str(exc)) from None
    if "container" not in man.runtimes:
        raise BundleRejected("this Engine Pack does not run in a container")
    if installed_serial == -1:
        inst = contract.load_installed(man.pack_id, keys=keys)
        installed_serial = inst.manifest.serial if inst.verified and inst.manifest else None
    try:
        contract.check_newer(man, installed_serial)
    except contract.ManifestError as exc:
        raise BundleRejected(str(exc)) from None
    if "sha256:" + sha256_file(d / "image.tar.gz") != man.image_digest:
        raise BundleRejected("the engine image does not match the signed digest")
    return man, kid


def parse_output(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {"steps": []}
    for line in (text or "").splitlines():
        m = _LINE.match(line.strip())
        if not m:
            continue
        tag, rest = m.groups()
        if tag == "KMAV-STEP":
            out["steps"].append(rest)
        else:
            out[tag[5:].lower().replace("-", "_")] = rest
    return out


# unpacked copy, root's own copy, the image in Incus' store, and the container's file system (about three times the
# compressed image)
SPACE_FACTOR = 6
SPACE_RESERVE = 1024 ** 3


def check_space(bundle_bytes: int) -> None:
    """2.17: an engine is several gigabytes; found out half-way, a full disk stops transfers too."""
    need = bundle_bytes * SPACE_FACTOR + SPACE_RESERVE
    inc = incoming_root()
    inc.mkdir(parents=True, exist_ok=True, mode=0o750)
    free = shutil.disk_usage(inc).free
    if free < need:
        raise BundleRejected(f"NO_SPACE: {need / 1024 ** 3:.1f} GB free disk space is needed to install this engine, "
                             f"{free / 1024 ** 3:.1f} GB is free")


def offer_key(key: str, actor: str) -> bool:
    """2.17: root keeps its own list of signing keys. The first key of a device is taken over by itself; for a
    different one later the answer is no, until root runs ``kiosk-mav-ctl trusted-keys accept``."""
    from backend.app.audit import record_audit
    from backend.app.privileged import HelperUnavailable, run_privileged

    if not key:
        return False
    try:
        res = run_privileged("engine.trust", [key], timeout=60)
    except (HelperUnavailable, OSError, ValueError):
        return False
    if not res.ok:
        record_audit(action="engine.key_not_accepted", actor=actor, severity="WARNING", resource_type="engine_pack",
                     details={"key": key, "fix": "sudo kiosk-mav-ctl trusted-keys accept"})
    return res.ok


def install_bundle(bundle: Path, actor: str) -> dict[str, Any]:
    """Checks and installs one bundle. Returns {"ok", "pack_id", "serial", "message", ...}; raises BundleRejected
    for a bundle that is not acceptable (nothing was changed then)."""
    from backend.app.audit import record_audit
    from backend.app.privileged import run_privileged

    inc = incoming_root()
    inc.mkdir(parents=True, exist_ok=True, mode=0o750)
    check_space(bundle.stat().st_size)
    work = inc / secrets.token_hex(6)
    work.mkdir(mode=0o750)
    try:
        unpack(bundle, work)
        man, kid = verify_dir(work)
        for p in work.iterdir():
            p.chmod(0o640)
        offer_key(str(json.loads((work / "manifest.sig").read_text(encoding="utf-8")).get("public_key") or ""), actor)
        res = run_privileged("engine.install", [str(work)], timeout=3600)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    info = parse_output(res.stdout)
    ok = res.ok and "engine_installed" in info
    message = (info.get("engine_installed") if ok else
               info.get("engine_failed") or info.get("engine_error") or (res.stderr or res.stdout).strip()[-300:] or "failed")
    record_audit(action="engine.container_installed" if ok else "engine.container_install_failed", actor=actor,
                 severity="WARNING" if ok else "ERROR", resource_type="engine_pack", resource_id=man.pack_id,
                 details={"serial": man.serial, "digest": man.image_digest, "key_id": kid, "engine": man.engine_name,
                          "version": man.engine_version, "db": man.db_version, "message": str(message)[:300],
                          "kept_previous": "engine_kept" in info})
    row_id = ensure_engine_row(man) if ok else None
    return {"ok": ok, "pack_id": man.pack_id, "serial": man.serial, "engine": man.engine_name,
            "version": man.engine_version, "db_version": man.db_version, "message": str(message)[:500],
            "kept_previous": "engine_kept" in info, "steps": info["steps"], "engine_id": row_id}


def ensure_engine_row(man: contract.Manifest) -> int | None:
    """A scan engine row for the pack (engine_type "pack", runtime container), created once. An engine of the
    same kind installed on the host keeps running until the admin turns it off (the guide says how)."""
    from backend.app.db import ScannerEngine, get_session_factory

    db = get_session_factory()()
    try:
        for row in db.query(ScannerEngine).filter(ScannerEngine.engine_type == "pack").all():
            try:
                cfg = json.loads(row.config_json or "{}")
            except ValueError:
                cfg = {}
            if cfg.get("pack_id") == man.pack_id:
                if cfg.get("runtime") != "container":
                    cfg["runtime"] = "container"
                    row.config_json = json.dumps(cfg)
                    db.commit()
                return row.id
        d = ROW_DEFAULTS.get(man.pack_id, {"priority": 30, "max_db_age_hours": 168})
        name = f"{man.engine_name} (container)"[:120]
        if db.query(ScannerEngine).filter(ScannerEngine.name == name).first():
            name = f"{name} {man.pack_id}"[:128]
        row = ScannerEngine(name=name, engine_type="pack", enabled=True, required=True,
                            priority=d["priority"], timeout_seconds=600, max_db_age_hours=d["max_db_age_hours"],
                            config_json=json.dumps({"pack_id": man.pack_id, "runtime": "container"}))
        db.add(row)
        db.commit()
        return row.id
    finally:
        db.close()


def status() -> dict[str, Any]:
    """Every engine container (from the root helper) next to every installed, verified pack."""
    from backend.app.privileged import HelperResult, HelperUnavailable, run_privileged

    try:
        res = run_privileged("engine.status", [], timeout=60)
    except HelperUnavailable as exc:  # 2.17: the page still lists the engines and says why their state is missing
        res = HelperResult(returncode=1, stdout="", stderr=str(exc))
    try:
        doc = json.loads(res.stdout or "{}") if res.ok else {}
    except ValueError:
        doc = {}
    containers = doc.get("containers") or []
    packs = []
    for p in contract.list_installed():
        if p.pack_id.startswith("."):
            continue
        mine = [c for c in containers if c.get("pack") == p.pack_id]
        cur = next((c for c in mine if c.get("role") == "current"), None)
        prev = next((c for c in mine if c.get("role") == "previous"), None)
        packs.append({**p.to_dict(), "container": cur, "previous": prev,
                      "running": bool(cur and cur.get("status") == "Running")})
    return {"incus": bool(doc.get("incus")), "helper_ok": res.ok, "message": "" if res.ok else (res.stderr or "")[-300:],
            "packs": packs, "containers": containers}


def action(pack_id: str, op: str, actor: str) -> dict[str, Any]:
    from backend.app.audit import record_audit
    from backend.app.privileged import run_privileged

    if not contract.PACK_ID_RE.match(pack_id or "") or op not in ACTIONS + ("rollback",):
        raise BundleRejected("invalid engine or action")
    if op == "rollback":
        res = run_privileged("engine.rollback", [pack_id], timeout=900)
    else:
        res = run_privileged("engine.ctl", [op, pack_id], timeout=900)
    info = parse_output(res.stdout)
    record_audit(action=f"engine.container_{op}", actor=actor, severity="WARNING" if op in ("rollback", "remove", "stop") else "INFO",
                 resource_type="engine_pack", resource_id=pack_id, details={"ok": res.ok, "rc": res.returncode})
    out: dict[str, Any] = {"ok": res.ok, "message": info.get("engine_error") or info.get("engine_rolled_back") or
                           (res.stderr or "").strip()[-300:]}
    if op == "selftest":
        try:
            out["selftest"] = json.loads(res.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            out["selftest"] = None
    if op == "remove" and res.ok:
        remove_engine_rows(pack_id)
    return out


# ------------------------------------------------------------------------- 2.10.1: troubleshooting an engine
WEB_SCHEMES = ("http", "https")


def _row_cfg(db: Any, pack_id: str) -> tuple[Any, dict[str, Any]]:
    from backend.app.db import ScannerEngine

    for row in db.query(ScannerEngine).filter(ScannerEngine.engine_type == "pack").all():
        try:
            cfg = json.loads(row.config_json or "{}")
        except ValueError:
            continue
        if cfg.get("pack_id") == pack_id:
            return row, cfg
    return None, {}


def admin_settings(pack_id: str) -> dict[str, Any]:
    """The administrator's own diagnostic commands and vendor web UI for one engine; ``None`` means "as the engine's
    recipe declares". Nothing here changes how files are checked: the scan settings stay the kiosk's."""
    from backend.app.db import get_session_factory

    db = get_session_factory()()
    try:
        _row, cfg = _row_cfg(db, pack_id)
    finally:
        db.close()
    raw = cfg.get("admin")
    adm: dict[str, Any] = raw if isinstance(raw, dict) else {}
    return {"diag": adm.get("diag"), "web": adm.get("web")}


def clean_admin_settings(diag: list[str] | None, web: dict[str, Any] | None) -> dict[str, Any]:
    if diag is not None:
        diag = [c.strip() for c in diag if isinstance(c, str) and c.strip()]
        if len(diag) > 12 or any(len(c) > 400 or "\x00" in c or "\n" in c for c in diag):
            raise BundleRejected("diagnostic commands: at most 12, one line each, at most 400 characters")
    if web is not None:
        try:
            port = int(web.get("port", 0))
        except (TypeError, ValueError):
            port = 0
        scheme, path = str(web.get("scheme", "https")), str(web.get("path", "/") or "/")
        if not 1 <= port <= 65535 or scheme not in WEB_SCHEMES or not path.startswith("/") or len(path) > 200 \
                or any(ch in path for ch in " \"'<>\\\x00\n"):
            raise BundleRejected("web interface: port 1-65535, http or https, a path that starts with /")
        web = {"enabled": bool(web.get("enabled", True)), "port": port, "scheme": scheme, "path": path}
    return {"diag": diag, "web": web}


def save_admin_settings(pack_id: str, diag: list[str] | None, web: dict[str, Any] | None, actor: str) -> dict[str, Any]:
    from backend.app.audit import record_audit
    from backend.app.db import get_session_factory

    clean = clean_admin_settings(diag, web)
    db = get_session_factory()()
    try:
        row, cfg = _row_cfg(db, pack_id)
        if row is None:
            raise BundleRejected(f"engine {pack_id} is not installed")
        cfg["admin"] = clean
        row.config_json = json.dumps(cfg)
        db.commit()
    finally:
        db.close()
    record_audit(action="engine.container_settings", actor=actor, severity="WARNING", resource_type="engine_pack",
                 resource_id=pack_id, details=clean)
    return clean


def diagnose(pack_id: str, actor: str) -> dict[str, Any]:
    """Resources, the engine's service and log inside its container, and its own status commands."""
    from backend.app.audit import record_audit
    from backend.app.privileged import run_privileged

    if not contract.PACK_ID_RE.match(pack_id or ""):
        raise BundleRejected("invalid engine")
    own = admin_settings(pack_id).get("diag")
    args = [pack_id] + ([json.dumps({"commands": own})] if own is not None else [])
    res = run_privileged("engine.diag", args, timeout=900)
    record_audit(action="engine.container_diag", actor=actor, resource_type="engine_pack", resource_id=pack_id,
                 details={"ok": res.ok})
    try:
        doc = json.loads(res.stdout.strip().splitlines()[-1]) if res.ok else None
    except (ValueError, IndexError):
        doc = None
    if not isinstance(doc, dict):
        raise BundleRejected(parse_output(res.stdout).get("engine_error") or (res.stderr or res.stdout or "no answer").strip()[-300:])
    doc["own_commands"] = own is not None
    return doc


def remove_engine_rows(pack_id: str) -> None:
    from backend.app.db import ScannerEngine, get_session_factory

    db = get_session_factory()()
    try:
        for row in db.query(ScannerEngine).filter(ScannerEngine.engine_type == "pack").all():
            try:
                if json.loads(row.config_json or "{}").get("pack_id") == pack_id:
                    db.delete(row)
            except ValueError:
                continue
        db.commit()
    finally:
        db.close()


# ---------------------------------------------------------------------------------- from the central console
RETRY_FAILED_HOURS = 24


def _failed_file() -> Path:
    return contract.packs_root() / ".console-failed.json"


def _failed() -> dict[str, Any]:
    try:
        d = json.loads(_failed_file().read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _skip_failed(pack_id: str, o: dict[str, Any]) -> bool:
    """2.10.1: a bundle that failed to install here is not downloaded again at every check-in (ESET is 1.7 GB):
    the same bundle is tried again after RETRY_FAILED_HOURS, or at once after this kiosk was upgraded."""
    from datetime import datetime, timezone

    from backend.app import __version__

    f = _failed().get(pack_id)
    if not isinstance(f, dict) or f.get("sha256") != (o.get("sha256") or "") or f.get("serial") != o.get("serial"):
        return False
    if f.get("app") != __version__:
        return False
    try:
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(str(f.get("at")))).total_seconds()
    except ValueError:
        return False
    return age < RETRY_FAILED_HOURS * 3600


def _remember(pack_id: str, o: dict[str, Any], ok: bool) -> None:
    from datetime import datetime, timezone

    from backend.app import __version__

    d = _failed()
    if ok:
        d.pop(pack_id, None)
    else:
        d[pack_id] = {"serial": o.get("serial"), "sha256": o.get("sha256") or "", "app": __version__,
                      "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    try:
        f = _failed_file()
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(json.dumps(d), encoding="utf-8")
    except OSError:
        pass


def sync_from_console(offers: list[dict[str, Any]], actor: str = "central") -> list[dict[str, Any]]:
    """Called after a check-in: installs every engine the console publishes that is newer than the one here,
    for engines this kiosk already runs in a container, or that the console installs on every device."""
    from backend.app.central import agent

    done = []
    for o in offers or []:
        pack_id = str(o.get("pack_id") or "")
        if not contract.PACK_ID_RE.match(pack_id):
            continue
        inst = contract.load_installed(pack_id)
        have = inst.manifest.serial if inst.verified and inst.manifest else None
        if have is not None and int(o.get("serial") or 0) <= have:
            continue
        if have is None and not o.get("auto_install"):
            continue
        if _skip_failed(pack_id, o):
            continue
        tmp = incoming_root() / f".dl-{secrets.token_hex(6)}{BUNDLE_SUFFIX}"
        tmp.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
        try:
            if isinstance(o.get("size"), int):
                check_space(o["size"] * 7 // 6)  # the download itself too
            code = agent.download_engine(pack_id, tmp, MAX_BUNDLE)
            if code != 200:
                done.append({"pack_id": pack_id, "ok": False, "message": f"console answered {code}"})
                continue
            if o.get("sha256") and sha256_file(tmp) != o["sha256"]:
                done.append({"pack_id": pack_id, "ok": False, "message": "download does not match the console's checksum"})
                continue
            r = install_bundle(tmp, actor)
            done.append({"pack_id": pack_id, "ok": r["ok"], "serial": r["serial"], "message": r["message"]})
            _remember(pack_id, o, bool(r["ok"]))
        except BundleRejected as exc:
            done.append({"pack_id": pack_id, "ok": False, "message": str(exc)[:300]})
            _remember(pack_id, o, False)
        finally:
            tmp.unlink(missing_ok=True)
    return done
