"""Antivirus signature update sources (2.2), chosen per engine in the admin panel.

* ``vendor``  – the engine's own servers (ClamAV freshclam / Kaspersky servers), as before;
* ``mirror``  – an internal HTTP(S) mirror (ClamAV PrivateMirror, KESL custom source);
* ``console`` – the vendor's management server the kiosk is registered with: Kaspersky Security Center (KESL) or
  ESET PROTECT (ESET, 2.9.2: Kiosk-MAV only gives ESET its own update server setting back, the policy decides);
* ``offline`` – a signed update package uploaded in the admin panel;
* ``central`` – the same signed package, pulled from the central management (fleet) server.

2.3.3: with the ``offline`` source, ClamAV also takes the official database files (main.cvd, daily.cvd,
bytecode.cvd) as they are, without an organisation key: every .cvd carries Cisco Talos' digital signature,
which the root helper checks with ``sigtool`` before anything is installed. Only .cvd is taken this way
(.cld and .cud files are not signed by Talos; they still need a signed package), and a file older than the
installed database of the same name is refused (anti-rollback, by the version in the CVD header).
A freshclam run the ClamAV CDN refused (HTTP 403/429, or its cool-down) is reported as such
(``code: "cdn_blocked"``) instead of as a generic failure, with what to do about it.

Update package ("kmavpack", built and signed offline with ``kiosk-mav-avpack``): a tar(.gz) holding
``pack.json`` (schema, engine, created_at, label, files with SHA-256 and size), ``pack.sig`` (Ed25519 over
pack.json, purpose ``kiosk-mav-avpack-v1``, a key in ``fleet.trusted_public_keys``) and ``files/...``.
It is applied only if the signature is trusted, every file matches its hash, nothing else is in it, the engine
matches and it is newer than the last applied package (anti-rollback). The engines then check the vendor's
own signatures as well (ClamAV ``sigtool``, Kaspersky's updater).

2.9.2: ESET for Linux (``eset``) has the same five sources. Its package carries the folder ESET Mirror Tool makes for
ESET Server Security for Linux (``mirror/eset_upd/LinuxServer``, ``update.ver`` at the top). ESET for Linux updates only
from an HTTP server, so the root helper (eset-wrapper) copies the verified folder to ``/var/lib/kiosk-mav-eset``, which
nginx serves on ``http://127.0.0.1:8447/eset`` (loopback only), and sets ESET's update server there; ESET checks its own
signatures on every module. Choosing the vendor or console source again gives ESET back the update server setting
it had before Kiosk-MAV changed it.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import shutil
import tarfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.app.config import get_config_manager

SOURCES = ("vendor", "mirror", "console", "offline", "central")
ENGINE_SOURCES: dict[str, tuple[str, ...]] = {
    "clamav": ("vendor", "mirror", "offline", "central"),
    "kesl": ("vendor", "mirror", "console", "offline", "central"),
    "eset": ("vendor", "mirror", "console", "offline", "central"),  # 2.9.2
}
PACK_PURPOSE = "kiosk-mav-avpack-v1"
PACK_SCHEMA = "kiosk-mav-avpack/1"
PACK_SUFFIX = ".kmavpack"
MAX_PACK_BYTES = 3 * 1024**3
MAX_PACK_FILES = 50_000
DEFAULT_INTERVAL_HOURS = 4
_URL_RE = re.compile(r"^https?://[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:\d{1,5})?(/[A-Za-z0-9._~%/+-]*)?$")
_CLAMAV_FILE = re.compile(r"^[a-z0-9_-]{1,64}\.(cvd|cld|cud)$")
_CVD_FILE = re.compile(r"^[a-z0-9_-]{1,64}\.cvd$")
MAX_CVD_BYTES = 1024**3
MAX_CVD_FILES = 10
_COOLDOWN_RE = re.compile(r"KMAV-COOLDOWN-UNTIL (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})")
_SAFE_PART = re.compile(r"^[A-Za-z0-9._@+-][A-Za-z0-9._@+ -]{0,199}$")
_lock = threading.Lock()


class PackRejected(ValueError):
    pass


class PackNotNewer(PackRejected):
    pass


# ----------------------------------------------------------------------------------------- settings
def default_settings() -> dict[str, Any]:
    return {"source": "vendor", "mirror_url": "", "interval_hours": DEFAULT_INTERVAL_HOURS}


def load_settings(raw: str | None) -> dict[str, Any]:
    out = default_settings()
    try:
        data = json.loads(raw or "{}")
    except ValueError:
        data = {}
    if isinstance(data, dict):
        out.update({k: v for k, v in data.items() if k in ("source", "mirror_url", "interval_hours", "last_pack",
                                                           "last_auto_run", "last_result", "last_cvd", "before_central")})
    return out


def supports_sources(engine_type: str) -> bool:
    return engine_type in ENGINE_SOURCES


def validate_settings(engine_type: str, data: dict[str, Any]) -> dict[str, Any]:
    source = str(data.get("source") or "vendor")
    allowed = ENGINE_SOURCES.get(engine_type, ("vendor",))
    if source not in allowed:
        raise ValueError(f"این آنتی‌ویروس منبع «{source}» را پشتیبانی نمی‌کند.")
    mirror = str(data.get("mirror_url") or "").strip()
    if source == "mirror" and not _URL_RE.match(mirror):
        raise ValueError("نشانی سرور داخلی (آینه) باید با http:// یا https:// شروع شود، مثلاً http://av-mirror.corp.local/clamav")
    try:
        interval = int(data.get("interval_hours", DEFAULT_INTERVAL_HOURS))
    except (TypeError, ValueError):
        interval = DEFAULT_INTERVAL_HOURS
    if interval < 0 or interval > 168:
        raise ValueError("فاصله به‌روزرسانی خودکار باید بین ۰ (فقط دستی) و ۱۶۸ ساعت باشد.")
    return {"source": source, "mirror_url": mirror if source == "mirror" else "", "interval_hours": interval}


# ----------------------------------------------------------------------------------------- packages
def pack_root() -> Path:
    return Path(get_config_manager().config.paths.data_dir) / "av-packs"


def _trusted_keys() -> list[bytes]:
    from backend.app.central.agent import pinned_pack_key

    # 2.5: a device connected to a central console also trusts the console's key it pinned when it connected
    return [base64.b64decode(k) for k in get_config_manager().config.fleet.trusted_public_keys if k] + pinned_pack_key()


def _safe_rel(name: str, engine_type: str) -> list[str]:
    if not name.startswith("files/"):
        raise PackRejected(f"فایل غیرمنتظره در بسته: {name[:80]}")
    parts = name[len("files/"):].split("/")
    if not parts or len(parts) > 8 or any(not _SAFE_PART.match(p) or p in (".", "..") for p in parts):
        raise PackRejected(f"نام فایل خطرناک در بسته:  {name[:80]}")
    if engine_type == "clamav" and (len(parts) != 1 or not _CLAMAV_FILE.match(parts[0])):
        raise PackRejected(f"بسته ClamAV فقط فایل‌های cvd/cld/cud دارد: {name[:80]}")
    return parts


def verify_pack(path: Path, engine_type: str, last_created_at: str | None) -> tuple[dict[str, Any], Path]:
    """Checks a package completely and stages its files; returns (pack.json, staged folder)."""
    from backend.app.signing import verify_bytes

    if engine_type not in ENGINE_SOURCES:
        raise PackRejected("برای این آنتی‌ویروس بسته به‌روزرسانی پشتیبانی نمی‌شود.")
    if path.stat().st_size > MAX_PACK_BYTES:
        raise PackRejected("بسته بزرگ‌تر از حد مجاز است.")
    trusted = _trusted_keys()
    if not trusted:
        raise PackRejected("هیچ کلید عمومی مورد اعتمادی تنظیم نشده است. کلید عمومی سازمان را روی خود کیوسک در "
                           "config.yaml (fleet.trusted_public_keys) وارد کنید.")
    try:
        tf = tarfile.open(path, "r:*")
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise PackRejected("فایل بسته به‌روزرسانی نیست یا خراب است.") from exc
    stage: Path | None = None
    with tf:
        try:
            members = tf.getmembers()
        except (tarfile.TarError, OSError, EOFError) as exc:
            raise PackRejected("فایل بسته خراب است.") from exc
        by_name = {m.name: m for m in members}
        if len(by_name) != len(members) or len(members) > MAX_PACK_FILES + 2:
            raise PackRejected("بسته نام تکراری یا تعداد بیش از حد فایل دارد.")

        def read_small(name: str, limit: int = 4 * 1024 * 1024) -> bytes:
            m = by_name.get(name)
            if m is None or not m.isreg() or m.size > limit:
                raise PackRejected(f"«{name}» در بسته نیست.")
            f = tf.extractfile(m)
            if f is None:
                raise PackRejected(f"«{name}» خوانده نشد.")
            return f.read()

        meta_bytes = read_small("pack.json")
        try:
            sig = json.loads(read_small("pack.sig", 64 * 1024))
        except ValueError as exc:
            raise PackRejected("امضای بسته خوانده نشد.") from exc
        ok, msg = verify_bytes(meta_bytes, sig, trusted, purpose=PACK_PURPOSE)
        if not ok:
            raise PackRejected(f"امضای بسته معتبر نیست ({msg}).")
        try:
            meta = json.loads(meta_bytes)
        except ValueError as exc:
            raise PackRejected("pack.json خوانده نشد.") from exc
        if meta.get("schema") != PACK_SCHEMA:
            raise PackRejected("نسخه بسته شناخته نشد.")
        if meta.get("engine") != engine_type:
            raise PackRejected(f"این بسته برای «{meta.get('engine')}» است، نه «{engine_type}».")
        created = str(meta.get("created_at") or "")
        try:
            created_dt = datetime.fromisoformat(created.replace("Z", "+00:00"))
        except ValueError as exc:
            raise PackRejected("تاریخ ساخت بسته درست نیست.") from exc
        if (created_dt - datetime.now(timezone.utc)).total_seconds() > 600:
            raise PackRejected("تاریخ ساخت بسته در آینده است (ساعت کیوسک را بررسی کنید).")
        last_dt = None
        if last_created_at:
            try:
                last_dt = datetime.fromisoformat(last_created_at.replace("Z", "+00:00"))
            except ValueError:
                last_dt = None
        if last_dt is not None and created_dt <= last_dt:
            raise PackNotNewer("این بسته از بسته‌ای که قبلاً نصب شده جدیدتر نیست.")
        files = meta.get("files")
        if not isinstance(files, list) or not files or len(files) > MAX_PACK_FILES:
            raise PackRejected("فهرست فایل‌های بسته نامعتبر است.")
        expected = {}
        for item in files:
            try:
                expected["files/" + str(item["path"])] = (str(item["sha256"]).lower(), int(item["size"]))
            except (KeyError, TypeError, ValueError) as exc:
                raise PackRejected("فهرست فایل‌های بسته نامعتبر است.") from exc
        payload = {n: m for n, m in by_name.items() if n not in ("pack.json", "pack.sig") and not m.isdir()}
        if set(payload) != set(expected):
            raise PackRejected("فایل‌های بسته با فهرست امضاشده جور نیستند.")
        root = pack_root() / engine_type
        root.mkdir(parents=True, exist_ok=True)
        pack_id = hashlib.sha256(meta_bytes).hexdigest()[:16]
        stage = root / f".tmp-{pack_id}-{secrets.token_hex(3)}"
        stage.mkdir(mode=0o750)
        try:
            for name, m in payload.items():
                if not m.isreg():
                    raise PackRejected(f"لینک یا فایل ویژه در بسته: {name[:80]}")
                parts = _safe_rel(name, engine_type)
                want_sha, want_size = expected[name]
                if m.size != want_size:
                    raise PackRejected(f"اندازه {name[:80]} با فهرست جور نیست.")
                dest = stage.joinpath(*parts)
                dest.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(m)
                if src is None:
                    raise PackRejected(f"{name[:80]} خوانده نشد.")
                h = hashlib.sha256()
                with src, dest.open("xb") as out:
                    while chunk := src.read(1024 * 1024):
                        h.update(chunk)
                        out.write(chunk)
                if h.hexdigest() != want_sha:
                    raise PackRejected(f"اثر انگشت {name[:80]} با فهرست امضاشده جور نیست (فایل تغییر کرده است).")
            if engine_type == "eset" and not (stage / "update.ver").is_file():
                raise PackRejected("این بسته به‌روزرسانی ESET نیست: فایل update.ver باید در بالای بسته باشد (پوشه "
                                   "LinuxServer خروجی ESET Mirror Tool).")
            final = root / pack_id
            if final.exists():
                shutil.rmtree(final, ignore_errors=True)
            stage.rename(final)
        except Exception:
            shutil.rmtree(stage, ignore_errors=True)
            raise
    # keep only the newest two packages per engine
    olds = sorted((d for d in root.iterdir() if d.is_dir() and not d.name.startswith(".") and d != final),
                  key=lambda d: d.stat().st_mtime)
    for d in olds[:-1]:
        shutil.rmtree(d, ignore_errors=True)
    meta["pack_id"] = pack_id
    meta["key_id"] = sig.get("key_id")
    return meta, final


def central_pack_url(engine_type: str) -> str:
    fleet = get_config_manager().config.fleet
    if fleet.avpack_url:
        return fleet.avpack_url.replace("{engine}", engine_type)
    if not fleet.policy_url:
        return ""
    return fleet.policy_url.rsplit("/", 1)[0] + f"/avpacks/{engine_type}{PACK_SUFFIX}"


def fetch_central_pack(engine_type: str, dest: Path) -> None:
    from backend.app.central import agent

    if agent.is_enrolled():  # 2.5: from the central console this device is connected to (mutual TLS)
        code = agent.download_pack(engine_type, dest, MAX_PACK_BYTES)
        if code == 404:
            raise PackRejected("کنسول مرکزی هنوز بسته‌ای برای این آنتی‌ویروس ندارد (در کنسول: به‌روزرسانی آنتی‌ویروس).")
        if code != 200:
            raise PackRejected(f"کنسول مرکزی بسته را نداد (پاسخ {code}).")
        return
    url = central_pack_url(engine_type)
    if not url:
        raise PackRejected("این دستگاه به کنسول مرکزی وصل نیست (تنظیمات › کنسول مرکزی) و نشانی سرور تنظیمات امضاشده (روش قدیمی) هم تنظیم نشده است.")
    if url.startswith("file://"):
        src = Path(url[len("file://"):])
        if src.stat().st_size > MAX_PACK_BYTES:
            raise PackRejected("بسته بزرگ‌تر از حد مجاز است.")
        shutil.copyfile(src, dest)
        return
    if not url.startswith("https://"):
        raise PackRejected("نشانی بسته مرکزی باید https:// باشد.")
    import httpx

    total = 0
    with httpx.stream("GET", url, timeout=60.0, follow_redirects=False) as r:
        if r.status_code == 404:
            raise PackRejected("سرور مرکزی هنوز بسته‌ای برای این آنتی‌ویروس منتشر نکرده است.")
        r.raise_for_status()
        with dest.open("wb") as out:
            for chunk in r.iter_bytes(1024 * 1024):
                total += len(chunk)
                if total > MAX_PACK_BYTES:
                    raise PackRejected("بسته بزرگ‌تر از حد مجاز است.")
                out.write(chunk)


# ------------------------------------------------------------------------- official ClamAV .cvd files
def read_cvd_header(path: Path) -> dict[str, Any] | None:
    """The 512-byte header of a ClamAV .cvd/.cld file: 'ClamAV-VDB:<date>:<version>:<sigs>:<flevel>:<md5>:
    <dsig>:<builder>:<stime>'. Returns version, sigs, build time (UTC) or None if it is not a ClamAV database."""
    try:
        with path.open("rb") as f:
            raw = f.read(512)
    except OSError:
        return None
    text = raw.decode("ascii", errors="replace").rstrip("\x00 ").strip()
    parts = text.split(":")
    if len(parts) < 4 or parts[0] != "ClamAV-VDB":
        return None
    try:
        version = int(parts[2])
    except ValueError:
        return None
    built: datetime | None = None
    if len(parts) >= 9:
        try:
            built = datetime.fromtimestamp(int(parts[8].strip()), tz=timezone.utc)
        except (ValueError, OverflowError, OSError):
            built = None
    if built is None:
        try:  # "05 Dec 2026 07-30 +0000"
            built = datetime.strptime(parts[1].strip(), "%d %b %Y %H-%M %z").astimezone(timezone.utc)
        except ValueError:
            built = None
    try:
        sigs = int(parts[3])
    except ValueError:
        sigs = 0
    return {"version": version, "sigs": sigs, "built": built}


def clamav_active_dir(db_dir: Path) -> Path:
    """2.6: the folder clamd reads. With A/B slots that is ``<db_dir>/current`` (a symlink to slot-a or slot-b);
    an installation that has not been switched yet still has its files directly in ``db_dir``."""
    cur = db_dir / "current"
    return cur if cur.is_symlink() and cur.is_dir() else db_dir


def _slot_info(d: Path) -> dict[str, Any]:
    out: dict[str, Any] = {"files": []}
    for base in ("main", "daily", "bytecode"):
        best = None
        for ext in ("cld", "cvd"):
            h = read_cvd_header(d / f"{base}.{ext}")
            if h and (best is None or h["version"] > best["version"]):
                best = h
        if best:
            out["files"].append({"name": base, "version": best["version"],
                                 "built": best["built"].isoformat() if best["built"] else None})
            if base == "daily":
                out["daily_version"] = best["version"]
                out["daily_built"] = best["built"].isoformat() if best["built"] else None
    return out


def clamav_slots_view(row: Any) -> dict[str, Any]:
    """2.6: which database slot is active and what the other one (the previous database) holds."""
    try:
        cfg = json.loads(row.config_json or "{}")
    except (ValueError, AttributeError, TypeError):
        cfg = {}
    db_dir = Path((cfg or {}).get("db_dir") or "/var/lib/clamav")
    cur = db_dir / "current"
    if not cur.is_symlink():
        return {"enabled": False}
    try:
        active = "slot-b" if Path(cur.readlink()).name == "slot-b" else "slot-a"
    except OSError:
        return {"enabled": False}
    other = "slot-a" if active == "slot-b" else "slot-b"
    a, o = _slot_info(db_dir / active), _slot_info(db_dir / other)
    return {"enabled": True, "active": active, "previous": other, "active_db": a, "previous_db": o,
            "can_rollback": bool(o["files"])}


def rollback_clamav_db(row: Any, actor: str) -> dict[str, Any]:
    """2.6: back to the previous ClamAV database (the other slot), with the same live test as an update."""
    from backend.app.audit import record_audit

    if row.engine_type != "clamav":
        raise PackRejected("برگشت به بانک ویروس قبلی فقط برای ClamAV است.")
    before = clamav_slots_view(row)
    if not before.get("can_rollback"):
        raise PackRejected("بانک ویروس قبلی برای برگشت وجود ندارد (هنوز به‌روزرسانی‌ای با روش جدید انجام نشده است).")
    ok, out = run_helper("clamav", ["clamav", "--rollback"])
    known = classify_output("clamav", ok, out)
    record_audit(action="scanner.db_rollback" if ok else "scanner.db_rollback_failed", actor=actor,
                 severity="WARNING", resource_type="scanner_engine", resource_id=str(row.id),
                 details={"engine": row.name, "from": before.get("active"), "to": before.get("previous"),
                          "output": out[-300:] if not ok else ""})
    return {"ok": ok, "output": out, "code": known.get("code", "") if known else "",
            "message": (known or {}).get("message") or ("بانک ویروس قبلی فعال شد و امتحانش موفق بود." if ok else out[-300:]),
            "slots": clamav_slots_view(row)}


def installed_cvd_version(db_dir: Path, base: str) -> int | None:
    db_dir = clamav_active_dir(db_dir)
    best = None
    for ext in ("cvd", "cld"):
        h = read_cvd_header(db_dir / f"{base}.{ext}")
        if h and (best is None or h["version"] > best):
            best = h["version"]
    return best


def stage_cvd_files(files: list[tuple[str, Path]], db_dir: Path) -> tuple[Path, list[dict[str, Any]]]:
    """Checks uploaded official .cvd files (name, header, size, not older than installed) and stages them in
    a fresh folder under the package root, for the root helper (which checks Talos' signature with sigtool)."""
    if not files:
        raise PackRejected("هیچ فایلی انتخاب نشده است. فایل‌های main.cvd، daily.cvd و bytecode.cvd را انتخاب کنید.")
    if len(files) > MAX_CVD_FILES:
        raise PackRejected(f"حداکثر {MAX_CVD_FILES} فایل در هر بار.")
    seen: set[str] = set()
    report: list[dict[str, Any]] = []
    for name, path in files:
        base_name = Path(name or "").name.lower()
        if base_name.endswith((".cld", ".cud")):
            raise PackRejected(f"«{base_name}» امضای دیجیتال ClamAV را ندارد و مستقیم قبول نمی‌شود. فایل .cvd "
                               "را از آینه (cvdupdate) بگیرید، یا با kiosk-mav-avpack بسته امضاشده بسازید.")
        if not _CVD_FILE.match(base_name):
            raise PackRejected(f"«{base_name[:80]}» فایل بانک ویروس ClamAV نیست (فقط main.cvd، daily.cvd، bytecode.cvd و …).")
        if base_name in seen:
            raise PackRejected(f"«{base_name}» دو بار انتخاب شده است.")
        seen.add(base_name)
        if path.stat().st_size > MAX_CVD_BYTES:
            raise PackRejected(f"«{base_name}» بزرگ‌تر از حد مجاز است.")
        head = read_cvd_header(path)
        if head is None:
            raise PackRejected(f"«{base_name}» فایل بانک ویروس ClamAV نیست یا خراب است.")
        if head["built"] and (head["built"] - datetime.now(timezone.utc)).total_seconds() > 86400:
            raise PackRejected(f"تاریخ ساخت «{base_name}» در آینده است (ساعت کیوسک را بررسی کنید).")
        current = installed_cvd_version(db_dir, base_name[:-4])
        if current is not None and head["version"] < current:
            raise PackRejected(f"«{base_name}» (نسخه {head['version']}) از بانک ویروس نصب‌شده (نسخه {current}) قدیمی‌تر است.")
        report.append({"file": base_name, "version": head["version"], "sigs": head["sigs"],
                       "built": head["built"].isoformat() if head["built"] else None, "installed": current})
    root = pack_root() / "clamav"
    root.mkdir(parents=True, exist_ok=True)
    stage = root / f"cvd-{secrets.token_hex(6)}"
    stage.mkdir(mode=0o750)
    try:
        for name, path in files:
            shutil.copyfile(path, stage / Path(name).name.lower())
    except Exception:
        shutil.rmtree(stage, ignore_errors=True)
        raise
    return stage, report


def apply_cvd_files(row: Any, files: list[tuple[str, Path]], actor: str) -> dict[str, Any]:
    """Installs official ClamAV .cvd files (offline source, no organisation key needed)."""
    from backend.app.audit import record_audit

    if row.engine_type != "clamav":
        raise PackRejected("فایل‌های .cvd فقط برای ClamAV است.")
    try:
        cfg = json.loads(row.config_json or "{}")
    except (ValueError, AttributeError, TypeError):
        cfg = {}
    db_dir = Path((cfg or {}).get("db_dir") or "/var/lib/clamav")
    try:
        stage, report = stage_cvd_files(files, db_dir)
    except PackRejected as exc:
        record_audit(action="scanner.update_cvd_rejected", actor=actor, severity="WARNING",
                     resource_type="scanner_engine", resource_id=str(row.id),
                     details={"engine": row.name, "reason": str(exc)})
        raise
    try:
        ok, out = run_helper("clamav", ["clamav", "--from-dir", str(stage)])
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    settings = load_settings(row.update_json)
    if ok:
        settings["last_cvd"] = {"files": report, "applied_at": datetime.now(timezone.utc).isoformat()}
        row.update_json = json.dumps(settings)
    record_audit(action="scanner.update_cvd_applied" if ok else "scanner.update_cvd_failed", actor=actor,
                 severity="INFO" if ok else "WARNING", resource_type="scanner_engine", resource_id=str(row.id),
                 details={"engine": row.name, "files": report, "output": out[-300:] if not ok else ""})
    return {"ok": ok, "output": out, "files": report}


# --------------------------------------------------------------------------------- result reading
def classify_output(engine_type: str, ok: bool, out: str) -> dict[str, Any]:
    """Recognises the failures an admin can act on. Returns {"code": ..., "until": ..., "message": ...} or {}."""
    if engine_type == "eset":
        return _classify_eset(out or "")
    if engine_type != "clamav" or ok and "KMAV-CDN-BLOCKED" not in out:
        return {}
    text = out or ""
    # 2.8.1: freshclam could not read the configuration the helper gave it (before 2.8.1 the file was in /run,
    # where Ubuntu's AppArmor profile for freshclam does not let it read); nothing was downloaded
    fc = re.search(r"KMAV-FC-CONFIG (.*)", text)
    if fc:
        return {"code": "config_error", "until": "",
                "message": "به‌روزرسانی شروع نشد، چون برنامه دانلود بانک ویروس (freshclam) نتوانست فایل تنظیماتی را که "
                           "Kiosk-MAV برایش ساخته بود بخواند؛ چیزی دانلود نشد و بانک ویروس فعلی سر جایش است. "
                           f"علت: {fc.group(1).strip()[:300]}"}
    # 2.6: the new database failed its test (damaged file, clamd did not load it, EICAR not caught) and clamd
    # was switched straight back to the previous one
    rb = re.search(r"KMAV-ROLLED-BACK (.*)", text)
    if rb:
        return {"code": "rolled_back", "until": "",
                "message": "بانک ویروس جدید در امتحان رد شد و ClamAV خودکار به بانک ویروس قبلی برگشت؛ بررسی فایل‌ها با بانک ویروس قبلی "
                           f"ادامه دارد. علت: {rb.group(1).strip()[:200]}"}
    blocked = "KMAV-CDN-BLOCKED" in text or re.search(
        r"error code (429|403)|on cool-down until|forbidden from downloading|rate limited or blocked", text, re.I)
    if not blocked:
        return {}
    m = _COOLDOWN_RE.search(text) or re.search(r"cool-down until after: (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})", text)
    until = m.group(1) if m else ""
    if "KMAV-CDN-BLOCKED mirror" in text:
        return {"code": "mirror_refused", "until": until,
                "message": "سرور داخلی (آینه) درخواست را رد کرد (HTTP 403 یا 429). نشانی آینه و اجازه دسترسی این کیوسک به آن را "
                           "بررسی کنید."}
    return {"code": "cdn_blocked", "until": until,
            "message": "سرورهای ClamAV (CDN) بانک ویروس را به این کیوسک نمی‌دهند (HTTP 403 یا 429). این سرورها دسترسی "
                       "برخی کشورها، از جمله ایران، را بسته‌اند و تلاش دوباره فایده‌ای ندارد. منبع به‌روزرسانی را روی "
                       "«سرور به‌روزرسانی داخلی سازمان (آینه)» یا «بسته آفلاین» (فایل‌های رسمی .cvd) بگذارید."
                       + (f" freshclam تا {until} (به وقت کیوسک) دوباره تلاش نمی‌کند." if until else "")}


def _classify_eset(text: str) -> dict[str, Any]:
    """2.9.2: the lines eset-wrapper prints when it could not change or use the update source."""
    if "KMAV-ESET-LOCAL-MIRROR-DOWN" in text:
        return {"code": "local_mirror_down", "until": "",
                "message": "فایل‌های بسته روی کیوسک آماده شد ولی نشانی داخلی که ESET از آن به‌روز می‌شود (nginx روی "
                           "127.0.0.1:8447) جواب نداد؛ ESET دست نخورد. روی کیوسک sudo kiosk-mav-ctl harden را اجرا کنید یا "
                           "Kiosk-MAV را دوباره ارتقا دهید."}
    if "KMAV-ESET-PACK-FAILED" in text:
        return {"code": "pack_refused", "until": "",
                "message": "ESET فایل‌های این بسته را نپذیرفت (معمولاً بسته برای محصول یا نسخه دیگری از ESET ساخته شده، یا "
                           "لایسنس ESET روی کیوسک فعال نیست). ESET با ماژول‌های قبلی‌اش کار می‌کند. خروجی ESET را در جزئیات ببینید."}
    m = re.search(r"KMAV-ESET-SOURCE-FAILED (.*)", text)
    if m:
        return {"code": "source_failed", "until": "",
                "message": "نشانی سرور به‌روزرسانی ESET عوض نشد و ESET به‌روز نشد. اگر کیوسک زیر مدیریت ESET PROTECT است، "
                           "منبع «کنسول مدیریت» را انتخاب کنید یا سرور به‌روزرسانی را در سیاست ESET PROTECT تنظیم کنید. "
                           f"علت: {m.group(1).strip()[:300]}"}
    return {}


# ------------------------------------------------------------------------------------------ running
def helper_args(engine_type: str, settings: dict[str, Any], staged: Path | None = None) -> list[str]:
    source = settings.get("source", "vendor")
    if staged is not None:
        return [engine_type, "--from-dir", str(staged)]
    if source == "mirror":
        return [engine_type, "--mirror", settings["mirror_url"]]
    if source == "console":
        return [engine_type, "--console"]
    return [engine_type]


def run_helper(engine_type: str, args: list[str]) -> tuple[bool, str]:
    from backend.app.privileged import run_privileged

    try:
        res = run_privileged("av.update", args, timeout=1200)
    except Exception as exc:
        return False, f"{exc}"
    out = f"{res.stdout}\n{res.stderr}".strip()
    return res.ok, out


def apply_pack_file(row: Any, pack_file: Path, actor: str) -> dict[str, Any]:
    """Verifies and applies an uploaded or downloaded package to one engine."""
    from backend.app.audit import record_audit

    settings = load_settings(row.update_json)
    last = (settings.get("last_pack") or {}).get("created_at")
    try:
        meta, staged = verify_pack(pack_file, row.engine_type, last)
    except PackRejected as exc:
        record_audit(action="scanner.update_pack_rejected", actor=actor, severity="WARNING",
                     resource_type="scanner_engine", resource_id=str(row.id),
                     details={"engine": row.name, "reason": str(exc)})
        raise
    ok, out = run_helper(row.engine_type, helper_args(row.engine_type, settings, staged))
    if ok:
        settings["last_pack"] = {"created_at": meta.get("created_at"), "label": meta.get("label", ""),
                                 "pack_id": meta["pack_id"], "key_id": meta.get("key_id"),
                                 "applied_at": datetime.now(timezone.utc).isoformat()}
        row.update_json = json.dumps(settings)
    record_audit(action="scanner.update_pack_applied" if ok else "scanner.update_pack_failed", actor=actor,
                 severity="INFO" if ok else "WARNING", resource_type="scanner_engine", resource_id=str(row.id),
                 details={"engine": row.name, "label": meta.get("label", ""), "created_at": meta.get("created_at"),
                          "pack_id": meta["pack_id"], "key_id": meta.get("key_id"), "files": len(meta.get("files") or []),
                          "output": out[-300:] if not ok else ""})
    return {"ok": ok, "output": out, "pack": settings.get("last_pack") if ok else meta}


def run_source_update(row: Any, actor: str = "system") -> tuple[bool, str]:
    """The update the engine's chosen source means. Offline needs an uploaded package."""
    settings = load_settings(row.update_json)
    source = settings.get("source", "vendor")
    if source == "offline":
        return False, "منبع این آنتی‌ویروس «بسته آفلاین» است؛ بسته امضاشده را با «بارگذاری و نصب بسته» بدهید."
    if source == "central":
        tmp = pack_root() / f".download-{row.engine_type}-{secrets.token_hex(4)}{PACK_SUFFIX}"
        tmp.parent.mkdir(parents=True, exist_ok=True)
        try:
            fetch_central_pack(row.engine_type, tmp)
            res = apply_pack_file(row, tmp, actor)
            return bool(res["ok"]), res["output"] or "بسته مرکزی نصب شد."
        except PackNotNewer:
            return True, "بانک ویروس همان آخرین بسته سرور مرکزی است."
        except PackRejected as exc:
            return False, str(exc)
        except Exception as exc:
            return False, f"بسته از سرور مرکزی گرفته نشد:  {exc.__class__.__name__}"
        finally:
            tmp.unlink(missing_ok=True)
    return run_helper(row.engine_type, helper_args(row.engine_type, settings))


class AvUpdateScheduler:
    """Runs mirror and central updates on their interval (vendor and console sources update themselves)."""

    def __init__(self, interval_seconds: float = 600.0) -> None:
        self.interval = interval_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="av-updates", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            try:
                self.run_once()
            except Exception:
                pass

    def run_once(self, now: float | None = None) -> list[int]:
        from backend.app.db import ScannerEngine, get_session_factory
        from backend.app.scanners.registry import run_engine_db_update

        now = now or time.time()
        due: list[int] = []
        db = get_session_factory()()
        try:
            for row in db.query(ScannerEngine).filter(ScannerEngine.enabled.is_(True)).all():
                s = load_settings(row.update_json)
                hours = int(s.get("interval_hours") or 0)
                if s.get("source") in ("mirror", "central") and hours > 0 and now - float(s.get("last_auto_run") or 0) >= hours * 3600:
                    s["last_auto_run"] = now
                    row.update_json = json.dumps(s)
                    due.append(row.id)
            db.commit()
        finally:
            db.close()
        for engine_id in due:
            with _lock:
                run_engine_db_update(engine_id, actor="scheduler")
        return due


av_update_scheduler = AvUpdateScheduler()
