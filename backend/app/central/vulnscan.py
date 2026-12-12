"""2.5.3: hardening and vulnerability assessment of the devices on a central console.

* Devices report their hardening baseline in every check-in (hardening.py) and their software inventory when it
  changes (inventory.py). Hardening alerts are raised from the check-in (central/monitor.py).
* The console keeps uploaded OSV vulnerability files (central/vulndb.py) and checks every device's inventory
  against them: when the inventory changes, when a database file is added, and every ``vuln_check_hours``.
* Each finding says how it is fixed: an operating system update (``os_update``), a newer Kiosk-MAV release
  (``kiosk_mav_release``: the vulnerable library ships inside Kiosk-MAV, so only a new Kiosk-MAV package fixes
  it; ``kiosk_mav_upgrade``: Kiosk-MAV itself has an advisory with a fixed version), or nothing yet
  (``no_fix_yet``). The fleet view sums the Kiosk-MAV ones up as "a new Kiosk-MAV release is needed".
"""

from __future__ import annotations

import hashlib
import json
import logging
import shutil
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from backend.app.central import vulndb
from backend.app.config import get_config_manager
from backend.app.db import CentralDevice, CentralInventory, CentralVulnFeed
from backend.app.inventory import expand

log = logging.getLogger("kiosk_mav.central")

USE_RANK = {"running_kernel": 5, "media": 4, "network": 3, "": 2, "old_kernel": 1}
SEV_RANK = {s: i for i, s in enumerate(vulndb.LEVELS)}
MAX_FEED_BYTES = 2 * 1024 * 1024 * 1024
_lock = threading.RLock()
_index_cache: dict[str, Any] = {}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def feed_dir() -> Path:
    d = Path(get_config_manager().config.paths.data_dir) / "vulnfeed"
    d.mkdir(parents=True, exist_ok=True)
    return d


# ------------------------------------------------------------------------------------------------ feeds
class FeedError(ValueError):
    pass


def import_feed(db: Session, tmp_path: Path, name: str, by: str, source: str = "upload", url: str = "") -> CentralVulnFeed:
    """Checks a downloaded/uploaded OSV file and keeps it. A newer file for the same ecosystems replaces the old."""
    try:
        info = vulndb.describe_feed(tmp_path)
    except Exception as exc:
        raise FeedError("این فایل بانک آسیب‌پذیری OSV نیست (zip یا JSON). / This is not an OSV vulnerability file "
                        f"(zip or JSON): {exc.__class__.__name__}") from exc
    if not info["records"]:
        raise FeedError("در این فایل هیچ آسیب‌پذیری‌ای برای Ubuntu، Debian، PyPI، npm یا Kiosk-MAV نیست. / The file has no "
                        "advisories for Ubuntu, Debian, PyPI, npm or Kiosk-MAV.")
    sha = vulndb.file_sha256(tmp_path)
    suffix = ".zip" if open(tmp_path, "rb").read(2) == b"PK" else ".json"
    dest = feed_dir() / f"{sha}{suffix}"
    shutil.move(str(tmp_path), dest)
    os_chmod(dest)
    fams = sorted(info["families"])
    for old in db.query(CentralVulnFeed).all():
        if sorted(json.loads(old.families_json or "{}")) == fams:  # same ecosystems: the new file replaces it
            if old.path != str(dest):
                Path(old.path).unlink(missing_ok=True)
            db.delete(old)
    row = CentralVulnFeed(name=name[:255], path=str(dest), sha256=sha, size=dest.stat().st_size,
                          records=info["records"], families_json=json.dumps(info["families"]),
                          newest_modified=info["newest"][:40], source=source, url=url[:1024], imported_at=_now(),
                          imported_by=by[:128])
    db.add(row)
    db.flush()
    _index_cache.clear()
    return row


def os_chmod(p: Path) -> None:
    try:
        p.chmod(0o640)
    except OSError:
        pass


def delete_feed(db: Session, feed_id: int) -> None:
    row = db.get(CentralVulnFeed, feed_id)
    if row is None:
        raise FeedError("not found")
    Path(row.path).unlink(missing_ok=True)
    db.delete(row)
    _index_cache.clear()


def feeds(db: Session) -> list[CentralVulnFeed]:
    return db.query(CentralVulnFeed).order_by(CentralVulnFeed.imported_at.desc()).all()


def feed_age_days(db: Session) -> float | None:
    """Age of the oldest feed's newest advisory change (or of the import when the file has no dates)."""
    rows = feeds(db)
    if not rows:
        return None
    ages = []
    for r in rows:
        ref = None
        if r.newest_modified:
            try:
                ref = datetime.fromisoformat(r.newest_modified.replace("Z", "+00:00"))
            except ValueError:
                ref = None
        ref = _aware(ref) or _aware(r.imported_at)
        ages.append((_now() - ref).total_seconds() / 86400)  # type: ignore[operator]
    return round(max(ages), 1)


# ------------------------------------------------------------------------------------------------ online (2.8.4)
# Downloads run in a background thread (one at a time) so a 1 GB file never holds a request or the monitor's minute
# timer. The page polls ``job_view()`` for the stage, bytes and speed. What each address last published and what was
# last downloaded from it is kept in ``vulnfeed/online.json`` (ETag / Last-Modified / size of the remote file), so
# "check for updates" is a cheap HEAD request and an unchanged file is never downloaded twice.
DISK_MARGIN_BYTES = 512 * 1024 * 1024  # left free after a download, for the index and the database
STAGES = ("queued", "checking_space", "connecting", "downloading", "reading", "indexing", "done", "failed", "cancelled")
_job_lock = threading.Lock()
_job: dict[str, Any] = {"state": "idle"}


def feed_label(url: str) -> str:
    parts = url.rstrip("/").rsplit("/", 2)
    return parts[-2] if len(parts) >= 2 else url


def _online_path() -> Path:
    return feed_dir() / "online.json"


def load_online() -> dict[str, Any]:
    try:
        doc = json.loads(_online_path().read_text())
        return doc if isinstance(doc, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_online(doc: dict[str, Any]) -> None:
    tmp = _online_path().with_suffix(".tmp")
    tmp.write_text(json.dumps(doc, ensure_ascii=False, indent=1))
    tmp.replace(_online_path())


def _update_url_state(url: str, **values: Any) -> None:
    with _job_lock:
        doc = load_online()
        doc.setdefault("urls", {}).setdefault(url, {}).update(values)
        _save_online(doc)


def _remote_meta(headers: Any) -> dict[str, Any]:
    size = headers.get("content-length")
    return {"etag": (headers.get("etag") or "").strip('"'), "last_modified": headers.get("last-modified") or "",
            "size": int(size) if size and str(size).isdigit() else None}


def _same_file(remote: dict[str, Any], have: dict[str, Any]) -> bool:
    """True when the remote file is the one downloaded last time (by ETag, else Last-Modified + size)."""
    if not have.get("downloaded_at"):
        return False
    if remote.get("etag") and have.get("etag"):
        return remote["etag"] == have["etag"]
    if remote.get("last_modified") and have.get("last_modified"):
        return remote["last_modified"] == have["last_modified"] and remote.get("size") == have.get("size")
    return False


UPDATE_MIN_NEWER_HOURS = 12  # OSV rebuilds its files many times a day: only a file this much newer counts as an update


def _http_date(s: str) -> datetime | None:
    from email.utils import parsedate_to_datetime

    try:
        return _aware(parsedate_to_datetime(s)) if s else None
    except (TypeError, ValueError):
        return None


def _local_feed(db: Session, url: str) -> CentralVulnFeed | None:
    """The loaded file for this address: downloaded from it, or uploaded for the same ecosystem (Ubuntu/all.zip...)."""
    rows = feeds(db)
    for r in rows:
        if r.url == url:
            return r
    fam = feed_label(url).lower()
    for r in rows:
        if fam in json.loads(r.families_json or "{}"):
            return r
    return None


def is_update(db: Session, url: str, remote: dict[str, Any], have: dict[str, Any]) -> bool:
    """True when the address publishes a file worth downloading: nothing is loaded for it, or the remote file is
    not the one downloaded last time and is at least UPDATE_MIN_NEWER_HOURS newer than what is loaded."""
    local = _local_feed(db, url)
    if local is None:
        return True
    if _same_file(remote, have):
        return False
    rlm = _http_date(remote.get("last_modified") or "")
    if rlm is None:
        return True
    refs = [_http_date(have.get("last_modified") or "") if have.get("downloaded_at") else None]
    try:
        refs.append(_aware(datetime.fromisoformat(local.newest_modified.replace("Z", "+00:00"))) if local.newest_modified else None)
    except ValueError:
        pass
    refs.append(_aware(local.imported_at) if local.source == "upload" else None)
    ref = max([r for r in refs if r is not None], default=None)
    return ref is None or rlm - ref > timedelta(hours=UPDATE_MIN_NEWER_HOURS)


def disk_free() -> dict[str, int]:
    u = shutil.disk_usage(feed_dir())
    return {"free": int(u.free), "total": int(u.total)}


def _check_space(size: int | None) -> None:
    need = (size or 0) + DISK_MARGIN_BYTES
    free = disk_free()["free"]
    if free < need:
        mb = lambda n: f"{n / 1024 / 1024:,.0f} MB"  # noqa: E731
        raise FeedError(f"فضای دیسک کنسول کافی نیست: {mb(need)} لازم است و {mb(free)} آزاد است. / Not enough disk space on "
                        f"the console: {mb(need)} needed, {mb(free)} free.")


def _friendly(exc: Exception) -> str:
    import httpx

    if isinstance(exc, FeedError):
        return str(exc)
    if isinstance(exc, httpx.HTTPStatusError):
        return f"سرور پاسخ {exc.response.status_code} داد. / The server answered HTTP {exc.response.status_code}."
    if isinstance(exc, (httpx.ConnectError, httpx.ConnectTimeout)):
        return ("کنسول به این نشانی دسترسی ندارد (اینترنت، DNS یا فایروال). / The console cannot reach this address "
                f"(internet, DNS or firewall): {exc.__class__.__name__}")
    if isinstance(exc, httpx.TimeoutException):
        return f"ارتباط بیش از حد کند بود و قطع شد. / The connection timed out: {exc.__class__.__name__}"
    if isinstance(exc, OSError):
        return f"خطای دیسک روی کنسول. / Disk error on the console: {exc.__class__.__name__}: {str(exc)[:160]}"
    return f"{exc.__class__.__name__}: {str(exc)[:200]}"


def check_online(db: Session, by: str = "central") -> dict[str, Any]:
    """Asks every configured address (HEAD) whether it publishes a file newer than the one loaded. Cheap: no download.
    In "notify" mode a console alert says that an update is ready to download."""
    import httpx

    from backend.app.central import monitor

    cfg = get_config_manager().config.central
    now = _now().isoformat()
    have = load_online().get("urls", {})
    available = []
    for url in cfg.vuln_feed_urls:
        try:
            r = httpx.head(url, timeout=httpx.Timeout(20.0), follow_redirects=True)
            r.raise_for_status()
            remote = _remote_meta(r.headers)
            newer = is_update(db, url, remote, have.get(url, {}))
            _update_url_state(url, checked_at=now, check_error="", remote=remote, available=newer)
            if newer:
                available.append(feed_label(url))
        except Exception as exc:
            _update_url_state(url, checked_at=now, check_error=_friendly(exc))
    with _job_lock:
        doc = load_online()
        doc["last_check_at"] = now
        _save_online(doc)
    if available and cfg.vuln_update_mode == "notify":
        monitor.open_alert(db, None, "vuln_feed_update", {"feeds": available})
    else:
        monitor.resolve_console(db, {"vuln_feed_update"})
    monitor.commit(db)
    return online_view()


def job_view() -> dict[str, Any]:
    with _job_lock:
        j = {k: v for k, v in _job.items() if not k.startswith("_")}
    return j


def job_running() -> bool:
    with _job_lock:
        return _job.get("state") == "running"


def _set_job(**values: Any) -> None:
    with _job_lock:
        _job.update(values)


def cancel_download() -> bool:
    with _job_lock:
        if _job.get("state") != "running":
            return False
        _job["_cancel"] = True
        return True


def start_download(by: str, urls: list[str] | None = None, *, force: bool = False, reason: str = "manual") -> dict[str, Any]:
    """Starts the background download of ``urls`` (default: every configured address). Raises FeedError if one runs."""
    cfg = get_config_manager().config.central
    todo = [u for u in (urls or cfg.vuln_feed_urls) if u in cfg.vuln_feed_urls]
    if not todo:
        raise FeedError("هیچ نشانی‌ای برای دریافت تنظیم نشده است. / No download address is configured.")
    with _job_lock:
        if _job.get("state") == "running":
            raise FeedError("یک دریافت در حال انجام است؛ صبر کنید تا تمام شود. / A download is already running.")
        _job.clear()
        _job.update(state="running", stage="queued", reason=reason, by=by, started_at=_now().isoformat(), finished_at="",
                    total_files=len(todo), index=0, url="", name="", bytes=0, size=None, speed=0, error="",
                    results=[], _cancel=False)
    t = threading.Thread(target=_run_download, args=(by, todo, force), name="vuln-feed-download", daemon=True)
    t.start()
    return job_view()


def _download_one(db: Session, url: str, by: str, force: bool) -> dict[str, Any]:
    import time

    import httpx

    have = load_online().get("urls", {}).get(url, {})
    tmp = feed_dir() / f".download-{hashlib.sha256(url.encode()).hexdigest()[:12]}"
    _set_job(url=url, name=feed_label(url), stage="connecting", bytes=0, size=None, speed=0)
    try:
        with httpx.stream("GET", url, timeout=httpx.Timeout(30.0, read=120.0), follow_redirects=True) as r:
            r.raise_for_status()
            remote = _remote_meta(r.headers)
            if not force and not is_update(db, url, remote, have):
                _update_url_state(url, checked_at=_now().isoformat(), remote=remote, available=False, check_error="")
                return {"url": url, "name": feed_label(url), "ok": True, "unchanged": True}
            if remote["size"] and remote["size"] > MAX_FEED_BYTES:
                raise FeedError("فایل بزرگ‌تر از ۲ گیگابایت است. / The file is larger than 2 GB.")
            _set_job(stage="checking_space", size=remote["size"])
            _check_space(remote["size"])
            _set_job(stage="downloading")
            got, t0, last_t, last_b = 0, time.monotonic(), time.monotonic(), 0
            with open(tmp, "wb") as fh:
                for chunk in r.iter_bytes(1024 * 1024):
                    if _job.get("_cancel"):
                        raise _Cancelled()
                    got += len(chunk)
                    if got > MAX_FEED_BYTES:
                        raise FeedError("فایل بزرگ‌تر از ۲ گیگابایت است. / The file is larger than 2 GB.")
                    fh.write(chunk)
                    now_t = time.monotonic()
                    if now_t - last_t >= 1.0:
                        _set_job(bytes=got, speed=int((got - last_b) / (now_t - last_t)))
                        last_t, last_b = now_t, got
            _set_job(bytes=got, speed=int(got / max(time.monotonic() - t0, 0.001)))
        _set_job(stage="reading")
        row = import_feed(db, tmp, feed_label(url) + " (online)", by, source="online", url=url)
        db.commit()
        _update_url_state(url, downloaded_at=_now().isoformat(), etag=remote["etag"], last_modified=remote["last_modified"],
                          size=got, records=row.records, newest=row.newest_modified, remote=remote, available=False,
                          check_error="", last_error="")
        return {"url": url, "name": feed_label(url), "ok": True, "records": row.records, "bytes": got}
    except _Cancelled:
        db.rollback()
        raise
    except Exception as exc:
        db.rollback()
        msg = _friendly(exc)
        _update_url_state(url, last_error=msg, last_error_at=_now().isoformat())
        log.warning("vulnerability database download failed for %s: %s", url, msg)
        return {"url": url, "name": feed_label(url), "ok": False, "error": msg}
    finally:
        tmp.unlink(missing_ok=True)


class _Cancelled(Exception):
    pass


def _run_download(by: str, urls: list[str], force: bool) -> None:
    from backend.app.audit import record_audit
    from backend.app.central import monitor
    from backend.app.db import get_session_factory

    db = get_session_factory()()
    results: list[dict[str, Any]] = []
    try:
        for i, url in enumerate(urls):
            _set_job(index=i + 1)
            results.append(_download_one(db, url, by, force))
            _set_job(results=list(results))
        if any(r["ok"] and not r.get("unchanged") for r in results):
            _set_job(stage="indexing", url="", name="")
            evaluate_all(db)
        failed = [r for r in results if not r["ok"]]
        _set_job(state="done" if not failed else "failed", stage="done" if not failed else "failed",
                 error=failed[0]["error"] if failed else "", finished_at=_now().isoformat())
        if not failed:
            monitor.resolve_console(db, {"vuln_feed_update"})
            monitor.commit(db)
    except _Cancelled:
        _set_job(state="cancelled", stage="cancelled", finished_at=_now().isoformat(), results=results)
    except Exception as exc:  # never leave the job "running"
        log.exception("vulnerability database download failed")
        _set_job(state="failed", stage="failed", error=_friendly(exc), finished_at=_now().isoformat())
        db.rollback()
    finally:
        db.close()
        _set_job(_cancel=False)
    j = job_view()
    try:
        record_audit(action="central.vuln_feed_refreshed", actor=by, severity="INFO" if j["state"] == "done" else "WARNING",
                     resource_type="central_vuln_feed",
                     details={"state": j["state"], "reason": j.get("reason"),
                              "ok": [r["name"] for r in results if r["ok"] and not r.get("unchanged")],
                              "unchanged": [r["name"] for r in results if r.get("unchanged")],
                              "failed": [r["name"] for r in results if not r["ok"]]})
    except Exception:
        log.exception("could not record the download")


def online_view() -> dict[str, Any]:
    cfg = get_config_manager().config.central
    doc = load_online()
    st = doc.get("urls", {})
    return {
        "mode": cfg.vuln_update_mode, "last_check_at": doc.get("last_check_at", ""),
        "next_check_at": max(_next_check(doc), _now()).isoformat() if cfg.vuln_update_mode != "off" else "",
        "urls": [{"url": u, "name": feed_label(u), **{k: v for k, v in st.get(u, {}).items()}} for u in cfg.vuln_feed_urls],
        "job": job_view(), "disk": disk_free(),
    }


def _next_check(doc: dict[str, Any]) -> datetime:
    cfg = get_config_manager().config.central
    try:
        last = _aware(datetime.fromisoformat(doc["last_check_at"]))
    except (KeyError, ValueError, TypeError):
        last = None
    return (last + timedelta(hours=cfg.vuln_check_hours)) if last else datetime.min.replace(tzinfo=timezone.utc)


def fetch_online(db: Session, by: str = "central") -> list[dict[str, Any]]:
    """Kept for callers before 2.8.4: downloads every configured address now, in this thread."""
    cfg = get_config_manager().config.central
    return [_download_one(db, u, by, True) for u in cfg.vuln_feed_urls]


# ------------------------------------------------------------------------------------------------ index
def _feeds_key(db: Session) -> str:
    cfg = get_config_manager().config.central
    parts = sorted(r.sha256 for r in feeds(db)) + [f"pro={cfg.vuln_include_ubuntu_pro}"]
    return hashlib.sha256("|".join(parts).encode()).hexdigest()


def _all_inventories(db: Session) -> list[dict[str, Any]]:
    return [json.loads(r.inventory_json or "{}") for r in db.query(CentralInventory).all()]


def get_index(db: Session) -> tuple[dict[str, Any], str]:
    """The index for the current feeds covering every device's packages (cached in memory and on disk)."""
    with _lock:
        rows = feeds(db)
        if not rows:
            return {"entries": {}}, ""
        key = _feeds_key(db)
        wanted = vulndb.wanted_from_inventories(_all_inventories(db))
        cached = _index_cache.get(key)
        if cached is None:
            disk = feed_dir() / f"index-{key[:24]}.json"
            if disk.is_file():
                try:
                    doc = json.loads(disk.read_text())
                    cached = {"index": {"entries": doc["entries"]}, "wanted": {tuple(w) for w in doc["wanted"]}}
                except (OSError, ValueError, KeyError):
                    cached = None
        if cached is not None and wanted <= cached["wanted"]:
            _index_cache[key] = cached
            return cached["index"], key
        cfg = get_config_manager().config.central
        union = wanted | (cached["wanted"] if cached else set())
        idx = vulndb.build_index([Path(r.path) for r in rows if Path(r.path).is_file()], union,
                                 include_pro=cfg.vuln_include_ubuntu_pro)
        _index_cache.clear()
        _index_cache[key] = {"index": idx, "wanted": union}
        for old in feed_dir().glob("index-*.json"):
            old.unlink(missing_ok=True)
        try:
            (feed_dir() / f"index-{key[:24]}.json").write_text(json.dumps({"entries": idx["entries"], "wanted": sorted(union)}))
        except OSError:
            pass
        return idx, key


# ------------------------------------------------------------------------------------------------ evaluate
def _eco_label(fam: str, rel: str) -> str:
    return {"ubuntu": f"Ubuntu {rel}", "debian": f"Debian {rel}", "pypi": "PyPI", "npm": "npm", "kiosk-mav": "Kiosk-MAV"}[fam]


def _finding(kind: str, fam: str, rel: str, package: str, version: str, binaries: list[str], use: str,
             advs: list[dict[str, Any]]) -> dict[str, Any]:
    fixable = [a for a in advs if a["fixed"]]
    sev = max((a["severity"] for a in advs), key=lambda s: SEV_RANK.get(s, 0), default="unknown")
    fix_sev = max((a["severity"] for a in fixable), key=lambda s: SEV_RANK.get(s, 0), default="unknown")
    cves = sorted({c for a in advs for c in a["cves"]})
    fixed = vulndb.max_version((a["fixed"] for a in fixable), fam)
    if kind == "os":
        path = "os_update" if fixed else "no_fix_yet"
    elif kind == "bundled":
        path = "kiosk_mav_release"
    else:
        path = "kiosk_mav_upgrade" if fixed else "kiosk_mav_release"
    advs_sorted = sorted(advs, key=lambda a: (-SEV_RANK.get(a["severity"], 0), a["id"]))
    return {
        "kind": kind, "ecosystem": _eco_label(fam, rel), "package": package, "version": version,
        "binaries": binaries[:8], "use": use, "severity": sev, "fixable_severity": fix_sev if fixable else "",
        "score": max((a["score"] or 0 for a in advs), default=0) or None,
        "cves": cves[:40], "cve_count": len(cves), "advisory_count": len(advs), "fixed": fixed,
        "unfixed": len(advs) - len(fixable), "fix_path": path,
        "advisories": [{"id": a["id"], "severity": a["severity"], "fixed": a["fixed"], "summary": a["summary"][:200],
                        "cves": a["cves"][:5]} for a in advs_sorted[:30]],
    }


def evaluate_inventory(inv: dict[str, Any], index: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    osk = vulndb.device_os_key(inv.get("os") or {})
    if osk:
        groups: dict[tuple[str, str], dict[str, Any]] = {}
        for p in expand(inv):
            g = groups.setdefault((p["source"], p["source_version"]), {"binaries": [], "use": None, "names": set()})
            g["binaries"].append(p["name"])
            g["names"].update({p["source"], p["name"]})
            if g["use"] is None or USE_RANK.get(p["use"], 0) > USE_RANK.get(g["use"], 0):
                g["use"] = p["use"]
        for (src, ver), g in groups.items():
            seen: dict[str, dict[str, Any]] = {}
            for name in sorted(g["names"], key=lambda n: n != src):  # source name first
                for a in vulndb.match(index, osk[0], osk[1], name, ver):
                    seen.setdefault(a["id"], a)
            if seen:
                findings.append(_finding("os", osk[0], osk[1], src, ver, sorted(g["binaries"]), g["use"], list(seen.values())))
    for b in inv.get("bundled") or []:
        fam = str(b.get("ecosystem", "")).lower()
        if fam not in ("pypi", "npm"):
            continue
        advs = vulndb.match(index, fam, "", str(b.get("name", "")), str(b.get("version", "")))
        if advs:
            findings.append(_finding("bundled", fam, "", str(b.get("name")), str(b.get("version")), [], "kiosk_mav", advs))
    if inv.get("kiosk_mav"):
        advs = vulndb.match(index, "kiosk-mav", "", "kiosk-mav", str(inv["kiosk_mav"]))
        if advs:
            findings.append(_finding("kiosk-mav", "kiosk-mav", "", "kiosk-mav", str(inv["kiosk_mav"]), [], "kiosk_mav", advs))
    findings.sort(key=lambda f: (-int(bool(f["fixed"])), -SEV_RANK.get(f["severity"], 0), -USE_RANK.get(f["use"], 3), f["package"]))
    return findings, summarize(findings, inv, osk is not None)


def summarize(findings: list[dict[str, Any]], inv: dict[str, Any], supported: bool) -> dict[str, Any]:
    cfg = get_config_manager().config.central
    floor = SEV_RANK[cfg.vuln_alert_min_severity]
    by_sev = {s: 0 for s in ("critical", "high", "medium", "low", "negligible", "unknown")}
    for f in findings:
        by_sev[f["severity"] if f["severity"] in by_sev else "unknown"] += 1
    act = [f for f in findings if f["fixed"] and SEV_RANK.get(f["fixable_severity"] or "unknown", 0) >= floor and f["use"] != "old_kernel"]
    release = [f for f in findings if f["fix_path"] in ("kiosk_mav_release", "kiosk_mav_upgrade")]
    kern = [f for f in findings if f["use"] == "running_kernel"]
    return {
        "supported": supported, "os": (inv.get("os") or {}).get("pretty", ""), "kernel": inv.get("kernel", ""),
        "kiosk_mav": inv.get("kiosk_mav", ""), "packages_total": len(inv.get("packages") or []),
        "packages_affected": len(findings), "by_severity": by_sev,
        "fixable": len([f for f in findings if f["fixed"]]), "no_fix": len([f for f in findings if not f["fixed"]]),
        "cves": len({c for f in findings for c in f["cves"]}),
        "action_needed": len(act), "action_critical": len([f for f in act if f["fixable_severity"] == "critical"]),
        "action_top": [f["package"] for f in act[:6]],
        "release_needed": [{"package": f["package"], "ecosystem": f["ecosystem"], "version": f["version"],
                            "fixed": f["fixed"], "severity": f["severity"], "cves": f["cves"][:8]} for f in release][:20],
        "kernel_findings": {"cves": len({c for f in kern for c in f["cves"]}), "fixed": kern[0]["fixed"] if kern else "",
                            "severity": max((f["severity"] for f in kern), key=lambda s: SEV_RANK.get(s, 0), default="")},
    }


def evaluate_device(db: Session, dev: CentralDevice, row: CentralInventory, index: dict[str, Any], key: str) -> dict[str, Any]:
    from backend.app.central import monitor

    inv = json.loads(row.inventory_json or "{}")
    findings, summ = evaluate_inventory(inv, index)
    summ["index_ready"] = bool(key)
    row.findings_json = json.dumps(findings, ensure_ascii=False)
    row.summary_json = json.dumps(summ, ensure_ascii=False)
    row.evaluated_at = _now()
    row.index_key = key
    active: dict[str, tuple[dict[str, Any], str | None]] = {}
    if key and summ["action_needed"]:
        active["vulnerable"] = ({"count": summ["action_needed"], "critical": summ["action_critical"],
                                 "packages": summ["action_top"]}, "critical" if summ["action_critical"] else None)
    if key and summ["release_needed"]:
        active["release_needed"] = ({"components": [f"{c['package']} {c['version']}" for c in summ["release_needed"][:10]]}, None)
    for kind, (detail, sev) in active.items():
        monitor.open_alert(db, dev, kind, detail, severity=sev)
    monitor.resolve(db, dev, {"vulnerable", "release_needed"} - set(active))
    return summ


def store_inventory(db: Session, dev: CentralDevice, inv: dict[str, Any]) -> CentralInventory:
    row = db.query(CentralInventory).filter(CentralInventory.device_pk == dev.id).first()
    if row is None:
        row = CentralInventory(device_pk=dev.id)
        db.add(row)
    row.inv_hash = str(inv.get("hash", ""))[:64]
    row.inventory_json = json.dumps(inv, ensure_ascii=False)
    row.received_at = _now()
    row.evaluated_at = None  # the minute timer checks it (building the index can take a while)
    return row


def stored_hash(db: Session, dev: CentralDevice) -> str:
    row = db.query(CentralInventory.inv_hash).filter(CentralInventory.device_pk == dev.id).first()
    return row[0] if row else ""


def evaluate_all(db: Session, force: bool = False) -> dict[str, int]:
    """Checks every device that is due: new inventory, new database, or older than ``vuln_check_hours``."""
    from backend.app.central import monitor

    cfg = get_config_manager().config.central
    with _lock:
        index, key = get_index(db)
        done = 0
        for row in db.query(CentralInventory).all():
            dev = db.get(CentralDevice, row.device_pk)
            if dev is None or dev.status != "active":
                continue
            ev = _aware(row.evaluated_at)
            due = force or ev is None or row.index_key != key or _now() - ev > timedelta(hours=cfg.vuln_check_hours)
            if due:
                evaluate_device(db, dev, row, index, key)
                done += 1
        # console-level alert: no database, or an old one
        have_inv = db.query(CentralInventory).count() > 0
        age = feed_age_days(db)
        if have_inv and age is None:
            monitor.open_alert(db, None, "vuln_feed", {"reason": "missing"})
        elif age is not None and age > cfg.vuln_feed_max_age_days:
            monitor.open_alert(db, None, "vuln_feed", {"reason": "stale", "age_days": age, "limit_days": cfg.vuln_feed_max_age_days})
        else:
            monitor.resolve_console(db, {"vuln_feed"})
        monitor.commit(db)
        return {"evaluated": done}


def tick(db: Session) -> None:
    """The console's minute timer: the online update check when due (2.8.4 modes), then the devices that are due.
    The time of the last check is kept on disk, so a restart does not check (or download) again."""
    cfg = get_config_manager().config.central
    if cfg.vuln_update_mode != "off" and not job_running() and _now() >= _next_check(load_online()):
        if cfg.vuln_update_mode == "auto":
            with _job_lock:
                doc = load_online()
                doc["last_check_at"] = _now().isoformat()
                _save_online(doc)
            try:
                start_download("central", reason="auto")  # an unchanged file is not downloaded again
            except FeedError as exc:
                log.info("automatic vulnerability database update not started: %s", exc)
        else:
            check_online(db)
    if cfg.vuln_update_mode != "notify":  # the "update ready" alert belongs to the notify mode only
        from backend.app.central import monitor

        monitor.resolve_console(db, {"vuln_feed_update"})
    evaluate_all(db)  # commits


# ------------------------------------------------------------------------------------------------ views
def fleet_view(db: Session) -> dict[str, Any]:
    from backend.app.central.monitor import device_state

    cfg = get_config_manager().config.central
    rows = {r.device_pk: r for r in db.query(CentralInventory).all()}
    devices = []
    release: dict[str, dict[str, Any]] = {}
    totals = {"devices": 0, "hardening_failed": 0, "vulnerable": 0, "release_needed": 0, "no_inventory": 0}
    for dev in db.query(CentralDevice).filter(CentralDevice.status == "active").order_by(CentralDevice.name).all():
        facts = json.loads(dev.facts_json or "{}")
        hres = facts.get("hardening")
        row = rows.get(dev.id)
        summ = json.loads(row.summary_json or "{}") if row else {}
        hfail = [h for h in hres or [] if h.get("state") == "fail"]
        item = {
            "id": dev.id, "name": dev.name, "role": dev.role, "state": device_state(dev), "version": facts.get("version", ""),
            "hardening_reported": hres is not None,
            "hardening": {"failed": len(hfail), "critical": len([h for h in hfail if h.get("severity") == "critical"]),
                          "warning": len([h for h in hfail if h.get("severity") == "warning"]),
                          "info": len([h for h in hfail if h.get("severity") == "info"]),
                          "unknown": len([h for h in hres or [] if h.get("state") == "unknown"]),
                          "passed": len([h for h in hres or [] if h.get("state") == "pass"])},
            "inventory": bool(row), "received_at": row.received_at.isoformat() if row else "",
            "evaluated_at": row.evaluated_at.isoformat() if row and row.evaluated_at else "",
            "summary": summ,
        }
        totals["devices"] += 1
        totals["hardening_failed"] += int(item["hardening"]["critical"] + item["hardening"]["warning"] > 0)
        totals["vulnerable"] += int(bool(summ.get("action_needed")))
        totals["no_inventory"] += int(not row)
        if summ.get("release_needed"):
            totals["release_needed"] += 1
            for c in summ["release_needed"]:
                k = f"{c['ecosystem']}|{c['package']}|{c['version']}"
                e = release.setdefault(k, {**c, "devices": 0})
                e["devices"] += 1
        devices.append(item)
    fl = feeds(db)
    return {
        "devices": devices, "totals": totals,
        "release": sorted(release.values(), key=lambda c: (-SEV_RANK.get(c["severity"], 0), c["package"])),
        "feeds": [{"id": f.id, "name": f.name, "size": f.size, "records": f.records, "families": json.loads(f.families_json or "{}"),
                   "newest": f.newest_modified, "source": f.source, "url": f.url, "imported_at": f.imported_at.isoformat(),
                   "by": f.imported_by} for f in fl],
        "feed_age_days": feed_age_days(db), "online": online_view(),
        "settings": {"vuln_check_hours": cfg.vuln_check_hours, "vuln_feed_max_age_days": cfg.vuln_feed_max_age_days,
                     "vuln_alert_min_severity": cfg.vuln_alert_min_severity, "vuln_update_mode": cfg.vuln_update_mode,
                     "vuln_feed_urls": cfg.vuln_feed_urls, "vuln_include_ubuntu_pro": cfg.vuln_include_ubuntu_pro},
    }


def device_view(db: Session, dev: CentralDevice) -> dict[str, Any]:
    facts = json.loads(dev.facts_json or "{}")
    row = db.query(CentralInventory).filter(CentralInventory.device_pk == dev.id).first()
    inv = json.loads(row.inventory_json or "{}") if row else {}
    return {
        "id": dev.id, "name": dev.name, "version": facts.get("version", ""),
        "hardening": facts.get("hardening"), "kernel_usb_cves_ok": facts.get("kernel_usb_cves_ok"),
        "inventory": {"os": inv.get("os", {}), "kernel": inv.get("kernel", ""), "arch": inv.get("arch", ""),
                      "packages": len(inv.get("packages") or []), "bundled": len(inv.get("bundled") or []),
                      "received_at": row.received_at.isoformat() if row else ""} if row else None,
        "summary": json.loads(row.summary_json or "{}") if row else {},
        "findings": json.loads(row.findings_json or "[]") if row else [],
        "evaluated_at": row.evaluated_at.isoformat() if row and row.evaluated_at else "",
        "index_ready": bool(feeds(db)),
    }
