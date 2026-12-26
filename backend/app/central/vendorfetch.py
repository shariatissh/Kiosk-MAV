"""2.14: the central console takes an engine's installer from the vendor's own download address.

The administrator no longer hands over the installer: the recipe names the vendor's "latest" address
(``installer_download`` in recipe.json, for ESET the official one), the administrator may change it (for example
to the organisation's internal mirror) or clear it, and the console:

* asks the address (HEAD) whether it publishes a file other than the one it holds (ETag, else Last-Modified and
  size), before every scheduled build, and downloads only then;
* shows the download like every other download of the console (2.8.4 vulnerability database): stage, bytes of
  total, percent, speed and time left, with **Cancel** (the partial file is deleted, the kept installer stays);
* checks the free disk space first, the size limit while it runs, and the file type at the end (the recipe's
  ``magic`` and ``min_mb``), and only then replaces the installer slot of the kept inputs;
* after a new installer, builds the engine from scratch (``then_build``); when nothing changed, a scheduled run
  refreshes the last published image instead.

2.17: the address must be https (an internal http mirror is accepted only together with the file's SHA-256), a
redirect may not leave https, and when a SHA-256 is given the downloaded file must match it.

Network: the console's own proxy settings apply (``HTTPS_PROXY`` in the service's environment).
"""

from __future__ import annotations

import json
import logging
import re
import secrets
import shutil
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

log = logging.getLogger("kiosk_mav.central")

DISK_MARGIN = 1024 ** 3
_jobs: dict[str, dict[str, Any]] = {}
_lock = threading.Lock()


class FetchError(Exception):
    pass


class _Cancelled(Exception):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _state_file(pack_id: str) -> Path:
    from backend.app.central import engines

    return engines.root() / f"{pack_id}.installer.json"


def _spec(pack_id: str) -> dict[str, Any]:
    from backend.app.central import engines

    return engines.recipe(pack_id).get("installer_download") or {}


def state(pack_id: str) -> dict[str, Any]:
    try:
        return json.loads(_state_file(pack_id).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _save(pack_id: str, **values: Any) -> dict[str, Any]:
    from backend.app.central import engines

    doc = state(pack_id)
    doc.update(values)
    engines._write(_state_file(pack_id), doc)
    return doc


def url(pack_id: str) -> str:
    """The address in use: the administrator's, else the recipe's default ("" = no download)."""
    st = state(pack_id)
    return str(st["url"]) if "url" in st else str(_spec(pack_id).get("url") or "")


def auto_url(pack_id: str) -> str:
    """The address, when scheduled builds should check it (on unless the administrator turned it off)."""
    return url(pack_id) if state(pack_id).get("auto", True) else ""


def _host_only(u: str) -> str:
    from urllib.parse import urlsplit

    return urlsplit(u).hostname or ""


def _safe_url(u: str) -> bool:
    """https, or this very machine (nobody can stand in between)."""
    return u.startswith("https://") or (u.startswith("http://") and _host_only(u) in ("127.0.0.1", "::1", "localhost"))


def _check_safe(pack_id: str, response: Any) -> None:
    """Every hop of a download without a known fingerprint has to be https."""
    if str(state(pack_id).get("want_sha256") or ""):
        return
    if not all(_safe_url(str(r.url)) for r in [*response.history, response]):
        raise FetchError(f"این نشانی به {_host_only(str(response.url))} بدون https می‌رسد. نشانی https بدهید یا اثر انگشت "
                         "(SHA-256) فایل را هم وارد کنید. / This address leads to a server without https. Give an https "
                         "address, or also enter the file's SHA-256.")


def set_source(pack_id: str, new_url: str, auto: bool, sha256: str = "") -> dict[str, Any]:
    if not _spec(pack_id):
        raise FetchError("this engine has no installer to download")
    new_url = (new_url or "").strip()
    if new_url and (not new_url.startswith(("https://", "http://")) or len(new_url) > 500 or any(c.isspace() for c in new_url)):
        raise FetchError("نشانی باید با https:// شروع شود. / The address must start with https://.")
    sha256 = "".join((sha256 or "").split()).lower()
    if sha256 and not re.fullmatch(r"[0-9a-f]{64}", sha256):
        raise FetchError("اثر انگشت باید SHA-256 باشد: ۶۴ نویسه از 0 تا 9 و a تا f. / The fingerprint must be a SHA-256: "
                         "64 characters, 0-9 and a-f.")
    if new_url and not _safe_url(new_url) and not sha256:
        raise FetchError("نشانی http امن نیست: کسی در راه می‌تواند فایل را عوض کند. نشانی https بدهید یا اثر انگشت (SHA-256) "
                         "فایل را هم وارد کنید. / An http address is not safe: somebody on the way could replace the file. "
                         "Give an https address, or also enter the file's SHA-256.")
    doc = state(pack_id)
    if new_url != url(pack_id) or sha256 != (doc.get("want_sha256") or ""):  # another address: what was learnt about the old one no longer applies
        for k in ("etag", "last_modified", "size", "remote", "available", "checked_at", "check_error"):
            doc.pop(k, None)
    doc.update(url=new_url, auto=bool(auto), want_sha256=sha256)
    from backend.app.central import engines

    engines._write(_state_file(pack_id), doc)
    return view(pack_id)


def forget(pack_id: str) -> None:
    _state_file(pack_id).unlink(missing_ok=True)
    with _lock:
        _jobs.pop(pack_id, None)


def job_view(pack_id: str) -> dict[str, Any]:
    with _lock:
        return {k: v for k, v in (_jobs.get(pack_id) or {}).items() if not k.startswith("_")}


def view(pack_id: str) -> dict[str, Any]:
    st = state(pack_id)
    spec = _spec(pack_id)
    return {"url": url(pack_id), "default_url": spec.get("url") or "", "auto": bool(st.get("auto", True)),
            **{k: st.get(k) for k in ("downloaded_at", "size", "sha256", "checked_at", "check_error", "last_error",
                                      "last_error_at", "available", "remote", "name", "want_sha256")},
            "job": job_view(pack_id)}


def _set(pack_id: str, **values: Any) -> None:
    with _lock:
        _jobs.setdefault(pack_id, {}).update(values)


def cancel(pack_id: str) -> bool:
    with _lock:
        j = _jobs.get(pack_id)
        if not j or j.get("state") != "running":
            return False
        j["_cancel"] = True
        return True


def running(pack_id: str) -> bool:
    with _lock:
        return (_jobs.get(pack_id) or {}).get("state") == "running"


def _friendly(exc: Exception) -> str:
    from backend.app.central import vulnscan

    if isinstance(exc, FetchError):
        return str(exc)
    return vulnscan._friendly(exc)


def _has_installer(pack_id: str) -> bool:
    from backend.app.central import engines

    return "installer" in engines.inputs_by_slot(pack_id)


def check(pack_id: str) -> dict[str, Any]:
    """Asks the address whether it publishes another file than the one the console holds (no download)."""
    import httpx

    from backend.app.central import vulnscan

    u = url(pack_id)
    if not u:
        raise FetchError("هیچ نشانی دانلودی تنظیم نشده است. / No download address is set.")
    try:
        r = httpx.head(u, timeout=httpx.Timeout(20.0), follow_redirects=True)
        r.raise_for_status()
        _check_safe(pack_id, r)
        remote = vulnscan._remote_meta(r.headers)
        newer = not _has_installer(pack_id) or not vulnscan._same_file(remote, state(pack_id))
        _save(pack_id, checked_at=_now(), check_error="", remote=remote, available=newer)
    except Exception as exc:
        _save(pack_id, checked_at=_now(), check_error=_friendly(exc))
    return view(pack_id)


def start(pack_id: str, by: str, *, force: bool = False, then_build: bool = False) -> dict[str, Any]:
    """Starts the background download. ``then_build``: build the engine after it (from scratch when the installer
    changed, otherwise a refresh of the last published image, the scheduled build's normal path)."""
    if not url(pack_id):
        raise FetchError("هیچ نشانی دانلودی تنظیم نشده است. / No download address is set.")
    with _lock:
        if (_jobs.get(pack_id) or {}).get("state") == "running":
            raise FetchError("دانلود فایل نصب در جریان است. / The installer download is already running.")
        _jobs[pack_id] = {"state": "running", "stage": "queued", "by": by, "started_at": _now(), "finished_at": "",
                          "url": url(pack_id), "bytes": 0, "size": None, "speed": 0, "error": "", "unchanged": False,
                          "then_build": then_build, "build": "", "_cancel": False}
    t = threading.Thread(target=_run, args=(pack_id, by, force, then_build), name=f"installer-{pack_id}", daemon=True)
    t.start()
    return job_view(pack_id)


def _download(pack_id: str, force: bool) -> bool:
    """Downloads the installer into the kept inputs. Returns False when the address still publishes the same file."""
    import httpx

    from backend.app.central import engines, vulnscan

    spec = _spec(pack_id)
    u = url(pack_id)
    tmpd = engines.root() / f".installer-{pack_id}-{secrets.token_hex(4)}"
    tmpd.mkdir(parents=True, mode=0o700)
    name = str(spec.get("name") or "installer.bin")
    tmp = tmpd / name
    try:
        _set(pack_id, stage="connecting")
        with httpx.stream("GET", u, timeout=httpx.Timeout(30.0, read=180.0), follow_redirects=True) as r:
            r.raise_for_status()
            _check_safe(pack_id, r)
            remote = vulnscan._remote_meta(r.headers)
            if not force and _has_installer(pack_id) and vulnscan._same_file(remote, state(pack_id)):
                _save(pack_id, checked_at=_now(), remote=remote, available=False, check_error="")
                return False
            limit = engines.MAX_INPUT_BYTES
            if remote["size"] and remote["size"] > limit:
                raise FetchError("فایل بزرگ‌تر از ۴ گیگابایت است. / The file is larger than 4 GB.")
            _set(pack_id, stage="checking_space", size=remote["size"])
            free = shutil.disk_usage(engines.root()).free
            need = (remote["size"] or 0) * 2 + DISK_MARGIN
            if free < need:
                mb = lambda n: f"{n / 1024 / 1024:,.0f} MB"  # noqa: E731
                raise FetchError(f"فضای دیسک کنسول کافی نیست: {mb(need)} لازم است و {mb(free)} آزاد است. / Not enough "
                                 f"disk space on the console: {mb(need)} needed, {mb(free)} free.")
            _set(pack_id, stage="downloading")
            got, t0, last_t, last_b = 0, time.monotonic(), time.monotonic(), 0
            import hashlib

            h = hashlib.sha256()
            with open(tmp, "wb") as fh:
                for chunk in r.iter_bytes(1024 * 1024):
                    with _lock:
                        if (_jobs.get(pack_id) or {}).get("_cancel"):
                            raise _Cancelled()
                    got += len(chunk)
                    if got > limit:
                        raise FetchError("فایل بزرگ‌تر از ۴ گیگابایت است. / The file is larger than 4 GB.")
                    fh.write(chunk)
                    h.update(chunk)
                    now_t = time.monotonic()
                    if now_t - last_t >= 1.0:
                        _set(pack_id, bytes=got, speed=int((got - last_b) / (now_t - last_t)))
                        last_t, last_b = now_t, got
            _set(pack_id, bytes=got, speed=int(got / max(time.monotonic() - t0, 0.001)))
        _set(pack_id, stage="verifying")
        if remote["size"] and got != remote["size"]:
            raise FetchError("دانلود ناقص ماند. / The download is incomplete.")
        if got < int(spec.get("min_mb") or 0) * 1024 * 1024:
            raise FetchError("فایل دریافتی خیلی کوچک است؛ احتمالاً صفحه خطا یا ورود است نه فایل نصب. / The file is too small: "
                             "probably an error or sign-in page, not the installer.")
        magic = str(spec.get("magic") or "").encode("latin-1")
        with open(tmp, "rb") as fh:
            head = fh.read(max(len(magic), 1))
        if magic and not head.startswith(magic):
            raise FetchError("فایل دریافتی فایل نصب این آنتی‌ویروس نیست. / The downloaded file is not this engine's installer.")
        want = str(state(pack_id).get("want_sha256") or "")
        if want and h.hexdigest() != want:
            raise FetchError("فایل دریافتی با اثر انگشتی که وارد کرده‌اید یکی نیست. / The downloaded file does not match the "
                             "SHA-256 you entered.")
        _set(pack_id, stage="saving")
        engines.keep_inputs(pack_id, [(name, tmp)])
        _save(pack_id, downloaded_at=_now(), etag=remote["etag"], last_modified=remote["last_modified"], size=got,
              sha256=h.hexdigest(), remote=remote, available=False, check_error="", last_error="", name=name)
        return True
    finally:
        shutil.rmtree(tmpd, ignore_errors=True)


def _run(pack_id: str, by: str, force: bool, then_build: bool) -> None:
    from backend.app.audit import record_audit
    from backend.app.central import engines

    changed = False
    try:
        changed = _download(pack_id, force)
        _set(pack_id, state="done", stage="done", unchanged=not changed, finished_at=_now())
    except _Cancelled:
        _set(pack_id, state="cancelled", stage="cancelled", finished_at=_now())
        then_build = False
    except Exception as exc:  # never leave the job "running"
        msg = _friendly(exc)
        log.warning("installer download for %s failed: %s", pack_id, msg)
        _save(pack_id, last_error=msg, last_error_at=_now())
        _set(pack_id, state="failed", stage="failed", error=msg, finished_at=_now())
    j = job_view(pack_id)
    try:
        record_audit(action="central.engine_installer_downloaded", actor=by,
                     severity="INFO" if j["state"] == "done" else "WARNING", resource_type="engine_pack", resource_id=pack_id,
                     details={"state": j["state"], "unchanged": j.get("unchanged"), "error": j.get("error", "")[:200]})
    except Exception:
        log.exception("could not record the installer download")
    if not then_build:
        return
    # a failed or unchanged download still lets the scheduled build go on with what the console holds
    try:
        if changed or not engines.can_refresh(pack_id):
            if engines.missing_slots(pack_id):
                _set(pack_id, build="missing:" + ",".join(engines.missing_slots(pack_id)))
                if by == "schedule":
                    engines._build_alert(pack_id, "missing files: " + ", ".join(engines.missing_slots(pack_id)))
                return
            engines.start_build(pack_id, engines.kept_copy(pack_id), "kept", by)
            _set(pack_id, build="full")
        else:
            engines.start_build(pack_id, None, "kept", by, mode="refresh")
            _set(pack_id, build="refresh")
    except engines.BuildRejected as exc:
        _set(pack_id, build="rejected:" + str(exc)[:200])
        if by == "schedule":
            engines._build_alert(pack_id, str(exc))
