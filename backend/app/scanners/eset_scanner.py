"""Native ESET for Linux scanner (2.8.2): ESET Server Security (efs) and ESET Endpoint Antivirus (eea), 8.x-13.x.

Up to 2.8.1 ESET was a generic command-line preset that broke on current versions:

* the preset ran ``odscan --clean-mode=none <file>``; odscan (the daemon client) has no such option, needs a
  scan profile and root, so every scan ended in an error while "Engine responsive" (``odscan --version``)
  looked healthy;
* with ``cls`` the health check failed instead, because ``cls --version`` exits with 100 even when it works;
* the threat name was looked for as ``threat="..."`` but cls prints ``result="..."``;
* ESET real-time protection deleted test and user files in the kiosk work area before they were scanned.

This driver uses ESET's own on-demand command-line scanner ``cls`` (it scans with the product's licensed,
auto-updated modules and does not need the daemon or root), always in report-only mode (``--clean-mode=none
--no-quarantine``: ESET never changes, deletes or moves a file; Kiosk-MAV quarantines and reports), and
offers ESET's scanner settings as settings of the engine. Licence, service state, ESET PROTECT management and
the real-time-protection exclusions of the work area come from the root helper (``eset.info``) and are
cached for a minute.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from backend.app.scanners.base import BaseScanner, EngineHealth, ScanResult, ScanVerdict
from backend.app.scanners.cli_scanner import binary_rejection_reason

CLS_PATHS = ("/opt/eset/efs/sbin/cls/cls", "/opt/eset/eea/sbin/cls/cls")
PRODUCT_OF = {"/opt/eset/efs/sbin/cls/cls": ("efs", "ESET Server Security"),
              "/opt/eset/eea/sbin/cls/cls": ("eea", "ESET Endpoint Antivirus")}
# the daemon client the 2.8.1 preset pointed at; an engine still set to it is moved to cls of the same product
LEGACY_ODSCAN = {"/opt/eset/efs/bin/odscan": "/opt/eset/efs/sbin/cls/cls",
                 "/opt/eset/eea/bin/odscan": "/opt/eset/eea/sbin/cls/cls"}

# engine settings (config keys) -> defaults; the admin panel shows them through the preset's fields
DEFAULTS: dict[str, Any] = {
    "binary_path": "auto",
    "scan_archives": True,
    "max_archive_level": 10,
    "max_archive_file_mb": 0,
    "archive_timeout_seconds": 0,
    "max_object_mb": 0,
    "scan_sfx": True,
    "scan_runtime_packers": True,
    "scan_email_files": True,
    "scan_mailboxes": False,
    "heuristics": True,
    "advanced_heuristics": True,
    "detect_unwanted": False,
    "detect_unsafe": False,
    "detect_suspicious": True,
    "unscanned_action": "error",
    "require_rtp_exclusions": True,
}
# always on: ESET only reports. Symbolic links are never followed (a link could point out of the scratch area).
FORCED_ARGS = ["--clean-mode=none", "--no-quarantine", "--no-symlink", "--preserve-time", "--no-log-all"]
UNSCANNED_ACTIONS = ("error", "infected")

_LINE_RE = re.compile(r'name="(?P<name>.*?)", result="(?P<result>.*?)", action="(?P<action>.*?)", info="(?P<info>.*?)"\s*$',
                      re.MULTILINE)
_TOTAL_RE = re.compile(r"Total:\s*files\s*-\s*(\d+),\s*objects\s*(\d+)", re.IGNORECASE)
_DETECTED_RE = re.compile(r"Detected:\s*files\s*-\s*(\d+),\s*objects\s*(\d+)", re.IGNORECASE)
_CLS_VER_RE = re.compile(r"(?:Command-line scanner, version|/cls)\s+([\d.]+)", re.IGNORECASE)
_MODULE_RE = re.compile(r"Module scanner, version\s+([\d.]+)\s*\((\d{8})\)", re.IGNORECASE)

_INFO_TTL = 60.0
_info_cache: dict[str, tuple[float, dict[str, Any]]] = {}
_info_lock = threading.Lock()


def _bool(v: Any, default: bool) -> bool:
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        return v.strip().lower() in ("1", "true", "yes", "on")
    if v is None:
        return default
    return bool(v)


def _int(v: Any, default: int, lo: int = 0, hi: int = 1_000_000) -> int:
    try:
        return max(lo, min(hi, int(v)))
    except (TypeError, ValueError):
        return default


def resolve_cls(configured: str | None) -> str:
    """The cls program to run: the configured one, the cls of the product a legacy odscan path names, or (auto)
    the first installed product (Server Security first)."""
    path = str(configured or "auto").strip()
    path = LEGACY_ODSCAN.get(path, path)
    if path and path != "auto":
        return path
    for c in CLS_PATHS:
        if os.path.isfile(c):
            return c
    return CLS_PATHS[0]


def build_args(cfg: dict[str, Any]) -> list[str]:
    """cls options from the engine settings. Only fixed option names are produced; numbers are clamped."""
    c = {**DEFAULTS, **(cfg or {})}
    args = list(FORCED_ARGS)
    onoff = (("scan_archives", "--arch", "--no-arch"), ("scan_sfx", "--sfx", "--no-sfx"),
             ("scan_runtime_packers", "--rtp", "--no-rtp"), ("scan_email_files", "--mail", "--no-mail"),
             ("scan_mailboxes", "--mailbox", "--no-mailbox"), ("heuristics", "--heur", "--no-heur"),
             ("advanced_heuristics", "--adv-heur", "--no-adv-heur"), ("detect_unwanted", "--unwanted", "--no-unwanted"),
             ("detect_unsafe", "--unsafe", "--no-unsafe"), ("detect_suspicious", "--suspicious", "--no-suspicious"))
    for key, on, off in onoff:
        args.append(on if _bool(c.get(key), DEFAULTS[key]) else off)
    if _bool(c.get("scan_archives"), True):
        level = _int(c.get("max_archive_level"), 10, 0, 20)
        if level:
            args.append(f"--max-arch-level={level}")
        arch_mb = _int(c.get("max_archive_file_mb"), 0, 0, 1_048_576)
        if arch_mb:
            args.append(f"--max-arch-size={arch_mb}")
        arch_t = _int(c.get("archive_timeout_seconds"), 0, 0, 86_400)
        if arch_t:
            args.append(f"--scan-timeout={arch_t}")
    obj_mb = _int(c.get("max_object_mb"), 0, 0, 1_048_576)
    if obj_mb:
        args.append(f"--max-obj-size={obj_mb}")
    return args


def parse_scan_output(returncode: int, output: str, unscanned_action: str = "error",
                      file_exists: bool = True) -> tuple[ScanVerdict, str, str]:
    """(verdict, threat name, details) from ``cls`` output and its exit code.

    cls exit codes: 0 no threat, 1 detected and cleaned, 10 some files could not be scanned, 50 detected,
    100 error. CLEAN needs exit code 0 *and* the summary saying at least one object was scanned and none
    detected; anything else that is not a detection is an error (fail-closed)."""
    lines = [m.groupdict() for m in _LINE_RE.finditer(output or "")]
    hits = [ln for ln in lines if ln["result"].strip()]
    det = _DETECTED_RE.search(output or "")
    detected = int(det.group(2)) if det else 0
    tot = _TOTAL_RE.search(output or "")
    scanned = int(tot.group(2)) if tot else 0
    tail = (output or "").strip()[-500:]

    if returncode in (1, 50) or detected > 0 or hits:
        threat = hits[0]["result"].strip() if hits else "ESET.Detected"
        note = " (ESET reported it cleaned the object; Kiosk-MAV keeps the original out of the transfer)" if returncode == 1 else ""
        return ScanVerdict.INFECTED, threat[:200], f"ESET: {threat}{note}"
    if returncode == 10:
        infos = "; ".join(sorted({ln["info"].strip() for ln in lines if ln["info"].strip()})) or "not scanned"
        if not file_exists or "unable to open" in infos.lower():
            reason = (f"ESET could not open the file ({infos}). If ESET real-time protection removed it, exclude the "
                      "Kiosk-MAV work area from ESET real-time protection")
        else:
            reason = f"ESET could not scan the file ({infos})"
        if unscanned_action == "infected":
            return ScanVerdict.INFECTED, "ESET.NotScanned", reason[:500]
        return ScanVerdict.ERROR, "", reason[:500]
    if returncode == 0:
        if scanned < 1:
            return ScanVerdict.ERROR, "", f"ESET did not report any scanned object: {tail}"
        if det is None:
            return ScanVerdict.ERROR, "", f"ESET output has no detection counter: {tail}"
        return ScanVerdict.CLEAN, "", f"ESET clean ({scanned} object(s) scanned, 0 detected)"
    return ScanVerdict.ERROR, "", f"ESET returned code {returncode}: {tail}"


def parse_version(output: str) -> tuple[str, str, datetime | None]:
    """(cls version, detection engine version, detection engine date) from the header cls prints on a scan."""
    v = _CLS_VER_RE.search(output or "")
    m = _MODULE_RE.search(output or "")
    when = None
    if m:
        try:
            when = datetime.strptime(m.group(2), "%Y%m%d").replace(tzinfo=timezone.utc)
        except ValueError:
            when = None
    return (v.group(1) if v else ""), (m.group(1) if m else ""), when


def helper_info(force: bool = False) -> dict[str, Any] | None:
    """eset-wrapper --info through the root helper; None when no helper is installed (development)."""
    from backend.app.privileged import HelperUnavailable, run_privileged

    now = time.monotonic()
    with _info_lock:
        hit = _info_cache.get("info")
        if hit and not force and now - hit[0] < _INFO_TTL:
            return hit[1]
    try:
        res = run_privileged("eset.info", [], timeout=60)
    except (HelperUnavailable, OSError, subprocess.TimeoutExpired):
        return None
    try:
        info = json.loads(res.stdout or "{}") if res.ok else {"error": (res.stderr or res.stdout or "").strip()[:300]}
    except ValueError:
        info = {"error": (res.stdout or "").strip()[:300]}
    with _info_lock:
        _info_cache["info"] = (now, info)
    return info


def clear_info_cache() -> None:
    with _info_lock:
        _info_cache.clear()


def apply_exclusions(action: str = "apply") -> dict[str, Any]:
    from backend.app.privileged import run_privileged

    if action not in ("apply", "remove"):
        raise ValueError("action must be apply or remove")
    res = run_privileged("eset.exclusions", [action], timeout=180)
    clear_info_cache()
    try:
        out = json.loads(res.stdout or "{}")
    except ValueError:
        out = {}
    out.setdefault("ok", res.ok)
    if not out.get("message") and not res.ok:
        out["message"] = (res.stderr or res.stdout or "").strip()[:400]
    return out


class EsetScanner(BaseScanner):
    """ESET for Linux through its own command-line scanner, report-only."""

    def _cfg(self) -> dict[str, Any]:
        return {**DEFAULTS, **(self.config or {})}

    def _cls(self) -> str:
        return resolve_cls(self._cfg().get("binary_path"))

    def scan_file(self, file_path: Path) -> ScanResult:
        t0 = time.monotonic()
        cfg = self._cfg()
        cls = self._cls()

        def result(verdict: ScanVerdict, threat: str = "", details: str = "") -> ScanResult:
            return ScanResult(engine_id=self.engine_id, engine_name=self.name, engine_type=self.engine_type, verdict=verdict,
                              threat_name=threat, details=details, duration_ms=int((time.monotonic() - t0) * 1000),
                              required=self.required)

        reason = binary_rejection_reason(cls)
        if reason:
            return result(ScanVerdict.ERROR, details=reason)
        target = str(file_path)
        if "\x00" in target or "\n" in target or not os.path.isabs(target):
            return result(ScanVerdict.ERROR, details="Invalid file path")
        try:
            proc = subprocess.run([cls, *build_args(cfg), target], capture_output=True, text=True,
                                  timeout=self.timeout_seconds, shell=False)
        except subprocess.TimeoutExpired:
            return result(ScanVerdict.ERROR, details=f"ESET scan timed out after {self.timeout_seconds}s")
        except OSError as exc:
            return result(ScanVerdict.ERROR, details=f"ESET cls could not run: {exc}")
        action = str(cfg.get("unscanned_action") or "error")
        verdict, threat, details = parse_scan_output(proc.returncode, f"{proc.stdout}\n{proc.stderr}",
                                                     action if action in UNSCANNED_ACTIONS else "error",
                                                     file_exists=os.path.exists(target))
        return result(verdict, threat, details)

    def checks_groups(self) -> bool:
        return True

    def scan_batch(self, paths: list[Path]) -> list[ScanResult] | None:
        """2.11.1: cls loads its whole detection engine at every start (about 5 s on the test kiosk, whatever
        the file size), so a group of files is checked with one cls run. The run's answer is used only when it
        is unambiguous: every file counted ("Total: files - N") and nothing found, or every detection named for
        exactly one of the files. Anything else returns None and each file is scanned on its own."""
        if len(paths) < 2:
            return None
        cfg = self._cfg()
        cls = self._cls()
        if binary_rejection_reason(cls):
            return None
        targets = [str(p) for p in paths]
        if any("\x00" in t or "\n" in t or not os.path.isabs(t) for t in targets) or len(set(targets)) != len(targets):
            return None
        t0 = time.monotonic()
        try:
            proc = subprocess.run([cls, *build_args(cfg), *targets], capture_output=True, text=True,
                                  timeout=self.timeout_seconds + 20 * len(targets), shell=False)
        except (subprocess.TimeoutExpired, OSError):
            return None
        out = f"{proc.stdout}\n{proc.stderr}"
        each = int((time.monotonic() - t0) * 1000 / len(targets))
        tot = _TOTAL_RE.search(out)
        det = _DETECTED_RE.search(out)
        if not tot or int(tot.group(1)) != len(targets) or not det:
            return None
        hits = [m.groupdict() for m in _LINE_RE.finditer(out) if m.group("result").strip()]
        found: dict[str, str] = {}
        for h in hits:
            name = h["name"]
            owner = [t for t in targets if name == t or name.startswith(t + " ")]
            if len(owner) != 1:
                return None
            found.setdefault(owner[0], h["result"].strip())
        if proc.returncode == 0 and not found and int(det.group(1)) == 0 and int(det.group(2)) == 0:
            pass
        elif proc.returncode in (1, 50) and found and len(found) == int(det.group(1)):
            pass
        else:
            return None
        together = f"checked together with {len(targets) - 1} other file(s)"

        def res(t: str) -> ScanResult:
            if t in found:
                return ScanResult(engine_id=self.engine_id, engine_name=self.name, engine_type=self.engine_type,
                                  verdict=ScanVerdict.INFECTED, threat_name=found[t][:200],
                                  details=f"ESET: {found[t]} ({together})"[:500], duration_ms=each, required=self.required)
            return ScanResult(engine_id=self.engine_id, engine_name=self.name, engine_type=self.engine_type,
                              verdict=ScanVerdict.CLEAN, details=f"ESET clean ({together})", duration_ms=each,
                              required=self.required)

        return [res(t) for t in targets]

    @staticmethod
    def _probe(cls: str) -> str:
        """Scans a tiny clean file and returns cls' output (header with module versions, summary)."""
        import tempfile

        folder: str | None = None  # no config (tests): the system temp folder
        try:
            from backend.app.config import get_config_manager

            scratch = str(get_config_manager().config.paths.scratch_dir)
            os.makedirs(scratch, exist_ok=True)
            folder = scratch
        except Exception:
            folder = None
        fd, path = tempfile.mkstemp(prefix="eset_probe_", suffix=".txt", dir=folder)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write("Kiosk-MAV ESET health probe.\n")
            proc = subprocess.run([cls, *FORCED_ARGS, path], capture_output=True, text=True, timeout=120, shell=False)
            return f"{proc.stdout}\n{proc.stderr}"
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass

    def check_health(self) -> EngineHealth:
        cfg = self._cfg()
        cls = self._cls()
        reason = binary_rejection_reason(cls)
        if reason:
            if not os.path.exists(cls):
                reason = (f"ESET for Linux is not installed ({cls} not found). Install ESET Server Security or "
                          "ESET Endpoint Antivirus for Linux.")
            return EngineHealth(healthy=False, status="error", message=reason)
        try:
            # `cls --version` only prints "cls 1.6.0.0" and exits with 100 even when cls works; the module versions
            # (and the detection engine's date) are in the header of a real scan, so a tiny clean file is scanned
            out = self._probe(cls)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return EngineHealth(healthy=False, status="error", message=f"ESET cls could not run: {exc}")
        cls_ver, engine_ver, engine_date = parse_version(out)
        info = helper_info() or {}
        product = PRODUCT_OF.get(cls, ("", "ESET"))[1]
        ver = str(info.get("version") or "")
        label = f"{product} {ver}".strip()
        db_version = f"{label} | detection engine {engine_ver}" + (f" ({engine_date:%Y-%m-%d})" if engine_date else "")
        extra: dict[str, Any] = {"cls_version": cls_ver, "detection_engine": engine_ver,
                                 "product": info.get("product", PRODUCT_OF.get(cls, ("", ""))[0]),
                                 "service": info.get("service"), "managed": info.get("managed"),
                                 "license": info.get("license"), "exclusions": info.get("exclusions")}
        if not engine_ver:
            return EngineHealth(healthy=False, status="error", extra=extra,
                                message=f"ESET cls did not load its detection modules: {out.strip()[-300:]}")
        lic = info.get("license") or {}
        status = str(lic.get("status") or "")
        if status and status.lower() != "activated":
            return EngineHealth(healthy=False, status="error", db_version=db_version, extra=extra,
                                message=f"ESET is not activated (licence status: {status})")
        if lic.get("expired"):
            return EngineHealth(healthy=False, status="error", db_version=db_version, extra=extra,
                                message=f"ESET licence expired ({lic.get('validity')})")
        age_h = None
        if engine_date is not None:
            # the module carries a date only: count from the end of that day (UTC), never older than it is
            age_h = max(0.0, (datetime.now(timezone.utc) - (engine_date + timedelta(days=1))).total_seconds() / 3600.0)
            if self.max_db_age_hours > 0 and age_h > self.max_db_age_hours:
                return EngineHealth(healthy=False, status="degraded", db_version=db_version, db_updated_at=engine_date,
                                    db_age_hours=age_h, extra=extra,
                                    message=f"ESET database is stale ({age_h:.1f}h old > {self.max_db_age_hours}h limit)")
        elif self.max_db_age_hours > 0:
            return EngineHealth(healthy=False, status="degraded", db_version=db_version, extra=extra,
                                message="ESET detection engine date could not be determined")
        excl = info.get("exclusions") or {}
        if _bool(cfg.get("require_rtp_exclusions"), True) and excl.get("ok") is False:
            return EngineHealth(healthy=False, status="degraded", db_version=db_version, db_updated_at=engine_date,
                                db_age_hours=age_h, extra=extra,
                                message=("ESET real-time protection does not exclude the Kiosk-MAV work area "
                                         f"(missing: {', '.join(excl.get('missing') or [])}); ESET would delete files "
                                         "before Kiosk-MAV scans, quarantines and reports them"))
        notes = []
        if info.get("service") and info.get("service") != "active":
            notes.append(f"ESET service is {info.get('service')}: modules are not updated")
        if not info:
            notes.append("licence and real-time exclusions not checked (no root helper)")
        msg = f"{label or 'ESET'} is healthy" + (f" ({'; '.join(notes)})" if notes else "")
        return EngineHealth(healthy=True, status="healthy", message=msg, db_version=db_version,
                            db_updated_at=engine_date, db_age_hours=age_h, extra=extra)

    def update_database(self) -> dict[str, Any]:
        from backend.app.privileged import HelperUnavailable, run_privileged

        t0 = time.monotonic()
        current = False
        try:
            res = run_privileged("eset.update", [], timeout=900)
            out = f"{res.stdout}\n{res.stderr}".strip()
            # upd exits non-zero when there is nothing to download; that is a successful update check
            current = bool(re.search(r"update is not necessary|modules are up to date", out, re.IGNORECASE))
            ok = res.ok or current
        except (HelperUnavailable, OSError, subprocess.TimeoutExpired) as exc:
            out, ok = f"ESET update could not run: {exc}", False
        clear_info_cache()
        health = self.check_health()
        if not ok:
            message = f"به‌روزرسانی ESET انجام نشد: {out[:300]}"
        elif current:
            message = "ماژول‌های ESET از قبل به‌روز بودند"
        else:
            message = "ماژول‌های ESET به‌روز شد"
        return {
            "ok": ok and health.healthy,
            "ran": ok,
            "supported": True,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "message": message,
            "output": out[-4000:],
            "health": health.to_dict(),
        }
