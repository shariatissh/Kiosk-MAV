"""Engine Pack adapter (2.6): ``engine_type = "pack"``.

Returns the same ``ScanResult`` as every other engine, so the pipeline, the fail-closed rules,
``verdict.py`` and the results screens do not change. Fail-closed throughout: a pack whose manifest is not
signed by a trusted key, a runtime the manifest does not allow, a container whose image digest is not the
signed one, a shim that is not listening, crashes, times out or answers anything malformed – all ERROR.

Config (``config_json``): ``pack_id`` (an installed pack), ``runtime`` (``host`` | ``container``).
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path

from backend.app.enginepack import contract
from backend.app.enginepack.client import ShimClient
from backend.app.enginepack.protocol import ProtocolError
from backend.app.enginepack.runtime import EngineRuntime, runtime_for_pack, socket_allowed
from backend.app.scanners.base import BaseScanner, EngineHealth, ScanResult, ScanVerdict
from backend.app.scanners.clamav_scanner import CLAMAV_MAX_BYTES, CLAMAV_SILENT_TIMEOUT_MS, clamav_limit_hit


# 2.11.1 batches: at most this many files or bytes in one request (the shim keeps them in its scratch folder)
BATCH_MAX_FILES = 64
BATCH_MAX_BYTES = 256 * 1024 * 1024
_FEATURES: dict[tuple, frozenset[str]] = {}
# 2.12.6: engines proven after their last start, by socket identity (path, inode, mtime: the shim makes a new socket at
# every container start). Found on the test kiosk: about two minutes after a reboot Kaspersky called a clean file
# "infected" while it was still loading, then answered right; a user's clean file would have been quarantined.
_PROVEN: dict[tuple, float] = {}
READY_WAIT_SECONDS = float(os.environ.get("KIOSK_MAV_ENGINE_READY_WAIT", "120"))
READY_RETRY_SECONDS = 5.0
_PROBE = (b"Kiosk-MAV engine readiness probe: a plain clean text file.\n"
          b"If an engine calls this file infected, it has not finished starting.\n")


def _groups(paths: list[Path], max_bytes: int = BATCH_MAX_BYTES) -> list[list[Path]]:
    groups: list[list[Path]] = []
    cur: list[Path] = []
    size = 0
    for p in paths:
        try:
            n = p.stat().st_size
        except OSError:
            n = 0
        if cur and (len(cur) >= BATCH_MAX_FILES or size + n > max_bytes):
            groups.append(cur)
            cur, size = [], 0
        cur.append(p)
        size += n
    if cur:
        groups.append(cur)
    return groups


class PackScanner(BaseScanner):
    def _result(self, verdict: ScanVerdict, threat: str = "", details: str = "", db: str = "", ms: int = 0) -> ScanResult:
        return ScanResult(engine_id=self.engine_id, engine_name=self.name, engine_type=self.engine_type, verdict=verdict,
                          threat_name=threat, details=details, db_version=db, duration_ms=ms, required=self.required)

    def _resolve(self) -> tuple[EngineRuntime | None, str]:
        pack_id = str(self.config.get("pack_id") or "")
        inst = contract.load_installed(pack_id)
        if not inst.verified or inst.manifest is None:
            return None, f"Engine Pack '{pack_id}' cannot be used: {inst.message}"
        rt = runtime_for_pack(self.config, inst.manifest)
        if rt.kind not in inst.manifest.runtimes:
            return None, f"Engine Pack '{pack_id}' does not allow the {rt.kind} runtime (allowed: {', '.join(inst.manifest.runtimes)})"
        if not socket_allowed(rt.socket_path):
            return None, "Engine Pack socket is outside the engine socket folder"
        return rt, ""

    def _socket_key(self, rt: EngineRuntime) -> tuple | None:
        try:
            st = os.stat(rt.socket_path)
        except OSError:
            return None
        return (rt.socket_path, st.st_ino, st.st_mtime_ns)

    def _probe_once(self, rt: EngineRuntime) -> str | None:
        """"" when a clean file comes back clean; the reason when it comes back infected (still loading); None when
        the engine errors or does not answer (not a false alarm: the real scan reports that as an error itself)."""
        import tempfile

        with tempfile.TemporaryDirectory(prefix="kmav-probe-") as td:
            f = Path(td) / "readiness-probe.txt"
            f.write_bytes(_PROBE)
            try:
                r = ShimClient(rt.socket_path, timeout=float(min(self.timeout_seconds, 60))).scan(f)
            except (ProtocolError, OSError):
                return None
        if r.get("verdict") == "infected":
            return f"a clean test file came back infected {r.get('threat') or ''}".strip()
        return "" if r.get("verdict") == "clean" else None

    def _ensure_ready(self, rt: EngineRuntime) -> str:
        """2.12.6: before the first scan after an engine (re)start, a clean test file must come back clean; until
        then the engine is "still starting" (an error, fail-closed) instead of risking a wrong "infected" on a user's
        file. Waits up to READY_WAIT_SECONDS. Returns "" when ready, otherwise the reason."""
        import time

        key = self._socket_key(rt)
        if key is None:
            return ""  # no socket: the scan itself reports the engine as not reachable
        if key in _PROVEN:
            return ""
        deadline = time.monotonic() + READY_WAIT_SECONDS
        while True:
            why = self._probe_once(rt)
            if why is None:
                return ""  # errors are already fail-closed; only a wrong "infected" needs the wait
            if not why:
                _PROVEN[key] = time.time()
                return ""
            if time.monotonic() + READY_RETRY_SECONDS > deadline:
                return f"Engine Pack {rt.pack_id} is still starting ({why})"
            time.sleep(READY_RETRY_SECONDS)

    def _is_clamav(self, rt: EngineRuntime) -> bool:
        name = str(rt.manifest.engine_name if rt.manifest else "")
        return "clamav" in f"{rt.pack_id} {name}".lower()

    def _from_reply(self, rt: EngineRuntime, r: dict) -> ScanResult:
        """2.17: a ClamAV that stopped at one of its own limits (file size, scan time, nesting) did not scan the
        file: never "clean", and not "infected" either."""
        verdict = {"clean": ScanVerdict.CLEAN, "infected": ScanVerdict.INFECTED}.get(r["verdict"], ScanVerdict.ERROR)
        db = r["db_version"] or (rt.manifest.db_version if rt.manifest else "")
        if self._is_clamav(rt):
            if verdict == ScanVerdict.INFECTED and clamav_limit_hit(r["threat"]):
                return self.not_fully_scanned(f"ClamAV stopped at one of its limits ({r['threat']})", r["duration_ms"], db)
            if (verdict == ScanVerdict.CLEAN and r["duration_ms"] >= CLAMAV_SILENT_TIMEOUT_MS
                    and "limit_alerts" not in self._features(rt)):
                return self.not_fully_scanned("ClamAV probably stopped at its time limit (MaxScanTime)", r["duration_ms"], db)
        return self._result(verdict, r["threat"], r["details"], db, r["duration_ms"])

    def scan_file(self, file_path: Path) -> ScanResult:
        rt, why = self._resolve()
        if rt is None:
            return self._result(ScanVerdict.ERROR, details=why)
        if self._is_clamav(rt):
            try:
                if file_path.stat().st_size >= CLAMAV_MAX_BYTES:
                    return self.not_fully_scanned("ClamAV cannot scan files of 2 GB or more")
            except OSError:
                pass  # the scan itself reports the unreadable file
        not_ready = self._ensure_ready(rt)
        if not_ready:
            return self._result(ScanVerdict.ERROR, details=not_ready[:500])
        try:
            r = ShimClient(rt.socket_path, timeout=float(self.timeout_seconds)).scan(file_path)
        except (ProtocolError, OSError) as exc:
            # a crashed, stopped or confused engine is an error, never a clean file
            return self._result(ScanVerdict.ERROR, details=f"Engine Pack {rt.pack_id} ({rt.kind}): {exc}"[:500])
        return self._from_reply(rt, r)

    def _features(self, rt: EngineRuntime) -> frozenset[str]:
        """What the shim on this socket can do (``scan_batch``, ``one_start``). Asked once per socket and engine
        start (a rebuilt container answers again), never guessed: an older image keeps scanning file by file."""
        try:
            st = os.stat(rt.socket_path)
        except OSError:
            return frozenset()
        key = (rt.socket_path, st.st_ino, st.st_mtime_ns)
        hit = _FEATURES.get(key)
        if hit is None:
            try:
                ver = ShimClient(rt.socket_path, timeout=30.0).call("version")
                hit = frozenset(str(f) for f in (ver.get("features") or []) if isinstance(f, str))
            except (ProtocolError, OSError, ValueError):
                return frozenset()
            _FEATURES[key] = hit
        return hit

    def _supports_batch(self, rt: EngineRuntime) -> bool:
        return "scan_batch" in self._features(rt)

    def checks_groups(self) -> bool:
        rt, _why = self._resolve()
        return rt is not None and "one_start" in self._features(rt)

    def scan_batch(self, paths: list[Path]) -> list[ScanResult] | None:
        rt, why = self._resolve()
        if rt is None:
            return [self._result(ScanVerdict.ERROR, details=why) for _ in paths]
        if not self._supports_batch(rt):
            return None
        not_ready = self._ensure_ready(rt)
        if not_ready:
            return [self._result(ScanVerdict.ERROR, details=not_ready[:500]) for _ in paths]
        out: list[ScanResult] = []
        limit = min(BATCH_MAX_BYTES, (rt.manifest.max_scan_mb if rt.manifest else 256) * 1024 * 1024)
        for group in _groups(paths, limit):
            if len(group) == 1:
                out.append(self.scan_file(group[0]))
                continue
            # the whole group may take as long as its files would one by one, never less than one file
            timeout = float(min(3600, self.timeout_seconds + 20 * len(group)))
            try:
                replies = ShimClient(rt.socket_path, timeout=timeout).scan_batch(group)
            except (ProtocolError, OSError) as exc:
                err = f"Engine Pack {rt.pack_id} ({rt.kind}): {exc}"[:500]
                out.extend(self._result(ScanVerdict.ERROR, details=err) for _ in group)
                continue
            out.extend(self._from_reply(rt, r) for r in replies)
        return out

    def check_health(self) -> EngineHealth:
        rt, why = self._resolve()
        if rt is None:
            return EngineHealth(healthy=False, status="error", message=why)
        m = rt.manifest
        assert m is not None
        client = ShimClient(rt.socket_path, timeout=float(min(self.timeout_seconds, 30)))
        extra = {"pack_id": m.pack_id, "serial": m.serial, "runtime": rt.kind, "image_digest": m.image_digest}
        try:
            ver = client.call("version")
            h = client.call("health")
        except (ProtocolError, OSError) as exc:
            return EngineHealth(healthy=False, status="error", message=f"Engine Pack {m.pack_id} ({rt.kind}) not reachable: {exc}"[:500],
                                extra=extra)
        if ver.get("pack_id") and ver.get("pack_id") != m.pack_id:
            return EngineHealth(healthy=False, status="error", extra=extra,
                                message=f"the engine on this socket is pack '{ver.get('pack_id')}', not '{m.pack_id}'")
        if rt.expected_digest and ver.get("image_digest") != rt.expected_digest:
            return EngineHealth(healthy=False, status="error", extra=extra,
                                message=f"image digest mismatch: running {ver.get('image_digest') or 'unknown'}, signed {rt.expected_digest}")
        db_version = str(h.get("db_version") or m.db_version)
        built_raw = h.get("db_built_at") or m.db_built_at
        built = None
        age = None
        if built_raw:
            try:
                built = datetime.fromisoformat(str(built_raw))
                if built.tzinfo is None:
                    built = built.replace(tzinfo=timezone.utc)
                age = max(0.0, (datetime.now(timezone.utc) - built).total_seconds() / 3600.0)
            except ValueError:
                built = None
        if not h.get("healthy"):
            return EngineHealth(healthy=False, status="error", message=f"Engine Pack {m.pack_id}: {h.get('message', '')}"[:500],
                                db_version=db_version, db_updated_at=built, db_age_hours=age, extra=extra)
        if self.max_db_age_hours and age is not None and age > self.max_db_age_hours:
            return EngineHealth(healthy=False, status="degraded", db_version=db_version, db_updated_at=built, db_age_hours=age,
                                message=f"database is stale ({age:.1f}h old > {self.max_db_age_hours}h limit)", extra=extra)
        if self.max_db_age_hours and age is None:
            return EngineHealth(healthy=False, status="degraded", db_version=db_version, extra=extra,
                                message="signature age could not be determined")
        extra["engine_version"] = ver.get("engine_version", "")
        return EngineHealth(healthy=True, status="healthy", db_version=db_version, db_updated_at=built, db_age_hours=age,
                            message=f"Engine Pack {m.pack_id} serial {m.serial} ({rt.kind}) is healthy", extra=extra)

    def update_database(self) -> dict:
        h = self.check_health()
        return {"ok": h.healthy, "supported": False,
                "message": "An Engine Pack brings its engine and database together; a newer database comes as a new pack "
                           "from the central console.",
                "health": h.to_dict()}
