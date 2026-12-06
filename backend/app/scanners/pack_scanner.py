"""Engine Pack adapter (2.6): ``engine_type = "pack"``.

Returns the same ``ScanResult`` as every other engine, so the pipeline, the fail-closed rules,
``verdict.py`` and the results screens do not change. Fail-closed throughout: a pack whose manifest is not
signed by a trusted key, a runtime the manifest does not allow, a container whose image digest is not the
signed one, a shim that is not listening, crashes, times out or answers anything malformed – all ERROR.

Config (``config_json``): ``pack_id`` (an installed pack), ``runtime`` (``host`` | ``container``).
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from backend.app.enginepack import contract
from backend.app.enginepack.client import ShimClient
from backend.app.enginepack.protocol import ProtocolError
from backend.app.enginepack.runtime import EngineRuntime, runtime_for_pack, socket_allowed
from backend.app.scanners.base import BaseScanner, EngineHealth, ScanResult, ScanVerdict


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

    def scan_file(self, file_path: Path) -> ScanResult:
        rt, why = self._resolve()
        if rt is None:
            return self._result(ScanVerdict.ERROR, details=why)
        try:
            r = ShimClient(rt.socket_path, timeout=float(self.timeout_seconds)).scan(file_path)
        except (ProtocolError, OSError) as exc:
            # a crashed, stopped or confused engine is an error, never a clean file
            return self._result(ScanVerdict.ERROR, details=f"Engine Pack {rt.pack_id} ({rt.kind}): {exc}"[:500])
        verdict = {"clean": ScanVerdict.CLEAN, "infected": ScanVerdict.INFECTED}.get(r["verdict"], ScanVerdict.ERROR)
        db = r["db_version"] or (rt.manifest.db_version if rt.manifest else "")
        return self._result(verdict, r["threat"], r["details"], db, r["duration_ms"])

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
