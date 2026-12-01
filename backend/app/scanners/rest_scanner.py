"""Configurable HTTP REST API Antivirus / Sandbox Scanner."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import httpx

from backend.app.scanners.base import BaseScanner, EngineHealth, ScanResult, ScanVerdict


def _extract_nested(data: Any, dotted_key: str) -> Any:
    if not dotted_key:
        return None
    cur = data
    for part in dotted_key.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


class RestApiScanner(BaseScanner):
    """Uploads files to an internal REST AV gateway or sandbox API."""

    def _headers(self) -> dict[str, str]:
        hdrs: dict[str, str] = {}
        name = str(self.config.get("auth_header_name", "")).strip()
        val = str(self.config.get("auth_header_value", "")).strip()
        if name and val:
            hdrs[name] = val
        return hdrs

    def scan_file(self, file_path: Path) -> ScanResult:
        t0 = time.monotonic()
        scan_url = str(self.config.get("scan_url", "")).strip()
        if not scan_url:
            return ScanResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                engine_type=self.engine_type,
                verdict=ScanVerdict.ERROR,
                details="scan_url is not configured",
                required=self.required,
            )

        file_field = str(self.config.get("file_field", "file")).strip() or "file"
        verify_tls = bool(self.config.get("verify_tls", True))

        try:
            with file_path.open("rb") as handle:
                files = {file_field: ("kiosk-mav-scan.bin", handle, "application/octet-stream")}
                with httpx.Client(verify=verify_tls, timeout=self.timeout_seconds) as client:
                    resp = client.post(scan_url, headers=self._headers(), files=files)
            resp.raise_for_status()
            payload = resp.json()
        except Exception as exc:
            return ScanResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                engine_type=self.engine_type,
                verdict=ScanVerdict.ERROR,
                details=f"REST scan request failed: {exc}",
                duration_ms=int((time.monotonic() - t0) * 1000),
                required=self.required,
            )

        elapsed = int((time.monotonic() - t0) * 1000)
        infected_key = str(self.config.get("infected_json_key", "infected"))
        threat_key = str(self.config.get("threat_json_key", "threat"))

        _missing = object()
        infected_val = _extract_nested(payload, infected_key) if isinstance(payload, dict) else _missing
        if infected_val is None:
            infected_val = _missing
        # C2: positive parsing. The verdict key must be present and unambiguous.
        if isinstance(infected_val, bool):
            state = "infected" if infected_val else "clean"
        elif isinstance(infected_val, (int, float)) and infected_val in (0, 1):
            state = "infected" if infected_val == 1 else "clean"
        elif isinstance(infected_val, str) and infected_val.strip().lower() in ("true", "1", "infected", "yes", "malicious"):
            state = "infected"
        elif isinstance(infected_val, str) and infected_val.strip().lower() in ("false", "0", "clean", "no", "benign"):
            state = "clean"
        else:
            return ScanResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                engine_type=self.engine_type,
                verdict=ScanVerdict.ERROR,
                details=f"REST response has no unambiguous '{infected_key}' verdict: {str(payload)[:300]}",
                duration_ms=elapsed,
                required=self.required,
            )

        if state == "infected":
            threat = str(_extract_nested(payload, threat_key) or "REST.Malware.Detected")
            return ScanResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                engine_type=self.engine_type,
                verdict=ScanVerdict.INFECTED,
                threat_name=threat[:200],
                details=str(payload)[:400],
                duration_ms=elapsed,
                required=self.required,
            )

        return ScanResult(
            engine_id=self.engine_id,
            engine_name=self.name,
            engine_type=self.engine_type,
            verdict=ScanVerdict.CLEAN,
            details="REST API reported clean",
            duration_ms=elapsed,
            required=self.required,
        )

    def check_health(self) -> EngineHealth:
        health_url = str(self.config.get("health_url", "")).strip() or str(self.config.get("scan_url", "")).strip()
        if not health_url:
            return EngineHealth(healthy=False, status="error", message="No health_url or scan_url configured")
        verify_tls = bool(self.config.get("verify_tls", True))
        try:
            with httpx.Client(verify=verify_tls, timeout=10.0) as client:
                resp = client.get(health_url, headers=self._headers())
            if resp.status_code < 400:
                return EngineHealth(healthy=True, status="healthy", message=f"REST endpoint HTTP {resp.status_code}")
            return EngineHealth(healthy=False, status="error", message=f"REST health HTTP {resp.status_code}")
        except Exception as exc:
            return EngineHealth(healthy=False, status="error", message=f"REST health error: {exc}")
