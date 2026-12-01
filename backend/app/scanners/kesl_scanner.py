"""Native Kaspersky Endpoint Security for Linux (KESL) Scanner Adapter."""

from __future__ import annotations

import os
import re
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

from backend.app.scanners.base import BaseScanner, EngineHealth, ScanResult, ScanVerdict


class KeslScanner(BaseScanner):
    """Interfaces with Kaspersky Endpoint Security for Linux via kesl-control."""

    def _prefix(self) -> list[str]:
        binary = self.config.get("binary_path", "/usr/bin/kesl-control")
        if self.config.get("use_sudo", True) and os.geteuid() != 0:
            return ["sudo", "-n", binary]
        return [binary]

    def _app_info(self) -> dict[str, str]:
        cmd = self._prefix() + ["--app-info"]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20, shell=False)
        info: dict[str, str] = {"_returncode": str(proc.returncode), "_raw": (proc.stdout or proc.stderr or "").strip()}
        for line in (proc.stdout or "").splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                info[k.strip().lower()] = v.strip()
        return info

    def _parse_db_time(self, raw_val: str) -> datetime | None:
        if not raw_val:
            return None
        for fmt in ("%Y-%m-%d %H:%M:%S", "%d.%m.%Y %H:%M:%S", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d %H:%M"):
            try:
                return datetime.strptime(raw_val.strip(), fmt).replace(tzinfo=timezone.utc)
            except ValueError:
                continue
        return None

    def scan_file(self, file_path: Path) -> ScanResult:
        t0 = time.monotonic()
        action = self.config.get("scan_action", "Skip")
        cmd = self._prefix() + ["--scan-file", str(file_path), "--action", action]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                shell=False,
            )
        except subprocess.TimeoutExpired:
            return ScanResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                engine_type=self.engine_type,
                verdict=ScanVerdict.ERROR,
                details=f"KESL scan timed out after {self.timeout_seconds}s",
                duration_ms=int((time.monotonic() - t0) * 1000),
                required=self.required,
            )
        except Exception as exc:
            return ScanResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                engine_type=self.engine_type,
                verdict=ScanVerdict.ERROR,
                details=f"KESL invocation failed: {exc}",
                duration_ms=int((time.monotonic() - t0) * 1000),
                required=self.required,
            )

        elapsed = int((time.monotonic() - t0) * 1000)
        combined = f"{proc.stdout}\n{proc.stderr}".strip()

        # Parse KESL --scan-file summary output:
        # "Threats found: 1" or "Detected threats: 1" or "Infected objects: 1"
        threat_count_match = re.search(
            r"(?:Threats found|Detected threats|Infected objects)\s*:\s*(\d+)",
            combined,
            re.IGNORECASE,
        )
        threats_found = int(threat_count_match.group(1)) if threat_count_match else 0

        # Also check explicit threat line patterns in KESL output
        threat_name_match = re.search(
            r"(?:Threat name|DetectName|Detected)\s*[:=]\s*([^\r\n]+)",
            combined,
            re.IGNORECASE,
        )

        if threats_found > 0 or threat_name_match or "EICAR-Test-File" in combined:
            threat_name = (
                threat_name_match.group(1).strip()
                if threat_name_match
                else ("EICAR-Test-File" if "EICAR" in combined else "Kaspersky.Threat.Detected")
            )
            return ScanResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                engine_type=self.engine_type,
                verdict=ScanVerdict.INFECTED,
                threat_name=threat_name[:200],
                details=combined[:600],
                duration_ms=elapsed,
                required=self.required,
            )

        if proc.returncode == 0:
            return ScanResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                engine_type=self.engine_type,
                verdict=ScanVerdict.CLEAN,
                details="KESL clean (0 threats found)",
                duration_ms=elapsed,
                required=self.required,
            )

        return ScanResult(
            engine_id=self.engine_id,
            engine_name=self.name,
            engine_type=self.engine_type,
            verdict=ScanVerdict.ERROR,
            details=f"KESL returned code {proc.returncode}: {combined[:400]}",
            duration_ms=elapsed,
            required=self.required,
        )

    def check_health(self) -> EngineHealth:
        binary = self.config.get("binary_path", "/usr/bin/kesl-control")
        if not (os.path.isfile(binary) and os.access(binary, os.X_OK)):
            return EngineHealth(
                healthy=False,
                status="error",
                message=f"kesl-control binary not found at {binary}. Install Kaspersky Endpoint Security for Linux.",
            )
        try:
            info = self._app_info()
        except Exception as exc:
            return EngineHealth(healthy=False, status="error", message=f"kesl-control error: {exc}")

        if info.get("_returncode") != "0":
            return EngineHealth(
                healthy=False,
                status="error",
                message=f"KESL service not ready: {info.get('_raw', '')[:240]}",
            )

        version = info.get("version", "") or info.get("application version", "")
        db_date_str = (
            info.get("anti-virus databases release date", "")
            or info.get("last release date of databases", "")
            or info.get("databases release date", "")
        )
        license_status = info.get("license status", "") or info.get("key status", "")

        if license_status and any(bad in license_status.lower() for bad in ("expired", "missing", "blocked", "none")):
            return EngineHealth(
                healthy=False,
                status="error",
                message=f"KESL license invalid: {license_status}",
                db_version=f"KESL {version} | DB {db_date_str}".strip(" |"),
            )

        db_dt = self._parse_db_time(db_date_str)
        age_h: float | None = None
        if db_dt is not None:
            age_h = (datetime.now(timezone.utc) - db_dt).total_seconds() / 3600.0
            if self.max_db_age_hours > 0 and age_h > self.max_db_age_hours:
                return EngineHealth(
                    healthy=False,
                    status="degraded",
                    message=f"KESL databases are stale ({age_h:.1f}h old > {self.max_db_age_hours}h limit)",
                    db_version=f"KESL {version} | DB {db_date_str}".strip(" |"),
                    db_updated_at=db_dt,
                    db_age_hours=age_h,
                )

        return EngineHealth(
            healthy=True,
            status="healthy",
            message="Kaspersky Endpoint Security for Linux is healthy",
            db_version=f"KESL {version} | DB {db_date_str}".strip(" |"),
            db_updated_at=db_dt,
            db_age_hours=age_h,
        )
