"""Native Kaspersky Endpoint Security for Linux (KESL 11/12.x) Scanner Adapter."""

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
        for fmt in (
            "%Y-%m-%d %H:%M:%S",
            "%d.%m.%Y %H:%M:%S",
            "%Y-%m-%dT%H:%M:%SZ",
            "%Y-%m-%d %H:%M",
            "%m/%d/%Y %H:%M:%S",
        ):
            try:
                return datetime.strptime(raw_val.strip(), fmt).replace(tzinfo=timezone.utc)
            except ValueError:
                continue
        return None

    @staticmethod
    def parse_scan_output(returncode: int, combined: str) -> tuple[ScanVerdict, str, str]:
        """Parses KESL 11/12.5 `kesl-control --scan-file <path>` output into (verdict, threat_name, details)."""
        # KESL 12.5 format:
        #   Scanned objects                     : 1
        #   Total detected objects              : 1
        #   Infected objects and other objects  : 1
        #   Scan errors                         : 0
        count_patterns = [
            r"Total detected objects\s*:\s*(\d+)",
            r"Infected objects and other objects\s*:\s*(\d+)",
            r"Threats found\s*:\s*(\d+)",
            r"Detected threats\s*:\s*(\d+)",
            r"Infected objects\s*:\s*(\d+)",
        ]
        detected_count = 0
        for pat in count_patterns:
            m = re.search(pat, combined, re.IGNORECASE)
            if m:
                detected_count = max(detected_count, int(m.group(1)))

        threat_name_match = re.search(
            r"(?:Threat name|DetectName|Detected)\s*[:=]\s*([^\r\n]+)",
            combined,
            re.IGNORECASE,
        )

        if detected_count > 0 or threat_name_match or "EICAR-Test-File" in combined:
            threat_name = (
                threat_name_match.group(1).strip()
                if threat_name_match
                else ("EICAR-Test-File" if "EICAR" in combined else f"Kaspersky.Detected({detected_count or 1})")
            )
            return ScanVerdict.INFECTED, threat_name[:200], combined[:600]

        scan_err_match = re.search(r"Scan errors\s*:\s*(\d+)", combined, re.IGNORECASE)
        scan_errors = int(scan_err_match.group(1)) if scan_err_match else 0

        scanned_match = re.search(r"Scanned objects\s*:\s*(\d+)", combined, re.IGNORECASE)
        scanned_objects = int(scanned_match.group(1)) if scanned_match else -1

        if scan_errors > 0 and scanned_objects == 0:
            return ScanVerdict.ERROR, "", f"KESL scan error ({scan_errors}): {combined[:400]}"

        if returncode == 0 and (scanned_objects >= 0 or "Scanned objects" in combined):
            return ScanVerdict.CLEAN, "", "KESL clean (0 detected objects)"

        if returncode == 0:
            return ScanVerdict.CLEAN, "", "KESL clean"

        return ScanVerdict.ERROR, "", f"KESL returned code {returncode}: {combined[:400]}"

    def scan_file(self, file_path: Path) -> ScanResult:
        t0 = time.monotonic()
        # KESL 12.x syntax: kesl-control --scan-file <path> (does NOT take --action)
        cmd = self._prefix() + ["--scan-file", str(file_path)]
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
        verdict, threat_name, details = self.parse_scan_output(proc.returncode, combined)

        return ScanResult(
            engine_id=self.engine_id,
            engine_name=self.name,
            engine_type=self.engine_type,
            verdict=verdict,
            threat_name=threat_name,
            details=details,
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

    def update_database(self) -> dict:
        t0 = time.monotonic()
        helper = "/usr/local/bin/kiosk-mav-av-update"
        if os.path.isfile(helper) and os.access(helper, os.X_OK):
            cmd = [helper, "kesl"] if os.geteuid() == 0 else ["sudo", "-n", helper, "kesl"]
        else:
            cmd = self._prefix() + ["--start-task", "6", "-W"]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600, shell=False)
            out = f"{proc.stdout}\n{proc.stderr}".strip()
            ok = proc.returncode == 0
        except subprocess.TimeoutExpired:
            out = "آپدیت دیتابیس KESL در پس‌زمینه ادامه دارد (Timeout پس از 600 ثانیه)."
            ok = False
        except Exception as exc:
            out = f"KESL update error: {exc}"
            ok = False

        health = self.check_health()
        return {
            "ok": ok and health.healthy,
            "supported": True,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "message": "دیتابیس Kaspersky KESL با موفقیت بروزرسانی شد" if ok else f"نتیجه آپدیت KESL: {out[:300]}",
            "output": out[:1000],
            "health": health.to_dict(),
        }
