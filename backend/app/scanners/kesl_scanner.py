"""Native Kaspersky Endpoint Security for Linux (KESL 11/12.x) Scanner Adapter."""

from __future__ import annotations

import os
import re
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

from backend.app.privileged import run_privileged
from backend.app.scanners.base import BaseScanner, EngineHealth, ScanResult, ScanVerdict


class KeslScanner(BaseScanner):
    """Interfaces with Kaspersky Endpoint Security for Linux via kesl-control."""

    # C7: the service account never gets kesl-control with arbitrary arguments. Unprivileged callers go
    # through the root helper (named operations kesl.info / kesl.scan / av.update), which only accepts
    # --app-info, --scan-file <file under the scratch dir> and the signature-update task.
    def _binary(self) -> str:
        return self.config.get("binary_path", "/opt/kaspersky/kesl/bin/kesl-control")

    def _run(self, op: str, args: list[str], timeout: float) -> tuple[int, str, str]:
        if os.geteuid() == 0:
            native = {"kesl.info": ["--app-info"], "kesl.scan": ["--scan-file"]}[op] + args
            proc = subprocess.run([self._binary()] + native, capture_output=True, text=True, timeout=timeout, shell=False)
            return proc.returncode, proc.stdout or "", proc.stderr or ""
        res = run_privileged(op, args, timeout=timeout)
        return res.returncode, res.stdout, res.stderr

    def _app_info(self) -> dict[str, str]:
        rc, out, err = self._run("kesl.info", [], timeout=30)
        info: dict[str, str] = {"_returncode": str(rc), "_raw": (out or err or "").strip()}
        for line in out.splitlines():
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

        # C2: positive parsing. CLEAN requires *explicit* evidence: return code 0, at least one scanned
        # object, an explicit "0 detected" counter and no scan errors. Anything else is an ERROR.
        scan_err_match = re.search(r"Scan errors\s*:\s*(\d+)", combined, re.IGNORECASE)
        scan_errors = int(scan_err_match.group(1)) if scan_err_match else 0

        scanned_match = re.search(r"Scanned objects\s*:\s*(\d+)", combined, re.IGNORECASE)
        scanned_objects = int(scanned_match.group(1)) if scanned_match else 0

        explicit_zero = any(
            (m := re.search(pat, combined, re.IGNORECASE)) is not None and int(m.group(1)) == 0
            for pat in count_patterns
        )

        if scan_errors > 0:
            return ScanVerdict.ERROR, "", f"KESL reported {scan_errors} scan error(s): {combined[:400]}"
        if returncode != 0:
            return ScanVerdict.ERROR, "", f"KESL returned code {returncode}: {combined[:400]}"
        if scanned_objects < 1:
            return ScanVerdict.ERROR, "", f"KESL did not report any scanned object: {combined[:400]}"
        if not explicit_zero:
            return ScanVerdict.ERROR, "", f"KESL output has no explicit detection counter: {combined[:400]}"
        return ScanVerdict.CLEAN, "", f"KESL clean ({scanned_objects} object(s) scanned, 0 detected)"

    def scan_file(self, file_path: Path) -> ScanResult:
        t0 = time.monotonic()
        # KESL 12.x syntax: kesl-control --scan-file <path> (does NOT take --action)
        try:
            rc, out, err = self._run("kesl.scan", [str(file_path)], timeout=self.timeout_seconds)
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
        combined = f"{out}\n{err}".strip()
        verdict, threat_name, details = self.parse_scan_output(rc, combined)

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
        binary = self._binary()
        if os.geteuid() == 0 and not (os.path.isfile(binary) and os.access(binary, os.X_OK)):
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
        if db_dt is None and self.max_db_age_hours > 0:
            # C2: an unknown signature date is not evidence of freshness.
            return EngineHealth(
                healthy=False,
                status="degraded",
                message=f"KESL database release date could not be determined ('{db_date_str or 'missing'}')",
                db_version=f"KESL {version} | DB {db_date_str}".strip(" |"),
            )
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
        try:
            res = run_privileged("av.update", ["kesl"], timeout=900)
            out = f"{res.stdout}\n{res.stderr}".strip()
            ok = res.ok
        except subprocess.TimeoutExpired:
            out = "به‌روزرسانی بانک ویروس KESL بعد از ۶۰۰ ثانیه هنوز تمام نشده و در پس‌زمینه ادامه دارد."
            ok = False
        except Exception as exc:
            out = f"KESL update error: {exc}"
            ok = False

        health = self.check_health()
        return {
            "ok": ok and health.healthy,
            "supported": True,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "message": "بانک ویروس Kaspersky KESL به‌روز شد" if ok else f"نتیجه به‌روزرسانی KESL: {out[:300]}",
            "output": out[:1000],
            "health": health.to_dict(),
        }
