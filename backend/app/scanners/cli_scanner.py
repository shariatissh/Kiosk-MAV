"""Hardened Parameterized CLI Antivirus Scanner (shell=False, path-validated)."""

from __future__ import annotations

import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any

from backend.app.scanners.base import BaseScanner, EngineHealth, ScanResult, ScanVerdict

ALLOWED_BINARY_PREFIXES = (
    "/usr/bin/",
    "/bin/",
    "/usr/local/bin/",
    "/usr/sbin/",
    "/sbin/",
    "/opt/",
)

# Optional extra prefix for automated test environments only (via env var)
def _is_allowed_binary(binary_path: str) -> bool:
    if not binary_path or not os.path.isabs(binary_path):
        return False
    resolved = os.path.realpath(binary_path)
    if any(resolved.startswith(prefix) for prefix in ALLOWED_BINARY_PREFIXES):
        return True
    if any(binary_path.startswith(prefix) for prefix in ALLOWED_BINARY_PREFIXES):
        return True
    extra = os.environ.get("KIOSK_MAV_EXTRA_BIN_DIR", "")
    if extra and resolved.startswith(os.path.realpath(extra)):
        return True
    return False


class CustomCliScanner(BaseScanner):
    """Runs any Linux CLI AV safely without invoking a shell."""

    def _build_cmd(self, file_path: Path) -> list[str]:
        binary = str(self.config.get("binary_path", "")).strip()
        if not _is_allowed_binary(binary):
            raise ValueError(
                f"Binary path '{binary}' is outside allowed system directories {ALLOWED_BINARY_PREFIXES}"
            )
        if not (os.path.isfile(binary) and os.access(binary, os.X_OK)):
            raise FileNotFoundError(f"Scanner binary not found or not executable: {binary}")

        raw_args = self.config.get("args", ["{file_path}"])
        if isinstance(raw_args, str):
            raw_args = [a.strip() for a in raw_args.split(",") if a.strip()]
        if not any("{file_path}" in str(a) for a in raw_args):
            raw_args = list(raw_args) + ["{file_path}"]

        substituted = [str(a).replace("{file_path}", str(file_path)) for a in raw_args]
        cmd = [binary] + substituted
        if self.config.get("use_sudo"):
            cmd = ["sudo", "-n"] + cmd
        return cmd

    def _parse_exit_codes(self, key: str, default: list[int]) -> set[int]:
        raw = self.config.get(key, default)
        if isinstance(raw, (int, str)):
            raw = [x.strip() for x in str(raw).split(",") if x.strip()]
        return {int(x) for x in raw}

    def scan_file(self, file_path: Path) -> ScanResult:
        t0 = time.monotonic()
        try:
            cmd = self._build_cmd(file_path)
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
                details=f"Scan timed out after {self.timeout_seconds}s",
                duration_ms=int((time.monotonic() - t0) * 1000),
                required=self.required,
            )
        except Exception as exc:
            return ScanResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                engine_type=self.engine_type,
                verdict=ScanVerdict.ERROR,
                details=f"Execution failed: {exc}",
                duration_ms=int((time.monotonic() - t0) * 1000),
                required=self.required,
            )

        elapsed = int((time.monotonic() - t0) * 1000)
        combined = f"{proc.stdout}\n{proc.stderr}".strip()
        clean_codes = self._parse_exit_codes("clean_exit_codes", [0])
        infected_codes = self._parse_exit_codes("infected_exit_codes", [1])

        if proc.returncode in infected_codes:
            threat = "Malware.Detected"
            pattern = self.config.get("threat_regex", "")
            if pattern:
                m = re.search(pattern, combined, re.IGNORECASE | re.MULTILINE)
                if m:
                    threat = (m.group(1) if m.groups() else m.group(0)).strip()
            return ScanResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                engine_type=self.engine_type,
                verdict=ScanVerdict.INFECTED,
                threat_name=threat[:200],
                details=combined[:500],
                duration_ms=elapsed,
                required=self.required,
            )

        if proc.returncode in clean_codes:
            return ScanResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                engine_type=self.engine_type,
                verdict=ScanVerdict.CLEAN,
                details="Clean",
                duration_ms=elapsed,
                required=self.required,
            )

        return ScanResult(
            engine_id=self.engine_id,
            engine_name=self.name,
            engine_type=self.engine_type,
            verdict=ScanVerdict.ERROR,
            details=f"Unexpected exit code {proc.returncode}: {combined[:400]}",
            duration_ms=elapsed,
            required=self.required,
        )

    def check_health(self) -> EngineHealth:
        binary = str(self.config.get("binary_path", "")).strip()
        if not _is_allowed_binary(binary):
            return EngineHealth(
                healthy=False,
                status="error",
                message=f"Binary path not in allowed directories: {binary}",
            )
        if not (os.path.isfile(binary) and os.access(binary, os.X_OK)):
            return EngineHealth(
                healthy=False,
                status="error",
                message=f"Binary not found or not executable: {binary}",
            )

        health_args = self.config.get("health_args") or []
        if isinstance(health_args, str):
            health_args = [a.strip() for a in health_args.split(",") if a.strip()]
        if not health_args:
            return EngineHealth(healthy=True, status="healthy", message="Binary present and executable")

        cmd = [binary] + [str(a) for a in health_args]
        if self.config.get("use_sudo"):
            cmd = ["sudo", "-n"] + cmd
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15, shell=False)
            out = (proc.stdout or proc.stderr or "").strip().splitlines()
            version = out[0][:180] if out else ""
            if proc.returncode == 0:
                return EngineHealth(healthy=True, status="healthy", message="Engine responsive", db_version=version)
            return EngineHealth(
                healthy=False,
                status="error",
                message=f"Health command returned {proc.returncode}: {version}",
            )
        except Exception as exc:
            return EngineHealth(healthy=False, status="error", message=f"Health check error: {exc}")

    def update_database(self) -> dict[str, Any]:
        update_args = self.config.get("update_args") or []
        if isinstance(update_args, str):
            update_args = [a.strip() for a in update_args.split(",") if a.strip()]
        if not update_args:
            return super().update_database()
        binary = str(self.config.get("binary_path", "")).strip()
        if not _is_allowed_binary(binary):
            return {"ok": False, "supported": True, "message": f"Disallowed binary path: {binary}"}
        cmd = [binary] + [str(a) for a in update_args]
        if self.config.get("use_sudo"):
            cmd = ["sudo", "-n"] + cmd
        t0 = time.monotonic()
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300, shell=False)
            out = f"{proc.stdout}\n{proc.stderr}".strip()
            ok = proc.returncode == 0
        except Exception as exc:
            out = str(exc)
            ok = False
        health = self.check_health()
        return {
            "ok": ok and health.healthy,
            "supported": True,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "message": "دیتابیس موتور بروزرسانی شد" if ok else f"خطا در بروزرسانی: {out[:300]}",
            "output": out[:1000],
            "health": health.to_dict(),
        }
