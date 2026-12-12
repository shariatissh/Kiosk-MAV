"""Hardened Parameterized CLI Antivirus Scanner (shell=False, path-validated)."""

from __future__ import annotations

import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any

from backend.app.scanners.base import BaseScanner, EngineHealth, ScanResult, ScanVerdict

# C7: exact-path allowlist instead of directory prefixes. A prefix list such as "/usr/bin/" allowed
# /usr/bin/python3, /usr/bin/bash, /usr/bin/find ... i.e. arbitrary code execution through the admin UI.
BUILTIN_SCANNER_BINARIES: frozenset[str] = frozenset(
    {
        "/usr/bin/clamdscan",
        "/usr/bin/clamscan",
        "/usr/bin/yara",
        "/usr/bin/mdatp",
        "/opt/eset/efs/sbin/cls/cls",
        "/opt/eset/efs/bin/odscan",
        "/opt/eset/eea/sbin/cls/cls",  # 2.8.2: ESET Endpoint Antivirus for Linux
        "/opt/eset/eea/bin/odscan",
        "/usr/local/bin/avscanner",
        "/opt/sophos-spl/plugins/av/bin/avscanner",
        "/opt/bitdefender-security-tools/bin/bduitool",
        "/opt/bitdefender-security-tools/bin/bdscan",
        "/opt/drweb.com/bin/drweb-ctl",
        "/opt/f-secure/linuxsecurity/bin/fsscan",
    }
)
ALLOWLIST_FILE = Path("/etc/kiosk-mav/allowed-scanner-binaries")
INTERPRETER_NAME_RE = re.compile(
    r"^(python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|node(js)?|php[0-9.]*|lua[0-9.]*|tclsh.*|wish.*|java|"
    r"(ba|da|z|k|c|tc|fi|a)?sh|busybox|env|awk|gawk|mawk|nawk|sed|find|xargs|sudo|su|doas|pkexec|"
    r"socat|nc|ncat|netcat|curl|wget|ssh|scp|rsync|tar|dd|vim?|nano|less|more|man|git|make|gdb|strace|"
    r"systemd-run|nohup|setsid|timeout|nice|ionice|chroot|unshare|nsenter|script|expect)$"
)


def _admin_allowlist() -> set[str]:
    try:
        st = ALLOWLIST_FILE.stat()
        if st.st_uid != 0 or (st.st_mode & 0o022):
            return set()  # ignore a tampered/writable allowlist
        return {
            line.strip()
            for line in ALLOWLIST_FILE.read_text(encoding="utf-8").splitlines()
            if line.strip().startswith("/") and not line.strip().startswith("#")
        }
    except OSError:
        return set()


def _dev_extra_dir() -> str:
    from backend.app.config import is_dev_mode

    extra = os.environ.get("KIOSK_MAV_EXTRA_BIN_DIR", "")
    return os.path.realpath(extra) if (extra and is_dev_mode()) else ""


def binary_rejection_reason(binary_path: str) -> str | None:
    """Returns None when the binary may be executed, otherwise a human-readable reason."""
    if not binary_path or not os.path.isabs(binary_path):
        return "Scanner binary must be an absolute path"
    resolved = os.path.realpath(binary_path)
    extra = _dev_extra_dir()
    if extra and resolved.startswith(extra + os.sep):
        return None  # development/test fixtures only
    allowed = BUILTIN_SCANNER_BINARIES | _admin_allowlist()
    if binary_path not in allowed and resolved not in allowed:
        return (
            f"'{binary_path}' is not in the scanner allowlist. Add the exact path to {ALLOWLIST_FILE} "
            "(root-owned, one path per line) on the appliance."
        )
    if INTERPRETER_NAME_RE.match(os.path.basename(resolved)):
        return f"'{binary_path}' resolves to a general-purpose interpreter/tool ({resolved}) and is forbidden"
    try:
        st = os.stat(resolved)
        if st.st_uid != 0 or (st.st_mode & 0o022):
            return f"'{resolved}' must be owned by root and not group/world-writable"
        with open(resolved, "rb") as handle:
            if handle.read(2) == b"#!":
                return f"'{resolved}' is a script; only compiled vendor scanner binaries are allowed"
    except OSError as exc:
        return f"Cannot inspect '{resolved}': {exc}"
    return None


def _is_allowed_binary(binary_path: str) -> bool:
    return binary_rejection_reason(binary_path) is None


class CustomCliScanner(BaseScanner):
    """Runs any Linux CLI AV safely without invoking a shell."""

    def _build_cmd(self, file_path: Path) -> list[str]:
        binary = str(self.config.get("binary_path", "")).strip()
        reason = binary_rejection_reason(binary)
        if reason:
            raise ValueError(reason)
        if not (os.path.isfile(binary) and os.access(binary, os.X_OK)):
            raise FileNotFoundError(f"Scanner binary not found or not executable: {binary}")

        raw_args = self.config.get("args", ["{file_path}"])
        if isinstance(raw_args, str):
            raw_args = [a.strip() for a in raw_args.split(",") if a.strip()]
        if not any("{file_path}" in str(a) for a in raw_args):
            raw_args = list(raw_args) + ["{file_path}"]

        substituted = [str(a).replace("{file_path}", str(file_path)) for a in raw_args]
        # Placeholders must not smuggle options: forbid args that become empty or contain NUL/newlines.
        for arg in substituted:
            if "\x00" in arg or "\n" in arg:
                raise ValueError("Scanner arguments must not contain NUL or newline characters")
        return [binary] + substituted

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
        reason = binary_rejection_reason(binary)
        if reason:
            return EngineHealth(healthy=False, status="error", message=reason)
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
        reason = binary_rejection_reason(binary)
        if reason:
            return {"ok": False, "supported": True, "message": reason}
        cmd = [binary] + [str(a) for a in update_args]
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
            "message": "بانک ویروس به‌روز شد" if ok else f"به‌روزرسانی انجام نشد:  {out[:300]}",
            "output": out[:1000],
            "health": health.to_dict(),
        }
