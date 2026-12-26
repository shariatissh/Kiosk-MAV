"""Native ClamAV Scanner (clamd Unix/TCP INSTREAM + clamdscan CLI + DB freshness)."""

from __future__ import annotations

import os
import re
import socket
import struct
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

from backend.app.privileged import run_privileged
from backend.app.scanners.base import BaseScanner, EngineHealth, ScanResult, ScanVerdict

# 2.17: libclamav cannot scan a file of 2 GiB or more, whatever clamd.conf says: it answers "OK" without looking at
# it. Measured with ClamAV 1.5.5: a test signature is found in a 1900 MB file and not in a 2100 MB one.
CLAMAV_MAX_BYTES = 2 * 1024**3 - 2
# With "AlertExceedsMax yes" clamd names the limit it hit instead of answering "OK".
CLAMAV_LIMIT_PREFIX = "Heuristics.Limits.Exceeded"
# clamd's default MaxScanTime is 120 s; a daemon without AlertExceedsMax answers "OK" when it gives up there.
CLAMAV_SILENT_TIMEOUT_MS = 115_000


def clamav_limit_hit(threat: str) -> bool:
    return threat.startswith(CLAMAV_LIMIT_PREFIX)


def clamd_reports_limits(conf: str | Path = "/etc/clamav/clamd.conf") -> bool:
    """True when this clamd.conf makes clamd say so when it did not scan a file completely."""
    try:
        lines = Path(conf).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return False
    return any(re.match(r"^\s*AlertExceedsMax\s+(yes|true|1)\b", ln, re.IGNORECASE) for ln in lines)


class ClamAvScanner(BaseScanner):
    """Native ClamAV adapter supporting socket, TCP, and CLI modes."""

    def _connect_clamd(self) -> socket.socket:
        mode = self.config.get("mode", "socket")
        if mode == "tcp":
            host = self.config.get("tcp_host", "127.0.0.1")
            port = int(self.config.get("tcp_port", 3310))
            sock = socket.create_connection((host, port), timeout=self.timeout_seconds)
            return sock
        sock_path = self.config.get("socket_path", "/var/run/clamav/clamd.ctl")
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout_seconds)
        sock.connect(sock_path)
        return sock

    def _db_headers(self) -> dict[str, dict]:
        """2.3.3: version and build time from the headers of the database files the kiosk can see."""
        from backend.app.scanners.updates import clamav_active_dir, read_cvd_header

        db_dir = clamav_active_dir(Path(self.config.get("db_dir", "/var/lib/clamav")))
        out: dict[str, dict] = {}
        for base in ("main", "daily", "bytecode"):
            for ext in ("cld", "cvd"):
                fp = db_dir / f"{base}.{ext}"
                if not fp.exists():
                    continue
                h = read_cvd_header(fp)
                if h and (base not in out or h["version"] > out[base]["version"]):
                    out[base] = h
        return out

    def _clamd_version(self) -> str:
        """clamd's VERSION reply, or "" if clamd refuses it. clamd answers "COMMAND UNAVAILABLE" when
        clamd.conf has "EnableVersionCommand no"; that text used to be shown as the database version."""
        try:
            with self._connect_clamd() as sock:
                sock.sendall(b"zVERSION\0")
                data = sock.recv(1024).decode("utf-8", errors="replace").strip("\x00\r\n ")
        except Exception:
            return ""
        return data if data.startswith("ClamAV ") else ""

    def _db_freshness(self) -> tuple[str, datetime | None, float | None]:
        from backend.app.scanners.updates import clamav_active_dir

        db_dir = clamav_active_dir(Path(self.config.get("db_dir", "/var/lib/clamav")))
        latest_mtime: float | None = None
        for fname in ("daily.cld", "daily.cvd", "main.cld", "main.cvd", "bytecode.cld", "bytecode.cvd"):
            fp = db_dir / fname
            if fp.exists():
                mt = fp.stat().st_mtime
                if latest_mtime is None or mt > latest_mtime:
                    latest_mtime = mt

        version = self._clamd_version()
        heads = self._db_headers()
        if not version and heads:
            # same shape as clamd's own reply: "ClamAV <engine>/<daily version>/<daily date>"
            daily = heads.get("daily") or next(iter(heads.values()))
            built = daily.get("built")
            version = f"ClamAV DB/{daily['version']}" + (f"/{built.strftime('%a %b %d %H:%M:%S %Y')}" if built else "")

        # the age of the signatures is the build time of the newest database (daily) when its header is
        # readable: a file copied or rewritten later must not look fresh. The file time is the fallback.
        built_times = [h["built"] for h in heads.values() if h.get("built")]
        if built_times:
            dt = max(built_times)
            age_h = max(0.0, (datetime.now(timezone.utc) - dt).total_seconds() / 3600.0)
            return version, dt, age_h
        if latest_mtime is not None:
            dt = datetime.fromtimestamp(latest_mtime, tz=timezone.utc)
            age_h = (datetime.now(timezone.utc) - dt).total_seconds() / 3600.0
            return version, dt, age_h
        return version, None, None

    @staticmethod
    def _parse_version_date(version: str) -> tuple[datetime | None, float | None]:
        """clamd VERSION reply: 'ClamAV 1.3.1/27450/Mon Nov 30 08:23:45 2026' -> signature date."""
        parts = version.split("/")
        if len(parts) >= 3:
            try:
                dt = datetime.strptime(parts[2].strip(), "%a %b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc)
                return dt, (datetime.now(timezone.utc) - dt).total_seconds() / 3600.0
            except ValueError:
                pass
        return None, None

    def _scan_via_socket(self, file_path: Path) -> ScanResult:
        t0 = time.monotonic()
        chunk_size = 1024 * 1024  # 1MB streaming chunks
        try:
            with self._connect_clamd() as sock:
                sock.sendall(b"zINSTREAM\0")
                with file_path.open("rb") as handle:
                    while True:
                        chunk = handle.read(chunk_size)
                        if not chunk:
                            break
                        sock.sendall(struct.pack("!I", len(chunk)) + chunk)
                sock.sendall(struct.pack("!I", 0))
                chunks = []
                while True:
                    resp = sock.recv(4096)
                    if not resp:
                        break
                    chunks.append(resp)
                    if b"\0" in resp or b"\n" in resp:
                        break
                raw = b"".join(chunks).decode("utf-8", errors="replace").strip("\x00\r\n ")
        except Exception as exc:
            return ScanResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                engine_type=self.engine_type,
                verdict=ScanVerdict.ERROR,
                details=f"clamd communication error: {exc}",
                duration_ms=int((time.monotonic() - t0) * 1000),
                required=self.required,
            )

        elapsed = int((time.monotonic() - t0) * 1000)
        if raw == "stream: OK":
            return ScanResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                engine_type=self.engine_type,
                verdict=ScanVerdict.CLEAN,
                details=raw,
                duration_ms=elapsed,
                required=self.required,
            )
        if raw.startswith("stream:") and raw.endswith(" FOUND"):
            # Format: "stream: Eicar-Signature FOUND"
            body = raw.rsplit("FOUND", 1)[0].strip()
            threat = body.split(":", 1)[-1].strip() if ":" in body else body
            return ScanResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                engine_type=self.engine_type,
                verdict=ScanVerdict.INFECTED,
                threat_name=threat,
                details=raw,
                duration_ms=elapsed,
                required=self.required,
            )
        return ScanResult(
            engine_id=self.engine_id,
            engine_name=self.name,
            engine_type=self.engine_type,
            verdict=ScanVerdict.ERROR,
            details=f"Unexpected clamd response: {raw}",
            duration_ms=elapsed,
            required=self.required,
        )

    def _scan_via_cli(self, file_path: Path) -> ScanResult:
        t0 = time.monotonic()
        binary = self.config.get("binary_path", "/usr/bin/clamdscan")
        cmd = [binary, "--no-summary", "--fdpass", str(file_path)]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                shell=False,
            )
        except Exception as exc:
            return ScanResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                engine_type=self.engine_type,
                verdict=ScanVerdict.ERROR,
                details=f"clamdscan error: {exc}",
                duration_ms=int((time.monotonic() - t0) * 1000),
                required=self.required,
            )
        elapsed = int((time.monotonic() - t0) * 1000)
        out = f"{proc.stdout}\n{proc.stderr}".strip()
        if proc.returncode == 0:
            return ScanResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                engine_type=self.engine_type,
                verdict=ScanVerdict.CLEAN,
                details="OK",
                duration_ms=elapsed,
                required=self.required,
            )
        if proc.returncode == 1:
            threat = "ClamAV.Malware"
            for line in out.splitlines():
                if "FOUND" in line:
                    part = line.rsplit("FOUND", 1)[0]
                    threat = part.split(":", 1)[-1].strip()
                    break
            return ScanResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                engine_type=self.engine_type,
                verdict=ScanVerdict.INFECTED,
                threat_name=threat,
                details=out[:400],
                duration_ms=elapsed,
                required=self.required,
            )
        return ScanResult(
            engine_id=self.engine_id,
            engine_name=self.name,
            engine_type=self.engine_type,
            verdict=ScanVerdict.ERROR,
            details=f"clamdscan exit {proc.returncode}: {out[:300]}",
            duration_ms=elapsed,
            required=self.required,
        )

    def scan_file(self, file_path: Path) -> ScanResult:
        try:
            size = file_path.stat().st_size
        except OSError:
            size = 0  # the scan itself reports the unreadable file
        if size >= CLAMAV_MAX_BYTES:
            return self.not_fully_scanned("ClamAV cannot scan files of 2 GB or more")
        mode = self.config.get("mode", "socket")
        r = self._scan_via_socket(file_path) if mode in ("socket", "tcp") else self._scan_via_cli(file_path)
        if r.verdict == ScanVerdict.INFECTED and clamav_limit_hit(r.threat_name):
            return self.not_fully_scanned(f"ClamAV stopped at one of its limits ({r.threat_name})", r.duration_ms)
        if (r.verdict == ScanVerdict.CLEAN and r.duration_ms >= CLAMAV_SILENT_TIMEOUT_MS
                and not clamd_reports_limits(self.config.get("clamd_conf", "/etc/clamav/clamd.conf"))):
            return self.not_fully_scanned("ClamAV probably stopped at its time limit (MaxScanTime)", r.duration_ms)
        return r

    def check_health(self) -> EngineHealth:
        mode = self.config.get("mode", "socket")
        if mode in ("socket", "tcp"):
            try:
                with self._connect_clamd() as sock:
                    sock.sendall(b"zPING\0")
                    pong = sock.recv(64).decode("utf-8", errors="replace").strip("\x00\r\n ")
                if pong != "PONG":
                    return EngineHealth(healthy=False, status="error", message=f"Unexpected PING reply: {pong}")
            except Exception as exc:
                return EngineHealth(healthy=False, status="error", message=f"clamd unreachable: {exc}")
        else:
            binary = self.config.get("binary_path", "/usr/bin/clamdscan")
            if not (os.path.isfile(binary) and os.access(binary, os.X_OK)):
                return EngineHealth(healthy=False, status="error", message=f"Binary missing: {binary}")

        version, dt, age_h = self._db_freshness()
        if dt is None and self.max_db_age_hours > 0 and mode not in ("tcp",):
            # C2: no signature files visible means freshness is unknown -> not healthy.
            return EngineHealth(
                healthy=False,
                status="degraded",
                message=f"ClamAV signature files not found in {self.config.get('db_dir', '/var/lib/clamav')}",
                db_version=version,
            )
        if dt is None and mode == "tcp" and version:
            dt, age_h = self._parse_version_date(version)
        if dt is None and self.max_db_age_hours > 0:
            return EngineHealth(
                healthy=False,
                status="degraded",
                message="ClamAV signature age could not be determined",
                db_version=version,
            )
        if age_h is not None and self.max_db_age_hours > 0 and age_h > self.max_db_age_hours:
            return EngineHealth(
                healthy=False,
                status="degraded",
                message=f"ClamAV database is stale ({age_h:.1f}h old > {self.max_db_age_hours}h limit)",
                db_version=version,
                db_updated_at=dt,
                db_age_hours=age_h,
            )
        return EngineHealth(
            healthy=True,
            status="healthy",
            message="ClamAV daemon healthy and up-to-date",
            db_version=version,
            db_updated_at=dt,
            db_age_hours=age_h,
        )

    def update_database(self) -> dict:
        t0 = time.monotonic()
        try:
            res = run_privileged("av.update", ["clamav"], timeout=600)
            out = (res.stdout or res.stderr or "").strip()
            ok = res.ok
        except Exception as exc:
            out = f"ClamAV update error: {exc}"
            ok = False

        health = self.check_health()
        return {
            "ok": ok and health.healthy,
            "supported": True,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "message": "بانک ویروس ClamAV به‌روز شد" if ok else f"به‌روزرسانی ClamAV انجام نشد:  {out[:300]}",
            "output": out[:1000],
            "health": health.to_dict(),
        }
