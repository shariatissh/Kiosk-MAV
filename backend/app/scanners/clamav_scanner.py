"""Native ClamAV Scanner (clamd Unix/TCP INSTREAM + clamdscan CLI + DB freshness)."""

from __future__ import annotations

import os
import socket
import struct
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

from backend.app.scanners.base import BaseScanner, EngineHealth, ScanResult, ScanVerdict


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

    def _db_freshness(self) -> tuple[str, datetime | None, float | None]:
        db_dir = Path(self.config.get("db_dir", "/var/lib/clamav"))
        latest_mtime: float | None = None
        for fname in ("daily.cld", "daily.cvd", "main.cld", "main.cvd", "bytecode.cld", "bytecode.cvd"):
            fp = db_dir / fname
            if fp.exists():
                mt = fp.stat().st_mtime
                if latest_mtime is None or mt > latest_mtime:
                    latest_mtime = mt

        version = ""
        try:
            with self._connect_clamd() as sock:
                sock.sendall(b"zVERSION\0")
                data = sock.recv(1024).decode("utf-8", errors="replace").strip("\x00\r\n ")
                version = data
        except Exception:
            pass

        if latest_mtime is not None:
            dt = datetime.fromtimestamp(latest_mtime, tz=timezone.utc)
            age_h = (datetime.now(timezone.utc) - dt).total_seconds() / 3600.0
            return version, dt, age_h
        return version, None, None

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
        if raw.endswith("OK"):
            return ScanResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                engine_type=self.engine_type,
                verdict=ScanVerdict.CLEAN,
                details=raw,
                duration_ms=elapsed,
                required=self.required,
            )
        if raw.endswith("FOUND"):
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
        mode = self.config.get("mode", "socket")
        if mode in ("socket", "tcp"):
            return self._scan_via_socket(file_path)
        return self._scan_via_cli(file_path)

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
        helper = "/usr/local/bin/kiosk-mav-av-update"
        if os.path.isfile(helper) and os.access(helper, os.X_OK):
            cmd = [helper, "clamav"] if os.geteuid() == 0 else ["sudo", "-n", helper, "clamav"]
        else:
            cmd = ["/usr/bin/freshclam"]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300, shell=False)
            out = (proc.stdout or proc.stderr or "").strip()
            ok = proc.returncode == 0
        except Exception as exc:
            out = f"ClamAV update error: {exc}"
            ok = False

        health = self.check_health()
        return {
            "ok": ok and health.healthy,
            "supported": True,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "message": "دیتابیس ClamAV با موفقیت بروزرسانی شد" if ok else f"خطا در آپدیت ClamAV: {out[:300]}",
            "output": out[:1000],
            "health": health.to_dict(),
        }
