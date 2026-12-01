"""Pure-Python RFC 3507 ICAP Antivirus Client (Kaspersky KWTS, Symantec, ESET ICAP, C-ICAP)."""

from __future__ import annotations

import socket
import time
from pathlib import Path

from backend.app.scanners.base import BaseScanner, EngineHealth, ScanResult, ScanVerdict


class IcapScanner(BaseScanner):
    """Streams files over ICAP RESPMOD to enterprise ICAP AV appliances."""

    def _endpoint(self) -> tuple[str, int, str]:
        host = str(self.config.get("host", "127.0.0.1")).strip()
        port = int(self.config.get("port", 1344))
        service = str(self.config.get("service", "avscan")).lstrip("/")
        return host, port, service

    def _read_icap_headers(self, sock: socket.socket) -> tuple[str, dict[str, str], bytes]:
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
            if len(buf) > 131072:
                break
        head, _, rest = buf.partition(b"\r\n\r\n")
        lines = head.decode("utf-8", errors="replace").split("\r\n")
        status_line = lines[0] if lines else ""
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        return status_line, headers, rest

    def scan_file(self, file_path: Path) -> ScanResult:
        t0 = time.monotonic()
        host, port, service = self._endpoint()
        file_size = file_path.stat().st_size
        # Never put the (attacker-controlled) USB file name on the wire: CR/LF would inject ICAP headers.
        filename = "kiosk-mav-scan.bin"

        http_req = (
            f"GET /{filename} HTTP/1.1\r\n"
            f"Host: kiosk-mav.local\r\n"
            f"\r\n"
        ).encode("utf-8")
        http_res = (
            f"HTTP/1.1 200 OK\r\n"
            f"Content-Type: application/octet-stream\r\n"
            f"Content-Length: {file_size}\r\n"
            f"\r\n"
        ).encode("utf-8")

        res_hdr_offset = len(http_req)
        res_body_offset = len(http_req) + len(http_res)
        icap_hdr = (
            f"RESPMOD icap://{host}:{port}/{service} ICAP/1.0\r\n"
            f"Host: {host}:{port}\r\n"
            f"Allow: 204\r\n"
            f"Encapsulated: req-hdr=0, res-hdr={res_hdr_offset}, res-body={res_body_offset}\r\n"
            f"\r\n"
        ).encode("utf-8")

        try:
            with socket.create_connection((host, port), timeout=self.timeout_seconds) as sock:
                sock.settimeout(self.timeout_seconds)
                sock.sendall(icap_hdr + http_req + http_res)
                with file_path.open("rb") as handle:
                    while True:
                        chunk = handle.read(65536)
                        if not chunk:
                            break
                        sock.sendall(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
                sock.sendall(b"0\r\n\r\n")
                status_line, headers, rest = self._read_icap_headers(sock)
        except Exception as exc:
            return ScanResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                engine_type=self.engine_type,
                verdict=ScanVerdict.ERROR,
                details=f"ICAP connection error ({host}:{port}/{service}): {exc}",
                duration_ms=int((time.monotonic() - t0) * 1000),
                required=self.required,
            )

        elapsed = int((time.monotonic() - t0) * 1000)

        # Common enterprise ICAP threat headers (Kaspersky, Symantec, C-ICAP, ESET, Sophos)
        infection_hdr = (
            headers.get("x-infection-found")
            or headers.get("x-virus-id")
            or headers.get("x-threat-name")
            or headers.get("x-violations-found")
        )
        if infection_hdr:
            return ScanResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                engine_type=self.engine_type,
                verdict=ScanVerdict.INFECTED,
                threat_name=infection_hdr[:200],
                details=f"{status_line} | {infection_hdr}",
                duration_ms=elapsed,
                required=self.required,
            )

        # ICAP 204 No Modifications -> explicitly clean
        if status_line.startswith("ICAP/1.0 204"):
            return ScanResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                engine_type=self.engine_type,
                verdict=ScanVerdict.CLEAN,
                details="ICAP 204 No Modifications (Clean)",
                duration_ms=elapsed,
                required=self.required,
            )

        # ICAP 200 OK without infection header: check if embedded HTTP response is 403/blocked
        if status_line.startswith("ICAP/1.0 200"):
            rest_text = rest.decode("utf-8", errors="replace")
            if "HTTP/1.1 403" in rest_text or "HTTP/1.0 403" in rest_text or "VIRUS" in rest_text.upper():
                return ScanResult(
                    engine_id=self.engine_id,
                    engine_name=self.name,
                    engine_type=self.engine_type,
                    verdict=ScanVerdict.INFECTED,
                    threat_name="ICAP.Blocked.Threat",
                    details=rest_text[:300],
                    duration_ms=elapsed,
                    required=self.required,
                )
            # C2: a 200 means the appliance *modified* the response. Without explicit configuration
            # that this appliance echoes clean content with 200, it is not evidence of cleanliness.
            if self.config.get("treat_200_as_clean", False) and ("HTTP/1.1 200" in rest_text or "HTTP/1.0 200" in rest_text):
                return ScanResult(
                    engine_id=self.engine_id,
                    engine_name=self.name,
                    engine_type=self.engine_type,
                    verdict=ScanVerdict.CLEAN,
                    details="ICAP 200 with unmodified HTTP 200 (treat_200_as_clean)",
                    duration_ms=elapsed,
                    required=self.required,
                )
            return ScanResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                engine_type=self.engine_type,
                verdict=ScanVerdict.ERROR,
                details=f"ICAP 200 without verdict headers (ambiguous): {rest_text[:200]}",
                duration_ms=elapsed,
                required=self.required,
            )

        return ScanResult(
            engine_id=self.engine_id,
            engine_name=self.name,
            engine_type=self.engine_type,
            verdict=ScanVerdict.ERROR,
            details=f"Unexpected ICAP response: {status_line}",
            duration_ms=elapsed,
            required=self.required,
        )

    def check_health(self) -> EngineHealth:
        host, port, service = self._endpoint()
        req = (
            f"OPTIONS icap://{host}:{port}/{service} ICAP/1.0\r\n"
            f"Host: {host}:{port}\r\n"
            f"\r\n"
        ).encode("utf-8")
        try:
            with socket.create_connection((host, port), timeout=10) as sock:
                sock.settimeout(10)
                sock.sendall(req)
                status_line, headers, _ = self._read_icap_headers(sock)
            if " 200 " in status_line:
                istag = headers.get("istag", "").strip('"')
                svc = headers.get("service", "")
                return EngineHealth(
                    healthy=True,
                    status="healthy",
                    message=f"ICAP {service} responsive ({svc or 'OK'})",
                    db_version=istag or svc,
                )
            return EngineHealth(healthy=False, status="error", message=f"ICAP OPTIONS returned: {status_line}")
        except Exception as exc:
            return EngineHealth(healthy=False, status="error", message=f"ICAP unreachable: {exc}")
