"""Kiosk-side client for the shim protocol ``kmav-shim/1`` (see ``protocol.py``).

Every failure raises ``ProtocolError`` or ``OSError``; ``PackScanner`` turns both into an ERROR verdict.
Nothing here can produce "clean" unless the shim answered a complete, well-formed "clean".
"""

from __future__ import annotations

import os
import secrets
import socket
import time
from pathlib import Path
from typing import Any

from backend.app.enginepack import protocol as P

CHUNK = 256 * 1024


class ShimClient:
    def __init__(self, socket_path: str, timeout: float = 300.0) -> None:
        self.socket_path = socket_path
        self.timeout = timeout

    def _connect(self, timeout: float) -> socket.socket:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect(self.socket_path)
        except Exception:
            sock.close()
            raise
        return sock

    def call(self, op: str, timeout: float | None = None) -> dict[str, Any]:
        """health / version / reload."""
        if op not in P.OPS or op in ("scan", "scan_batch"):
            raise ValueError(op)
        with self._connect(timeout or min(self.timeout, 30.0)) as sock:
            P.send_json(sock, {"op": op, "id": secrets.token_hex(6)}, P.MAX_HEADER)
            reply = P.recv_json(sock, P.MAX_REPLY)
        if reply.get("ok") is not True:
            raise P.ProtocolError(str(reply.get("message") or reply.get("details") or f"{op} refused")[:300])
        return reply

    def scan(self, file_path: Path) -> dict[str, Any]:
        """Streams the file and returns the validated reply (verdict, threat, details, db_version, duration_ms)."""
        size = file_path.stat().st_size
        t0 = time.monotonic()
        deadline = t0 + self.timeout
        with self._connect(self.timeout) as sock, file_path.open("rb") as fh:
            P.send_json(sock, {"op": "scan", "id": secrets.token_hex(6), "size": size,
                               "name": os.path.basename(str(file_path))[:200]}, P.MAX_HEADER)
            sent = 0
            try:
                while True:
                    chunk = fh.read(CHUNK)
                    if not chunk:
                        break
                    if time.monotonic() > deadline:
                        raise P.ProtocolError(f"scan timed out after {int(self.timeout)} s")
                    P.send_chunk(sock, chunk)
                    sent += len(chunk)
                if sent != size:
                    raise P.ProtocolError("the file changed while it was being sent")
                P.send_chunk(sock, b"")
            except (BrokenPipeError, ConnectionResetError):
                # the shim stopped reading: it may have answered why (file over its limit, engine busy);
                # whatever it said, a scan that was not received completely can only be an error
                sock.settimeout(5.0)
                early = P.recv_json(sock, P.MAX_REPLY)
                if early.get("verdict") != "error":
                    raise P.ProtocolError("the engine stopped reading the file") from None
                return {"verdict": "error", "threat": "", "details": str(early.get("details") or "")[:1000],
                        "db_version": "", "duration_ms": int((time.monotonic() - t0) * 1000)}
            sock.settimeout(max(1.0, deadline - time.monotonic()))
            reply = P.recv_json(sock, P.MAX_REPLY)
        verdict = reply.get("verdict")
        if reply.get("ok") is not True or verdict not in P.VERDICTS:
            raise P.ProtocolError(str(reply.get("details") or "the engine gave no valid verdict")[:300])
        threat = reply.get("threat") or ""
        if not isinstance(threat, str):
            raise P.ProtocolError("invalid threat name")
        if verdict == "infected" and not threat.strip():
            threat = "unnamed threat"
        return {"verdict": verdict, "threat": threat[:256], "details": str(reply.get("details") or "")[:1000],
                "db_version": str(reply.get("db_version") or "")[:255],
                "duration_ms": int((time.monotonic() - t0) * 1000)}

    def scan_batch(self, paths: list[Path]) -> list[dict[str, Any]]:
        """2.10.3: several files in one request (``scan_batch``), so the engine starts once for all of them.
        Returns one validated result per path, in order. Raises like ``scan`` when anything goes wrong: then
        none of the files has a verdict."""
        sizes = [p.stat().st_size for p in paths]
        t0 = time.monotonic()
        deadline = t0 + self.timeout
        files = [{"size": s, "name": os.path.basename(str(p))[:200]} for p, s in zip(paths, sizes, strict=True)]
        with self._connect(self.timeout) as sock:
            P.send_json(sock, {"op": "scan_batch", "id": secrets.token_hex(6), "files": files}, P.MAX_BATCH_HEADER)
            try:
                for path, size in zip(paths, sizes, strict=True):
                    sent = 0
                    with path.open("rb") as fh:
                        while True:
                            chunk = fh.read(CHUNK)
                            if not chunk:
                                break
                            if time.monotonic() > deadline:
                                raise P.ProtocolError(f"scan timed out after {int(self.timeout)} s")
                            P.send_chunk(sock, chunk)
                            sent += len(chunk)
                    if sent != size:
                        raise P.ProtocolError("a file changed while it was being sent")
                    P.send_chunk(sock, b"")
            except (BrokenPipeError, ConnectionResetError):
                sock.settimeout(5.0)
                early = P.recv_json(sock, P.MAX_REPLY)
                raise P.ProtocolError(str(early.get("message") or "the engine stopped reading the files")[:300]) from None
            sock.settimeout(max(1.0, deadline - time.monotonic()))
            reply = P.recv_json(sock, P.MAX_BATCH_REPLY)
        if reply.get("ok") is not True:
            raise P.ProtocolError(str(reply.get("message") or "the engine refused the batch")[:300])
        results = reply.get("results")
        if not isinstance(results, list) or len(results) != len(paths):
            raise P.ProtocolError("the engine gave a wrong number of results")
        out = []
        for r in results:
            if not isinstance(r, dict) or r.get("verdict") not in P.VERDICTS:
                raise P.ProtocolError("the engine gave no valid verdict")
            threat = r.get("threat") or ""
            if not isinstance(threat, str):
                raise P.ProtocolError("invalid threat name")
            if r["verdict"] == "infected" and not threat.strip():
                threat = "unnamed threat"
            try:
                ms = int(r.get("duration_ms") or 0)
            except (TypeError, ValueError):
                ms = 0
            out.append({"verdict": r["verdict"], "threat": threat[:256], "details": str(r.get("details") or "")[:1000],
                        "db_version": str(r.get("db_version") or "")[:255], "duration_ms": max(0, ms),
                        "mode": str(reply.get("mode") or "")})
        return out
