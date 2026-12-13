"""The Engine Pack shim (``kmav-shim/1`` server). It runs next to the engine: inside the pack's container,
or as a process on the host, and is the only thing the kiosk talks to.

    python -m backend.app.enginepack.shim --socket /run/kmav/engine.sock --manifest /pack/manifest.json \\
        --driver clamd --clamd-socket /run/clamav/clamd.ctl

Drivers:
* ``clamd``   – forwards the stream to clamd (INSTREAM); nothing is written to disk.
* ``command`` – writes the stream to a scratch file (tmpfs in the container) and runs the engine's command
  line on it; the exit code says clean / infected, anything else is an error.

The shim never says "clean" for a stream it did not receive completely, an engine that failed, timed out or
answered something it does not understand. It handles at most ``concurrency`` scans at once (from the
manifest) so a pack cannot use more memory than its limit was sized for.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from backend.app.enginepack import protocol as P


class Driver(ABC):
    engine_version: str = ""

    @abstractmethod
    def scan_stream(self, chunks: Iterator[bytes], size: int) -> dict[str, Any]:
        """Returns {"verdict", "threat", "details", "db_version"}; must consume ``chunks`` to the end."""

    @abstractmethod
    def health(self) -> dict[str, Any]:
        ...

    def version(self) -> dict[str, Any]:
        return {"engine_version": self.engine_version, "db_version": self.health().get("db_version", "")}

    def reload(self) -> dict[str, Any]:
        return {"message": "nothing to reload"}


class ClamdDriver(Driver):
    def __init__(self, clamd_socket: str, timeout: float = 300.0) -> None:
        self.clamd_socket = clamd_socket
        self.timeout = timeout

    def _connect(self) -> socket.socket:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self.clamd_socket)
        return s

    def _cmd(self, cmd: bytes) -> str:
        with self._connect() as s:
            s.sendall(b"z" + cmd + b"\0")
            data = b""
            while not data.endswith(b"\0"):
                b = s.recv(4096)
                if not b:
                    break
                data += b
        return data.decode("utf-8", "replace").strip("\0\r\n ")

    def scan_stream(self, chunks: Iterator[bytes], size: int) -> dict[str, Any]:
        with self._connect() as s:
            s.sendall(b"zINSTREAM\0")
            for c in chunks:
                if c:
                    s.sendall(struct.pack("!I", len(c)) + c)
            s.sendall(struct.pack("!I", 0))
            data = b""
            while not data.endswith(b"\0"):
                b = s.recv(4096)
                if not b:
                    break
                data += b
        text = data.decode("utf-8", "replace").strip("\0\r\n ")
        if text.endswith(" OK"):
            return {"verdict": "clean", "threat": "", "details": "", "db_version": ""}
        m = re.match(r"^stream: (.+) FOUND$", text)
        if m:
            return {"verdict": "infected", "threat": m.group(1).strip(), "details": "", "db_version": ""}
        return {"verdict": "error", "threat": "", "details": f"clamd: {text[:300] or 'no answer'}", "db_version": ""}

    def health(self) -> dict[str, Any]:
        try:
            v = self._cmd(b"VERSION")
        except OSError as exc:
            return {"healthy": False, "status": "error", "message": f"clamd unreachable: {exc}", "db_version": ""}
        if v.startswith("COMMAND UNAVAILABLE"):
            # clamd.conf has EnableVersionCommand off (Ubuntu's 1.5 default): alive, but the version is unknown
            try:
                pong = self._cmd(b"PING")
            except OSError as exc:
                return {"healthy": False, "status": "error", "message": f"clamd unreachable: {exc}", "db_version": ""}
            if pong == "PONG":
                return {"healthy": True, "status": "healthy", "message": "clamd answers (VERSION is disabled in clamd.conf)",
                        "db_version": ""}
            return {"healthy": False, "status": "error", "message": f"clamd: {pong[:200]}", "db_version": ""}
        if not v.startswith("ClamAV "):
            return {"healthy": False, "status": "error", "message": f"clamd: {v[:200]}", "db_version": ""}
        parts = v.split("/")
        self.engine_version = parts[0].replace("ClamAV ", "")
        built = ""
        if len(parts) >= 3:
            try:
                built = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.strptime(parts[2].strip(), "%a %b %d %H:%M:%S %Y"))
            except ValueError:
                built = ""
        return {"healthy": True, "status": "healthy", "message": v, "db_version": parts[1] if len(parts) > 1 else "",
                "db_built_at": built}

    def reload(self) -> dict[str, Any]:
        return {"message": self._cmd(b"RELOAD")[:200]}


class CommandDriver(Driver):
    """Runs ``argv`` (``{path}`` is replaced by the scratch file) and maps its exit code."""

    def __init__(self, argv: list[str], clean_codes: set[int], infected_codes: set[int], scratch: str,
                 threat_regex: str = "", timeout: float = 300.0, version_argv: list[str] | None = None) -> None:
        if not argv or "{path}" not in argv:
            raise ValueError("the command must contain {path}")
        self.argv = argv
        self.clean_codes = clean_codes
        self.infected_codes = infected_codes
        self.scratch = scratch
        self.threat_re = re.compile(threat_regex) if threat_regex else None
        self.timeout = timeout
        self.version_argv = version_argv or []

    def scan_stream(self, chunks: Iterator[bytes], size: int) -> dict[str, Any]:
        fd, path = tempfile.mkstemp(dir=self.scratch, prefix="scan-")
        try:
            with os.fdopen(fd, "wb") as fh:
                for c in chunks:
                    fh.write(c)
            argv = [a.replace("{path}", path) for a in self.argv]
            try:
                p = subprocess.run(argv, capture_output=True, text=True, timeout=self.timeout, shell=False)
            except subprocess.TimeoutExpired:
                return {"verdict": "error", "threat": "", "details": f"engine timed out after {int(self.timeout)} s", "db_version": ""}
            out = (p.stdout + "\n" + p.stderr).strip()
            if p.returncode in self.infected_codes:
                threat = ""
                if self.threat_re:
                    m = self.threat_re.search(out)
                    threat = (m.group(1) if m and m.groups() else m.group(0) if m else "").strip()
                return {"verdict": "infected", "threat": threat or "detected", "details": "", "db_version": ""}
            if p.returncode in self.clean_codes:
                return {"verdict": "clean", "threat": "", "details": "", "db_version": ""}
            return {"verdict": "error", "threat": "", "details": f"engine exit code {p.returncode}: {out[-300:]}", "db_version": ""}
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass

    def health(self) -> dict[str, Any]:
        exe = self.argv[0]
        if not (os.path.isfile(exe) and os.access(exe, os.X_OK)):
            return {"healthy": False, "status": "error", "message": f"engine binary {exe} not found", "db_version": ""}
        if self.version_argv:
            try:
                p = subprocess.run(self.version_argv, capture_output=True, text=True, timeout=30, shell=False)
                self.engine_version = (p.stdout.strip().splitlines() or [""])[0][:120]
            except (OSError, subprocess.TimeoutExpired):
                pass
        return {"healthy": True, "status": "healthy", "message": "engine binary present", "db_version": ""}


class Shim:
    def __init__(self, driver: Driver, manifest: dict[str, Any] | None = None, max_scan_mb: int = 2048,
                 concurrency: int = 1, image_digest: str = "") -> None:
        self.driver = driver
        self.manifest = manifest or {}
        res = self.manifest.get("resources") or {}
        self.max_bytes = int(res.get("max_scan_mb", max_scan_mb)) * 1024 * 1024
        self.slots = threading.BoundedSemaphore(int(res.get("concurrency", concurrency)))
        self.image_digest = image_digest or os.environ.get("KMAV_IMAGE_DIGEST", "")

    # one connection = one request
    def handle(self, sock: socket.socket) -> None:
        try:
            req = P.recv_json(sock, P.MAX_HEADER)
        except (P.ProtocolError, OSError):
            return
        op = req.get("op")
        try:
            if op == "scan":
                reply = self._scan(sock, req)
            elif op == "health":
                reply = {"ok": True, **self._health()}
            elif op == "version":
                v = self.driver.version()
                reply = {"ok": True, "api": P.API, "pack_id": self.manifest.get("pack_id", ""),
                         "engine": (self.manifest.get("engine") or {}).get("name", ""),
                         "engine_version": v.get("engine_version", ""), "image_digest": self.image_digest,
                         "db_version": v.get("db_version", "")}
            elif op == "reload":
                reply = {"ok": True, **self.driver.reload()}
            else:
                reply = {"ok": False, "message": "unknown op"}
        except P.ProtocolError as exc:
            reply = {"ok": True, "verdict": "error", "threat": "", "details": f"shim: {exc}"} if op == "scan" else {"ok": False, "message": str(exc)}
        except Exception as exc:
            reply = ({"ok": True, "verdict": "error", "threat": "", "details": f"engine failed: {exc.__class__.__name__}: {exc}"[:300]}
                     if op == "scan" else {"ok": False, "message": f"{exc.__class__.__name__}: {exc}"[:300]})
        try:
            P.send_json(sock, reply, P.MAX_REPLY)
        except (P.ProtocolError, OSError):
            pass

    def _health(self) -> dict[str, Any]:
        h = self.driver.health()
        return {"healthy": bool(h.get("healthy")), "status": h.get("status", "error"), "message": str(h.get("message", ""))[:500],
                "db_version": h.get("db_version", ""), "db_built_at": h.get("db_built_at", "")}

    def _scan(self, sock: socket.socket, req: dict[str, Any]) -> dict[str, Any]:
        size = req.get("size")
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise P.ProtocolError("invalid size")
        if size > self.max_bytes:
            return {"ok": True, "verdict": "error", "threat": "", "details": f"file larger than this pack's limit ({self.max_bytes // 1048576} MB)"}
        if not self.slots.acquire(timeout=120):
            return {"ok": True, "verdict": "error", "threat": "", "details": "engine busy"}
        try:
            got = 0

            def chunks() -> Iterator[bytes]:
                nonlocal got
                while True:
                    c = P.recv_chunk(sock)
                    if not c:
                        return
                    got += len(c)
                    if got > size:
                        raise P.ProtocolError("more data than announced")
                    yield c

            t0 = time.monotonic()
            res = self.driver.scan_stream(chunks(), size)
            if got != size:
                raise P.ProtocolError("stream ended early")
            verdict = res.get("verdict")
            if verdict not in P.VERDICTS:
                verdict, res = "error", {"details": f"driver returned {str(verdict)[:40]!r}"}
            return {"ok": True, "verdict": verdict, "threat": str(res.get("threat") or "")[:256],
                    "details": str(res.get("details") or "")[:1000], "db_version": str(res.get("db_version") or ""),
                    "duration_ms": int((time.monotonic() - t0) * 1000)}
        finally:
            self.slots.release()


class _Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


def make_server(socket_path: str, shim: Shim, mode: int = 0o660) -> socketserver.UnixStreamServer:
    """``mode`` 0660 (default): the kiosk service group may connect, nobody else. 2.10 engine containers use
    0666 because the socket sits in a host folder that only root and the kiosk service group can enter
    (``/run/kiosk-mav-engines/<pack>``, 0750 root:kiosk-mav): the folder is the access control there."""
    class Handler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            self.request.settimeout(600)
            shim.handle(self.request)

    try:
        os.unlink(socket_path)
    except FileNotFoundError:
        pass
    old = os.umask(0o777 & ~mode)
    try:
        server = _Server(socket_path, Handler)
    finally:
        os.umask(old)
    os.chmod(socket_path, mode)
    return server


def build_driver(args: argparse.Namespace) -> Driver:
    if args.driver == "clamd":
        return ClamdDriver(args.clamd_socket, timeout=args.timeout)
    argv = json.loads(args.command)
    if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
        raise SystemExit("--command must be a JSON list of strings")
    codes = lambda s: {int(x) for x in s.split(",") if x.strip()}  # noqa: E731
    return CommandDriver(argv, codes(args.clean_codes), codes(args.infected_codes), args.scratch,
                         threat_regex=args.threat_regex, timeout=args.timeout,
                         version_argv=json.loads(args.version_command) if args.version_command else None)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Kiosk-MAV Engine Pack shim (kmav-shim/1)")
    ap.add_argument("--socket", required=True)
    ap.add_argument("--manifest", default="")
    ap.add_argument("--driver", choices=("clamd", "command"), required=True)
    ap.add_argument("--clamd-socket", default="/run/clamav/clamd.ctl")
    ap.add_argument("--command", default="[]", help='JSON list, e.g. ["/opt/av/scan","{path}"]')
    ap.add_argument("--version-command", default="")
    ap.add_argument("--clean-codes", default="0")
    ap.add_argument("--infected-codes", default="1")
    ap.add_argument("--threat-regex", default="")
    ap.add_argument("--scratch", default=tempfile.gettempdir())
    ap.add_argument("--timeout", type=float, default=300.0)
    ap.add_argument("--socket-mode", default="0660", choices=("0660", "0666"))
    args = ap.parse_args(argv)
    manifest: dict[str, Any] = {}
    if args.manifest:
        manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    shim = Shim(build_driver(args), manifest)
    server = make_server(args.socket, shim, int(args.socket_mode, 8))
    print(f"kmav-shim listening on {args.socket}", file=sys.stderr, flush=True)
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
