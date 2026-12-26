"""The Engine Pack shim (``kmav-shim/1`` server). It runs next to the engine: inside the pack's container,
or as a process on the host, and is the only thing the kiosk talks to.

    python -m backend.app.enginepack.shim --socket /run/kmav/engine.sock --manifest /pack/manifest.json \\
        --driver clamd --clamd-socket /run/clamav/clamd.ctl

Drivers:
* ``clamd``   – forwards the stream to clamd (INSTREAM); nothing is written to disk.
* ``command`` – writes the stream to a scratch file (tmpfs in the container) and runs the engine's command
  line on it; the exit code says clean / infected, anything else is an error.

2.11.1 ``scan_batch``: many files in one request. ``clamd`` forwards them one after the other on the same
connection's worth of work (nothing on disk); ``command`` with ``--batch-command`` writes them all and starts the
engine *once* (ESET's and Kaspersky's scanners load their whole detection engine at every start, about 3 s or
more each time, which made every file slow). Only an answer of "all of them clean, and all of them were really
scanned" is taken from that single run; any detection, error or doubt and the shim scans each of those files
again on its own with the normal command, so every file still gets its own exact verdict.

The shim never says "clean" for a stream it did not receive completely, an engine that failed, timed out or
answered something it does not understand. It handles at most ``concurrency`` scans at once (from the
manifest) so a pack cannot use more memory than its limit was sized for.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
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
    one_start: bool = False  # scan_batch starts the engine once for the whole group

    def extra_features(self) -> list[str]:
        return ["one_start"] if self.one_start else []

    @abstractmethod
    def scan_stream(self, chunks: Iterator[bytes], size: int) -> dict[str, Any]:
        """Returns {"verdict", "threat", "details", "db_version"}; must consume ``chunks`` to the end."""

    @abstractmethod
    def health(self) -> dict[str, Any]:
        ...

    def version(self) -> dict[str, Any]:
        return {"engine_version": self.engine_version, "db_version": self.health().get("db_version", "")}

    def scan_batch(self, files: list[tuple[str, int, Iterator[bytes]]]) -> tuple[list[dict[str, Any]], str]:
        """One result per file, in order. Each file's chunks must be consumed in turn (they come off one
        socket). The default scans them one by one; ``CommandDriver`` overrides it to start the engine once."""
        out = []
        for _name, size, chunks in files:
            t0 = time.monotonic()
            r = self.scan_stream(chunks, size)
            r["duration_ms"] = int((time.monotonic() - t0) * 1000)
            out.append(r)
        return out, "single"

    def reload(self) -> dict[str, Any]:
        return {"message": "nothing to reload"}


class ClamdDriver(Driver):
    def __init__(self, clamd_socket: str, timeout: float = 300.0, conf: str = "/etc/clamav/clamd.conf") -> None:
        self.clamd_socket = clamd_socket
        self.timeout = timeout
        self.conf = conf

    def extra_features(self) -> list[str]:
        """2.17 ``limit_alerts``: clamd says so when it stopped at one of its limits (AlertExceedsMax), so a slow
        "OK" from it is a real one."""
        try:
            text = Path(self.conf).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return []
        return ["limit_alerts"] if re.search(r"(?im)^\s*AlertExceedsMax\s+(yes|true|1)\b", text) else []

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
                 threat_regex: str = "", timeout: float = 300.0, version_argv: list[str] | None = None,
                 batch_argv: list[str] | None = None) -> None:
        if not argv or "{path}" not in argv:
            raise ValueError("the command must contain {path}")
        if batch_argv and "{paths}" not in batch_argv:
            raise ValueError("the batch command must contain {paths}")
        self.argv = argv
        self.batch_argv = batch_argv or []
        self.one_start = bool(self.batch_argv)
        self.clean_codes = clean_codes
        self.infected_codes = infected_codes
        self.scratch = scratch
        self.threat_re = re.compile(threat_regex) if threat_regex else None
        self.timeout = timeout
        self.version_argv = version_argv or []

    def _scan_path(self, path: str) -> dict[str, Any]:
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

    def scan_stream(self, chunks: Iterator[bytes], size: int) -> dict[str, Any]:
        fd, path = tempfile.mkstemp(dir=self.scratch, prefix="scan-")
        try:
            with os.fdopen(fd, "wb") as fh:
                for c in chunks:
                    fh.write(c)
            return self._scan_path(path)
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass

    def scan_batch(self, files: list[tuple[str, int, Iterator[bytes]]]) -> tuple[list[dict[str, Any]], str]:
        if not self.batch_argv or len(files) < 2:
            return super().scan_batch(files)
        work = tempfile.mkdtemp(dir=self.scratch, prefix="batch-")
        try:
            paths = []
            for i, (name, _size, chunks) in enumerate(files):
                ext = os.path.splitext(name)[1].lower()
                ext = ext if re.fullmatch(r"\.[a-z0-9]{1,10}", ext) else ""
                path = os.path.join(work, f"f{i:04d}{ext}")
                with open(path, "wb") as fh:
                    for c in chunks:
                        fh.write(c)
                paths.append(path)
            argv: list[str] = []
            for a in self.batch_argv:
                if a == "{paths}":
                    argv.extend(paths)
                else:
                    argv.append(a.replace("{count}", str(len(paths))))
            t0 = time.monotonic()
            out_text = ""
            try:
                p = subprocess.run(argv, capture_output=True, text=True, timeout=self.timeout, shell=False)
                code, out_text = p.returncode, p.stdout
            except subprocess.TimeoutExpired:
                code = -1
            each = int((time.monotonic() - t0) * 1000 / len(paths))
            together = f"checked together with {len(paths) - 1} other file(s)"
            if code in self.clean_codes:
                # the engine says: every one of these files was scanned and none had anything
                return [{"verdict": "clean", "threat": "", "details": together, "db_version": "", "duration_ms": each}
                        for _ in paths], "batch"
            if code in self.infected_codes:
                # "MATCH<TAB><file><TAB><threat>" for every file with a detection; the adapter answers this only when
                # every file was scanned and every detection belongs to one of them, so the others are clean
                found: dict[str, str] = {}
                ok = True
                for line in out_text.splitlines():
                    parts = line.split("\t")
                    if len(parts) == 3 and parts[0] == "MATCH":
                        if parts[1] not in paths:
                            ok = False
                        found.setdefault(parts[1], parts[2].strip() or "detected")
                if ok and found:
                    return [{"verdict": "infected", "threat": found[pth], "details": together, "db_version": "",
                             "duration_ms": each} if pth in found else
                            {"verdict": "clean", "threat": "", "details": together, "db_version": "", "duration_ms": each}
                            for pth in paths], "batch"
            # a detection, an error or any doubt: every file on its own, so each verdict is exact
            out = []
            for path in paths:
                t1 = time.monotonic()
                r = self._scan_path(path)
                r["duration_ms"] = int((time.monotonic() - t1) * 1000)
                out.append(r)
            return out, "single"
        finally:
            shutil.rmtree(work, ignore_errors=True)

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
            req = P.recv_json(sock, P.MAX_BATCH_HEADER)
        except (P.ProtocolError, OSError):
            return
        op = req.get("op")
        try:
            if op == "scan":
                reply = self._scan(sock, req)
            elif op == "scan_batch":
                reply = self._scan_batch(sock, req)
            elif op == "health":
                reply = {"ok": True, **self._health()}
            elif op == "version":
                v = self.driver.version()
                reply = {"ok": True, "api": P.API, "pack_id": self.manifest.get("pack_id", ""),
                         "engine": (self.manifest.get("engine") or {}).get("name", ""),
                         "engine_version": v.get("engine_version", ""), "image_digest": self.image_digest,
                         "db_version": v.get("db_version", ""), "features": list(P.FEATURES) + (self.driver.extra_features() if P.FEATURES else [])}
            elif op == "reload":
                reply = {"ok": True, **self.driver.reload()}
            else:
                reply = {"ok": False, "message": "unknown op"}
        except P.ProtocolError as exc:
            reply = ({"ok": True, "verdict": "error", "threat": "", "details": f"shim: {exc}"} if op == "scan"
                     else {"ok": False, "message": f"shim: {exc}"[:300]})
        except Exception as exc:
            reply = ({"ok": True, "verdict": "error", "threat": "", "details": f"engine failed: {exc.__class__.__name__}: {exc}"[:300]}
                     if op == "scan" else {"ok": False, "message": f"{exc.__class__.__name__}: {exc}"[:300]})
        try:
            P.send_json(sock, reply, P.MAX_BATCH_REPLY if op == "scan_batch" else P.MAX_REPLY)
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


    def _scan_batch(self, sock: socket.socket, req: dict[str, Any]) -> dict[str, Any]:
        """Several files, one engine start. Any problem with the request or the stream fails the whole batch
        (``ok: false``): the kiosk then has no verdict for any of them and treats every one as an error."""
        files = req.get("files")
        if not isinstance(files, list) or not files or len(files) > P.MAX_BATCH_FILES:
            raise P.ProtocolError("invalid file list")
        sizes = []
        for f in files:
            size = f.get("size") if isinstance(f, dict) else None
            if isinstance(size, bool) or not isinstance(size, int) or size < 0:
                raise P.ProtocolError("invalid size")
            sizes.append(size)
        if sum(sizes) > self.max_bytes:
            raise P.ProtocolError(f"files larger than this pack's limit ({self.max_bytes // 1048576} MB)")
        if not self.slots.acquire(timeout=120):
            raise P.ProtocolError("engine busy")
        try:
            got = [0] * len(files)

            def chunks(i: int) -> Iterator[bytes]:
                while True:
                    c = P.recv_chunk(sock)
                    if not c:
                        return
                    got[i] += len(c)
                    if got[i] > sizes[i]:
                        raise P.ProtocolError("more data than announced")
                    yield c

            items = [(str((f or {}).get("name") or "")[:200], sizes[i], chunks(i)) for i, f in enumerate(files)]
            t0 = time.monotonic()
            results, mode = self.driver.scan_batch(_Sequential(items))
            if got != sizes:
                raise P.ProtocolError("stream ended early")
            if len(results) != len(files):
                raise P.ProtocolError("the engine gave a wrong number of results")
            out = []
            for r in results:
                verdict = r.get("verdict")
                if verdict not in P.VERDICTS:
                    r = {"verdict": "error", "details": f"driver returned {str(verdict)[:40]!r}"}
                    verdict = "error"
                out.append({"verdict": verdict, "threat": str(r.get("threat") or "")[:256],
                            "details": str(r.get("details") or "")[:1000], "db_version": str(r.get("db_version") or ""),
                            "duration_ms": int(r.get("duration_ms") or 0)})
            return {"ok": True, "mode": mode, "results": out, "duration_ms": int((time.monotonic() - t0) * 1000)}
        finally:
            self.slots.release()


class _Sequential(list):
    """The batch's files come off one socket, so file *i* must be read to its end before file *i+1* starts:
    iterating this list drains whatever the driver left unread of the previous file first."""

    def __iter__(self):  # type: ignore[override]
        prev = None
        for item in list.__iter__(self):
            if prev is not None:
                for _ in prev:
                    pass
            prev = item[2]
            yield item
        if prev is not None:
            for _ in prev:
                pass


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
                         version_argv=json.loads(args.version_command) if args.version_command else None,
                         batch_argv=json.loads(args.batch_command) if args.batch_command else None)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Kiosk-MAV Engine Pack shim (kmav-shim/1)")
    ap.add_argument("--socket", required=True)
    ap.add_argument("--manifest", default="")
    ap.add_argument("--driver", choices=("clamd", "command"), required=True)
    ap.add_argument("--clamd-socket", default="/run/clamav/clamd.ctl")
    ap.add_argument("--command", default="[]", help='JSON list, e.g. ["/opt/av/scan","{path}"]')
    ap.add_argument("--version-command", default="")
    ap.add_argument("--batch-command", default="",
                    help='JSON list with {paths}; exit code in --clean-codes only when every file was scanned and is clean')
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
