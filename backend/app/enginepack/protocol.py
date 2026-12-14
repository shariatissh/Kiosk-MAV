"""The shim wire protocol ``kmav-shim/1`` (Unix stream socket, one request per connection).

Request:  one JSON line (UTF-8, at most ``MAX_HEADER`` bytes, ending in ``\\n``)::

    {"op": "scan" | "scan_batch" | "health" | "version" | "reload", "id": "<request id>", "size": <bytes, scan only>,
     "name": "<file name, informational only>", "files": [{"size": <bytes>, "name": "..."}, ...] (scan_batch only)}

For ``scan`` the file follows as length-prefixed chunks (4-byte big-endian length, then that many bytes,
each at most ``MAX_CHUNK``), ended by a zero length. The file is streamed, never mounted into the pack.
The shim refuses a stream whose total differs from ``size`` or exceeds its limit.

``scan_batch`` (2.10.3, announced by ``"features": ["scan_batch"]`` in the version reply) sends several files in
one connection: each file as its own chunk stream (chunks, then a zero length), in the order of ``files``. The
engine is started once for all of them, which is what makes ESET and Kaspersky fast: their command-line
scanners load their whole detection engine at every start. The reply has one result per file, in order.

Reply: one JSON line (at most ``MAX_REPLY`` bytes)::

    scan:    {"ok": true, "verdict": "clean" | "infected" | "error", "threat": "", "details": "",
              "db_version": "", "duration_ms": 0}
    scan_batch: {"ok": true, "mode": "batch" | "single", "duration_ms": 0,
                 "results": [{"verdict": ..., "threat": "", "details": "", "duration_ms": 0}, ...]}
    health:  {"ok": true, "healthy": true, "status": "healthy" | "degraded" | "error", "message": "",
              "db_version": "", "db_built_at": "<ISO 8601 or empty>"}
    version: {"ok": true, "api": "kmav-shim/1", "pack_id": "", "engine": "", "engine_version": "",
              "image_digest": "sha256:<hex> or empty", "db_version": ""}
    reload:  {"ok": true, "message": ""}

Any other outcome (no reply, connection closed half-way, a reply that is not valid JSON, an unknown
verdict, a timeout) is an ERROR on the kiosk side: fail-closed, a crashed engine is never "clean".
"""

from __future__ import annotations

import json
import socket
import struct
from typing import Any

API = "kmav-shim/1"
OPS = ("scan", "scan_batch", "health", "version", "reload")
FEATURES = ("scan_batch",)
MAX_BATCH_FILES = 256
VERDICTS = ("clean", "infected", "error")
MAX_HEADER = 4096
MAX_REPLY = 64 * 1024
MAX_BATCH_HEADER = 96 * 1024  # a file list of up to MAX_BATCH_FILES names
MAX_BATCH_REPLY = 1024 * 1024
MAX_CHUNK = 1024 * 1024
_LEN = struct.Struct("!I")


class ProtocolError(Exception):
    """The other side broke the protocol (or went away): always an ERROR verdict, never clean."""


def send_json(sock: socket.socket, obj: dict[str, Any], limit: int) -> None:
    data = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(data) + 1 > limit:
        raise ProtocolError("message too large")
    sock.sendall(data + b"\n")


def recv_line(sock: socket.socket, limit: int) -> bytes:
    """Reads one line (without the newline) and nothing after it: the file stream may follow at once, so
    the socket is peeked and only the line itself is taken. EOF before the newline is a protocol error."""
    buf = bytearray()
    while True:
        want = min(4096, limit + 1 - len(buf))
        peek = sock.recv(want, socket.MSG_PEEK)
        if not peek:
            raise ProtocolError("connection closed before the end of the message")
        nl = peek.find(b"\n")
        take = sock.recv(nl + 1 if nl >= 0 else len(peek))
        if nl >= 0:
            buf += take[:-1]
            if len(buf) > limit:
                raise ProtocolError("message too large")
            return bytes(buf)
        buf += take
        if len(buf) > limit:
            raise ProtocolError("message too large")


def recv_json(sock: socket.socket, limit: int) -> dict[str, Any]:
    line = recv_line(sock, limit)
    try:
        obj = json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ProtocolError(f"malformed message: {exc.__class__.__name__}") from None
    if not isinstance(obj, dict):
        raise ProtocolError("malformed message: not an object")
    return obj


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        b = sock.recv(min(65536, n - len(buf)))
        if not b:
            raise ProtocolError("connection closed in the middle of the file")
        buf += b
    return bytes(buf)


def send_chunk(sock: socket.socket, data: bytes) -> None:
    sock.sendall(_LEN.pack(len(data)) + data)


def recv_chunk(sock: socket.socket) -> bytes:
    (n,) = _LEN.unpack(recv_exact(sock, _LEN.size))
    if n > MAX_CHUNK:
        raise ProtocolError("chunk too large")
    return recv_exact(sock, n) if n else b""
