"""Client for the root helper daemon (Q12) with a sudo fallback for v1-style installations.

The web service runs unprivileged. Every operation that needs root (mounting a USB stick read-only,
ejecting it, talking to kesl-control, updating AV signatures) is a *named operation* with validated
arguments, executed by ``kiosk-mav-helperd`` (see ``system/bin/kiosk-mav-helperd``). The daemon
listens on a Unix socket and authenticates callers with SO_PEERCRED, so there is no sudoers entry with
open-ended arguments at all.

When the daemon socket is absent (e.g. an old v1 host that has not been migrated yet) the client falls
back to the legacy ``sudo -n /usr/local/bin/kiosk-mav-*`` helpers, which are themselves hardened.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
from dataclasses import dataclass
from typing import Any

HELPER_SOCKET = os.environ.get("KIOSK_MAV_HELPER_SOCKET", "/run/kiosk-mav-helper/helper.sock")
MAX_REPLY = 4 * 1024 * 1024

LEGACY_COMMANDS: dict[str, list[str]] = {
    "usb.mount": ["/usr/local/bin/kiosk-mav-mount", "mount"],
    "usb.eject": ["/usr/local/bin/kiosk-mav-mount", "eject"],
    "usb.unmount": ["/usr/local/bin/kiosk-mav-mount", "umount"],
    "usb.unlock": ["/usr/local/bin/kiosk-mav-mount", "unlock"],
    "usb.probe": ["/usr/local/bin/kiosk-mav-mount", "probe"],
    "usb.mount_rw": ["/usr/local/bin/kiosk-mav-mount", "mount-rw"],
    "av.update": ["/usr/local/bin/kiosk-mav-av-update"],
    "kesl.scan": ["/usr/local/libexec/kiosk-mav/kesl-wrapper", "--scan-file"],
    "kesl.info": ["/usr/local/libexec/kiosk-mav/kesl-wrapper", "--app-info"],
    "eset.info": ["/usr/local/libexec/kiosk-mav/eset-wrapper", "--info"],
    "eset.exclusions": ["/usr/local/libexec/kiosk-mav/eset-wrapper", "--exclusions"],
    "eset.update": ["/usr/local/libexec/kiosk-mav/eset-wrapper", "--update"],
    "remote.start": ["/usr/local/bin/kiosk-mav-remote", "start"],
    "remote.stop": ["/usr/local/bin/kiosk-mav-remote", "stop"],
    "remote.status": ["/usr/local/bin/kiosk-mav-remote", "status"],
}


@dataclass
class HelperResult:
    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0


class HelperUnavailable(RuntimeError):
    pass


def helper_daemon_available() -> bool:
    return os.path.exists(HELPER_SOCKET)


def _call_daemon(op: str, args: list[str], timeout: float, stdin: str | None = None) -> HelperResult:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(HELPER_SOCKET)
        req: dict[str, Any] = {"op": op, "args": args}
        if stdin is not None:
            req["stdin"] = stdin
        sock.sendall(json.dumps(req).encode("utf-8") + b"\n")
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = sock.recv(65536)
            if not buf:
                break
            chunks.append(buf)
            total += len(buf)
            if total > MAX_REPLY:
                raise HelperUnavailable("Helper reply too large")
            if buf.endswith(b"\n"):
                break
    reply: dict[str, Any] = json.loads(b"".join(chunks).decode("utf-8") or "{}")
    return HelperResult(int(reply.get("rc", 1)), str(reply.get("stdout", "")), str(reply.get("stderr", "")))


def _call_legacy(op: str, args: list[str], timeout: float, stdin: str | None = None) -> HelperResult:
    base = LEGACY_COMMANDS.get(op)
    if not base:
        raise HelperUnavailable(f"Unknown privileged operation {op}")
    binary = base[0]
    if not (os.path.isfile(binary) and os.access(binary, os.X_OK)):
        raise HelperUnavailable(f"Privileged helper {binary} is not installed")
    cmd = base + args if os.geteuid() == 0 else ["sudo", "-n"] + base + args
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, shell=False,
                          input=(stdin + "\n") if stdin is not None else None)
    return HelperResult(proc.returncode, proc.stdout or "", proc.stderr or "")


def open_console(rows: int, cols: int, timeout: float = 15, engine: str | None = None) -> tuple[int, int]:
    """2.3: asks the helper for a login prompt on a new PTY. Returns (master fd, login pid).

    The helper (root) starts /bin/login on the PTY and passes the master side over the socket with SCM_RIGHTS;
    the person still has to sign in with a Linux account. 2.10.1: with `engine` the PTY runs a shell inside that
    antivirus engine's container instead (an unprivileged container without network). Raises HelperUnavailable /
    RuntimeError."""
    if not helper_daemon_available():
        raise HelperUnavailable("The privileged helper is not running")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(HELPER_SOCKET)
        args = [str(int(rows)), str(int(cols))] + ([engine] if engine else [])
        sock.sendall(json.dumps({"op": "console.open", "args": args}).encode("utf-8") + b"\n")
        data, fds, _flags, _addr = socket.recv_fds(sock, 65536, 1)
    reply: dict[str, Any] = json.loads(data.decode("utf-8") or "{}")
    if int(reply.get("rc", 1)) != 0 or not fds:
        for fd in fds:
            os.close(fd)
        raise RuntimeError(str(reply.get("stderr") or "console refused"))
    pid = 0
    for line in str(reply.get("stdout", "")).splitlines():
        if line.startswith("pid="):
            pid = int(line[4:] or 0)
    return fds[0], pid


def run_privileged(op: str, args: list[str], timeout: float = 60, stdin: str | None = None) -> HelperResult:
    """Runs a named privileged operation. Raises HelperUnavailable if no helper is installed.
    ``stdin`` carries a secret (passphrase) to the helper; it is never part of the command line."""
    for a in args:
        if not isinstance(a, str) or "\x00" in a or "\n" in a:
            raise ValueError("Invalid helper argument")
    if stdin is not None and ("\x00" in stdin or "\n" in stdin or len(stdin) > 1024):
        raise ValueError("Invalid helper input")
    if helper_daemon_available():
        return _call_daemon(op, args, timeout, stdin)
    return _call_legacy(op, args, timeout, stdin)
