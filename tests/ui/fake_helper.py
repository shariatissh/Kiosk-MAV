"""Stands in for the root helper (kiosk-mav-helperd) so that the pages it feeds can be opened without root.

It answers the same one-line JSON protocol with believable values and remembers the few things the pages change
(host name, clock, certificate request, backups, a pending network change). Nothing outside its memory is touched.
"""

from __future__ import annotations

import json
import socket
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

CSR = "-----BEGIN CERTIFICATE REQUEST-----\nMIIBFAKEFORTHESCREENTESTS\n-----END CERTIFICATE REQUEST-----\n"


class FakeHelper:
    def __init__(self, path: Path, exports: Path):
        self.path, self.exports = path, exports
        self.host: dict[str, Any] = {"hostname": "kiosk-lobby", "timezone": "Asia/Tehran", "ntp": {"on": True, "synced": True, "servers": ["10.0.0.5"]}}
        self.tls: dict[str, Any] = {"present": True, "self_signed": True, "issuer": "CN=kiosk-lobby", "subject": "CN=kiosk-lobby",
                                    "names": ["kiosk-lobby", "192.168.10.25"], "missing_addresses": [], "days_left": 700,
                                    "sha256": ":".join(["A1", "B2"] * 16), "request_waiting": False}
        now = int(time.time())
        self.backups = [{"name": f"kmav-auto-2026122{i}-030000.tar.gz", "size": 4_300_000 + i, "created_at": now - (6 - i) * 86400} for i in (5, 4, 3)]
        self.restore: dict[str, Any] = {}
        self.calls: list[tuple[str, list[str]]] = []
        path.unlink(missing_ok=True)
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(str(path))
        self.sock.listen(16)
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            conn, _ = self.sock.accept()
            threading.Thread(target=self._one, args=(conn,), daemon=True).start()

    def _one(self, conn: socket.socket) -> None:
        with conn:
            buf = b""
            while not buf.endswith(b"\n"):
                part = conn.recv(65536)
                if not part:
                    return
                buf += part
            req = json.loads(buf)
            self.calls.append((req["op"], req.get("args") or []))
            rc, out, err = self.answer(req["op"], req.get("args") or [])
            conn.sendall(json.dumps({"rc": rc, "stdout": out, "stderr": err}).encode() + b"\n")

    def answer(self, op: str, args: list[str]) -> tuple[int, str, str]:
        if op == "host.status":
            until = datetime.now(timezone.utc) + timedelta(days=self.tls["days_left"])
            return 0, json.dumps({**self.host, "now": datetime.now().astimezone().isoformat(timespec="seconds"),
                                  "tls": {**self.tls, "not_after": until.isoformat()}, "addresses": ["192.168.10.25"]}), ""
        if op in ("host.hostname", "host.timezone"):
            self.host[op.split(".")[1]] = args[0]
        elif op == "host.ntp":
            self.host["ntp"] = {"on": args[0] != "off", "synced": False, "servers": [] if args[0] in ("off", "auto") else args[0].split(",")}
        elif op == "tls.csr":
            self.tls["request_waiting"] = True
            return 0, CSR, ""
        elif op == "tls.install":
            return 2, "", "kiosk-mav-host: KEY_MISMATCH: the private key does not belong to this certificate"
        elif op == "backup.status":
            return 0, json.dumps({"backups": self.backups, "restore": self.restore}), ""
        elif op == "backup.create":
            row = {"name": time.strftime("kmav-manual-%Y%m%d-%H%M%S.tar.gz"), "size": 4_400_000, "created_at": int(time.time())}
            self.backups.insert(0, row)
            return 0, json.dumps(row), ""
        elif op == "backup.delete":
            self.backups = [b for b in self.backups if b["name"] != args[0]]
        elif op == "backup.export":
            p = self.exports / args[0].replace(".tar.gz", ".kmavbak")
            p.write_bytes(b"KMAVBAK1" + b"\0" * 64)
            return 0, f"{p}\n", ""
        elif op == "backup.restore":
            self.restore = {"id": "a1", "state": "running", "step": "check", "source": args[0], "at": int(time.time())}
        elif op == "net.status":
            return 0, json.dumps({"backend": "networkmanager", "interfaces": {}}), ""
        elif op == "net.wifi-scan":
            return 0, json.dumps([{"ssid": "Office", "signal": -52, "secure": True}, {"ssid": "مهمان", "signal": -78, "secure": False}]), ""
        elif op == "engine.status":
            return 0, json.dumps({"incus": True, "containers": []}), ""
        elif op not in ("host.clock", "tls.self-signed", "tls.refresh"):
            return 1, "", f"the test helper does not know {op}"
        return 0, "", ""
