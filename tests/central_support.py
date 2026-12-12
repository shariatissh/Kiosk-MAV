"""2.5 test support: a real central console in its own process, and ways for an in-process kiosk to reach it.

The kiosk under test runs in the test process (its own config singleton); the console needs a second one, so it
runs as a uvicorn subprocess with its own config, database, vault key and signing key. Two transports:

* ``HeaderTransport`` – plain HTTP to the console's uvicorn, adding exactly the headers nginx's agent port adds
  (agent secret, "SUCCESS", the URL-escaped client certificate). Works everywhere (CI has no nginx).
* the real ``Transport`` through a real nginx in front of the console (``start_nginx``), when nginx exists:
  pinned CA, SNI name check, mutual TLS.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

ROOT = Path(__file__).resolve().parents[1]
ADMIN = ("chief", "Central-Admin-Pass-2026")

SETUP = r"""
import os, sys
from pathlib import Path
from backend.app.config import get_config_manager
from backend.app.db import init_db, get_session_factory
from backend.app.auth.local_auth import ensure_local_user
cm = get_config_manager(Path(os.environ["KIOSK_MAV_CONFIG"]))
cm.update_section("deployment", {"role": "central"})
cm.update_section("central", {"public_address": "127.0.0.1", "agent_port": int(sys.argv[1])})
init_db(cm.config.paths.database_url)
db = get_session_factory()()
ensure_local_user(db, sys.argv[2], sys.argv[3], role="admin", display_name="Central admin")
db.close()
from backend.app.central import ca
print(ca.init()["fingerprint"])
"""


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _env(base: Path) -> dict[str, str]:
    env = dict(os.environ)
    env.update(KIOSK_MAV_CONFIG=str(base / "config.yaml"), KIOSK_MAV_SECRETS=str(base / "secrets.json"),
               KIOSK_MAV_DEV_MODE="1", KIOSK_MAV_DISABLE_JANITOR="1", KIOSK_MAV_DISABLE_FLEET="1",
               KIOSK_MAV_DISABLE_AV_SCHEDULER="1", KIOSK_MAV_DISABLE_CENTRAL_MONITOR="1",
               KIOSK_MAV_SECRETS_KEY_FILE=str(base / "vault.key"), KIOSK_MAV_MANIFEST_KEY_FILE=str(base / "sign.key"),
               KIOSK_MAV_LOG_LEVEL="WARNING", PYTHONPATH=str(ROOT))
    for k in ("CREDENTIALS_DIRECTORY",):
        env.pop(k, None)
    return env


class Central:
    def __init__(self, base: Path, agent_port: int):
        from cryptography.fernet import Fernet

        self.base = base
        base.mkdir(parents=True, exist_ok=True)
        (base / "vault.key").write_bytes(Fernet.generate_key())
        self.env = _env(base)
        self.agent_port = agent_port
        out = subprocess.run([sys.executable, "-c", SETUP, str(agent_port), *ADMIN], env=self.env, cwd=ROOT,
                             capture_output=True, text=True, timeout=120)
        assert out.returncode == 0, out.stderr
        self.fingerprint = out.stdout.strip().splitlines()[-1]
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "backend.app.main:app", "--host", "127.0.0.1",
                                      "--port", str(self.port), "--no-server-header"], env=self.env, cwd=ROOT,
                                     stdout=subprocess.DEVNULL, stderr=open(base / "uvicorn.log", "wb"))
        for _ in range(150):
            try:
                if httpx.get(self.url + "/api/health", timeout=1).status_code in (200, 503):
                    break
            except httpx.HTTPError:
                time.sleep(0.2)
        else:
            raise RuntimeError("central console did not start: " + (base / "uvicorn.log").read_text(errors="replace"))
        self.admin = httpx.Client(base_url=self.url, timeout=30)
        r = self.admin.post("/api/auth/login", json={"username": ADMIN[0], "password": ADMIN[1]})
        assert r.status_code == 200, r.text
        self.csrf = {"X-CSRF-Token": self.admin.cookies.get("kiosk_mav_csrf") or ""}

    @property
    def central_dir(self) -> Path:
        return self.base / "central"

    def secret(self) -> str:
        return (self.central_dir / "agent-secret").read_text().strip()

    def api(self, method: str, path: str, **kw: Any) -> httpx.Response:
        return self.admin.request(method, path, headers=self.csrf, **kw)

    def ok(self, method: str, path: str, **kw: Any) -> Any:
        r = self.api(method, path, **kw)
        assert r.status_code == 200, f"{method} {path}: {r.status_code} {r.text}"
        return r.json()

    def stop(self) -> None:
        self.admin.close()
        self.proc.terminate()
        try:
            self.proc.wait(10)
        except subprocess.TimeoutExpired:
            self.proc.kill()


class HeaderTransport:
    """What nginx's agent port does, without TLS: secret + verified-certificate headers."""

    def __init__(self, central: Central, cert_ok: bool = True):
        self.c = central
        self.cert_ok = cert_ok
        self.calls: list[str] = []

    def fetch_ca(self, base: str) -> str:
        return httpx.get(self.c.url + "/api/agent/v1/ca", timeout=10).text

    def call(self, base: str, ca_pem: str, method: str, path: str, body: dict[str, Any] | None = None,
             with_cert: bool = True, stream_to: Path | None = None, max_bytes: int = 0,
             timeout: float | None = None) -> tuple[int, Any]:
        from backend.app.central.agent import agent_dir

        self.calls.append(f"{method} {path}")
        headers = {"X-Kmav-Agent-Secret": self.c.secret()}
        if with_cert:
            pem = (agent_dir() / "device.crt").read_text()
            headers.update({"X-Kmav-Client-Verify": "SUCCESS" if self.cert_ok else "FAILED:x",
                            "X-Kmav-Client-Cert": quote(pem, safe="")})
        r = httpx.request(method, self.c.url + path, json=body, headers=headers, timeout=timeout or 60)
        if stream_to is not None and r.status_code == 200:
            stream_to.write_bytes(r.content)
            return 200, None
        try:
            return r.status_code, r.json()
        except json.JSONDecodeError:
            return r.status_code, r.text


NGINX_MAIN = """
worker_processes 1;
pid {base}/nginx.pid;
error_log {base}/nginx-error.log warn;
events {{ worker_connections 64; }}
http {{
    access_log off;
    client_body_temp_path {base}/tmp-body;
    proxy_temp_path {base}/tmp-proxy;
    fastcgi_temp_path {base}/tmp-fcgi;
    uwsgi_temp_path {base}/tmp-uwsgi;
    scgi_temp_path {base}/tmp-scgi;
    include {base}/agent.conf;
}}
"""


def start_nginx(central: Central, base: Path) -> subprocess.Popen | None:
    """Real nginx with the shipped agent-port config (paths and ports rewritten). None when nginx is missing."""
    nginx = shutil.which("nginx") or ("/usr/sbin/nginx" if Path("/usr/sbin/nginx").exists() else None)
    if not nginx:
        return None
    base.mkdir(parents=True, exist_ok=True)
    conf = (ROOT / "system" / "nginx" / "kiosk-mav-agent.conf").read_text()
    conf = (conf.replace("/etc/kiosk-mav/central", str(central.central_dir))
            .replace("listen 8443 ssl;", f"listen 127.0.0.1:{central.agent_port} ssl;")
            .replace("listen [::]:8443 ssl;", "")
            .replace("http://127.0.0.1:8440", central.url))
    # the test runs nginx as the current user: let it read the (0600) files the CA wrote for root
    (base / "agent.conf").write_text(conf)
    (base / "nginx.conf").write_text(NGINX_MAIN.format(base=base))
    r = subprocess.run([nginx, "-t", "-c", str(base / "nginx.conf"), "-p", str(base)], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError("nginx -t failed: " + r.stderr)
    proc = subprocess.Popen([nginx, "-c", str(base / "nginx.conf"), "-p", str(base), "-g", "daemon off;"],
                            stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", central.agent_port), timeout=0.5).close()
            return proc
        except OSError:
            time.sleep(0.1)
    proc.kill()
    raise RuntimeError("nginx did not start: " + (base / "nginx-error.log").read_text(errors="replace"))
