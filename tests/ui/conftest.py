"""A real server per role (tests/ui/devserver.py) and a real Chromium. KMAV_CHROMIUM names an installed browser."""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("playwright.sync_api", reason="page tests need requirements-ui.txt")

from playwright.sync_api import Browser, Page, sync_playwright

from tests.ui.devserver import ADMIN, USER

ROOT = Path(__file__).resolve().parents[2]
ROLES = ("kiosk", "central", "mav")


def start_server(role: str, folder: Path, **extra: str) -> tuple[subprocess.Popen[bytes], str]:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    log = open(folder.with_suffix(".log"), "wb")
    env = {**{k: v for k, v in os.environ.items() if not k.startswith("KIOSK_MAV_")}, **extra}
    proc = subprocess.Popen([sys.executable, "-m", "tests.ui.devserver", role, str(port), str(folder)], cwd=ROOT, env=env, stdout=log, stderr=log)
    url = f"http://127.0.0.1:{port}"
    for _ in range(240):
        if proc.poll() is not None:
            break
        try:
            urllib.request.urlopen(f"{url}/api/auth/providers", timeout=2).read()
            return proc, url
        except OSError:
            time.sleep(0.25)
    proc.kill()
    raise RuntimeError(folder.with_suffix(".log").read_text()[-3000:])


@pytest.fixture(scope="session")
def servers(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Callable[[str], str]]:
    if not shutil.which("ffprobe"):
        pytest.fail("the page tests need ffprobe (apt-get install ffmpeg): without it the kiosk closes transfers", pytrace=False)
    running: dict[str, tuple[subprocess.Popen[bytes], str]] = {}
    base = tmp_path_factory.mktemp("kmav-ui")

    def get(role: str) -> str:
        if role not in running:
            running[role] = start_server(role, base / role)
        return running[role][1]

    yield get
    for proc, _url in running.values():
        proc.terminate()
        proc.wait(10)


@pytest.fixture(scope="session")
def browser() -> Iterator[Browser]:
    with sync_playwright() as p:
        b = p.chromium.launch(executable_path=os.environ.get("KMAV_CHROMIUM") or None)
        yield b
        b.close()


class Screen:
    """One browser window; ``problems`` collects script errors and failed requests."""

    def __init__(self, browser: Browser, url: str, **options: Any):
        options.setdefault("viewport", {"width": 1280, "height": 800})
        self.url = url
        self.context = browser.new_context(accept_downloads=True, **options)
        self.page: Page = self.context.new_page()
        self.problems: list[str] = []
        self.page.on("pageerror", lambda e: self.problems.append(f"script: {e}"))
        self.page.on("response", lambda r: self.problems.append(f"HTTP {r.status} {r.url}") if r.status >= 400 and not r.url.endswith("/auth/me") else None)

    def open(self, query: str = "") -> Page:
        self.page.goto(f"{self.url}/{query}")
        self.page.wait_for_selector("#login-username")
        return self.page

    def sign_in(self, who: tuple[str, str] = ADMIN, query: str = "", lang: str = "fa") -> Page:
        self.open(query)
        self.page.fill("#login-username", who[0])
        self.page.fill("#login-password", who[1])
        self.page.click("#login-btn")
        try:
            self.page.wait_for_selector("#user-chip")
        except Exception as exc:
            raise AssertionError(f"no sign-in: {self.problems} {self.page.inner_text('body')[:600]}") from exc
        if lang == "en":
            self.page.evaluate("setLang('en')")
        self.quiet()
        return self.page

    def quiet(self) -> None:
        """Until the page has fetched what it shows (the live refresh goes on, so no 'network idle')."""
        self.page.wait_for_timeout(150)
        self.page.wait_for_selector("#page .skeleton, #main .skeleton", state="detached", timeout=8000)
        self.page.wait_for_timeout(350)

    def admin(self, page: str, tab: str = "") -> None:
        self.page.evaluate("([p, t]) => { S.formBase = null; S.view = 'admin'; S.admin = p; if (t) S.adminTab[p] = t; render(); }", [page, tab])
        self.quiet()


@pytest.fixture
def screen(browser: Browser, servers: Callable[[str], str]) -> Iterator[Callable[..., Screen]]:
    opened: list[Screen] = []

    def make(role: str = "kiosk", **options: Any) -> Screen:
        s = Screen(browser, servers(role), **options)
        opened.append(s)
        return s

    yield make
    for s in opened:
        s.context.close()


__all__ = ["ADMIN", "USER", "Screen"]
