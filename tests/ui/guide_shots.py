"""Takes the pictures of the in-app guide again, from the example server, in both languages.

    python -m tests.ui.guide_shots                 (all of them)
    python -m tests.ui.guide_shots kiosk-3 admin-backup

Needs requirements-ui.txt and Chromium (KMAV_CHROMIUM names an installed one). Look at every new picture before you
commit it. The two GRUB pictures are drawings and are left alone.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

from PIL import Image
from playwright.sync_api import Browser, Page, Route, sync_playwright

from tests.ui.conftest import Screen, start_server
from tests.ui.devserver import ADMIN, USER

ROOT = Path(__file__).resolve().parents[2]
SIZE = {"width": 1280, "height": 800}

HEALTH = {"hostname": "kiosk-lobby", "kernel": "6.8.0-90-generic", "uptime_seconds": 86400 * 12 + 4000,
          "services": [{"name": n, "state": "active", "essential": True} for n in ("kiosk-mav", "kiosk-mav-helperd", "nginx")]}
CARD = {"name": "enp1s0", "kind": "ethernet", "mac": "00:00:5e:00:53:10", "carrier": True, "speed_mbps": 1000, "ipv4": ["192.0.2.25/24"], "ipv6": [],
        "gateway": "192.0.2.1", "configured": {"mode": "dhcp", "backend": "networkmanager"}}
SAFE = {"checks": {"kernel_usb_cves": {"ok": True, "verified": True, "findings": []}, "hardening": {"ok": True, "failed_ids": [], "failed": 0}}}
NETWORK = {"hostname": "kiosk-lobby", "interfaces": [CARD], "default_routes": [{"gateway": "192.0.2.1", "interface": "enp1s0"}],
           "dns": {"servers": ["192.0.2.53"], "search": [], "stub_resolver": False, "per_link": {}}}


# no messages that pass by, and no folder of this machine
TIDY = """(base) => {
  document.querySelectorAll('.toast').forEach((t) => t.remove());
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (walk.nextNode()) {
    const n = walk.currentNode;
    if (n.data.includes(base)) n.data = n.data.replaceAll(new RegExp(base + '/[a-z-]+/data/staging', 'g'), '/srv/news-archive').replaceAll(new RegExp(base + '/[a-z-]+/data', 'g'), '/var/lib/kiosk-mav').replaceAll(new RegExp(base + '/[a-z-]+/bin', 'g'), '/usr/bin');
  }
}"""


def patched(page: Page, path: str, data: dict) -> None:  # type: ignore[type-arg]
    """The machine that takes the pictures must not be in them."""
    def answer(route: Route) -> None:
        r = route.fetch()
        body = {**r.json(), **data}
        if "checks" in data:
            body["checks"] = {**r.json()["checks"], **data["checks"]}
        route.fulfill(response=r, body=json.dumps(body))
    page.route(f"**{path}", answer)


class Camera:
    def __init__(self, browser: Browser, lang: str, only: set[str], base: Path):
        self.browser, self.lang, self.only, self.base = browser, lang, only, base
        self.servers: dict[str, str] = {}
        self.running: list = []  # type: ignore[type-arg]

    def wants(self, *names: str) -> bool:
        return not self.only or bool(self.only & set(names))

    def server(self, role: str) -> str:
        if role not in self.servers:
            proc, url = start_server(role, self.base / f"{role}-{self.lang}", KMAV_DEV_NAMES=self.lang, KMAV_DEV_AV_SECONDS="0.4")
            self.running.append(proc)
            self.servers[role] = url
        return self.servers[role]

    def screen(self, role: str = "kiosk", who: tuple[str, str] | None = ADMIN) -> Screen:
        s = Screen(self.browser, self.server(role), viewport=SIZE, color_scheme="light")
        if who:
            s.sign_in(who, lang=self.lang)
        else:
            s.open()
            s.page.evaluate("(l) => setLang(l)", self.lang)
        return s

    def shot(self, s: Screen, name: str, wait: int = 500) -> None:
        if not self.wants(name):
            return
        s.page.mouse.move(1, 1)
        s.page.wait_for_timeout(wait)
        s.page.evaluate(TIDY, str(self.base))
        folder = ROOT / ("backend/app/guide_img" if name.startswith("admin-") else "frontend/guide-img")
        img = Image.open(io.BytesIO(s.page.screenshot())).convert("RGB")
        img.save(folder / f"{name}-{self.lang}.webp", quality=80, method=6)
        print("taken", name, self.lang, flush=True)


def transfer_pictures(c: Camera, t: Callable[[str, str], str]) -> None:
    s = c.screen(who=None)
    c.shot(s, "login")
    s.context.close()
    s = c.screen(who=USER)
    p = s.page
    p.evaluate("openGuide(null)")
    c.shot(s, "guide-home", 900)
    p.evaluate("S.view = 'kiosk'; render()")
    p.wait_for_selector(".device")
    c.shot(s, "kiosk-1")
    p.click(".device")
    p.wait_for_selector("[data-mode=all]")
    c.shot(s, "kiosk-2", 900)
    if c.wants("kiosk-check"):
        p.click("#only-check")
        p.wait_for_selector(".result", timeout=120000)
        c.shot(s, "kiosk-check", 900)
        p.click("#res-new")
        p.click(".device")
    p.click("[data-mode=pick]")
    p.wait_for_selector("[data-pick]")
    p.locator("[data-pick]").first.click()
    c.shot(s, "kiosk-2-pick")
    p.click("[data-mode=all]")
    p.click("#next-btn")
    p.locator("#main input").first.fill(t("مصاحبه وزیر", "Minister interview"))
    c.shot(s, "kiosk-3")
    p.click("#next-btn")
    p.wait_for_selector("#next-btn", timeout=120000)
    c.shot(s, "kiosk-4", 900)
    p.click("#next-btn")
    p.wait_for_selector(".result", timeout=300000)
    c.shot(s, "kiosk-5", 900)
    p.click("#res-details")
    c.shot(s, "kiosk-5-details", 900)
    p.keyboard.press("Escape")
    p.evaluate("S.view = 'history'; render()")
    c.shot(s, "history", 1200)
    p.evaluate("showTransfer('TX-A1')")
    c.shot(s, "software-wait", 900)
    s.context.close()


def moving_pictures(c: Camera, t: Callable[[str, str], str]) -> None:
    """The two live views need a drive that keeps the kiosk busy for a while."""
    from tests.test_kiosk_mav import _generate_valid_jpeg_bytes

    s = c.screen(who=USER)
    p = s.page
    p.wait_for_selector(".device")
    folder = c.base / f"kiosk-{c.lang}" / "usb" / "DCIM" / "101CANON"
    folder.mkdir()
    picture = _generate_valid_jpeg_bytes()
    for i in range(900):
        (folder / f"IMG_{i:04d}.JPG").write_bytes(picture)
    p.click(".device")
    p.click("[data-mode=all]")
    p.click("#next-btn")
    p.locator("#main input").first.fill(t("مصاحبه وزیر", "Minister interview"))
    p.click("#next-btn")
    p.wait_for_selector("#review-stop")
    c.shot(s, "kiosk-4-live", 450)
    p.wait_for_selector("#next-btn", timeout=120000)
    p.click("#next-btn")
    p.wait_for_timeout(8000)
    c.shot(s, "kiosk-5-run", 4000)
    s.context.close()
    shutil.rmtree(folder)


def disguised_picture(c: Camera, t: Callable[[str, str], str]) -> None:
    file = c.base / f"kiosk-{c.lang}" / "usb" / "DCIM/100/IMG_0000.jpg"
    c.server("kiosk")
    s = c.screen(who=USER)
    p = s.page
    p.click(".device")
    p.click("[data-mode=all]")
    p.click("#next-btn")
    p.locator("#main input").first.fill(t("عکس‌های همایش", "Conference photos"))
    p.click("#next-btn")
    p.wait_for_selector("#next-btn", timeout=120000)
    good = file.read_bytes()
    file.write_bytes(b"\x7fELF\x02\x01\x01" + b"\0" * 300)  # changed after the first look, as a bad drive could do
    p.click("#next-btn")
    p.wait_for_selector(".result.err", timeout=300000)
    c.shot(s, "kiosk-5-disguised", 900)
    file.write_bytes(good)
    s.context.close()


def admin_pictures(c: Camera, t: Callable[[str, str], str]) -> None:
    s = c.screen()
    p = s.page
    patched(p, "/api/admin/system/health", HEALTH)
    patched(p, "/api/admin/system/network", NETWORK)
    patched(p, "/api/admin/health", SAFE)
    patched(p, "/api/admin/overview", {"media_capabilities": [{"key": k, "ok": k != "apfs", "how": "" if k != "apfs" else "apfs-fuse"} for k in (
        "fat_exfat", "ntfs", "hfsplus", "apfs", "bitlocker", "luks", "ext_xfs_btrfs", "optical")]})
    for name, page, tab in (("overview", "overview", ""), ("engines", "engines", ""), ("policy", "policy", ""), ("quarantine", "quarantine", ""), ("transfers", "transfers", ""),
                            ("audit", "audit", ""), ("roles", "roles", "roles"), ("software", "software", ""), ("users", "users", ""), ("destinations", "destinations", ""),
                            ("settings", "settings", "general"), ("system", "system", "status"), ("backup", "system", "backup"), ("host", "system", "host"),
                            ("report", "report", "")):
        if c.wants(f"admin-{name}"):
            if name == "destinations":
                p.evaluate("api('/api/destinations/1/test', { method: 'POST' })")
            s.admin(page, tab)
            if name == "report":
                p.locator("#rp-per").select_option("0")
            c.shot(s, f"admin-{name}", 900)

    if c.wants("admin-role-formats", "admin-role-families", "admin-role-software"):
        s.admin("roles", "roles")
        p.click("#add-role")
        p.wait_for_timeout(500)
        p.locator(".sheet input").first.fill(t("شبکه و فناوری اطلاعات", "Network and IT"))
        p.locator(".sheet button", has_text=t("مهندسی و نقشه‌کشی", "Engineering")).first.click()
        p.locator(".sheet-body").evaluate("(e) => { e.scrollTop = 0; }")
        c.shot(s, "admin-role-formats", 700)
        p.locator(".sheet .fmt-group").nth(6).evaluate("(e) => e.scrollIntoView({ block: 'start' })")
        c.shot(s, "admin-role-families", 700)
        p.locator('.sheet [data-soft="approved"]').first.click()
        p.locator('.sheet [data-soft="approved"]').first.evaluate("(e) => e.closest('.choices').scrollIntoView({ block: 'start' })")
        c.shot(s, "admin-role-software", 700)
        p.keyboard.press("Escape")

    if c.wants("admin-filetest", "admin-filetest-many", "admin-filetest-result"):
        from backend.app.scanners.base import EICAR_TEST_STRING
        from tests.test_kiosk_mav import _generate_valid_jpeg_bytes

        s.page.evaluate("S.formBase = null; sheetStack.slice().forEach((x) => x.close())")
        s.admin("filetest")
        p.wait_for_selector("#ft-drop")
        c.shot(s, "admin-filetest")
        jpg = _generate_valid_jpeg_bytes()
        files = [("photo-01.jpg", jpg), ("photo-02.jpg", jpg), ("photo-03.jpg", b"\x7fELF\x02\x01\x01" + b"\0" * 300), ("note.jpg", _generate_valid_jpeg_bytes(EICAR_TEST_STRING.encode())),
                 ("setup.exe", b"MZ\x90\0" + b"\0" * 300)]
        p.set_input_files("#ft-file", [{"name": n, "mimeType": "application/octet-stream", "buffer": b} for n, b in files])
        p.wait_for_selector(".ft-hero", timeout=120000)
        p.wait_for_timeout(2500)
        c.shot(s, "admin-filetest-many", 900)
        p.locator(".ft-ups button, .ft-ups [role=button]", has_text="photo-03.jpg").first.click()
        c.shot(s, "admin-filetest-result", 900)
    s.context.close()

    if c.wants("admin-rollout", "admin-notify", "admin-central"):
        s = c.screen("central")
        patched(s.page, "/api/central/overview", {"ca_ready": True})
        for name, page in (("rollout", "rollout"), ("notify", "notify"), ("central", "overview")):
            s.admin(page)
            c.shot(s, f"admin-{name}", 900)
        s.context.close()


def main(only: set[str]) -> None:
    with tempfile.TemporaryDirectory() as tmp, sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.environ.get("KMAV_CHROMIUM") or None)
        for lang in ("fa", "en"):
            c = Camera(browser, lang, only, Path(tmp))
            pick = (lambda fa, en: fa) if lang == "fa" else (lambda fa, en: en)
            try:
                if not only or any(not n.startswith("admin-") for n in only - {"kiosk-5-disguised", "kiosk-4-live", "kiosk-5-run"}):
                    transfer_pictures(c, pick)
                if c.wants("kiosk-5-disguised"):
                    disguised_picture(c, pick)
                if not only or any(n.startswith("admin-") for n in only):
                    admin_pictures(c, pick)
                if c.wants("kiosk-4-live", "kiosk-5-run"):  # last: the transfer is still running afterwards
                    moving_pictures(c, pick)
            finally:
                for proc in c.running:
                    proc.terminate()
                    proc.wait(10)
        browser.close()


if __name__ == "__main__":
    main(set(sys.argv[1:]))
