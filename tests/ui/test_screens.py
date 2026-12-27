"""The pages in a real browser: what the review of 2.16 found by hand is found here by a machine (item 83)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import struct
import time
from collections.abc import Callable

import pytest

from tests.ui.conftest import ROLES, Screen
from tests.ui.devserver import ADMIN, USER

PHONE = {"viewport": {"width": 390, "height": 844}, "has_touch": True}

# what is wrong on the page that is open now: things out of the window, controls without a name, broken texts
LOOK = """() => {
  const out = [], root = document.documentElement;
  const vis = (e) => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0 && getComputedStyle(e).visibility !== 'hidden'; };
  if (root.scrollWidth > innerWidth + 1) {
    const who = [...document.querySelectorAll('body *')].filter((e) => { const r = e.getBoundingClientRect(); return r.width && (r.right > innerWidth + 2 || r.left < -2); });
    out.push(`wider than the window: ${root.scrollWidth} ${who.slice(0, 3).map((e) => `${e.tagName}#${e.id}.${e.className}`).join(' | ')}`);
  }
  for (const e of document.querySelectorAll('button, a, input, select, textarea')) {
    if (!vis(e) || e.type === 'hidden') continue;
    const name = (e.getAttribute('aria-label') || e.title || (e.tagName === 'SELECT' ? '' : e.textContent) || '').trim()
      || [...(e.labels || [])].map((l) => l.textContent.trim()).join('') || e.getAttribute('aria-labelledby') || e.placeholder;
    if (!name) out.push(`no name: ${e.outerHTML.slice(0, 120)}`);
  }
  const text = (document.querySelector('#page') || document.querySelector('#main')).innerText;
  for (const bad of text.match(/\\b(undefined|NaN|\\[object Object\\])\\b/g) || []) out.push(`text: ${bad}`);
  const plain = text.replace(/[\\w./-]*\\.[a-z]{2,4}\\b/g, '');
  for (const code of plain.match(/\\b(CRITICAL|WARNING|ERROR|INFO|aborted_\\w+|auth\\.login_\\w+)\\b/g) || []) out.push(`raw word: ${code}`);
  return [...new Set(out)];
}"""


# there only when there is something to do: the page itself says so in the other case
ONLY_SOMETIMES = (
    "#ag-emerg",  # the device belongs to a console
    "#rs-start",  # a user has asked for help
    "#sh-open",  # the terminal was switched on by root and this is the kiosk's own screen
    "[data-iface]", "[data-wifi]",  # network cards, at the kiosk's own screen
    "[data-lic]", "[data-eref]",  # an engine with a licence was built
    "#ro-file, #ro-new",  # no upgrade is on its way
    "#ov-harden",  # a hardening check has failed
)


def every_page(s: Screen) -> list[tuple[str, str]]:
    pages = s.page.evaluate("NAV().flatMap((g) => g.items.map((i) => i[0]))")
    out: list[tuple[str, str]] = []
    for name in pages:
        s.admin(name)
        n = s.page.locator("#page [role=tab]").count()
        out += [(name, str(i)) for i in range(max(n, 1))]
    return out


@pytest.mark.parametrize("lang", ["fa", "en"])
@pytest.mark.parametrize("size", ["desk", "phone"])
@pytest.mark.parametrize("role", ROLES)
def test_every_admin_page(screen: Callable[..., Screen], role: str, size: str, lang: str) -> None:
    """62, 63, 64, 66: nothing out of the window, every control has a name, no raw codes, no errors."""
    s = screen(role, **(PHONE if size == "phone" else {}), color_scheme="dark" if (size == "phone") != (lang == "en") else "light")
    s.sign_in(lang=lang)
    wrong: list[str] = []
    for name, tab in every_page(s):
        s.admin(name)
        tabs = s.page.locator("#page [role=tab]")
        if tab != "0":
            tabs.nth(int(tab)).click()
            s.quiet()
        wrong += [f"{role} {name}/{tab}: {w}" for w in s.page.evaluate(LOOK)]
        wrong += [f"{role} {name}/{tab}: {p}" for p in s.problems]
        s.problems.clear()
    assert not wrong, "\n".join(wrong)


def test_every_search_result_and_guide_place_exists(screen: Callable[..., Screen]) -> None:
    """A tapped search result or "open this page" in the guide lights up a thing that is really there."""
    wrong = []
    for role in ROLES:
        s = screen(role)
        s.sign_in()
        places = s.page.evaluate("""async () => {
          if (!window.KMGuideAdmin) await loadAdminGuide();
          const a = SEARCH_INDEX().filter((x) => x.go && x.go.page && x.go.spot).map((x) => [x.go.page, x.go.tab || '', x.go.spot, x.title]);
          const b = GD().chapters.flatMap((c) => c.sections).filter((x) => x.where && x.where.view === 'admin' && guideFits(x) && guideCanGo(x.where))
            .map((x) => [x.where.page, x.where.tab || '', x.where.spot || '', 'guide ' + x.id]);
          return [...a, ...b];
        }""")
        assert len(places) > 40
        for (page, tab), group in _grouped(places).items():
            s.admin(page, tab)
            # a folded part is opened by the page itself when the place is inside it
            for spot, title in group:
                if spot and not s.page.locator(spot).count():
                    wrong.append(f"{role} {page}/{tab} {spot} ({title})")
        wrong += [f"{role}: {p}" for p in s.problems]
    wrong = [w for w in wrong if not any(f" {x} " in w for x in ONLY_SOMETIMES)]
    assert not wrong, "\n".join(wrong)


def _grouped(places: list[list[str]]) -> dict[tuple[str, str], list[tuple[str, str]]]:
    out: dict[tuple[str, str], list[tuple[str, str]]] = {}
    for page, tab, spot, title in places:
        out.setdefault((page, tab), []).append((spot, title))
    return out


def _press(s: Screen, text: str) -> None:
    """Types with the keyboard on the screen only."""
    kb = s.page.locator("#osk")
    for ch in text:
        key = kb.locator(f'[data-ch="{ch}"]')
        if not key.count() and ch.isupper():
            kb.locator('[data-act="shift"]').click()
        elif not key.count():
            kb.locator('[data-act="sym"]').click()
        key.first.click()
        if not kb.locator('[data-ch="q"], [data-ch="ض"], .osk-pad').count():
            kb.locator('[data-act="sym"]').click()


def test_on_screen_keyboard(screen: Callable[..., Screen]) -> None:
    """5, 6, 95: every symbol, number and e-mail fields, and signing in without any other keyboard."""
    s = screen(viewport={"width": 1280, "height": 1024}, has_touch=True)
    page = s.open("?kiosk=1&osk=1")
    page.locator("#login-username").tap()
    _press(s, USER[0])
    page.locator("#login-password").tap()
    symbols = "!@#$%^&*()-_=+[]{}\\|;:'`~<>/?,."
    for ch in symbols:
        kb = page.locator("#osk")
        if not kb.locator("[data-ch]").filter(has_text=re.compile(f"^{re.escape(ch)}$")).count():
            kb.locator('[data-act="sym"]').click()
        kb.locator("[data-ch]").filter(has_text=re.compile(f"^{re.escape(ch)}$")).first.click()
    assert page.input_value("#login-password") == symbols
    # the eye shows it, and a second tap hides it
    eye = page.locator("[data-pw-eye]").first
    eye.click()
    assert page.get_attribute("#login-password", "type") == "text"
    eye.click()
    assert page.get_attribute("#login-password", "type") == "password"
    page.fill("#login-password", "")
    if not page.locator('#osk [data-ch="q"]').count():
        page.locator('#osk [data-act="sym"]').click()
    _press(s, USER[1])
    assert page.input_value("#login-password") == USER[1]
    page.locator('#osk [data-act="enter"]').click()
    page.wait_for_selector("#user-chip")
    assert not s.problems

    s = screen(viewport={"width": 1280, "height": 1024}, has_touch=True)
    page = s.sign_in(query="?kiosk=1&osk=1")
    s.admin("policy")
    page.locator("#pol-votes").tap()
    page.locator('#osk [data-act="back"]').click()
    _press(s, "2")
    page.locator('#osk [data-act="hide"]').click()
    assert page.input_value("#pol-votes") == "2"
    assert page.get_attribute("#pol-votes", "type") == "number"
    page.evaluate("S.formBase = null")
    s.admin("users")
    page.click("#add-user")
    mail = page.locator('input[type="email"]').first
    mail.tap()
    _press(s, "a.b@x.ir")
    page.locator('#osk [data-act="hide"]').click()
    assert mail.input_value() == "a.b@x.ir"


def test_an_error_of_one_action_does_not_cover_the_page(screen: Callable[..., Screen]) -> None:
    """7: only a server that really does not answer; what was typed stays."""
    s = screen()
    page = s.sign_in()
    s.admin("policy")
    page.fill("#pol-votes", "3")
    page.route("**/api/admin/ping-503", lambda r: r.fulfill(status=503, content_type="application/json", body='{"detail":"HELPER_UNAVAILABLE"}'))
    page.evaluate("fetch('/api/admin/ping-503')")
    page.wait_for_timeout(2500)
    assert not page.locator("#outage-overlay:not(.hidden)").count()
    page.route("**/api/**", lambda r: r.fulfill(status=502, content_type="text/html", body="<h1>502</h1>"))
    page.evaluate("fetch('/api/health')")
    page.wait_for_selector("#outage-overlay:not(.hidden)", timeout=15000)
    page.unroute("**/api/**")
    page.wait_for_selector("#outage-overlay.hidden", state="attached", timeout=15000)
    assert page.input_value("#pol-votes") == "3"


def test_unsaved_changes_are_asked_about(screen: Callable[..., Screen]) -> None:
    """69"""
    s = screen()
    page = s.sign_in()
    s.admin("policy")
    page.fill("#pol-votes", "3")
    page.click('.nav-item[data-page="overview"]')
    dialog = page.locator("[role=dialog], .sheet").last
    dialog.wait_for()
    assert page.locator("#pol-votes").count()
    dialog.locator("button", has_text=re.compile("نگه|ماندن|برگشت|انصراف|ادامه")).first.click()
    assert page.input_value("#pol-votes") == "3"


def test_check_only_and_a_transfer(screen: Callable[..., Screen]) -> None:
    """92 and the whole way of a user, on a phone-sized and a kiosk-sized window."""
    for options in ({"viewport": {"width": 1280, "height": 1024}}, PHONE):
        s = screen(**options)
        page = s.sign_in(USER)
        page.click(".device")
        page.click("#only-check")
        page.wait_for_selector(".result", timeout=60000)
        assert "هنوز چیزی منتقل نشده" in page.inner_text(".result")
        assert not page.evaluate(LOOK), page.evaluate(LOOK)
        assert not s.problems, s.problems
    before = page.evaluate("fetch('/api/transfers?limit=1').then((r) => r.json()).then((l) => l.length)")
    assert before == 1


def test_typing_goes_on_when_a_drive_is_plugged_in(screen: Callable[..., Screen]) -> None:
    """77"""
    s = screen()
    page = s.sign_in(USER)
    page.click(".device")
    page.wait_for_timeout(400)
    page.click("[data-mode=all]")
    page.click("#next-btn")
    page.wait_for_selector("#main input")
    field = page.locator("#main input").first
    field.fill("مصاحبه")
    field.evaluate("(e) => e.setSelectionRange(3, 3)")
    page.wait_for_timeout(4500)  # two rounds of the drive refresh
    assert page.evaluate("document.activeElement && document.activeElement.value") == "مصاحبه"
    assert page.evaluate("document.activeElement.selectionStart") == 3


def _code(secret: str, at: float) -> str:
    mac = hmac.new(base64.b32decode(secret + "=" * (-len(secret) % 8)), struct.pack(">Q", int(at // 30)), hashlib.sha1).digest()
    i = mac[-1] & 15
    return f"{(struct.unpack('>I', mac[i:i + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def test_two_step_sign_in_with_a_recovery_code(screen: Callable[..., Screen]) -> None:
    """8, 38: turn it on, keep the codes, sign in with one when the phone is lost, turn it off again."""
    s = screen("mav")
    page = s.sign_in(USER)
    page.click("#user-chip")
    page.locator('[role="menuitem"], .menu button', has_text="دومرحله‌ای").first.click()
    page.wait_for_selector(".sheet svg, .sheet img")
    secret = page.locator(".sheet .path-box").first.text_content() or ""
    page.locator(".sheet input").first.fill(_code(secret.replace(" ", "").strip(), time.time()))
    page.locator(".sheet .btn-primary").first.click()
    page.locator(".sheet", has_text=re.compile("[a-zA-Z0-9]{4,5}-[a-zA-Z0-9]{4,5}")).wait_for()
    codes = re.findall(r"\b[A-Za-z0-9]{4,5}-[A-Za-z0-9]{4,5}\b", page.inner_text(".sheet"))
    assert len(codes) == 10

    def sign_in_with(code: str) -> Screen:
        t = screen("mav")
        p = t.open()
        p.fill("#login-username", USER[0])
        p.fill("#login-password", USER[1])
        p.click("#login-btn")
        p.wait_for_selector("#otp-field:not(.hidden)")
        p.click("#otp-other")
        p.fill("#login-otp", code)
        p.click("#login-btn")
        return t

    t = sign_in_with(codes[0])
    t.page.wait_for_selector("#user-chip")
    again = sign_in_with(codes[0])  # a code works once
    again.page.wait_for_selector("#login-error:not(.hidden)")
    t.page.click("#user-chip")
    t.page.locator('[role="menuitem"], .menu button', has_text="دومرحله‌ای").first.click()
    t.page.locator(".sheet input").first.fill(codes[1])
    t.page.click('[data-ts="disable"]')
    t.page.wait_for_selector(".sheet", state="detached")
    assert t.page.evaluate("S.user.totp_enabled") is False


def test_the_kiosks_own_screen(screen: Callable[..., Screen]) -> None:
    """37, 72: no SSO button without the option, plain words where files cannot be chosen."""
    s = screen()

    def with_sso(route) -> None:  # type: ignore[no-untyped-def]
        r = route.fetch()
        route.fulfill(response=r, json={**r.json(), "oidc_enabled": True})

    s.page.route("**/api/auth/providers", with_sso)
    link = 'a[href^="/api/auth/oidc/start"]'
    assert s.open().locator(link).count() == 1
    assert s.open("?kiosk=1&osk=1").locator(link).count() == 0
    assert s.open("?kiosk=1&osk=1&sso=1").locator(link).get_attribute("href") == "/api/auth/oidc/start?ui=kiosk.osk.sso"
    s.page.unroute("**/api/auth/providers")
    s.sign_in(query="?kiosk=1")
    s.admin("filetest")
    assert "رایانه" in s.page.inner_text("#page .banner")


CONTRAST = """() => {
  const lum = (c) => { const f = c.map((v) => { v /= 255; return v <= .03928 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4; }); return .2126 * f[0] + .7152 * f[1] + .0722 * f[2]; };
  const cv = document.createElement('canvas').getContext('2d', { willReadFrequently: true });
  const rgba = (s) => { cv.clearRect(0, 0, 1, 1); cv.fillStyle = s; cv.fillRect(0, 0, 1, 1); const d = cv.getImageData(0, 0, 1, 1).data; return [d[0], d[1], d[2], d[3] / 255]; };
  const over = (t, b) => [0, 1, 2].map((i) => t[i] * t[3] + b[i] * (1 - t[3]));
  const out = new Set();
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (walk.nextNode()) {
    const n = walk.currentNode, e = n.parentElement;
    if (!n.data.trim() || e.closest('[disabled], [aria-disabled=true], .sr-only, svg, script, style')) continue;
    const r = e.getBoundingClientRect(), st = getComputedStyle(e);
    if (!r.width || !r.height || st.visibility === 'hidden') continue;
    let alpha = 1, layers = [], picture = false;
    for (let p = e; p; p = p.parentElement) { const c = getComputedStyle(p); alpha *= Number(c.opacity); if (c.backgroundImage !== 'none') picture = true; const b = rgba(c.backgroundColor); layers.push(b); if (b[3] === 1) break; }
    if (alpha < .99 || picture) continue;
    let bg = [255, 255, 255];
    for (const l of layers.reverse()) bg = over(l, bg);
    const fg = over(rgba(st.color), bg), a = lum(fg), b = lum(bg), ratio = (Math.max(a, b) + .05) / (Math.min(a, b) + .05);
    const big = parseFloat(st.fontSize) >= 24 || (parseFloat(st.fontSize) >= 18.6 && Number(st.fontWeight) >= 700);
    if (ratio < (big ? 3 : 4.5) - .02) out.add(`${ratio.toFixed(2)} ${e.tagName}.${e.className} "${n.data.trim().slice(0, 30)}"`);
  }
  return [...out];
}"""


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_texts_can_be_read(screen: Callable[..., Screen], scheme: str) -> None:
    """67: contrast of at least 4.5 (3 for large letters)."""
    wrong = []
    s = screen(color_scheme=scheme)
    s.sign_in()
    for name in s.page.evaluate("NAV().flatMap((g) => g.items.map((i) => i[0]))"):
        s.admin(name)
        wrong += [f"{name}: {w}" for w in s.page.evaluate(CONTRAST)]
    s.page.evaluate("S.view = 'kiosk'; render()")
    s.page.wait_for_timeout(800)
    wrong += [f"transfer: {w}" for w in s.page.evaluate(CONTRAST)]
    assert not wrong, "\n".join(sorted(set(wrong)))


def test_reports_have_pages_and_a_file(screen: Callable[..., Screen]) -> None:
    """70, 91"""
    s = screen()
    page = s.sign_in()
    s.admin("transfers")
    page.click("[data-tx]")
    page.evaluate("window.print = () => { window.printed = 1; }")
    page.click("#tx-print")
    page.wait_for_timeout(500)
    assert page.evaluate("window.printed") == 1
    page.evaluate("dispatchEvent(new Event('afterprint'))")
    page.keyboard.press("Escape")
    s.admin("audit")
    with page.expect_download() as d:
        page.locator("#page button", has_text="CSV").first.click()
    assert d.value.suggested_filename.endswith(".csv")


def test_admin_is_not_shown_to_a_user(screen: Callable[..., Screen]) -> None:
    s = screen()
    page = s.sign_in(USER)
    assert not page.locator('[data-go="admin"]').count()
    assert page.evaluate("fetch('/api/guide/admin.js').then((r) => r.status)") in (401, 403)
    assert ADMIN[0] not in page.inner_text("body")
