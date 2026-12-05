"""The in-app guide is split by role (2.2.10).

Everything a non-admin may read is in frontend/guide.js (a static file anyone can fetch). The administrators'
part (admin chapters and problems, "For administrators" notes, admin words, admin quick links) is in
backend/app/admin_guide.js and is sent only by GET /api/guide/admin.js behind require_admin, so a user cannot
learn from the guide (UI, static file or guide search) which setting or command would get round a rule.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app.auth.security import SESSION_COOKIE
from tests.test_kiosk_mav import _login

ROOT = Path(__file__).resolve().parents[1]
PUBLIC = ROOT / "frontend" / "guide.js"
ADMIN = ROOT / "backend" / "app" / "admin_guide.js"

ID_RE = re.compile(r'\bid: "([a-z0-9-]+)"')
LINK_RE = re.compile(r"\[\[([a-z0-9-]+)\]\]")


def _admin_ids() -> set[str]:
    return set(ID_RE.findall(ADMIN.read_text(encoding="utf-8")))


def _public_code() -> str:
    """guide.js without its leading comment block (the comment explains the rule and may name it)."""
    text = PUBLIC.read_text(encoding="utf-8")
    return text[text.index("(function ()"):]


def test_admin_guide_is_not_a_static_file():
    assert ADMIN.is_file()
    assert not (ROOT / "frontend" / "admin_guide.js").exists()
    assert not list((ROOT / "frontend").rglob("*admin*guide*"))


def test_public_guide_has_no_admin_content():
    code = _public_code()
    admin_ids = _admin_ids()
    assert len(admin_ids) > 25  # admin chapters + sections really moved
    public_ids = set(ID_RE.findall(code))
    assert not public_ids & admin_ids, "a section id exists in both files"
    assert 'who: "admin"' not in code
    # no link to an admin section, no admin command, no admin screen path
    assert not set(LINK_RE.findall(code)) & admin_ids
    for needle in ("kiosk-mav-ctl", "sudo ", "systemctl", "admin-networks", "USBGuard",
                   "Settings ›", "Sign-in methods ›", "«تنظیمات ›", "روش‌های ورود ›", "“Users”", "«کاربران»",
                   "Roles & formats", "«نقش‌ها و فرمت‌ها»", "**Overview**", "**Quarantine**", "quick.admin", "admin: ["):
        assert needle not in code, needle
    # admin words stay out of the public words page
    for word in ("Company mirror", "Folder pattern", "Required / Advisory", "EICAR", "Audit chain", "SIEM"):
        assert f'"{word}")' not in code, word


def test_anonymous_and_operator_cannot_get_admin_guide(env_ctx):
    client: TestClient = env_ctx["client"]
    # anonymous (sign-in screen): the public guide loads, the admin part does not
    client.cookies.clear()
    pub = client.get("/static/guide.js")
    assert pub.status_code == 200
    assert "KMGuideAdmin" not in pub.text and 'id: "roles"' not in pub.text
    assert client.get("/api/guide/admin.js").status_code == 401
    # no path trick through the static mount reaches it
    for path in ("/static/../backend/app/admin_guide.js", "/static/admin_guide.js", "/static/%2e%2e/backend/app/admin_guide.js"):
        r = client.get(path)
        assert r.status_code == 404 or "KMGuideAdmin" not in r.text, path

    # a signed-in operator (non-admin) is refused and gets none of the admin text
    user_hdr = _login(client, "operator", "OperPass123!")
    r = client.get("/api/guide/admin.js", headers=user_hdr)
    assert r.status_code == 403
    assert "KMGuideAdmin" not in r.text and "kiosk-mav-ctl" not in r.text
    client.cookies.clear()
    r = client.get("/api/guide/admin.js")  # and not via a leftover cookie either
    assert r.status_code == 401


def test_operator_cookie_session_is_refused(env_ctx):
    client: TestClient = env_ctx["client"]
    r = client.post("/api/auth/login", json={"username": "operator", "password": "OperPass123!"})
    assert r.status_code == 200
    assert client.cookies.get(SESSION_COOKIE)  # the browser path: cookie only, like <script src>
    r = client.get("/api/guide/admin.js")
    assert r.status_code == 403
    assert "KMGuideAdmin" not in r.text


def test_admin_gets_admin_guide_uncached(env_ctx):
    client: TestClient = env_ctx["client"]
    admin_hdr = _login(client, "admin", "AdminPass123!")
    r = client.get("/api/guide/admin.js", headers=admin_hdr)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/javascript")
    assert "no-store" in r.headers["cache-control"]
    assert "window.KMGuideAdmin" in r.text
    for sid in ("roles", "users", "policy", "settings-general", "p-engine", "p-chain", "drive-support"):
        assert f'id: "{sid}"' in r.text, sid
    assert "kiosk-mav-ctl admin-networks" in r.text  # the admin-only sign-in note moved here, not lost


def test_admin_guide_follows_admin_api_rules(env_ctx):
    """Same gate as the admin API: two-step sign-in required for admins means no admin guide without it."""
    client: TestClient = env_ctx["client"]
    admin_hdr = _login(client, "admin", "AdminPass123!")
    env_ctx["cm"].update_section("auth", {"require_totp_for_admins": True})
    r = client.get("/api/guide/admin.js", headers=admin_hdr)
    assert r.status_code == 403
    assert "KMGuideAdmin" not in r.text


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_guide_files_fit_together():
    """Both files evaluate; ids are unique; notes sit on public sections; every [[link]] resolves for its reader."""
    script = """
      global.window = {};
      require(process.argv[1]); require(process.argv[2]);
      const G = window.KMGuide, A = window.KMGuideAdmin;
      const txt = (o) => JSON.stringify(o);
      const pub = G.chapters.flatMap((c) => c.sections.map((s) => s.id));
      const adm = [...A.chapters.flatMap((c) => c.sections.map((s) => s.id)), ...Object.values(A.append).flat().map((s) => s.id)];
      const links = (o) => [...txt(o).matchAll(/\\[\\[([a-z0-9-]+)\\]\\]/g)].map((m) => m[1]);
      console.log(JSON.stringify({
        pub, adm,
        chapters: G.chapters.map((c) => c.id), admChapters: A.chapters.map((c) => c.id), before: A.before,
        appendTo: Object.keys(A.append), notes: Object.keys(A.notes),
        pubLinks: links(G), admLinks: links(A), quick: G.quick, admQuick: A.quick,
        adminWho: A.chapters.every((c) => c.who === "admin" && c.sections.every((s) => s.who === "admin"))
          && Object.values(A.append).flat().every((s) => s.who === "admin"),
      }));
    """
    out = subprocess.run(["node", "-e", script, str(ADMIN), str(PUBLIC)], capture_output=True, text=True, timeout=30, check=True)
    d = json.loads(out.stdout)
    pub, adm = set(d["pub"]), set(d["adm"])
    assert len(pub) == len(d["pub"]) and len(adm) == len(d["adm"]) and not pub & adm
    assert d["before"] in d["chapters"] and set(d["appendTo"]) <= set(d["chapters"])
    assert set(d["notes"]) <= pub  # admin notes only extend public sections
    assert set(d["pubLinks"]) <= pub  # a user's guide never links to what it does not have
    assert set(d["admLinks"]) <= pub | adm
    assert set(d["quick"]["all"]) <= pub and "admin" not in d["quick"]
    assert set(d["admQuick"]) <= adm
    assert d["adminWho"]  # also marked admin, so the client filter hides them as a second line of defence
