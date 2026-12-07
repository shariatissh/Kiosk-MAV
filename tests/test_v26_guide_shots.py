"""2.6: screenshots in the in-app guide.

Pictures of user screens are public files (frontend/guide-img/<img>-<fa|en>.webp). Pictures of admin screens
(admin-*) live in backend/app/guide_img and are served only by GET /api/guide/img/<name> behind require_admin,
for the same reason as admin_guide.js: a user must not learn admin screens from the guide.
"""

from __future__ import annotations

import re
from pathlib import Path

from fastapi.testclient import TestClient

from tests.test_kiosk_mav import _login

ROOT = Path(__file__).resolve().parents[1]
PUBLIC = ROOT / "frontend" / "guide.js"
ADMIN = ROOT / "backend" / "app" / "admin_guide.js"
PUB_DIR = ROOT / "frontend" / "guide-img"
ADM_DIR = ROOT / "backend" / "app" / "guide_img"
IMG_RE = re.compile(r'\bimg: "([^"]+)"')


def _imgs(path: Path) -> list[str]:
    return IMG_RE.findall(path.read_text(encoding="utf-8"))


def test_every_picture_exists_in_both_languages():
    pub, adm = _imgs(PUBLIC), _imgs(ADMIN)
    assert len(pub) >= 10 and len(adm) >= 8
    for name in pub:
        assert re.fullmatch(r"[a-z0-9-]+", name) and not name.startswith("admin-"), name
        for lang in ("fa", "en"):
            assert (PUB_DIR / f"{name}-{lang}.webp").is_file(), (name, lang)
    for name in adm:
        assert re.fullmatch(r"admin-[a-z0-9-]+", name), name
        for lang in ("fa", "en"):
            assert (ADM_DIR / f"{name}-{lang}.webp").is_file(), (name, lang)


def test_admin_pictures_stay_out_of_the_public_folder_and_none_are_orphans():
    assert not list(PUB_DIR.glob("admin-*")), "admin screenshots must not be static files"
    used_pub = {f"{n}-{lang}.webp" for n in _imgs(PUBLIC) for lang in ("fa", "en")}
    used_adm = {f"{n}-{lang}.webp" for n in _imgs(ADMIN) for lang in ("fa", "en")}
    assert {p.name for p in PUB_DIR.iterdir()} == used_pub
    assert {p.name for p in ADM_DIR.iterdir()} == used_adm
    for p in [*PUB_DIR.iterdir(), *ADM_DIR.iterdir()]:
        assert p.read_bytes()[8:12] == b"WEBP", p.name
        assert p.stat().st_size < 150_000, p.name  # keep the package small


def test_public_picture_is_static(env_ctx):
    client: TestClient = env_ctx["client"]
    client.cookies.clear()
    name = sorted(PUB_DIR.iterdir())[0].name
    r = client.get(f"/static/guide-img/{name}")
    assert r.status_code == 200 and r.content[8:12] == b"WEBP"


def test_admin_picture_only_for_admins(env_ctx):
    client: TestClient = env_ctx["client"]
    name = sorted(ADM_DIR.iterdir())[0].name
    client.cookies.clear()
    assert client.get(f"/api/guide/img/{name}").status_code == 401
    assert client.get(f"/static/guide-img/{name}").status_code == 404
    user_hdr = _login(client, "operator", "OperPass123!")
    r = client.get(f"/api/guide/img/{name}", headers=user_hdr)
    assert r.status_code == 403 and b"WEBP" not in r.content
    client.cookies.clear()
    admin_hdr = _login(client, "admin", "AdminPass123!")
    r = client.get(f"/api/guide/img/{name}", headers=admin_hdr)
    assert r.status_code == 200
    assert r.headers["content-type"] == "image/webp"
    assert "no-store" in r.headers["cache-control"]
    for bad in ("../admin_guide.js", "admin-x.png", "kiosk-1-fa.webp", "admin-nothing-here-fa.webp", "admin-engines-de.webp"):
        assert client.get(f"/api/guide/img/{bad}", headers=admin_hdr).status_code == 404, bad
