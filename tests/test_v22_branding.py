"""2.2: branding. The organisation's name, logo, colour and sign-in background on the public layer only; SVG is
rebuilt from an allow-list, raster images are re-encoded, red is refused and contrast is checked."""

from __future__ import annotations

import io

import pytest
from fastapi.testclient import TestClient
from PIL import Image

from backend.app import branding
from backend.app.main import create_app
from tests.test_kiosk_mav import _login

EVIL_SVG = b"""<?xml version="1.0"?>
<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 100 100" onload="alert(1)">
  <script>alert(1)</script>
  <foreignObject><iframe src="https://evil.example"/></foreignObject>
  <style>@import url(https://evil.example/x.css);</style>
  <a href="javascript:alert(1)"><rect width="10" height="10"/></a>
  <image href="https://evil.example/track.png" width="1" height="1"/>
  <use xlink:href="https://evil.example/x.svg#a"/>
  <use href="#ok"/>
  <rect id="ok" x="1" y="1" width="98" height="98" fill="#123456" style="fill:url(https://evil.example/a)"/>
  <circle cx="50" cy="50" r="20" fill="url(#g)" onclick="x()"/>
  <linearGradient id="g"><stop offset="0" stop-color="#fff"/></linearGradient>
  <text x="10" y="90" font-family="Vazirmatn">ACME</text>
</svg>"""


def _png(w: int, h: int, alpha: bool = True) -> bytes:
    buf = io.BytesIO()
    img = Image.new("RGBA" if alpha else "RGB", (w, h), (20, 80, 200, 0) if alpha else (20, 80, 200))
    img.info["comment"] = "secret-exif"
    img.save(buf, "PNG")
    return buf.getvalue()


def _jpg(w: int, h: int) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (w, h), (10, 120, 90)).save(buf, "JPEG")
    return buf.getvalue()


def test_svg_is_rebuilt_from_an_allow_list():
    out = branding.sanitize_svg(EVIL_SVG).decode()
    for bad in ("script", "foreignObject", "iframe", "onload", "onclick", "javascript", "evil.example", "<style", "<image", "<a "):
        assert bad not in out, bad
    assert 'href="#ok"' in out and 'fill="url(#g)"' in out and "ACME" in out and 'viewBox="0 0 100 100"' in out
    with pytest.raises(branding.BrandingError):
        branding.sanitize_svg(b'<!DOCTYPE svg [<!ENTITY x "y">]><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1">&x;</svg>')
    with pytest.raises(branding.BrandingError):
        branding.sanitize_svg(b'<html><body/></html>')
    with pytest.raises(branding.BrandingError):
        branding.sanitize_svg(b'<svg xmlns="http://www.w3.org/2000/svg"><rect/></svg>')  # no size


def test_accent_colour_rules():
    with pytest.raises(branding.BrandingError):
        branding.palette("#e11d48")  # the threat colour
    with pytest.raises(branding.BrandingError):
        branding.palette("#ff2a1a")
    with pytest.raises(branding.BrandingError):
        branding.palette("blue")
    p = branding.palette("#0F766E")
    assert p["accent"] == "#0f766e" and p["light"]["on_tint"] in ("#ffffff", "#0b1020")
    assert branding.contrast(p["light"]["tint_text"], "#ffffff") >= 4.5
    assert branding.contrast(p["dark"]["tint_text"], "#1c1c1e") >= 4.5
    assert any("روشن" in w for w in branding.palette("#cfe3ff")["warnings"])
    assert any("سبز" in w for w in branding.palette("#16a34a")["warnings"])


def test_branding_api_public_layer_and_images(env_ctx):
    client: TestClient = env_ctx["client"]
    admin = _login(client, "admin", "AdminPass123!")
    assert client.put("/api/admin/branding", headers=admin, json={"accent": "#dc2626"}).status_code == 400
    assert client.put("/api/admin/branding", headers=admin, json={"public_name": "<b>x</b>"}).status_code == 400
    r = client.put("/api/admin/branding", headers=admin,
                   json={"public_name": "درگاه امن اکمه", "tagline": "ورود فایل به شبکه اداری", "accent": "#0f766e"})
    assert r.status_code == 200, r.text

    # public layer: name, theme, title; the real product name and version are not shown to remote clients
    prov = client.get("/api/auth/providers").json()
    assert prov["site_name"] == "درگاه امن اکمه" and prov["brand"]["tagline"] == "ورود فایل به شبکه اداری"
    assert "--tint: #0f766e" in client.get("/branding/theme.css").text
    assert "<title>درگاه امن اکمه</title>" in client.get("/").text
    remote = TestClient(create_app(), client=("10.9.9.9", 1))
    h = remote.get("/api/health").json()
    assert "version" not in h and "service" not in h
    assert "version" in client.get("/api/health").json()  # the appliance itself (upgrade checks) still sees it

    # logo: SVG sanitised, PNG re-encoded (metadata gone), too small / too big / wrong type refused
    r = client.post("/api/admin/branding/logo", headers=admin, files={"file": ("logo.svg", EVIL_SVG, "image/svg+xml")})
    assert r.status_code == 200, r.text
    served = client.get(r.json()["public"]["logo"])
    assert served.status_code == 200 and served.headers["content-type"].startswith("image/svg+xml")
    assert b"script" not in served.content and "sandbox" in served.headers["content-security-policy"]
    assert client.post("/api/admin/branding/logo_dark", headers=admin,
                       files={"file": ("small.png", _png(200, 100), "image/png")}).status_code == 400
    r = client.post("/api/admin/branding/logo_dark", headers=admin, files={"file": ("d.png", _png(800, 400), "image/png")})
    assert r.status_code == 200 and r.json()["warnings"] == []
    img = client.get(r.json()["public"]["logo_dark"]).content
    assert img.startswith(b"\x89PNG") and b"secret-exif" not in img
    opaque = client.post("/api/admin/branding/logo_dark", headers=admin, files={"file": ("o.png", _png(600, 600, alpha=False), "image/png")})
    assert opaque.status_code == 200 and opaque.json()["warnings"]
    assert client.post("/api/admin/branding/logo", headers=admin,
                       files={"file": ("big.png", b"\x89PNG" + b"0" * (1024 * 1024 + 10), "image/png")}).status_code == 400
    assert client.post("/api/admin/branding/logo", headers=admin,
                       files={"file": ("x.gif", b"GIF89a" + b"0" * 100, "image/gif")}).status_code == 400
    assert client.post("/api/admin/branding/background", headers=admin,
                       files={"file": ("bg.jpg", _jpg(800, 600), "image/jpeg")}).status_code == 400
    r = client.post("/api/admin/branding/background", headers=admin, files={"file": ("bg.jpg", _jpg(1920, 1080), "image/jpeg")})
    assert r.status_code == 200 and client.get(r.json()["public"]["background"]).content.startswith(b"\xff\xd8")

    # only admins change it; removing an image and resetting work; everything is audited
    oper = _login(client, "operator", "OperPass123!")
    assert client.put("/api/admin/branding", headers=oper, json={}).status_code == 403
    assert client.delete("/api/admin/branding/background", headers=admin).json()["images"]["background"] is False
    assert client.get("/branding/background").status_code == 404
    assert client.get("/branding/..%2Fconfig.yaml").status_code == 404
    client.put("/api/admin/branding", headers=admin, json={})
    assert client.get("/api/auth/providers").json()["site_name"] == "Kiosk-MAV"
    assert client.get("/branding/theme.css").text.startswith("/* default")
    actions = {e["action"] for e in client.get("/api/admin/audit-logs", headers=admin).json()}
    assert {"admin.branding_updated", "admin.branding_image_set", "admin.branding_image_removed"} <= actions
