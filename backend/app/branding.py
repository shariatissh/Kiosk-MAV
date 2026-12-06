"""Branding (2.2): the organisation's logo, colour, sign-in background and product name.

The name and logo replace the product's own on the *public* layer only (sign-in, operator screens, browser
title); the admin panel and every log keep the real product name. Uploaded images never reach the browser as
uploaded: SVG is parsed with defusedxml and rebuilt from an allow-list (no script, no event handlers, no
external references), raster images are decoded and re-encoded (metadata dropped). The accent colour may not
be red (red means a threat on these screens) and is checked for contrast.
"""

from __future__ import annotations

import colorsys
import io
import re
import xml.etree.ElementTree as ET  # only used to build and serialise; parsing goes through defusedxml
from pathlib import Path
from typing import Any

from defusedxml import ElementTree as SafeET
from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel, Field

from backend.app.audit import record_audit
from backend.app.auth.security import CurrentUser, require_admin
from backend.app.config import get_config_manager

SLOTS = ("logo", "logo_dark", "background")
LOGO_MAX_BYTES = 1024 * 1024
BACKGROUND_MAX_BYTES = 4 * 1024 * 1024
LOGO_MIN_PX = 512
BACKGROUND_MIN_WIDTH = 1280
NAME_MAX = 40
TAGLINE_MAX = 80
DEFAULT_TINT = "#1d5bd6"
_HEX = re.compile(r"^#[0-9a-fA-F]{6}$")
_NAME_BAD = re.compile(r"[<>\"`\\\x00-\x1f]")

SVG_NS = "http://www.w3.org/2000/svg"
XLINK_NS = "http://www.w3.org/1999/xlink"
_SVG_TAGS = {
    "svg", "g", "path", "rect", "circle", "ellipse", "line", "polyline", "polygon", "text", "tspan", "defs",
    "linearGradient", "radialGradient", "stop", "clipPath", "mask", "use", "symbol", "title", "desc",
}
_SVG_ATTRS = {
    "id", "class", "d", "x", "y", "x1", "y1", "x2", "y2", "cx", "cy", "r", "rx", "ry", "width", "height", "points",
    "viewBox", "preserveAspectRatio", "transform", "fill", "fill-opacity", "fill-rule", "stroke", "stroke-width",
    "stroke-linecap", "stroke-linejoin", "stroke-miterlimit", "stroke-dasharray", "stroke-dashoffset",
    "stroke-opacity", "opacity", "clip-path", "clip-rule", "mask", "offset", "stop-color", "stop-opacity",
    "gradientUnits", "gradientTransform", "spreadMethod", "fx", "fy", "font-family", "font-size", "font-weight",
    "font-style", "text-anchor", "dominant-baseline", "letter-spacing", "dx", "dy", "style", "href", "version",
    "maskUnits", "maskContentUnits", "clipPathUnits", "vector-effect", "shape-rendering", "color", "display",
    "visibility",
}
_STYLE_OK = re.compile(r"^[\w\s:;#%.,()\-]*$")


class BrandingError(ValueError):
    pass


# --------------------------------------------------------------------------------------------- colour
def _rgb(hex_: str) -> tuple[float, float, float]:
    return tuple(int(hex_[i:i + 2], 16) / 255 for i in (1, 3, 5))  # type: ignore[return-value]


def _hex(rgb: tuple[float, float, float]) -> str:
    return "#" + "".join(f"{max(0, min(255, round(c * 255))):02x}" for c in rgb)


def _lum(rgb: tuple[float, float, float]) -> float:
    def ch(c: float) -> float:
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = (ch(c) for c in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(a: str, b: str) -> float:
    la, lb = _lum(_rgb(a)), _lum(_rgb(b))
    hi, lo = max(la, lb), min(la, lb)
    return (hi + 0.05) / (lo + 0.05)


def _shift(hex_: str, target: str, minimum: float, step: float) -> str:
    """Darkens (step < 0) or lightens (step > 0) a colour in HLS until it has ``minimum`` contrast on ``target``."""
    h, light, s = colorsys.rgb_to_hls(*_rgb(hex_))
    cur = hex_
    for _ in range(60):
        if contrast(cur, target) >= minimum:
            return cur
        light = max(0.0, min(1.0, light + step))
        cur = _hex(colorsys.hls_to_rgb(h, light, s))
    return cur


def is_red(hex_: str) -> bool:
    h, light, s = colorsys.rgb_to_hls(*_rgb(hex_))
    deg = h * 360
    return (deg >= 335 or deg <= 18) and s >= 0.35 and 0.18 <= light <= 0.85


def palette(accent: str) -> dict[str, Any]:
    """Light and dark variants of the accent, with the text colour on it chosen for contrast, plus warnings."""
    if not _HEX.match(accent or ""):
        raise BrandingError("رنگ باید به شکل #RRGGBB باشد، مثلاً #1d5bd6.")
    accent = accent.lower()
    if is_red(accent):
        raise BrandingError("رنگ قرمز (یا نزدیک به قرمز) مجاز نیست؛ در این کیوسک قرمز یعنی خطر و بدافزار. یک رنگ دیگر انتخاب کنید.")
    warnings: list[str] = []
    on_light = "#ffffff" if contrast(accent, "#ffffff") >= contrast(accent, "#0b1020") else "#0b1020"
    if contrast(accent, on_light) < 4.5:
        warnings.append("متن روی دکمه‌ها با این رنگ به‌اندازه کافی از زمینه جدا نیست و برای همه خوانا نیست.")
    if contrast(accent, "#ffffff") < 2.0:
        warnings.append("این رنگ خیلی روشن است؛ دکمه‌ها و انتخاب‌ها روی زمینه سفید کم‌رنگ دیده می‌شوند.")
    if contrast(accent, "#000000") < 2.0:
        warnings.append("این رنگ خیلی تیره است؛ در ظاهر تیره کم‌رنگ دیده می‌شود (یک نسخه روشن‌تر خودکار ساخته می‌شود).")
    h, _l, s = colorsys.rgb_to_hls(*_rgb(accent))
    deg = h * 360
    if s >= 0.35 and (80 <= deg <= 165 or 30 <= deg <= 55):
        warnings.append("این رنگ به سبز «سالم» یا کهربایی «هشدار» نزدیک است؛ ممکن است با وضعیت‌ها اشتباه گرفته شود.")
    text_light = _shift(accent, "#ffffff", 4.5, -0.03)
    dark = _shift(accent, "#000000", 4.0, 0.03)
    text_dark = _shift(dark, "#1c1c1e", 4.5, 0.03)
    on_dark = "#ffffff" if contrast(dark, "#ffffff") >= contrast(dark, "#0b1020") else "#0b1020"
    r, g, b = (round(c * 255) for c in _rgb(accent))
    dr, dg, db = (round(c * 255) for c in _rgb(dark))
    return {
        "accent": accent, "warnings": warnings,
        "light": {"tint": accent, "tint_text": text_light, "on_tint": on_light,
                  "tint_10": f"rgba({r}, {g}, {b}, 0.10)", "tint_5": f"rgba({r}, {g}, {b}, 0.05)"},
        "dark": {"tint": dark, "tint_text": text_dark, "on_tint": on_dark,
                 "tint_10": f"rgba({dr}, {dg}, {db}, 0.16)", "tint_5": f"rgba({dr}, {dg}, {db}, 0.08)"},
        "contrast_on_tint": round(contrast(accent, on_light), 2),
        "contrast_on_white": round(contrast(accent, "#ffffff"), 2),
    }


def theme_css() -> str:
    b = get_config_manager().config.branding
    if not b.accent:
        return "/* default theme */\n"
    p = palette(b.accent)

    def block(v: dict[str, str]) -> str:
        return (f"--tint: {v['tint']}; --tint-text: {v['tint_text']}; --on-tint: {v['on_tint']}; "
                f"--tint-10: {v['tint_10']}; --tint-5: {v['tint_5']};")
    return (f":root {{ {block(p['light'])} }}\n"
            f"@media (prefers-color-scheme: dark) {{ :root:not([data-theme=\"light\"]) {{ {block(p['dark'])} }} }}\n"
            f":root[data-theme=\"dark\"] {{ {block(p['dark'])} }}\n")


# --------------------------------------------------------------------------------------------- text
def clean_text(value: str, limit: int, what: str) -> str:
    v = " ".join((value or "").split())
    if len(v) > limit:
        raise BrandingError(f"{what} حداکثر {limit} حرف است.")
    if _NAME_BAD.search(v):
        raise BrandingError(f"{what} نمی‌تواند < > \" ` یا \\ داشته باشد.")
    return v


# --------------------------------------------------------------------------------------------- images
def brand_dir() -> Path:
    d = Path(get_config_manager().config.paths.data_dir) / "branding"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _local(tag: str) -> tuple[str, str]:
    if tag.startswith("{"):
        ns, _, name = tag[1:].partition("}")
        return ns, name
    return "", tag


def _safe_attr(name: str, value: str) -> bool:
    low = value.strip().lower()
    if name.lower().startswith("on") or "javascript:" in low or "data:" in low:
        return False
    if name == "href":
        return value.startswith("#")
    if name == "style":
        return bool(_STYLE_OK.match(value)) and "url(" not in low.replace("url(#", "") and "expression" not in low
    if "url(" in low and not low.startswith("url(#"):
        return False
    return True


def sanitize_svg(data: bytes) -> bytes:
    if len(data) > LOGO_MAX_BYTES:
        raise BrandingError("لوگو حداکثر ۱ مگابایت است.")
    try:
        root = SafeET.fromstring(data.decode("utf-8-sig"), forbid_dtd=True, forbid_entities=True, forbid_external=True)
    except Exception as exc:  # malformed XML, DTD, entities, non-UTF-8
        raise BrandingError("فایل SVG درست نیست (یا بخش‌های DTD/entity دارد که برای امنیت قبول نمی‌شوند).") from exc
    ns, name = _local(root.tag)
    if name != "svg" or ns not in ("", SVG_NS):
        raise BrandingError("این فایل SVG نیست.")
    if not (root.get("viewBox") or (root.get("width") and root.get("height"))):
        raise BrandingError("فایل SVG باید viewBox (یا width و height) داشته باشد تا اندازه‌اش معلوم باشد.")
    removed = 0

    def rebuild(el: Any) -> ET.Element | None:
        nonlocal removed
        ens, ename = _local(el.tag)
        if ens not in ("", SVG_NS) or ename not in _SVG_TAGS:
            removed += 1
            return None
        out = ET.Element(f"{{{SVG_NS}}}{ename}")
        for k, v in el.attrib.items():
            ans, aname = _local(k)
            if ans == XLINK_NS and aname == "href":
                aname = "href"
            elif ans:
                continue
            if aname in _SVG_ATTRS and _safe_attr(aname, v):
                out.set(aname, v)
        if el.text and ename in ("text", "tspan", "title", "desc"):
            out.text = el.text
        for child in el:
            c = rebuild(child)
            if c is not None:
                c.tail = child.tail if ename in ("text", "tspan") else None
                out.append(c)
        return out

    clean = rebuild(root)
    if clean is None:
        raise BrandingError("این فایل SVG نیست.")
    ET.register_namespace("", SVG_NS)
    return ET.tostring(clean, encoding="utf-8", xml_declaration=False)


def reencode_raster(data: bytes, slot: str) -> tuple[bytes, str, list[str]]:
    from PIL import Image

    limit = LOGO_MAX_BYTES if slot != "background" else BACKGROUND_MAX_BYTES
    if len(data) > limit:
        raise BrandingError(f"فایل حداکثر {limit // (1024 * 1024)} مگابایت است.")
    Image.MAX_IMAGE_PIXELS = 40_000_000
    try:
        with Image.open(io.BytesIO(data)) as probe:
            fmt = probe.format
            probe.verify()
        img = Image.open(io.BytesIO(data))
        img.load()
    except Exception as exc:  # not an image, truncated, decompression bomb
        raise BrandingError("تصویر قابل خواندن نیست یا خراب است.") from exc
    if fmt not in ("PNG", "JPEG", "WEBP"):
        raise BrandingError("فقط SVG، PNG، JPEG یا WebP قبول می‌شود.")
    w, h = img.size
    warnings: list[str] = []
    out = io.BytesIO()
    pic: Image.Image = img
    if slot == "background":
        if w < BACKGROUND_MIN_WIDTH:
            raise BrandingError(f"پس‌زمینه باید دست‌کم {BACKGROUND_MIN_WIDTH} پیکسل عرض داشته باشد (این تصویر {w} است).")
        pic = pic.convert("RGB")
        if w > 2560:
            pic = pic.resize((2560, round(h * 2560 / w)), Image.Resampling.LANCZOS)
        pic.save(out, "JPEG", quality=85, optimize=True, progressive=True)
        return out.getvalue(), "jpg", warnings
    if max(w, h) < LOGO_MIN_PX:
        raise BrandingError(f"لوگو باید دست‌کم {LOGO_MIN_PX} پیکسل در ضلع بزرگ‌تر داشته باشد (این تصویر {w}×{h} است). SVG بهتر است.")
    pic = pic.convert("RGBA")
    alpha = pic.getchannel("A").getextrema()
    if isinstance(alpha, tuple) and alpha[0] == 255:
        warnings.append("این لوگو زمینه شفاف ندارد؛ روی زمینه‌های رنگی یک کادر دورش دیده می‌شود. PNG شفاف یا SVG بهتر است.")
    if max(w, h) > 1024:
        scale = 1024 / max(w, h)
        pic = pic.resize((max(1, round(w * scale)), max(1, round(h * scale))), Image.Resampling.LANCZOS)
    pic.save(out, "PNG", optimize=True)
    return out.getvalue(), "png", warnings


def store_image(slot: str, data: bytes, filename: str) -> tuple[str, list[str]]:
    if slot not in SLOTS:
        raise BrandingError("unknown slot")
    is_svg = filename.lower().endswith(".svg") or data.lstrip()[:5] in (b"<?xml", b"<svg ") or b"<svg" in data[:512]
    if is_svg:
        if slot == "background":
            raise BrandingError("پس‌زمینه باید JPEG، PNG یا WebP باشد.")
        body, ext, warnings = sanitize_svg(data), "svg", list[str]()
    else:
        body, ext, warnings = reencode_raster(data, slot)
    d = brand_dir()
    for old in d.glob(f"{slot}.*"):
        old.unlink(missing_ok=True)
    name = f"{slot}.{ext}"
    tmp = d / f".{name}.tmp"
    tmp.write_bytes(body)
    tmp.replace(d / name)
    return name, warnings


def image_path(slot: str) -> Path | None:
    b = get_config_manager().config.branding
    name = getattr(b, slot, "") if slot in SLOTS else ""
    if not name or "/" in name or name.startswith("."):
        return None
    p = brand_dir() / name
    return p if p.is_file() else None


def public_brand() -> dict[str, Any]:
    cfg = get_config_manager().config
    b = cfg.branding
    v = b.version
    return {
        "name": b.public_name or cfg.ui.site_name, "tagline": b.tagline, "accent": b.accent,
        "logo": f"/branding/logo?v={v}" if b.logo else "", "logo_dark": f"/branding/logo_dark?v={v}" if b.logo_dark else "",
        "background": f"/branding/background?v={v}" if b.background else "", "version": v,
        "custom_name": bool(b.public_name),
    }


# --------------------------------------------------------------------------------------------- API
router = APIRouter(tags=["branding"])
_IMG_HEADERS = {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; sandbox",
                "X-Content-Type-Options": "nosniff", "Cache-Control": "public, max-age=86400"}
_TYPES = {"svg": "image/svg+xml", "png": "image/png", "jpg": "image/jpeg"}


class BrandingUpdate(BaseModel):
    public_name: str = Field(default="", max_length=200)
    tagline: str = Field(default="", max_length=400)
    accent: str = Field(default="", max_length=16)


class AccentCheck(BaseModel):
    accent: str = Field(..., max_length=16)


def _admin_view() -> dict[str, Any]:
    cfg = get_config_manager().config
    b = cfg.branding
    pal = palette(b.accent) if b.accent else None
    return {"public_name": b.public_name, "tagline": b.tagline, "accent": b.accent, "site_name": cfg.ui.site_name,
            "default_accent": DEFAULT_TINT, "palette": pal, "public": public_brand(),
            "images": {s: bool(getattr(b, s)) for s in SLOTS}}


@router.get("/branding/theme.css")
def api_theme_css():
    return Response(theme_css(), media_type="text/css", headers={"Cache-Control": "no-cache"})


@router.get("/branding/{slot}")
def api_brand_image(slot: str):
    p = image_path(slot)
    if p is None:
        raise HTTPException(status_code=404, detail="Not found")
    return FileResponse(str(p), media_type=_TYPES.get(p.suffix.lstrip("."), "application/octet-stream"),
                        headers=_IMG_HEADERS)


@router.get("/api/admin/branding")
def api_get_branding(_admin: CurrentUser = Depends(require_admin)):
    return _admin_view()


@router.post("/api/admin/branding/check-accent")
def api_check_accent(payload: AccentCheck, _admin: CurrentUser = Depends(require_admin)):
    try:
        return {"ok": True, **palette(payload.accent)}
    except BrandingError as exc:
        return {"ok": False, "message": str(exc)}


@router.put("/api/admin/branding")
def api_put_branding(payload: BrandingUpdate, admin: CurrentUser = Depends(require_admin)):
    try:
        name = clean_text(payload.public_name, NAME_MAX, "نام نمایشی")
        tagline = clean_text(payload.tagline, TAGLINE_MAX, "زیرعنوان")
        accent = payload.accent.strip().lower()
        warnings = palette(accent)["warnings"] if accent else []
    except BrandingError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    cm = get_config_manager()
    cm.update_section("branding", {"public_name": name, "tagline": tagline, "accent": accent,
                                   "version": cm.config.branding.version + 1})
    record_audit(action="admin.branding_updated", actor=admin.username, resource_type="branding",
                 details={"public_name": name, "tagline": tagline, "accent": accent})
    return {**_admin_view(), "warnings": warnings}


@router.post("/api/admin/branding/{slot}")
async def api_upload_brand_image(slot: str, file: UploadFile = File(...), admin: CurrentUser = Depends(require_admin)):
    if slot not in SLOTS:
        raise HTTPException(status_code=404, detail="Not found")
    limit = BACKGROUND_MAX_BYTES if slot == "background" else LOGO_MAX_BYTES
    data = await file.read(limit + 1)
    try:
        name, warnings = store_image(slot, data, file.filename or "")
    except BrandingError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    cm = get_config_manager()
    cm.update_section("branding", {slot: name, "version": cm.config.branding.version + 1})
    record_audit(action="admin.branding_image_set", actor=admin.username, resource_type="branding", resource_id=slot,
                 details={"file": name, "uploaded_name": (file.filename or "")[:120], "bytes": len(data)})
    return {**_admin_view(), "warnings": warnings}


@router.delete("/api/admin/branding/{slot}")
def api_delete_brand_image(slot: str, admin: CurrentUser = Depends(require_admin)):
    if slot not in SLOTS:
        raise HTTPException(status_code=404, detail="Not found")
    for old in brand_dir().glob(f"{slot}.*"):
        old.unlink(missing_ok=True)
    cm = get_config_manager()
    cm.update_section("branding", {slot: "", "version": cm.config.branding.version + 1})
    record_audit(action="admin.branding_image_removed", actor=admin.username, resource_type="branding", resource_id=slot,
                 details={})
    return _admin_view()
