"""Content Disarm & Reconstruction: still images (Phase 4, opt-in per policy) and, since 2.17, documents with active
content for roles that ask for it (``docclean.py``; ``plan`` and ``prepare`` below serve both).

Images:

When ``policy.cdr_images`` is on, supported raster images are decoded and re-encoded from pixels into
a brand-new file: anything that is not pixel data (appended payloads, malformed segments, exploit
padding, XMP/IPTC scripts, thumbnails) is dropped. EXIF is parsed and re-serialised (so camera metadata
survives but a malformed EXIF block does not) and the ICC profile is kept. The manifest records both
the original and the reconstructed SHA-256. RAW/PSD/video are never modified (bit-exact path).

2.17: the picture is rebuilt in the format it really has (a PNG named .jpg stays a PNG, as the content check allows),
every page of a TIFF and every frame of an animated GIF/WebP/PNG is kept with its timing, and the result is opened
again and compared with the original before it is used. A picture that cannot be rebuilt raises ``CdrError``: that one
file is left out as damaged and the rest of the transfer goes on.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

CDR_EXTS = {"jpg", "jpeg", "png", "webp", "bmp", "gif", "tif", "tiff"}
# decoder's name of the real format -> format written
CDR_FORMATS = {"JPEG": "JPEG", "MPO": "JPEG", "PNG": "PNG", "WEBP": "WEBP", "BMP": "BMP", "GIF": "GIF", "TIFF": "TIFF"}
MAX_PIXELS = 250_000_000
_OPAQUE_EXIF = (0x927C, 0x9286)  # MakerNote, UserComment: opaque vendor blobs


class CdrError(ValueError):
    """The picture cannot be rebuilt (damaged, too large, or the copy does not match)."""


def supports(ext: str) -> bool:
    return ext.lower() in CDR_EXTS


def left_out_reason(exc: Exception, kind: str = "image") -> str:
    if kind == "document":
        return f"این سند محتوای فعال (مثل ماکرو) دارد و ساختن نسخه بدون آن ممکن نشد، پس منتقل نشد: {exc}"
    return f"بازسازی این عکس ممکن نشد (فایل خراب است یا اندازه‌اش بیش از حد است)، پس منتقل نشد: {exc}"


def _frames(img: Any) -> list[tuple[tuple[int, int], int]]:
    """(size, duration in ms) of every frame or page; also proves that each one can be decoded."""
    out = []
    for i in range(getattr(img, "n_frames", 1)):
        img.seek(i)
        img.load()
        out.append((img.size, int(img.info.get("duration") or 0)))
    img.seek(0)
    return out


def _lossless_webp(src: Path) -> bool:
    with src.open("rb") as f:
        return b"VP8L" in f.read(4096)


def reconstruct(src: Path, dst: Path) -> tuple[str, dict]:
    """Writes the reconstructed image to ``dst``; returns (sha256, info)."""
    try:
        info = _reconstruct(src, dst)
    except CdrError:
        dst.unlink(missing_ok=True)
        raise
    except Exception as exc:  # every decoder error means the same to the caller
        dst.unlink(missing_ok=True)
        raise CdrError(f"{exc.__class__.__name__}: {exc}"[:200]) from exc
    h = hashlib.sha256()
    with dst.open("rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest(), info


def _reconstruct(src: Path, dst: Path) -> dict[str, Any]:
    from PIL import Image

    Image.MAX_IMAGE_PIXELS = MAX_PIXELS
    with Image.open(src) as probe:
        probe.verify()
    with Image.open(src) as img:
        real = str(img.format)
        fmt = CDR_FORMATS.get(real)
        if fmt is None:
            raise CdrError(f"{real} pictures are not rebuilt")
        frames = _frames(img) if real != "MPO" else [(img.size, 0)]  # MPO: the photo itself, not its 3D/preview twins
        extra = getattr(img, "n_frames", 1) - len(frames)
        img.load()
        params: dict[str, Any] = {}
        if img.info.get("icc_profile"):
            params["icc_profile"] = img.info["icc_profile"]
        if img.info.get("dpi") and fmt in ("JPEG", "PNG", "TIFF", "BMP"):
            params["dpi"] = img.info["dpi"]
        exif = img.getexif()
        if exif and fmt in ("JPEG", "PNG", "WEBP", "TIFF") and not (fmt == "TIFF" and len(frames) > 1):
            sub = exif.get_ifd(0x8769)
            for tag in _OPAQUE_EXIF:
                exif.pop(tag, None)
                sub.pop(tag, None)
            params["exif"] = exif.tobytes()
        if len(frames) > 1:
            params["save_all"] = True
            if fmt != "TIFF":
                params["duration"] = [d for _s, d in frames]
                if "loop" in img.info:
                    params["loop"] = img.info["loop"]
        if fmt == "JPEG":
            work = img if img.mode in ("RGB", "L", "CMYK") else img.convert("RGB")
            params.update(quality=95, optimize=True)
            params["subsampling"] = "keep" if work is img and real == "JPEG" else 0
            work.save(dst, format="JPEG", **params)
        else:
            if fmt == "WEBP":
                params.update({"lossless": True} if _lossless_webp(src) else {"quality": 95})
            elif fmt == "TIFF" and str(img.info.get("compression", "")).endswith("jpeg"):
                params["quality"] = 95
            img.save(dst, format=fmt, **params)
    with Image.open(dst) as copy:
        got = _frames(copy)
    if fmt == "TIFF" or len(frames) == 1:
        same = [s for s, _d in got] == [s for s, _d in frames]
    else:  # identical neighbouring frames may be merged into one that lasts longer
        same = (got[0][0] == frames[0][0] and 1 <= len(got) <= len(frames)
                and abs(sum(d for _s, d in got) - sum(d for _s, d in frames)) <= 10 * len(frames))
    if not same:
        raise CdrError(f"the rebuilt picture has {len(got)} page(s), the original {len(frames)}")
    out: dict[str, Any] = {"format": fmt, "frames": len(frames)}
    if extra > 0:
        out["extra_pictures_removed"] = extra
    return out


def plan(rel_path: str, val: Any, policy: Any) -> str:
    """How a checked file is rebuilt before it is sent: "document", "image" or "" (it goes as it is)."""
    if getattr(val, "rebuild", False):
        return "document"
    return "image" if policy.cdr_images and supports(Path(rel_path).suffix.lstrip(".")) else ""


def prepare(kind: str, src: Path, folder: Path, name: str, rel_path: str, val: Any, taken: set[str]) -> tuple[Path, str, dict[str, Any], str]:
    """Makes the copy that is sent, as ``folder/name.<ext>``: (path, sha256, info for the receipt, name at the
    destination). A macro document gets the name of the format without macros; ``taken`` = lower-case names in use."""
    if kind == "document":
        from backend.app import docclean

        new_rel = docclean.clean_name(rel_path, taken)
        dst = folder / f"{name}{Path(new_rel).suffix.lower()}"
        ext = val.validate_as if docclean.supports(val.validate_as) else Path(rel_path).suffix.lstrip(".").lower()
        try:
            removed = docclean.rebuild_checked(src, dst, ext)
        except docclean.CleanError as exc:
            raise CdrError(str(exc)) from exc
        info: dict[str, Any] = {"kind": "document", "removed": removed, "found": list(val.active_content or [])}
        if new_rel != rel_path:
            info["original_path"] = rel_path
        h = hashlib.sha256()
        with dst.open("rb") as f:
            while chunk := f.read(1024 * 1024):
                h.update(chunk)
        return dst, h.hexdigest(), info, new_rel
    dst = folder / f"{name}{Path(rel_path).suffix.lower()}"
    sha, info = reconstruct(src, dst)
    dst.chmod(0o640)
    return dst, sha, info, rel_path
