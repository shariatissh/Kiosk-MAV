"""Content Disarm & Reconstruction for still images (Phase 4, opt-in per policy).

When ``policy.cdr_images`` is on, supported raster images are decoded and re-encoded from pixels into
a brand-new file: anything that is not pixel data (appended payloads, malformed segments, exploit
padding, XMP/IPTC scripts, thumbnails) is dropped. EXIF is parsed and re-serialised (so camera metadata
survives but a malformed EXIF block does not) and the ICC profile is kept. The manifest records both
the original and the reconstructed SHA-256. RAW/PSD/video are never modified (bit-exact path).
"""

from __future__ import annotations

import hashlib
from pathlib import Path

CDR_FORMATS = {"jpg": "JPEG", "jpeg": "JPEG", "png": "PNG", "webp": "WEBP", "bmp": "BMP", "gif": "GIF", "tif": "TIFF", "tiff": "TIFF"}
MAX_PIXELS = 250_000_000


def supports(ext: str) -> bool:
    return ext.lower() in CDR_FORMATS


def reconstruct(src: Path, dst: Path) -> tuple[str, dict]:
    """Writes the reconstructed image to ``dst``; returns (sha256, info)."""
    from PIL import Image

    Image.MAX_IMAGE_PIXELS = MAX_PIXELS
    ext = src.suffix.lstrip(".").lower()
    fmt = CDR_FORMATS[ext]
    with Image.open(src) as probe:
        probe.verify()
    with Image.open(src) as img:
        if img.format != fmt and not (fmt == "JPEG" and img.format == "MPO"):
            raise ValueError(f"Decoder reports {img.format}, expected {fmt}")
        frames = getattr(img, "n_frames", 1)
        if frames > 1 and fmt not in ("GIF", "WEBP", "TIFF"):
            raise ValueError("Unexpected multi-frame image")
        img.load()
        exif = img.getexif()
        icc = img.info.get("icc_profile")
        params: dict = {}
        if icc:
            params["icc_profile"] = icc
        if exif and fmt in ("JPEG", "PNG", "WEBP", "TIFF"):
            for tag in (0x927C, 0x9286):  # MakerNote, UserComment: opaque vendor blobs
                exif.pop(tag, None)
            params["exif"] = exif.tobytes()
        if fmt == "JPEG":
            work = img if img.mode in ("RGB", "L", "CMYK") else img.convert("RGB")
            params.update(quality=95, subsampling="keep" if img.format == "JPEG" else 0, optimize=True)
            work.save(dst, format="JPEG", **params)
        elif fmt == "GIF" and frames > 1:
            img.save(dst, format="GIF", save_all=True, **{k: v for k, v in params.items() if k != "exif"})
        else:
            img.save(dst, format=fmt, **params)
    h = hashlib.sha256(dst.read_bytes()).hexdigest()
    return h, {"format": fmt, "frames": frames}
