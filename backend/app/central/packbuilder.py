"""2.9.0: build a signed antivirus update package (.kmavpack) in the console's own panel.

What ``kiosk-mav-avpack build`` does on the command line, from files the administrator sends from their computer:

* **ClamAV**: the database files (``main``/``daily``/``bytecode`` ``.cvd``/``.cld``/``.cud``, for example the
  contents of ``/var/lib/clamav`` or a cvdupdate folder); a ``.cvd``/``.cld`` must have a ClamAV header;
* **Kaspersky (KESL)**: an update folder made by Kaspersky Update Utility or a Kaspersky Security Center share, as a
  folder (picked in the browser) or as one ``.zip`` / ``.tar`` / ``.tar.gz`` archive;
* **ESET** (2.9.2): the folder ESET Mirror Tool makes for ESET Server Security for Linux
  (``mirror/eset_upd/LinuxServer``), or the whole Mirror Tool output, as a folder or one archive. The package holds the
  folder that has ``update.ver`` (``LinuxServer`` when the output has several), with ``update.ver`` at its top.

The package is signed with the console's own key (purpose ``kiosk-mav-avpack-v1``, the key connected devices
pinned). It can be **published** to the connected devices at once (``packs.build``) and/or kept for **download**, to be
uploaded on a kiosk or MAV server that is not connected to this console (that device must trust the console's public
key, shown on the page, in ``fleet.trusted_public_keys``). Every file is checked by the same rules a kiosk applies to
a package (names, depth, count, size), so a package built here is never refused there for its contents. The vendor's
own signatures are checked again on the device when it installs.
"""

from __future__ import annotations

import io
import json
import secrets
import shutil
import tarfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.app.central import packs
from backend.app.scanners import updates

KEEP_BUILDS = 5
ARCHIVE_SUFFIXES = (".zip", ".tar", ".tar.gz", ".tgz")


class BuildError(ValueError):
    """Shown to the administrator as it is (Persian, like the other package messages)."""


def builds_dir() -> Path:
    return packs.root() / "builds"


def work_dir() -> Path:
    d = packs.root() / f".build-{secrets.token_hex(6)}"
    d.mkdir(parents=True, mode=0o750)
    return d


def _clean_rel(name: str, depth: int = 8) -> list[str]:
    parts = [p for p in name.replace("\\", "/").split("/") if p not in ("", ".")]
    if not parts or len(parts) > depth or any(p == ".." or not updates._SAFE_PART.match(p) for p in parts):
        raise BuildError(f"نام فایل پذیرفتنی نیست: «{name[:120]}»")
    return parts


def strip_common_root(paths: list[list[str]]) -> list[list[str]]:
    """A folder picked in the browser arrives as "folder/…": the folder's own name is not part of the package."""
    while paths and all(len(p) > 1 for p in paths) and len({p[0] for p in paths}) == 1:
        paths = [p[1:] for p in paths]
    return paths


def is_archive(name: str) -> bool:
    return name.lower().endswith(ARCHIVE_SUFFIXES)


def extract_archive(archive: Path, name: str, dest: Path) -> list[tuple[list[str], Path]]:
    """Unpacks an update archive into ``dest``: no links, devices, absolute paths or ``..``; bounded count and size."""
    out: list[tuple[list[str], Path]] = []
    total = 0

    def add(rel: str, size: int, read: Any) -> None:
        nonlocal total
        parts = _clean_rel(rel, depth=10_000)  # the depth is checked by check_files, after the top folder goes
        total += size
        if len(out) >= updates.MAX_PACK_FILES or total > updates.MAX_PACK_BYTES:
            raise BuildError("بایگانی بیش از حد مجاز فایل یا حجم دارد.")
        target = dest.joinpath(f"{len(out)}.bin")
        with read() as src, target.open("xb") as f:
            shutil.copyfileobj(src, f, 1024 * 1024)
        out.append((parts, target))

    if name.lower().endswith(".zip"):
        try:
            zf = zipfile.ZipFile(archive)
        except (zipfile.BadZipFile, OSError) as exc:
            raise BuildError("فایل ZIP خراب است یا ZIP نیست.") from exc
        with zf:
            for zi in zf.infolist():
                if zi.is_dir():
                    continue
                if (zi.external_attr >> 16) & 0o170000 not in (0, 0o100000):  # a link or a special file
                    raise BuildError(f"لینک یا فایل ویژه در بایگانی: «{zi.filename[:120]}»")
                add(zi.filename, zi.file_size, lambda zi=zi: zf.open(zi))
    else:
        try:
            tf = tarfile.open(archive, "r:*")
        except (tarfile.TarError, OSError, EOFError) as exc:
            raise BuildError("فایل tar خراب است یا tar نیست.") from exc
        with tf:
            for m in tf:
                if m.isdir():
                    continue
                if not m.isreg():
                    raise BuildError(f"لینک یا فایل ویژه در بایگانی: «{m.name[:120]}»")
                f = tf.extractfile(m)
                if f is None:
                    raise BuildError(f"«{m.name[:120]}» خوانده نشد.")
                add(m.name, m.size, lambda f=f: f)
    if not out:
        raise BuildError("بایگانی خالی است.")
    return out


def check_files(engine: str, items: list[tuple[list[str], Path]]) -> list[tuple[str, Path]]:
    """The rules of ``updates.verify_pack`` / ``kiosk-mav-avpack``, before anything is signed."""
    if engine not in packs.ENGINES:
        raise BuildError("برای این آنتی‌ویروس بسته به‌روزرسانی ساخته نمی‌شود.")
    if not items:
        raise BuildError("هیچ فایلی فرستاده نشد.")
    # names first (no "..", no odd characters), then the picked folder's own name goes, then the depth
    rels = strip_common_root([_clean_rel("/".join(p), depth=10_000) for p, _ in items])
    rels = [_clean_rel("/".join(r)) for r in rels]
    out: list[tuple[str, Path]] = []
    seen: set[str] = set()
    total = 0
    for parts, (_, path) in zip(rels, items, strict=True):
        rel = "/".join(parts)
        if engine == "clamav":
            name = parts[-1].lower()
            if not updates._CLAMAV_FILE.match(name):
                raise BuildError(f"«{parts[-1]}» فایل بانک ویروس ClamAV نیست (فقط .cvd، .cld و .cud).")
            if name.endswith((".cvd", ".cld")) and updates.read_cvd_header(path) is None:
                raise BuildError(f"«{parts[-1]}» سرآیند بانک ویروس ClamAV ندارد؛ فایل خراب یا اشتباه است.")
            rel = name
        if rel.lower() in seen:
            raise BuildError(f"«{rel}» دو بار آمده است.")
        seen.add(rel.lower())
        total += path.stat().st_size
        out.append((rel, path))
    if engine == "eset":
        out = eset_folder(out)
    if len(out) > updates.MAX_PACK_FILES:
        raise BuildError(f"بیشتر از {updates.MAX_PACK_FILES} فایل در یک بسته جا نمی‌شود.")
    if total > updates.MAX_PACK_BYTES:
        raise BuildError("حجم فایل‌ها از سقف یک بسته (۳ گیگابایت) بیشتر است.")
    if engine == "clamav" and not any(r.startswith("daily.") for r, _ in out):
        raise BuildError("daily.cvd یا daily.cld در فایل‌ها نیست؛ این پوشه بانک ویروس ClamAV نیست.")
    return out


def eset_folder(files: list[tuple[str, Path]]) -> list[tuple[str, Path]]:
    """2.9.2: keeps the ESET Mirror Tool folder that has ``update.ver`` and makes it the top of the package (ESET is
    given the address of that folder; the files it lists are found relative to it)."""
    dirs = sorted({r.rsplit("/", 1)[0] if "/" in r else "" for r, _ in files if r.rsplit("/", 1)[-1].lower() == "update.ver"})
    if not dirs:
        raise BuildError("فایل update.ver در فایل‌ها نیست؛ این پوشه خروجی ESET Mirror Tool برای ESET Server Security for "
                         "Linux (mirror/eset_upd/LinuxServer) نیست.")
    if len(dirs) > 1:
        linux = [d for d in dirs if d.rsplit("/", 1)[-1].lower() == "linuxserver"]
        if len(linux) != 1:
            raise BuildError("در فایل‌ها چند پوشه به‌روزرسانی ESET هست و پوشه LinuxServer معلوم نیست. فقط پوشه "
                             "mirror/eset_upd/LinuxServer را بفرستید.")
        dirs = linux
    top = dirs[0]
    pre = top + "/" if top else ""
    # update.ver itself is not parsed here (its format is ESET's); ESET checks it and every module on the device
    return [(r[len(pre):], p) for r, p in files if r.startswith(pre)]


def _stage(files: list[tuple[str, Path]], dest: Path) -> Path:
    for rel, path in files:
        target = dest.joinpath(*rel.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(path), target)
    return dest


def _signed_tar(engine: str, src: Path, label: str, out: Path) -> dict[str, Any]:
    from backend.app.signing import sign_bytes

    files = sorted(p for p in src.rglob("*") if p.is_file())
    created = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    entries = [{"path": p.relative_to(src).as_posix(), "sha256": packs._sha256(p), "size": p.stat().st_size} for p in files]
    meta = {"schema": updates.PACK_SCHEMA, "engine": engine, "created_at": created, "label": label, "files": entries}
    meta_bytes = json.dumps(meta, indent=2, ensure_ascii=False).encode("utf-8")
    sig = sign_bytes(meta_bytes, purpose=updates.PACK_PURPOSE)
    tmp = out.with_name(f".{out.name}.part")
    with tarfile.open(tmp, "w") as tf:  # uncompressed, like kiosk-mav-avpack: virus databases are compressed already
        for name, data in (("pack.json", meta_bytes), ("pack.sig", json.dumps(sig, indent=2).encode("utf-8"))):
            ti = tarfile.TarInfo(name)
            ti.size, ti.mode, ti.mtime = len(data), 0o644, int(datetime.now(timezone.utc).timestamp())
            tf.addfile(ti, io.BytesIO(data))
        for p in files:
            tf.add(str(p), arcname="files/" + p.relative_to(src).as_posix(), recursive=False)
    tmp.replace(out)
    return {"created_at": created, "files": len(entries), "bytes": sum(e["size"] for e in entries), "key_id": sig["key_id"]}


def build(engine: str, items: list[tuple[list[str], Path]], label: str, publish: bool, keep: bool,
          actor: str, work: Path) -> dict[str, Any]:
    """Checks, signs and (as asked) publishes and/or keeps the package. ``work`` is removed by the caller."""
    if not (publish or keep):
        raise BuildError("دست‌کم یکی را انتخاب کنید: فرستادن به دستگاه‌ها یا نگه‌داشتن برای دانلود.")
    files = check_files(engine, items)
    if not label.strip():
        label = f"{ {'clamav': 'ClamAV', 'kesl': 'KESL', 'eset': 'ESET'}[engine]} {datetime.now(timezone.utc):%Y-%m-%d %H:%M}"
    label = label.strip()[:120]
    src = _stage(files, work / "src")
    result: dict[str, Any] = {"engine": engine, "label": label, "files": len(files),
                              "bytes": sum(p.stat().st_size for p in src.rglob("*") if p.is_file())}
    if engine == "clamav":
        result["versions"] = {p.name: (updates.read_cvd_header(p) or {}).get("version")
                              for p in sorted(src.iterdir()) if p.suffix in (".cvd", ".cld")}
    if keep:
        bid = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S%f") + "-" + secrets.token_hex(3)
        builds_dir().mkdir(parents=True, exist_ok=True)
        out = builds_dir() / f"{bid}{updates.PACK_SUFFIX}"
        info = _signed_tar(engine, src, label, out)
        doc = {"id": bid, "engine": engine, "label": label, "by": actor, **info, "size": out.stat().st_size,
               "file_name": f"{engine}-{info['created_at'][:10]}{updates.PACK_SUFFIX}", "published": publish}
        (builds_dir() / f"{bid}.json").write_text(json.dumps(doc, indent=2, ensure_ascii=False), encoding="utf-8")
        result["build"] = doc
        _prune()
    if publish:
        result["published"] = packs.build(engine, src, label, "builder", actor)
    return result


def _prune() -> None:
    docs = sorted(builds_dir().glob("*.json"), key=lambda p: p.name)
    for meta in docs[:-KEEP_BUILDS]:
        meta.unlink(missing_ok=True)
        (builds_dir() / (meta.stem + updates.PACK_SUFFIX)).unlink(missing_ok=True)


def list_builds() -> list[dict[str, Any]]:
    out = []
    for p in sorted(builds_dir().glob("*.json"), key=lambda p: p.name, reverse=True) if builds_dir().is_dir() else []:
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if (builds_dir() / f"{doc.get('id')}{updates.PACK_SUFFIX}").is_file():
            out.append(doc)
    return out


def build_file(bid: str) -> tuple[Path, dict[str, Any]] | None:
    if not bid or not all(c.isalnum() or c == "-" for c in bid):
        return None
    meta, pack = builds_dir() / f"{bid}.json", builds_dir() / f"{bid}{updates.PACK_SUFFIX}"
    if not (meta.is_file() and pack.is_file()):
        return None
    return pack, json.loads(meta.read_text(encoding="utf-8"))


def delete_build(bid: str) -> bool:
    found = build_file(bid)
    if found is None:
        return False
    found[0].unlink(missing_ok=True)
    (builds_dir() / f"{bid}.json").unlink(missing_ok=True)
    return True
