"""2.5: antivirus updates handed out by the central console ("from central management" source on devices).

The console's admin uploads, once for the whole fleet:

* the official ClamAV database files (main.cvd, daily.cvd, bytecode.cvd: Cisco Talos signs each one, and every
  kiosk's root helper checks that signature again with ``sigtool`` before installing); the console keeps the
  newest file of each name and refuses an older one;
* or a signed update package (``.kmavpack``, ClamAV or Kaspersky) made with ``kiosk-mav-avpack`` and signed by
  an organisation key the console trusts (``fleet.trusted_public_keys`` of the console, set on its update page).

From what it holds the console builds one package per engine, signed with its own key (purpose
``kiosk-mav-avpack-v1``); devices pinned that key when they connected, so no key is typed on any kiosk.
Devices fetch it over mutual TLS (``GET /api/agent/v1/avpacks/<engine>``) on their update interval.
"""

from __future__ import annotations

import hashlib
import io
import json
import shutil
import tarfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.app.config import get_config_manager
from backend.app.scanners import updates

ENGINES = ("clamav", "kesl", "eset")  # 2.9.2: eset


def root() -> Path:
    return Path(get_config_manager().config.paths.data_dir) / "central" / "packs"


def pack_file(engine: str) -> Path:
    return root() / f"{engine}{updates.PACK_SUFFIX}"


def _meta_file(engine: str) -> Path:
    return root() / f"{engine}.json"


def info(engine: str) -> dict[str, Any] | None:
    try:
        return json.loads(_meta_file(engine).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def build(engine: str, src: Path, label: str, source: str, actor: str) -> dict[str, Any]:
    """Packs every file under ``src`` into the console-signed package for ``engine`` (atomic replace)."""
    from backend.app.signing import sign_bytes

    files = sorted(p for p in src.rglob("*") if p.is_file())
    if not files:
        raise updates.PackRejected("هیچ فایلی برای ساختن بسته نیست.")
    created = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    entries = [{"path": p.relative_to(src).as_posix(), "sha256": _sha256(p), "size": p.stat().st_size} for p in files]
    meta = {"schema": updates.PACK_SCHEMA, "engine": engine, "created_at": created, "label": label, "files": entries}
    meta_bytes = json.dumps(meta, indent=2, ensure_ascii=False).encode("utf-8")
    sig = json.dumps(sign_bytes(meta_bytes, purpose=updates.PACK_PURPOSE)).encode("utf-8")
    root().mkdir(parents=True, exist_ok=True)
    tmp = root() / f".{engine}.building"
    with tarfile.open(tmp, "w:gz") as tf:
        for name, data in (("pack.json", meta_bytes), ("pack.sig", sig)):
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            ti.mtime = int(datetime.now(timezone.utc).timestamp())
            tf.addfile(ti, io.BytesIO(data))
        for p in files:
            tf.add(str(p), arcname="files/" + p.relative_to(src).as_posix(), recursive=False)
    tmp.replace(pack_file(engine))
    doc = {"engine": engine, "label": label, "created_at": created, "source": source, "by": actor,
           "size": pack_file(engine).stat().st_size, "files": [{"path": e["path"], "size": e["size"]} for e in entries]}
    _meta_file(engine).write_text(json.dumps(doc, indent=2, ensure_ascii=False), encoding="utf-8")
    return doc


def add_cvd_files(saved: list[tuple[str, Path]], actor: str) -> dict[str, Any]:
    """Official ClamAV .cvd files: checked by name and header, never older than what the console has."""
    keep = root() / "clamav-files"
    keep.mkdir(parents=True, exist_ok=True)
    accepted = []
    for original, path in saved:
        name = Path(original or "").name.lower()
        if not updates._CVD_FILE.match(name):
            raise updates.PackRejected(f"«{name or '?'}» فایل رسمی ClamAV نیست (فقط main.cvd، daily.cvd، bytecode.cvd).")
        head = updates.read_cvd_header(path)
        if head is None:
            raise updates.PackRejected(f"«{name}» شبیه فایل بانک ویروس ClamAV نیست؛ فایل خراب یا اشتباه است.")
        old = updates.read_cvd_header(keep / name)
        if old and head["version"] < old["version"]:
            raise updates.PackRejected(f"«{name}» نسخه {head['version']} از نسخه موجود کنسول ({old['version']}) قدیمی‌تر است.")
        accepted.append((name, path, head))
    for name, path, _head in accepted:
        shutil.copyfile(path, keep / f".{name}.new")
        (keep / f".{name}.new").replace(keep / name)
    versions = []
    for p in sorted(keep.glob("*.cvd")):
        h = updates.read_cvd_header(p)
        if h:
            versions.append(f"{p.stem} {h['version']}")
    return build("clamav", keep, "ClamAV " + ", ".join(versions), "cvd", actor)


def add_signed_pack(engine: str, upload: Path, actor: str) -> dict[str, Any]:
    """A .kmavpack signed by an organisation key the console trusts: verified like a kiosk would, then re-signed."""
    if engine not in ENGINES:
        raise updates.PackRejected("این آنتی‌ویروس بسته به‌روزرسانی ندارد.")
    meta, staged = updates.verify_pack(upload, engine, (info(engine) or {}).get("org_created_at"))
    try:
        doc = build(engine, staged, str(meta.get("label") or f"{engine} {meta.get('created_at')}"), "kmavpack", actor)
    finally:
        shutil.rmtree(staged, ignore_errors=True)
    doc["org_created_at"] = meta.get("created_at")
    doc["org_key_id"] = meta.get("key_id")
    _meta_file(engine).write_text(json.dumps(doc, indent=2, ensure_ascii=False), encoding="utf-8")
    return doc
