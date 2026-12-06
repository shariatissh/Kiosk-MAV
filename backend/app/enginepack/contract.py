"""The Engine Pack contract: the signed manifest that describes one pack (2.6).

A pack lives in ``<data_dir>/engine-packs/<pack_id>/`` as ``manifest.json`` plus ``manifest.sig``. The
signature is Ed25519 with the purpose ``kiosk-mav-enginepack-v1`` (domain separation: an antivirus update
package or a fleet policy signature can never be replayed as a pack signature) by a key the kiosk trusts:
``fleet.trusted_public_keys`` or the key of the central console the kiosk is connected to, the same keys as
for signature update packages. A pack whose manifest is unsigned, signed by an unknown key, malformed, or
older than the one installed before (``serial``, anti-rollback) is never used.

Manifest (``schema: kiosk-mav-enginepack/1``)::

    {"schema": "kiosk-mav-enginepack/1", "pack_id": "clamav", "serial": 12,
     "created_at": "2026-12-06T08:00:00+00:00",
     "engine": {"name": "ClamAV", "vendor": "Cisco Talos", "version": "1.4.1"},
     "db": {"version": "27450", "built_at": "2026-12-06T04:10:00+00:00"},
     "image": {"ref": "localhost/kiosk-mav/engine-clamav:27450", "digest": "sha256:<64 hex>"},
     "api": "kmav-shim/1", "runtimes": ["container"],
     "resources": {"memory_mb": 1536, "cpus": 1.0, "tmpfs_mb": 256, "max_scan_mb": 2048, "concurrency": 2}}

``image`` is required when ``runtimes`` contains ``container``: the kiosk only runs the image whose digest
is in the signed manifest, and the shim must report the same digest (``version``), otherwise the engine is
an error. Engine and database are one unit: a new database is a new pack (new serial, new digest).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from backend.app.enginepack.protocol import API

SCHEMA = "kiosk-mav-enginepack/1"
PURPOSE = "kiosk-mav-enginepack-v1"
RUNTIMES = ("host", "container")
PACK_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,39}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
IMAGE_REF_RE = re.compile(r"^[a-z0-9][a-z0-9._/:-]{0,254}$")
_TEXT_RE = re.compile(r"^[^\x00-\x1f]{0,128}$")
MAX_MANIFEST = 64 * 1024
# limits that keep one pack from taking a 4 GB kiosk down (see resources.py)
MEMORY_MB_RANGE = (64, 8192)
CPUS_RANGE = (0.1, 16.0)
TMPFS_MB_RANGE = (16, 4096)
MAX_SCAN_MB_RANGE = (1, 1024 * 1024)
CONCURRENCY_RANGE = (1, 8)


class ManifestError(ValueError):
    pass


@dataclass
class Manifest:
    pack_id: str
    serial: int
    created_at: str
    engine_name: str
    engine_vendor: str
    engine_version: str
    db_version: str
    db_built_at: str
    image_ref: str
    image_digest: str
    runtimes: tuple[str, ...]
    memory_mb: int
    cpus: float
    tmpfs_mb: int
    max_scan_mb: int
    concurrency: int
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "pack_id": self.pack_id, "serial": self.serial, "created_at": self.created_at,
            "engine": {"name": self.engine_name, "vendor": self.engine_vendor, "version": self.engine_version},
            "db": {"version": self.db_version, "built_at": self.db_built_at},
            "image": {"ref": self.image_ref, "digest": self.image_digest},
            "runtimes": list(self.runtimes),
            "resources": {"memory_mb": self.memory_mb, "cpus": self.cpus, "tmpfs_mb": self.tmpfs_mb,
                          "max_scan_mb": self.max_scan_mb, "concurrency": self.concurrency},
        }


def _text(obj: dict[str, Any], key: str, required: bool = True) -> str:
    v = obj.get(key, "")
    if not isinstance(v, str) or not _TEXT_RE.match(v) or (required and not v.strip()):
        raise ManifestError(f"invalid or missing field '{key}'")
    return v.strip()


def _iso(v: Any, key: str, required: bool = True) -> str:
    if not v and not required:
        return ""
    if not isinstance(v, str):
        raise ManifestError(f"invalid date in '{key}'")
    try:
        dt = datetime.fromisoformat(v)
    except ValueError:
        raise ManifestError(f"invalid date in '{key}'") from None
    if dt.tzinfo is None:
        raise ManifestError(f"date in '{key}' has no time zone")
    return v


def _num(v: Any, key: str, lo: float, hi: float, kind: type) -> Any:
    if isinstance(v, bool) or not isinstance(v, (int, float)) or (kind is int and not isinstance(v, int)):
        raise ManifestError(f"invalid number in 'resources.{key}'")
    if not lo <= v <= hi:
        raise ManifestError(f"'resources.{key}' must be between {lo} and {hi}")
    return kind(v)


def parse_manifest(data: bytes) -> Manifest:
    """Validates a manifest completely. Raises ``ManifestError`` with the first problem found."""
    if len(data) > MAX_MANIFEST:
        raise ManifestError("manifest too large")
    try:
        obj = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ManifestError("manifest is not valid JSON") from None
    if not isinstance(obj, dict):
        raise ManifestError("manifest is not a JSON object")
    if obj.get("schema") != SCHEMA:
        raise ManifestError(f"unsupported schema {str(obj.get('schema'))[:40]!r} (expected {SCHEMA})")
    if obj.get("api") != API:
        raise ManifestError(f"unsupported shim api {str(obj.get('api'))[:40]!r} (expected {API})")
    pack_id = obj.get("pack_id")
    if not isinstance(pack_id, str) or not PACK_ID_RE.match(pack_id):
        raise ManifestError("invalid pack_id (lowercase letters, digits and '-', 2-40 characters)")
    serial = obj.get("serial")
    if isinstance(serial, bool) or not isinstance(serial, int) or serial < 1:
        raise ManifestError("serial must be a positive integer")
    engine = obj.get("engine") or {}
    db = obj.get("db") or {}
    image = obj.get("image") or {}
    res = obj.get("resources") or {}
    if not all(isinstance(x, dict) for x in (engine, db, image, res)):
        raise ManifestError("engine, db, image and resources must be objects")
    runtimes = obj.get("runtimes")
    if (not isinstance(runtimes, list) or not runtimes or len(set(runtimes)) != len(runtimes)
            or any(r not in RUNTIMES for r in runtimes)):
        raise ManifestError(f"runtimes must be a non-empty list of {RUNTIMES}")
    image_ref = image.get("ref", "") or ""
    image_digest = image.get("digest", "") or ""
    if "container" in runtimes or image_ref or image_digest:
        if not isinstance(image_ref, str) or not IMAGE_REF_RE.match(image_ref):
            raise ManifestError("invalid image.ref")
        if not isinstance(image_digest, str) or not DIGEST_RE.match(image_digest):
            raise ManifestError("image.digest must be sha256:<64 hex digits>")
    return Manifest(
        pack_id=pack_id, serial=serial, created_at=_iso(obj.get("created_at"), "created_at"),
        engine_name=_text(engine, "name"), engine_vendor=_text(engine, "vendor", required=False),
        engine_version=_text(engine, "version"),
        db_version=_text(db, "version", required=False), db_built_at=_iso(db.get("built_at"), "db.built_at", required=False),
        image_ref=image_ref, image_digest=image_digest, runtimes=tuple(runtimes),
        memory_mb=_num(res.get("memory_mb", 1024), "memory_mb", *MEMORY_MB_RANGE, int),
        cpus=_num(res.get("cpus", 1.0), "cpus", *CPUS_RANGE, float),
        tmpfs_mb=_num(res.get("tmpfs_mb", 256), "tmpfs_mb", *TMPFS_MB_RANGE, int),
        max_scan_mb=_num(res.get("max_scan_mb", 2048), "max_scan_mb", *MAX_SCAN_MB_RANGE, int),
        concurrency=_num(res.get("concurrency", 1), "concurrency", *CONCURRENCY_RANGE, int),
        raw=obj,
    )


def verify_manifest(data: bytes, sig_doc: dict[str, Any], trusted_keys: list[bytes]) -> tuple[Manifest, str]:
    """Signature first (by a trusted key, pack purpose), then the content. Raises ``ManifestError``."""
    from backend.app.signing import verify_bytes

    if not trusted_keys:
        raise ManifestError("no trusted public key is set, so no pack can be verified")
    ok, why = verify_bytes(data, sig_doc, trusted_public_keys=trusted_keys, purpose=PURPOSE)
    if not ok:
        raise ManifestError(f"manifest signature rejected: {why}")
    return parse_manifest(data), str(sig_doc.get("key_id", ""))


def check_newer(new: Manifest, installed_serial: int | None) -> None:
    """Anti-rollback: a pack never replaces one with the same or a higher serial."""
    if installed_serial is not None and new.serial <= installed_serial:
        raise ManifestError(f"pack serial {new.serial} is not newer than the installed serial {installed_serial}")


def sign_manifest(data: bytes) -> dict[str, Any]:
    """Signs a manifest with this machine's signing key (central console / tests)."""
    from backend.app.signing import sign_bytes

    return sign_bytes(data, purpose=PURPOSE)


# ----------------------------------------------------------------------------------- installed packs
@dataclass
class InstalledPack:
    pack_id: str
    path: Path
    manifest: Manifest | None
    verified: bool
    message: str
    key_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"pack_id": self.pack_id, "verified": self.verified, "message": self.message, "key_id": self.key_id,
                "manifest": self.manifest.to_dict() if self.manifest else None}


def packs_root() -> Path:
    from backend.app.config import get_config_manager

    return Path(get_config_manager().config.paths.data_dir) / "engine-packs"


def trusted_keys() -> list[bytes]:
    from backend.app.scanners.updates import _trusted_keys

    return _trusted_keys()


def load_installed(pack_id: str, root: Path | None = None, keys: list[bytes] | None = None) -> InstalledPack:
    """Reads and verifies one installed pack. Never raises: a broken pack is reported as not verified."""
    root = root or packs_root()
    if not PACK_ID_RE.match(pack_id or ""):
        return InstalledPack(pack_id=str(pack_id)[:40], path=root, manifest=None, verified=False, message="invalid pack id")
    d = root / pack_id
    try:
        if d.is_symlink() or not d.is_dir():
            return InstalledPack(pack_id, d, None, False, "pack is not installed")
        data = (d / "manifest.json").read_bytes()
        sig = json.loads((d / "manifest.sig").read_text(encoding="utf-8"))
        man, kid = verify_manifest(data, sig, trusted_keys() if keys is None else keys)
    except FileNotFoundError as exc:
        return InstalledPack(pack_id, d, None, False, f"missing {Path(str(exc.filename)).name}")
    except (ManifestError, ValueError, OSError) as exc:
        return InstalledPack(pack_id, d, None, False, str(exc)[:300])
    if man.pack_id != pack_id:
        return InstalledPack(pack_id, d, man, False, f"manifest is for pack '{man.pack_id}', not '{pack_id}'")
    return InstalledPack(pack_id, d, man, True, f"signed by key {kid}", key_id=kid)


def list_installed(root: Path | None = None, keys: list[bytes] | None = None) -> list[InstalledPack]:
    root = root or packs_root()
    if not root.is_dir():
        return []
    return [load_installed(p.name, root, keys) for p in sorted(root.iterdir()) if p.is_dir() and not p.name.startswith(".")]
