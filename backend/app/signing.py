"""Ed25519 signing of transfer manifests (I14) and fleet policy bundles (Phase 4).

The v1 manifest's SHA-256 values were computed by the kiosk itself and nothing bound them to the
kiosk, so anyone with write access to the staging share could edit files and manifest together.
v2 writes ``_SCAN_MANIFEST.json.sig`` (detached Ed25519 signature) next to the manifest; the
``kiosk-mav-verify`` tool checks the signature against the pinned public key and then every file hash.

Key resolution order: systemd credential ``manifest_signing_key`` -> ``KIOSK_MAV_MANIFEST_KEY_FILE`` ->
``<data_dir>/keys/manifest_signing.key`` (generated on first use, 0600).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from backend.app.config import get_config_manager

SIG_SUFFIX = ".sig"


def _key_path() -> Path:
    cred = os.environ.get("CREDENTIALS_DIRECTORY")
    if cred and (Path(cred) / "manifest_signing_key").exists():
        return Path(cred) / "manifest_signing_key"
    explicit = os.environ.get("KIOSK_MAV_MANIFEST_KEY_FILE")
    if explicit:
        return Path(explicit)
    return Path(get_config_manager().config.paths.data_dir) / "keys" / "manifest_signing.key"


def generate_private_key_file(path: Path) -> Ed25519PrivateKey:
    key = Ed25519PrivateKey.generate()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pem)
    return key


def load_private_key() -> Ed25519PrivateKey:
    path = _key_path()
    if not path.exists():
        if os.environ.get("CREDENTIALS_DIRECTORY") and path.parent == Path(os.environ["CREDENTIALS_DIRECTORY"]):
            raise RuntimeError("manifest signing credential missing")
        return generate_private_key_file(path)
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise RuntimeError("manifest signing key is not Ed25519")
    return key


def public_key_raw(pub: Ed25519PublicKey) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def key_id(pub: Ed25519PublicKey) -> str:
    return hashlib.sha256(public_key_raw(pub)).hexdigest()[:16]


def public_key_pem() -> str:
    pub = load_private_key().public_key()
    return pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")


def sign_bytes(data: bytes, purpose: str = "kiosk-mav-manifest-v1") -> dict[str, Any]:
    key = load_private_key()
    pub = key.public_key()
    # Domain separation: a manifest signature can never be replayed as a policy-bundle signature.
    sig = key.sign(purpose.encode("ascii") + b"\x00" + data)
    return {
        "alg": "Ed25519",
        "purpose": purpose,
        "key_id": key_id(pub),
        "public_key": base64.b64encode(public_key_raw(pub)).decode("ascii"),
        "sha256": hashlib.sha256(data).hexdigest(),
        "signature": base64.b64encode(sig).decode("ascii"),
    }


def verify_bytes(data: bytes, sig_doc: dict[str, Any], trusted_public_keys: list[bytes] | None = None,
                 purpose: str = "kiosk-mav-manifest-v1") -> tuple[bool, str]:
    try:
        if sig_doc.get("alg") != "Ed25519" or sig_doc.get("purpose") != purpose:
            return False, "unexpected algorithm or purpose"
        embedded = base64.b64decode(sig_doc["public_key"])
        if trusted_public_keys is not None and embedded not in trusted_public_keys:
            return False, f"signed by untrusted key {sig_doc.get('key_id')}"
        Ed25519PublicKey.from_public_bytes(embedded).verify(
            base64.b64decode(sig_doc["signature"]), purpose.encode("ascii") + b"\x00" + data
        )
        return True, f"valid signature by key {sig_doc.get('key_id')}"
    except Exception as exc:
        return False, f"invalid signature: {exc.__class__.__name__}"


def load_public_key_file(path: Path) -> bytes:
    data = path.read_bytes()
    if data.strip().startswith(b"-----BEGIN"):
        pub = serialization.load_pem_public_key(data)
        if not isinstance(pub, Ed25519PublicKey):
            raise ValueError("not an Ed25519 public key")
        return public_key_raw(pub)
    return base64.b64decode(data.strip())


def sign_manifest(manifest_bytes: bytes) -> tuple[bytes, dict[str, Any]]:
    doc = sign_bytes(manifest_bytes)
    return json.dumps(doc, indent=2).encode("utf-8"), doc
