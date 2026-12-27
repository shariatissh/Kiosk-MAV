#!/usr/bin/env python3
"""Lists and signs a release folder (used by build-release.sh; system/bin/kiosk-mav-release checks it).

    release-sign.py new-key PRIVATE_KEY_FILE      make a signing key; prints the line for system/release-keys/*.pub
    release-sign.py sums RELEASE_DIR              write RELEASE.sums
    release-sign.py sign RELEASE_DIR              write RELEASE.sig with the key in $RELEASE_SIGNING_KEY (PEM)
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

PURPOSE = b"kiosk-mav-release-v1\0"


def _public(key: Ed25519PrivateKey) -> str:
    return base64.b64encode(key.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)).decode()


def new_key(path: Path) -> None:
    key = Ed25519PrivateKey.generate()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    print(f"{_public(key)} Kiosk-MAV release key {datetime.date.today().isoformat()}")


def sums(root: Path) -> None:
    lines = []
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_symlink():
            sys.exit(f"a release holds no links: {rel}")
        if p.is_file() and rel not in ("RELEASE.sums", "RELEASE.sig"):
            with p.open("rb") as fh:
                lines.append(f"{hashlib.file_digest(fh, 'sha256').hexdigest()}  {rel}\n")
    (root / "RELEASE.sums").write_text("".join(lines), encoding="utf-8")


def sign(root: Path) -> None:
    pem = os.environ.get("RELEASE_SIGNING_KEY", "")
    if not pem.strip():
        sys.exit("RELEASE_SIGNING_KEY is empty")
    key = ser.load_pem_private_key(pem.strip().encode() + b"\n", None)
    if not isinstance(key, Ed25519PrivateKey):
        sys.exit("RELEASE_SIGNING_KEY is not an Ed25519 key")
    public = _public(key)
    listed = {ln.split()[0] for f in (root / "system/release-keys").glob("*.pub") for ln in f.read_text().splitlines() if ln.strip()}
    if public not in listed:
        sys.exit("the public half of RELEASE_SIGNING_KEY is not in system/release-keys: devices would refuse this release")
    sig = key.sign(PURPOSE + (root / "RELEASE.sums").read_bytes())
    (root / "RELEASE.sig").write_text(json.dumps({"alg": "Ed25519", "public_key": public,
                                                  "signature": base64.b64encode(sig).decode()}) + "\n", encoding="utf-8")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("new-key", "sums", "sign"):
        sys.exit(__doc__)
    {"new-key": new_key, "sums": sums, "sign": sign}[sys.argv[1]](Path(sys.argv[2]))
