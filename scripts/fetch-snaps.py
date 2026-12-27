#!/usr/bin/env python3
"""Downloads a snap and everything it needs (its base and the providers of its content plugs) with their assertions,
for the offline release: fetch-snaps.py OUT_DIR SNAP. Needs snapd and squashfs-tools; writes OUT_DIR/order, the order
in which system/kiosk/kiosk-mav-kiosk installs them."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import yaml


def needs(meta: dict) -> list[str]:
    """The snaps that must be installed before one with this meta/snap.yaml."""
    out = [meta["base"]] if meta.get("base") else ["core"]
    for plug in (meta.get("plugs") or {}).values():
        if isinstance(plug, dict) and plug.get("interface") == "content" and plug.get("default-provider"):
            out.append(str(plug["default-provider"]).split(":")[0])
    return list(dict.fromkeys(out))


def main(out: Path, name: str) -> None:
    order: list[str] = []
    seen: set[str] = set()

    def fetch(snap: str) -> None:
        if snap in seen:
            return
        seen.add(snap)
        subprocess.run(["snap", "download", snap, f"--target-directory={out}", f"--basename={snap}"], check=True)
        text = subprocess.run(["unsquashfs", "-cat", str(out / f"{snap}.snap"), "meta/snap.yaml"], check=True,
                              capture_output=True, text=True).stdout
        for n in needs(yaml.safe_load(text)) if snap != "snapd" else []:
            if n not in ("core", "none"):
                fetch(n)
        order.append(snap)

    out.mkdir(parents=True, exist_ok=True)
    fetch("snapd")
    fetch(name)
    (out / "order").write_text("\n".join(order) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2])
