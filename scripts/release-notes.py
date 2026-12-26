#!/usr/bin/env python3
"""The part of CHANGELOG.md about one version, for its GitHub release: release-notes.py v2.17.0"""

import re
import sys
from pathlib import Path


def notes(text: str, version: str) -> str:
    """From the heading of ``version`` to the next version heading."""
    parts = re.split(r"(?m)^(?=## )", text)
    for p in parts:
        head = p.split("\n", 1)[0]
        if re.search(rf"(?<![\d.]){re.escape(version)}(?![\d.])", head):
            return p.strip() + "\n"
    raise SystemExit(f"CHANGELOG.md has no section for {version}")


if __name__ == "__main__":
    sys.stdout.write(notes((Path(__file__).resolve().parents[1] / "CHANGELOG.md").read_text(encoding="utf-8"),
                           sys.argv[1].lstrip("v")))
