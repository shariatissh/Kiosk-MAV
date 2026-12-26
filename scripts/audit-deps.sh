#!/usr/bin/env bash
# Fails when a library the release ships (requirements.lock) has a known vulnerability. An advisory that does not
# concern Kiosk-MAV goes into the list below with the reason and the day somebody looked; it stays visible that way.
set -euo pipefail
cd "$(dirname "$0")/.."
IGNORED=(
  # Pillow: a crash in ImageMath divide/modulo with a -1 operand. Kiosk-MAV never calls ImageMath (cdr.py and
  # branding.py only decode and save); no fixed version exists. 2026-12-26
  CVE-2026-137940
)
args=()
for id in "${IGNORED[@]}"; do args+=(--ignore-vuln "$id"); done
pip-audit -r requirements.lock --require-hashes --disable-pip "${args[@]}"
