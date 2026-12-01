#!/usr/bin/env bash
# Kiosk-MAV Locked Full-Screen Chromium Kiosk Launcher
set -euo pipefail

URL="${1:-https://127.0.0.1}"
BROWSER="$(command -v chromium-browser || command -v chromium || command -v google-chrome || true)"

if [[ -z "$BROWSER" ]]; then
  echo "Chromium / Chrome not found. Install chromium-browser for Full-Screen Kiosk Mode." >&2
  exit 1
fi

exec "$BROWSER" \
  --kiosk \
  --noerrdialogs \
  --disable-infobars \
  --disable-session-crashed-bubble \
  --disable-translate \
  --no-first-run \
  --fast \
  --fast-start \
  --disable-features=TranslateUI \
  --ignore-certificate-errors \
  --incognito \
  --overscroll-history-navigation=0 \
  --disable-pinch \
  "$URL"
