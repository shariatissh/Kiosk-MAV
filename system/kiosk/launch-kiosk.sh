#!/usr/bin/env bash
# Manual / desktop test launcher: runs the same supervised kiosk session the service uses, in the current
# graphical session (X11 or Wayland). Production displays use: sudo kiosk-mav-ctl enable-monitor
set -euo pipefail
if [ -n "${1:-}" ]; then export KIOSK_URL="$1"; fi
exec "$(dirname "$(readlink -f "$0")")/kiosk-session"
