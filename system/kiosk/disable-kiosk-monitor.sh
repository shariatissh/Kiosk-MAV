#!/usr/bin/env bash
# Disable Kiosk-MAV Full-Screen Monitor Display and restore normal tty1 console
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "[ERROR] Run as root: sudo $0" >&2
  exit 1
fi

systemctl disable --now kiosk-mav-display.service 2>/dev/null || true
systemctl enable --now getty@tty1.service 2>/dev/null || true
echo "[OK] Kiosk monitor display disabled and standard tty1 console restored."
