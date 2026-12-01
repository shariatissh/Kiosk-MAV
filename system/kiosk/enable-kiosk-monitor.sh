#!/usr/bin/env bash
# v1 compatibility wrapper. Use: sudo kiosk-mav-ctl enable-monitor [options]  (see kiosk-mav-kiosk --help)
exec "$(dirname "$(readlink -f "$0")")/kiosk-mav-kiosk" enable "$@"
