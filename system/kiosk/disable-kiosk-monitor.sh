#!/usr/bin/env bash
# v1 compatibility wrapper. Use: sudo kiosk-mav-ctl disable-monitor [--purge]
exec "$(dirname "$(readlink -f "$0")")/kiosk-mav-kiosk" disable "$@"
