#!/usr/bin/env bash
# Upgrade an existing Kiosk-MAV installation (v1.x or v2.x) to this release. See docs/UPGRADE.md.
exec bash "$(cd "$(dirname "$(readlink -f "$0")")" && pwd)/system/deploy/upgrade.sh" "$@"
