#!/usr/bin/env bash
# Kiosk-MAV 2.x – fresh installation for Ubuntu 24.04 / 26.04 LTS (since 2.6; 22.04 is no longer supported).
#
#   sudo ./install.sh                 base install; asks ONE question (2.5: the role of this installation:
#                                     kiosk / central management console / web MAV), then finish in the browser
#                                     setup console (the installer prints the address and a one-time setup code)
#   sudo ./install.sh --role kiosk|central|mav   the same without the question (unattended installs)
#   sudo ./install.sh --role central --agent-port 9443   central console whose devices connect on TCP 9443 (default 8443)
#   sudo ./install.sh --kiosk-screen [--touch] [--rotate left|right|inverted]   also lock the monitor to the kiosk
#   sudo ./install.sh --no-usbguard   do not switch USBGuard on (remote install over a USB network adapter)
#   sudo ./install.sh --classic       the old all-in-the-terminal wizard instead of the setup console
#   sudo ./install.sh --upgrade ...   same as ./upgrade.sh (existing v1.x / v2.x installations)
#   sudo ./install.sh --allow-unsupported-os   install on an older Ubuntu anyway (testing only)
#
# Layout: /opt/kiosk-mav/releases/<version> (root-owned code + venv) and /opt/kiosk-mav/current -> release.
# Offline (2.17): the file kiosk-mav-<version>-offline-ubuntu<version>.tar.gz brings every Ubuntu package, the Python
# packages and the browser of the kiosk screen; nothing is downloaded. The same commands are used.
set -euo pipefail

[ "$(id -u)" -eq 0 ] || { echo "[ERROR] run as root: sudo ./install.sh" >&2; exit 1; }
SRC_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
BASE=/opt/kiosk-mav

if [ "${1:-}" = "--upgrade" ]; then shift; exec bash "$SRC_DIR/system/deploy/upgrade.sh" "$@"; fi
if [ -L "$BASE/current" ] || [ -d "$BASE/backend" ]; then
  echo "[INFO] An existing Kiosk-MAV installation was found in $BASE."
  echo "       Use: sudo ./upgrade.sh   (backup + migration + automatic rollback; see docs/UPGRADE.md)"
  echo "       Re-run the wizard of the installed version: sudo kiosk-mav-ctl reconfigure"
  exit 1
fi

VERSION="$(sed -n 's/^__version__ = "\(.*\)"/\1/p' "$SRC_DIR/backend/app/__init__.py")"
REL="$BASE/releases/$VERSION"
echo "================================================================"
echo "  Kiosk-MAV $VERSION – Enterprise Multi-AV Media Sanitization Kiosk"
echo "================================================================"
if [ -f /etc/os-release ]; then
  # read it in a subshell: os-release defines VERSION too, which must never overwrite the Kiosk-MAV version
  echo "[INFO] OS: $(. /etc/os-release && echo "${PRETTY_NAME:-unknown}")"
  # 2.6: Ubuntu 24.04 LTS or newer (26.04). 2.10: the antivirus engine containers run with Incus (from the Ubuntu
  # archive, or Zabbly), which 22.04 does not package. --allow-unsupported-os installs anyway (testing only, no support).
  OS_ID="$(. /etc/os-release && echo "${ID:-}")"; OS_VER="$(. /etc/os-release && echo "${VERSION_ID:-0}")"
  if [ "$OS_ID" = ubuntu ] && [ "$(printf '%s\n' "$OS_VER" 24.04 | sort -V | head -1)" != 24.04 ]; then
    if [[ " $* " == *" --allow-unsupported-os "* ]]; then
      echo "[WARN] Ubuntu $OS_VER is not supported (24.04 or 26.04 LTS is required); installing anyway (--allow-unsupported-os)."
    else
      echo "[ERROR] Kiosk-MAV $VERSION needs Ubuntu 24.04 LTS or 26.04 LTS; this machine has Ubuntu $OS_VER." >&2
      echo "        Ubuntu 22.04 has no Incus package for the antivirus engine containers. Install Ubuntu 24.04 or 26.04 first." >&2
      exit 1
    fi
  elif [ "$OS_ID" != ubuntu ]; then
    echo "[WARN] Supported systems are Ubuntu 24.04 LTS and 26.04 LTS; $OS_ID $OS_VER is not tested."
  fi
fi

# 2.17: every file is compared with the list inside the release (RELEASE.sums) before anything is installed: a copy
# damaged on the way must not end up half installed.
if [ -f "$SRC_DIR/RELEASE.sums" ]; then
  (cd "$SRC_DIR" && sha256sum --quiet --strict -c RELEASE.sums) \
    || { echo "[ERROR] this copy of the release is damaged or was changed. Copy or download it again." >&2; exit 1; }
  echo "[INFO] release files checked ($(wc -l < "$SRC_DIR/RELEASE.sums"))"
fi

echo "[1/4] Bootstrap packages..."
export DEBIAN_FRONTEND=noninteractive
# shellcheck source=system/deploy/offline-repo.sh
. "$SRC_DIR/system/deploy/offline-repo.sh"
if [ -d "$SRC_DIR/offline/debs" ]; then
  kmav_offline "$SRC_DIR" || exit 1
else
  apt-get update -qq </dev/null || echo "[WARN] apt-get update failed (no internet? use the offline release)"
fi
APT_OPTS=(-y -qq -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)
apt-get install "${APT_OPTS[@]}" ca-certificates curl tar </dev/null >/dev/null
find_python() {
  local c
  PYBIN=""
  for c in python3.13 python3.12 python3.11 python3; do
    if command -v "$c" >/dev/null && "$c" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then PYBIN="$(command -v "$c")"; return 0; fi
  done
}
find_python
if [ -z "$PYBIN" ]; then
  apt-get install "${APT_OPTS[@]}" python3 python3-venv </dev/null >/dev/null || true
  find_python
fi
if [ -z "$PYBIN" ]; then
  apt-get install "${APT_OPTS[@]}" python3.11 python3.11-venv </dev/null >/dev/null
  PYBIN="$(command -v python3.11)"
fi
pyver="$("$PYBIN" -c 'import sys; print(f"{sys.version_info[0]}.{sys.version_info[1]}")')"
apt-get install "${APT_OPTS[@]}" "python${pyver}-venv" </dev/null >/dev/null 2>&1 || apt-get install "${APT_OPTS[@]}" python3-venv </dev/null >/dev/null 2>&1 || true
echo "      python: $PYBIN"

echo "[2/4] Deploying release $VERSION -> $REL ..."
install -d -m 0755 "$BASE/releases" "$REL"
(cd "$SRC_DIR" && tar --exclude='./.git' --exclude='./.venv' --exclude='__pycache__' --exclude='./.pytest_cache' \
  --exclude='./tests' --exclude='./data' --exclude='./offline' -cf - .) | (cd "$REL" && tar -xf -)

echo "[3/4] Python environment (hash-verified dependencies)..."
"$PYBIN" -m venv "$REL/.venv"
if [ -d "$REL/wheels" ] && [ -n "$(ls -A "$REL/wheels" 2>/dev/null)" ]; then
  "$REL/.venv/bin/pip" install -q --no-index --find-links "$REL/wheels" --require-hashes -r "$REL/requirements.lock"
else
  "$REL/.venv/bin/pip" install -q --upgrade pip 2>/dev/null || true
  "$REL/.venv/bin/pip" install -q --require-hashes -r "$REL/requirements.lock"
fi
chown -R root:root "$REL"
chmod -R go-w "$REL"
ln -sfn "releases/$VERSION" "$BASE/current"
[ -x "$BASE/current/.venv/bin/python" ] || { echo "[ERROR] $BASE/current does not point to a working release (releases/$VERSION)" >&2; exit 1; }

echo "[4/4] Base system setup (only the role question; the rest is done in the browser setup console)..."
args=()
for a in "$@"; do [ "$a" = --allow-unsupported-os ] || args+=("$a"); done
exec "$REL/.venv/bin/python" "$REL/wizard/installer.py" "${args[@]}"
