#!/usr/bin/env bash
# Kiosk-MAV — Step-by-Step Interactive Enterprise Installer for Ubuntu LTS (22.04 / 24.04)
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "[ERROR] Please run this installer as root: sudo ./install.sh" >&2
  exit 1
fi

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="/opt/kiosk-mav"

echo "================================================================"
echo "  Kiosk-MAV — Enterprise Multi-AV Media Sanitization Kiosk"
echo "  Interactive Step-by-Step Ubuntu Installer"
echo "================================================================"

if [[ -f /etc/os-release ]]; then
  # shellcheck disable=SC1091
  source /etc/os-release
  echo "[INFO] Detected OS: ${PRETTY_NAME:-Unknown}"
  if [[ "${ID:-}" != "ubuntu" && "${ID_LIKE:-}" != *"ubuntu"* && "${ID_LIKE:-}" != *"debian"* ]]; then
    echo "[WARN] This installer is tuned for Ubuntu 22.04/24.04 LTS. Continuing with caution..."
  fi
fi

echo "[1/3] Installing bootstrap dependencies (python3, venv, rsync)..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3 python3-venv python3-pip rsync ca-certificates curl

echo "[2/3] Deploying application files to ${APP_DIR}..."
mkdir -p "${APP_DIR}"
if [[ "${SRC_DIR}" != "${APP_DIR}" ]]; then
  rsync -a --delete \
    --exclude '.venv' \
    --exclude 'data' \
    --exclude '.git' \
    --exclude '__pycache__' \
    --exclude '.pytest_cache' \
    "${SRC_DIR}/" "${APP_DIR}/"
fi

echo "[3/3] Creating Python virtual environment and installing dependencies..."
if [[ ! -d "${APP_DIR}/.venv" ]]; then
  python3 -m venv "${APP_DIR}/.venv"
fi

"${APP_DIR}/.venv/bin/pip" install --upgrade pip -q
if [[ -d "${APP_DIR}/wheels" && -n "$(ls -A "${APP_DIR}/wheels" 2>/dev/null)" ]]; then
  echo "[INFO] Offline wheelhouse detected in ${APP_DIR}/wheels — installing offline..."
  "${APP_DIR}/.venv/bin/pip" install --no-index --find-links="${APP_DIR}/wheels" --prefer-binary -r "${APP_DIR}/requirements.txt"
else
  "${APP_DIR}/.venv/bin/pip" install --prefer-binary -r "${APP_DIR}/requirements.txt"
fi

if [[ "${1:-}" == "--upgrade" ]]; then
  echo "[INFO] Running fast upgrade (updating binaries, sudoers, and restarting service)..."
  cp -f "${APP_DIR}/system/bin/kiosk-mav-mount" /usr/local/bin/kiosk-mav-mount
  cp -f "${APP_DIR}/system/bin/kiosk-mav-ctl" /usr/local/bin/kiosk-mav-ctl
  cp -f "${APP_DIR}/system/bin/kiosk-mav-av-update" /usr/local/bin/kiosk-mav-av-update
  chmod 755 /usr/local/bin/kiosk-mav-mount /usr/local/bin/kiosk-mav-ctl /usr/local/bin/kiosk-mav-av-update
  cat > /etc/sudoers.d/kiosk-mav <<'EOF'
# Kiosk-MAV strictly scoped privilege separation
kiosk-mav ALL=(root) NOPASSWD: /usr/local/bin/kiosk-mav-mount
kiosk-mav ALL=(root) NOPASSWD: /usr/local/bin/kiosk-mav-av-update
kiosk-mav ALL=(root) NOPASSWD: /usr/bin/kesl-control
EOF
  chmod 440 /etc/sudoers.d/kiosk-mav
  systemctl restart kiosk-mav.service nginx.service 2>/dev/null || true
  echo "[OK] Upgrade complete! Running self-test..."
  exec "${APP_DIR}/.venv/bin/python" "${APP_DIR}/wizard/selftest.py"
fi

echo ""
echo "[INFO] Launching Interactive Setup Wizard..."
exec "${APP_DIR}/.venv/bin/python" "${APP_DIR}/wizard/installer.py" "$@"
