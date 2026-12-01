#!/usr/bin/env bash
# Kiosk-MAV Ultra-Lightweight Locked Full-Screen Kiosk Monitor Setup for Ubuntu Server
# Launches https://127.0.0.1 automatically on tty1 (physical monitor) without heavy GNOME/KDE.
# SSH access remains 100% untouched!
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "[ERROR] Run as root: sudo $0" >&2
  exit 1
fi

KIOSK_URL="${1:-https://127.0.0.1}"
DISPLAY_USER="kiosk-display"

echo "================================================================"
echo "  Kiosk-MAV — Headless Ubuntu Server Kiosk Monitor Setup"
echo "  Target URL: ${KIOSK_URL} (tty1 physical display)"
echo "================================================================"

export DEBIAN_FRONTEND=noninteractive

echo "[1/5] Installing ultra-lightweight Xorg + Openbox + fonts..."
apt-get update -qq
apt-get install -y -qq \
  xserver-xorg \
  xinit \
  x11-xserver-utils \
  openbox \
  unclutter \
  dbus-x11 \
  fonts-vazirmatn \
  fonts-dejavu-core \
  2>/dev/null || apt-get install -y -qq xserver-xorg xinit x11-xserver-utils openbox dbus-x11 fonts-dejavu-core

echo "[2/5] Ensuring Chromium (or Firefox) browser is installed..."
BROWSER=""
for cand in chromium chromium-browser google-chrome firefox; do
  if command -v "$cand" >/dev/null 2>&1; then
    BROWSER="$(command -v "$cand")"
    break
  fi
done

if [[ -z "$BROWSER" ]]; then
  if command -v snap >/dev/null 2>&1; then
    echo "Installing Chromium via snap..."
    snap install chromium || true
  fi
  for cand in /snap/bin/chromium chromium chromium-browser google-chrome; do
    if command -v "$cand" >/dev/null 2>&1 || [[ -x "$cand" ]]; then
      BROWSER="$cand"
      break
    fi
  done
fi

if [[ -z "$BROWSER" ]]; then
  echo "Trying apt chromium-browser / firefox fallback..."
  apt-get install -y -qq chromium-browser || apt-get install -y -qq firefox || true
  for cand in /snap/bin/chromium chromium chromium-browser firefox /snap/bin/firefox; do
    if command -v "$cand" >/dev/null 2>&1 || [[ -x "$cand" ]]; then
      BROWSER="$cand"
      break
    fi
  done
fi

if [[ -z "$BROWSER" ]]; then
  echo "[ERROR] Could not install Chromium or Firefox automatically. Install chromium or firefox and re-run." >&2
  exit 1
fi
echo "[INFO] Selected kiosk browser: ${BROWSER}"

echo "[3/5] Creating locked unprivileged display user '${DISPLAY_USER}'..."
if ! id -u "${DISPLAY_USER}" >/dev/null 2>&1; then
  useradd --create-home --shell /bin/bash "${DISPLAY_USER}"
fi
usermod -aG video,tty,input,render "${DISPLAY_USER}" 2>/dev/null || usermod -aG video,tty,input "${DISPLAY_USER}"

# Allow non-console / systemd service user to start Xorg on tty1
mkdir -p /etc/X11
cat > /etc/X11/Xwrapper.config <<'EOF'
allowed_users=anybody
needs_root_rights=yes
EOF

HOME_DIR="/home/${DISPLAY_USER}"
mkdir -p "${HOME_DIR}/.config/openbox"

# Locked Openbox rc.xml (disables Alt+F4, desktop menu, terminal shortcuts)
cat > "${HOME_DIR}/.config/openbox/rc.xml" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<openbox_config xmlns="http://openbox.org/3.4/rc">
  <desktops><number>1</number></desktops>
  <keyboard/>
  <mouse/>
  <applications>
    <application class="*">
      <decor>no</decor>
      <maximized>true</maximized>
      <fullscreen>yes</fullscreen>
    </application>
  </applications>
</openbox_config>
EOF

# Kiosk launcher loop (restarts browser automatically if closed)
cat > /usr/local/bin/kiosk-mav-display-session <<EOF
#!/usr/bin/env bash
set -u
# Disable screen blanking & power-save DPMS
xset s off || true
xset -dpms || true
xset s noblank || true

openbox --config-file "${HOME_DIR}/.config/openbox/rc.xml" &
command -v unclutter >/dev/null 2>&1 && unclutter -idle 5 -root &
sleep 1

# Wait until Kiosk-MAV HTTPS endpoint is ready
for _ in \$(seq 1 30); do
  if curl -skf "${KIOSK_URL}/api/health" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

while true; do
  if [[ "${BROWSER}" == *"firefox"* ]]; then
    "${BROWSER}" --kiosk --private-window "${KIOSK_URL}" || true
  else
    "${BROWSER}" \
      --kiosk \
      --noerrdialogs \
      --disable-infobars \
      --disable-session-crashed-bubble \
      --disable-translate \
      --no-first-run \
      --ignore-certificate-errors \
      --incognito \
      --overscroll-history-navigation=0 \
      --disable-pinch \
      --user-data-dir=/tmp/kiosk-browser-profile \
      "${KIOSK_URL}" || true
  fi
  sleep 2
done
EOF
chmod 755 /usr/local/bin/kiosk-mav-display-session

cat > "${HOME_DIR}/.xinitrc" <<'EOF'
#!/usr/bin/env bash
exec /usr/local/bin/kiosk-mav-display-session
EOF
chmod 755 "${HOME_DIR}/.xinitrc"
chown -R "${DISPLAY_USER}:${DISPLAY_USER}" "${HOME_DIR}"

echo "[4/5] Installing systemd service kiosk-mav-display.service on tty1..."
cat > /etc/systemd/system/kiosk-mav-display.service <<EOF
[Unit]
Description=Kiosk-MAV Locked Full-Screen Monitor Display (tty1)
After=systemd-user-sessions.service network-online.target kiosk-mav.service nginx.service
Wants=kiosk-mav.service nginx.service
Conflicts=getty@tty1.service

[Service]
Type=simple
User=${DISPLAY_USER}
Group=${DISPLAY_USER}
PAMName=login
TTYPath=/dev/tty1
StandardInput=tty
StandardOutput=journal
StandardError=journal
TTYReset=yes
TTYVHangup=yes
TTYVTDisallocate=yes
Environment=HOME=${HOME_DIR}
Environment=XDG_RUNTIME_DIR=/tmp/kiosk-runtime-${DISPLAY_USER}
ExecStartPre=/bin/mkdir -p /tmp/kiosk-runtime-${DISPLAY_USER}
ExecStart=/usr/bin/startx ${HOME_DIR}/.xinitrc -- :0 vt1 -keeptty
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

echo "[5/5] Enabling and starting Kiosk Monitor on tty1..."
systemctl daemon-reload
systemctl stop getty@tty1.service 2>/dev/null || true
systemctl disable getty@tty1.service 2>/dev/null || true
systemctl enable --now kiosk-mav-display.service

echo ""
echo "[OK] Physical monitor (tty1) is now running Kiosk-MAV Full-Screen Kiosk Mode!"
echo "     - SSH remains completely open and unaffected."
echo "     - Press Ctrl+Alt+F2 on local keyboard for admin TTY login if needed."
echo "     - To disable monitor kiosk mode: sudo kiosk-mav-ctl disable-monitor"
