#!/usr/bin/env bash
# Kiosk-MAV v2 – system integration for one release directory (idempotent; used by fresh install and upgrade).
#
#   install-system.sh /opt/kiosk-mav/releases/<version> [--skip-usbguard] [--skip-nginx]
#
# Installs root-owned helpers, the privileged helper daemon, hardened systemd units, tmpfiles, nginx config,
# generates the vault + manifest-signing credentials (once), removes the v1 sudoers grant and revokes the
# v1 KESL admin role. Does not start or stop kiosk-mav.service (the caller decides).
set -euo pipefail

REL="${1:?usage: install-system.sh RELEASE_DIR [--skip-usbguard] [--skip-nginx]}"
shift
SKIP_USBGUARD=0
SKIP_NGINX=0
ONLY_NGINX=0
for a in "$@"; do
  case "$a" in
    --only-nginx) ONLY_NGINX=1 ;;
    --skip-usbguard) SKIP_USBGUARD=1 ;;
    --skip-nginx) SKIP_NGINX=1 ;;
    *) echo "unknown option $a" >&2; exit 2 ;;
  esac
done
[ "$(id -u)" -eq 0 ] || { echo "must run as root" >&2; exit 1; }
[ -x "$REL/.venv/bin/python" ] || { echo "$REL/.venv is missing" >&2; exit 1; }

PY="$REL/.venv/bin/python"
ETC=/etc/kiosk-mav
CRED="$ETC/credentials"
say() { echo "  - $*"; }

install_nginx() {
  command -v nginx >/dev/null 2>&1 || return 0
  local site=/etc/nginx/sites-available/kiosk-mav prev=""
  [ -d /etc/nginx/sites-available ] || site=/etc/nginx/conf.d/kiosk-mav.conf
  if [ ! -s /etc/kiosk-mav/tls/kiosk-mav.crt ] || [ ! -s /etc/kiosk-mav/tls/kiosk-mav.key ]; then
    say "nginx: TLS certificate not provisioned yet – skipped"
    return 0
  fi
  [ -e "$site" ] && prev="$(mktemp)" && cp -a "$site" "$prev"
  rm -f /etc/nginx/sites-enabled/kiosk-mav.conf   # v1 link name
  install -m 0644 "$REL/system/nginx/kiosk-mav.conf" "$site"
  if [ -d /etc/nginx/sites-enabled ]; then
    ln -sfn "$site" /etc/nginx/sites-enabled/kiosk-mav
    rm -f /etc/nginx/sites-enabled/default
  fi
  rm -f /etc/nginx/sites-available/kiosk-mav.conf
  if nginx -t >/dev/null 2>&1; then
    systemctl reload nginx 2>/dev/null || systemctl restart nginx 2>/dev/null || true
    say "nginx config updated (X-Forwarded-For overwrite, rate limits, TLS ciphers)"
  else
    echo "  ! nginx -t failed with the v2 config – previous config restored:" >&2
    nginx -t 2>&1 | sed 's/^/      /' >&2 || true
    if [ -n "$prev" ]; then cp -a "$prev" "$site"; else rm -f "$site" /etc/nginx/sites-enabled/kiosk-mav; fi
  fi
  [ -n "$prev" ] && rm -f "$prev"
  return 0
}

if [ "$ONLY_NGINX" = 1 ]; then install_nginx; exit 0; fi

# 1. service account ------------------------------------------------------------------------------------
if ! id -u kiosk-mav >/dev/null 2>&1; then
  useradd --system --shell /usr/sbin/nologin --home-dir /var/lib/kiosk-mav --user-group kiosk-mav
  say "created system user kiosk-mav"
fi
usermod --shell /usr/sbin/nologin kiosk-mav 2>/dev/null || true

# 2. directories ------------------------------------------------------------------------------------------
install -d -m 0750 -o root -g kiosk-mav "$ETC"
install -d -m 0750 -o root -g kiosk-mav "$ETC/tls" "$ETC/yara"
install -m 0644 "$REL/system/tmpfiles/kiosk-mav.conf" /etc/tmpfiles.d/kiosk-mav.conf
systemd-tmpfiles --create /etc/tmpfiles.d/kiosk-mav.conf
# The service rewrites config.yaml/secrets.json from the admin UI.
for f in "$ETC/config.yaml" "$ETC/secrets.json"; do
  [ -e "$f" ] && chown kiosk-mav:kiosk-mav "$f" && chmod 0600 "$f"
done
chown -R kiosk-mav:kiosk-mav /var/lib/kiosk-mav
chmod 0750 /var/lib/kiosk-mav

# 2a. media, archive and remote-support tools (2.2) ----------------------------------------------------------
# Each package is optional and installed on its own (some live in "universe"); a missing one only disables
# that feature (the admin overview says which). KIOSK_MAV_NO_APT=1 skips this step (offline installs).
if [ "${KIOSK_MAV_NO_APT:-0}" != 1 ] && command -v apt-get >/dev/null 2>&1; then
  missing=()
  for pkg in bubblewrap cryptsetup-bin dislocker apfs-fuse exfat-fuse ntfs-3g libarchive-tools 7zip 7zip-rar wayvnc x11vnc nftables openssl; do
    dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q "install ok installed" || missing+=("$pkg")
  done
  for pkg in "${missing[@]}"; do
    if timeout 300 env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "$pkg" >/dev/null 2>&1; then
      say "installed $pkg"
    elif [ "$pkg" = 7zip ] && timeout 300 env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq p7zip-full >/dev/null 2>&1; then
      say "installed p7zip-full"
    else
      echo "  ! optional package $pkg is not available (feature disabled until it is installed)" >&2
    fi
  done
fi

# 2b. kernel exploit-hardening sysctls -------------------------------------------------------------------
install -m 0644 "$REL/system/sysctl/80-kiosk-mav-hardening.conf" /etc/sysctl.d/80-kiosk-mav-hardening.conf
sysctl -q -p /etc/sysctl.d/80-kiosk-mav-hardening.conf 2>/dev/null || true

# 3. root-owned helpers (never writable by the service account) -----------------------------------------
install -m 0755 -o root -g root "$REL/system/bin/kiosk-mav-mount" /usr/local/bin/kiosk-mav-mount
install -m 0755 -o root -g root "$REL/system/bin/kiosk-mav-av-update" /usr/local/bin/kiosk-mav-av-update
install -m 0755 -o root -g root "$REL/system/bin/kiosk-mav-ctl" /usr/local/bin/kiosk-mav-ctl
install -m 0755 -o root -g root "$REL/system/bin/kiosk-mav-verify" /usr/local/bin/kiosk-mav-verify
install -m 0755 -o root -g root "$REL/system/bin/kiosk-mav-policy" /usr/local/bin/kiosk-mav-policy
install -m 0755 -o root -g root "$REL/system/bin/kiosk-mav-avpack" /usr/local/bin/kiosk-mav-avpack
install -m 0755 -o root -g root "$REL/system/bin/kiosk-mav-remote" /usr/local/bin/kiosk-mav-remote
ln -sfn /opt/kiosk-mav/current/system/kiosk/kiosk-mav-kiosk /usr/local/sbin/kiosk-mav-kiosk
install -m 0755 -o root -g root "$REL/system/bin/kiosk-mav-usbguard-policy" /usr/local/sbin/kiosk-mav-usbguard-policy
install -m 0755 -o root -g root "$REL/system/bin/kiosk-mav-helperd" /usr/local/sbin/kiosk-mav-helperd
install -d -m 0755 /usr/local/libexec/kiosk-mav
install -m 0755 -o root -g root "$REL/system/libexec/kesl-wrapper" /usr/local/libexec/kiosk-mav/kesl-wrapper
if [ -f "$REL/system/udev/99-kiosk-mav-usb.rules" ] && [ -d /etc/udev/rules.d ]; then
  install -m 0644 "$REL/system/udev/99-kiosk-mav-usb.rules" /etc/udev/rules.d/99-kiosk-mav-usb.rules
  udevadm control --reload-rules 2>/dev/null || true
fi
say "helpers installed"

# 4. v1 privilege grants are gone ------------------------------------------------------------------------
if [ -e /etc/sudoers.d/kiosk-mav ]; then
  rm -f /etc/sudoers.d/kiosk-mav
  say "removed v1 sudoers grant (/etc/sudoers.d/kiosk-mav) – replaced by kiosk-mav-helperd"
fi
if [ -x /usr/bin/kesl-control ]; then
  /usr/bin/kesl-control --revoke-role admin kiosk-mav >/dev/null 2>&1 && say "revoked v1 KESL admin role from kiosk-mav" || true
fi

# 5. credentials (root-only; handed to the service by systemd LoadCredential) ---------------------------
install -d -m 0700 -o root -g root "$CRED"
if [ ! -s "$CRED/secrets_key" ]; then
  umask 077
  "$PY" -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())' > "$CRED/secrets_key"
  say "generated vault key $CRED/secrets_key"
fi
if [ ! -s "$CRED/manifest_signing_key" ]; then
  umask 077
  legacy=/var/lib/kiosk-mav/keys/manifest_signing.key
  if [ -s "$legacy" ]; then
    cp "$legacy" "$CRED/manifest_signing_key"   # set -e: never delete the old key if the copy failed
    shred -u "$legacy" 2>/dev/null || rm -f "$legacy"
    say "moved existing manifest signing key into $CRED (key id unchanged)"
  else
    "$PY" - "$CRED/manifest_signing_key" <<'PYEOF'
import sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
pem = Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                 serialization.NoEncryption())
open(sys.argv[1], "wb").write(pem)
PYEOF
    say "generated Ed25519 manifest signing key"
  fi
fi
chmod 0600 "$CRED"/*
chown root:root "$CRED"/*

# 6. encrypt secrets.json at rest, migrate the database -------------------------------------------------
export KIOSK_MAV_SECRETS_KEY_FILE="$CRED/secrets_key" KIOSK_MAV_MANIFEST_KEY_FILE="$CRED/manifest_signing_key"
if [ -e "$ETC/secrets.json" ]; then
  (cd "$REL" && "$PY" -m backend.app.manage encrypt-secrets >/dev/null) && say "secrets.json encrypted at rest"
fi
(cd "$REL" && "$PY" -m backend.app.manage migrate) | sed 's/^/  - /'
chown -R kiosk-mav:kiosk-mav /var/lib/kiosk-mav
for f in /var/lib/kiosk-mav/*.db /var/lib/kiosk-mav/*.db-wal /var/lib/kiosk-mav/*.db-shm "$ETC/config.yaml" "$ETC/secrets.json"; do
  [ -e "$f" ] && chown kiosk-mav:kiosk-mav "$f" && chmod 0600 "$f"
done

# 7. systemd units ---------------------------------------------------------------------------------------
install -m 0644 "$REL/system/systemd/kiosk-mav.service" /etc/systemd/system/kiosk-mav.service
install -m 0644 "$REL/system/systemd/kiosk-mav-helperd.service" /etc/systemd/system/kiosk-mav-helperd.service
systemctl daemon-reload
systemctl enable kiosk-mav-helperd.service kiosk-mav.service >/dev/null 2>&1
say "systemd units installed (kiosk-mav-helperd, kiosk-mav)"

# 8. nginx -----------------------------------------------------------------------------------------------
[ "$SKIP_NGINX" = 0 ] && install_nginx

# 9. USBGuard (mass storage only; HID that is not already attached stays blocked) ------------------------
if [ "$SKIP_USBGUARD" = 0 ] && command -v usbguard >/dev/null 2>&1; then
  if [ -e /etc/usbguard/rules.conf ]; then cp -a /etc/usbguard/rules.conf "/etc/usbguard/rules.conf.pre-kiosk-mav-v2" 2>/dev/null || true; fi
  /usr/local/sbin/kiosk-mav-usbguard-policy >/dev/null 2>&1 && say "USBGuard policy regenerated (strict 'equals' mass-storage rule)" \
    || echo "  ! USBGuard policy not applied (run: sudo kiosk-mav-usbguard-policy)" >&2
fi

# 10. kiosk display (re-apply v2 lock-down if the monitor kiosk is in use) -------------------------------
if [ -e /etc/systemd/system/kiosk-mav-display.service ]; then
  backend=cage
  # keep an already-working Xorg stack; otherwise the default (cage) is installed below
  if ! command -v cage >/dev/null 2>&1 && command -v xinit >/dev/null 2>&1 && [ -x /usr/bin/Xorg ]; then backend=xorg; fi
  args=(enable --no-install --backend "$backend")
  if [ -r "$ETC/kiosk.conf" ]; then
    # shellcheck disable=SC1091
    . "$ETC/kiosk.conf"
    args=(enable --no-install --backend "${BACKEND:-$backend}" --rotate "${ROTATE:-normal}" --resolution "${RESOLUTION:-auto}"
          --scale "${SCALE:-1}" --lang "${UI_LANG:-fa}" --keyboard "${XKB_DEFAULT_LAYOUT:-us,ir}")
    [ "${TOUCH:-0}" = 1 ] && args+=(--touch)
  fi
  # only skip package installation when the chosen display stack is actually present (v1 hosts often
  # ran a desktop autostart and have neither cage nor a standalone Xorg/xinit)
  chosen="${BACKEND:-$backend}"
  if { [ "$chosen" = cage ] && ! command -v cage >/dev/null 2>&1; } || \
     { [ "$chosen" = xorg ] && ! { command -v xinit >/dev/null 2>&1 && [ -x /usr/bin/Xorg ]; }; }; then
    args=("${args[@]/--no-install}")
    mapfile -t args < <(printf '%s\n' "${args[@]}" | grep -v '^$')
  fi
  "$REL/system/kiosk/kiosk-mav-kiosk" "${args[@]}" >/dev/null 2>&1 && say "kiosk display re-locked with the v2 profile ($chosen)" \
    || echo "  ! kiosk display not re-applied (run: sudo kiosk-mav-ctl enable-monitor)" >&2
fi
# 11. host kernel exposure to plug-time USB kernel CVEs (cannot be fixed by the application) ------------
(cd "$REL" && "$PY" - <<'PYEOF'
from backend.app.hostsec import kernel_usb_cve_status
st = kernel_usb_cve_status()
for f in st["findings"]:
    print(f"  - kernel {st['kernel']}: {f['cve']} ({f['name']}): {f['state']}")
if not st["ok"]:
    print("  ! " + st["advice"])
if st["reboot_pending"]:
    print("  ! a newer kernel is installed but not running – reboot to activate it")
PYEOF
) || true
exit 0
