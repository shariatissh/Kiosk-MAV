#!/usr/bin/env bash
# Kiosk-MAV v2 – system integration for one release directory (idempotent; used by fresh install and upgrade).
#
#   install-system.sh /opt/kiosk-mav/releases/<version> [--skip-usbguard] [--skip-nginx] [--role kiosk|central|mav]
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
ROLE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --only-nginx) ONLY_NGINX=1 ;;
    --skip-usbguard) SKIP_USBGUARD=1 ;;
    --skip-nginx) SKIP_NGINX=1 ;;
    --role) shift; ROLE="${1:-}" ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
  shift
done
# 2.5: the role of this installation (kiosk | central | mav). An upgrade passes none: read it from config.yaml
# (a config without a "deployment" section is a kiosk, as every installation before 2.5).
if [ -z "$ROLE" ]; then
  ROLE="$(sed -n '/^deployment:/,/^[^ ]/s/^  role: *//p' /etc/kiosk-mav/config.yaml 2>/dev/null | tr -d "'\"" | head -1)"
fi
case "$ROLE" in kiosk|central|mav) ;; *) ROLE=kiosk ;; esac
[ "$(id -u)" -eq 0 ] || { echo "must run as root" >&2; exit 1; }
[ -x "$REL/.venv/bin/python" ] || { echo "$REL/.venv is missing" >&2; exit 1; }

PY="$REL/.venv/bin/python"
ETC=/etc/kiosk-mav
CRED="$ETC/credentials"
say() { echo "  - $*"; }

NGINX_OK=1
install_nginx() {
  command -v nginx >/dev/null 2>&1 || return 0
  local site=/etc/nginx/sites-available/kiosk-mav prev="" aport=8443 owner=""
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
  # 2.5: a central console also opens the agent port (8443, mutual TLS) once its CA exists (central-init)
  local agent=/etc/nginx/sites-available/kiosk-mav-agent
  [ -d /etc/nginx/sites-available ] || agent=/etc/nginx/conf.d/kiosk-mav-agent.conf
  if [ "$ROLE" = central ] && [ -s /etc/kiosk-mav/central/nginx-agent.conf ] && [ -s /etc/kiosk-mav/central/agent-server.crt ]; then
    # 2.8.3: the device port comes from config.yaml (central.agent_port, default 8443; kiosk-mav-ctl central-port)
    aport="$(awk '/^central:/{s=1;next} /^[^ #]/{s=0} s && $1=="agent_port:"{print $2; exit}' /etc/kiosk-mav/config.yaml 2>/dev/null | tr -d "\"'" || true)"
    case "$aport" in ''|*[!0-9]*) aport=8443 ;; esac
    { [ "$aport" -ge 1024 ] && [ "$aport" -le 65535 ]; } 2>/dev/null || aport=8443
    sed -E "s/^([[:space:]]*listen (\[::\]:)?)8443 ssl;/\1${aport} ssl;/" "$REL/system/nginx/kiosk-mav-agent.conf" > "$agent"
    chmod 0644 "$agent"
    [ -d /etc/nginx/sites-enabled ] && ln -sfn "$agent" /etc/nginx/sites-enabled/kiosk-mav-agent
  else
    rm -f "$agent" /etc/nginx/sites-enabled/kiosk-mav-agent
  fi
  # 2.17: with IPv6 switched off in the kernel nginx refuses to start on a "[::]" address
  if [ ! -e "${KIOSK_MAV_IF_INET6:-/proc/net/if_inet6}" ]; then
    sed -i '/^[[:space:]]*listen \[::\]:/d' "$site"
    if [ -e "$agent" ]; then sed -i '/^[[:space:]]*listen \[::\]:/d' "$agent"; fi
    say "nginx: IPv6 is off on this computer, IPv4 only"
  fi
  if nginx -t >/dev/null 2>&1; then
    systemctl reload nginx 2>/dev/null || systemctl restart nginx 2>/dev/null || true
    say "nginx config updated (X-Forwarded-For overwrite, rate limits, TLS ciphers)"
    if [ -e "$agent" ]; then
      say "central console agent port ${aport:-8443} (mutual TLS) is open in nginx"
      # 2.8.3: a program that already uses the port makes nginx's reload fail quietly; say so
      if command -v ss >/dev/null 2>&1; then
        sleep 1
        owner="$(ss -H -ltnp "sport = :${aport}" 2>/dev/null || true)"
        case "$owner" in
          *'"nginx"'*) ;;
          *) echo "  ! TCP ${aport} is NOT served by nginx${owner:+ (in use: $(echo "$owner" | head -1 | sed -n 's/.*users:(("\([^"]*\)".*/\1/p'))}: devices cannot connect. Free the port or choose another: sudo kiosk-mav-ctl central-port N" >&2 ;;
        esac
      fi
    fi
  else
    NGINX_OK=0
    echo "  ! nginx -t failed with the v2 config – previous config restored:" >&2
    nginx -t 2>&1 | sed 's/^/      /' >&2 || true
    if [ -n "$prev" ]; then cp -a "$prev" "$site"; else rm -f "$site" /etc/nginx/sites-enabled/kiosk-mav; fi
    rm -f "$agent" /etc/nginx/sites-enabled/kiosk-mav-agent
  fi
  [ -n "$prev" ] && rm -f "$prev"
  return 0
}

if [ "$ONLY_NGINX" = 1 ]; then install_nginx; [ "$NGINX_OK" = 1 ]; exit; fi

# 2.17: packages of an offline release (install.sh and upgrade.sh have put them there and exported this already)
if [ -z "${APT_CONFIG:-}" ] && [ -r /var/cache/kiosk-mav/offline/apt.conf ]; then
  export APT_CONFIG=/var/cache/kiosk-mav/offline/apt.conf
fi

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
#
# Never waits silently: each package is announced, apt output goes to $APT_LOG, a held apt/dpkg lock (for
# example unattended-upgrades) is reported and waited for at most 10 minutes, packages with no installation
# candidate are skipped at once, the download is time-limited (a slow mirror skips the package) and dpkg is
# never killed half-way or allowed to ask a question (stdin closed, existing config files kept).
APT_LOG=/var/log/kiosk-mav-install-apt.log
apt_opts=(-y -q --no-install-recommends -o DPkg::Lock::Timeout=600
          -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)
apt_locked() {
  command -v fuser >/dev/null 2>&1 || return 1
  fuser /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/lib/apt/lists/lock >/dev/null 2>&1
}
apt_try() {  # $1 = package; 0 = installed
  local pkg=$1
  apt-cache show "$pkg" >/dev/null 2>&1 || { echo "  - $pkg: not in the configured package sources" >&2; return 1; }
  if apt_locked; then
    say "apt is busy (another apt/dpkg or unattended-upgrades is running); waiting up to 10 minutes..."
  fi
  timeout --foreground -k 15 300 env DEBIAN_FRONTEND=noninteractive apt-get install --download-only "${apt_opts[@]}" "$pkg" \
    </dev/null >>"$APT_LOG" 2>&1 || { echo "  - $pkg: download failed or took longer than 5 minutes" >&2; return 1; }
  env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get install "${apt_opts[@]}" "$pkg" \
    </dev/null >>"$APT_LOG" 2>&1 || { echo "  - $pkg: installation failed (details: $APT_LOG)" >&2; return 1; }
}
# 2.5: a central console scans and mounts nothing, so it needs none of these
if [ "$ROLE" != central ] && [ "${KIOSK_MAV_NO_APT:-0}" != 1 ] && command -v apt-get >/dev/null 2>&1; then
  missing=()
  for pkg in bubblewrap cryptsetup-bin dislocker apfs-fuse exfat-fuse ntfs-3g jmtpfs gphotofs libarchive-tools 7zip 7zip-rar wayvnc x11vnc nftables openssl; do
    grep -q "install ok installed" <<<"$(dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null)" || missing+=("$pkg")
  done
  if [ "${#missing[@]}" -gt 0 ]; then
    say "optional packages to install (${#missing[@]}): ${missing[*]}  (log: $APT_LOG; KIOSK_MAV_NO_APT=1 skips)"
    i=0
    for pkg in "${missing[@]}"; do
      i=$((i + 1))
      say "[$i/${#missing[@]}] $pkg..."
      if apt_try "$pkg"; then
        say "    installed $pkg"
      elif [ "$pkg" = 7zip ] && apt_try p7zip-full; then
        say "    installed p7zip-full"
      else
        echo "  ! optional package $pkg is not installed (only that feature is disabled; the admin overview says which)" >&2
      fi
    done
  fi
fi

# 2a-2. 2.10: Incus for the antivirus engine containers (every engine in its own system container without a
# network). A kiosk only runs them; the central console also builds them (it needs the internet for that, and
# Incus 6.3 or newer with skopeo + umoci to take the ClamAV databases from the official image on Docker Hub).
# An Incus already installed (for example the newer LTS from the Zabbly repository) is kept as it is.
if [ "${KIOSK_MAV_NO_APT:-0}" != 1 ] && command -v apt-get >/dev/null 2>&1 && ! command -v incus >/dev/null 2>&1; then
  say "installing Incus (antivirus engine containers; log: $APT_LOG)..."
  if apt_try incus; then say "    installed incus $(incus --version 2>/dev/null)"
  else echo "  ! Incus is not installed: antivirus engine containers are unavailable until it is (sudo apt install incus)" >&2; fi
fi
if [ "$ROLE" = central ] && [ "${KIOSK_MAV_NO_APT:-0}" != 1 ] && command -v incus >/dev/null 2>&1; then
  for pkg in skopeo umoci; do
    grep -q "install ok installed" <<<"$(dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null)" || apt_try "$pkg" || true
  done
fi
install -d -m 0700 -o root -g root /var/lib/kiosk-mav-engines
install -d -m 0750 -o kiosk-mav -g kiosk-mav /var/lib/kiosk-mav/engine-packs /var/lib/kiosk-mav/engine-packs/.incoming

# 2b. kernel exploit-hardening sysctls -------------------------------------------------------------------
# 2.12.6: named 99-zz so it is read last. Under the old name 80-... Ubuntu's own 99-protect-links.conf (and any
# other later file) won at every boot and put fs.protected_fifos back to 1.
rm -f /etc/sysctl.d/80-kiosk-mav-hardening.conf
install -m 0644 "$REL/system/sysctl/99-zz-kiosk-mav-hardening.conf" /etc/sysctl.d/99-zz-kiosk-mav-hardening.conf
# Ubuntu's crash reporter (apport) sets fs.suid_dumpable=2 every time it starts, i.e. at every boot, so programs
# that changed user can leave core dumps with secrets in them. An unattended kiosk/console has no one to send crash
# reports anyway: switch it off, then apply our values.
if systemctl cat apport.service >/dev/null 2>&1; then
  systemctl disable --now apport.service >/dev/null 2>&1 || true
fi
if [ -f /etc/default/apport ]; then sed -i 's/^enabled=1/enabled=0/' /etc/default/apport; fi
sysctl -q -p /etc/sysctl.d/99-zz-kiosk-mav-hardening.conf 2>/dev/null || true

# 3. root-owned helpers (never writable by the service account) -----------------------------------------
install -m 0755 -o root -g root "$REL/system/bin/kiosk-mav-mount" /usr/local/bin/kiosk-mav-mount
install -m 0755 -o root -g root "$REL/system/bin/kiosk-mav-av-update" /usr/local/bin/kiosk-mav-av-update
install -m 0755 -o root -g root "$REL/system/bin/kiosk-mav-ctl" /usr/local/bin/kiosk-mav-ctl
install -m 0755 -o root -g root "$REL/system/bin/kiosk-mav-verify" /usr/local/bin/kiosk-mav-verify
install -m 0755 -o root -g root "$REL/system/bin/kiosk-mav-release" /usr/local/bin/kiosk-mav-release
# 2.17: from now on only releases signed by the keys this one brings are installed (none: as before, with a warning)
"$PY" /usr/local/bin/kiosk-mav-release trust "$REL" | sed 's/^/  - /' || true
rm -f /usr/local/bin/kiosk-mav-policy  # until 2.16: signed policy bundles; "kiosk-mav-avpack keygen" makes the key now
install -m 0755 -o root -g root "$REL/system/bin/kiosk-mav-avpack" /usr/local/bin/kiosk-mav-avpack
install -m 0755 -o root -g root "$REL/system/bin/kiosk-mav-remote" /usr/local/bin/kiosk-mav-remote
install -m 0755 -o root -g root "$REL/system/bin/kiosk-mav-usb-diagnose" /usr/local/bin/kiosk-mav-usb-diagnose
ln -sfn /opt/kiosk-mav/current/system/kiosk/kiosk-mav-kiosk /usr/local/sbin/kiosk-mav-kiosk
install -m 0755 -o root -g root "$REL/system/bin/kiosk-mav-usbguard-policy" /usr/local/sbin/kiosk-mav-usbguard-policy
install -m 0755 -o root -g root "$REL/system/bin/kiosk-mav-helperd" /usr/local/sbin/kiosk-mav-helperd
install -m 0755 -o root -g root "$REL/system/bin/kiosk-mav-netctl" /usr/local/sbin/kiosk-mav-netctl
install -m 0755 -o root -g root "$REL/system/bin/kiosk-mav-backup" /usr/local/sbin/kiosk-mav-backup
install -m 0755 -o root -g root "$REL/system/bin/kiosk-mav-host" /usr/local/sbin/kiosk-mav-host
install -d -m 0755 -o root -g root /var/lib/kiosk-mav-ops
install -d -m 0700 -o root -g root /var/cache/kiosk-mav /var/lib/kiosk-mav-netctl
if [ -d /var/cache/kiosk-mav/offline ]; then chmod 0755 /var/cache/kiosk-mav; fi
install -d -m 0755 /usr/local/libexec/kiosk-mav
install -m 0755 -o root -g root "$REL/system/libexec/kesl-wrapper" /usr/local/libexec/kiosk-mav/kesl-wrapper
install -m 0755 -o root -g root "$REL/system/libexec/eset-wrapper" /usr/local/libexec/kiosk-mav/eset-wrapper
install -m 0755 -o root -g root "$REL/system/libexec/kiosk-mav-engine" /usr/local/libexec/kiosk-mav/kiosk-mav-engine
# 2.17: the signing keys root accepts, in a file only root can write. Filled once from what is configured now.
[ ! -e "$ETC/config.yaml" ] || KMAV_APP_ROOT="$REL" /usr/local/libexec/kiosk-mav/kiosk-mav-engine trust seed \
  || say "WARNING: the trusted package keys could not be written; run: sudo kiosk-mav-ctl trusted-keys accept"
# 2.12.2: engine socket folders live in /run (emptied at boot); without them Incus cannot start the engine
# containers after a reboot. "prepare" lists them in /etc/tmpfiles.d/kiosk-mav-engines.conf and starts any
# current container that is down. The hand-made workaround file of 2026-12-19 is replaced by it.
rm -f /etc/tmpfiles.d/kiosk-mav-engines-local.conf
if command -v incus >/dev/null 2>&1; then
  /usr/local/libexec/kiosk-mav/kiosk-mav-engine prepare >/dev/null 2>&1 || say "WARNING: kiosk-mav-engine prepare failed"
fi
if [ -f "$REL/system/udev/99-kiosk-mav-usb.rules" ] && [ -d /etc/udev/rules.d ]; then
  install -m 0644 "$REL/system/udev/99-kiosk-mav-usb.rules" /etc/udev/rules.d/99-kiosk-mav-usb.rules
  udevadm control --reload-rules 2>/dev/null || true
fi
say "helpers installed"

# 3a. 2.6: ClamAV database A/B slots (atomic switch with automatic rollback). Idempotent; nothing to do on a
# central console or without ClamAV. An upgrade moves the existing database into slot-a, nothing is downloaded.
if [ "$ROLE" != central ] && [ -d /var/lib/clamav ] && [ -f /etc/clamav/clamd.conf ]; then
  if /usr/local/bin/kiosk-mav-av-update clamav --init-slots >/tmp/kiosk-mav-slots.log 2>&1; then
    say "ClamAV database slots ready (A/B switch with automatic rollback)"
  else
    say "ClamAV database slots not set up yet ($(tail -1 /tmp/kiosk-mav-slots.log)); the next database update retries"
  fi
  sed 's/^/      /' /tmp/kiosk-mav-slots.log
  rm -f /tmp/kiosk-mav-slots.log
  # 2.17: by default clamd answers "OK" for a file it gave up on (too large, too slow). Make it say so, and give a
  # large file the time it needs (the engine's own time limit in the panel still applies).
  if "$REL/system/libexec/clamd-limits" /etc/clamav/clamd.conf; then
    say "clamd now reports files it did not finish (AlertExceedsMax), restarting it"
    systemctl try-restart clamav-daemon.service >/dev/null 2>&1 || true
  fi
fi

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
install -m 0644 "$REL/system/systemd/kiosk-mav-net-guard.service" /etc/systemd/system/kiosk-mav-net-guard.service
systemctl daemon-reload
systemctl enable kiosk-mav-helperd.service kiosk-mav.service kiosk-mav-net-guard.service >/dev/null 2>&1
say "systemd units installed (kiosk-mav-helperd, kiosk-mav, kiosk-mav-net-guard)"

# 8. nginx -----------------------------------------------------------------------------------------------
[ "$SKIP_NGINX" = 0 ] && install_nginx

# 9. USBGuard (mass storage only; HID that is not already attached stays blocked) ------------------------
if [ "$SKIP_USBGUARD" = 0 ] && [ "$ROLE" = kiosk ] && command -v usbguard >/dev/null 2>&1; then
  case "$(systemctl is-enabled usbguard.service 2>/dev/null || true)" in
    disabled|masked)  # 2.17: switched off on purpose (install.sh --no-usbguard): an upgrade does not switch it on
      say "USBGuard is switched off on this kiosk and stays off (on: sudo kiosk-mav-ctl usb-open-media)" ;;
    *)
      /usr/local/sbin/kiosk-mav-usbguard-policy --refresh >/dev/null 2>&1 && say "USBGuard policy regenerated (strict 'equals' mass-storage rule)" \
        || echo "  ! USBGuard policy not applied (run: sudo kiosk-mav-usbguard-policy)" >&2 ;;
  esac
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
