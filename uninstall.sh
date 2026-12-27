#!/usr/bin/env bash
# Kiosk-MAV – complete removal, for a clean reinstall (or to retire a kiosk).  Run as root:
#
#   sudo ./uninstall.sh              asks you to type WIPE, then removes everything listed below
#   sudo ./uninstall.sh --yes        no question (scripts)
#   sudo ./uninstall.sh --no-backup  do not write the final backup archive
#   sudo ./uninstall.sh --purge-backups   also delete /var/backups/kiosk-mav (upgrade backups)
#
# Removed: the services and their units, the kiosk display profile, the remote-support firewall table, the web
# server site, USBGuard/udev/sysctl/tmpfiles files from Kiosk-MAV, the helper programs, all releases in
# /opt/kiosk-mav, the configuration, credentials (vault key and manifest signing key), database, quarantine,
# scratch and branding in /etc/kiosk-mav and /var/lib/kiosk-mav, and the kiosk-mav user.
# Not removed: Ubuntu packages (ffmpeg, clamav, nginx, usbguard ...), files already delivered to your archive
# destinations (a destination folder inside /var/lib/kiosk-mav is moved to /srv first), and /var/backups/kiosk-mav unless you ask for it.
#
# A final backup (configuration, credentials and database, without quarantine/scratch/staging) is written to
# /root first, because a new installation generates a NEW manifest signing key.
set -uo pipefail

[ "$(id -u)" -eq 0 ] || { echo "[ERROR] run as root: sudo ./uninstall.sh" >&2; exit 1; }

ASSUME_YES=0; BACKUP=1; PURGE_BACKUPS=0
for a in "$@"; do
  case "$a" in
    --yes) ASSUME_YES=1 ;;
    --no-backup) BACKUP=0 ;;
    --purge-backups) PURGE_BACKUPS=1 ;;
    -h|--help) sed -n '2,18p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "[ERROR] unknown option: $a (see --help)" >&2; exit 1 ;;
  esac
done

TS="$(date +%Y%m%d-%H%M%S)"
FINAL_BACKUP="/root/kiosk-mav-final-backup-$TS.tar.gz"
say() { echo "  - $*"; }
step() { echo; echo "==> $*"; }

echo "This will REMOVE Kiosk-MAV completely from this computer:"
echo "  /opt/kiosk-mav (all releases), /etc/kiosk-mav (configuration, credentials, TLS), /var/lib/kiosk-mav"
echo "  (database, audit log, quarantine, scratch, branding), the services, helpers, kiosk display profile"
echo "  and the 'kiosk-mav' user."
if [ "$BACKUP" = 1 ]; then echo "A final backup is written first: $FINAL_BACKUP"; else echo "NO backup will be written (--no-backup)."; fi
if [ "$ASSUME_YES" = 0 ]; then
  if [ ! -t 0 ]; then echo "[ERROR] not a terminal: use --yes to confirm" >&2; exit 1; fi
  read -r -p "Type WIPE to continue: " answer
  [ "$answer" = "WIPE" ] || { echo "Cancelled. Nothing was changed."; exit 1; }
fi

# --------------------------------------------------------------------------------------------- services
step "Stopping Kiosk-MAV"
if [ -x /usr/local/bin/kiosk-mav-remote ]; then /usr/local/bin/kiosk-mav-remote stop >/dev/null 2>&1 || true; fi
systemctl stop kiosk-mav-remote.service >/dev/null 2>&1 || true
command -v nft >/dev/null 2>&1 && nft delete table inet kiosk_mav_remote >/dev/null 2>&1 || true
systemctl disable --now kiosk-mav-display.service >/dev/null 2>&1 || true
systemctl disable --now kiosk-mav.service kiosk-mav-helperd.service >/dev/null 2>&1 || true
# 2.3: a network change still waiting for "Keep" is undone now (back to the last confirmed settings)
if [ -x /usr/local/sbin/kiosk-mav-netctl ] && [ -e /var/lib/kiosk-mav-netctl/pending.json ]; then
  /usr/local/sbin/kiosk-mav-netctl rollback manual >/dev/null 2>&1 && say "unconfirmed network change undone" || true
fi
systemctl disable kiosk-mav-net-guard.service >/dev/null 2>&1 || true
# 2.8.2: the ESET real-time-protection exclusions Kiosk-MAV added for its work area are taken out again
if [ -x /usr/local/libexec/kiosk-mav/eset-wrapper ] && { [ -d /opt/eset/efs ] || [ -d /opt/eset/eea ]; }; then
  /usr/local/libexec/kiosk-mav/eset-wrapper --exclusions remove >/dev/null 2>&1 && say "ESET real-time exclusions of the kiosk work area removed" || true
fi
# 2.10: the antivirus engine containers (and their images) Kiosk-MAV created; Incus itself stays installed
if [ -x /usr/local/libexec/kiosk-mav/kiosk-mav-engine ] && command -v incus >/dev/null 2>&1; then
  for p in $(incus list -f csv -c n 2>/dev/null | sed -n 's/^kmav-\([a-z0-9-]*\)-[0-9]*-[0-9a-f]*$/\1/p' | sort -u); do
    /usr/local/libexec/kiosk-mav/kiosk-mav-engine remove "$p" >/dev/null 2>&1 && say "engine container $p removed" || true
  done
fi
say "services stopped"
if [ -d /var/cache/kiosk-mav ]; then rm -rf /var/cache/kiosk-mav; say "packages of the offline release removed"; fi
# --------------------------------------------------------------------------------------------- final backup
if [ "$BACKUP" = 1 ]; then
  step "Final backup -> $FINAL_BACKUP"
  paths=()
  for p in /etc/kiosk-mav /var/lib/kiosk-mav/kiosk_mav.db /var/lib/kiosk-mav/kiosk_mav.db-wal /var/lib/kiosk-mav/kiosk_mav.db-shm \
           /var/lib/kiosk-mav/branding /var/lib/kiosk-mav/keys; do
    [ -e "$p" ] && paths+=("${p#/}")
  done
  if [ "${#paths[@]}" -gt 0 ]; then
    ( umask 077; tar -C / -czf "$FINAL_BACKUP" "${paths[@]}" ) && chmod 0600 "$FINAL_BACKUP" \
      && say "written ($(du -h "$FINAL_BACKUP" | cut -f1)); keep it safe: it contains the vault key and the signing key" \
      || { echo "[ERROR] backup failed; nothing has been deleted. Fix the problem or use --no-backup." >&2; exit 1; }
  else
    say "nothing to back up"
  fi
fi

# --------------------------------------------------------------------------------------------- kiosk display
step "Kiosk display"
if [ -e /etc/systemd/system/kiosk-mav-display.service ] && [ -x /usr/local/sbin/kiosk-mav-kiosk ]; then
  /usr/local/sbin/kiosk-mav-kiosk disable --purge >/dev/null 2>&1 && say "display profile removed, tty1 console restored" \
    || echo "  ! kiosk display removal reported a problem (run: sudo kiosk-mav-kiosk disable --purge)" >&2
else
  say "not in use"
fi

# --------------------------------------------------------------------------------------------- mounts
step "Unmounting drives and closing encrypted volumes"
while read -r mp; do
  [ -n "$mp" ] || continue
  umount "$mp" >/dev/null 2>&1 || umount -l "$mp" >/dev/null 2>&1 || true
done < <(awk '{print $2}' /proc/mounts | grep -E '^/run/kiosk-mav/|^/var/lib/kiosk-mav/' | sort -r)
for m in /dev/mapper/kmav-*; do
  [ -e "$m" ] || continue
  cryptsetup close "${m##*/}" >/dev/null 2>&1 && say "closed ${m##*/}" || true
done
for ld in $(losetup -ln -O NAME,BACK-FILE 2>/dev/null | awk '/dislocker-file/ {print $1}'); do losetup -d "$ld" >/dev/null 2>&1 || true; done
say "done"

# --------------------------------------------------------------------------------------------- ESET (2.9.2)
# ESET may be updating from the kiosk's own loopback address (an offline or central package): give ESET back the
# update server setting it had before Kiosk-MAV, while the helper and nginx are still here
if [ -e /var/lib/kiosk-mav-eset/source.json ] && [ -x /usr/local/libexec/kiosk-mav/eset-wrapper ]; then
  step "ESET update server"
  if /usr/local/libexec/kiosk-mav/eset-wrapper --update --vendor >/dev/null 2>&1; then say "ESET's own update server setting restored"
  else say "could not restore ESET's update server setting; set it in ESET (Update > Primary server) yourself"; fi
fi

# --------------------------------------------------------------------------------------------- web server
step "Web server"
rm -f /etc/nginx/sites-enabled/kiosk-mav /etc/nginx/sites-enabled/kiosk-mav.conf /etc/nginx/sites-available/kiosk-mav \
      /etc/nginx/sites-available/kiosk-mav.conf /etc/nginx/conf.d/kiosk-mav.conf
if [ -d /etc/nginx/sites-enabled ] && [ -z "$(ls -A /etc/nginx/sites-enabled 2>/dev/null)" ] && [ -e /etc/nginx/sites-available/default ]; then
  ln -sfn /etc/nginx/sites-available/default /etc/nginx/sites-enabled/default
  say "restored nginx's default site"
fi
if command -v nginx >/dev/null 2>&1 && nginx -t >/dev/null 2>&1; then systemctl reload nginx >/dev/null 2>&1 || systemctl restart nginx >/dev/null 2>&1 || true; fi
say "Kiosk-MAV site removed"

# --------------------------------------------------------------------------------------------- USBGuard
step "USBGuard"
if [ -e /etc/usbguard/rules.conf.pre-kiosk-mav-v2 ] && ! grep -q kiosk-mav /etc/usbguard/rules.conf.pre-kiosk-mav-v2; then
  cp -a /etc/usbguard/rules.conf.pre-kiosk-mav-v2 /etc/usbguard/rules.conf && rm -f /etc/usbguard/rules.conf.pre-kiosk-mav-v2
  systemctl restart usbguard >/dev/null 2>&1 || true
  say "restored the USBGuard rules from before Kiosk-MAV"
else
  rm -f /etc/usbguard/rules.conf.pre-kiosk-mav-v2
  say "no earlier rules were saved; /etc/usbguard/rules.conf is left as it is (a fresh install rebuilds it)"
  if systemctl is-active --quiet usbguard 2>/dev/null; then
    say "USBGuard still runs: a keyboard or stick plugged in later may stay blocked. Off: systemctl disable --now usbguard"
  fi
fi

# --------------------------------------------------------------------------------------------- delivered files
# 2.17: a destination folder on this computer may lie inside /var/lib/kiosk-mav (the suggested one does). What people
# delivered there is theirs: it is moved out before the folder is removed.
DATA="${KIOSK_MAV_DATA:-/var/lib/kiosk-mav}"; DELIVERED="${KIOSK_MAV_DELIVERED:-/srv/kiosk-mav-delivered-$TS}"
step "Delivered files on this computer"
if [ -f "$DATA/kiosk_mav.db" ]; then
  python3 -I - "$DATA" "$DELIVERED" <<'PY' || { echo "[ERROR] delivered files under $DATA could not be moved to $DELIVERED; $DATA is not deleted. Move them yourself, then run this again." >&2; exit 1; }
import json, os, shutil, sqlite3, sys
from pathlib import Path
data, out = Path(sys.argv[1]).resolve(), Path(sys.argv[2])
own = {data / n for n in ("quarantine", "scratch", "branding", "keys", "agent", "central")}
try:
    rows = sqlite3.connect(data / "kiosk_mav.db").execute("select name, config_json from storage_destinations where driver = 'local'").fetchall()
except sqlite3.Error as exc:
    sys.exit(f"  ! the list of destinations cannot be read: {exc}")
moved = 0
for name, config in rows:
    try:
        base = Path(str(json.loads(config or "{}").get("base_path") or data / "staging")).resolve()
    except ValueError:
        continue
    if data not in base.parents or base in own or not base.is_dir():
        continue
    if not any(p.is_file() for p in base.rglob("*")):
        continue
    out.mkdir(parents=True, exist_ok=True)
    to = out / base.relative_to(data).as_posix().replace("/", "_")
    shutil.move(str(base), str(to))
    for p in (to, *to.rglob("*")) if os.geteuid() == 0 else ():
        os.lchown(p, 0, 0)  # the user kiosk-mav goes away; its number must not pass them on to somebody else
    moved += 1
    print(f"  - \"{name}\": moved to {to}")
if not moved:
    print("  - none inside " + str(data))
PY
fi

# --------------------------------------------------------------------------------------------- files
step "Removing files"
rm -f /etc/systemd/system/kiosk-mav.service /etc/systemd/system/kiosk-mav-helperd.service /etc/systemd/system/kiosk-mav-display.service \
      /etc/systemd/system/kiosk-mav-net-guard.service
# the network settings themselves (e.g. /etc/netplan/90-kiosk-mav.yaml) are the machine's network now: kept on purpose
rm -f /etc/tmpfiles.d/kiosk-mav.conf /etc/sysctl.d/80-kiosk-mav-hardening.conf /etc/sysctl.d/99-zz-kiosk-mav-hardening.conf /etc/sysctl.d/90-kiosk-mav.conf \
      /etc/udev/rules.d/99-kiosk-mav-usb.rules /etc/sudoers.d/kiosk-mav /var/log/kiosk-mav-install-apt.log
for b in kiosk-mav-release kiosk-mav-mount kiosk-mav-av-update kiosk-mav-ctl kiosk-mav-verify kiosk-mav-policy kiosk-mav-avpack kiosk-mav-remote kiosk-mav-usb-diagnose; do
  rm -f "/usr/local/bin/$b"
done
rm -f /usr/local/sbin/kiosk-mav-kiosk /usr/local/sbin/kiosk-mav-usbguard-policy /usr/local/sbin/kiosk-mav-helperd /usr/local/sbin/kiosk-mav-netctl \
      /usr/local/sbin/kiosk-mav-backup /usr/local/sbin/kiosk-mav-host
rm -rf /var/lib/kiosk-mav-netctl /var/lib/kiosk-mav-eset
rm -rf /usr/local/libexec/kiosk-mav /usr/local/lib/kiosk-mav /run/kiosk-mav /run/kiosk-mav-remote /run/kiosk-mav-engines /var/lib/kiosk-mav-engines /var/lib/kiosk-mav-ops
rm -rf /opt/kiosk-mav /opt/kiosk-mav.v1-*
rm -rf /etc/kiosk-mav /var/lib/kiosk-mav
if [ "$PURGE_BACKUPS" = 1 ]; then rm -rf /var/backups/kiosk-mav; say "upgrade backups removed"; \
elif [ -d /var/backups/kiosk-mav ]; then say "/var/backups/kiosk-mav kept (upgrade backups; --purge-backups removes it)"; fi
systemctl daemon-reload >/dev/null 2>&1 || true
systemctl reset-failed >/dev/null 2>&1 || true
udevadm control --reload-rules >/dev/null 2>&1 || true
say "files removed"

# --------------------------------------------------------------------------------------------- user
step "Service user"
if id -u kiosk-mav >/dev/null 2>&1; then
  userdel kiosk-mav >/dev/null 2>&1 && say "user kiosk-mav removed" || echo "  ! could not remove user kiosk-mav (is a process still running as it?)" >&2
fi
getent group kiosk-mav >/dev/null 2>&1 && groupdel kiosk-mav >/dev/null 2>&1 || true
gpasswd -d clamav kiosk-mav >/dev/null 2>&1 || true

# --------------------------------------------------------------------------------------------- result
step "Check"
left=0
for p in /opt/kiosk-mav /etc/kiosk-mav /var/lib/kiosk-mav /usr/local/bin/kiosk-mav-ctl /etc/systemd/system/kiosk-mav.service; do
  if [ -e "$p" ]; then echo "  ! still present: $p" >&2; left=1; fi
done
id -u kiosk-mav >/dev/null 2>&1 && { echo "  ! user kiosk-mav still exists" >&2; left=1; }
if [ "$left" = 0 ]; then say "nothing of Kiosk-MAV is left on this computer"; fi
echo
echo "Done. Reboot now so the hardening settings and the display revert completely:  sudo reboot"
[ -d "$DELIVERED" ] && echo "Delivered files: $DELIVERED"
[ "$BACKUP" = 1 ] && [ -e "$FINAL_BACKUP" ] && echo "Final backup: $FINAL_BACKUP"
echo "Then install again: see docs/UPGRADE.md (fresh installation) or run  sudo ./install.sh  from the new checkout."
exit "$left"
