#!/bin/bash
# Kiosk-MAV engine recipe: ClamAV (runs inside a fresh Ubuntu 24.04 build container on the central console).
# Input (/root/kmav-input): main, daily and bytecode databases (.cvd or .cld) from the console's ClamAV cache.
# Scan-only: clamd on a local Unix socket, freshclam off (a newer database is a newer engine image).
set -euo pipefail
echo "KMAV-STEP install ClamAV"
apt-get -qq update
apt-get -qq install -y --no-install-recommends python3-minimal clamav-daemon clamav >/dev/null
systemctl disable --now clamav-freshclam.service 2>/dev/null || true
systemctl mask clamav-freshclam.service
systemctl stop clamav-daemon.service 2>/dev/null || true
echo "KMAV-STEP put the databases in"
rm -f /var/lib/clamav/*.cvd /var/lib/clamav/*.cld
for b in main daily bytecode; do
  f=""; for c in /root/kmav-input/$b.cvd /root/kmav-input/$b.cld; do [ -f "$c" ] && f=$c; done
  [ -n "$f" ] || { echo "missing $b database" >&2; exit 2; }
  install -m 0644 -o clamav -g clamav "$f" /var/lib/clamav/
  # ClamAV 1.5+: a detached signature (<db>.cvd.sign) is used when the mirror provides one
  [ -f "$f.sign" ] && install -m 0644 -o clamav -g clamav "$f.sign" /var/lib/clamav/
done
conf=/etc/clamav/clamd.conf
set_opt() { sed -i "/^$1 /d" $conf; echo "$1 $2" >> $conf; }
set_opt LocalSocket /run/clamav/clamd.ctl
set_opt LocalSocketMode 660
set_opt StreamMaxLength 4000M
set_opt MaxFileSize 2047M
set_opt MaxScanSize 4000M
# 2.17: without this clamd answers "OK" for a file it did not scan completely (too big, too slow, too deeply
# nested). With it the kiosk hears about the limit and counts the file as not scanned, never as clean.
set_opt AlertExceedsMax yes
set_opt MaxScanTime 1500000
set_opt MaxThreads 2
set_opt SelfCheck 0
set_opt ConcurrentDatabaseReload no
# the shim asks clamd for its engine and database version (health check); everything else stays off
set_opt EnableVersionCommand true
set_opt EnableShutdownCommand false
set_opt EnableReloadCommand false
set_opt EnableStatsCommand false
# Ubuntu turns FIPS hash limits on, which refuses every .cvd that has no detached .sign file next to it (most
# mirrors and the official image do not ship them yet). The .cvd is still checked against its own RSA signature.
ls /var/lib/clamav/*.sign >/dev/null 2>&1 || set_opt FIPSCryptoHashLimits no
sed -i '/^TCPSocket /d;/^TCPAddr /d' $conf
# the shim (root) reaches clamd's socket; clamd itself runs as the clamav user
systemctl enable clamav-daemon.service
clamd --version >/dev/null
v=$(clamscan --version | sed 's|^ClamAV \([^/]*\)/.*|\1|')
d=$(sigtool --info /var/lib/clamav/daily.c?d | awk -F': ' '/^Version/{print $2}')
t=$(sigtool --info /var/lib/clamav/daily.c?d | awk -F': ' '/^Build time/{print $2}')
echo "KMAV-ENGINE-VERSION $v"
echo "KMAV-DB-VERSION $d"
[ -n "$t" ] && echo "KMAV-DB-BUILT $(date -u -d "$t" +%Y-%m-%dT%H:%M:%S+00:00 2>/dev/null || true)"
true