#!/bin/bash
# Kiosk-MAV 2.14 engine refresh: ESET Server Security for Linux.
# Runs in a container started from the LAST PUBLISHED image: ESET is already installed and activated there, so
# nothing is installed and no new activation is made (no new licence seat in ESET Business Account). Only ESET's
# own module update runs, so the image gets a fresh detection engine. When the console hands it a licence
# (/root/kmav-input: *.lf or key.txt, given by the administrator or promoted from "next licence"), that licence is
# activated first. A licence renewed at ESET under the same key is picked up by ESET itself (licence check during
# the update), so a renewal under the same key needs nothing here.
set -euo pipefail
IN=/root/kmav-input
E=/opt/eset/efs
[ -x $E/sbin/cls/cls ] || { echo "the last published image holds no ESET; build it from scratch once" >&2; exit 3; }
echo "KMAV-STEP start ESET in the last published image"
systemctl start efs 2>/dev/null || true
for _ in $(seq 1 30); do $E/sbin/lic -s >/dev/null 2>&1 && break; sleep 2; done
lf=""; for f in "$IN"/*.lf; do [ -f "$f" ] && lf=$f; done
if [ -n "$lf" ]; then echo "KMAV-STEP activate the new licence"; $E/sbin/lic -f "$lf"
elif [ -f "$IN/key.txt" ]; then echo "KMAV-STEP activate the new licence"; $E/sbin/lic -k "$(tr -d ' \r\n' < "$IN/key.txt")"; fi
echo "KMAV-STEP update the detection modules from ESET"
timeout 2400 $E/bin/upd --update || true  # a slow ESET server must not hold the build for ever
$E/bin/upd -l 2>/dev/null | grep '^EM002' >/dev/null || { echo "ESET has no detection engine" >&2; exit 4; }
v=$(dpkg-query -W -f='${Version}' efs 2>/dev/null || true)
[ -n "$v" ] || v=$($E/sbin/cls/cls --version 2>&1 | grep -oE '[0-9]+(\.[0-9]+)+' | head -1 || true)
install -d -m 1777 /var/tmp/kmav
m=$(printf 'X5O!P%%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > /var/tmp/kmav/e; $E/sbin/cls/cls --clean-mode=none --no-quarantine /var/tmp/kmav/e 2>&1 | grep -oE 'Module scanner, version [0-9.]+ \([0-9]{8}\)' | head -1 || true); rm -f /var/tmp/kmav/e
echo "KMAV-ENGINE-VERSION ${v:-unknown}"
dv=$(echo "$m" | grep -oE 'version [0-9.]+' | cut -d' ' -f2); dd=$(echo "$m" | grep -oE '[0-9]{8}')
[ -n "$dv" ] && echo "KMAV-DB-VERSION $dv"
[ -n "$dd" ] && echo "KMAV-DB-BUILT ${dd:0:4}-${dd:4:2}-${dd:6:2}T00:00:00+00:00"
# the licence as ESET reports it (Status, Validity = expiry day): the console shows it and warns before it ends
$E/sbin/lic -s 2>&1 | sed 's/^/KMAV-LICENCE /' || true
true
