#!/bin/bash
# Kiosk-MAV engine recipe: ESET Server Security for Linux (ESSL), scan-only.
# Input (/root/kmav-input): the vendor installer (efs*.bin) and the licence: an offline licence file (*.lf) or a
# file key.txt holding the licence key. Scans use ESET's own on-demand scanner cls in report-only mode.
# Real-time protection is not used: its kernel module cannot load in an unprivileged container, and it is turned
# off in the product too. Needs the internet during the build (activation, detection modules).
set -euo pipefail
IN=/root/kmav-input
apt-get -qq update
apt-get -qq install -y --no-install-recommends python3-minimal ca-certificates libc6 openssl >/dev/null
bin=""; for f in "$IN"/efs*.bin "$IN"/*.bin; do [ -f "$f" ] && { bin=$f; break; }; done
[ -n "$bin" ] || { echo "missing the ESET installer (efs*.bin)" >&2; exit 2; }
chmod 0755 "$bin"
"$bin" -y -f -g </dev/null || sh "$bin" -y -f -g </dev/null
E=/opt/eset/efs
[ -x $E/sbin/cls/cls ] || { echo "ESET was not installed (no $E/sbin/cls/cls)" >&2; exit 3; }
lf=""; for f in "$IN"/*.lf; do [ -f "$f" ] && lf=$f; done
if [ -n "$lf" ]; then $E/sbin/lic -f "$lf"
elif [ -f "$IN/key.txt" ]; then $E/sbin/lic -k "$(tr -d ' \r\n' < "$IN/key.txt")"
else echo "missing the ESET licence (*.lf or key.txt)" >&2; exit 2; fi
timeout 2400 $E/bin/upd --update || true  # a slow ESET server must not hold the build for ever
# real-time file system protection off (scan-only engine)
if [ -x $E/sbin/cfg ]; then
  $E/sbin/cfg --export-xml=/root/efs.xml >/dev/null 2>&1 && \
  sed -i 's|<ITEM NAME="Enable" VALUE="1"/>|<ITEM NAME="Enable" VALUE="0"/>|' /root/efs.xml 2>/dev/null || true
fi
install -d -m 1777 /var/tmp/kmav
cat > /usr/local/bin/kmav-scan <<'EOF'
#!/usr/bin/python3 -I
# exit 0 = clean (cls exit 0, at least one object scanned, 0 detected), 1 = detected ("MATCH <name>"), 2 = error
import re, subprocess, sys
p = subprocess.run(["/opt/eset/efs/sbin/cls/cls", "--clean-mode=none", "--no-quarantine", "--no-symlink", "--preserve-time",
                    "--no-log-all", sys.argv[1]], capture_output=True, text=True, timeout=900)
out = p.stdout + p.stderr
hits = re.findall(r'name=".*?", result="(.+?)", action=', out)
det = re.search(r"Detected:\s*files\s*-\s*(\d+),\s*objects\s*(\d+)", out, re.I)
tot = re.search(r"Total:\s*files\s*-\s*(\d+),\s*objects\s*(\d+)", out, re.I)
if p.returncode in (1, 50) or hits or (det and int(det.group(2)) > 0):
    print("MATCH " + (hits[0] if hits else "ESET.Detected")); sys.exit(1)
if p.returncode == 0 and det and tot and int(tot.group(2)) >= 1:
    sys.exit(0)
print(out[-400:], file=sys.stderr); sys.exit(2)
EOF
chmod 0755 /usr/local/bin/kmav-scan
v=$($E/sbin/cls/cls --version 2>&1 | grep -oE '[0-9]+(\.[0-9]+)+' | head -1 || true)
m=$(printf 'X5O!P%%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > /var/tmp/kmav/e; $E/sbin/cls/cls --clean-mode=none --no-quarantine /var/tmp/kmav/e 2>&1 | grep -oE 'Module scanner, version [0-9.]+ \([0-9]{8}\)' | head -1 || true); rm -f /var/tmp/kmav/e
echo "KMAV-ENGINE-VERSION ${v:-unknown}"
dv=$(echo "$m" | grep -oE 'version [0-9.]+' | cut -d' ' -f2); dd=$(echo "$m" | grep -oE '[0-9]{8}')
[ -n "$dv" ] && echo "KMAV-DB-VERSION $dv"
[ -n "$dd" ] && echo "KMAV-DB-BUILT ${dd:0:4}-${dd:4:2}-${dd:6:2}T00:00:00+00:00"
true