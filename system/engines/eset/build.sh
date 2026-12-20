#!/bin/bash
# Kiosk-MAV engine recipe: ESET Server Security for Linux (ESSL), scan-only.
# Input (/root/kmav-input): the vendor installer (efs*.bin), the licence: an offline licence file (*.lf) or a
# file key.txt holding the licence key, and optionally modules.tgz (see below). Scans use ESET's own on-demand scanner cls in report-only mode.
# Real-time protection is not used: its kernel module cannot load in an unprivileged container, and it is turned
# off in the product too. Needs the internet during the build (activation, detection modules).
set -euo pipefail
IN=/root/kmav-input
echo "KMAV-STEP install ESET Server Security"
apt-get -qq update
apt-get -qq install -y --no-install-recommends python3-minimal ca-certificates libc6 openssl >/dev/null
bin=""; for f in "$IN"/efs*.bin "$IN"/*.bin; do [ -f "$f" ] && { bin=$f; break; }; done
[ -n "$bin" ] || { echo "missing the ESET installer (efs*.bin)" >&2; exit 2; }
chmod 0755 "$bin"
"$bin" -y -f -g </dev/null || sh "$bin" -y -f -g </dev/null
E=/opt/eset/efs
[ -x $E/sbin/cls/cls ] || { echo "ESET was not installed (no $E/sbin/cls/cls)" >&2; exit 3; }
echo "KMAV-STEP activate the licence"
lf=""; for f in "$IN"/*.lf; do [ -f "$f" ] && case "$(basename "$f")" in reserve-*) ;; *) lf=$f;; esac; done
if [ -n "$lf" ]; then $E/sbin/lic -f "$lf"
elif [ -f "$IN/key.txt" ]; then $E/sbin/lic -k "$(tr -d ' \r\n' < "$IN/key.txt")"
else echo "missing the ESET licence (*.lf or key.txt)" >&2; exit 2; fi
# Optional seed: ESET's detection modules (em*.dat, signed by ESET) copied from any updated ESET for Linux
# (/var/opt/eset/efs/lib), packed as modules.tgz or put in modules/. The first full download is about 500 MB and
# can take hours on a slow line; with a seed the update below only fetches what changed since.
seed=""; [ -f "$IN/modules.tgz" ] && echo "KMAV-STEP copy the detection modules given with the build"
[ -f "$IN/modules.tgz" ] && { seed=$(mktemp -d); tar -xzf "$IN/modules.tgz" -C "$seed"; }
[ -z "$seed" ] && [ -d "$IN/modules" ] && seed="$IN/modules"
if [ -n "$seed" ] && ls "$seed"/em*_64.dat >/dev/null 2>&1; then
  systemctl stop efs || true
  install -o eset-efs-updated -g eset-efs-daemons -m 0644 "$seed"/em*_64.dat /var/opt/eset/efs/lib/
  systemctl start efs; sleep 15
  echo "seeded $(ls "$seed"/em*_64.dat | wc -l) ESET modules"
fi
echo "KMAV-STEP update the detection modules from ESET (about 500 MB without a seed)"
timeout 2400 $E/bin/upd --update || true  # a slow ESET server must not hold the build for ever
$E/bin/upd -l 2>/dev/null | grep '^EM002' >/dev/null || { echo "ESET has no detection engine yet (the module download did not finish); give modules.tgz from an updated ESET (guide: Engine containers)" >&2; exit 4; }
# real-time file system protection off (scan-only engine)
if [ -x $E/sbin/cfg ]; then
  $E/sbin/cfg --export-xml=/root/efs.xml >/dev/null 2>&1 && \
  sed -i 's|<ITEM NAME="Enable" VALUE="1"/>|<ITEM NAME="Enable" VALUE="0"/>|' /root/efs.xml 2>/dev/null || true
fi
echo "KMAV-STEP turn real-time protection off and write the scan adapter"
install -d -m 1777 /var/tmp/kmav
cat > /usr/local/bin/kmav-scan <<'EOF'
#!/usr/bin/python3 -I
# One file:   kmav-scan <file>
#   exit 0 = clean (cls exit 0, at least one object scanned, 0 detected), 1 = detected ("MATCH <name>"), 2 = error
# Many files (Kiosk-MAV 2.11.1): kmav-scan --batch <file> <file> ...
#   cls loads its whole detection engine at every start (about 5 s on a kiosk, whatever the file size), so a
#   group of files is checked with ONE cls run. exit 0 = every file was scanned ("Total: files - N" is the number
#   given) and nothing was found; exit 1 = detections, each printed as "MATCH<TAB><file><TAB><threat>" and every
#   one of them belongs to a file that was given, so the other files are clean; exit 2 = anything else (the
#   shim then checks each file on its own).
import re, subprocess, sys
OPTS = ["--clean-mode=none", "--no-quarantine", "--no-symlink", "--preserve-time", "--no-log-all"]
def cls(paths):
    p = subprocess.run(["/opt/eset/efs/sbin/cls/cls", *OPTS, *paths], capture_output=True, text=True, timeout=900)
    return p.returncode, p.stdout + p.stderr
if len(sys.argv) > 2 and sys.argv[1] == "--batch":
    paths = sys.argv[2:]
    code, out = cls(paths)
    tot = re.search(r"Total:\s*files\s*-\s*(\d+),\s*objects\s*(\d+)", out, re.I)
    det = re.search(r"Detected:\s*files\s*-\s*(\d+),\s*objects\s*(\d+)", out, re.I)
    if not tot or int(tot.group(1)) != len(paths) or not det:
        print(out[-400:], file=sys.stderr); sys.exit(2)
    hits = re.findall(r'name="(.*?)", result="(.+?)", action=', out)
    if code == 0 and not hits and int(det.group(1)) == 0 and int(det.group(2)) == 0:
        sys.exit(0)
    if code in (1, 50) and hits:
        found = {}
        for name, threat in hits:
            # an object inside an archive is named "<file> » <inner name>": it belongs to that file
            owner = [p for p in paths if name == p or name.startswith(p + " ")]
            if len(owner) != 1:
                print(out[-400:], file=sys.stderr); sys.exit(2)
            found.setdefault(owner[0], threat)
        if len(found) == int(det.group(1)):
            for path, threat in found.items():
                print(f"MATCH\t{path}\t{threat}")
            sys.exit(1)
    print(out[-400:], file=sys.stderr); sys.exit(2)
code, out = cls(sys.argv[1:2])
hits = re.findall(r'name=".*?", result="(.+?)", action=', out)
det = re.search(r"Detected:\s*files\s*-\s*(\d+),\s*objects\s*(\d+)", out, re.I)
tot = re.search(r"Total:\s*files\s*-\s*(\d+),\s*objects\s*(\d+)", out, re.I)
if code in (1, 50) or hits or (det and int(det.group(2)) > 0):
    print("MATCH " + (hits[0] if hits else "ESET.Detected")); sys.exit(1)
if code == 0 and det and tot and int(tot.group(2)) >= 1:
    sys.exit(0)
print(out[-400:], file=sys.stderr); sys.exit(2)
EOF
chmod 0755 /usr/local/bin/kmav-scan
v=$(dpkg-query -W -f='${Version}' efs 2>/dev/null || true)  # the product version (cls --version is the scanner's own)
[ -n "$v" ] || v=$($E/sbin/cls/cls --version 2>&1 | grep -oE '[0-9]+(\.[0-9]+)+' | head -1 || true)
m=$(printf 'X5O!P%%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > /var/tmp/kmav/e; $E/sbin/cls/cls --clean-mode=none --no-quarantine /var/tmp/kmav/e 2>&1 | grep -oE 'Module scanner, version [0-9.]+ \([0-9]{8}\)' | head -1 || true); rm -f /var/tmp/kmav/e
echo "KMAV-ENGINE-VERSION ${v:-unknown}"
dv=$(echo "$m" | grep -oE 'version [0-9.]+' | cut -d' ' -f2); dd=$(echo "$m" | grep -oE '[0-9]{8}')
[ -n "$dv" ] && echo "KMAV-DB-VERSION $dv"
[ -n "$dd" ] && echo "KMAV-DB-BUILT ${dd:0:4}-${dd:4:2}-${dd:6:2}T00:00:00+00:00"
# 2.14: the licence as ESET reports it (Status, Validity = expiry day): the console shows it and warns before it ends
$E/sbin/lic -s 2>&1 | sed 's/^/KMAV-LICENCE /' || true
true