#!/bin/bash
# Kiosk-MAV engine recipe: Kaspersky Endpoint Security for Linux 12.x, scan-only.
# Input (/root/kmav-input): kesl_*.deb and the licence: a key file (*.key) or key.txt with an activation code.
# Set up with Kaspersky's own automatic initial configuration (autoinstall.ini): EULA and privacy policy
# accepted by the organisation that supplied the licence, KSN off, protection components and scan tasks off
# (DISABLE_PROTECTION), no file interception (a container has neither fanotify nor a kernel module: KESL falls back to its
# limited mode, which still scans on demand), no disinfection or deletion (Kiosk-MAV only needs the verdict). Needs the internet during
# the build (Kaspersky's update servers) for the first databases.
set -euo pipefail
IN=/root/kmav-input
apt-get -qq update
apt-get -qq install -y --no-install-recommends python3-minimal perl ca-certificates >/dev/null
deb=""; for f in "$IN"/kesl*.deb; do [ -f "$f" ] && deb=$f; done
[ -n "$deb" ] || { echo "missing the Kaspersky package (kesl_*.deb)" >&2; exit 2; }
apt-get -qq install -y --no-install-recommends "$deb" >/dev/null
key=""; for f in "$IN"/*.key; do [ -f "$f" ] && key=$f; done
[ -n "$key" ] || { [ -f "$IN/key.txt" ] && key=$(tr -d ' \r\n' < "$IN/key.txt"); }
[ -n "$key" ] || { echo "missing the Kaspersky licence (*.key or key.txt)" >&2; exit 2; }
cat > /root/autoinstall.ini <<EOF
EULA_AGREED=yes
PRIVACY_POLICY_AGREED=yes
USE_KSN=no
INSTALL_LICENSE=$key
UPDATER_SOURCE=KLServers
UPDATE_EXECUTE=yes
KERNEL_SRCS_INSTALL=yes
GROUP_CLEAN=no
LOCALE=en_US.utf8
SERVER_MODE=yes
INTERCEPTOR_MODE=UseUpdatableKernelModule
INTERCEPTOR_APPLY_STRATEGY=RestartServiceManually
INTERCEPTOR_FALLBACK_STRATEGY=FallbackToLimitedMode
USE_GUI=no
DISABLE_PROTECTION=yes
DISABLE_FILEAV_ACTIONS=yes
EOF
# KESL's setup insists on an interception mechanism. A container has no fanotify, so give setup what it needs to
# compile its kernel module for the build host's kernel; the module never loads in a container, and at run time
# KESL falls back to its limited mode (no real-time interception, on-demand scanning works). The tools go again.
KV=$(uname -r)
apt-get -qq install -y --no-install-recommends make gcc "linux-headers-$KV" >/dev/null 2>&1 \
  || echo "kmav: kernel headers for $KV are not in the archive; setup may refuse" >&2
/opt/kaspersky/kesl/bin/kesl-setup.pl --autoinstall=/root/autoinstall.ini
rm -f /root/autoinstall.ini
apt-get -qq purge -y make gcc "linux-headers-$KV" >/dev/null 2>&1 || true
apt-get -qq autoremove -y --purge >/dev/null 2>&1 || true
/opt/kaspersky/kesl/bin/kesl-control --app-info 2>&1 | grep -iE 'interception|module|limited|status' || true
install -d -m 1777 /var/tmp/kmav
cat > /usr/local/bin/kmav-scan <<'EOF'
#!/usr/bin/python3 -I
# exit 0 = clean (code 0, at least one object scanned, 0 detected), 1 = detected ("MATCH <name>"), 2 = error
import re, subprocess, sys
p = subprocess.run(["/opt/kaspersky/kesl/bin/kesl-control", "--scan-file", sys.argv[1]], capture_output=True, text=True, timeout=900)
out = p.stdout + p.stderr
det = max([int(x) for x in re.findall(r"(?:Total detected objects|Detected threats)\s*:\s*(\d+)", out)] or [0])
name = re.search(r"(?:Threat name|DetectName|Detected)\s*[:=]\s*([^\r\n]+)", out)
if det > 0 or (name and name.group(1).strip() not in ("0", "")) or "EICAR-Test-File" in out:
    print("MATCH " + (name.group(1).strip() if name else "Kaspersky.Detected")); sys.exit(1)
sc = re.search(r"Scanned objects\s*:\s*(\d+)", out, re.I)
if p.returncode == 0 and sc and int(sc.group(1)) >= 1 and re.search(r"(Total detected objects|Detected threats)\s*:\s*0", out):
    sys.exit(0)
print(out[-400:], file=sys.stderr); sys.exit(2)
EOF
chmod 0755 /usr/local/bin/kmav-scan
info=$(/opt/kaspersky/kesl/bin/kesl-control --app-info 2>&1 || true)
echo "KMAV-ENGINE-VERSION $(echo "$info" | sed -n 's/^Version:\s*//p' | head -1)"
db=$(echo "$info" | sed -n 's/^Anti-virus databases release date:\s*//p;s/^Databases release date:\s*//p' | head -1)
[ -n "$db" ] && echo "KMAV-DB-VERSION $db" && echo "KMAV-DB-BUILT $(date -u -d "$db" +%Y-%m-%dT%H:%M:%S+00:00 2>/dev/null || true)"
true