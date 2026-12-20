#!/bin/bash
# Kiosk-MAV engine recipe: Kaspersky Endpoint Security for Linux 12.x, scan-only.
# Input (/root/kmav-input): kesl_*.deb, the licence: a key file (*.key) or key.txt with an activation code,
# and optionally updates.tgz (see below).
# Set up with Kaspersky's own automatic initial configuration (autoinstall.ini): EULA and privacy policy
# accepted by the organisation that supplied the licence, KSN off, no disinfection or deletion (Kiosk-MAV only
# needs the verdict). Needs the internet during the build (Kaspersky's update servers) for the databases.
#
# A system container shares the host's kernel and may not use fanotify or load a kernel module, so KESL's setup
# refuses to finish ("Failed to configure the system event interception mechanism") although on-demand scanning
# needs neither. Only for the setup step, KESL's own fanotify checker is replaced by one that answers "available";
# the original goes back right after. File Threat Protection (the only task that intercepts files) stays stopped
# and is never started: the container only scans the files the kiosk hands it.
set -euo pipefail
IN=/root/kmav-input
B=/opt/kaspersky/kesl/bin
echo "KMAV-STEP install the Kaspersky package"
apt-get -qq update
apt-get -qq install -y --no-install-recommends python3-minimal perl ca-certificates >/dev/null
deb=""; for f in "$IN"/kesl*.deb; do [ -f "$f" ] && deb=$f; done
[ -n "$deb" ] || { echo "missing the Kaspersky package (kesl_*.deb)" >&2; exit 2; }
apt-get -qq install -y --no-install-recommends "$deb" >/dev/null 2>&1
key=""; for f in "$IN"/*.key; do [ -f "$f" ] && case "$(basename "$f")" in reserve-*) ;; *) key=$f;; esac; done
[ -n "$key" ] || { [ -f "$IN/key.txt" ] && key=$(tr -d ' \r\n' < "$IN/key.txt"); }
[ -n "$key" ] || { echo "missing the Kaspersky licence (*.key or key.txt)" >&2; exit 2; }
cat > /root/autoinstall.ini <<EOF
EULA_AGREED=yes
PRIVACY_POLICY_AGREED=yes
USE_KSN=no
INSTALL_LICENSE=$key
UPDATER_SOURCE=KLServers
UPDATE_EXECUTE=no
GROUP_CLEAN=no
LOCALE=en_US.utf8
SERVER_MODE=yes
USE_GUI=no
DISABLE_FILEAV_ACTIONS=yes
EOF
echo "KMAV-STEP initial configuration and licence activation"
cp $B/fanotify-checker /root/fanotify-checker.orig
printf '#!/bin/sh\nexit 0\n' > $B/fanotify-checker
set +e; $B/kesl-setup.pl --autoinstall=/root/autoinstall.ini; rc=$?; set -e
cp /root/fanotify-checker.orig $B/fanotify-checker; rm -f /root/fanotify-checker.orig /root/autoinstall.ini
[ $rc -eq 0 ] || { echo "KESL initial configuration failed (exit $rc)" >&2; exit 3; }
# scan-only: real-time protection stopped and off at start; the other protection tasks stay stopped
$B/kesl-control --stop-task 1 >/dev/null 2>&1 || true
$B/kesl-control --set-settings 1 --set-autostart no >/dev/null 2>&1 || true
# Optional seed: the databases of an updated KESL of the same version (its private/updates folder, packed as
# updates.tgz: see the guide). The first full download is several hundred MB and can take hours on a slow line;
# with a seed the update below only fetches what changed since.
if [ -f "$IN/updates.tgz" ]; then
  echo "KMAV-STEP copy the databases given with the build"
  P=$(ls -d /var/opt/kaspersky/kesl/*_*/var/opt/kaspersky/kesl/private 2>/dev/null | head -1)
  [ -n "$P" ] && [ -d "$P/updates" ] || { echo "KESL's database folder was not found" >&2; exit 5; }
  systemctl stop kesl
  mv "$P/updates" "$P/updates.orig"
  tar -xzf "$IN/updates.tgz" -C "$P"
  [ -d "$P/updates/avbases" ] || { echo "updates.tgz does not hold KESL's updates folder" >&2; exit 5; }
  chown -R --reference="$P/updates.orig" "$P/updates"; rm -rf "$P/updates.orig"
  systemctl start kesl
  for _ in $(seq 1 30); do $B --app-info >/dev/null 2>&1 && break; sleep 2; done
fi
# 2.14: the next licence (reserve-*.key or reserve.txt) as KESL's reserve key: KESL makes it active by itself
# when the active key expires
rkey=""; for f in "$IN"/reserve-*.key; do [ -f "$f" ] && rkey=$f; done
[ -n "$rkey" ] || { [ -f "$IN/reserve.txt" ] && rkey=$(tr -d ' \r\n' < "$IN/reserve.txt"); }
[ -n "$rkey" ] && { echo "KMAV-STEP add the next licence as the reserve key"; $B/kesl-control --add-reserve-key "$rkey"; }
echo "KMAV-STEP update the Kaspersky databases (several hundred MB without a seed)"
timeout 2400 $B/kesl-control --start-task 6 -W || true
$B/kesl-control --stop-task 6 >/dev/null 2>&1 || true
ok=""; for _ in $(seq 1 36); do  # the new databases load a little after the update ends
  ai=$($B/kesl-control --app-info 2>&1 || true)  # not piped into grep -q: with pipefail its early exit fails the pipe
  echo "$ai" | grep -iE 'databases loaded:[[:space:]]*Yes' >/dev/null && { ok=1; break; }; sleep 5; done
[ -n "$ok" ] || { $B/kesl-control --app-info 2>&1 | grep -iE 'databases|status' >&2; echo "KESL has no databases yet (the download did not finish in time)" >&2; exit 4; }
echo "KMAV-STEP write the scan adapter"
install -d -m 1777 /var/tmp/kmav
cat > /usr/local/bin/kmav-scan <<'EOF'
#!/usr/bin/python3 -I
# exit 0 = clean (code 0, at least one object scanned, 0 detected), 1 = detected ("MATCH <name>"), 2 = error
import re, subprocess, sys, time
# right after the container starts KESL needs a little while (longer on a slow kiosk) before it answers
for _ in range(90):
    p = subprocess.run(["/opt/kaspersky/kesl/bin/kesl-control", "--scan-file", sys.argv[1]], capture_output=True, text=True, timeout=900)
    out = p.stdout + p.stderr
    if "Could not connect" not in out:
        break
    time.sleep(2)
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
echo "KMAV-ENGINE-VERSION $(echo "$info" | sed -n 's/^Version:[[:space:]]*//p' | head -1 | sed 's/[[:space:]]*$//')"
db=$(echo "$info" | sed -n 's/^Last release date of databases:[[:space:]]*//p;s/^Anti-virus databases release date:[[:space:]]*//p;s/^Databases release date:[[:space:]]*//p' | head -1 | sed 's/[[:space:]]*$//')  # KESL 12.5 says "Last release date of databases"
[ -n "$db" ] && echo "KMAV-DB-VERSION $db" && echo "KMAV-DB-BUILT $(date -u -d "$db" +%Y-%m-%dT%H:%M:%S+00:00 2>/dev/null || true)"
# 2.14: the licence as KESL reports it (active and reserve key, expiry dates): the console shows it and warns
$B/kesl-control -L --query 2>&1 | sed 's/^/KMAV-LICENCE /' || true
true