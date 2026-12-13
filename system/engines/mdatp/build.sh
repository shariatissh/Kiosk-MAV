#!/bin/bash
# Kiosk-MAV engine recipe: Microsoft Defender for Endpoint on Linux, scan-only.
# Input (/root/kmav-input): MicrosoftDefenderATPOnboardingLinuxServer.py (Microsoft Defender portal, Settings >
# Endpoints > Onboarding, Linux Server, "Local Script") and optionally mdatp_*.deb (otherwise the package comes
# from packages.microsoft.com). Passive enforcement (real-time protection off, on-demand scanning on), no
# eBPF sensor, no automatic sample submission. Definitions are downloaded during the build (internet needed);
# Microsoft supports each mdatp version for 9 months, so build a new image well before that.
set -euo pipefail
IN=/root/kmav-input
echo "KMAV-STEP install Microsoft Defender for Endpoint"
apt-get -qq update
apt-get -qq install -y --no-install-recommends python3-minimal curl gnupg ca-certificates libplist-utils >/dev/null
[ -f "$IN/MicrosoftDefenderATPOnboardingLinuxServer.py" ] || { echo "missing MicrosoftDefenderATPOnboardingLinuxServer.py" >&2; exit 2; }
mkdir -p /etc/opt/microsoft/mdatp/managed
cat > /etc/opt/microsoft/mdatp/managed/mdatp_managed.json <<'EOF'
{"antivirusEngine": {"enforcementLevel": "passive", "behaviorMonitoring": "disabled", "enableFileHashComputation": false},
 "cloudService": {"automaticSampleSubmissionConsent": "none", "automaticDefinitionUpdateEnabled": false},
 "features": {"ebpfSupplementaryEventProvider": "disabled"}}
EOF
deb=""; for f in "$IN"/mdatp*.deb; do [ -f "$f" ] && deb=$f; done
if [ -n "$deb" ]; then
  apt-get -qq install -y --no-install-recommends "$deb" >/dev/null
else
  curl -fsSL https://packages.microsoft.com/keys/microsoft.asc | gpg --dearmor -o /usr/share/keyrings/microsoft-prod.gpg
  echo "deb [arch=amd64 signed-by=/usr/share/keyrings/microsoft-prod.gpg] https://packages.microsoft.com/ubuntu/24.04/prod noble main" \
    > /etc/apt/sources.list.d/microsoft-prod.list
  apt-get -qq update && apt-get -qq install -y --no-install-recommends mdatp >/dev/null
fi
python3 "$IN/MicrosoftDefenderATPOnboardingLinuxServer.py"
for i in $(seq 1 60); do mdatp health --field healthy 2>/dev/null | grep true >/dev/null && break; sleep 5; done
mdatp config passive-mode --value enabled || true
mdatp config ebpf-supplementary-event-provider --value disabled || true
mdatp definitions update || true
install -d -m 1777 /var/tmp/kmav
cat > /usr/local/bin/kmav-scan <<'EOF'
#!/usr/bin/python3 -I
# exit 0 = clean (at least one file scanned, 0 threats), 1 = detected ("MATCH <name>"), 2 = error
import json, re, subprocess, sys
p = subprocess.run(["/usr/bin/mdatp", "scan", "custom", "--path", sys.argv[1]], capture_output=True, text=True, timeout=900)
out = p.stdout + p.stderr
sc = re.search(r"(\d+) file\(s\) scanned", out)
th = re.search(r"(\d+) threat\(s\) detected", out)
if th and int(th.group(1)) > 0:
    name = "MDE.Detected"
    try:
        lst = json.loads(subprocess.run(["/usr/bin/mdatp", "threat", "list", "--output", "json"], capture_output=True, text=True, timeout=60).stdout or "[]")
        for t in reversed(lst if isinstance(lst, list) else []):
            if sys.argv[1] in json.dumps(t):
                name = t.get("name") or t.get("threatName") or name
                break
    except Exception:
        pass
    print("MATCH " + str(name)); sys.exit(1)
if p.returncode == 0 and sc and int(sc.group(1)) >= 1 and th:
    sys.exit(0)
print(out[-400:], file=sys.stderr); sys.exit(2)
EOF
chmod 0755 /usr/local/bin/kmav-scan
echo "KMAV-ENGINE-VERSION $(mdatp version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
d=$(mdatp health --field definitions_version 2>/dev/null | tr -d '"' | head -1)
[ -n "$d" ] && echo "KMAV-DB-VERSION $d"
t=$(mdatp health --field definitions_updated 2>/dev/null | tr -d '"' | head -1)
[ -n "$t" ] && echo "KMAV-DB-BUILT $(date -u -d "$t" +%Y-%m-%dT%H:%M:%S+00:00 2>/dev/null || true)"
true