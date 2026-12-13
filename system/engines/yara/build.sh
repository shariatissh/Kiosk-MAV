#!/bin/bash
# Kiosk-MAV engine recipe: YARA. Input (/root/kmav-input): the organisation's .yar/.yara rule files.
# The rules are compiled once here; a rule that does not compile fails the build (never an engine without rules).
set -euo pipefail
echo "KMAV-STEP install YARA"
apt-get -qq update
apt-get -qq install -y --no-install-recommends python3-minimal yara >/dev/null
install -d -m 0755 /etc/kmav/yara
cat > /etc/kmav/yara/00-kmav-selftest.yar <<'EOF'
rule KMAV_EICAR_Test_File { strings: $e = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" condition: $e }
EOF
echo "KMAV-STEP compile the rules"
n=0
for f in /root/kmav-input/*.yar /root/kmav-input/*.yara; do
  [ -f "$f" ] || continue
  install -m 0644 "$f" /etc/kmav/yara/
  n=$((n+1))
done
yarac -w /etc/kmav/yara/*.yar* /etc/kmav/rules.yarc
cat > /usr/local/bin/kmav-yara-scan <<'EOF'
#!/bin/bash
# exit 0 = no rule matched, 1 = matched (first line "MATCH <rule>"), 2 = error
out=$(/usr/bin/yara -w -C /etc/kmav/rules.yarc "$1" 2>&1) || { echo "$out" >&2; exit 2; }
[ -z "$out" ] && exit 0
echo "$out" | awk 'NR==1{print "MATCH " $1} {print}'
exit 1
EOF
chmod 0755 /usr/local/bin/kmav-yara-scan
echo "KMAV-ENGINE-VERSION $(yara --version)"
echo "KMAV-DB-VERSION rules-$n-$(cat /etc/kmav/yara/* | sha256sum | cut -c1-12)"
echo "KMAV-DB-BUILT $(date -u +%Y-%m-%dT%H:%M:%S+00:00)"