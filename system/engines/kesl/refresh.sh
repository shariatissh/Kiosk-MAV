#!/bin/bash
# Kiosk-MAV 2.14 engine refresh: Kaspersky Endpoint Security for Linux.
# Runs in a container started from the LAST PUBLISHED image: KESL is already installed and licensed there, so
# nothing is installed. Kaspersky's own database update runs (task 6), so the image gets fresh databases.
# Licences handed over by the console (/root/kmav-input):
#   *.key or key.txt           a new ACTIVE licence: replaces the current key
#   reserve-*.key / reserve.txt the NEXT licence: added as KESL's reserve key. KESL itself makes the reserve key
#                              active when the active one expires (a key file works offline on the kiosks; an
#                              activation code needs Kaspersky's servers, which the console reaches at its next
#                              refresh).
set -euo pipefail
IN=/root/kmav-input
B=/opt/kaspersky/kesl/bin
[ -x $B/kesl-control ] || { echo "the last published image holds no KESL; build it from scratch once" >&2; exit 3; }
echo "KMAV-STEP start Kaspersky in the last published image"
systemctl start kesl 2>/dev/null || true
for _ in $(seq 1 45); do $B/kesl-control --app-info >/dev/null 2>&1 && break; sleep 2; done
key=""; for f in "$IN"/*.key; do [ -f "$f" ] && case "$(basename "$f")" in reserve-*) ;; *) key=$f;; esac; done
[ -n "$key" ] || { [ -f "$IN/key.txt" ] && key=$(tr -d ' \r\n' < "$IN/key.txt"); }
if [ -n "$key" ]; then
  echo "KMAV-STEP activate the new licence"
  $B/kesl-control --remove-active-key >/dev/null 2>&1 || true
  $B/kesl-control --add-active-key "$key"
fi
rkey=""; for f in "$IN"/reserve-*.key; do [ -f "$f" ] && rkey=$f; done
[ -n "$rkey" ] || { [ -f "$IN/reserve.txt" ] && rkey=$(tr -d ' \r\n' < "$IN/reserve.txt"); }
if [ -n "$rkey" ]; then
  echo "KMAV-STEP add the next licence as the reserve key"
  $B/kesl-control --remove-reserve-key >/dev/null 2>&1 || true
  $B/kesl-control --add-reserve-key "$rkey"
fi
echo "KMAV-STEP update the Kaspersky databases"
timeout 2400 $B/kesl-control --start-task 6 -W || true
$B/kesl-control --stop-task 6 >/dev/null 2>&1 || true
ok=""; for _ in $(seq 1 36); do
  ai=$($B/kesl-control --app-info 2>&1 || true)
  echo "$ai" | grep -iE 'databases loaded:[[:space:]]*Yes' >/dev/null && { ok=1; break; }; sleep 5; done
[ -n "$ok" ] || { echo "KESL has no databases loaded after the update" >&2; exit 4; }
info=$($B/kesl-control --app-info 2>&1 || true)
echo "KMAV-ENGINE-VERSION $(echo "$info" | sed -n 's/^Version:[[:space:]]*//p' | head -1 | sed 's/[[:space:]]*$//')"
db=$(echo "$info" | sed -n 's/^Last release date of databases:[[:space:]]*//p;s/^Anti-virus databases release date:[[:space:]]*//p;s/^Databases release date:[[:space:]]*//p' | head -1 | sed 's/[[:space:]]*$//')
[ -n "$db" ] && echo "KMAV-DB-VERSION $db" && echo "KMAV-DB-BUILT $(date -u -d "$db" +%Y-%m-%dT%H:%M:%S+00:00 2>/dev/null || true)"
# the licence as KESL reports it (active and reserve key, expiry dates): the console shows it and warns
$B/kesl-control -L --query 2>&1 | sed 's/^/KMAV-LICENCE /' || true
true
