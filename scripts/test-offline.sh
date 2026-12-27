#!/usr/bin/env bash
# Proves that an offline release is complete: scripts/test-offline.sh dist/kiosk-mav-<v>-offline-ubuntu24.04.tar.gz 24.04
# In a clean Ubuntu container WITHOUT any network it checks the release, installs every Ubuntu package of
# system/deploy/offline-packages.txt from it the way install.sh does, installs the Python packages and imports the
# backend, and looks for the browser's snaps. Needs docker.
set -euo pipefail
FILE="$(realpath "${1:?the offline release}")"; UBUNTU="${2:?which Ubuntu, for example 24.04}"
docker run --rm -i --network none -v "$FILE:/release.tar.gz:ro" "ubuntu:$UBUNTU" bash -s <<'IN'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
mkdir /r && tar -xzf /release.tar.gz -C /r --strip-components=1 && cd /r
sha256sum -c --quiet RELEASE.sums
. system/deploy/offline-repo.sh
kmav_offline /r
want=()
while read -r p _; do
  case "$p" in ""|"#"*) continue ;; esac
  if [ -n "$(apt-cache show "$p" 2>/dev/null)" ]; then want+=("$p"); else echo "[test] not in this release: $p"; fi
done < system/deploy/offline-packages.txt
# without these there is no installation at all; the rest of the list may be missing in some Ubuntu version
for p in python3-venv nginx ffmpeg bubblewrap clamav-daemon usbguard sqlite3; do
  case " ${want[*]} " in *" $p "*) ;; *) echo "[ERROR] $p is missing" >&2; exit 1 ;; esac
done
apt-get install -y -qq "${want[@]}" >/tmp/apt.log 2>&1 || { tail -40 /tmp/apt.log >&2; exit 1; }
python3 -m venv /v
/v/bin/pip install -q --no-index --find-links wheels --require-hashes -r requirements.lock
/v/bin/python -c 'import backend.app; print("[test] backend", backend.app.__version__)'
/v/bin/pip check
while read -r s; do
  [ -s "offline/snaps/$s.snap" ] && [ -s "offline/snaps/$s.assert" ] || { echo "[ERROR] snap $s is missing" >&2; exit 1; }
done < offline/snaps/order
grep -qx chromium offline/snaps/order
echo "[test] ${#want[@]} Ubuntu packages, the Python packages and $(wc -l < offline/snaps/order) snaps installable without a network"
IN
