#!/usr/bin/env bash
# 2.17: collects everything a fresh, offline Ubuntu needs, for scripts/build-release.sh --offline.
# Runs inside a clean ubuntu:<version> container as root:
#   docker run --rm -v "$PWD:/src:ro" -v "$OUT:/out" ubuntu:24.04 bash /src/scripts/offline-bundle.sh
# /out gets  offline/debs (a small apt repository), offline/os and wheels/. Chromium: scripts/fetch-snaps.py
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
. /etc/os-release
OUT=/out/offline
mkdir -p "$OUT/debs" /out/wheels
apt-get update -qq
apt-get install -y -qq --no-install-recommends software-properties-common >/dev/null 2>&1 || true
add-apt-repository -y universe >/dev/null 2>&1 || true
add-apt-repository -y multiverse >/dev/null 2>&1 || true
apt-get update -qq

# every package name the installer, install-system.sh, the kiosk display and the engine tools ask for
mapfile -t PKGS < <(sed -e 's/#.*//' -e '/^[[:space:]]*$/d' /src/system/deploy/offline-packages.txt | awk '{print $1}')
want=()
for p in "${PKGS[@]}"; do
  if apt-cache show "$p" >/dev/null 2>&1; then want+=("$p"); else echo "[offline] not in Ubuntu $VERSION_ID: $p"; fi
done
# the container is smaller than any Ubuntu Server, so what it would have to download covers a server as well
apt-get install -y -qq --download-only -o Dir::Cache::archives=/var/cache/apt/archives "${want[@]}" >/dev/null
cp /var/cache/apt/archives/*.deb "$OUT/debs/"
# packages this container already has, in case the target lacks one of them
( cd "$OUT/debs" && dpkg-query -W -f '${Package} ${Status}\n' | awk '$4=="installed"{print $1}' \
    | xargs -r -n 20 apt-get download -qq 2>/dev/null || true )

apt-get install -y -qq --no-install-recommends dpkg-dev apt-utils python3 python3-venv python3-pip ca-certificates curl >/dev/null
( cd "$OUT/debs" && dpkg-scanpackages -m . /dev/null 2>/dev/null > Packages )
( cd "$OUT/debs" && apt-ftparchive -o APT::FTPArchive::Release::Origin=Kiosk-MAV -o APT::FTPArchive::Release::Suite=offline release . > /tmp/Release \
  && mv /tmp/Release Release )
echo "$ID $VERSION_ID $(dpkg --print-architecture)" > "$OUT/os"

python3 -m pip download -q --require-hashes --only-binary :all: -r /src/requirements.lock -d /out/wheels

du -sh "$OUT/debs" /out/wheels
# the container works as root; whoever started it has to add the browser and pack everything
[ -z "${OWNER:-}" ] || chown -R "$OWNER" /out
