#!/usr/bin/env bash
# 2.17: takes the packages of an offline release into use. Sourced by install.sh and upgrade.sh:
#
#   . system/deploy/offline-repo.sh && kmav_offline SRC_DIR
#
# Copies SRC_DIR/offline to /var/cache/kiosk-mav/offline and exports APT_CONFIG, so that every apt-get this
# installation starts (also the kiosk display's, later) takes its packages from there and never waits for a network.
# The release was checked as a whole before this (kiosk-mav-release), so the small repository itself is unsigned.
KMAV_OFFLINE_DIR="${KMAV_OFFLINE_DIR:-/var/cache/kiosk-mav/offline}"

kmav_offline() {
  local src="$1/offline" dir="$KMAV_OFFLINE_DIR" have want
  [ -d "$src/debs" ] || return 0
  have="$( . /etc/os-release && echo "${ID:-} ${VERSION_ID:-}" ) $(dpkg --print-architecture)"
  want="$(cat "$src/os" 2>/dev/null || true)"
  if [ "$have" != "$want" ]; then
    echo "[ERROR] this offline release is for: $want; this computer is: $have. Take the file made for it." >&2
    return 1
  fi
  echo "[INFO] offline release: Ubuntu packages come from the release itself, no internet needed"
  install -d -m 0755 "${dir%/*}"
  rm -rf "$dir"
  install -d -m 0755 "$dir/lists/partial" "$dir/archives/partial"
  cp -a "$src/." "$dir/"
  chmod -R a+rX "$dir"
  echo "deb [trusted=yes] file:$dir/debs ./" > "$dir/kiosk-mav.list"
  cat > "$dir/apt.conf" <<CONF
Dir::Etc::sourcelist "$dir/kiosk-mav.list";
Dir::Etc::sourceparts "-";
Dir::State::lists "$dir/lists";
Dir::Cache::archives "$dir/archives";
APT::Sandbox::User "root";
APT::Get::List-Cleanup "0";
CONF
  export APT_CONFIG="$dir/apt.conf"
  apt-get update -qq </dev/null || { echo "[ERROR] the packages of the offline release could not be read" >&2; return 1; }
}
