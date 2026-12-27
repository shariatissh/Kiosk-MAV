#!/usr/bin/env bash
# Builds dist/kiosk-mav-<version>.tar.gz (+ .sha256).
#
#   scripts/build-release.sh                     the release; a device gets Ubuntu and Python packages from the network
#   scripts/build-release.sh --with-wheels       also the hash-locked Python wheels for this computer's Python
#   scripts/build-release.sh --offline 24.04     everything (Ubuntu packages, Python wheels, Chromium) for one Ubuntu
#                                                version: dist/kiosk-mav-<version>-offline-ubuntu24.04.tar.gz.
#                                                Needs docker, snapd, squashfs-tools and python3-yaml.
#
# Every release holds RELEASE.sums, and RELEASE.sig when $RELEASE_SIGNING_KEY is set (scripts/release-sign.py).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
VERSION="$(sed -n 's/^__version__ = "\(.*\)"/\1/p' backend/app/__init__.py)"
NAME="kiosk-mav-$VERSION"
FILE="$NAME"
MODE="${1:-}"
case "$MODE" in
  ""|--with-wheels) ;;
  --offline) UBUNTU="${2:?which Ubuntu, for example 24.04}"; FILE="$NAME-offline-ubuntu$UBUNTU" ;;
  *) echo "unknown option: $MODE" >&2; exit 2 ;;
esac
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE" 2>/dev/null || sudo rm -rf "$STAGE"' EXIT
mkdir -p dist "$STAGE/$NAME"
# exactly the files under version control: a build on a developer's computer must not pack what lies around there
git ls-files -z | grep -zv '^\.github/' | tar --null -T - -cf - | tar -xf - -C "$STAGE/$NAME"
if [ "$MODE" = --with-wheels ]; then
  python3 -m pip download -q --require-hashes --only-binary :all: -r requirements.lock -d "$STAGE/$NAME/wheels"
elif [ "$MODE" = --offline ]; then
  mkdir -p "$STAGE/out"
  docker run --rm -e OWNER="$(id -u):$(id -g)" -v "$ROOT:/src:ro" -v "$STAGE/out:/out" "ubuntu:$UBUNTU" bash /src/scripts/offline-bundle.sh
  python3 scripts/fetch-snaps.py "$STAGE/out/offline/snaps" chromium
  cp -R "$STAGE/out/offline" "$STAGE/out/wheels" "$STAGE/$NAME/"
fi
python3 scripts/release-sign.py sums "$STAGE/$NAME"
if [ -n "${RELEASE_SIGNING_KEY:-}" ]; then
  python3 scripts/release-sign.py sign "$STAGE/$NAME"
  python3 system/bin/kiosk-mav-release verify "$STAGE/$NAME" --keys system/release-keys >/dev/null
else
  echo "[WARN] RELEASE_SIGNING_KEY is not set: this release is NOT signed (see system/release-keys/README.md)" >&2
fi
tar -C "$STAGE" --owner=0 --group=0 -czf "dist/$FILE.tar.gz" "$NAME"
(cd dist && sha256sum "$FILE.tar.gz" > "$FILE.tar.gz.sha256")
echo "built dist/$FILE.tar.gz"
cat "dist/$FILE.tar.gz.sha256"
