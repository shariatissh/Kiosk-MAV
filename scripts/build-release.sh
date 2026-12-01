#!/usr/bin/env bash
# Build dist/kiosk-mav-<version>.tar.gz (+ .sha256). --with-wheels bundles hash-locked wheels for offline install.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
VERSION="$(sed -n 's/^__version__ = "\(.*\)"/\1/p' backend/app/__init__.py)"
NAME="kiosk-mav-$VERSION"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
mkdir -p dist "$STAGE/$NAME"
tar --exclude='./.git' --exclude='./.github' --exclude='./dist' --exclude='__pycache__' --exclude='./.venv' \
  --exclude='./.pytest_cache' --exclude='./.mypy_cache' --exclude='./.ruff_cache' -cf - . | tar -xf - -C "$STAGE/$NAME"
if [ "${1:-}" = "--with-wheels" ]; then
  pip download -q --require-hashes -r requirements.lock -d "$STAGE/$NAME/wheels"
fi
tar -C "$STAGE" --owner=0 --group=0 -czf "dist/$NAME.tar.gz" "$NAME"
(cd dist && sha256sum "$NAME.tar.gz" > "$NAME.tar.gz.sha256")
echo "built dist/$NAME.tar.gz"
cat "dist/$NAME.tar.gz.sha256"
