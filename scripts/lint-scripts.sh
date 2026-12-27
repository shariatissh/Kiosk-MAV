#!/usr/bin/env bash
# Checks every script under version control, also the ones without an extension: shellcheck for shell scripts,
# ruff and a compile test for Python ones. A new script is covered without adding it to a list.
set -euo pipefail
cd "$(dirname "$0")/.."
sh=() py=()
while IFS= read -r -d '' f; do
  [ -f "$f" ] && [ ! -L "$f" ] || continue
  case "$(head -c 60 "$f" | head -1 | tr -d '\0')" in
    '#!'*bash*|'#!/bin/sh'*) sh+=("$f") ;;
    '#!'*python*) case "$f" in *.py) ;; *) py+=("$f") ;; esac ;;
  esac
done < <(git ls-files -z)
echo "shell scripts: ${#sh[@]}, Python scripts without .py: ${#py[@]}"
shellcheck -S warning "${sh[@]}"
# these run as root: they set modes, start programs and read loopback addresses and local XML on purpose
ruff check --extend-ignore S103,S310,S314,S606,RUF100 "${py[@]}"
python3 - "${py[@]}" <<'PY'
import sys
for path in sys.argv[1:]:
    with open(path, encoding="utf-8") as f:
        compile(f.read(), path, "exec")
PY
