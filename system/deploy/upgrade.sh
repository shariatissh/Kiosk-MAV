#!/usr/bin/env bash
# Kiosk-MAV upgrade / migration with backup and automatic rollback.
#
#   sudo ./upgrade.sh [--yes] [--force] [--skip-usbguard] [--check] [--allow-unsigned]   (from an extracted release)
#   sudo kiosk-mav-ctl rollback [BACKUP_DIR]                             (manual rollback later)
#
# Handles both
#   * v1.x  (code + venv directly in /opt/kiosk-mav, sudoers grant, JWT in localStorage, plaintext secrets)
#   * v2.x  (/opt/kiosk-mav/releases/<ver> + /opt/kiosk-mav/current symlink)
#
# Sequence: pre-flight -> backup (/var/backups/kiosk-mav/<ts>) -> stop -> deploy release + venv ->
# switch "current" -> system integration (helper daemon, units, credentials, secrets encryption, DB
# migration, nginx, USBGuard, kiosk display) -> start -> health/self-test. Any failure after the services
# were stopped rolls everything back to the exact previous state and starts the previous version again.
set -Eeuo pipefail

BASE=/opt/kiosk-mav
SRC="$(cd "$(dirname "$(readlink -f "$0")")/../.." && pwd)"
TS="$(date +%Y%m%d-%H%M%S)"
BACKUP_ROOT=/var/backups/kiosk-mav
LOG_DIR=/var/log/kiosk-mav
YES=0 FORCE=0 SKIP_USBGUARD=0 CHECK_ONLY=0 UNSIGNED=0 VERIFIED=0 KEEP_BACKUPS=5 MODE=upgrade ROLLBACK_DIR=""

while [ $# -gt 0 ]; do
  case "$1" in
    --yes|-y) YES=1 ;;
    --force) FORCE=1 ;;
    --skip-usbguard) SKIP_USBGUARD=1 ;;
    --check) CHECK_ONLY=1 ;;
    --allow-unsigned) UNSIGNED=1 ;;
    --verified) VERIFIED=1 ;;   # kiosk-mav-ctl has just checked this very folder
    --rollback) MODE=rollback; if [ -n "${2:-}" ] && [ "${2:0:1}" != "-" ]; then ROLLBACK_DIR="$2"; shift; fi ;;
    -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

[ "$(id -u)" -eq 0 ] || { echo "run as root: sudo $0" >&2; exit 1; }
mkdir -p "$LOG_DIR" "$BACKUP_ROOT"
chmod 0700 "$BACKUP_ROOT"
LOG="$LOG_DIR/${MODE}-$TS.log"
exec > >(tee -a "$LOG") 2>&1

step() { echo; echo "==> $*"; }
info() { echo "    $*"; }
fail() { echo "[FAIL] $*" >&2; exit 1; }
version_of() { sed -n 's/^__version__ = "\(.*\)"/\1/p' "$1/backend/app/__init__.py" 2>/dev/null; }
ver_le() { [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -1)" = "$1" ]; }

db_path() {
  local url
  url="$(grep -E '^\s*database_url:' /etc/kiosk-mav/config.yaml 2>/dev/null | head -1 | sed -E "s/^\s*database_url:\s*['\"]?//; s/['\"]?\s*$//")"
  case "$url" in sqlite:///*) echo "/${url#sqlite:///}" | sed 's#^//#/#' ;; "") echo /var/lib/kiosk-mav/kiosk_mav.db ;; *) echo "" ;; esac
}

sqlite_backup() {  # consistent online copy (works with WAL)
  python3 - "$1" "$2" <<'PY'
import sqlite3, sys
src = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
dst = sqlite3.connect(sys.argv[2])
src.backup(dst)
dst.close(); src.close()
PY
}

wait_healthy() {  # $1 = expected version (or empty), $2 = seconds
  local i body
  for ((i = 0; i < ${2:-90}; i++)); do
    body="$(curl -fsS --max-time 3 http://127.0.0.1:8440/api/health 2>/dev/null || true)"
    if [ -n "$body" ] && { [ -z "$1" ] || grep -q "\"version\":\"$1\"" <<<"$body"; }; then
      echo "$body"
      return 0
    fi
    sleep 1
  done
  return 1
}

usable_backups() {  # those whose program files are still here
  local m d
  for m in "$BACKUP_ROOT"/2*/meta.env; do
    [ -f "$m" ] || continue
    d="$(sed -n 's/^PREV_DIR=//p' "$m")"
    if [ -x "$d/.venv/bin/python" ]; then printf ' %s' "${m%/meta.env}"; fi
  done
}

# =============================================================================================== rollback
restore_from_backup() {
  local B="$1" restore_db="$2"
  # shellcheck disable=SC1091
  . "$B/meta.env"
  step "Rolling back to Kiosk-MAV $PREV_VERSION ($PREV_LAYOUT layout) from $B"
  systemctl stop kiosk-mav-display.service kiosk-mav.service kiosk-mav-helperd.service 2>/dev/null || true

  local dbp; dbp="$(db_path)"
  if [ "$restore_db" = copy ] && [ -f "$B/kiosk_mav.db" ] && [ -n "$dbp" ]; then
    cp -f "$B/kiosk_mav.db" "$dbp"; rm -f "$dbp-wal" "$dbp-shm"
    # 2.17: the signed end mark of the event log that belongs to this copy
    if [ -f "$B/audit-checkpoint.json" ]; then cp -pf "$B/audit-checkpoint.json" /var/lib/kiosk-mav/audit-checkpoint.json
    else rm -f /var/lib/kiosk-mav/audit-checkpoint.json; fi
    info "database restored from the pre-upgrade copy"
  elif [ "$restore_db" = downgrade ] && [ -n "$dbp" ] && [ -x "$BASE/current/.venv/bin/python" ]; then
    local pre="$B/kiosk_mav.before-rollback-$TS.db"
    sqlite_backup "$dbp" "$pre" && info "current database saved to $pre"
    local target="${PREV_DB_REVISION:-v1}"; [ "$target" = none ] && target=v1
    (cd "$BASE/current" && KIOSK_MAV_SECRETS_KEY_FILE=/etc/kiosk-mav/credentials/secrets_key \
      .venv/bin/python -m backend.app.manage downgrade "$target") && info "schema downgraded to $target (data kept)"
  fi

  if [ "$PREV_LAYOUT" = v1 ]; then
    if [ -d "$PREV_DIR" ]; then
      rm -rf "$BASE"
      mv "$PREV_DIR" "$BASE"
      info "restored v1 application tree to $BASE"
    fi
    systemctl disable kiosk-mav-helperd.service >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/kiosk-mav-helperd.service /usr/local/sbin/kiosk-mav-helperd
    for d in /etc/chromium/policies/managed /etc/chromium-browser/policies/managed /etc/opt/chrome/policies/managed \
             /etc/opt/chrome_for_testing/policies/managed; do rm -f "$d/kiosk-mav.json"; done
    rm -f /etc/pam.d/kiosk-mav-display /etc/X11/xorg.conf.d/90-kiosk-mav.conf
  else
    # 2.17: the folder is not always named after the version (upgrade --force over the same version)
    local prev_rel="${PREV_DIR##*/}"
    [ -d "$BASE/releases/$prev_rel" ] || prev_rel="$PREV_VERSION"
    ln -sfn "releases/$prev_rel" "$BASE/current.rb" && mv -T "$BASE/current.rb" "$BASE/current"
    info "current -> releases/$prev_rel"
  fi

  # 2.6: a version before 2.6 reads the ClamAV databases from /var/lib/clamav itself, not from the A/B slots;
  # the active database goes back there (this must run before the old helpers are restored)
  if [ -x /usr/local/bin/kiosk-mav-av-update ] && [ -L /var/lib/clamav/current ] \
     && [ "$(printf '%s\n' "$PREV_VERSION" 2.6.0 | sort -V | head -1)" != 2.6.0 ]; then
    /usr/local/bin/kiosk-mav-av-update clamav --undo-slots || info "ClamAV database slots could not be undone; run: sudo kiosk-mav-av-update clamav --undo-slots"
  fi

  # configuration, units, sudoers, nginx, usbguard, X wrapper exactly as before
  # files the new version created that did not exist before are removed, everything else is restored
  local listing p
  listing="$(tar -tzf "$B/system-files.tgz")"
  for p in usr/local/bin/kiosk-mav-mount usr/local/bin/kiosk-mav-ctl usr/local/bin/kiosk-mav-av-update \
           usr/local/bin/kiosk-mav-verify usr/local/bin/kiosk-mav-release usr/local/bin/kiosk-mav-policy usr/local/bin/kiosk-mav-avpack usr/local/bin/kiosk-mav-remote usr/local/sbin/kiosk-mav-kiosk usr/local/sbin/kiosk-mav-usbguard-policy usr/local/sbin/kiosk-mav-helperd usr/local/sbin/kiosk-mav-netctl usr/local/sbin/kiosk-mav-backup usr/local/sbin/kiosk-mav-host \
           usr/local/libexec/kiosk-mav etc/tmpfiles.d/kiosk-mav.conf etc/sysctl.d/80-kiosk-mav-hardening.conf etc/sysctl.d/99-zz-kiosk-mav-hardening.conf \
           etc/systemd/system/kiosk-mav-helperd.service etc/systemd/system/kiosk-mav-net-guard.service etc/nginx/sites-available/kiosk-mav etc/nginx/sites-enabled/kiosk-mav; do
    if ! grep -qxE "$p/?" <<<"$listing"; then rm -rf "/${p:?}"; fi
  done
  tar -xpzf "$B/system-files.tgz" -C / && info "configuration and unit files restored"
  [ -e /etc/systemd/system/kiosk-mav-net-guard.service ] || rm -f /etc/systemd/system/multi-user.target.wants/kiosk-mav-net-guard.service
  if [ "${PREV_CAD_MASKED:-no}" = no ]; then systemctl unmask ctrl-alt-del.target >/dev/null 2>&1 || true; fi
  if [ "${PREV_SYSRQ_CONF:-no}" = no ]; then rm -f /etc/sysctl.d/90-kiosk-mav.conf; sysctl -q --system >/dev/null 2>&1 || true; fi
  [ -n "$dbp" ] && chown kiosk-mav:kiosk-mav "$dbp" 2>/dev/null || true

  systemctl daemon-reload
  if command -v nginx >/dev/null 2>&1 && nginx -t >/dev/null 2>&1; then systemctl reload nginx 2>/dev/null || true; fi
  [ -f /etc/usbguard/rules.conf ] && systemctl restart usbguard 2>/dev/null || true
  [ "${PREV_HELPERD_ACTIVE:-no}" = yes ] && systemctl start kiosk-mav-helperd.service 2>/dev/null || true
  systemctl start kiosk-mav.service
  [ "${PREV_DISPLAY_ACTIVE:-no}" = yes ] && systemctl start kiosk-mav-display.service 2>/dev/null || true
  if wait_healthy "" 60 >/dev/null; then
    echo "[OK] Kiosk-MAV $PREV_VERSION is running again."
  else
    echo "[WARN] previous version restored but /api/health did not answer; check: journalctl -u kiosk-mav" >&2
  fi
}

if [ "$MODE" = rollback ]; then
  B="${ROLLBACK_DIR:-$(cat "$BACKUP_ROOT/LATEST" 2>/dev/null || true)}"
  [ -n "$B" ] && [ -f "$B/meta.env" ] || fail "no backup found (pass the backup directory explicitly)"
  # shellcheck disable=SC1091
  rel="$(. "$B/meta.env" && [ "$PREV_LAYOUT" = v2 ] && echo "$PREV_DIR")" || rel=""
  # 2.17: checked before anything is stopped: without its program files the previous version cannot start
  if [ -n "$rel" ] && [ ! -x "$rel/.venv/bin/python" ]; then
    old="$BASE/releases/$(. "$B/meta.env" && echo "$PREV_VERSION")"
    [ -x "$old/.venv/bin/python" ] || fail "the program files of the version this backup belongs to ($rel) are no longer on this computer. Nothing was changed. Backups that can be used:$(usable_backups)"
  fi
  if [ "$YES" = 0 ]; then
    [ -t 0 ] || fail "this needs an answer, and there is no terminal to ask on: add --yes"
    read -r -p "Roll back using $B? Data written since the upgrade is kept (schema is downgraded). [y/N] " a
    [[ "$a" =~ ^[Yy]$ ]] || { echo "Nothing was changed."; exit 1; }
  fi
  restore_from_backup "$B" downgrade
  exit 0
fi

# =============================================================================================== pre-flight
NEW_VERSION="$(version_of "$SRC")"
[ -n "$NEW_VERSION" ] || fail "cannot read the release version from $SRC"
if [ -L "$BASE/current" ]; then
  PREV_LAYOUT=v2; CUR_DIR="$(readlink -f "$BASE/current")"
elif [ -d "$BASE/backend" ]; then
  PREV_LAYOUT=v1; CUR_DIR="$BASE"
else
  fail "no Kiosk-MAV installation found in $BASE – use install.sh for a fresh installation"
fi
PREV_VERSION="$(version_of "$CUR_DIR")"; PREV_VERSION="${PREV_VERSION:-1.0.0}"

step "Pre-flight: Kiosk-MAV $PREV_VERSION ($PREV_LAYOUT) -> $NEW_VERSION"
# 2.17: the files are complete and unchanged, and signed when this device knows a release key. The checker of the
# installed version is used when it has one; kiosk-mav-ctl upgrade does the same before it starts this script.
if [ "$VERIFIED" = 0 ]; then
  checker=/usr/local/bin/kiosk-mav-release; [ -x "$checker" ] || checker="$SRC/system/bin/kiosk-mav-release"
  vpy="$CUR_DIR/.venv/bin/python"; [ -x "$vpy" ] || vpy=python3
  vargs=(verify "$SRC"); [ "$UNSIGNED" = 1 ] && vargs+=(--allow-unsigned)
  "$vpy" "$checker" "${vargs[@]}" >/dev/null || fail "the release was not accepted (see above). Nothing was changed."
fi
# 2.6: Ubuntu 24.04 / 26.04 are the supported systems. 2.6.0 itself still runs on 22.04, so an upgrade there
# goes ahead with a warning; the separated engine containers (2.6.1) will need 24.04 or newer.
if [ -f /etc/os-release ]; then
  OS_ID="$(. /etc/os-release && echo "${ID:-}")"; OS_VER="$(. /etc/os-release && echo "${VERSION_ID:-0}")"
  if [ "$OS_ID" = ubuntu ] && [ "$(printf '%s\n' "$OS_VER" 24.04 | sort -V | head -1)" != 24.04 ]; then
    info "WARNING: Ubuntu $OS_VER is no longer supported. This version works, but the next ones (separated antivirus engines in containers) need Ubuntu 24.04 or 26.04. Plan the move to 24.04."
  fi
fi
if ver_le "$NEW_VERSION" "$PREV_VERSION" && [ "$FORCE" = 0 ]; then
  fail "installed version $PREV_VERSION is not older than $NEW_VERSION (use --force to reinstall)"
fi
PYBIN=""
for c in python3.13 python3.12 python3.11 python3; do
  if command -v "$c" >/dev/null && "$c" -c 'import sys, venv; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then PYBIN="$(command -v "$c")"; break; fi
done
if [ -z "$PYBIN" ] && [ "$CHECK_ONLY" = 0 ] && command -v apt-get >/dev/null; then
  info "Python >= 3.11 not found – installing python3.11 (Ubuntu 22.04: universe)"
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold python3.11 python3.11-venv </dev/null >/dev/null 2>&1 && PYBIN="$(command -v python3.11 || true)"
fi
[ -n "$PYBIN" ] || fail "Python >= 3.11 with venv is required (Ubuntu 22.04: apt install python3.11 python3.11-venv)"
info "python: $PYBIN ($("$PYBIN" -V))"
command -v curl >/dev/null || fail "curl is required"
avail_opt=$(df -Pm "$(dirname "$BASE")" | awk 'NR==2{print $4}')
[ "$avail_opt" -ge 1500 ] || fail "need at least 1.5 GB free under $(dirname "$BASE") (have ${avail_opt} MB)"
DBP="$(db_path)"
[ -n "$DBP" ] || fail "only SQLite deployments can be migrated automatically (database_url in config.yaml)"
[ -f "$DBP" ] || fail "database $DBP not found"
db_mb=$(( $(stat -c %s "$DBP") / 1048576 + 50 ))
avail_bak=$(df -Pm "$BACKUP_ROOT" | awk 'NR==2{print $4}')
[ "$avail_bak" -ge $((db_mb * 2)) ] || fail "need ${db_mb} MB x2 free in $BACKUP_ROOT for the database backup"
ACTIVE=$(python3 - "$DBP" <<'PY'
import sqlite3, sys
try:
    c = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
    print(c.execute("select count(*) from transfer_sessions where status in ('pending','queued','running')").fetchone()[0])
except Exception:
    print(0)
PY
)
if [ "$ACTIVE" != 0 ] && [ "$FORCE" = 0 ]; then
  fail "$ACTIVE transfer(s) are active – wait for them to finish (or --force; they will be marked interrupted)"
fi
OFFLINE=0; [ -d "$SRC/wheels" ] && [ -n "$(ls -A "$SRC/wheels" 2>/dev/null)" ] && OFFLINE=1
info "database: $DBP (${db_mb} MB), active transfers: $ACTIVE, offline wheels: $([ $OFFLINE = 1 ] && echo yes || echo no)"
[ -e /etc/sudoers.d/kiosk-mav ] && info "v1 sudoers grant present – will be removed (replaced by kiosk-mav-helperd)"
[ "$CHECK_ONLY" = 1 ] && { echo "[OK] pre-flight passed (--check: nothing changed)"; exit 0; }
if [ "$YES" = 0 ]; then
  [ -t 0 ] || fail "this needs an answer, and there is no terminal to ask on: add --yes"
  read -r -p "Proceed with the upgrade? Services stop for 1-3 minutes. [y/N] " a
  [[ "$a" =~ ^[Yy]$ ]] || { echo "Nothing was changed. To upgrade, answer y (or start it with --yes)."; exit 1; }
fi
# shellcheck source=system/deploy/offline-repo.sh
. "$SRC/system/deploy/offline-repo.sh"
kmav_offline "$SRC" || fail "the offline release could not be used. Nothing was changed."

# =============================================================================================== backup
B="$BACKUP_ROOT/$TS"
step "Backup -> $B"
install -d -m 0700 "$B"
sqlite_backup "$DBP" "$B/kiosk_mav.db" && info "database copied (sqlite online backup)"
paths=()
for p in /etc/kiosk-mav /etc/tmpfiles.d/kiosk-mav.conf /etc/sysctl.d/80-kiosk-mav-hardening.conf /etc/sysctl.d/99-zz-kiosk-mav-hardening.conf \
         /usr/local/bin/kiosk-mav-verify /usr/local/bin/kiosk-mav-release /usr/local/bin/kiosk-mav-policy /usr/local/bin/kiosk-mav-avpack /usr/local/bin/kiosk-mav-remote /usr/local/sbin/kiosk-mav-kiosk /usr/local/sbin/kiosk-mav-usbguard-policy /usr/local/sbin/kiosk-mav-helperd /usr/local/sbin/kiosk-mav-netctl /usr/local/sbin/kiosk-mav-backup /usr/local/sbin/kiosk-mav-host \
         /usr/local/libexec/kiosk-mav /etc/systemd/system/kiosk-mav.service /etc/systemd/system/kiosk-mav-display.service \
         /etc/systemd/system/kiosk-mav-helperd.service /etc/systemd/system/kiosk-mav-net-guard.service /etc/sudoers.d/kiosk-mav /etc/nginx/sites-available/kiosk-mav \
         /etc/nginx/sites-available/kiosk-mav.conf /etc/nginx/sites-enabled/kiosk-mav /etc/nginx/sites-enabled/kiosk-mav.conf \
         /etc/nginx/sites-enabled/default /etc/usbguard /etc/X11/Xwrapper.config /etc/udev/rules.d/99-kiosk-mav-usb.rules \
         /usr/local/bin/kiosk-mav-mount /usr/local/bin/kiosk-mav-ctl /usr/local/bin/kiosk-mav-av-update \
         /usr/local/bin/kiosk-mav-display-session /home/kiosk-display/.xinitrc /home/kiosk-display/.config/openbox; do
  [ -e "$p" ] || [ -L "$p" ] && paths+=("${p#/}")
done
tar -cpzf "$B/system-files.tgz" -C / "${paths[@]}"
info "configuration, units, sudoers, nginx, usbguard, display files archived (${#paths[@]} paths)"
PREV_DB_REVISION=none
if [ "$PREV_LAYOUT" = v2 ]; then
  PREV_DB_REVISION="$(cd "$CUR_DIR" && .venv/bin/python -m backend.app.manage db-revision 2>/dev/null || echo none)"
fi
cat > "$B/meta.env" <<EOF
PREV_LAYOUT=$PREV_LAYOUT
PREV_VERSION=$PREV_VERSION
PREV_DIR=$([ "$PREV_LAYOUT" = v1 ] && echo "$BASE.v1-$TS" || echo "$CUR_DIR")
PREV_DB_REVISION=$PREV_DB_REVISION
NEW_VERSION=$NEW_VERSION
PREV_DISPLAY_ACTIVE=$(systemctl is-active --quiet kiosk-mav-display.service && echo yes || echo no)
PREV_HELPERD_ACTIVE=$(systemctl is-active --quiet kiosk-mav-helperd.service && echo yes || echo no)
PREV_CAD_MASKED=$([ "$(systemctl is-enabled ctrl-alt-del.target 2>/dev/null)" = masked ] && echo yes || echo no)
PREV_SYSRQ_CONF=$([ -e /etc/sysctl.d/90-kiosk-mav.conf ] && echo yes || echo no)
EOF
echo "$B" > "$BACKUP_ROOT/LATEST"

# =============================================================================================== upgrade
STOPPED=0
on_error() {
  local rc=$?
  trap - ERR
  echo "[FAIL] upgrade failed at line $1 (exit $rc) – see $LOG" >&2
  if [ "$STOPPED" = 1 ]; then
    restore_from_backup "$B" copy || echo "[FAIL] automatic rollback incomplete – restore manually from $B" >&2
  fi
  exit 1
}
trap 'on_error $LINENO' ERR

step "Stopping services"
systemctl stop kiosk-mav-display.service 2>/dev/null || true
systemctl stop kiosk-mav.service
STOPPED=1
# 2.17: once more now that nothing writes: a failed upgrade then loses no event and no transfer of the last moments
if sqlite_backup "$DBP" "$B/kiosk_mav.db.new"; then mv -f "$B/kiosk_mav.db.new" "$B/kiosk_mav.db"; fi
if [ -f /var/lib/kiosk-mav/audit-checkpoint.json ]; then cp -p /var/lib/kiosk-mav/audit-checkpoint.json "$B/"; fi

REL="$BASE/releases/$NEW_VERSION"
if [ "$PREV_LAYOUT" = v2 ] && [ -e "$REL" ] && [ "$(readlink -f "$REL")" = "$(readlink -f "$CUR_DIR")" ]; then
  # 2.17: --force over the running version. The running release is what a failed upgrade goes back to, so it is never
  # touched: the new copy gets a folder of its own.
  REL="$BASE/releases/$NEW_VERSION-r$TS"
fi
step "Deploying release $NEW_VERSION -> $REL"
if [ "$PREV_LAYOUT" = v1 ]; then
  mv "$BASE" "$BASE.v1-$TS"
  info "v1 tree kept at $BASE.v1-$TS (removed by 'kiosk-mav-ctl cleanup' once you are satisfied)"
fi
install -d -m 0755 "$BASE/releases"
rm -rf "$REL"
install -d -m 0755 "$REL"
(cd "$SRC" && tar --exclude='./.git' --exclude='./.venv' --exclude='__pycache__' --exclude='./.pytest_cache' \
  --exclude='./tests' --exclude='./data' --exclude='./offline' -cf - .) | (cd "$REL" && tar -xf -)
"$PYBIN" -m venv "$REL/.venv"
[ "$OFFLINE" = 1 ] || "$REL/.venv/bin/pip" install -q --upgrade pip 2>/dev/null || true
req="$REL/requirements.txt"; hashes=()
[ -f "$REL/requirements.lock" ] && req="$REL/requirements.lock" && hashes=(--require-hashes)
if [ "$OFFLINE" = 1 ]; then
  "$REL/.venv/bin/pip" install -q --no-index --find-links "$REL/wheels" "${hashes[@]}" -r "$req"
else
  info "installing Python dependencies from PyPI (hash-verified; a few minutes on slow links)..."
  "$REL/.venv/bin/pip" install --progress-bar off "${hashes[@]}" -r "$req" | grep -E '^(Collecting|Successfully installed)' | sed 's/^/      /' || true
  # a failed install must hit the ERR trap (automatic rollback), not a plain exit
  "$REL/.venv/bin/python" -c 'import fastapi, sqlalchemy, cryptography, alembic, pyotp'
fi
chown -R root:root "$REL"
chmod -R go-w "$REL"
ln -sfn "releases/${REL##*/}" "$BASE/current.new"
mv -T "$BASE/current.new" "$BASE/current"
info "current -> releases/${REL##*/}"

step "System integration (helper daemon, units, credentials, secrets, database, nginx, USBGuard, display)"
args=("$REL")
[ "$SKIP_USBGUARD" = 1 ] && args+=(--skip-usbguard)
bash "$REL/system/deploy/install-system.sh" "${args[@]}"
# 2.17: the signed policy bundles and heartbeats of 2.0 are gone; say so where they were in use
if "$REL/.venv/bin/python" - "$B/system-files.tgz" <<'PY'
import sys, tarfile
import yaml
with tarfile.open(sys.argv[1]) as t:
    old = (yaml.safe_load(t.extractfile("etc/kiosk-mav/config.yaml")) or {}).get("fleet") or {}
sys.exit(0 if old.get("enabled") else 1)
PY
then
  echo "[WARN] This device took signed policy bundles from a web server (fleet.enabled in config.yaml). Version 2.17 no longer does: its settings stay as they are now. Connect it to the central console instead (docs/CENTRAL.md)."
fi

step "Starting Kiosk-MAV $NEW_VERSION"
systemctl restart kiosk-mav-helperd.service
systemctl start kiosk-mav.service
if ! health="$(wait_healthy "$NEW_VERSION" 90)"; then
  journalctl -u kiosk-mav.service -n 40 --no-pager || true
  false
fi
info "health: $health"
[ -S /run/kiosk-mav-helper/helper.sock ] || { echo "helper socket missing"; false; }
if [ -e /etc/systemd/system/kiosk-mav-display.service ] && grep -q '^PREV_DISPLAY_ACTIVE=yes' "$B/meta.env"; then
  systemctl restart kiosk-mav-display.service || true
fi
trap - ERR

step "Post-upgrade checks"
if [ -e /etc/nginx/sites-available/kiosk-mav ] || [ -e /etc/nginx/conf.d/kiosk-mav.conf ]; then
  curl -fsSk --max-time 5 https://127.0.0.1/api/health >/dev/null 2>&1 && info "the web page answers over HTTPS" \
    || info "WARNING: Kiosk-MAV runs, but its web page does not answer over HTTPS. Check: sudo nginx -t; systemctl status nginx"
fi
(cd "$REL" && KIOSK_MAV_SECRETS_KEY_FILE=/etc/kiosk-mav/credentials/secrets_key \
  .venv/bin/python -m backend.app.manage audit-verify >/dev/null 2>&1) && info "audit chain verified" || info "audit chain check reported a problem – run: kiosk-mav-ctl audit-verify"
if [ -e /etc/systemd/system/kiosk-mav-display.service ]; then
  bash "$REL/system/kiosk/kiosk-mav-kiosk" selftest || info "kiosk display self-test reported problems (see above)"
fi
# keep the three newest releases
mapfile -t old < <(ls -1dt "$BASE"/releases/*/ 2>/dev/null | tail -n +4)
for d in "${old[@]}"; do
  case "$(readlink -f "$d")" in
    "$(readlink -f "$BASE/current")" | "$(readlink -f "$CUR_DIR")") ;;  # running, or what "rollback" goes back to
    *) rm -rf "$d" ;;
  esac
done
# 2.17: the newest backups are kept, older ones go (each holds a whole copy of the database). The one "rollback" uses
# now is the newest, so it always stays.
mapfile -t old < <(ls -1d "$BACKUP_ROOT"/2[0-9][0-9][0-9][0-9][0-9][0-9][0-9]-[0-9]* 2>/dev/null | sort -r | tail -n +$((KEEP_BACKUPS + 1)))
for d in "${old[@]}"; do
  if [ -f "$d/meta.env" ] || [ -f "$d/system-files.tgz" ]; then rm -rf "$d"; info "old upgrade backup removed: $d"; fi
done

cat <<EOF

[OK] Kiosk-MAV upgraded: $PREV_VERSION -> $NEW_VERSION
     backup:    $B
     log:       $LOG
     rollback:  sudo kiosk-mav-ctl rollback
     signing key for the archive side (kiosk-mav-verify):  sudo kiosk-mav-ctl signing-key
EOF
if [ "$PREV_LAYOUT" = v1 ]; then
  echo
  echo "  Changes for people: sign-in now uses a session cookie (everyone signs in again once), passwords need"
  echo "  12+ characters on the next change, and administrators can switch two-step sign-in on in the user menu."
fi
