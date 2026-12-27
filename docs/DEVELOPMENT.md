# Development, tests and releases

## Set up

```bash
python3 -m venv .venv                      # Python 3.11+
.venv/bin/pip install -r requirements-dev.txt
sudo apt-get install -y ffmpeg             # ffprobe, for the deep media validation tests
```

## Run the test suite

```bash
.venv/bin/pytest -q                        # about 310 tests, a few minutes; simulated drives and engines
.venv/bin/ruff check .
.venv/bin/mypy backend
scripts/lint-scripts.sh          # shellcheck, ruff and a compile test for every script, also those without an extension
scripts/audit-deps.sh            # known vulnerabilities in requirements.lock; a reviewed exception goes into this script
```

The same steps run in GitHub Actions (`.github/workflows/ci.yml`). The `env_ctx` fixture in
`tests/test_kiosk_mav.py` builds an isolated configuration, database, mock USB drive and a mock antivirus
(`custom_cli`) with `KIOSK_MAV_DEV_MODE=1`. The FastAPI test client counts as the kiosk's own screen in dev mode;
to test a request from another computer use `TestClient(env_ctx["app"], client=("10.20.30.40", 50000))`.

Tests that guard project rules (run them after every change to the guide or the UI):

| Test | Guards |
| :--- | :--- |
| `tests/test_guide_roles.py` | the public guide names no admin screen, setting, command or section; both guide files fit together |
| `tests/test_v25_roles_mav.py` | role-based menus, setup steps, health; the centred Transfer/Admin switch; the 2.5.1 menu groups |
| `tests/test_security_regressions.py` | the v2 security fixes (C1–C10, I-items) stay fixed |
| `tests/test_v26_engine_packs.py`, `tests/test_v26_clamav_slots.py` | Engine Pack contract and fail-closed shim, digest pinning, RAM budget; ClamAV A/B switch and automatic rollback (fake clamd via `_run_helper` in `test_v233_clamav_updates.py`) |
| `tests/test_installer_scripts.py` | fresh-install regressions found on a real kiosk (install.sh, self-test) |

## Run the app locally (dev mode)

```bash
mkdir -p /tmp/kmdev/data
cat > /tmp/kmdev/config.yaml <<'EOF'
paths:
  data_dir: /tmp/kmdev/data
  scratch_dir: /tmp/kmdev/data/scratch
  quarantine_dir: /tmp/kmdev/data/quarantine
  staging_local_dir: /tmp/kmdev/data/staging
  mount_root: /tmp/kmdev/data/mounts
  yara_rules_dir: /tmp/kmdev/yara
EOF
export KIOSK_MAV_DEV_MODE=1 KIOSK_MAV_CONFIG=/tmp/kmdev/config.yaml KIOSK_MAV_SECRETS=/tmp/kmdev/secrets.json
printf '%s\n' 'Kq7-river-Lamp-93' | .venv/bin/python -m backend.app.manage create-admin reza
.venv/bin/uvicorn backend.app.main:app --port 8440     # http://127.0.0.1:8440/
```

Without systemd and the root helper, health shows "degraded" and drive, network and update actions fail; that is
expected. To try a transfer, set `ui.allow_mock_usb: true` and `ui.mock_usb_root: <folder>` (honoured only in dev
mode) and add a `custom_cli` engine that points at a small script, as `env_ctx` does. To try another role, add
`deployment: {role: central}` or `{role: mav}`. Never set `KIOSK_MAV_DEV_MODE` on an appliance: it lifts the
production lock.

### A server with example data

`python -m tests.ui.devserver kiosk|central|mav PORT STATE_DIR` starts the real application with invented people,
drives, transfers, alerts and devices and a pretend root helper, so every page has something to show. The accounts are
printed at start. The page tests and the guide pictures use it.

### Page tests

```bash
pip install -r requirements-ui.txt && python -m playwright install chromium
pytest -q tests/ui            # KMAV_CHROMIUM=/path/to/chrome uses an installed browser
```

They are skipped where Playwright is not installed; CI runs them in their own job.

## Rules for every change

From the project owner, for every pull request:

1. **The in-app guide is complete in both languages.** Every change that alters what a user or an administrator
   sees or does updates `frontend/guide.js` (user text only) and/or `backend/app/admin_guide.js` (administrators),
   in Persian and English: steps, example, trouble, keywords, `pages`, `where`, plus `WORDS`, `QUICK` and
   `SEARCH_INDEX` in `frontend/app.js`. Search both files for text the change makes wrong. See [GUIDE.md](GUIDE.md).
2. **Check every layer**: backend, UI, settings, migrations (with downgrade), config defaults for upgrades, nginx
   and systemd files, installer/upgrade/uninstall, guide, `docs/`, `CHANGELOG.md`, tests.
3. **Offline first**: no CDN, no external fonts or scripts; new libraries are vendored. The installer must not
   need more from the internet than today (the goal is none at all, see [STATUS.md](STATUS.md)).
4. **Security defaults stay closed**: fail-closed scanning, root-only switches as flag files, nothing from the web
   that weakens the production lock.
5. UI changes follow [DESIGN-LANGUAGE.md](DESIGN-LANGUAGE.md) (blue accent, red only for threats, touch mode, RTL).

## Versions and releases

- The version is in `backend/app/__init__.py` (`__version__`) and `pyproject.toml`; `CHANGELOG.md` gets a section
  and, if anything about upgrading changes, `docs/UPGRADE.md` too.
- `scripts/release-sign.py` makes the signing key and signs; the workflow uses the repository secret
  `RELEASE_SIGNING_KEY` ([system/release-keys/README.md](../system/release-keys/README.md)). Without it a release is
  published unsigned.
- `scripts/offline-bundle.sh` adds the Ubuntu packages, wheels and the browser for one Ubuntu version; the workflow does
  this for 24.04 and 26.04. A package the installer newly needs goes into `system/deploy/offline-packages.txt` (a test
  compares the two).
- `scripts/test-offline.sh FILE 24.04` installs from an offline package in a container without a network; the workflow `offline`
  does it for every change to how they are made, `release` before publishing one;
- `scripts/build-release.sh` builds `dist/kiosk-mav-<version>.tar.gz` and its `.sha256`;
  `--with-wheels` also downloads the hash-locked wheels into `wheels/` for installs without PyPI.
- A merge into `main` whose version has no release yet (or a pushed tag `v<version>`) runs
  `.github/workflows/release.yml`, which builds, signs and **publishes** the GitHub release. So merging a new version is
  releasing it.
  Releases are made only with the project owner's approval.
- Python dependencies: edit `requirements.txt`, then regenerate the lock:
  `uv pip compile requirements.txt --python-version 3.11 --generate-hashes -o requirements.lock`.
