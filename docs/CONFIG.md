# `config.yaml` reference (2.5.3)

File: `/etc/kiosk-mav/config.yaml` (override with `KIOSK_MAV_CONFIG`). Model and defaults: `backend/app/config.py`.
Almost everything is set in the admin panel; edit the file by hand only where this page says so, then
`sudo kiosk-mav-ctl restart`. A section that is missing gets its defaults, which is how upgrades add new settings.

**Production lock.** These cannot be weakened through the web API (only by root in this file, or in dev mode):
`policy.fail_closed_on_av_error`, `policy.fail_closed_on_stale_db`, `policy.verify_end_to_end_sha256`,
`policy.verify_ffprobe_media`, `policy.require_deep_validation`, `policy.reject_trailing_data`,
`ui.allow_mock_usb` (false), `auth.ldap.verify_tls`, `auth.oidc.verify_tls`.

**Root-only switches are files, not settings**: `/etc/kiosk-mav/allow-remote-support`,
`/etc/kiosk-mav/allow-admin-shell`, `/etc/kiosk-mav/allow-external-nvme` (made by `kiosk-mav-ctl … on`).

## `policy` — Scan policy

| Key | Default | Meaning |
| :--- | :--- | :--- |
| `malware_action` | `strict_abort_rollback` | or `per_file_quarantine` |
| `spoof_action` | `strict_abort_rollback` | disguised file (dangerous content behind another name, 2.12); or `per_file_quarantine`. Damaged files, other formats and harmless wrong names never trigger it |
| `unsupported_action` | `block_preflight` | format not allowed for the role: `block_preflight`, `skip_and_log`, `strict_abort_rollback` |
| `fail_closed_on_av_error` / `fail_closed_on_stale_db` | true / true | locked |
| `min_required_engines` | 1 | healthy engines needed to start (1–10) |
| `min_clean_verdicts_per_file` | 1 | clean verdicts each file needs (1–10) |
| `max_concurrent_workers` | 2 | parallel transfers (1–16) |
| `scratch_max_usage_percent` | 85 | scratch disk watermark |
| `quarantine_retention_days` · `transfer_retention_days` · `audit_retention_days` | 30 · 365 · 730 | retention |
| `verify_ffprobe_media` · `require_deep_validation` · `reject_trailing_data` · `verify_end_to_end_sha256` | true | locked |
| `ffprobe_timeout_seconds` | 120 | |
| `cdr_images` | false | re-encode still images and strip metadata |
| `stale_session_minutes` | 240 | |
| `junk_patterns` | `.DS_Store`, `Thumbs.db`, … | skipped silently |

Allowed formats are **not** here: they live on each role (Roles & formats) since 2.1.

## `auth` — Sign-in methods

| Key | Default | Meaning |
| :--- | :--- | :--- |
| `local_enabled` | true | local accounts |
| `local_admin_breakglass` | true | a local admin may always sign in at the kiosk's own screen (2.3) |
| `session_ttl_minutes` · `idle_timeout_minutes` | 60 · 10 | |
| `max_failed_logins` · `lockout_minutes` | 5 · 15 | |
| `password_min_length` | 12 | |
| `require_totp_for_admins` | false (setup's **Finish** sets true) | |
| `admin_allowed_networks` | loopback | management networks (loopback always kept) |
| `allow_remote_operator_login` | false | let standard users sign in from the network on a kiosk. On a MAV server users may always sign in from the network (2.5.2) |
| `ldap.*` | off | server, TLS, bind, filters, `admin_group_dn`, `group_role_map`, nested groups, `default_role` |
| `oidc.*` | off | issuer, client, scopes, `admin_groups`, claims, `group_role_map`, `default_role` |

Bind password and client secret are stored encrypted in the vault (`*_secret`/`*_ref` name the vault entry).

## `siem` — Event forwarding

`enabled` (false), `protocol` `tls` | `tcp` | `udp` (`tls`), `host`, `port` (6514), `facility` (`local4`), `app_name`,
`tls_ca_file`, `tls_verify` (true), `queue_size` (10000).

## `ui` and `branding`

`ui.site_name`, `ui.default_language` (`fa`), `ui.kiosk_mode` (touch mode at start). `ui.allow_mock_usb`,
`mock_usb_root`, `mock_orgdrive_root` work only with `KIOSK_MAV_DEV_MODE=1`.
`branding.public_name`, `tagline`, `accent` (`#rrggbb`, red refused), `logo`, `logo_dark`, `background` — set them in
**Settings › Branding**; images are sanitised and stored in `/var/lib/kiosk-mav/branding`.

## `remote_support` (2.2)

`max_minutes` (60), `default_minutes` (15), `support_requests_per_hour` (6). Master switch: `kiosk-mav-ctl remote-support on`.

## `system_console` (2.3) — System & network › Safety rules

`network_rollback_seconds` (90, 30–600), `allow_remote_network_changes` (false), `allow_power_actions` (true),
`extra_targets` (reachability check, `host:port` or URL), `shell_idle_minutes` (10), `shell_max_minutes` (60).

## `fleet` — keys for signed antivirus packages

| Key | Default | Meaning |
| :--- | :--- | :--- |
| `trusted_public_keys` | [] | keys that may sign `.kmavpack` and `.kmavengine` files (`kiosk-mav-avpack keygen`); on a kiosk **set only here**, never from the web |
| `avpack_url` | "" | an own web server with packages, for the source *From central management* on a kiosk without the console: `https://…/{engine}.kmavpack` |

2.17 removed the signed policy bundles of 2.0 (`enabled`, `policy_url`, `heartbeat_url`, `poll_interval_minutes`,
`kiosk_id`); the central console does this. An upgrade turns an old `policy_url` into the `avpack_url` it implied.

## `setup` (2.4)

Written by the installer and the setup API: `completed` (default **true**, so upgrades never enter setup),
`first_admin`, `started_at`, `completed_at`, `completed_by`. The setup code itself is in
`/etc/kiosk-mav/setup-code.json` (hashed).

## `deployment` (2.5)

`role` (`kiosk` | `central` | `mav`, default `kiosk`), `role_set_at`. Set by the installer only.

## `central` (2.5, console) — Settings › Console

| Key | Default | Meaning |
| :--- | :--- | :--- |
| `public_address` | "" (main IP) | address devices use; shown in connect codes |
| `agent_port` | 8443 | mutual-TLS device port; change with `kiosk-mav-ctl central-port N` or `install.sh --agent-port N` (1024-65535, not 8440; 2.8.3) |
| `checkin_minutes` · `offline_after_minutes` | 5 · 20 | |
| `stale_db_hours` | 48 | alert threshold for a device's antivirus database |
| `connect_code_hours` | 24 | connect code lifetime (1–168) |
| `device_cert_days` | 365 | device certificate lifetime |
| `history_days` | 30 | check-in history |
| `vuln_check_hours` | 24 | re-check every device against the vulnerability database (1–168; also on every change) — **Device security › Vulnerability database** (2.5.3) |
| `vuln_feed_max_age_days` | 14 | the database counts as old (console alert) after this many days |
| `vuln_alert_min_severity` | high | `medium` · `high` · `critical`: lowest severity of a fixable finding that raises a device alert |
| `vuln_update_mode` | off | 2.8.4: `off` · `notify` (check every `vuln_check_hours`, alert `vuln_feed_update`, download on a click) · `auto` (download and load newer files in the background). Needs internet or a mirror. Replaces `vuln_online_refresh` (`true` is migrated to `auto`, `false` to `off`) |
| `vuln_feed_urls` | OSV Ubuntu, Debian, PyPI `all.zip` | https only, up to 10 |
| `vuln_include_ubuntu_pro` | false | count Ubuntu Pro (ESM) fixes as available |

## `agent` (2.5, kiosk and MAV)

Written only by the agent: `enrolled`, `central_url`, `device_id`, `checkin_minutes` (5). Keys and pinned console keys
are in `/var/lib/kiosk-mav/agent/`. Connect and leave under **Settings › Central console** or with
`kiosk-mav-ctl central-connect` / `central-leave`.

## `mav` (2.5, web MAV) — Settings › File checks

`max_upload_mb` (2048, up to 3072), `history_days` (365).

## `paths`

`data_dir` `/var/lib/kiosk-mav`, `scratch_dir`, `quarantine_dir`, `staging_local_dir` (under it), `mount_root`
`/run/kiosk-mav/mounts`, `yara_rules_dir` `/etc/kiosk-mav/yara`, `database_url` (empty = SQLite in `data_dir`).

## Environment variables (service and development)

| Variable | Use |
| :--- | :--- |
| `KIOSK_MAV_CONFIG` | path of `config.yaml` |
| `KIOSK_MAV_DEV_MODE=1` | development: mock drives allowed, production lock off. Never on an appliance. |
| `KIOSK_MAV_SECRETS_KEY_FILE`, `KIOSK_MAV_MANIFEST_KEY_FILE` | key files when not run under systemd credentials |
| `KIOSK_MAV_LOG_LEVEL`, `KIOSK_MAV_LOG_FORMAT` | logging |
| `KIOSK_MAV_DISABLE_JANITOR`, `…_FLEET`, `…_AV_SCHEDULER`, `…_AGENT`, `…_CENTRAL_MONITOR` | switch off background threads (tests) |
