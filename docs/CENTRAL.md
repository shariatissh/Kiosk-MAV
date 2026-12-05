# Central management console and install roles (2.5)

One package, three roles. The installer asks a single question (or takes `--role`):

| Role | What it is | Has | Does not have |
| :--- | :--- | :--- | :--- |
| `kiosk` (default) | the transfer kiosk | everything before 2.5 | — |
| `central` | central management console | devices, connect codes, groups with settings profiles and optional lockdown, alerts (SIEM), antivirus packages for devices, emergency codes | transfers, antivirus engines, roles, destinations, USBGuard |
| `mav` | web multi-antivirus check | users upload a file in the browser, every enabled engine checks it, per-engine verdicts, admin report | transfers, roles' formats, destinations |

`deployment.role` is set by the installer only (`--role`, the interactive question, or kiosk for a non-interactive
install). It is never changed from the web; `sudo kiosk-mav-ctl role` prints it. Upgrades keep it (installations
from before 2.5 have no `deployment` section, which means `kiosk`). Setup steps, health checks, the admin menu,
the guide and the search all follow the role.

## Setting up a console (step by step)

1. Install a fresh machine (a VM is fine): `sudo ./install.sh --role central`. The installer makes the console
   certificate authority (`central-init`) and opens TCP 8443 in nginx. Allow 8443 from the kiosks and 443 from
   administrators in the network firewall.
2. Open `https://<console>/`, type the setup code and go through the console's setup: first administrator,
   two-step sign-in (QR), management network, name, **Console address** (the name or fixed IP devices reach the
   console at; empty = the main IP), final check. There are no antivirus, policy, roles or destinations steps.
3. **Devices › Add device** makes a one-time connect code. On each kiosk or MAV server paste it under
   **Settings › Central console** (or `sudo kiosk-mav-ctl central-connect 'kmav://…'`).
4. **Groups & profiles**: make a group, choose its managed settings, lockdown level and exception users, then put
   devices in it. A device without a group is only monitored.
5. Optional: **Antivirus updates** to hand out ClamAV `.cvd` files or signed packages to the groups that take them.

Console menu (2.5.1): *(daily)* Overview, Alerts · **Devices**: Devices, Groups & profiles, Antivirus updates ·
**Administration**: Administrators, Sign-in methods, System events, System & network, Settings (tab **Console** holds
the `central.*` settings). Ordinary users who sign in to a console see only "This console is for administrators only".

## Model: vCenter and ESXi

* Devices (kiosks and MAV servers) **pull**: every `central.checkin_minutes` (default 5, with jitter) the device's
  agent calls the console, sends facts (version, health, engines and database age, 24 h counts, compliance,
  last drift, emergency override), fetches its **signed desired state** if the serial changed, applies it, and
  reports the result. The console never connects to a device.
* **Groups** carry a settings profile (an allow-list in `backend/app/central/profile.py`), a lockdown level,
  exception users, auto-remediation and "antivirus updates from this console". A device without a group is only
  monitored.
* **Lockdown is optional** (per group):
  * `off` (default): the local panel works fully. A local change to a managed setting is reported as
    *not compliant*; the console can re-apply, or the group puts it back automatically (`auto_remediate`).
  * `normal`: managed settings are locked on the device (`CENTRALLY_MANAGED`), the device's admin panel opens only on
    its own screen (like the DCUI) or for exception users; drift in the files is corrected at each check-in.
  * `strict`: the device's admin panel is closed (`LOCKDOWN_STRICT`) except for exception users or after an
    emergency code.
* A device removed from the console, disconnected with an emergency code, or by root
  (`kiosk-mav-ctl central-leave`) is at once fully local; its settings keep their current values.

## Enrolment and trust

1. The console's installer runs `kiosk-mav-ctl central-init`: an internal CA (EC P-256; key encrypted with the vault
   key), the agent-port server certificate for the fixed name `central.kiosk-mav.internal`, a random secret shared
   with nginx, and `nginx-agent.conf`. The agent port is `8443` (`system/nginx/kiosk-mav-agent.conf`).
2. **Devices › Add device** makes a one-time connect code `kmav://HOST:8443/CODE#<CA SHA-256>` (hashed in the
   database, default 24 h, 20 failed tries per IP per hour).
3. The device fetches the CA from `/api/agent/v1/ca`, refuses it unless its SHA-256 equals the code's fingerprint,
   makes its own key and CSR, and enrols. It receives a client certificate (CN = device id, clientAuth, 365 days,
   renewed automatically), the console's Ed25519 state key (pinned) and a per-device emergency secret (stored
   encrypted with the device's vault key).
4. Every later call goes through nginx on 8443 with mutual TLS; nginx adds the secret and the verified certificate;
   the backend re-verifies the certificate against the CA and matches its fingerprint to the device (or its previous
   certificate during renewal). The SNI/host name check uses the fixed name, so a new console IP needs no new
   certificate. Port 443 answers 404 for `/api/agent/`.

## Desired state

`kiosk-mav-state/1`, signed with the console key (purpose `kiosk-mav-state-v1`), with a strictly increasing serial.
The device checks the signature, device id and serial, cleans every setting against the same allow-list and the
production lock, and applies all or nothing; a refused state raises the console alert `profile_rejected`.
Never manageable: LDAP/OIDC wiring, local accounts and the break-glass login, remote network changes, engine
connection details, roles, destinations. `auth.admin_allowed_networks` always keeps loopback.

## Emergency codes

On the device: **Emergency code › Get a request code** (8 characters, 30 minutes, 5 tries). In the console:
**Devices › device › More › Emergency code for this device** with action *open the panel* (1–24 h) or
*disconnect*, and a reason. The answer `U02-XXXX-XXXX-XXXX` / `D01-…` is an HMAC of the device id, request code,
action and hours with the device's secret, so it works with no network. Issuing and using are CRITICAL audit events.

## Alerts

One open alert per device and kind. Critical: `offline`, `not_ready`, `profile_rejected`. Warning: `stale_db`,
`engine_problem`, `not_compliant`, `emergency_open`, `cert_expiring`, `kernel_usb`, `support_waiting`.
Info events (closed with "Seen"): `threats_blocked`, `drift_corrected`, `device_left`. Every alert is an audit
record, so it reaches the SIEM when forwarding is on.

## Antivirus packages from the console

Upload official ClamAV `.cvd` files (Talos signature checked, older versions refused) or a `.kmavpack` signed with
an organisation key the console trusts. The console re-signs the package with its own key; devices in groups with
"antivirus updates from this console" switch their engines to the `central` update source and fetch the package
over mTLS, trusting the console key they pinned at enrolment.

## Web MAV (role `mav`)

`POST /api/mav/scan` (multipart, up to `mav.max_upload_mb`, at most 3 running per user). The kiosk's fail-closed gate
runs first; every enabled engine scans in parallel; `evaluate_scan_results` decides clean / infected / error /
insufficient. The file is deleted right after the scan; name, size, SHA-256 and verdicts are kept for
`mav.history_days`. Admin: **Checked files**, **Settings › File checks**. Standard users sign in from their own
computers on any network (2.5.2; on a kiosk they may only sign in at its screen); administrators only from the
management networks. A MAV server can be connected to a console like a kiosk.

## CLI

```
sudo kiosk-mav-ctl role                      # kiosk | central | mav
sudo kiosk-mav-ctl central-init [--force]    # console: CA + agent-port certificate (--force: all devices re-enrol)
sudo kiosk-mav-ctl central-connect 'kmav://…'  # device: connect
sudo kiosk-mav-ctl central-status            # device: connection, group, lockdown, compliance (JSON)
sudo kiosk-mav-ctl central-leave             # device: back to fully local, whatever the lockdown (CRITICAL event)
```

## Firewall

Kiosks / MAV servers → console: `TCP 8443`. Administrators → console: `TCP 443`. Nothing from the console to devices.
