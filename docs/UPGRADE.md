# Upgrading v1.x → v2.0.0

```bash
tar -xzf kiosk-mav-2.0.0.tar.gz && cd kiosk-mav-2.0.0
sha256sum -c ../kiosk-mav-2.0.0.tar.gz.sha256   # verify the download first
sudo ./upgrade.sh --check     # pre-flight only: version, Python 3.11+, disk, active transfers
sudo ./upgrade.sh             # backup -> stop -> deploy -> migrate -> start -> health gate
```

What happens:
1. **Pre-flight**: refuses while transfers are running (use `--force` only if you accept aborting them).
2. **Backup** to `/var/backups/kiosk-mav/<timestamp>`: online SQLite backup, `/etc/kiosk-mav`, units, helpers.
3. **Deploy** into `/opt/kiosk-mav/releases/2.0.0`; the old v1 tree is kept as `/opt/kiosk-mav.v1-<ts>`.
4. **System integration**: service user, credentials, secrets encryption, DB migration, nginx, USBGuard, sudoers removal.
5. **Health gate**: the new version must report ready; otherwise everything is restored automatically.

Rollback (any time later): `sudo kiosk-mav-ctl rollback` (or `sudo ./upgrade.sh --rollback [backup-dir]`) –
downgrades the DB to the v1 schema, restores files and units, removes what only v2 created.

After the upgrade:
- `sudo kiosk-mav-ctl host-check` – kernel CVE / USB authorization status.
- `sudo kiosk-mav-ctl signing-key` – pin the manifest key on the archive side for `kiosk-mav-verify`.
- `sudo kiosk-mav-ctl enable-monitor` – full-screen kiosk on the local monitor.
