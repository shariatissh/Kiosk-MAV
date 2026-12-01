# Security notes

## USB2Shell (CVE-2026-98232)
The SCSI CDL probe bug (Linux ≥ 6.5) is reachable at plug time, before Kiosk-MAV runs. Mitigations:
1. Install the vendor kernel that fixes it and reboot. `kiosk-mav-ctl host-check` shows the state
   (`patched` / `vulnerable_or_unknown` – the check searches the distribution kernel changelog).
2. Until then: `sudo kiosk-mav-usbguard-policy --approved-media FILE` (only enrolled sticks get a driver)
   and optionally `--boot-deny` (`usbcore.authorized_default=0`).

## Host checklist
- BIOS/UEFI: admin password, boot only from internal disk, Secure Boot on, disable unused ports.
- GRUB: password-protect editing, `kernel.sysrq=0` (installed by `80-kiosk-mav-hardening.conf`).
- Kiosk display: `kiosk-mav-kiosk enable` (no VT switch, no Ctrl+Alt+Del, locked Chromium policies).

## Keys
- Manifest signing key: systemd credential `manifest_signing_key`; public key via `kiosk-mav-ctl signing-key`.
- Fleet policy key: generated offline with `kiosk-mav-policy keygen`; kiosks only hold the public key
  (`fleet.trusted_public_keys`). Bundles must carry a strictly increasing `serial`, cannot touch identity
  wiring (`auth.ldap/oidc/local_enabled`) and cannot weaken production-locked settings.

## Reporting
Report vulnerabilities privately to the repository owner, not in public issues.
