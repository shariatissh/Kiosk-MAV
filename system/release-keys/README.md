# Release signing keys

Every `*.pub` file here holds the public half of a key that signs Kiosk-MAV releases (one line: base64 of the raw
Ed25519 public key, then a comment). `install-system.sh` copies them to `/etc/kiosk-mav/release-keys`, which only root
can write. From then on `kiosk-mav-ctl upgrade` installs only releases signed by one of them.

Making the key (once, on a computer you trust; not in a chat and not on a kiosk):

    scripts/release-sign.py new-key ~/kiosk-mav-release.key > system/release-keys/2026.pub

1. Commit the `.pub` file.
2. Put the content of `~/kiosk-mav-release.key` into the GitHub repository secret `RELEASE_SIGNING_KEY`
   (Settings > Secrets and variables > Actions) and keep one copy in the organisation's password safe.
3. Delete the file.

Changing the key: add the new `.pub`, publish one release still signed by the old key, then change the secret. Delete
the old `.pub` in a later release; devices drop a key that a signed release no longer lists.
