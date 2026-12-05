"""Operational CLI used by kiosk-mav-ctl, the installer and the v1 -> v2 upgrade (run as root).

    python -m backend.app.manage migrate            # Alembic upgrade (adopts a v1 database automatically)
    python -m backend.app.manage db-revision        # print the current schema revision
    python -m backend.app.manage db-head            # print the newest revision this release knows
    python -m backend.app.manage downgrade REV|v1   # schema rollback (v1 = exact Kiosk-MAV 1.0.0 schema)
    python -m backend.app.manage encrypt-secrets    # rewrite secrets.json encrypted with the vault key
    python -m backend.app.manage active-transfers   # number of queued/running transfers (exit 0)
    python -m backend.app.manage audit-verify       # verify the audit hash chain (exit 1 if broken)
    python -m backend.app.manage signing-key        # print the manifest-signing public key (PEM)
    python -m backend.app.manage admin-networks [CIDR,CIDR]  # show / set the networks admins may sign in from
    python -m backend.app.manage create-admin USER  # create/reset a local admin (password from stdin)
    python -m backend.app.manage setup-code         # 2.4: open first-run setup / issue a new one-time setup code
    python -m backend.app.manage setup-status       # 2.4: "open" or "completed"

The vault key is read from ``KIOSK_MAV_SECRETS_KEY_FILE`` (default /etc/kiosk-mav/credentials/secrets_key)
and the signing key from ``KIOSK_MAV_MANIFEST_KEY_FILE`` (default /etc/kiosk-mav/credentials/manifest_signing_key),
mirroring what systemd's LoadCredential provides to the service.
"""

from __future__ import annotations

import json
import os
import sys

CRED_DIR = "/etc/kiosk-mav/credentials"


def _defaults() -> None:
    if os.path.isdir(CRED_DIR):
        os.environ.setdefault("KIOSK_MAV_SECRETS_KEY_FILE", os.path.join(CRED_DIR, "secrets_key"))
        os.environ.setdefault("KIOSK_MAV_MANIFEST_KEY_FILE", os.path.join(CRED_DIR, "manifest_signing_key"))
    os.environ.setdefault("KIOSK_MAV_CONFIG", "/etc/kiosk-mav/config.yaml")
    os.environ.setdefault("KIOSK_MAV_SECRETS", "/etc/kiosk-mav/secrets.json")


def _give_to_service(path) -> None:
    """A file root writes for the service (setup code) must belong to the service account, mode 0600."""
    try:
        import pwd

        pw = pwd.getpwnam("kiosk-mav")
    except (KeyError, ImportError):
        return
    if os.geteuid() == 0 and os.path.exists(path):
        os.chown(path, pw.pw_uid, pw.pw_gid)
        os.chmod(path, 0o600)


def main(argv: list[str]) -> int:
    _defaults()
    if not argv:
        print(__doc__)
        return 2
    cmd = argv[0]
    from backend.app.config import get_config_manager

    cm = get_config_manager()

    if cmd == "encrypt-secrets":
        if not cm.secrets_encrypted:
            print("no vault key available; secrets stay as they are", file=sys.stderr)
            return 1
        cm._save_secrets()
        print("secrets.json is encrypted (fernet-v1)")
        return 0

    from backend.app.db import get_engine, init_db

    if cmd == "migrate":
        init_db(cm.config.paths.database_url)
        from backend.app.migrations.runner import current_revision

        print(f"database schema at revision {current_revision(get_engine())}")
        return 0
    if cmd == "db-revision":
        from sqlalchemy import create_engine

        from backend.app.migrations.runner import current_revision

        print(current_revision(create_engine(cm.config.paths.database_url)) or "none")
        return 0

    if cmd == "db-head":
        from backend.app.migrations.runner import head_revision

        print(head_revision())
        return 0
    if cmd == "downgrade" and len(argv) == 2:
        from sqlalchemy import create_engine

        from backend.app.migrations.runner import downgrade_to

        rev = downgrade_to(create_engine(cm.config.paths.database_url), argv[1])
        print(f"database schema now at {rev or 'Kiosk-MAV 1.0.0 (unversioned)'}")
        return 0

    init_db(cm.config.paths.database_url)
    if cmd == "active-transfers":
        from backend.app.db import TransferSession, get_session_factory

        db = get_session_factory()()
        try:
            n = db.query(TransferSession).filter(TransferSession.status.in_(["pending", "queued", "running"])).count()
        finally:
            db.close()
        print(n)
        return 0
    if cmd == "audit-verify":
        from backend.app.audit import verify_audit_chain

        res = verify_audit_chain()
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 1
    if cmd == "signing-key":
        from backend.app import signing

        print(signing.public_key_pem(), end="")
        return 0
    if cmd == "admin-networks" and len(argv) in (1, 2):
        from backend.app.config import get_config_manager, normalize_networks

        cm = get_config_manager()
        if len(argv) == 2:
            try:
                nets = normalize_networks(argv[1])
            except ValueError as exc:
                print(f"invalid network: {exc}", file=sys.stderr)
                return 1
            cm.update_section("auth", {"admin_allowed_networks": ["127.0.0.0/8", "::1/128", *nets]})
            print("saved; restart to apply: sudo kiosk-mav-ctl restart")
        print("admins may sign in from: " + ", ".join(cm.config.auth.admin_allowed_networks))
        return 0
    if cmd == "setup-status":
        print("completed" if cm.config.setup.completed else "open")
        return 0
    if cmd == "setup-code":
        from backend.app.db import get_session_factory
        from backend.app.setup import CODE_TTL_HOURS, code_file, open_setup

        db = get_session_factory()()
        try:
            code = open_setup(db)
        except RuntimeError as exc:
            print(f"no setup code: {exc}", file=sys.stderr)
            return 1
        finally:
            db.close()
        _give_to_service(code_file())
        print(code)
        print(f"(valid for {CODE_TTL_HOURS} hours, one use; any older code no longer works)", file=sys.stderr)
        return 0
    if cmd == "create-admin" and len(argv) == 2:
        from backend.app.auth.local_auth import ensure_local_user
        from backend.app.auth.security import password_policy_errors
        from backend.app.db import get_session_factory

        password = sys.stdin.readline().rstrip("\n")
        errors = password_policy_errors(password, argv[1])
        if errors:
            print("; ".join(errors), file=sys.stderr)
            return 1
        db = get_session_factory()()
        try:
            ensure_local_user(db, argv[1], password, role="admin", display_name=argv[1])
        finally:
            db.close()
        print(f"local admin '{argv[1]}' ready")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
