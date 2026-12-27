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
    python -m backend.app.manage reset-2fa USER [PROVIDER]  # 2.17: lost phone: turn two-step sign-in off
    python -m backend.app.manage setup-code         # 2.4: open first-run setup / issue a new one-time setup code
    python -m backend.app.manage setup-status       # 2.4: "open" or "completed"
    python -m backend.app.manage role               # 2.5: kiosk | central | mav
    python -m backend.app.manage central-init       # 2.5: central console CA + agent-port certificate (once)
    python -m backend.app.manage central-connect CODE  # 2.5: connect this kiosk / MAV server to a central console
    python -m backend.app.manage central-port [N|--check N]  # 2.8.3: show / set / validate the device port (8443)
    python -m backend.app.manage vuln-import FILE...  # 2.8.4: load OSV files copied onto a central console
    python -m backend.app.manage central-status     # 2.5: connection to the central console (JSON)
    python -m backend.app.manage central-leave      # 2.5: root-only way back to fully local (any lockdown)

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


def _central_init(cm, force: bool = False) -> int:
    """2.5: the central console's CA, agent-port certificate and nginx secret (root, once; idempotent)."""
    if cm.config.deployment.role != "central":
        print(f"this installation is not a central console (role: {cm.config.deployment.role})", file=sys.stderr)
        return 1
    from backend.app.central import ca

    res = ca.init(force=force)
    d = ca.central_dir()
    if os.geteuid() == 0:
        try:
            import grp

            gid = grp.getgrnam("kiosk-mav").gr_gid
        except KeyError:
            gid = 0
        os.chown(d, 0, gid)
        os.chmod(d, 0o750)  # noqa: S103 - root + the service's group only
        # the service reads (never writes) the CA key (encrypted with the vault key) and the agent secret;
        # nginx (root) reads the agent-port key and the secret include file
        for name, mode, group in (("ca.crt", 0o644, 0), ("ca.key", 0o640, gid), ("agent-secret", 0o640, gid),
                                  ("agent-server.crt", 0o644, 0), ("agent-server.key", 0o600, 0),
                                  ("nginx-agent.conf", 0o600, 0)):
            p = d / name
            if p.exists():
                os.chown(p, 0, group)
                os.chmod(p, mode)
    print(f"central CA {res['status']}; SHA-256 fingerprint {res['fingerprint']}")
    return 0


def _central_port(cm, args: list[str]) -> int:
    """2.8.3: show (no argument) or set the console's mutual-TLS device port. Only the setting is changed here;
    ``kiosk-mav-ctl central-port`` then rewrites nginx. Prints the port on its own line when showing."""
    if cm.config.deployment.role != "central":
        print(f"this installation is not a central console (role: {cm.config.deployment.role})", file=sys.stderr)
        return 1
    if not args:
        print(cm.config.central.agent_port)
        return 0
    from backend.app.config import check_agent_port

    check_only = args[0] == "--check"
    value = args[1] if check_only and len(args) > 1 else args[0]
    try:
        port = check_agent_port(int(value))
    except ValueError as exc:
        print(f"invalid device port '{value}': {exc}", file=sys.stderr)
        return 2
    if check_only:
        return 0
    cm.update_section("central", {"agent_port": port})
    print(f"device port set to {port}")
    return 0


def _agent_files_to_service() -> None:
    """Files the CLI (root) wrote under the agent directory belong to the service account, like the service's own."""
    from backend.app.central import agent

    if os.geteuid() != 0:
        return
    try:
        import pwd

        pw = pwd.getpwnam("kiosk-mav")
    except KeyError:
        return
    d = agent.agent_dir()
    if not d.exists():
        return
    for p in [d, *d.rglob("*")]:
        os.chown(p, pw.pw_uid, pw.pw_gid)


def _agent_cmd(cm, cmd: str, args: list[str]) -> int:
    """2.5: the device side of the central console from the shell (root). The web service is restarted by
    kiosk-mav-ctl afterwards so it reads the new connection."""
    os.environ["KIOSK_MAV_DISABLE_AGENT"] = "1"  # no background loop inside this short-lived process
    from backend.app.db import init_db

    init_db(cm.config.paths.database_url)
    from backend.app.central import agent

    if cmd == "central-status":
        print(json.dumps(agent._status_view(), indent=2, ensure_ascii=False))
        return 0
    actor = "root@" + (os.environ.get("SUDO_USER") or "console")
    try:
        if cmd == "central-connect":
            if len(args) != 1:
                print("usage: central-connect 'kmav://host:8443/CODE#fingerprint'", file=sys.stderr)
                return 2
            res = agent.connect(args[0], actor)
            print(f"connected to {res['console']} as {res['device_id']}")
        else:
            # root on the device itself always wins over lockdown (like the ESXi DCUI); audited as CRITICAL
            from backend.app.audit import record_audit

            record_audit(action="agent.root_leave", actor=actor, severity="CRITICAL", resource_type="agent")
            res = agent.leave(actor, emergency=True)
            print("left the central console" + ("" if res.get("console_told") else " (the console could not be told)"))
    except agent.AgentError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    finally:
        _agent_files_to_service()
    return 0


def _vuln_import(cm, args: list[str]) -> int:
    """2.8.4: loads OSV files copied onto a central console (scp/USB) without going through the browser. The file is
    copied (the original stays), checked like an upload, and owned by the service user like the folder it goes to."""
    import shutil
    import secrets as _s
    from pathlib import Path

    if cm.config.deployment.role != "central":
        print("vuln-import works only on a central console (role central)", file=sys.stderr)
        return 1
    if not args:
        print("usage: kiosk-mav-ctl vuln-import FILE [FILE...]   (OSV all.zip or JSON)", file=sys.stderr)
        return 2
    from backend.app.audit import record_audit
    from backend.app.central import vulnscan
    from backend.app.db import get_session_factory

    folder = vulnscan.feed_dir()
    st = folder.stat()
    rc = 0
    for name in args:
        src = Path(name)
        if not src.is_file():
            print(f"{name}: not a file", file=sys.stderr)
            rc = 1
            continue
        try:
            vulnscan._check_space(src.stat().st_size)
        except vulnscan.FeedError as exc:
            print(f"{name}: {exc}", file=sys.stderr)
            rc = 1
            continue
        tmp = folder / f".upload-{_s.token_hex(6)}"
        shutil.copyfile(src, tmp)
        db = get_session_factory()()
        try:
            row = vulnscan.import_feed(db, tmp, src.name, "root (kiosk-mav-ctl)")
            db.commit()
            try:
                os.chown(row.path, st.st_uid, st.st_gid)
            except OSError:
                pass
            print(f"{src.name}: {row.records} records ({', '.join(sorted(json.loads(row.families_json)))}), newest change "
                  f"{row.newest_modified or '-'}")
            record_audit(action="central.vuln_feed_imported", actor="root", severity="WARNING",
                         resource_type="central_vuln_feed", resource_id=str(row.id),
                         details={"name": row.name, "records": row.records, "sha256": row.sha256[:16], "via": "cli"})
        except vulnscan.FeedError as exc:
            db.rollback()
            print(f"{name}: {exc}", file=sys.stderr)
            rc = 1
        finally:
            db.close()
            tmp.unlink(missing_ok=True)
    if rc == 0:
        print("Devices are checked against the new database within a minute.")
    return rc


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

    if cmd == "role":
        print(cm.config.deployment.role)
        return 0
    if cmd == "central-init":
        return _central_init(cm, force="--force" in argv[1:])
    if cmd == "central-port":
        return _central_port(cm, argv[1:])
    if cmd in ("central-connect", "central-status", "central-leave"):
        return _agent_cmd(cm, cmd, argv[1:])

    init_db(cm.config.paths.database_url)
    if cmd == "vuln-import":
        return _vuln_import(cm, argv[1:])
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
    if cmd == "reset-2fa" and len(argv) in (2, 3):
        from backend.app.audit import record_audit
        from backend.app.auth import totp
        from backend.app.auth.security import revoke_sessions
        from backend.app.db import get_session_factory

        provider = argv[2] if len(argv) == 3 else "local"
        db = get_session_factory()()
        try:
            acc = totp.account_for(db, provider, argv[1])
            if acc is None:
                print(f"no {provider} account named '{argv[1]}'", file=sys.stderr)
                return 1
            totp.clear(acc)
            db.commit()
            revoke_sessions(db, argv[1], provider, reason="2fa_reset")
        finally:
            db.close()
        record_audit(action="auth.totp_reset", actor="root@" + (os.environ.get("SUDO_USER") or "console"),
                     severity="WARNING", resource_type="user", resource_id=argv[1], details={"provider": provider})
        print(f"two-step sign-in is off for '{argv[1]}' ({provider}); they can turn it on again after signing in")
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
