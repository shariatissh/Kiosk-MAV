"""2.17 review items 50-54, 59-61, 89, 90 and 98: signed and offline releases, safe upgrade and rollback, backup and
restore, network with IPv6 and Wi-Fi, name, clock and HTTPS certificate."""

from __future__ import annotations

import datetime as dt
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

from backend.app import backups, privileged
from backend.app.config import BackupConfig
from backend.app.db import AuditLog, StorageDestination, get_session_factory
from backend.app.privileged import HelperResult
from tests.test_kiosk_mav import _login

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "system" / "bin"
ADMIN = ("admin", "AdminPass123!")


def _load(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    old, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = old
    return mod


def _tool(path: Path, *args: str, env: dict | None = None, stdin: str = "") -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(path), *args], capture_output=True, text=True, input=stdin, timeout=120,
                          env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", **(env or {})})


def _audits(action: str) -> list[AuditLog]:
    with get_session_factory()() as db:
        return db.query(AuditLog).filter_by(action=action).all()


# ================================================================================================ 51: signed releases
@pytest.fixture
def release(tmp_path):
    """A tiny release, the key that signs it and the tool's environment."""
    key = tmp_path / "release.key"
    out = _tool(ROOT / "scripts/release-sign.py", "new-key", str(key))
    assert out.returncode == 0 and key.stat().st_mode & 0o777 == 0o600
    root = tmp_path / "src" / "kiosk-mav-9.0.0"
    for rel, text in {"backend/app/__init__.py": '__version__ = "9.0.0"\n', "system/deploy/upgrade.sh": "#!/bin/bash\necho hi\n",
                      "system/release-keys/a.pub": out.stdout, "docs/نام فارسی.md": "x"}.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    keys = tmp_path / "etc" / "release-keys"
    env = {"KIOSK_MAV_RELEASE_KEYS": str(keys)}

    def sign() -> None:
        assert _tool(ROOT / "scripts/release-sign.py", "sums", str(root)).returncode == 0
        r = _tool(ROOT / "scripts/release-sign.py", "sign", str(root), env={"RELEASE_SIGNING_KEY": key.read_text()})
        assert r.returncode == 0, r.stderr

    def verify(src: Path | None = None, *args: str) -> subprocess.CompletedProcess:
        return _tool(BIN / "kiosk-mav-release", "verify", str(src or root), *args, env=env)

    return {"root": root, "sign": sign, "verify": verify, "env": env, "keys": keys, "tmp": tmp_path}


def test_first_release_is_taken_with_a_warning_then_only_signed_ones(release):
    release["sign"]()
    r = release["verify"]()
    assert r.returncode == 0 and "no key" in r.stderr
    t = _tool(BIN / "kiosk-mav-release", "trust", str(release["root"]), env=release["env"])
    assert t.returncode == 0 and release["keys"].stat().st_mode & 0o777 == 0o644
    r = release["verify"]()
    assert r.returncode == 0 and "signed (key id" in r.stderr and r.stdout.strip() == str(release["root"])
    (release["root"] / "RELEASE.sig").unlink()
    r = release["verify"]()
    assert r.returncode == 1 and "not signed" in r.stderr
    assert release["verify"](None, "--allow-unsigned").returncode == 0


@pytest.mark.parametrize("spoil,why", [
    (lambda r: (r / "system/deploy/upgrade.sh").write_text("evil"), "changed"),
    (lambda r: (r / "extra.sh").write_text("evil"), "do not belong"),
    (lambda r: (r / "docs/نام فارسی.md").unlink(), "missing"),
    (lambda r: (r / "link").symlink_to("/etc/shadow"), "not a plain file"),
    (lambda r: _tool(ROOT / "scripts/release-sign.py", "sums", str(r)) and (r / "RELEASE.sums").open("a").write("\n"), "signature"),
])
def test_a_changed_release_is_refused(release, spoil, why):
    release["sign"]()
    _tool(BIN / "kiosk-mav-release", "trust", str(release["root"]), env=release["env"])
    assert release["verify"]().returncode == 0
    spoil(release["root"])
    r = release["verify"]()
    assert r.returncode == 1 and why in r.stderr, r.stderr


def test_a_release_of_a_stranger_is_refused(release, tmp_path):
    release["sign"]()
    release["keys"].parent.mkdir()
    release["keys"].write_text("A" * 43 + "= other\n")
    r = release["verify"]()
    assert r.returncode == 1 and "does not know" in r.stderr


def _pack(root: Path, to: Path, extra: list[tarfile.TarInfo] = ()) -> Path:  # type: ignore[assignment]
    with tarfile.open(to, "w:gz") as tar:
        tar.add(root, root.name)
        for i in extra:
            tar.addfile(i, io.BytesIO(b"x" * i.size))
    return to


def test_archives_are_unpacked_safely(release):
    release["sign"]()
    tar = _pack(release["root"], release["tmp"] / "r.tar.gz")
    out = release["tmp"] / "out"
    out.mkdir()
    r = release["verify"](tar, "--extract", str(out))
    assert r.returncode == 0 and Path(r.stdout.strip()) == out / "kiosk-mav-9.0.0"
    bad = tarfile.TarInfo("kiosk-mav-9.0.0/../../evil")
    link = tarfile.TarInfo("kiosk-mav-9.0.0/l")
    link.type, link.linkname = tarfile.SYMTYPE, "/etc"
    for n, i in enumerate((bad, link)):
        d = release["tmp"] / f"o{n}"
        d.mkdir()
        assert release["verify"](_pack(release["root"], release["tmp"] / f"{n}.tar.gz", [i]), "--extract", str(d)).returncode == 1


def test_the_signer_refuses_a_key_devices_do_not_have(release, tmp_path):
    other = tmp_path / "other.key"
    _tool(ROOT / "scripts/release-sign.py", "new-key", str(other))
    _tool(ROOT / "scripts/release-sign.py", "sums", str(release["root"]))
    r = _tool(ROOT / "scripts/release-sign.py", "sign", str(release["root"]), env={"RELEASE_SIGNING_KEY": other.read_text()})
    assert r.returncode != 0 and "not in system/release-keys" in r.stderr


def test_upgrade_from_the_console_takes_only_signed_newer_releases(release, monkeypatch, tmp_path):
    release["sign"]()
    tar = _pack(release["root"], tmp_path / "in.tar.gz")
    cur = tmp_path / "current/backend/app"
    cur.mkdir(parents=True)
    (cur / "__init__.py").write_text('__version__ = "2.17.0"\n')
    fake = tmp_path / "bin"
    fake.mkdir()
    for n in ("systemctl", "systemd-run"):
        (fake / n).write_text(f"#!/bin/sh\necho {n} \"$@\" >> {tmp_path}/calls\n")
        (fake / n).chmod(0o755)
    env = {**release["env"], "KMAV_OPS_DIR": str(tmp_path / "ops"), "KMAV_WORK_DIR": str(tmp_path / "work"),
           "KMAV_APP_ROOT": str(tmp_path / "current"), "KMAV_UPGRADE_IN": r"^" + re.escape(str(tmp_path)) + r"/[a-z.]+$",
           "PATH": f"{fake}:{os.environ['PATH']}"}

    def start():
        return _tool(BIN / "kiosk-mav-release", "start-upgrade", str(tar), env=env)

    r = start()
    assert r.returncode == 1 and "NO_KEY" in r.stderr
    _tool(BIN / "kiosk-mav-release", "trust", str(release["root"]), env=env)
    r = start()
    assert r.returncode == 0, r.stderr
    assert json.loads((tmp_path / "ops/upgrade.json").read_text())["state"] == "running"
    assert "run-upgrade" in (tmp_path / "calls").read_text()
    (cur / "__init__.py").write_text('__version__ = "9.0.0"\n')
    r = start()
    assert r.returncode == 1 and "NOT_NEWER" in r.stderr
    assert not list((tmp_path / "work").glob("check.*"))


# ================================================================================================ 50, 89: offline
def test_every_package_the_scripts_install_is_in_the_offline_list():
    listed = {ln.split("#")[0].strip() for ln in (ROOT / "system/deploy/offline-packages.txt").read_text().splitlines()} - {""}
    wizard = (ROOT / "wizard/installer.py").read_text()
    want = set(re.findall(r'"([a-z0-9][a-z0-9.+-]+)"', wizard[wizard.index("    pkgs = ["):wizard.index('    if role == "central":\n        pkgs')]))
    system = (ROOT / "system/deploy/install-system.sh").read_text()
    for m in re.findall(r"for pkg in ([a-z0-9 .+-]+); do", system):
        want |= set(m.split())
    want |= set(re.findall(r"apt_try ([a-z0-9.+-]+)", system))
    kiosk = (ROOT / "system/kiosk/kiosk-mav-kiosk").read_text()
    for m in re.findall(r"pkgs\+?=\(([a-z0-9 .+-]+)\)", kiosk):
        want |= set(m.split())
    assert len(want) > 40
    assert want <= listed, want - listed


def test_offline_repository_is_used_by_every_apt_call(tmp_path):
    src = tmp_path / "rel"
    (src / "offline/debs").mkdir(parents=True)
    (src / "offline/debs/Packages").write_text("")
    fake = tmp_path / "bin"
    fake.mkdir()
    (fake / "apt-get").write_text(f'#!/bin/sh\necho "$APT_CONFIG $*" >> {tmp_path}/calls\n')
    (fake / "dpkg").write_text("#!/bin/sh\necho amd64\n")
    for f in fake.iterdir():
        f.chmod(0o755)
    have = subprocess.run(["bash", "-c", '. /etc/os-release && echo "$ID $VERSION_ID amd64"'], capture_output=True, text=True).stdout
    (src / "offline/os").write_text(have)
    run = lambda: subprocess.run(  # noqa: E731
        ["bash", "-c", f'. {ROOT}/system/deploy/offline-repo.sh && kmav_offline {src} && echo "conf=$APT_CONFIG"'], capture_output=True,
        text=True, env={"PATH": f"{fake}:{os.environ['PATH']}", "KMAV_OFFLINE_DIR": str(tmp_path / "cache/offline")})
    r = run()
    assert r.returncode == 0 and f"conf={tmp_path}/cache/offline/apt.conf" in r.stdout, r.stderr
    conf = (tmp_path / "cache/offline/apt.conf").read_text()
    assert 'Dir::Etc::sourceparts "-"' in conf and f"file:{tmp_path}/cache/offline/debs" in (tmp_path / "cache/offline/kiosk-mav.list").read_text()
    (src / "offline/os").write_text("ubuntu 99.04 amd64\n")
    r = run()
    assert r.returncode != 0 and "this offline release is for" in r.stderr


def test_snap_dependencies():
    mod = _load("fetch_snaps", ROOT / "scripts/fetch-snaps.py")
    meta = {"base": "core24", "plugs": {"gnome": {"interface": "content", "default-provider": "gnome-46-2404"}, "net": None,
                                        "theme": {"interface": "content", "default-provider": "gtk-common-themes:gtk-3-themes"}}}
    assert mod.needs(meta) == ["core24", "gnome-46-2404", "gtk-common-themes"]


# ================================================================================================ 53, 54, 61: scripts
def test_upgrade_and_rollback_say_why_they_do_nothing():
    up = (ROOT / "system/deploy/upgrade.sh").read_text()
    rb = up[up.index('if [ "$MODE" = rollback ]; then'):up.index("# ===", up.index('if [ "$MODE" = rollback ]; then'))]
    assert rb.index(".venv/bin/python") < rb.index("restore_from_backup"), "checked before anything is stopped"
    assert up.count('[ -t 0 ] || fail') == 2
    assert "KEEP_BACKUPS=5" in up and "old upgrade backup removed" in up
    assert up.index("kiosk-mav-release") < up.index("systemctl stop kiosk-mav.service\nSTOPPED=1")
    ctl = (BIN / "kiosk-mav-ctl").read_text()
    assert "add --yes" in ctl and "The two passwords differ" in ctl and "kiosk display self-test" in ctl


def test_old_backups_are_pruned_and_named_folders_stay(tmp_path):
    """The loop of upgrade.sh, on a folder of our own."""
    up = (ROOT / "system/deploy/upgrade.sh").read_text()
    loop = up[up.index('mapfile -t old < <(ls -1d "$BACKUP_ROOT"'):up.index("cat <<EOF\n\n[OK]")]
    for d in range(1, 9):
        p = tmp_path / f"2026010{d}-120000"
        p.mkdir()
        (p / "meta.env").write_text("")
    (tmp_path / "20250101-120000").mkdir()  # not one of ours: no meta.env
    (tmp_path / "config").mkdir()
    r = subprocess.run(["bash", "-euc", f'info() {{ echo "$@"; }}; BACKUP_ROOT={tmp_path}; KEEP_BACKUPS=5\n{loop}'], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert sorted(p.name for p in tmp_path.iterdir()) == ["20250101-120000", *[f"2026010{d}-120000" for d in range(4, 9)], "config"]


# ================================================================================================ 52, 90: backup
def _install(root: Path, secret: str, role: str = "kiosk") -> None:
    etc, data = root / "etc/kiosk-mav", root / "var/lib/kiosk-mav"
    for d in ("credentials", "tls", "central"):
        (etc / d).mkdir(parents=True)
    (etc / "config.yaml").write_text(f"deployment:\n  role: {role}\npaths:\n  data_dir: /var/lib/kiosk-mav\n# {secret}\n")
    (etc / "secrets.json").write_text(secret)
    (etc / "credentials/secrets_key").write_text("k-" + secret)
    (etc / "credentials/manifest_signing_key").write_text("s-" + secret)
    (etc / "tls/kiosk-mav.key").write_text("tls-" + secret)
    (etc / "trusted-pack-keys").write_text("trust-" + secret)
    (etc / "central/nginx-agent.conf").write_text('set $kmav_agent_secret "' + "a" * 64 + '";\n')
    for d in ("agent", "branding", "quarantine", "central/engines"):
        (data / d).mkdir(parents=True)
    (data / "agent/device.pem").write_text("id-" + secret)
    (data / "branding/logo.png").write_bytes(b"logo-" + secret.encode())
    (data / "quarantine/x.enc").write_text("evidence")
    (data / "central/engines/big.kmavengine").write_text("big")
    con = sqlite3.connect(data / "kiosk_mav.db")
    con.execute("create table alembic_version (version_num text)")
    con.execute("create table t (v text)")
    con.execute("insert into t values (?)", (secret,))
    con.execute("insert into alembic_version values ('0014_v217')")
    con.commit()
    con.close()


def _db(root: Path) -> str:
    con = sqlite3.connect(root / "var/lib/kiosk-mav/kiosk_mav.db")
    try:
        return con.execute("select v from t").fetchone()[0]
    finally:
        con.close()


@pytest.fixture
def box(tmp_path):
    root = tmp_path / "box"
    _install(root, "one")
    rel = tmp_path / "rel/backend/app"
    rel.mkdir(parents=True)
    (rel / "__init__.py").write_text('__version__ = "2.17.0"\n')
    env = {"KMAV_BACKUP_ROOT": str(root), "KMAV_APP_ROOT": str(tmp_path / "rel")}

    def run(*args: str, stdin: str = "", **extra: str):
        return _tool(BIN / "kiosk-mav-backup", *args, env={**env, **extra}, stdin=stdin)

    return {"root": root, "run": run, "tmp": tmp_path, "store": root / "var/backups/kiosk-mav/config"}


def _change(root: Path) -> None:
    (root / "etc/kiosk-mav/secrets.json").write_text("two")
    (root / "etc/kiosk-mav/trusted-pack-keys").write_text("trust-two")
    (root / "var/lib/kiosk-mav/branding/logo.png").unlink()
    con = sqlite3.connect(root / "var/lib/kiosk-mav/kiosk_mav.db")
    con.execute("update t set v='two'")
    con.commit()
    con.close()


def test_backup_and_restore_bring_everything_back(box):
    r = box["run"]("create")
    assert r.returncode == 0, r.stderr
    name = json.loads(r.stdout)["name"]
    with tarfile.open(box["store"] / name) as tar:
        names = tar.getnames()
    assert not [n for n in names if "quarantine" in n or "engines" in n]
    assert (box["store"] / name).stat().st_mode & 0o777 == 0o600
    _change(box["root"])
    r = box["run"]("restore", name, "--yes")
    assert r.returncode == 0, r.stderr
    etc, data = box["root"] / "etc/kiosk-mav", box["root"] / "var/lib/kiosk-mav"
    assert (etc / "secrets.json").read_text() == "one" and _db(box["root"]) == "one"
    assert (etc / "trusted-pack-keys").read_text() == "trust-one"  # root restored it, so root's files too
    assert (data / "branding/logo.png").read_bytes() == b"logo-one" and (data / "agent/device.pem").read_text() == "id-one"
    assert (data / "quarantine/x.enc").exists() and (data / "central/engines/big.kmavengine").exists()
    assert (etc / "central/nginx-agent.conf").stat().st_mode & 0o777 == 0o600
    assert len(json.loads(box["run"]("list").stdout)) == 2, "the state from before is kept as a backup"


def test_encrypted_copy_restores_on_another_computer_but_not_roots_files(box, tmp_path):
    name = json.loads(box["run"]("create").stdout)["name"]
    r = box["run"]("export", name, stdin="correct horse\n")
    assert r.returncode == 0, r.stderr
    copy = Path(r.stdout.strip())
    raw = copy.read_bytes()
    assert raw.startswith(b"KMAVBAK1") and b"config.yaml" not in raw
    other = tmp_path / "other"
    _install(other, "spare")
    env = {"KMAV_BACKUP_ROOT": str(other)}
    r = box["run"]("start-restore", str(copy), stdin="wrong passphrase\n", **env)
    assert r.returncode == 2 and "BAD_PASSPHRASE" in r.stderr
    cut = tmp_path / "cut.kmavbak"
    cut.write_bytes(raw[:-40])
    assert "BAD_" in box["run"]("start-restore", str(cut), stdin="correct horse\n", **env).stderr
    assert _db(other) == "spare"
    r = box["run"]("start-restore", str(copy), stdin="correct horse\n", **env)
    assert r.returncode == 0, r.stderr
    st = json.loads(box["run"]("status", **env).stdout)["restore"]
    assert st["state"] == "done" and st["backup"]["version"] == "2.17.0"
    assert _db(other) == "one" and (other / "etc/kiosk-mav/credentials/secrets_key").read_text() == "k-one"
    assert (other / "etc/kiosk-mav/trusted-pack-keys").read_text() == "trust-spare", "the panel cannot bring root's keys"


def test_a_restore_that_does_not_start_is_undone(box):
    name = json.loads(box["run"]("create").stdout)["name"]
    _change(box["root"])
    r = box["run"]("restore", name, "--yes", KMAV_BACKUP_TEST_HEALTH="bad")
    assert r.returncode == 1 and "put back" in r.stderr
    assert _db(box["root"]) == "two" and (box["root"] / "etc/kiosk-mav/trusted-pack-keys").read_text() == "trust-two"
    assert json.loads(box["run"]("status").stdout)["restore"]["step"] == "undone"


def test_damaged_foreign_and_newer_backups_are_refused(box, tmp_path):
    name = json.loads(box["run"]("create").stdout)["name"]
    src = box["store"] / name

    def rebuild(change) -> Path:
        out = tmp_path / "x.tar.gz"
        files = {}
        with tarfile.open(src) as tar:
            for m in tar:
                files[m.name] = tar.extractfile(m).read()  # type: ignore[union-attr]
        change(files)
        with tarfile.open(out, "w:gz") as tar:
            for n, d in files.items():
                i = tarfile.TarInfo(n)
                i.size = len(d)
                tar.addfile(i, io.BytesIO(d))
        return out

    def fix(files, name, data):
        files[name] = data
        meta = json.loads(files["backup.json"])
        meta["files"][name] = hashlib.sha256(data).hexdigest()
        files["backup.json"] = json.dumps(meta).encode()

    def newer(files):
        meta = json.loads(files["backup.json"])
        meta["version"] = "3.0.0"
        files["backup.json"] = json.dumps(meta).encode()

    for change, why in ((lambda f: f.update({"etc/kiosk-mav/secrets.json": b"other"}), "incomplete or damaged"),
                        (lambda f: fix(f, "etc/passwd", b"root::0:0::/:/bin/sh"), "does not belong"),
                        (lambda f: fix(f, "etc/kiosk-mav/central/nginx-agent.conf", b"load_module /tmp/x.so;"), "nginx-agent"),
                        (lambda f: fix(f, "var/lib/kiosk-mav/kiosk_mav.db", b"junk"), "database"),
                        (newer, "NEWER_VERSION")):
        r = box["run"]("restore", str(rebuild(change)), "--yes")
        assert r.returncode == 2 and why in r.stderr, r.stderr
    assert _db(box["root"]) == "one"
    con = tmp_path / "con"
    _install(con, "console", role="central")
    r = box["run"]("start-restore", str(src), KMAV_BACKUP_ROOT=str(con))
    assert "OTHER_ROLE" in r.stderr


def test_old_backups_go(box):
    for _ in range(4):
        box["run"]("create", "--keep", "2")
    assert len(list(box["store"].glob("*.tar.gz"))) == 2


@pytest.mark.parametrize("cfg,last,now,want", [
    ({}, "2026-12-25T02:31:00+00:00", "2026-12-26T02:29:00+00:00", False),
    ({}, "2026-12-25T02:31:00+00:00", "2026-12-26T02:30:00+00:00", True),
    ({}, "2026-12-26T02:30:01+00:00", "2026-12-26T23:00:00+00:00", False),
    ({}, "2026-12-20T02:31:00+00:00", "2026-12-26T01:00:00+00:00", True),  # was off for days: catches up
    ({"every": "week", "weekday": 5}, "2026-12-19T02:31:00+00:00", "2026-12-25T12:00:00+00:00", False),  # a Friday
    ({"every": "week", "weekday": 5}, "2026-12-19T02:31:00+00:00", "2026-12-26T02:31:00+00:00", True),
    ({"enabled": False}, "2020-01-01T00:00:00+00:00", "2026-12-26T02:31:00+00:00", False)])
def test_backup_times(cfg, last, now, want):
    assert backups.due(BackupConfig(**cfg), last, dt.datetime.fromisoformat(now)) is want


@pytest.fixture
def helper(monkeypatch, tmp_path):
    """The root helper, answered here; records what the service asked for."""
    calls: list[tuple[str, list[str], str | None]] = []
    answers: dict[str, HelperResult] = {}
    exported = tmp_path / "out.kmavbak"
    exported.write_bytes(b"KMAVBAK1secret")
    answers["backup.create"] = HelperResult(0, json.dumps({"name": "kmav-kiosk-20261226-023000.tar.gz", "size": 5}), "")
    answers["backup.export"] = HelperResult(0, str(exported) + "\n", "")
    answers["backup.status"] = HelperResult(0, json.dumps({"backups": [], "restore": {}}), "")

    def fake(op, args, timeout=60, stdin=None):
        problem = _load("helperd217", BIN / "kiosk-mav-helperd").check_request(op, list(args), stdin)
        assert problem is None, f"{op} {args}: {problem}"
        calls.append((op, list(args), stdin))
        return answers.get(op, HelperResult(0, "{}", ""))

    monkeypatch.setattr(privileged, "run_privileged", fake)
    return {"calls": calls, "answers": answers}


def test_backup_with_an_encrypted_copy_on_a_destination(env_ctx, helper, tmp_path):
    c, h = env_ctx["client"], _login(env_ctx["client"], *ADMIN)
    with get_session_factory()() as db:
        d = StorageDestination(name="Safe", driver="local", config_json=json.dumps({"base_path": str(tmp_path / "safe")}))
        db.add(d)
        db.commit()
        did = d.id
    r = c.put("/api/admin/backups/settings", json={"destination_id": did}, headers=h)
    assert r.status_code == 400 and r.json()["detail"]["code"] == "NO_PASSPHRASE"
    assert c.put("/api/admin/backups/settings", json={"passphrase": "short"}, headers=h).status_code == 400
    r = c.put("/api/admin/backups/settings", json={"destination_id": did, "passphrase": "correct horse", "every": "week"}, headers=h)
    assert r.status_code == 200 and r.json()["has_passphrase"] and "correct horse" not in r.text
    r = c.post("/api/admin/backups", headers=h)
    assert r.json()["ok"] is True and r.json()["copy"] == "ok", r.text
    copies = list((tmp_path / "safe").rglob("*.kmavbak"))
    assert len(copies) == 1 and copies[0].read_bytes() == b"KMAVBAK1secret" and "kiosk-mav-backups" in str(copies[0])
    assert ("backup.export", ["kmav-kiosk-20261226-023000.tar.gz"], "correct horse") in helper["calls"]
    helper["answers"]["backup.create"] = HelperResult(2, "", "kiosk-mav-backup: NO_SPACE: 900 MB is needed")
    r = c.post("/api/admin/backups", headers=h).json()
    assert r["ok"] is False and r["code"] == "NO_SPACE"
    assert _audits("admin.backup_made") and _audits("admin.backup_failed")


def test_backup_download_and_restore_ask_for_the_right_things(env_ctx, helper):
    c, h = env_ctx["client"], _login(env_ctx["client"], *ADMIN)
    name = "kmav-kiosk-20261226-023000.tar.gz"
    assert c.post(f"/api/admin/backups/{name}/download", json={"passphrase": "short"}, headers=h).status_code == 422
    r = c.post(f"/api/admin/backups/{name}/download", json={"passphrase": "long enough"}, headers=h)
    assert r.status_code == 200 and r.content == b"KMAVBAK1secret" and r.headers["cache-control"] == "no-store"
    assert c.post("/api/admin/backups/upload", content=b"GIF89a....", headers=h).json()["detail"]["code"] == "BAD_FILE"
    up = c.post("/api/admin/backups/upload", content=b"KMAVBAK1" + b"x" * 50, headers=h).json()
    assert up["encrypted"] is True
    body = {"source": up["id"], "passphrase": "long enough", "password": "not it"}
    assert c.post("/api/admin/backups/restore", json=body, headers=h).status_code == 401
    assert not [x for x in helper["calls"] if x[0] == "backup.restore"]
    # the test's data folder is not /var/lib/kiosk-mav, which the helper insists on: use a backup of this computer
    r = c.post("/api/admin/backups/restore", json={"source": name, "password": ADMIN[1]}, headers=h)
    assert r.status_code == 200 and helper["calls"][-1] == ("backup.restore", [name], "-")
    helper["answers"]["backup.restore"] = HelperResult(2, "", "kiosk-mav-backup: OTHER_ROLE: the backup is of a central")
    r = c.post("/api/admin/backups/restore", json={"source": name, "password": ADMIN[1]}, headers=h)
    assert r.status_code == 400 and r.json()["detail"]["code"] == "OTHER_ROLE"
    assert c.post("/api/admin/backups/restore", json={"source": "../../etc/shadow", "password": ADMIN[1]}, headers=h).status_code == 404
    op = _login(c, "operator", "OperPass123!")
    assert c.get("/api/admin/backups", headers=op).status_code == 403


def test_result_of_a_restore_is_logged_once(env_ctx, monkeypatch, tmp_path):
    monkeypatch.setattr(backups, "OPS_DIR", tmp_path)
    (tmp_path / "restore.json").write_text(json.dumps({"id": "a1", "state": "done", "source": "b.tar.gz", "step": "done"}))
    (tmp_path / "upgrade.json").write_text(json.dumps({"id": "u1", "state": "failed", "version": "9.0.0", "message": "no health"}))
    backups.note_finished()
    backups.note_finished()
    assert len(_audits("system.restore_done")) == 1 and len(_audits("system.upgrade_failed")) == 1


# ================================================================================================ 59, 60, 98: this computer
@pytest.fixture
def host(tmp_path):
    root = tmp_path / "host"
    (root / "etc/kiosk-mav/tls").mkdir(parents=True)
    (root / "usr/share/zoneinfo/Asia").mkdir(parents=True)
    (root / "usr/share/zoneinfo/Asia/Tehran").write_text("")
    (root / "etc/hosts").write_text("127.0.0.1 localhost\n127.0.1.1 oldname\n10.0.0.1 files oldname-nas\n")

    def run(*args: str, **env: str):
        return _tool(BIN / "kiosk-mav-host", *args, env={"KMAV_HOST_ROOT": str(root), **env})

    return {"root": root, "run": run, "tls": root / "etc/kiosk-mav/tls"}


def _status(host, **env) -> dict:
    return json.loads(host["run"]("status", **env).stdout)["tls"]


def test_self_signed_certificate_follows_the_address(host):
    assert host["run"]("tls", "self-signed", "kiosk1.corp.local").returncode == 0
    st = _status(host)
    assert st["self_signed"] and {"192.0.2.7", "kiosk1.corp.local", "localhost"} <= set(st["names"]) and 790 < st["days_left"] <= 800
    key = (host["tls"] / "kiosk-mav.key").read_bytes()
    assert (host["tls"] / "kiosk-mav.key").stat().st_mode & 0o777 == 0o600
    assert host["run"]("tls", "refresh").stdout.strip() == "unchanged"
    assert _status(host, KMAV_HOST_IPS="192.0.2.99")["missing_addresses"] == ["192.0.2.99"]
    assert host["run"]("tls", "refresh", KMAV_HOST_IPS="192.0.2.99").stdout.strip() == "renewed"
    names = _status(host)["names"]
    assert "192.0.2.99" in names and "192.0.2.7" not in names and "kiosk1.corp.local" in names
    assert (host["tls"] / "kiosk-mav.key").read_bytes() == key, "same key, so a pinned key stays valid"


def _sign(csr_pem: bytes | None, days: int = 30, names: tuple[str, ...] = ("kiosk.corp",)) -> tuple[bytes, bytes, bytes]:
    """(certificate, its key when we made it, CA certificate) from a small test authority."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as ser
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    now = dt.datetime.now(dt.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Org CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key()).serial_number(1)
          .not_valid_before(now - dt.timedelta(days=90)).not_valid_after(now + dt.timedelta(days=90)).sign(ca_key, hashes.SHA256()))
    key = ec.generate_private_key(ec.SECP256R1())
    pub = x509.load_pem_x509_csr(csr_pem).public_key() if csr_pem else key.public_key()
    b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "kiosk.corp")])).issuer_name(ca_name)
         .public_key(pub).serial_number(2).not_valid_before(now - dt.timedelta(days=60)).not_valid_after(now + dt.timedelta(days=days)))
    if names:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), False)
    pem = ser.Encoding.PEM
    return (b.sign(ca_key, hashes.SHA256()).public_bytes(pem),
            key.private_bytes(pem, ser.PrivateFormat.PKCS8, ser.NoEncryption()), ca.public_bytes(pem))


def test_certificate_of_the_organisation(host, tmp_path):
    host["run"]("tls", "self-signed")
    before = (host["tls"] / "kiosk-mav.crt").read_bytes()
    f = tmp_path / "up.pem"

    def install(data: bytes, **env):
        f.write_bytes(data)
        return host["run"]("tls", "install", str(f), **env)

    cert, key, ca = _sign(None)
    for data, why in ((b"hello", "NO_CERT"), (cert, "NO_KEY"), (cert + _sign(None)[1], "KEY_MISMATCH"),
                      (_sign(None, days=-1)[0], "NO_KEY"), (key.replace(b"PRIVATE", b"ENCRYPTED PRIVATE") + cert, "KEY_LOCKED")):
        r = install(data)
        assert r.returncode == 2 and why in r.stderr, r.stderr
    old = _sign(None, days=-1)
    assert "EXPIRED" in install(old[0] + old[1]).stderr
    bare = _sign(None, names=())
    assert "NO_NAMES" in install(bare[0] + bare[1]).stderr
    r = install(cert + key, KMAV_HOST_FAIL="nginx")
    assert "NGINX" in r.stderr
    assert (host["tls"] / "kiosk-mav.crt").read_bytes() == before, "nginx refused it: nothing changes"
    assert install(ca + key + cert).returncode == 0  # any order in the file
    st = _status(host)
    assert not st["self_signed"] and st["names"] == ["kiosk.corp"]
    assert host["run"]("tls", "refresh", KMAV_HOST_IPS="192.0.2.99").stdout.strip() == "unchanged", "not ours to renew"
    # with a request made here, the key never leaves the computer
    csr = host["run"]("tls", "csr", "kiosk.corp,192.0.2.7").stdout
    assert "CERTIFICATE REQUEST" in csr and _status(host)["request_waiting"]
    assert install(_sign(csr.encode())[0]).returncode == 0
    assert not _status(host)["request_waiting"]


def test_name_and_clock(host):
    log = host["root"] / "calls.log"
    assert host["run"]("hostname", "kiosk-7").returncode == 0
    hosts = (host["root"] / "etc/hosts").read_text()
    assert "127.0.1.1 kiosk-7\n" in hosts and "10.0.0.1 files oldname-nas\n" in hosts
    assert host["run"]("timezone", "Asia/Tehran").returncode == 0
    assert host["run"]("ntp", "ntp1.corp.local,10.0.0.5").returncode == 0
    assert "NTP=ntp1.corp.local 10.0.0.5" in (host["root"] / "etc/systemd/timesyncd.conf.d/kiosk-mav.conf").read_text()
    assert json.loads(host["run"]("status").stdout)["ntp"]["servers"] == ["ntp1.corp.local", "10.0.0.5"]
    assert host["run"]("ntp", "off").returncode == 0 and "set-ntp false" in log.read_text()
    assert host["run"]("clock", "2026-12-26T14:30:00").returncode == 0
    for args in (("hostname", "-x"), ("hostname", "a b"), ("timezone", "../../etc/passwd"), ("timezone", "Asia/Nowhere"),
                 ("ntp", "a;b"), ("clock", "yesterday"), ("clock", "1970-01-01T00:00:00"), ("tls", "csr", "a_b c")):
        assert host["run"](*args).returncode == 2, args


@pytest.fixture
def netctl(monkeypatch, tmp_path):
    pytest.importorskip("yaml")
    monkeypatch.setenv("KIOSK_MAV_NETCTL_WIFI", "wlan0")
    return _load("netctl217", BIN / "kiosk-mav-netctl")


def _plan(netctl, files: dict[str, str], iface: str, change: dict) -> dict:
    import yaml

    out = netctl.netplan_plan(files, iface, change)
    return {k: yaml.safe_load(v) for k, v in out.items()}


def test_an_ipv4_change_keeps_ipv6(netctl):
    files = {"50-cloud-init.yaml": "network: {version: 2, ethernets: {eth0: {dhcp4: true, addresses: ['2001:db8::5/64'], mtu: 1400, "
                                   "routes: [{to: 'default', via: 'fe80::1', on-link: true}]}}}\n"}
    ch = netctl.validate_change("static", "10.0.0.5/24", "10.0.0.1", "10.0.0.2")
    e = _plan(netctl, files, "eth0", ch)[netctl.OWN_NETPLAN]["network"]["ethernets"]["eth0"]
    assert e["addresses"] == ["10.0.0.5/24", "2001:db8::5/64"] and e["mtu"] == 1400
    assert {r["via"] for r in e["routes"]} == {"10.0.0.1", "fe80::1"}


def test_static_ipv6(netctl):
    ch = netctl.validate_change("dhcp", "-", "-", "2001:db8::53")
    ch["v6"] = netctl.validate_v6("static", "2001:db8::9/64", "fe80::1")
    e = _plan(netctl, {"a.yaml": "network: {ethernets: {eth0: {dhcp4: true, dhcp6: true}}}"}, "eth0", ch)
    e = e[netctl.OWN_NETPLAN]["network"]["ethernets"]["eth0"]
    assert e["dhcp4"] is True and e["dhcp6"] is False and e["addresses"] == ["2001:db8::9/64"]
    assert e["routes"] == [{"to": "default", "via": "fe80::1", "on-link": True}]
    ch["v6"] = netctl.validate_v6("off", "-", "-")
    e = _plan(netctl, {"a.yaml": "network: {ethernets: {eth0: {dhcp4: true}}}"}, "eth0", ch)[netctl.OWN_NETPLAN]["network"]["ethernets"]["eth0"]
    assert e["link-local"] == [] and e["accept-ra"] is False
    for bad in (("static", "10.0.0.1/24", "-"), ("static", "fe80::5/64", "-"), ("static", "2001:db8::9/64", "2001:db9::1"), ("maybe", "-", "-")):
        with pytest.raises(netctl.NetError):
            netctl.validate_v6(*bad)


def test_wifi_with_netplan(netctl):
    static = netctl.validate_change("static", "10.0.0.5/24", "10.0.0.1", "-")
    with pytest.raises(netctl.NetError, match="WIFI_FIRST"):
        netctl.netplan_plan({}, "wlan0", static)
    join = {"wifi": netctl.valid_wifi("شبکه".encode().hex(), "pass word 1")}
    files = netctl.netplan_plan({}, "wlan0", join)
    import yaml

    w = yaml.safe_load(files[netctl.OWN_NETPLAN])["network"]["wifis"]["wlan0"]
    assert w == {"dhcp4": True, "access-points": {"شبکه": {"password": "pass word 1"}}}
    w = _plan(netctl, files, "wlan0", static)[netctl.OWN_NETPLAN]["network"]["wifis"]["wlan0"]
    assert w["access-points"] and w["addresses"] == ["10.0.0.5/24"], "an address change keeps the network"
    for ssid, pw in (("", "x" * 8), ("zz", "x" * 8), ("41" * 33, "x" * 8), ("41", "short")):
        with pytest.raises(netctl.NetError):
            netctl.valid_wifi(ssid, pw)


def test_wifi_scan_output(netctl):
    text = ("BSS aa:bb(on wlan0)\n\tsignal: -70.00 dBm\n\tSSID: Office\n\tRSN:\t * Version: 1\nBSS cc:dd(on wlan0)\n\tsignal: -40.00 dBm\n"
            "\tSSID: Office\n\tRSN:\t * Version: 1\nBSS ee:ff(on wlan0)\n\tsignal: -50.00 dBm\n\tSSID: \\xd8\\xb4\nBSS 11:22\n\tsignal: -30.00 dBm\n\tSSID: \n")
    assert netctl.parse_scan(text) == [{"ssid": "Office", "signal": -40, "secure": True}, {"ssid": "ش", "signal": -50, "secure": False}]


def test_host_and_network_api(env_ctx, helper, monkeypatch):
    from backend.app import sysdiag

    c, h = env_ctx["client"], _login(env_ctx["client"], *ADMIN)
    helper["answers"]["host.status"] = HelperResult(0, json.dumps({"hostname": "k", "tls": {"present": True}}), "")
    assert "Asia/Tehran" in c.get("/api/admin/system/host", headers=h).json()["zones"]
    r = c.put("/api/admin/system/host", json={"timezone": "Asia/Tehran", "ntp": "a.local, 10.0.0.1", "hostname": "kiosk-9"}, headers=h)
    assert r.status_code == 200, r.text
    assert [x[:2] for x in helper["calls"] if x[0].startswith("host.") and x[1]] == [
        ("host.timezone", ["Asia/Tehran"]), ("host.ntp", ["a.local,10.0.0.1"]), ("host.hostname", ["kiosk-9"])]
    helper["answers"]["tls.install"] = HelperResult(2, "", "kiosk-mav-host: KEY_MISMATCH: the key does not belong")
    monkeypatch.setattr("backend.app.system_router._helper", _permissive(helper))
    r = c.post("/api/admin/system/tls/install", json={"pem": "-----BEGIN CERTIFICATE-----\nxxxxxxxx"}, headers=h)
    assert r.status_code == 400 and r.json()["detail"]["code"] == "KEY_MISMATCH"
    assert not list((Path(env_ctx["cm"].config.paths.data_dir) / "tls-in").iterdir()), "the key does not stay behind"
    monkeypatch.setattr(sysdiag, "network_status", lambda: {"interfaces": [{"name": "eth0"}]})
    env_ctx["cm"].update_section("system_console", {"allow_remote_network_changes": True})
    body = {"iface": "eth0", "mode": "dhcp", "mode6": "static", "address6": "2001:db8::5", "prefix6": 64, "gateway6": "fe80::1"}
    helper["answers"]["net.apply"] = HelperResult(0, "{}", "")
    assert c.post("/api/admin/system/network/apply", json=body, headers=h).status_code == 200
    assert helper["calls"][-1][1] == ["eth0", "dhcp", "-", "-", "-", "90", "static", "2001:db8::5/64", "fe80::1"]
    r = c.post("/api/admin/system/network/wifi", json={"iface": "wlan0", "ssid": "Office", "password": "secret-pass"}, headers=h)
    assert r.status_code == 200 and helper["calls"][-1] == ("net.wifi", ["wlan0", b"Office".hex(), "90"], "secret-pass")
    assert all("secret-pass" not in (a.details_json or "") for a in _audits("system.network_changed"))


def _permissive(helper):
    def fake(op, args=None, timeout=60, stdin=None):
        helper["calls"].append((op, list(args or []), stdin))
        return helper["answers"].get(op, HelperResult(0, "{}", ""))

    return fake


def test_helper_refuses_other_shapes():
    d = _load("helperd217b", BIN / "kiosk-mav-helperd")
    ok = "kmav-k-20261226-023000.tar.gz"
    for op, args, stdin in (("backup.export", ["../x"], "pw"), ("backup.export", [ok], None), ("backup.delete", ["/etc/passwd"], None),
                            ("backup.restore", ["/etc/shadow"], "x"), ("sys.upgrade", ["/tmp/x.tar.gz"], None), ("tls.install", ["/etc/shadow"], None),
                            ("host.hostname", ["a;b"], None), ("host.ntp", ["$(x)"], None), ("host.clock", ["now"], None),
                            ("net.wifi", ["wlan0", "zz", "90"], "pw"), ("net.apply", ["eth0", "dhcp", "-", "-", "-", "90", "x", "-", "-"], None),
                            ("net.apply", ["eth0", "dhcp", "-", "-", "-", "90", "auto"], None), ("tls.csr", ["a b"], None)):
        assert d.check_request(op, args, stdin), (op, args)
    assert d.check_request("backup.export", [ok], "pw") is None and d.check_request("net.wifi", ["wlan0", "41", "90"], "") is None


def test_new_tools_are_installed_checked_and_removed():
    tools = ("kiosk-mav-release", "kiosk-mav-backup", "kiosk-mav-host")
    for f in ("system/deploy/install-system.sh", "system/deploy/upgrade.sh", "uninstall.sh", "system/bin/kiosk-mav-ctl", "backend/app/hardening.py"):
        text = (ROOT / f).read_text()
        assert all(t in text for t in tools), f
    assert shutil.which("bash")


def test_kiosk_browser_opens_the_sso_server_only_when_allowed(tmp_path):
    """37: the allow-list is made by the script's own Python block."""
    import json

    body = (ROOT / "system/kiosk/kiosk-mav-kiosk").read_text()
    code = re.search(r"<<'PY'\n(import json, sys\nfrom urllib.*?)\nPY\n", body, re.S)
    assert code
    def allowed(sites):
        out = subprocess.run([sys.executable, "-", str(ROOT / "system/kiosk/chromium-policy.json"), "http://127.0.0.1:8440/", sites],
                             input=code.group(1), capture_output=True, text=True, check=True).stdout
        pol = json.loads(out)
        assert pol["URLBlocklist"][0] == "*"
        return pol["URLAllowlist"]

    own = ["http://127.0.0.1:8440", "http://localhost:8440", "about:blank"]
    assert allowed("") == own
    assert allowed("https://sso.corp https://login.corp:8443") == own[:2] + ["https://sso.corp", "https://login.corp:8443", "about:blank"]
    # an address is only a host (no path, no wildcard), and an upgrade ("enable" without the option) keeps it
    rule = re.search(r'\[\[ "\$2" =~ (\^https\S+) \]\]', body).group(1)
    ok = lambda v: subprocess.run(["bash", "-c", f'[[ "$1" =~ {rule} ]]', "x", v]).returncode == 0  # noqa: E731
    assert ok("https://sso.corp") and ok("https://sso.corp:8443/")
    assert not any(ok(v) for v in ("http://sso.corp", "https://*", "https://sso.corp/x", 'https://a" b', "*"))
    keep = re.search(r"sed -n '(s/\^SSO_SITES[^']+)'", body).group(1)
    (tmp_path / "kiosk.conf").write_text('TOUCH=1\nSSO_SITES="https://sso.corp https://login.corp:8443"\n')
    assert subprocess.run(["sed", "-n", keep, str(tmp_path / "kiosk.conf")], capture_output=True, text=True).stdout.strip() \
        == "https://sso.corp https://login.corp:8443"


# ------------------------------------------------------------------ found by a real installation in a virtual machine
@pytest.mark.parametrize("ipv6", [True, False])
def test_the_web_page_also_starts_where_ipv6_is_switched_off(tmp_path, ipv6):
    """nginx refuses the whole configuration for one "[::]" line when the kernel has no IPv6."""
    script = (ROOT / "system/deploy/install-system.sh").read_text()
    start = script.index("  # 2.17: with IPv6 switched off")
    block = script[start:script.index("  if nginx -t", start)]
    site, agent, marker = tmp_path / "site", tmp_path / "agent", tmp_path / "if_inet6"
    site.write_text((ROOT / "system/nginx/kiosk-mav.conf").read_text())
    agent.write_text((ROOT / "system/nginx/kiosk-mav-agent.conf").read_text())
    if ipv6:
        marker.write_text("")
    subprocess.run(["bash", "-euc", f'say() {{ :; }}; site="{site}"; agent="{agent}"\n{block}'], check=True,
                   env={**os.environ, "KIOSK_MAV_IF_INET6": str(marker)})
    for f in (site, agent):
        assert ("listen [::]:" in f.read_text()) is ipv6
        assert re.search(r"^\s*listen \d+", f.read_text(), re.M), "IPv4 stays"


def test_the_installer_says_running_only_when_it_is(monkeypatch, capsys):
    from types import SimpleNamespace

    from wizard import installer

    monkeypatch.setattr(installer.shutil, "which", lambda name: "/usr/sbin/nginx")
    monkeypatch.setattr(installer.time, "sleep", lambda s: None)
    monkeypatch.setattr(installer, "run_cmd", lambda cmd, **kw: SimpleNamespace(returncode=0, stdout="the reason", stderr=""))

    monkeypatch.setattr(installer, "answers", lambda url: True)
    installer.wait_until_running(1)
    assert "are running" in capsys.readouterr().out

    for up, says in ((lambda url: False, "service does not start"), (lambda url: "8440" in url, "web page (nginx) does not answer")):
        monkeypatch.setattr(installer, "answers", up)
        with pytest.raises(SystemExit):
            installer.wait_until_running(0.05)
        out = " ".join(capsys.readouterr().out.split())
        assert says in out and "the reason" in out and "are running" not in out


@pytest.mark.parametrize("state, runs", [("enabled", True), ("", True), ("disabled", False), ("masked", False)])
def test_an_upgrade_leaves_usbguard_off_where_it_was_switched_off(tmp_path, state, runs):
    script = (ROOT / "system/deploy/install-system.sh").read_text()
    start = script.index('  case "$(systemctl is-enabled usbguard.service')
    block = script[start:script.index("  esac\n", start) + 7].replace("/usr/local/sbin/kiosk-mav-usbguard-policy", "policy")
    ran = tmp_path / "ran"
    out = subprocess.run(["bash", "-euc", f'say() {{ echo "$*"; }}; systemctl() {{ echo "{state}"; [ "{state}" = enabled ]; }}; '
                                          f'policy() {{ touch "{ran}"; }}\n{block}'], check=True, capture_output=True, text=True).stdout
    assert ran.exists() is runs
    assert ("stays off" in out) is not runs


def test_without_usbguard_means_really_off(monkeypatch, tmp_path):
    from types import SimpleNamespace

    from wizard import installer

    calls = []
    monkeypatch.setattr(installer.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(installer.shutil, "copy2", lambda *a: None)
    monkeypatch.setattr(installer, "run_cmd", lambda cmd, **kw: calls.append(cmd) or SimpleNamespace(returncode=0, stdout="", stderr=""))
    installer.base_usb_and_screen(SimpleNamespace(no_usbguard=True, kiosk_screen=False))
    assert ["systemctl", "disable", "--now", "usbguard.service"] in calls


def test_the_first_certificate_is_made_even_when_nginx_has_another_fault(host):
    """A fresh computer without IPv6: nginx's own default site fails, and no certificate was ever made."""
    for f in ("kiosk-mav.crt", "kiosk-mav.key"):
        (host["tls"] / f).unlink(missing_ok=True)
    r = host["run"]("tls", "self-signed", KMAV_HOST_FAIL="nginx")
    assert r.returncode == 0, r.stderr
    assert (host["tls"] / "kiosk-mav.crt").exists() and (host["tls"] / "kiosk-mav.key").exists()


def test_a_local_destination_says_why_it_cannot_be_written(tmp_path, monkeypatch):
    import errno

    from backend.app.storage.local import LocalStorageDriver

    unit = (ROOT / "system/systemd/kiosk-mav.service").read_text()
    assert "ReadWritePaths=-/srv -/mnt" in unit and "ProtectSystem=strict" in unit
    drv = LocalStorageDriver("a", {"base_path": str(tmp_path / "a")})
    assert drv.test_connection()["ok"]
    for code, says in ((errno.EROFS, "under /srv, /mnt"), (errno.EACCES, "chown kiosk-mav:")):
        def refuse(self, *a, _c=code, **k):
            raise OSError(_c, "x")

        monkeypatch.setattr(Path, "write_bytes", refuse)
        got = drv.test_connection()
        assert not got["ok"] and says in got["message"]


def test_the_uninstaller_keeps_delivered_files(tmp_path):
    data, out = tmp_path / "data", tmp_path / "out"
    (data / "archive/2026").mkdir(parents=True)
    (data / "archive/2026/a.txt").write_text("news")
    (data / "quarantine").mkdir()
    (data / "quarantine/x").write_text("virus")
    with sqlite3.connect(data / "kiosk_mav.db") as db:
        db.execute("create table storage_destinations (name, driver, config_json)")
        db.executemany("insert into storage_destinations values (?,?,?)", [
            ("Archive", "local", json.dumps({"base_path": str(data / "archive")})), ("Outside", "local", '{"base_path": "/srv/else"}'),
            ("Odd", "local", json.dumps({"base_path": str(data / "quarantine")})), ("Empty", "local", "{}"), ("NAS", "smb", "{}")])
    script = (ROOT / "uninstall.sh").read_text()
    start = script.index('DATA="${KIOSK_MAV_DATA')
    block = script[start:script.index("# ----", start)]
    r = subprocess.run(["bash", "-uc", f'TS=1; step() {{ :; }}\n{block}'], capture_output=True, text=True,
                       env={**os.environ, "KIOSK_MAV_DATA": str(data), "KIOSK_MAV_DELIVERED": str(out)})
    assert r.returncode == 0, r.stderr
    assert (out / "archive/2026/a.txt").read_text() == "news" and "Archive" in r.stdout
    assert (data / "quarantine/x").exists() and [p.name for p in out.iterdir()] == ["archive"]
