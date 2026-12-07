"""2.3.3: ClamAV updates on a kiosk the ClamAV CDN refuses (HTTP 403/429, e.g. from Iran).

* freshclam exits 0 while on the CDN's cool-down; the helper now reports it (exit 30, KMAV-CDN-BLOCKED) and the
  backend says what happened and what to do instead of "update done but the engine is not healthy";
* a company-mirror run clears the cool-down the CDN left in freshclam.dat;
* clamd's "COMMAND UNAVAILABLE" (EnableVersionCommand no) is no longer shown as the database version; the version
  and the signature age come from the database files' own headers;
* the official, Talos-signed .cvd files can be installed from the panel without an organisation key.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app import privileged
from backend.app.privileged import HelperResult
from backend.app.scanners import updates
from backend.app.scanners.clamav_scanner import ClamAvScanner
from tests.test_kiosk_mav import _login

ROOT = Path(__file__).resolve().parents[1]

COOLDOWN_LOG = """Sat Dec  5 11:22:19 2026 -> ClamAV update process started at Sat Dec  5 11:22:19 2026
WARNING: Sat Dec  5 11:22:21 2026 -> FreshClam previously received error code 429 or 403 from the ClamAV Content Delivery Network (CDN).
Sat Dec  5 11:22:21 2026 -> This means that you have been rate limited or blocked by the CDN.
WARNING: Sat Dec  5 11:22:21 2026 -> You are still on cool-down until after: 2026-12-06 08:03:11
"""


def _cvd(path: Path, version: int, built: datetime, name="daily") -> Path:
    head = f"ClamAV-VDB:{built.strftime('%d %b %Y %H-%M %z')}:{version}:2071234:90:abc:dsig:talos:{int(built.timestamp())}"
    path.write_bytes(head.encode().ljust(512, b" ") + b"\x1f\x8b" + b"\0" * 64)
    return path


def _engine(client: TestClient, hdr, db_dir: Path | None = None) -> int:
    cfg = {"db_dir": str(db_dir)} if db_dir else {}
    r = client.post("/api/scanners", headers=hdr, json={"name": "ClamAV Daemon", "engine_type": "clamav", "enabled": True,
                                                        "required": True, "config": cfg})
    assert r.status_code == 200, r.text
    return r.json()["id"]


# ------------------------------------------------------------------------------------------ backend
def test_cooldown_output_is_recognised():
    k = updates.classify_output("clamav", True, COOLDOWN_LOG)  # freshclam's exit 0 alone is not trusted
    assert k == {} or k["code"] == "cdn_blocked"
    k = updates.classify_output("clamav", False, COOLDOWN_LOG + "KMAV-CDN-BLOCKED vendor\nKMAV-COOLDOWN-UNTIL 2026-12-06 08:03:11\n")
    assert k["code"] == "cdn_blocked" and k["until"] == "2026-12-06 08:03:11"
    assert "(آینه)" in k["message"] and "ایران" in k["message"]
    k = updates.classify_output("clamav", False, "Downloading...\nKMAV-CDN-BLOCKED mirror\n")
    assert k["code"] == "mirror_refused"
    assert updates.classify_output("clamav", True, "Cool-down expired, ok to try again.\ndaily.cld updated") == {}
    assert updates.classify_output("clamav", False, "Can't connect to port 443") == {}
    assert updates.classify_output("kesl", False, COOLDOWN_LOG) == {}


def test_blocked_update_is_reported_as_blocked(env_ctx, monkeypatch):
    client: TestClient = env_ctx["client"]
    hdr = _login(client, "admin", "AdminPass123!")
    eid = _engine(client, hdr)

    def fake(op, args, timeout=60, stdin=None):
        return HelperResult(30, COOLDOWN_LOG + "KMAV-CDN-BLOCKED vendor\nKMAV-COOLDOWN-UNTIL 2026-12-06 08:03:11\n", "")

    monkeypatch.setattr(privileged, "run_privileged", fake)
    r = client.post(f"/api/scanners/{eid}/update-db", headers=hdr).json()
    assert r["ok"] is False and r["ran"] is False
    assert r["code"] == "cdn_blocked" and r["cooldown_until"] == "2026-12-06 08:03:11"
    assert "انجام شد ولی" not in r["message"]
    assert "cool-down until after" in r["output"]  # the whole log, not cut after 1000 characters
    eng = next(e for e in client.get("/api/scanners", headers=hdr).json() if e["id"] == eid)
    assert eng["update"]["last_result"]["code"] == "cdn_blocked"
    assert eng["update"]["accepts_cvd"] is True


def test_update_that_ran_but_left_the_engine_unhealthy_says_so(env_ctx, monkeypatch):
    client: TestClient = env_ctx["client"]
    hdr = _login(client, "admin", "AdminPass123!")
    eid = _engine(client, hdr)
    monkeypatch.setattr(privileged, "run_privileged", lambda op, args, timeout=60, stdin=None: HelperResult(0, "daily.cld is up to date", ""))
    r = client.post(f"/api/scanners/{eid}/update-db", headers=hdr).json()
    assert r["ran"] is True and r["ok"] is False and r["code"] == ""
    assert r["message"].startswith("به‌روزرسانی انجام شد ولی آنتی‌ویروس هنوز آماده نیست")


class _FakeSock:
    def __init__(self, reply: bytes):
        self.reply = reply

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def sendall(self, data):
        pass

    def recv(self, n):
        return self.reply


def _scanner(db: Path, reply: bytes, max_age=72) -> ClamAvScanner:
    s = ClamAvScanner(engine_id=1, name="ClamAV", engine_type="clamav", config={"db_dir": str(db), "mode": "socket"},
                      required=True, max_file_size_mb=0, oversize_policy="skip", timeout_seconds=5, max_db_age_hours=max_age)
    s._connect_clamd = lambda: _FakeSock(reply)  # type: ignore[method-assign]
    return s


def test_command_unavailable_is_not_shown_as_the_version(tmp_path):
    db = tmp_path / "clamav"
    db.mkdir()
    built = datetime.now(timezone.utc) - timedelta(hours=5)
    _cvd(db / "daily.cld", 27850, built)
    _cvd(db / "main.cvd", 62, built - timedelta(days=300), "main")
    s = _scanner(db, b"COMMAND UNAVAILABLE\0")
    version, dt, age = s._db_freshness()
    assert "COMMAND UNAVAILABLE" not in version
    assert version.startswith("ClamAV DB/27850/")
    assert abs(age - 5) < 0.1
    s2 = _scanner(db, b"ClamAV 1.4.3/27850/Sat Dec  5 07:00:00 2026\0")
    assert s2._db_freshness()[0].startswith("ClamAV 1.4.3/")


def test_age_comes_from_the_signatures_not_the_file_time(tmp_path):
    db = tmp_path / "clamav"
    db.mkdir()
    old = datetime.now(timezone.utc) - timedelta(hours=73)
    f = _cvd(db / "daily.cvd", 27800, old)
    os.utime(f, (time.time(), time.time()))  # copied just now
    s = _scanner(db, b"COMMAND UNAVAILABLE\0")
    s.check_health = ClamAvScanner.check_health.__get__(s)  # type: ignore[method-assign]
    s._connect_clamd = lambda: _FakeSock(b"PONG\0")  # type: ignore[method-assign]
    h = s.check_health()
    assert not h.healthy and "database is stale" in h.message and "> 72h limit" in h.message


def test_cvd_upload_checks_name_header_and_version(env_ctx, monkeypatch):
    client: TestClient = env_ctx["client"]
    tmp: Path = env_ctx["tmp_path"]
    hdr = _login(client, "admin", "AdminPass123!")
    db = tmp / "clamdb"
    db.mkdir()
    now = datetime.now(timezone.utc)
    _cvd(db / "daily.cld", 27850, now - timedelta(hours=80))
    eid = _engine(client, hdr, db)
    seen: list[tuple[list[str], list[str]]] = []

    def fake(op, args, timeout=60, stdin=None):
        staged = Path(args[2]) if len(args) > 2 else None
        seen.append((list(args), sorted(p.name for p in staged.iterdir()) if staged else []))
        return HelperResult(0, "", "")

    monkeypatch.setattr(privileged, "run_privileged", fake)

    def up(*files):
        return client.post(f"/api/scanners/{eid}/update-cvd", headers=hdr,
                           files=[("files", (n, b, "application/octet-stream")) for n, b in files])

    src = tmp / "src"
    src.mkdir()
    new_daily = _cvd(src / "daily.cvd", 27900, now - timedelta(hours=2)).read_bytes()
    main = _cvd(src / "main.cvd", 62, now - timedelta(days=200), "main").read_bytes()
    old_daily = _cvd(src / "old.cvd", 27000, now - timedelta(days=30)).read_bytes()

    r = up(("daily.cld", new_daily))
    assert r.status_code == 400 and "امضای دیجیتال" in r.json()["detail"]
    r = up(("daily.cvd", b"not a database" * 50))
    assert r.status_code == 400 and "خراب" in r.json()["detail"]
    r = up(("../../etc/passwd.cvd", new_daily))
    assert r.status_code in (200, 400)  # the path is dropped: only the base name is ever used
    seen.clear()
    r = up(("daily.cvd", old_daily))
    assert r.status_code == 400 and "قدیمی‌تر" in r.json()["detail"]
    assert not seen

    r = up(("daily.cvd", new_daily), ("main.cvd", main))
    assert r.status_code == 200, r.text
    args, names = seen[-1]
    assert args[:2] == ["clamav", "--from-dir"] and names == ["daily.cvd", "main.cvd"]
    assert Path(args[2]).parent == updates.pack_root() / "clamav"
    assert not Path(args[2]).exists()  # staged copy removed after the helper copied it
    eng = next(e for e in client.get("/api/scanners", headers=hdr).json() if e["id"] == eid)
    assert {f["file"] for f in eng["update"]["last_cvd"]["files"]} == {"daily.cvd", "main.cvd"}
    logs = client.get("/api/admin/audit-logs?limit=100", headers=hdr).text
    assert "scanner.update_cvd_applied" in logs and "scanner.update_cvd_rejected" in logs


def test_overview_lists_engines_held_back_by_an_old_database(env_ctx):
    from backend.app.db import ScannerEngine, get_session_factory

    client: TestClient = env_ctx["client"]
    hdr = _login(client, "admin", "AdminPass123!")
    eid = _engine(client, hdr)
    db = get_session_factory()()
    row = db.get(ScannerEngine, eid)
    row.last_health_status = "degraded"
    row.last_health_message = "ClamAV database is stale (72.8h old > 72h limit)"
    db.commit()
    db.close()
    o = client.get("/api/admin/overview", headers=hdr).json()
    assert {"id": eid, "name": "ClamAV Daemon", "required": True} in o["scanners_stale"]


# ------------------------------------------------------------------------------------------ helper
# 2.8.1: the fake freshclam is confined like the real one on Ubuntu (AppArmor profile usr.bin.freshclam, enforced):
# it may read a config only under /etc/clamav (here $KIOSK_MAV_CLAMAV_CONF) or the database folder
# (/var/lib/clamav/**, here $KIOSK_MAV_CLAMAV_DB). A config anywhere else (2.6-2.8.0 used /run) fails exactly as
# on a real kiosk: "ERROR: Can't open/parse the config file ..." and exit 2. "--version" only parses the config.
# With REAL_FRESHCLAM set, the real freshclam also parses every config the helper hands over.
FAKE_PRELUDE = r'''for a in "$@"; do case $a in --config-file=*) CONF=${a#--config-file=};; esac; done
if [[ -n "${CONF:-}" ]]; then
  case "$CONF" in
    "$KIOSK_MAV_CLAMAV_CONF"/*.conf|"$KIOSK_MAV_CLAMAV_DB"/*) ;;
    *) echo "ERROR: Can't open/parse the config file $CONF"; exit 2 ;;
  esac
  [[ -r "$CONF" ]] || { echo "ERROR: Can't open/parse the config file $CONF"; exit 2; }
  n=0; while IFS= read -r line || [[ -n "$line" ]]; do n=$((n+1))
    [[ -z "${line//[[:space:]]/}" || "$line" =~ ^[[:space:]]*# ]] && continue
    [[ "$line" =~ ^[A-Za-z]+[[:space:]]+[^[:space:]] ]] || { echo "ERROR: Parse error at $CONF:$n: Unknown option ${line%% *}"; echo "ERROR: Can't open/parse the config file $CONF"; exit 2; }
  done < "$CONF"
  if [[ -n "${REAL_FRESHCLAM:-}" ]]; then
    out=$("$REAL_FRESHCLAM" --config-file="$CONF" --version 2>&1)
    grep -q "Can't open/parse" <<<"$out" && { echo "$out"; exit 2; }
  fi
fi
for a in "$@"; do [[ "$a" == --version ]] && { echo "ClamAV 1.5.4"; exit 0; }; done
DBDIR=$(sed -n 's/^DatabaseDirectory //p' "${CONF:-/dev/null}" | tail -1)
'''
# 2.6: a fake clamd behind clamdscan: it "loads" whatever database current/ points at (its daily version is in the
# --version reply), catches the EICAR string unless the database holds the word NOEICAR, and fails to reload a
# database that holds BADRELOAD (it keeps the old one, as clamd does).
FAKE_CLAMDSCAN = r'''DB="$KIOSK_MAV_CLAMAV_DB/current"
case "${1:-}" in
  --reload) exit 0 ;;
  --version) { [[ -e "$KIOSK_MAV_CLAMAV_DB/STUCK" ]] || grep -qs BADRELOAD "$DB"/*; } && { echo "ClamAV 1.0.5/1/Mon Dec  7 04:10:00 2026"; exit 0; }; v=$(head -c 512 "$DB/daily.cvd" 2>/dev/null | tr -d '\0' | awk -F: '{print $3}'); echo "ClamAV 1.0.5/${v:-0}/Mon Dec  7 04:10:00 2026"; exit 0 ;;
  --no-summary) data=$(cat); if [[ "$data" == *EICAR-STANDARD* ]]; then grep -qs NOEICAR "$DB"/* && { echo "stdin: OK"; exit 0; }; echo "stdin: Eicar-Signature FOUND"; exit 1; fi; echo "stdin: OK"; exit 0 ;;
esac
exit 0
'''


def cvd(version: int, extra: bytes = b"") -> bytes:
    head = f"ClamAV-VDB:06 Dec 2026 04-10 +0000:{version}:100:90:x:y:z:1796530200".encode()
    return head + b"\0" * (512 - len(head)) + extra


def _run_helper(tmp: Path, freshclam_script: str, *args: str, mem_kb: int = 16_000_000,
                extra_env: dict[str, str] | None = None) -> tuple[int, str, Path]:
    """Runs a copy of kiosk-mav-av-update with fake freshclam/systemctl/clamdscan/sigtool first in PATH."""
    bin_dir = tmp / "bin"
    bin_dir.mkdir(exist_ok=True)
    fakes = {"freshclam": FAKE_PRELUDE + freshclam_script, "systemctl": "exit 0", "clamdscan": FAKE_CLAMDSCAN,
             "sigtool": 'grep -qs CORRUPT "${2:-}" && exit 1; exit 0', "chown": "exit 0"}
    for name, body in fakes.items():
        p = bin_dir / name
        p.write_text("#!/usr/bin/env bash\n" + body + "\n")
        p.chmod(0o755)
    db = tmp / "clamdb"
    db.mkdir(exist_ok=True)
    etc = tmp / "etc-clamav"
    etc.mkdir(exist_ok=True)
    if not (etc / "freshclam.conf").exists():
        (etc / "freshclam.conf").write_text("DatabaseMirror database.clamav.net\nDatabaseDirectory /var/lib/clamav\nNotifyClamd /etc/clamav/clamd.conf\n")
        (etc / "clamd.conf").write_text("LocalSocket /var/run/clamav/clamd.ctl\nDatabaseDirectory /var/lib/clamav\n")
    (tmp / "meminfo").write_text(f"MemTotal:       {mem_kb} kB\n")
    src = (ROOT / "system/bin/kiosk-mav-av-update").read_text()
    src = src.replace("export PATH=/usr/sbin:/usr/bin:/sbin:/bin", f"export PATH={bin_dir}:/usr/sbin:/usr/bin:/sbin:/bin")
    # 2.8.1: the freshclam config path is NOT rewritten any more (that hid the /run bug); only the lock is
    src = src.replace("/run/kiosk-mav-av-update.lock", f"{tmp}/lock")
    script = tmp / "av-update"
    script.write_text(src)
    script.chmod(0o755)
    env = dict(os.environ, KIOSK_MAV_CLAMAV_DB=str(db), KIOSK_MAV_CLAMAV_CONF=str(etc), KIOSK_MAV_MEMINFO=str(tmp / "meminfo"),
               KIOSK_MAV_VERIFY_WAIT="4", KIOSK_MAV_AVPACK_ROOT=str(tmp / "av-packs"), **(extra_env or {}))
    p = subprocess.run([str(script), *args], capture_output=True, text=True, env=env, timeout=60)
    return p.returncode, p.stdout + p.stderr, db


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_helper_reports_the_cdn_cooldown_instead_of_success(tmp_path):
    log = COOLDOWN_LOG.replace("\n", "\\n")
    rc, out, _ = _run_helper(tmp_path, f'printf "{log}"; exit 0', "clamav")
    assert rc == 30
    assert "KMAV-CDN-BLOCKED vendor" in out and "KMAV-COOLDOWN-UNTIL 2026-12-06 08:03:11" in out


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_helper_succeeds_normally_and_ignores_an_expired_cooldown(tmp_path):
    rc, out, _ = _run_helper(tmp_path, 'echo "Cool-down expired, ok to try again."; echo "daily.cld updated"; exit 0', "clamav")
    assert rc == 0 and "KMAV-CDN-BLOCKED" not in out


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_mirror_run_clears_the_cdn_cooldown_once(tmp_path):
    # first call: still on the CDN's cool-down; after freshclam.dat is gone it works
    log = COOLDOWN_LOG.replace("\n", "\\n")
    script = f'''if [[ -e "$DBDIR/freshclam.dat" ]]; then printf "{log}"; exit 0; fi
echo "daily.cvd updated from mirror"; exit 0'''
    (tmp_path / "clamdb").mkdir()
    (tmp_path / "clamdb" / "freshclam.dat").write_bytes(b"x")
    rc, out, db = _run_helper(tmp_path, script, "clamav", "--mirror", "http://av-mirror.corp.local/clamav")
    assert rc == 0, out
    assert "clearing the ClamAV CDN cool-down" in out and "updated from mirror" in out
    # 2.6: the mirror wrote into the other slot, which is now the active one, without the CDN's cool-down file
    assert not (db / "current" / "freshclam.dat").exists() and (db / "slot-a" / "freshclam.dat").exists()
    # a mirror that itself answers 403 is reported as the mirror refusing
    rc, out, _ = _run_helper(tmp_path, 'echo "WARNING: Received error code 403"; exit 0', "clamav", "--mirror", "http://m.corp/c")
    assert rc == 30 and "KMAV-CDN-BLOCKED mirror" in out


def test_nginx_lets_av_update_uploads_through():
    conf = (ROOT / "system/nginx/kiosk-mav.conf").read_text()
    m = re.search(r"location ~ (\S+) \{([^}]*)\}", conf[conf.index("update-(pack|cvd)") - 40:])
    assert m and "client_max_body_size 3g" in m.group(2)
    big = re.compile(m.group(1))
    # 2.5: the central console's package uploads share the same large-body location
    for path in ("/api/scanners/3/update-pack", "/api/scanners/3/update-cvd",
                 "/api/central/updates/clamav/cvd", "/api/central/updates/kaspersky/pack"):
        assert big.match(path), path
    assert not big.match("/api/scanners/3/update-pack/x") and not big.match("/api/central/devices")
    assert "client_max_body_size 2m" in conf  # everything else stays small


def test_guide_explains_the_cdn_block_to_admins_only():
    admin = (ROOT / "backend/app/admin_guide.js").read_text()
    public = (ROOT / "frontend/guide.js").read_text()
    for sid in ("p-clamav-cdn", "p-stale-db"):
        assert f'id: "{sid}"' in admin and sid not in public
    assert "cvdupdate" in admin and "main.cvd" in admin and "COMMAND UNAVAILABLE" in admin
