"""2.11.1: antivirus checks in groups. Measured on the test kiosk (2026-12-14): sending a file to an engine
container takes 0-30 ms, ClamAV and Kaspersky about 70 ms a file, but ESET's command-line scanner (cls) about
5.1 s at every start, whatever the file size and however many files it is given. Files now reach the engines in
groups; an Engine Pack whose shim knows ``scan_batch`` starts its engine once per group, and every file still
gets its own verdict."""

from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path
from typing import Any

import pytest

from backend.app.enginepack import protocol as P
from backend.app.enginepack.client import ShimClient
from backend.app.enginepack.shim import CommandDriver
from backend.app.scanners.base import EICAR_TEST_STRING, ScanVerdict
from tests import test_v26_engine_packs as t26
from tests.test_v26_engine_packs import FakeDriver, _file, _scanner, _serve_at, manifest

# the 2.6 fixtures, shared
pack_env = t26.pack_env
shim_socket = t26.shim_socket
signer = t26.signer

ROOT = Path(__file__).resolve().parents[1]
EICAR = EICAR_TEST_STRING.encode()


def _script(tmp_path: Path, name: str, body: str) -> Path:
    p = tmp_path / name
    p.write_text("#!/usr/bin/python3 -I\n" + body, encoding="utf-8")
    p.chmod(p.stat().st_mode | stat.S_IXUSR)
    return p


def _engine(tmp_path: Path, batch_body: str | None = None) -> tuple[CommandDriver, Path]:
    """A fake command-line engine: every start is counted in ``starts``; EICAR in a file is a detection."""
    starts = tmp_path / "starts"
    starts.write_text("")
    single = _script(tmp_path, "scan1", f"""import sys
open({str(starts)!r}, "a").write("1\\n")
if b"EICAR-STANDARD" in open(sys.argv[1], "rb").read():
    print("FOUND: Eicar"); sys.exit(1)
sys.exit(0)
""")
    batch = None
    if batch_body is not None:
        batch = _script(tmp_path, "scanN", f"""import sys
open({str(starts)!r}, "a").write("N\\n")
paths = sys.argv[2:]
""" + batch_body)
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    drv = CommandDriver([str(single), "{path}"], {0}, {1}, str(scratch), threat_regex=r"FOUND: (\S+)",
                        batch_argv=[str(batch), "--batch", "{paths}"] if batch else None)
    return drv, starts


EXACT = """bad = [p for p in paths if b"EICAR-STANDARD" in open(p, "rb").read()]
for p in bad:
    print("MATCH\\t" + p + "\\tEicar-Test")
sys.exit(1 if bad else 0)
"""


def _batch(sock: str, tmp_path: Path, payloads: list[bytes]) -> list[dict[str, Any]]:
    paths = [_file(tmp_path, f"in{i}.txt", d) for i, d in enumerate(payloads)]
    return ShimClient(sock, timeout=30).scan_batch(paths)


def test_one_engine_start_for_a_whole_group(tmp_path, shim_socket):
    drv, starts = _engine(tmp_path, EXACT)
    sock = shim_socket(drv, manifest(resources={"memory_mb": 512, "cpus": 1.0, "tmpfs_mb": 64, "max_scan_mb": 64,
                                                 "concurrency": 1}))
    res = _batch(sock, tmp_path, [b"a", b"b" * 300_000, b"", b"d"])
    assert [r["verdict"] for r in res] == ["clean"] * 4 and {r["mode"] for r in res} == {"batch"}
    assert starts.read_text().split() == ["N"]  # one start, not four
    # a detection is given to exactly its own file; the others stay clean, still with one start
    starts.write_text("")
    res = _batch(sock, tmp_path, [b"a", EICAR, b"c"])
    assert [r["verdict"] for r in res] == ["clean", "infected", "clean"] and res[1]["threat"] == "Eicar-Test"
    assert starts.read_text().split() == ["N"]
    # the scratch folder is empty again
    assert not any((tmp_path / "scratch").iterdir())


@pytest.mark.parametrize("body", [
    "sys.exit(2)\n",                                      # the adapter is not sure
    "print('MATCH\\t/etc/passwd\\tX'); sys.exit(1)\n",     # a detection on a file it was not given
    "sys.exit(1)\n",                                      # "detected" without saying which file
    "import time; time.sleep(5)\n",                       # hangs: timed out
])
def test_any_doubt_means_every_file_on_its_own(tmp_path, shim_socket, body):
    drv, starts = _engine(tmp_path, body)
    drv.timeout = 2.0
    sock = shim_socket(drv, manifest(resources={"memory_mb": 512, "cpus": 1.0, "tmpfs_mb": 64, "max_scan_mb": 64,
                                                 "concurrency": 1}))
    res = _batch(sock, tmp_path, [b"a", EICAR, b"c"])
    assert [r["verdict"] for r in res] == ["clean", "infected", "clean"] and {r["mode"] for r in res} == {"single"}
    assert starts.read_text().split() == ["N", "1", "1", "1"]


def test_engines_without_a_group_command_scan_each_file(tmp_path, shim_socket):
    drv, starts = _engine(tmp_path, None)
    sock = shim_socket(drv, manifest(resources={"memory_mb": 512, "cpus": 1.0, "tmpfs_mb": 64, "max_scan_mb": 64,
                                                 "concurrency": 1}))
    res = _batch(sock, tmp_path, [b"a", EICAR])
    assert [r["verdict"] for r in res] == ["clean", "infected"] and starts.read_text().split() == ["1", "1"]
    # clamd-like drivers stream each file in turn: nothing on disk, the same exact verdicts
    sock2 = shim_socket(FakeDriver())
    assert [r["verdict"] for r in _batch(sock2, tmp_path, [EICAR, b"x"])] == ["infected", "clean"]


def test_the_shim_announces_the_feature_and_refuses_bad_groups(tmp_path, shim_socket):
    sock = shim_socket(FakeDriver())
    assert "scan_batch" in ShimClient(sock).call("version")["features"]
    with pytest.raises(ValueError):
        ShimClient(sock).call("scan_batch")
    # more than the pack's limit in total: the whole group is an error, never a partial "clean"
    big = [_file(tmp_path, "big1", b"x" * 700_000), _file(tmp_path, "big2", b"x" * 700_000)]
    with pytest.raises(P.ProtocolError):
        ShimClient(sock).scan_batch(big)


def test_pack_scanner_groups_only_when_the_engine_can(tmp_path, pack_env, monkeypatch):
    m = pack_env["install"]()
    drv, starts = _engine(tmp_path, EXACT)
    srv = _serve_at(os.path.join(pack_env["sockdir"], "fake-av.sock"), drv, m, digest="")
    try:
        s = _scanner("host")
        # 2.12.6: the first scan after an engine start is a readiness probe (one start of its own); counted from here
        assert s.scan_file(_file(tmp_path, "warm.txt", b"ok")).verdict == ScanVerdict.CLEAN
        starts.write_text("")
        files = [_file(tmp_path, f"f{i}.txt", EICAR if i == 2 else b"ok") for i in range(5)]
        res = s.scan_many(files)
        assert [r.verdict for r in res] == [ScanVerdict.CLEAN] * 2 + [ScanVerdict.INFECTED] + [ScanVerdict.CLEAN] * 2
        assert all(r.engine_id == 7 and r.engine_name == "Fake pack" for r in res)
        assert starts.read_text().split() == ["N"]
        # an engine image from before 2.11.1 (no "scan_batch" in its version reply): file by file, as before
        from backend.app.scanners import pack_scanner

        pack_scanner._FEATURES.clear()
        monkeypatch.setattr(P, "FEATURES", ())
        starts.write_text("")
        res = s.scan_many(files)
        assert [r.verdict for r in res][2] == ScanVerdict.INFECTED and starts.read_text().split() == ["1"] * 5
    finally:
        srv.shutdown()
        srv.server_close()


def test_a_stopped_engine_is_an_error_for_every_file_of_the_group(tmp_path, pack_env):
    pack_env["install"]()
    res = _scanner("host").scan_many([_file(tmp_path, "a", b"1"), _file(tmp_path, "b", b"2")])
    assert [r.verdict for r in res] == [ScanVerdict.ERROR, ScanVerdict.ERROR]


def test_groups_only_for_engines_that_start_once_per_group(tmp_path, pack_env):
    from backend.app.pipeline.engine import SCAN_GROUP_FILES, _group_files_cap
    from backend.app.scanners.eset_scanner import EsetScanner

    m = pack_env["install"]()
    clamd_like = _serve_at(os.path.join(pack_env["sockdir"], "fake-av.sock"), FakeDriver(), m, digest="")
    try:
        # a shim that only forwards file after file (ClamAV): no groups, nothing waits on the disk
        assert _group_files_cap([_scanner("host")]) == 1
        assert _group_files_cap([]) == 1
        assert _group_files_cap([_scanner("host"), EsetScanner(4, "ESET", "eset", {})]) == SCAN_GROUP_FILES
    finally:
        clamd_like.shutdown()
        clamd_like.server_close()
    from backend.app.scanners import pack_scanner

    pack_scanner._FEATURES.clear()
    drv, _starts = _engine(tmp_path, EXACT)
    one_start = _serve_at(os.path.join(pack_env["sockdir"], "fake-av.sock"), drv, m, digest="")
    try:
        assert _group_files_cap([_scanner("host")]) == SCAN_GROUP_FILES
    finally:
        one_start.shutdown()
        one_start.server_close()


def test_group_byte_limit_follows_free_scratch_space(tmp_path, monkeypatch):
    import shutil as sh

    from backend.app.pipeline import engine

    class U:
        def __init__(self, free: int) -> None:
            self.free, self.total, self.used = free, free * 2, free

    monkeypatch.setattr(sh, "disk_usage", lambda p: U(100 * 1024 ** 3))
    assert engine._group_bytes_cap(tmp_path) == engine.SCAN_GROUP_BYTES
    monkeypatch.setattr(sh, "disk_usage", lambda p: U(400 * 1024 ** 2))
    assert engine._group_bytes_cap(tmp_path) == 100 * 1024 ** 2  # a quarter of what is free
    monkeypatch.setattr(sh, "disk_usage", lambda p: U(10 * 1024 ** 2))
    assert engine._group_bytes_cap(tmp_path) == 16 * 1024 ** 2
    # half of what is left below the policy's scratch limit: 400 MB used of 800 MB, limit 60% -> 80 MB room -> 40 MB
    monkeypatch.setattr(sh, "disk_usage", lambda p: U(400 * 1024 ** 2))
    assert engine._group_bytes_cap(tmp_path, 60) == 40 * 1024 ** 2


def test_multi_engine_groups_keep_every_file_and_engine(tmp_path):
    from backend.app.scanners.base import BaseScanner, EngineHealth, ScanResult
    from backend.app.scanners.registry import scan_files_multi_engine

    class Eng(BaseScanner):
        def scan_file(self, file_path: Path) -> ScanResult:
            if self.engine_id == 3:
                raise RuntimeError("boom")
            bad = EICAR in file_path.read_bytes()
            return ScanResult(self.engine_id, self.name, "x", ScanVerdict.INFECTED if bad else ScanVerdict.CLEAN)

        def check_health(self) -> EngineHealth:
            return EngineHealth(True, "healthy", "")

    files = [_file(tmp_path, "a", b"1"), _file(tmp_path, "b", EICAR)]
    out = scan_files_multi_engine(files, [Eng(2, "two", "x", {}), Eng(1, "one", "x", {}), Eng(3, "three", "x", {})])
    assert [[r.engine_id for r in per] for per in out] == [[1, 2, 3], [1, 2, 3]]
    assert [r.verdict for r in out[1]] == [ScanVerdict.INFECTED, ScanVerdict.INFECTED, ScanVerdict.ERROR]
    assert out[0][2].verdict == ScanVerdict.ERROR and "boom" in out[0][2].details


@pytest.mark.parametrize("limit, expected", [
    ({"SCAN_GROUP_FILES": 2}, [2, 2, 1]),                 # by count
    ({"SCAN_GROUP_SECONDS": -1.0}, [1, 1, 1, 1, 1]),       # copying took "too long": each file closes its group
    ({}, [5]),
    ({"SCAN_GROUP_FIRST_FILES": 1}, [1, 2, 2]),          # 2.12.3: groups grow 1, 2, 4 (only 2 files left)
])
def test_pipeline_sends_groups_to_the_engines(env_ctx, monkeypatch, limit, expected):
    from backend.app.db import TransferSession, get_session_factory
    from backend.app.pipeline import engine
    from backend.app.pipeline.engine import run_transfer_pipeline
    from tests.test_kiosk_mav import _generate_valid_jpeg_bytes, _login

    client = env_ctx["client"]
    hdr = _login(client, "admin", "AdminPass123!")
    assert client.post("/api/scanners", headers=hdr, json={
        "name": "Mock AV", "engine_type": "custom_cli", "enabled": True, "required": True,
        "config": {"binary_path": str(env_ctx["mock_av"]), "args": ["{file_path}"], "clean_exit_codes": [0],
                   "infected_exit_codes": [1], "threat_regex": r"FOUND:\s*(.+)", "health_args": ["--version"]}}).status_code == 200
    for i in range(5):
        (env_ctx["mock_usb"] / f"IMG_{i}.jpg").write_bytes(_generate_valid_jpeg_bytes(f"photo {i}".encode()))
    calls: list[int] = []
    real = engine.scan_files_multi_engine
    for k, v in limit.items():
        monkeypatch.setattr(engine, k, v)
    monkeypatch.setattr(engine, "_group_files_cap", lambda scanners: engine.SCAN_GROUP_FILES)
    monkeypatch.setattr(engine, "scan_files_multi_engine", lambda paths, sc: calls.append(len(paths)) or real(paths, sc))
    db = get_session_factory()()
    db.add(TransferSession(id="TX-GROUPS", username="operator", auth_provider="local", project_name="G",
                           destination_id=env_ctx["dest_id"], status="pending"))
    db.commit()
    db.close()
    run_transfer_pipeline(session_id="TX-GROUPS", username="operator", auth_provider="local", device_id="mock_usb0",
                          destination_id=env_ctx["dest_id"], project_name="G")
    db = get_session_factory()()
    tx = db.query(TransferSession).filter(TransferSession.id == "TX-GROUPS").first()
    assert tx is not None and tx.status == "completed", tx.status_message
    assert tx.clean_files == 5 and calls == expected
    db.close()


def test_groups_start_small_and_grow(tmp_path):
    """2.12.3: the first group is small so verdicts show quickly; each next one doubles up to the caps."""
    from backend.app.pipeline import engine

    big = 256 * 1024 ** 2
    seq = [engine._group_limits(n, engine.SCAN_GROUP_FILES, big) for n in range(6)]
    assert [f for f, _, _ in seq] == [8, 16, 32, 64, 64, 64]
    assert [b // 1024 ** 2 for _, b, _ in seq] == [32, 64, 128, 256, 256, 256]
    assert [s for _, _, s in seq] == [3.0, 6.0, 12.0, 15.0, 15.0, 15.0]
    assert engine._group_limits(0, 1, big)[0] == 1                       # no engine checks groups: one file each
    assert engine._group_limits(5, 64, 20 * 1024 ** 2)[1] == 20 * 1024 ** 2  # the disk limit still wins
    assert engine._group_limits(10 ** 6, 64, big)[0] == 64                  # no overflow on huge transfers


def _eset_adapter(tmp_path: Path, cls_body: str) -> Path:
    """The ESET recipe's scan adapter with cls replaced by a fake that prints what the real cls printed on the
    test kiosk (ECLS 1.6, 2026-12-14)."""
    build = (ROOT / "system" / "engines" / "eset" / "build.sh").read_text(encoding="utf-8")
    m = re.search(r"cat > /usr/local/bin/kmav-scan <<'EOF'\n(.*?)\nEOF\n", build, re.S)
    assert m
    fake = _script(tmp_path, "cls", cls_body)
    src = m.group(1).replace("/opt/eset/efs/sbin/cls/cls", str(fake))
    p = tmp_path / "kmav-scan"
    p.write_text(src, encoding="utf-8")
    p.chmod(0o755)
    return p


CLS = r'''import sys
paths = [a for a in sys.argv[1:] if not a.startswith("--")]
bad = [p for p in paths if b"EICAR-STANDARD" in open(p, "rb").read()]
for p in bad:
    print(f'name="{p}", result="Eicar test file", action="retained", info=""')
print("Scan time: 0 sec")
print(f"Total:   files - {len(paths)}, objects {len(paths)}")
print(f"Detected:  files - {len(bad)}, objects {len(bad)}")
print("Cleaned:   files - 0, objects 0")
sys.exit(50 if bad else 0)
'''


def test_eset_adapter_checks_a_group_with_one_cls_run(tmp_path):
    import subprocess

    ad = _eset_adapter(tmp_path, CLS)
    a, b, e = _file(tmp_path, "a.txt", b"a"), _file(tmp_path, "b.txt", b"b"), _file(tmp_path, "e.com", EICAR)
    r = subprocess.run([str(ad), "--batch", str(a), str(b)], capture_output=True, text=True)
    assert r.returncode == 0
    r = subprocess.run([str(ad), "--batch", str(a), str(e), str(b)], capture_output=True, text=True)
    assert r.returncode == 1 and r.stdout.strip() == f"MATCH\t{e}\tEicar test file"
    # one file, as before
    assert subprocess.run([str(ad), str(a)]).returncode == 0
    r = subprocess.run([str(ad), str(e)], capture_output=True, text=True)
    assert r.returncode == 1 and "MATCH Eicar test file" in r.stdout


@pytest.mark.parametrize("cls_body", [
    # cls counted fewer files than it was given (one was not scanned)
    CLS.replace('files - {len(paths)}', 'files - {len(paths) - 1}'),
    # a detection on a name that is none of the files
    CLS.replace("for p in bad:", "for p in bad + ['/somewhere/else']:"),
    # no totals at all (crashed)
    "import sys; print('error: cannot load modules'); sys.exit(100)\n",
])
def test_eset_adapter_says_unsure_rather_than_clean(tmp_path, cls_body):
    import subprocess

    ad = _eset_adapter(tmp_path, cls_body)
    files = [str(_file(tmp_path, n, d)) for n, d in (("a.txt", b"a"), ("e.com", EICAR), ("c.txt", b"c"))]
    assert subprocess.run([str(ad), "--batch", *files], capture_output=True).returncode == 2


def test_recipes_and_selftest_know_groups():
    eset = json.loads((ROOT / "system" / "engines" / "eset" / "recipe.json").read_text(encoding="utf-8"))
    i = eset["shim_args"].index("--batch-command")
    assert json.loads(eset["shim_args"][i + 1]) == ["/usr/local/bin/kmav-scan", "--batch", "{paths}"]
    tool = (ROOT / "system" / "libexec" / "kiosk-mav-engine").read_text(encoding="utf-8")
    assert '"scan_batch"' in tool and "[a, EICAR, b]" in tool


def test_eset_on_the_kiosk_itself_also_checks_groups_with_one_cls_run(tmp_path, monkeypatch):
    from backend.app.scanners import eset_scanner as es

    starts = tmp_path / "starts"
    starts.write_text("")
    body = CLS.replace("import sys\n", f"import sys\nopen({str(starts)!r}, 'a').write('x\\n')\n", 1)
    fake = _script(tmp_path, "cls", body)
    monkeypatch.setattr(es, "binary_rejection_reason", lambda p: None)
    eng = es.EsetScanner(4, "ESET", "eset", {"binary_path": str(fake)}, timeout_seconds=30)
    files = [_file(tmp_path, "a.jpg", b"a"), _file(tmp_path, "e.com", EICAR), _file(tmp_path, "c.pdf", b"c")]
    res = eng.scan_many(files)
    assert [r.verdict for r in res] == [ScanVerdict.CLEAN, ScanVerdict.INFECTED, ScanVerdict.CLEAN]
    assert res[1].threat_name == "Eicar test file" and starts.read_text().count("x") == 1
    # cls counted fewer files than it was given: no group answer, every file on its own
    fake.write_text("#!/usr/bin/python3 -I\n" + body.replace('files - {len(paths)}', 'files - {len(paths) - 1}'))
    starts.write_text("")
    res = eng.scan_many(files)
    assert starts.read_text().count("x") == 4 and res[1].verdict == ScanVerdict.INFECTED
