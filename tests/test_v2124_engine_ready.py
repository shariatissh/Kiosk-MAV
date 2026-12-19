# ruff: noqa: F811  (pytest fixtures imported from test_v26_engine_packs)
"""2.12.4: an engine that has just (re)started must prove itself on a clean test file before its first verdict counts.
Found on the test kiosk: about two minutes after a reboot Kaspersky called a clean file "infected" while still
loading. Until the probe comes back clean the scan is an error ("still starting", fail-closed), never a quarantine."""

from __future__ import annotations

import os
from collections.abc import Iterator
from typing import Any

from backend.app.scanners import pack_scanner
from backend.app.scanners.base import ScanVerdict
from tests.test_v26_engine_packs import FakeDriver, _file, _scanner, _serve_at, pack_env, signer  # noqa: F401


class WarmingDriver(FakeDriver):
    """Calls everything infected for its first `cold` scans, like an engine still loading its database."""

    def __init__(self, cold: int) -> None:
        super().__init__()
        self.cold = cold
        self.seen: list[bytes] = []

    def scan_stream(self, chunks: Iterator[bytes], size: int) -> dict[str, Any]:
        data = b"".join(chunks)
        self.seen.append(data)
        if len(self.seen) <= self.cold:
            return {"verdict": "infected", "threat": "HEUR:Loading", "db_version": "42"}
        return super().scan_stream(iter([data]), size)


def _reset(monkeypatch, wait: float, retry: float = 0.01) -> None:
    monkeypatch.setattr(pack_scanner, "_PROVEN", {})
    monkeypatch.setattr(pack_scanner, "READY_WAIT_SECONDS", wait)
    monkeypatch.setattr(pack_scanner, "READY_RETRY_SECONDS", retry)


def test_waits_until_a_clean_probe_comes_back_clean(tmp_path, pack_env, monkeypatch):
    _reset(monkeypatch, wait=5)
    m = pack_env["install"]()
    drv = WarmingDriver(cold=3)
    srv = _serve_at(os.path.join(pack_env["sockdir"], "fake-av.sock"), drv, m, digest="")
    try:
        r = _scanner("host").scan_file(_file(tmp_path, "photo.jpg", b"user data"))
        assert r.verdict == ScanVerdict.CLEAN
        # 3 wrong probes + 1 good probe, then the user's file
        assert len(drv.seen) == 5 and drv.seen[-1] == b"user data"
        assert all(s == pack_scanner._PROBE for s in drv.seen[:4])
        # proven: the next scan goes straight to the engine
        _scanner("host").scan_file(_file(tmp_path, "b.txt", b"more"))
        assert len(drv.seen) == 6
    finally:
        srv.shutdown()
        srv.server_close()


def test_still_loading_is_an_error_not_infected(tmp_path, pack_env, monkeypatch):
    _reset(monkeypatch, wait=0.05)
    m = pack_env["install"]()
    drv = WarmingDriver(cold=10_000)
    srv = _serve_at(os.path.join(pack_env["sockdir"], "fake-av.sock"), drv, m, digest="")
    try:
        s = _scanner("host")
        r = s.scan_file(_file(tmp_path, "photo.jpg", b"user data"))
        assert r.verdict == ScanVerdict.ERROR and "still starting" in r.details
        assert b"user data" not in drv.seen  # the user's file never reached the not-ready engine
        out = s.scan_batch([_file(tmp_path, "x.txt", b"x")])
        if out is not None:  # engines without group scanning fall back to scan_file
            assert all(o.verdict == ScanVerdict.ERROR for o in out)
    finally:
        srv.shutdown()
        srv.server_close()


def test_a_restarted_engine_is_probed_again(tmp_path, pack_env, monkeypatch):
    _reset(monkeypatch, wait=5)
    m = pack_env["install"]()
    path = os.path.join(pack_env["sockdir"], "fake-av.sock")
    drv = WarmingDriver(cold=0)
    srv = _serve_at(path, drv, m, digest="")
    _scanner("host").scan_file(_file(tmp_path, "a.txt", b"a"))
    assert len(drv.seen) == 2
    srv.shutdown()
    srv.server_close()
    os.unlink(path)
    drv2 = WarmingDriver(cold=1)
    srv = _serve_at(path, drv2, m, digest="")  # new socket = new start
    try:
        assert _scanner("host").scan_file(_file(tmp_path, "b.txt", b"b")).verdict == ScanVerdict.CLEAN
        assert len(drv2.seen) == 3
    finally:
        srv.shutdown()
        srv.server_close()


def test_engine_errors_are_not_delayed(tmp_path, pack_env, monkeypatch):
    _reset(monkeypatch, wait=60, retry=30)
    m = pack_env["install"]()
    srv = _serve_at(os.path.join(pack_env["sockdir"], "fake-av.sock"), FakeDriver("raise"), m, digest="")
    try:
        r = _scanner("host").scan_file(_file(tmp_path, "a.txt", b"a"))
        assert r.verdict == ScanVerdict.ERROR and "still starting" not in r.details
    finally:
        srv.shutdown()
        srv.server_close()
