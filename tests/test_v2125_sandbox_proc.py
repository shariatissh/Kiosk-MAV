"""2.12.5: the ffprobe sandbox when a fresh /proc cannot be mounted (systemd ProtectKernelTunables on the kiosk).

On the test kiosk every video was rejected with "Invalid or corrupted video container (ffprobe failed): bwrap: Can't
mount proc on /newroot/proc: Operation not permitted": the sandbox check left /proc out, so it passed, while every real
run asked for /proc and failed."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from backend.app import sandbox

FAKE_BWRAP = r'''#!/usr/bin/env python3
import sys
args = sys.argv[1:]
if "--proc" in args and "{mode}" == "noproc":
    sys.stderr.write("bwrap: Can't mount proc on /newroot/proc: Operation not permitted\n")
    sys.exit(1)
if "{mode}" == "broken":
    sys.stderr.write("bwrap: No permissions to creating new namespace\n")
    sys.exit(1)
sys.exit(0)
'''


@pytest.fixture
def fake_bwrap(tmp_path, monkeypatch):
    def make(mode: str) -> Path:
        p = tmp_path / f"bwrap-{mode}"
        p.write_text(FAKE_BWRAP.replace("{mode}", mode), encoding="utf-8")
        p.chmod(0o755)
        monkeypatch.setattr(sandbox.shutil, "which", lambda name: str(p) if name == "bwrap" else None)
        sandbox._state.clear()
        return p
    yield make
    sandbox._state.clear()


def test_proc_refused_runs_the_sandbox_without_proc(fake_bwrap):
    fake_bwrap("noproc")
    st = sandbox.sandbox_status()
    assert st["available"] is True and st["proc"] is False and "without /proc" in st["detail"]
    cmd = sandbox.wrap(["/usr/bin/true"], [Path("/etc/hostname")])
    assert "--proc" not in cmd and "--unshare-all" in cmd and "--cap-drop" in cmd
    assert subprocess.run(cmd, capture_output=True).returncode == 0  # the same fake bwrap accepts what wrap builds


def test_proc_allowed_keeps_proc(fake_bwrap):
    fake_bwrap("ok")
    st = sandbox.sandbox_status()
    assert st["available"] is True and st["proc"] is True and st["detail"] == "bubblewrap sandbox active"
    assert "--proc" in sandbox.wrap(["/usr/bin/true"], [])


def test_unusable_bwrap_runs_unsandboxed_and_says_so(fake_bwrap):
    fake_bwrap("broken")
    st = sandbox.sandbox_status()
    assert st["available"] is False and "not usable" in st["detail"]
    assert sandbox.wrap(["/usr/bin/true"], []) == ["/usr/bin/true"]


def test_a_sandbox_failure_is_not_a_damaged_video(tmp_path, monkeypatch):
    from backend.app.scanners import validator

    f = tmp_path / "clip.mp4"
    f.write_bytes(b"\x00" * 64)
    monkeypatch.setattr(validator.shutil, "which", lambda name: "/usr/bin/ffprobe")
    monkeypatch.setattr("backend.app.sandbox.wrap", lambda cmd, files, dirs=None: cmd)
    monkeypatch.setattr(validator.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(
        a[0], 1, "", "bwrap: Can't mount proc on /newroot/proc: Operation not permitted\n"))
    ok, msg, _ = validator.inspect_video_container_ffprobe(f)
    assert ok is None and "sandbox failed" in msg
