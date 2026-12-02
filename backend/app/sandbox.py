"""Optional bubblewrap sandbox for parsers of untrusted media (I19).

ffprobe/libavformat is the most exposed parser on the kiosk: it reads attacker-controlled containers.
When ``bwrap`` is available and user namespaces are permitted, every ffprobe run gets: no network,
a read-only view of /usr only, the single input file bound read-only, a private /tmp, no new
privileges, all capabilities dropped and a new PID/IPC/UTS namespace. If bwrap is unavailable the
command runs unsandboxed and the condition is reported in /api/health and the admin overview.
"""

from __future__ import annotations

import shutil
import subprocess
import threading
from pathlib import Path

_lock = threading.Lock()
_state: dict[str, object] = {}


def sandbox_status() -> dict[str, object]:
    with _lock:
        if "available" in _state:
            return dict(_state)
        bwrap = shutil.which("bwrap")
        ok = False
        detail = "bubblewrap (bwrap) is not installed"
        if bwrap:
            try:
                proc = subprocess.run(
                    [bwrap, "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
                     "--symlink", "usr/bin", "/bin", "--unshare-all", "--die-with-parent", "--", "/usr/bin/true"],
                    capture_output=True, timeout=10,
                )
                ok = proc.returncode == 0
                detail = "bubblewrap sandbox active" if ok else f"bwrap present but not usable: {proc.stderr.decode(errors='replace')[:200]}"
            except Exception as exc:
                detail = f"bwrap check failed: {exc}"
        _state.update({"available": ok, "binary": bwrap or "", "detail": detail})
        return dict(_state)


def wrap(cmd: list[str], read_only_files: list[Path], writable_dirs: list[Path] | None = None) -> list[str]:
    st = sandbox_status()
    if not st.get("available"):
        return cmd
    args = [
        str(st["binary"]),
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64",
        "--symlink", "usr/bin", "/bin",
        "--ro-bind-try", "/etc/alternatives", "/etc/alternatives",
        "--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache",
        "--proc", "/proc",
        "--dev", "/dev",
        "--tmpfs", "/tmp",  # noqa: S108  # nosec B108 - private tmpfs inside the sandbox
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--cap-drop", "ALL",
        "--clearenv",
        "--setenv", "PATH", "/usr/bin",
    ]
    for f in read_only_files:
        args += ["--ro-bind", str(f), str(f)]
    for d in writable_dirs or []:  # 2.2: the archive extractor writes only into its own sandbox folder
        args += ["--bind", str(d), str(d)]
    return args + ["--"] + cmd
