"""Memory budget for antivirus engines on a kiosk (2.6).

Kiosks have 4 or 8 GB of RAM (Saeed, 2026-12-06). ClamAV alone keeps about 1-1.5 GB resident with the full
database, and every Engine Pack is a separate process or container with its own memory limit. This module
says how much the enabled engines need, whether that still fits next to the system (OS, web service, kiosk
browser, nginx), and how many engines may scan one file at the same time.

The numbers are deliberately cautious estimates for engines on this machine; network engines (ICAP, REST,
a clamd on another host) use no memory here. A pack's own figure is the memory limit in its signed manifest
(or the engine's ``memory_mb`` setting), which is also the hard limit the container gets.
"""

from __future__ import annotations

import json
from typing import Any

SYSTEM_RESERVE_MB = 1536
FOOTPRINT_MB: dict[str, int] = {
    "clamav": 1300, "kesl": 900, "yara": 150, "mdatp": 1000, "eset": 600, "sophos": 700, "bitdefender": 700,
    "custom_cli": 300, "icap": 0, "rest": 0, "pack": 1024,
}
_LOCAL_HOSTS = ("127.0.0.1", "localhost", "::1", "")


def mem_total_mb(meminfo: str = "/proc/meminfo") -> int:
    """Physical RAM in MB (0 when unknown, e.g. not Linux)."""
    try:
        with open(meminfo, encoding="ascii") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        pass
    return 0


def engine_memory_mb(engine_type: str, config: dict[str, Any] | None, pack_memory_mb: int | None = None) -> int:
    cfg = config or {}
    if engine_type == "pack":
        try:
            return int(pack_memory_mb or cfg.get("memory_mb") or FOOTPRINT_MB["pack"])
        except (TypeError, ValueError):
            return FOOTPRINT_MB["pack"]
    if engine_type == "clamav" and cfg.get("mode") == "tcp" and str(cfg.get("tcp_host", "")) not in _LOCAL_HOSTS:
        return 0  # clamd on another machine
    return FOOTPRINT_MB.get(engine_type, FOOTPRINT_MB["custom_cli"])


def max_parallel(n: int, total_mb: int | None = None) -> int:
    """How many engines scan one file at the same time: 2 on a 4 GB kiosk, 3 on 8 GB, up to 6 above."""
    if n <= 1:
        return max(n, 0)
    total = mem_total_mb() if total_mb is None else total_mb
    if total and total <= 4608:
        cap = 2
    elif total and total <= 8704:
        cap = 3
    else:
        cap = 6
    return min(n, cap)


def budget(rows: list[Any], total_mb: int | None = None, pack_memory: dict[int, int] | None = None) -> dict[str, Any]:
    """Memory the enabled engines need on this machine against what is there."""
    total = mem_total_mb() if total_mb is None else total_mb
    items = []
    for r in rows:
        if not getattr(r, "enabled", True):
            continue
        try:
            cfg = json.loads(r.config_json or "{}")
        except (ValueError, TypeError):
            cfg = {}
        mb = engine_memory_mb(r.engine_type, cfg, (pack_memory or {}).get(r.id))
        items.append({"id": r.id, "name": r.name, "engine_type": r.engine_type, "memory_mb": mb})
    used = sum(i["memory_mb"] for i in items)
    available = max(0, total - SYSTEM_RESERVE_MB) if total else 0
    return {"total_mb": total, "reserve_mb": SYSTEM_RESERVE_MB, "engines_mb": used, "available_mb": available,
            "free_mb": available - used if total else None, "over": bool(total) and used > available,
            "parallel": max_parallel(len(items), total), "engines": items}


def fits(rows: list[Any], engine_type: str, config: dict[str, Any], exclude_id: int | None = None,
         total_mb: int | None = None, pack_memory_mb: int | None = None) -> tuple[bool, dict[str, Any]]:
    """Would one more (or a changed) engine still fit? Unknown RAM always fits (nothing to compare with)."""
    b = budget([r for r in rows if r.id != exclude_id], total_mb)
    need = engine_memory_mb(engine_type, config, pack_memory_mb)
    if not b["total_mb"]:
        return True, {**b, "need_mb": need}
    return b["engines_mb"] + need <= b["available_mb"], {**b, "need_mb": need}
