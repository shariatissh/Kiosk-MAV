"""Single pre-flight evaluator (Q3) shared by the review endpoint, the start endpoint and the worker.

v1 had three hand-copied variants of this loop that had already drifted apart.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from backend.app.config import SecurityPolicyConfig
from backend.app.roles import EffectiveRolePolicy, check_file_size_quota, check_session_quotas
from backend.app.scanners.validator import ValidationStatus, fast_preflight_validate_file


@dataclass
class PreflightItem:
    src: Path
    rel: str
    size: int
    mime: str = ""
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"path": self.rel, "name": self.src.name, "size_bytes": self.size, "mime": self.mime}
        if self.reason:
            d["reason"] = self.reason
        return d


@dataclass
class PreflightResult:
    valid: list[PreflightItem] = field(default_factory=list)
    blocked: list[PreflightItem] = field(default_factory=list)
    spoofed: list[PreflightItem] = field(default_factory=list)
    junk: list[PreflightItem] = field(default_factory=list)
    quota_violations: list[str] = field(default_factory=list)
    total_files: int = 0

    @property
    def valid_bytes(self) -> int:
        return sum(i.size for i in self.valid)

    def directories(self) -> list[dict[str, Any]]:
        dir_map: OrderedDict[str, dict[str, Any]] = OrderedDict()

        def bucket(rel: str) -> dict[str, Any]:
            parent = str(PurePosixPath(rel).parent)
            key = "/" if parent in (".", "") else f"/{parent}"
            if key not in dir_map:
                dir_map[key] = {"directory": key, "valid_files": [], "blocked_files": [], "spoofed_files": [],
                                "junk_count": 0, "valid_bytes": 0}
            return dir_map[key]

        for i in self.valid:
            b = bucket(i.rel)
            b["valid_files"].append(i.to_dict())
            b["valid_bytes"] += i.size
        for i in self.blocked:
            bucket(i.rel)["blocked_files"].append(i.to_dict())
        for i in self.spoofed:
            bucket(i.rel)["spoofed_files"].append(i.to_dict())
        for i in self.junk:
            bucket(i.rel)["junk_count"] += 1
        return list(dir_map.values())


def evaluate_preflight(
    files: list[tuple[Path, str, int]],
    policy: SecurityPolicyConfig,
    role_pol: EffectiveRolePolicy,
) -> PreflightResult:
    res = PreflightResult(total_files=len(files))
    for src, rel, size in files:
        v = fast_preflight_validate_file(src, rel, policy)
        item = PreflightItem(src=src, rel=rel, size=size, mime=v.detected_mime, reason=v.reason)
        if v.status == ValidationStatus.SKIPPED_JUNK:
            res.junk.append(item)
        elif v.status == ValidationStatus.SPOOFED:
            res.spoofed.append(item)
        elif v.status == ValidationStatus.BLOCKED_POLICY:
            res.blocked.append(item)
        else:
            ok, msg = check_file_size_quota(size, role_pol)
            if not ok:
                item.reason = msg
                res.blocked.append(item)
            else:
                item.reason = ""
                res.valid.append(item)
    res.quota_violations = check_session_quotas(len(res.valid), res.valid_bytes, role_pol)
    return res
