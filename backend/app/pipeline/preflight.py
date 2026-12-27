"""Single pre-flight evaluator (Q3) shared by the review endpoint, the start endpoint and the worker.

v1 had three hand-copied variants of this loop that had already drifted apart.
"""

from __future__ import annotations

from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from backend.app.config import SecurityPolicyConfig
from backend.app.roles import EffectiveRolePolicy, check_file_size_quota, check_session_quotas
from backend.app.scanners.validator import ValidationStatus, fast_preflight_validate_file, needs_content_check


@dataclass
class PreflightItem:
    src: Path
    rel: str
    size: int
    mime: str = ""
    reason: str = ""
    # 2.12: verdict of a file that is not transferred ("damaged" | "other" | "disguised"), and the note of a
    # transferred file whose content differs from its extension in a harmless way ({code, text, real, real_fa})
    verdict: str = ""
    note: dict[str, str] | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"path": self.rel, "name": self.src.name, "size_bytes": self.size, "mime": self.mime}
        if self.reason:
            d["reason"] = self.reason
        if self.verdict:
            d["verdict"] = self.verdict
        if self.note:
            d["note"] = self.note
        return d


# 2.12/2.17: verdicts of files that are only left out once the transfer runs (a broken file, a real file of another
# format, an empty one): it goes on without them whatever ``unsupported_action`` says
LEFT_OUT_VERDICTS = frozenset({"damaged", "other", "empty"})


@dataclass
class PreflightResult:
    valid: list[PreflightItem] = field(default_factory=list)
    blocked: list[PreflightItem] = field(default_factory=list)
    spoofed: list[PreflightItem] = field(default_factory=list)
    junk: list[PreflightItem] = field(default_factory=list)
    quota_violations: list[str] = field(default_factory=list)
    total_files: int = 0

    @property
    def stoppers(self) -> list[PreflightItem]:
        """Refused files that stop the start under a "stop" setting of ``unsupported_action`` (the person can untick
        them). 2.17: an empty file is no reason to stop anybody; it is only left out."""
        return [i for i in self.blocked if i.verdict != "empty"]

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


PREFLIGHT_WORKERS = 4  # files read at the same time; USB sticks and SSDs answer several small reads faster
_CHUNK = 64


def evaluate_preflight(
    files: list[tuple[Path, str, int]],
    policy: SecurityPolicyConfig,
    role_pol: EffectiveRolePolicy,
    progress: Any = None,
    workers: int = 1,
) -> PreflightResult:
    """2.8: ``progress`` (optional) gets ``reading(rel)`` when a file's content is read and ``decided(item, kind)``
    (kind = valid | blocked | spoofed | junk) for every file, in the original order; ``decided`` may raise to stop
    (cancel). With ``workers`` > 1 the header reads run in parallel; the result is the same as with one."""
    res = PreflightResult(total_files=len(files))

    def check(entry: tuple[Path, str, int]):
        src, rel, _size = entry
        if progress is not None and needs_content_check(rel, policy):
            progress.reading(rel)
        return fast_preflight_validate_file(src, rel, policy)

    def place(entry: tuple[Path, str, int], v) -> None:
        src, rel, size = entry
        item = PreflightItem(src=src, rel=rel, size=size, mime=v.detected_mime, reason=v.reason,
                             verdict=getattr(v, "verdict", "") or "")
        if v.status == ValidationStatus.SKIPPED_JUNK:
            res.junk.append(item)
            kind = "junk"
        elif v.status == ValidationStatus.SPOOFED:
            res.spoofed.append(item)
            kind = "spoofed"
        elif v.status == ValidationStatus.BLOCKED_POLICY:
            res.blocked.append(item)
            kind = "blocked"
        else:
            ok, msg = check_file_size_quota(size, role_pol)
            if not ok:
                item.reason = msg
                res.blocked.append(item)
                kind = "blocked"
            else:
                item.reason = ""
                item.verdict = ""
                item.note = v.note_dict() if hasattr(v, "note_dict") else None
                res.valid.append(item)
                kind = "valid"
        if progress is not None:
            progress.decided(item, kind)

    if workers > 1 and len(files) > 1:
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="preflight") as pool:
            for start in range(0, len(files), _CHUNK):
                chunk = files[start:start + _CHUNK]
                for entry, v in zip(chunk, pool.map(check, chunk), strict=True):
                    place(entry, v)
    else:
        for entry in files:
            place(entry, check(entry))
    res.quota_violations = check_session_quotas(len(res.valid), res.valid_bytes, role_pol)
    return res
