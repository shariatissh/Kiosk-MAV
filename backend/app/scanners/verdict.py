"""Single source of truth for turning per-engine scan results into a per-file decision (C1 / Q3).

Rules (fail-closed):
  1. Any INFECTED verdict from any engine -> INFECTED.
  2. Any ERROR from a *required* engine -> ERROR (the transfer is failed and rolled back).
  3. The file must have at least ``policy.min_clean_verdicts_per_file`` positive CLEAN verdicts.
     SKIPPED_OVERSIZE and ERROR from optional engines never count as coverage, and neither does the CLEAN of an
     engine that was not healthy when the transfer started (``ScanResult.counted``, 2.17).
     Fewer CLEAN verdicts -> UNCOVERED (treated exactly like an error: the file is never released).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from backend.app.config import SecurityPolicyConfig
from backend.app.scanners.base import ScanResult, ScanVerdict


class FileVerdict(str, Enum):
    CLEAN = "clean"
    INFECTED = "infected"
    ERROR = "error"
    UNCOVERED = "uncovered"


@dataclass
class FileDecision:
    verdict: FileVerdict
    reason: str
    clean_engines: list[str] = field(default_factory=list)
    infected_hits: list[ScanResult] = field(default_factory=list)
    errors: list[ScanResult] = field(default_factory=list)

    @property
    def releasable(self) -> bool:
        return self.verdict == FileVerdict.CLEAN


def evaluate_scan_results(results: list[ScanResult], policy: SecurityPolicyConfig) -> FileDecision:
    infected = [r for r in results if r.verdict == ScanVerdict.INFECTED]
    if infected:
        detectors = ", ".join(f"{h.engine_name}:{h.threat_name or 'Malware'}" for h in infected)
        return FileDecision(FileVerdict.INFECTED, detectors, infected_hits=infected)

    errors = [r for r in results if r.verdict == ScanVerdict.ERROR]
    required_errors = [r for r in errors if r.required]
    if required_errors:
        summary = "; ".join(f"{e.engine_name}: {e.details}" for e in required_errors)
        return FileDecision(FileVerdict.ERROR, f"آنتی‌ویروس الزامی خطا داد: {summary}", errors=errors)

    clean = [r.engine_name for r in results if r.verdict == ScanVerdict.CLEAN and r.counted]
    needed = max(1, int(policy.min_clean_verdicts_per_file))
    if len(clean) < needed:
        skipped = [r.engine_name for r in results if r.verdict == ScanVerdict.SKIPPED_OVERSIZE]
        stale = [r.engine_name for r in results if r.verdict == ScanVerdict.CLEAN and not r.counted]
        reason = (
            f"این فایل به اندازهٔ کافی بررسی نشد: {len(clean)} آنتی‌ویروس گفت سالم است و {needed} رأی لازم است"
            + (f"؛ کامل بررسی نکرد (فایل بزرگ یا پیچیده): {', '.join(skipped)}" if skipped else "")
            + (f"؛ خطا داد: {', '.join(e.engine_name for e in errors)}" if errors else "")
            + (f"؛ آماده نبود و رأیش شمرده نشد: {', '.join(stale)}" if stale else "")
        )
        return FileDecision(FileVerdict.UNCOVERED, reason, clean_engines=clean, errors=errors)

    return FileDecision(FileVerdict.CLEAN, f"CLEAN by {', '.join(clean)}", clean_engines=clean, errors=errors)
