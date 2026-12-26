"""Base classes and data structures for Kiosk-MAV Scanner Engines."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any

# Standard EICAR Anti-Malware Test File string (harmless, universally detected by all AVs)
# Built via concatenation so source-code scanners do not flag this Python module.
EICAR_TEST_STRING = (
    "X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
    "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)


class ScanVerdict(str, Enum):
    CLEAN = "clean"
    INFECTED = "infected"
    ERROR = "error"
    SKIPPED_OVERSIZE = "skipped_oversize"


@dataclass
class ScanResult:
    engine_id: int
    engine_name: str
    engine_type: str
    verdict: ScanVerdict
    threat_name: str = ""
    details: str = ""
    db_version: str = ""
    duration_ms: int = 0
    required: bool = True
    # 2.17: False = the engine was not healthy when the transfer started (old database, broken). Its "clean" is not
    # counted as a vote; its "infected" still stops the file.
    counted: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "engine_id": self.engine_id,
            "engine_name": self.engine_name,
            "engine_type": self.engine_type,
            "verdict": self.verdict.value,
            "threat_name": self.threat_name,
            "details": self.details,
            "db_version": self.db_version,
            "duration_ms": self.duration_ms,
            "required": self.required,
            "counted": self.counted,
        }


@dataclass
class EngineHealth:
    healthy: bool
    status: str  # healthy | degraded | error
    message: str
    db_version: str = ""
    db_updated_at: datetime | None = None
    db_age_hours: float | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "healthy": self.healthy,
            "status": self.status,
            "message": self.message,
            "db_version": self.db_version,
            "db_updated_at": self.db_updated_at.isoformat() if self.db_updated_at else None,
            "db_age_hours": round(self.db_age_hours, 2) if self.db_age_hours is not None else None,
            "extra": self.extra,
        }


class BaseScanner(ABC):
    """Abstract base for all built-in and user-defined scanner engines."""

    counted: bool = True  # 2.17: see registry.discount_unhealthy

    def __init__(
        self,
        engine_id: int,
        name: str,
        engine_type: str,
        config: dict[str, Any],
        required: bool = True,
        max_file_size_mb: int = 0,
        oversize_policy: str = "skip_with_log",
        timeout_seconds: int = 300,
        max_db_age_hours: int = 72,
    ):
        self.engine_id = engine_id
        self.name = name
        self.engine_type = engine_type
        self.config = config
        self.required = required
        self.max_file_size_mb = max_file_size_mb
        self.oversize_policy = oversize_policy
        self.timeout_seconds = timeout_seconds
        self.max_db_age_hours = max_db_age_hours

    def not_fully_scanned(self, why: str, duration_ms: int = 0, db_version: str = "") -> ScanResult:
        """2.17: the engine gave up on (part of) a file because of one of its own limits. That is never "clean":
        "not scanned" (no vote), or an error when the engine's oversize policy is "block"."""
        block = self.oversize_policy == "block"
        return ScanResult(
            engine_id=self.engine_id, engine_name=self.name, engine_type=self.engine_type,
            verdict=ScanVerdict.ERROR if block else ScanVerdict.SKIPPED_OVERSIZE,
            details=f"Not fully scanned by {self.name}: {why}", duration_ms=duration_ms, db_version=db_version,
            required=self.required)

    def scan_with_limits(self, file_path: Path) -> ScanResult:
        """Enforces per-engine max_file_size_mb before delegating to engine implementation."""
        try:
            size_bytes = file_path.stat().st_size
        except OSError as exc:
            return ScanResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                engine_type=self.engine_type,
                verdict=ScanVerdict.ERROR,
                details=f"Cannot stat file: {exc}",
                required=self.required,
            )

        if self.max_file_size_mb > 0 and size_bytes > self.max_file_size_mb * 1024 * 1024:
            if self.oversize_policy == "block":
                return ScanResult(
                    engine_id=self.engine_id,
                    engine_name=self.name,
                    engine_type=self.engine_type,
                    verdict=ScanVerdict.ERROR,
                    details=(
                        f"File size ({size_bytes / (1024*1024):.1f} MB) exceeds "
                        f"engine limit ({self.max_file_size_mb} MB) and oversize_policy=block"
                    ),
                    required=self.required,
                )
            return ScanResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                engine_type=self.engine_type,
                verdict=ScanVerdict.SKIPPED_OVERSIZE,
                details=(
                    f"Skipped by {self.name}: file size ({size_bytes / (1024*1024):.1f} MB) > "
                    f"limit ({self.max_file_size_mb} MB); covered by unlimited engines & container inspection"
                ),
                required=self.required,
            )

        return self.scan_file(file_path)

    def _within_limit(self, file_path: Path) -> bool:
        try:
            size = file_path.stat().st_size
        except OSError:
            return False
        return not (self.max_file_size_mb > 0 and size > self.max_file_size_mb * 1024 * 1024)

    def scan_many(self, paths: list[Path]) -> list[ScanResult]:
        """2.11.1: one result per path, in order. Engines that can check many files with one engine start
        (Engine Packs with ``scan_batch``) override ``scan_batch``; the size limit and oversize policy still
        apply to each file exactly as in ``scan_with_limits``."""
        results: list[ScanResult | None] = [None] * len(paths)
        batch = [i for i, p in enumerate(paths) if self._within_limit(p)] if len(paths) > 1 else []
        if len(batch) > 1:
            got = self.scan_batch([paths[i] for i in batch])
            if got is not None and len(got) == len(batch):
                for i, r in zip(batch, got, strict=True):
                    results[i] = r
        return [r if r is not None else self.scan_with_limits(p) for r, p in zip(results, paths, strict=True)]

    def scan_batch(self, paths: list[Path]) -> list[ScanResult] | None:
        """Many files with one engine start; ``None`` = this engine cannot (each file is then scanned alone)."""
        return None

    def checks_groups(self) -> bool:
        """True when ``scan_batch`` really saves engine starts; the pipeline only builds groups for such engines."""
        return False

    @abstractmethod
    def scan_file(self, file_path: Path) -> ScanResult:
        ...

    @abstractmethod
    def check_health(self) -> EngineHealth:
        ...

    def update_database(self) -> dict[str, Any]:
        """Triggers a manual signature/database update if supported by this engine."""
        health = self.check_health()
        return {
            "ok": health.healthy,
            "supported": False,
            "message": f"Manual DB update is not applicable for {self.engine_type}; refreshed health status instead.",
            "health": health.to_dict(),
        }
