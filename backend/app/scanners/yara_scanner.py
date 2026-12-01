"""Native YARA Rules Scanner with Giant-Video Head+Tail Optimization."""

from __future__ import annotations

import os
import subprocess
import tempfile
import time
from pathlib import Path

from backend.app.scanners.base import BaseScanner, EngineHealth, ScanResult, ScanVerdict


class YaraScanner(BaseScanner):
    """Runs all .yar/.yara rules from a configured directory against media files."""

    def _rule_files(self) -> list[Path]:
        rules_dir = Path(self.config.get("rules_dir", "/etc/kiosk-mav/yara"))
        if not rules_dir.is_dir():
            return []
        files = sorted(
            [p for p in rules_dir.iterdir() if p.is_file() and p.suffix.lower() in (".yar", ".yara")]
        )
        return files

    def _scan_target_path(self, binary: str, rules: list[Path], target: Path) -> tuple[list[str], str | None]:
        matches: list[str] = []
        for rule_file in rules:
            cmd = [binary, "--no-warnings", str(rule_file), str(target)]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout_seconds, shell=False)
            if proc.returncode != 0:
                return [], f"yara error on {rule_file.name}: {(proc.stderr or proc.stdout).strip()[:200]}"
            for line in (proc.stdout or "").splitlines():
                line = line.strip()
                if line:
                    rule_name = line.split(" ", 1)[0]
                    matches.append(f"{rule_file.stem}:{rule_name}")
        return matches, None

    def scan_file(self, file_path: Path) -> ScanResult:
        t0 = time.monotonic()
        binary = self.config.get("binary_path", "/usr/bin/yara")
        rules = self._rule_files()
        if not rules:
            return ScanResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                engine_type=self.engine_type,
                verdict=ScanVerdict.ERROR,
                details="No YARA rule files present in rules_dir (fail-closed: an empty rule set proves nothing)",
                duration_ms=int((time.monotonic() - t0) * 1000),
                required=self.required,
            )

        size_bytes = file_path.stat().st_size
        head_tail_mb = int(self.config.get("large_file_head_tail_mb", 32))
        large_threshold = 512 * 1024 * 1024  # 512 MB

        tmp_sample: Path | None = None
        try:
            target = file_path
            if head_tail_mb > 0 and size_bytes > large_threshold:
                window = head_tail_mb * 1024 * 1024
                fd, tmp_name = tempfile.mkstemp(prefix="yara_window_")
                tmp_sample = Path(tmp_name)
                with os.fdopen(fd, "wb") as out_f, file_path.open("rb") as in_f:
                    out_f.write(in_f.read(window))
                    in_f.seek(max(0, size_bytes - window))
                    out_f.write(in_f.read(window))
                target = tmp_sample

            matches, err = self._scan_target_path(binary, rules, target)
            elapsed = int((time.monotonic() - t0) * 1000)
            if err:
                return ScanResult(
                    engine_id=self.engine_id,
                    engine_name=self.name,
                    engine_type=self.engine_type,
                    verdict=ScanVerdict.ERROR,
                    details=err,
                    duration_ms=elapsed,
                    required=self.required,
                )
            if matches:
                return ScanResult(
                    engine_id=self.engine_id,
                    engine_name=self.name,
                    engine_type=self.engine_type,
                    verdict=ScanVerdict.INFECTED,
                    threat_name=", ".join(matches[:5]),
                    details=f"YARA matched {len(matches)} rule(s): {', '.join(matches[:10])}",
                    duration_ms=elapsed,
                    required=self.required,
                )
            if tmp_sample is not None:
                # Only head+tail windows were inspected: that is not full coverage, so it never counts as CLEAN.
                return ScanResult(
                    engine_id=self.engine_id,
                    engine_name=self.name,
                    engine_type=self.engine_type,
                    verdict=ScanVerdict.SKIPPED_OVERSIZE,
                    details=f"Partial YARA scan (head/tail {head_tail_mb} MB windows): no match, not counted as coverage",
                    duration_ms=elapsed,
                    required=self.required,
                )
            return ScanResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                engine_type=self.engine_type,
                verdict=ScanVerdict.CLEAN,
                details=f"Clean across {len(rules)} YARA rule file(s)",
                duration_ms=elapsed,
                required=self.required,
            )
        except Exception as exc:
            return ScanResult(
                engine_id=self.engine_id,
                engine_name=self.name,
                engine_type=self.engine_type,
                verdict=ScanVerdict.ERROR,
                details=f"YARA scan failed: {exc}",
                duration_ms=int((time.monotonic() - t0) * 1000),
                required=self.required,
            )
        finally:
            if tmp_sample and tmp_sample.exists():
                tmp_sample.unlink(missing_ok=True)

    def check_health(self) -> EngineHealth:
        binary = self.config.get("binary_path", "/usr/bin/yara")
        if not (os.path.isfile(binary) and os.access(binary, os.X_OK)):
            return EngineHealth(healthy=False, status="error", message=f"yara binary missing at {binary}")
        rules = self._rule_files()
        try:
            proc = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=10, shell=False)
            ver = (proc.stdout or "").strip()
        except Exception as exc:
            return EngineHealth(healthy=False, status="error", message=f"yara version error: {exc}")
        if not rules:
            return EngineHealth(healthy=False, status="error", message="YARA rules directory contains no .yar/.yara files")
        for rule_file in rules:
            # Compile-check every rule file against an empty target so a broken rule fails the gate early.
            try:
                chk = subprocess.run(
                    [binary, "--no-warnings", str(rule_file), "/dev/null"],
                    capture_output=True, text=True, timeout=30, shell=False,
                )
            except Exception as exc:
                return EngineHealth(healthy=False, status="error", message=f"YARA rule check failed: {exc}")
            if chk.returncode != 0:
                return EngineHealth(
                    healthy=False, status="error",
                    message=f"YARA rule file {rule_file.name} does not compile: {(chk.stderr or '').strip()[:200]}",
                )
        return EngineHealth(
            healthy=True,
            status="healthy",
            message=f"YARA {ver} active with {len(rules)} rule file(s)",
            db_version=f"yara {ver} ({len(rules)} files)",
        )
