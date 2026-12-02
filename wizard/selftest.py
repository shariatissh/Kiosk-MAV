#!/usr/bin/env python3
"""Kiosk-MAV 7-Point Post-Install Security Acceptance Self-Test Suite."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

APP_ROOT = Path(__file__).resolve().parents[1]
if str(APP_ROOT) not in sys.path:
    sys.path.insert(0, str(APP_ROOT))

from rich.console import Console
from rich.table import Table

from backend.app.config import get_config_manager
from backend.app.db import ScannerEngine, StorageDestination, get_session_factory, init_db
from backend.app.roles import EffectiveTransferPolicy
from backend.app.scanners.registry import run_live_eicar_selftest
from backend.app.scanners.validator import ValidationStatus, validate_media_file
from backend.app.storage.factory import build_driver_from_row

console = Console()


def run_all_selftests() -> bool:
    cm = get_config_manager()
    cfg = cm.load()
    init_db(cfg.paths.database_url)
    db = get_session_factory()()

    results: list[tuple[str, bool, str]] = []

    try:
        # 1. Active AV Engines Live EICAR Self-Tests
        engines = db.query(ScannerEngine).filter(ScannerEngine.enabled.is_(True)).all()
        if not engines:
            results.append(("AV Engines (EICAR)", False, "No enabled AV engines registered!"))
        else:
            for eng in engines:
                try:
                    res = run_live_eicar_selftest(eng.id, db=db)
                    ok = bool(res["passed"])
                    detail = (
                        f"Clean={res['clean_test']['verdict']}, "
                        f"EICAR={res['eicar_test']['verdict']} ({res['eicar_test'].get('threat_name') or '-'}), "
                        f"{res['total_duration_ms']}ms"
                    )
                    results.append((f"AV Engine: {eng.name}", ok, detail))
                except Exception as exc:
                    results.append((f"AV Engine: {eng.name}", False, str(exc)))

        # 2. Spoofed Magic-Byte Detection (PE executable disguised as .mp4)
        with tempfile.TemporaryDirectory(prefix="kiosk_selftest_") as td:
            spoof_mp4 = Path(td) / "disguised_malware.mp4"
            spoof_mp4.write_bytes(b"MZ\x90\x00\x03\x00\x00\x00This program cannot be run in DOS mode.")
            # formats come from a role (2.1): check with a policy that allows mp4, so the result is about the
            # disguised content and not about whichever role happens to exist
            probe_policy = EffectiveTransferPolicy(**cfg.policy.model_dump(), allowed_extensions=["mp4"])
            val = validate_media_file(spoof_mp4, "disguised_malware.mp4", probe_policy)
            results.append(
                (
                    "Spoofed File Guard (Magic-Byte)",
                    val.status == ValidationStatus.SPOOFED,
                    f"status={val.status.value} ({val.reason})",
                )
            )

        # 3. Media Inspection Tools (ffprobe / exiftool)
        ffp = shutil.which("ffprobe")
        exf = shutil.which("exiftool")
        results.append(
            (
                "Media Inspectors (ffprobe/exiftool)",
                bool(ffp),
                f"ffprobe={'OK' if ffp else 'MISSING'}, exiftool={'OK' if exf else 'optional/missing'}",
            )
        )

        # 4. Storage Destinations Live Write & SHA-256 Probe
        dests = db.query(StorageDestination).filter(StorageDestination.enabled.is_(True)).all()
        if not dests:
            results.append(("Staging Destinations", False, "No active storage destinations configured!"))
        else:
            for dst in dests:
                drv = build_driver_from_row(dst)
                res = drv.test_connection()
                results.append((f"Destination: {dst.name} [{dst.driver}]", bool(res.get("ok")), str(res.get("message", ""))))

        # 5. USB Hardening (udev + USBGuard + mount helper)
        udev_ok = Path("/etc/udev/rules.d/99-kiosk-mav-usb.rules").exists()
        helper_ok = Path("/usr/local/bin/kiosk-mav-mount").exists()
        ug_active = False
        if shutil.which("systemctl"):
            p = subprocess.run(["systemctl", "is-active", "usbguard"], capture_output=True, text=True)
            ug_active = p.stdout.strip() == "active"
        results.append(
            (
                "USB Hardening (udev/helper/USBGuard)",
                udev_ok and helper_ok,
                f"udev={'OK' if udev_ok else 'missing'}, helper={'OK' if helper_ok else 'missing'}, usbguard={'active' if ug_active else 'inactive'}",
            )
        )

        # 6. Scratch NVMe Disk Space
        scratch = Path(cfg.paths.scratch_dir)
        scratch.mkdir(parents=True, exist_ok=True)
        du = shutil.disk_usage(scratch)
        free_gb = du.free / (1024**3)
        results.append(
            (
                "NVMe Scratch Buffer Space",
                free_gb >= 1.0,
                f"{scratch} — {free_gb:.1f} GB free ({(du.used/du.total)*100:.1f}% used)",
            )
        )

        # 7. Web Service Health (local API)
        api_ok = False
        api_msg = "Service not listening on 127.0.0.1:8440"
        try:
            import httpx

            r = httpx.get("http://127.0.0.1:8440/api/health", timeout=3.0)
            api_ok = r.status_code == 200
            api_msg = f"HTTP {r.status_code} ({r.text[:80]})"
        except Exception as exc:
            api_msg = str(exc)
        results.append(("Kiosk-MAV Web API", api_ok, api_msg))
    finally:
        db.close()

    table = Table(title="Kiosk-MAV Post-Install Acceptance Self-Test Report", show_lines=True)
    table.add_column("Check", style="bold cyan")
    table.add_column("Result", justify="center")
    table.add_column("Details")

    all_passed = True
    for name, ok, detail in results:
        if not ok:
            all_passed = False
        badge = "[bold green]PASS[/bold green]" if ok else "[bold red]FAIL[/bold red]"
        table.add_row(name, badge, detail)

    console.print(table)
    return all_passed


if __name__ == "__main__":
    ok = run_all_selftests()
    sys.exit(0 if ok else 1)
