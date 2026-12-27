"""One Kiosk-MAV with example data for the screen tests and for trying the pages by hand; no root, no antivirus.

    python -m tests.ui.devserver kiosk 8441 /tmp/kmav-kiosk        (roles: kiosk, central, mav)

Administrator reza / Dev-Throwaway-71!, user sara / Dev-Throwaway-72!. The folder is made on the first start and used
again afterwards; delete it for a fresh start. Everything listens on 127.0.0.1 only.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ADMIN = ("reza", "Dev-Throwaway-71!")
USER = ("sara", "Dev-Throwaway-72!")

# The invented names, for the English pictures (KMAV_DEV_NAMES=en).
ENGLISH = {
    "رضا کریمی": "Reza Karimi",
    "سارا احمدی": "Sara Ahmadi",
    "آرشیو خبر": "News archive",
    "تصاویر مراسم": "Ceremony photos",
    "گزارش میدانی": "Field report",
    "ابزار تدوین": "Editing tools",
    "نصب روی رایانه تدوین": "For the editing computer",
    "عکاس": "Photographer",
    "خبرنگار": "Reporter",
    "شعبه‌ها": "Branches",
    "کیوسک ورودی شمالی": "North entrance kiosk",
    "کیوسک خبر": "News kiosk",
    "کیوسک انبار مرکزی": "Central store kiosk",
    "آرشیو": "Archive",
    "خبر": "News",
    "گزارش نهایی جلسه هماهنگی واحد خبر و تصویر در ساختمان مرکزی سازمان - نسخه بازبینی‌شده": "Final report of the coordination meeting of the news and picture departments at the head office - reviewed version",
}


def N(name: str) -> str:
    return ENGLISH[name] if os.environ.get("KMAV_DEV_NAMES") == "en" else name


MOCK_AV = """#!/usr/bin/env python3
import sys, time
if "--version" in sys.argv:
    print("MockAV 2026.12 DB-9981"); sys.exit(0)
time.sleep(SECONDS)
if b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in open(sys.argv[-1], "rb").read():
    print("FOUND: EICAR.Test.Signature"); sys.exit(1)
print("CLEAN")
"""


def prepare(role: str, base: Path) -> bool:
    """Writes the settings and points the environment at them; True for a new folder."""
    fresh = not (base / "config.yaml").exists()
    data = base / "data"
    for d in (data, base / "usb", base / "bin", base / "yara"):
        d.mkdir(parents=True, exist_ok=True)
    if fresh:
        (base / "config.yaml").write_text(json.dumps({
            "paths": {"data_dir": str(data), "scratch_dir": str(data / "scratch"), "quarantine_dir": str(data / "quarantine"),
                      "staging_local_dir": str(data / "staging"), "mount_root": str(data / "mounts"), "yara_rules_dir": str(base / "yara"),
                      "database_url": f"sqlite:///{data}/k.db"},
            "deployment": {"role": role}, "setup": {"completed": True},
            "ui": {"allow_mock_usb": True, "mock_usb_root": str(base / "usb")}}), encoding="utf-8")
        av = base / "bin" / "mock_av.py"
        av.write_text(MOCK_AV.replace("SECONDS", os.environ.get("KMAV_DEV_AV_SECONDS", "0.15")), encoding="utf-8")
        av.chmod(0o755)
    os.environ.update({"KIOSK_MAV_DEV_MODE": "1", "KIOSK_MAV_CONFIG": str(base / "config.yaml"), "KIOSK_MAV_SECRETS": str(base / "secrets.json"),
                       "KIOSK_MAV_EXTRA_BIN_DIR": str(base / "bin"), "KIOSK_MAV_HELPER_SOCKET": str(base / "helper.sock")})
    return fresh


def fill_drive(usb: Path) -> None:
    from tests.test_kiosk_mav import _generate_valid_jpeg_bytes

    (usb / "DCIM/100").mkdir(parents=True, exist_ok=True)
    (usb / N("خبر")).mkdir(exist_ok=True)
    for i in range(12):
        (usb / f"DCIM/100/IMG_{i:04d}.jpg").write_bytes(_generate_valid_jpeg_bytes())
    (usb / N("خبر") / f'{N("گزارش نهایی جلسه هماهنگی واحد خبر و تصویر در ساختمان مرکزی سازمان - نسخه بازبینی‌شده")}.jpg').write_bytes(_generate_valid_jpeg_bytes())


def seed(role: str, base: Path) -> None:
    from backend.app import db as M
    from backend.app.auth.local_auth import ensure_local_user
    from backend.app.config import get_config_manager

    cfg = get_config_manager(base / "config.yaml").config
    M.init_db(cfg.paths.database_url)
    db = M.get_session_factory()()
    ensure_local_user(db, *ADMIN, role="admin", display_name=N("رضا کریمی"))
    if role == "central":
        _seed_console(db, M)
        seed_rollout(base)
    else:
        ensure_local_user(db, *USER, role="user", display_name=N("سارا احمدی"))
        engine = {"binary_path": str(base / "bin/mock_av.py"), "args": ["{file_path}"], "clean_exit_codes": [0], "infected_exit_codes": [1],
                  "threat_regex": r"FOUND:\s*(.+)", "health_args": ["--version"]}
        for name, required in (("ClamAV", True), ("Kaspersky", True), ("ESET", False)):
            db.add(M.ScannerEngine(name=name, engine_type="custom_cli", enabled=True, required=required, config_json=json.dumps(engine),
                                   last_health_status="healthy"))
        db.add(M.StorageDestination(name=N("آرشیو خبر"), driver="local", enabled=True, is_default=True,
                                    config_json=json.dumps({"base_path": str(base / "data/staging")})))
        db.commit()
        if role == "kiosk":
            _seed_transfers(db, M, base / "usb")
            _seed_software(db, M)
    db.commit()
    db.close()


def _seed_transfers(db, M, usb: Path) -> None:  # type: ignore[no-untyped-def]
    from backend.app.pipeline.engine import run_transfer_pipeline
    from backend.app.scanners.base import EICAR_TEST_STRING
    from tests.test_kiosk_mav import _generate_valid_jpeg_bytes

    def transfer(sid: str, project: str, user: str = "sara") -> None:
        db.add(M.TransferSession(id=sid, username=user, auth_provider="local", project_name=project, destination_id=1, status="pending"))
        db.commit()
        run_transfer_pipeline(session_id=sid, username=user, auth_provider="local", device_id="mock_usb0", destination_id=1, project_name=project)

    fill_drive(usb)
    transfer("TX-A1", N("آرشیو خبر"))
    (usb / N("خبر") / "virus.jpg").write_bytes(_generate_valid_jpeg_bytes(EICAR_TEST_STRING.encode()))
    transfer("TX-A2", N("تصاویر مراسم"), "reza")
    (usb / N("خبر") / "virus.jpg").unlink()
    (usb / N("خبر") / "fake.jpg").write_bytes(b"MZ\x90\0" + b"\0" * 300)
    transfer("TX-A3", N("گزارش میدانی"))
    (usb / N("خبر") / "fake.jpg").unlink()


def _seed_software(db, M) -> None:  # type: ignore[no-untyped-def]
    """A signed program that waits for an administrator."""
    M.seed_default_roles()
    role = db.query(M.RoleProfile).filter(M.RoleProfile.name == "user").one()
    role.software_action = "approved"
    check = {"state": "valid", "publisher": "Example Software GmbH", "country": "DE", "registration": "HRB 1", "issuer": "Example Code Signing CA", "issuer_key": "ab" * 32,
             "valid_until": "2028-01-01", "signed_at": "2026-11-02T10:00:00Z", "time_authority": "Example Time Stamping", "time_key": "cd" * 32, "known": True}
    db.add(M.SoftwareRequest(code="R-7KQ2MA", session_id="TX-A1", sha256="5e" * 32, file_name="ToolSetup-4.2.exe", rel_path="ToolSetup-4.2.exe", size_bytes=48_300_000, username="sara",
                             user_role="user", destination_id=1, destination_name=N("آرشیو خبر"), project_name=N("ابزار تدوین"), reason=N("نصب روی رایانه تدوین"),
                             scan_json=json.dumps([{"engine": e, "verdict": "clean"} for e in ("ClamAV", "Kaspersky", "ESET")]),
                             info_json=json.dumps({"kind": "pe", "version": {"ProductName": "Tool", "ProductVersion": "4.2", "CompanyName": "Example Software GmbH"},
                                                   "signature": {"state": "named", "publisher": "Example Software GmbH", "check": check}}),
                             expires_at=datetime.now(timezone.utc) + timedelta(days=7)))


def _seed_console(db, M) -> None:  # type: ignore[no-untyped-def]
    now = datetime.now(timezone.utc)
    shared = {"destinations": [{"name": N("آرشیو خبر"), "driver": "smb", "config": {"host": "nas.local", "share": "news"}, "is_default": True, "enabled": True}],
              "roles": [{"name": "photographer", "display_name": N("عکاس"), "allowed_extensions": ["jpg", "png", "cr3"], "max_file_size_mb": 500, "destinations": [N("آرشیو خبر")]}],
              "engines": [{"engine_type": "container", "pack_id": "clamav", "name": "ClamAV", "enabled": True, "required": True}]}
    draft = {**shared, "formats": [{"ext": "r3d", "label": "RED"}], "roles": [*shared["roles"], {"name": "reporter", "display_name": N("خبرنگار"), "allowed_extensions": ["docx", "pdf"], "destinations": None}]}  # type: ignore[list-item]
    db.add(M.CentralGroup(name=N("شعبه‌ها"), shared_json=json.dumps(shared), shared_draft_json=json.dumps(draft)))
    db.commit()
    facts = {"version": "2.17.0", "role": "kiosk", "hostname": "kiosk-01", "transfers_24h": 12, "threats_24h": 1, "health": {"ready": True, "problems": []},
             "engines": [{"name": "ClamAV", "type": "clamav", "enabled": True, "required": True, "health": "healthy", "db_version": "27501",
                          "db_age_hours": 5, "update_source": "central"}],
             "compliance": [{"key": "auth.idle_timeout_minutes", "profile": 10, "device": 30}, {"key": "shared.roles.photographer.max_file_size_mb", "profile": 500, "device": 900}],
             "can_upgrade": True}
    for i, (name, minutes) in enumerate(((N("کیوسک ورودی شمالی"), 0), (N("کیوسک خبر"), 300), (N("کیوسک انبار مرکزی"), 0))):
        db.add(M.CentralDevice(device_id=f"dev{i}", name=name, group_id=1 if i < 2 else None, cert_fingerprint=f"a{i}", last_ip=f"10.0.0.{i + 5}",
                               last_seen_at=now - timedelta(minutes=minutes), enrolled_at=now - timedelta(days=20), applied_serial=1,
                               facts_json=json.dumps({**facts, "version": "2.16.0" if i == 1 else "2.17.0"}), cert_not_after=now + timedelta(days=200)))
    db.commit()
    for kind, severity, detail in (
            ("offline", "critical", {}), ("threats_blocked", "critical", {"count": 2}), ("not_compliant", "warning", {"settings": ["auth.idle_timeout_minutes", "shared.roles.photographer.max_file_size_mb"]}),
            ("engine_build_failed", "warning", {"engines": [{"name": "eset", "message": "TIMEOUT"}]}), ("backup_failed", "warning", {"reason": "COPY_FAILED"}),
            ("rollout_stopped", "critical", {"device": N("کیوسک خبر"), "reason": "TIMEOUT"})):
        db.add(M.CentralAlert(device_pk=2 if kind in ("offline", "threats_blocked", "not_compliant") else None, kind=kind, severity=severity, detail_json=json.dumps(detail)))
        db.add(M.CentralNotification(channel="email", kind=kind, severity=severity, event="opened", device=N("کیوسک خبر"), subject=kind, body=kind, created_at=now, tries=1,
                                     status="failed" if kind == "offline" else "sent", error="connection refused" if kind == "offline" else ""))
    for i in range(30):
        db.add(M.CentralTransfer(device_pk=1 + i % 3, uid=f"T{i}", status=("completed", "aborted_policy", "aborted_malware")[i % 3],
                                 username="sara", project=N("آرشیو"), destination=N("آرشیو خبر"), total_files=8, clean_files=7, total_bytes=9_000_000, started_at=now - timedelta(hours=i), finished_at=now - timedelta(hours=i)))


def seed_rollout(base: Path, state: str = "stopped") -> None:
    """A release that is ready and an upgrade that stopped at its second device."""
    from backend.app.central import rollouts as ro

    now = ro._iso(ro._now())
    ro._dir().mkdir(parents=True, exist_ok=True)
    ro.release_file().write_bytes(b"example")
    ro._save("release.json", {"version": "2.18.0", "sha256": "0" * 64, "size": 85_000_000, "uploaded_at": now, "uploaded_by": "reza"})
    devices = {"1": ("done", ""), "2": ("failed", "NOT_READY: engines"), "3": ("pending", "")}
    ro._save("rollout.json", {"id": "example", "version": "2.18.0", "state": state, "started_at": now, "started_by": "reza", "canary": 1, "batch": 5, "soak_minutes": 30,
                              "hours": [20, 6], "order": list(devices), "log": [],
                              "devices": {k: {"state": s, "at": now, "from": "2.17.0", "attempt": 1, "error": e} for k, (s, e) in devices.items()}})


def main(role: str, port: int, base: Path) -> None:
    import uvicorn

    from tests.ui.fake_helper import FakeHelper

    if prepare(role, base):
        seed(role, base)
    FakeHelper(base / "helper.sock", base)
    from backend.app.main import create_app

    uvicorn.run(create_app(), host="127.0.0.1", port=port, log_level="warning")


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]), Path(sys.argv[3]).resolve())
