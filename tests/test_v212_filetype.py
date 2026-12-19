"""2.12: precise detection of disguised files, measured on a corpus of real and disguised files.

The corpus (tests/filetype_corpus.py) holds genuine files made by real tools, harmless renames, damaged files,
other-format files and disguised files/polyglots. Every case must get exactly the expected verdict; the summary
test prints the error rate per group so a regression shows as a number.
"""

from __future__ import annotations

import collections
from pathlib import Path

import pytest

from backend.app.roles import EffectiveTransferPolicy
from backend.app.scanners import filetype
from backend.app.scanners.formats import format_catalog
from backend.app.scanners.validator import (
    ValidationStatus,
    fast_preflight_validate_file,
    needs_content_check,
    validate_media_file,
)
from tests.filetype_corpus import all_extensions, build_cases

CASES = build_cases()
EXTS = sorted(all_extensions(CASES))


def _run(tmp_path: Path, case):
    d = tmp_path / str(abs(hash(case.name)))
    d.mkdir(exist_ok=True)
    p = d / case.name
    p.write_bytes(case.data)
    pol = EffectiveTransferPolicy(allowed_extensions=sorted(case.allowed or EXTS))
    return fast_preflight_validate_file(p, case.name, pol), validate_media_file(p, case.name, pol)


def _verdict(res) -> str:
    if res.status == ValidationStatus.VALID:
        return "harmless" if res.verdict == "harmless" else "ok"
    if res.status == ValidationStatus.SPOOFED:
        return "fake"
    if res.status == ValidationStatus.BLOCKED_POLICY and res.verdict in ("damaged", "other"):
        return res.verdict
    return f"{res.status.value}:{res.verdict}"


@pytest.mark.parametrize("case", CASES, ids=[f"{c.expect}-{c.name}" for c in CASES])
def test_corpus_case(tmp_path, case):
    pre, deep = _run(tmp_path, case)
    got = _verdict(deep)
    assert got == case.expect, (case.name, case.why, deep.status, deep.verdict, deep.reason)
    if case.expect == "fake":
        # dangerous content is caught already in the review, before anything is copied (polyglots that need the
        # whole file are caught at the latest on the copy)
        assert pre.status in (ValidationStatus.SPOOFED, ValidationStatus.VALID)
    if case.expect in ("damaged", "other"):
        assert pre.status != ValidationStatus.SPOOFED, (case.name, pre.reason)
    if case.expect == "harmless":
        assert deep.note and deep.real_type and pre.status == ValidationStatus.VALID, (case.name, deep.reason)


def test_error_rate_summary(tmp_path, capsys):
    stats: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    for case in CASES:
        _pre, deep = _run(tmp_path, case)
        stats[case.expect]["right" if _verdict(deep) == case.expect else "wrong"] += 1
    with capsys.disabled():
        print("\nfile-type corpus:", {k: dict(v) for k, v in sorted(stats.items())})
    false_alarms = stats["ok"]["wrong"] + stats["harmless"]["wrong"]
    missed = stats["fake"]["wrong"]
    assert false_alarms == 0 and missed == 0
    assert stats["ok"]["right"] >= 75 and stats["harmless"]["right"] >= 30 and stats["fake"]["right"] >= 30


# ------------------------------------------------------------------ identification details
def test_text_detection_is_not_fooled_by_letters_or_code():
    assert filetype.identify(None, b"Mzansi branch\n").group == "text"
    assert filetype.identify(None, b"BZh,region\n1,2\n").group == "text"
    assert filetype.identify(None, b"import os\nprint(1)\n").group == "text"
    assert filetype.identify(None, "سلام\n".encode("utf-16-le")).group == "text"
    assert filetype.identify(None, b"#!/usr/bin/env python\n").group == "script"
    assert filetype.identify(None, b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff").group == "executable"


def test_tables_and_exports_count_as_spreadsheets():
    assert "sheet" in filetype.identify(None, b"a,b,c\n1,2,3\n4,5,6\n").kinds
    assert "sheet" not in filetype.identify(None, b"just a sentence, with a comma\n").kinds


def test_tail_inspection():
    import tempfile

    d = Path(tempfile.mkdtemp())
    p = d / "x.bin"
    p.write_bytes(b"A" * 100 + b"\x00" * 50)
    assert filetype.inspect_tail(p, 100, 150, "jpeg") is None
    p.write_bytes(b"A" * 100 + b"PK\x03\x04\x14\x00" + b"\x00" * 50)
    assert filetype.severity_of(filetype.inspect_tail(p, 100, p.stat().st_size, "jpeg")) == "danger"
    p.write_bytes(b"A" * 100 + b"x" * 70_000)
    assert filetype.severity_of(filetype.inspect_tail(p, 100, p.stat().st_size, "jpeg")) == "damaged"
    assert filetype.severity_of(filetype.inspect_tail(p, 100, p.stat().st_size, "jpeg", reject_unknown=False)) == "note"


# ------------------------------------------------------------------ equivalent extensions
def test_equivalent_extensions_follow_the_role(tmp_path):
    pol = EffectiveTransferPolicy(allowed_extensions=["jpg", "tif"])
    jpg = (Path(__file__).parent / "fixtures" / "filetype" / "i.jpg").read_bytes()
    for name in ("a.jpeg", "a.JPE", "a.jfif"):
        p = tmp_path / name
        p.write_bytes(jpg)
        assert needs_content_check(name, pol)
        assert validate_media_file(p, name, pol).status == ValidationStatus.VALID, name
    cat = {i["ext"]: i for i in format_catalog()}
    assert "jpe" not in cat and "jfif" not in cat  # names of JPEG, not formats of their own
    assert set(cat["jpg"]["also"]) >= {"jpeg", "jpe", "jfif"} and "tiff" in cat["tif"]["also"]


# ------------------------------------------------------------------ the review and the transfer
def test_review_payload_and_transfer_keep_going_past_damaged_files(env_ctx):
    """A renamed-but-safe file is offered with a note; a damaged file is listed but does not stop the drive."""
    from fastapi.testclient import TestClient

    from tests.test_kiosk_mav import _login

    client: TestClient = env_ctx["client"]
    usb: Path = env_ctx["mock_usb"]
    fx = Path(__file__).parent / "fixtures" / "filetype"
    admin = _login(client, "admin", "AdminPass123!")
    roles = client.get("/api/admin/roles", headers=admin).json()
    role = next(r for r in roles if r["name"] == "user")
    exts = sorted(set(role["allowed_extensions"]) | {"jpg", "png"})
    r = client.put(f"/api/admin/roles/{role['id']}", headers=admin, json={"allowed_extensions": exts})
    assert r.status_code == 200, r.text
    (usb / "screenshot.jpg").write_bytes((fx / "i.png").read_bytes())
    (usb / "half.jpg").write_bytes((fx / "i.jpg").read_bytes()[:300])
    (usb / "ok.png").write_bytes((fx / "i.png").read_bytes())
    user = _login(client, "operator", "OperPass123!")
    pre = client.post("/api/usb/devices/mock_usb0/preflight", headers=user,
                      json={"selected_paths": ["screenshot.jpg", "half.jpg", "ok.png"]})
    assert pre.status_code == 200, pre.text
    data = pre.json()
    assert data["spoofed_count"] == 0 and data["noted_count"] == 1
    noted = next(f for f in data["valid_files"] if f["path"] == "screenshot.jpg")
    assert noted["note"]["code"] == "renamed" and "PNG" in noted["note"]["real"]
