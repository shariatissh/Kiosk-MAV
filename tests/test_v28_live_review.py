"""2.8: live review (walk + quick check as a background job), start that reuses the review, live transfer stages."""

from __future__ import annotations

import time
from pathlib import Path

from fastapi.testclient import TestClient

from backend.app.roles import EffectiveTransferPolicy
from backend.app.pipeline import review as review_mod
from backend.app.scanners.validator import ValidationStatus, fast_preflight_validate_file, needs_content_check
from tests.test_kiosk_mav import _generate_valid_jpeg_bytes, _login

ROOT = Path(__file__).resolve().parents[1]


def _engine(client: TestClient, admin: dict, mock_av: Path) -> None:
    r = client.post("/api/scanners", headers=admin, json={
        "name": "Mock AV", "engine_type": "custom_cli", "enabled": True, "required": True,
        "config": {"binary_path": str(mock_av), "args": ["{file_path}"], "clean_exit_codes": [0],
                   "infected_exit_codes": [1], "health_args": ["--version"]}})
    assert r.status_code == 200, r.text


def _role_user(client: TestClient, admin: dict) -> dict:
    r = client.post("/api/admin/roles", headers=admin, json={
        "name": "photo", "display_name": "عکاس", "is_admin": False, "allowed_extensions": ["jpg", "jpeg"]})
    assert r.status_code == 200, r.text
    r = client.post("/api/auth/users", headers=admin, json={
        "username": "sara", "password": "Kiosk-Photo-77!", "display_name": "Sara", "role": "photo"})
    assert r.status_code == 200, r.text
    return _login(client, "sara", "Kiosk-Photo-77!")


def _drive(usb: Path) -> None:
    for d in ("DCIM/100", "DCIM/101", "DOCS"):
        (usb / d).mkdir(parents=True, exist_ok=True)
    for i in range(30):
        (usb / "DCIM/100" / f"p{i:02d}.jpg").write_bytes(_generate_valid_jpeg_bytes())
    for i in range(10):
        (usb / "DCIM/101" / f"note{i}.txt").write_text("x")
    (usb / "DOCS" / "fake.jpg").write_bytes(b"MZ\x90\x00 executable pretending")
    (usb / ".DS_Store").write_bytes(b"\x00junk")


def _wait(client: TestClient, hdr: dict, rid: str) -> tuple[dict, list[dict]]:
    events: list[dict] = []
    since = 0
    for _ in range(200):
        snap = client.get(f"/api/usb/reviews/{rid}?since={since}", headers=hdr).json()
        events += snap["events"]
        since = snap["seq"]
        if snap["phase"] in ("done", "failed", "cancelled"):
            return snap, events
        time.sleep(0.05)
    raise AssertionError("review did not finish")


def test_disallowed_format_is_decided_without_opening_the_file(tmp_path, monkeypatch):
    pol = EffectiveTransferPolicy(allowed_extensions=["jpg"])
    p = tmp_path / "a.exe"
    p.write_bytes(b"MZ")
    opened = []
    from backend.app.scanners import validator

    monkeypatch.setattr(validator, "detect_mime_and_magic", lambda *a, **k: opened.append(a) or ("", None, b""))
    v = fast_preflight_validate_file(p, "a.exe", pol)
    assert v.status == ValidationStatus.BLOCKED_POLICY and not opened
    assert not needs_content_check("a.exe", pol)
    assert needs_content_check("DCIM/a.JPG", pol)
    assert not needs_content_check(".DS_Store", pol)


def test_live_review_reports_progress_and_same_result_as_preflight(env_ctx):
    client: TestClient = env_ctx["client"]
    admin = _login(client, "admin", "AdminPass123!")
    sara = _role_user(client, admin)
    _drive(env_ctx["mock_usb"])

    r = client.post("/api/usb/devices/mock_usb0/review", headers=sara, json={"selected_paths": []})
    assert r.status_code == 200, r.text
    snap, events = _wait(client, sara, r.json()["id"])
    assert snap["phase"] == "done"
    assert snap["folders"] >= 4 and snap["found"] == 42
    assert snap["to_read"] == 31 and snap["read"] == 31  # only allowed formats are opened
    assert (snap["valid"], snap["blocked"], snap["spoofed"], snap["junk"]) == (30, 10, 1, 1)
    kinds = {e["kind"] for e in events}
    assert {"valid", "blocked", "spoofed"} <= kinds and "junk" not in kinds
    assert any(e["kind"] == "blocked" and e.get("reason") for e in events)
    assert [e["seq"] for e in events] == sorted(e["seq"] for e in events)

    old = client.post("/api/usb/devices/mock_usb0/preflight", headers=sara, json={"selected_paths": []}).json()
    res = snap["result"]
    for k in ("valid_count", "blocked_count", "spoofed_count", "junk_count", "total_files"):
        assert res[k] == old[k], k

    # another user cannot read it
    oper = _login(client, "operator", "OperPass123!")
    assert client.get(f"/api/usb/reviews/{snap['id']}", headers=oper).status_code == 404


def test_feed_is_bounded_and_counters_stay_exact(env_ctx):
    client: TestClient = env_ctx["client"]
    admin = _login(client, "admin", "AdminPass123!")
    sara = _role_user(client, admin)
    usb: Path = env_ctx["mock_usb"]
    (usb / "many").mkdir()
    for i in range(300):
        (usb / "many" / f"f{i}.bin").write_bytes(b"1")
    rid = client.post("/api/usb/devices/mock_usb0/review", headers=sara, json={}).json()["id"]
    for _ in range(200):
        snap = client.get(f"/api/usb/reviews/{rid}", headers=sara).json()
        if snap["phase"] == "done":
            break
        time.sleep(0.05)
    assert snap["blocked"] == 300
    assert len(snap["events"]) <= review_mod.EVENTS_PER_POLL and snap["dropped"] > 0


def test_review_cancel_and_new_review_cancels_the_old_one(env_ctx, monkeypatch):
    client: TestClient = env_ctx["client"]
    admin = _login(client, "admin", "AdminPass123!")
    sara = _role_user(client, admin)
    _drive(env_ctx["mock_usb"])
    from backend.app.scanners import validator

    real = validator.fast_preflight_validate_file

    def slow(*a, **k):
        time.sleep(0.05)
        return real(*a, **k)

    monkeypatch.setattr("backend.app.pipeline.preflight.fast_preflight_validate_file", slow)
    a = client.post("/api/usb/devices/mock_usb0/review", headers=sara, json={}).json()["id"]
    b = client.post("/api/usb/devices/mock_usb0/review", headers=sara, json={}).json()["id"]
    snap_a, _ = _wait(client, sara, a)
    assert snap_a["phase"] == "cancelled"
    assert client.post(f"/api/usb/reviews/{b}/cancel", headers=sara).json()["ok"]
    snap_b, _ = _wait(client, sara, b)
    assert snap_b["phase"] == "cancelled"


def test_review_errors_reach_the_screen(env_ctx):
    client: TestClient = env_ctx["client"]
    admin = _login(client, "admin", "AdminPass123!")
    sara = _role_user(client, admin)
    rid = client.post("/api/usb/devices/mock_usb0/review", headers=sara, json={"selected_paths": ["x/y.zip::"]}).json()["id"]
    snap, _ = _wait(client, sara, rid)
    assert snap["phase"] == "failed" and snap["error"]["status"] in (400, 403, 404, 422)


def test_start_reuses_the_review_and_streams_stages(env_ctx):
    client: TestClient = env_ctx["client"]
    admin = _login(client, "admin", "AdminPass123!")
    _engine(client, admin, env_ctx["mock_av"])
    sara = _role_user(client, admin)
    _drive(env_ctx["mock_usb"])
    rid = client.post("/api/usb/devices/mock_usb0/review", headers=sara, json={}).json()["id"]
    snap, _ = _wait(client, sara, rid)
    assert snap["phase"] == "done"

    import backend.app.pipeline.router as prouter

    calls = []
    real = prouter.evaluate_preflight
    prouter.evaluate_preflight = lambda *a, **k: calls.append(1) or real(*a, **k)
    try:
        tx = client.post("/api/transfers/start", headers=sara, json={
            "device_id": "mock_usb0", "destination_id": env_ctx["dest_id"], "project_name": "Live",
            "review_id": rid, "excluded": ["DCIM/100/p00.jpg"]})
    finally:
        prouter.evaluate_preflight = real
    assert tx.status_code == 200, tx.text
    assert not calls  # the start did not read every file again
    tx_id = tx.json()["id"]
    for _ in range(100):
        st = client.get(f"/api/transfers/{tx_id}", headers=sara).json()
        if st["status"] not in ("queued", "pending", "running"):
            break
        time.sleep(0.1)
    assert st["status"] == "completed", st.get("status_message")
    assert st["clean_files"] == 29

    from backend.app.pipeline.engine import progress_hub

    last = progress_hub.get_latest(tx_id)
    assert last["stage"] == "done" and last["engines"] == ["Mock AV"]
    assert last["events"] and all("seq" in e for e in last["events"])
    assert {e["status"] for e in last["events"]} == {"clean"}

    # a stale or foreign review never falls back to "the whole drive"
    bad = client.post("/api/transfers/start", headers=sara, json={
        "device_id": "mock_usb0", "destination_id": env_ctx["dest_id"], "project_name": "x", "review_id": "nope"})
    assert bad.status_code == 409 and bad.json()["detail"]["code"] == "REVIEW_EXPIRED"


def test_the_screen_uses_the_live_review():
    app = (ROOT / "frontend/app.js").read_text(encoding="utf-8")
    assert "/review`" in app and "/api/usb/reviews/" in app
    assert "review_id" in app
    live = (ROOT / "frontend/livescan.js").read_text(encoding="utf-8")
    assert "prefers-reduced-motion" in live
    html = (ROOT / "frontend/index.html").read_text(encoding="utf-8")
    assert "/static/livescan.js" in html
