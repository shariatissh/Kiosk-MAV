"""2.17: pages, period, search and CSV of the report lists, and "my transfers" of an administrator."""

from __future__ import annotations

import csv
import io
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from backend.app.main import create_app
from tests.test_kiosk_mav import _login, env_ctx  # noqa: F401

NOW = datetime(2026, 5, 10, 12, 0, tzinfo=timezone.utc)


@pytest.fixture()
def lists(env_ctx):  # noqa: F811
    with TestClient(create_app()) as client:
        admin = _login(client, "admin", "AdminPass123!")
        yield _seed(client, admin)


def _seed(client, admin):
    from backend.app.db import AuditLog, QuarantineRecord, TransferFile, TransferSession, get_session_factory

    db = get_session_factory()()
    me = client.get("/api/auth/me", headers=admin).json()
    for i in range(7):
        db.add(TransferSession(id=f"TX-list{i}", username=me["username"] if i < 2 else "sara", auth_provider="local",
                               project_name=f"پروژه {i}" if i else "50%_done", status="completed", usb_serial=f"S{i}",
                               kind="check" if i == 6 else "transfer", started_at=NOW - timedelta(days=i)))
        db.add(TransferFile(session_id=f"TX-list{i}", relative_path="=cmd|calc.pdf" if i == 0 else f"f{i}.pdf", size_bytes=1,
                            status="clean" if i % 2 else "infected", processed_at=NOW - timedelta(days=i)))
        db.add(AuditLog(action="usb.ejected" if i else "auth.logout", actor=f"list-user{i}", severity="INFO", timestamp=NOW - timedelta(days=i),
                        details_json="{}", prev_hash="", entry_hash=f"x{i}"))
        db.add(QuarantineRecord(session_id=f"TX-list{i}", username="sara", original_path=f"f{i}.pdf", quarantine_path="", sha256=f"{i}" * 64,
                                size_bytes=1, threat_type="malware", threat_name="Eicar", status="purged" if i else "quarantined",
                                created_at=NOW - timedelta(days=i)))
    db.commit()
    db.close()
    return client, admin


URLS = ["/api/transfers", "/api/admin/scan-logs", "/api/admin/audit-logs", "/api/admin/quarantine"]


@pytest.mark.parametrize("url", URLS)
def test_pages_period_and_csv(lists, url):
    client, admin = lists
    span = {"since": (NOW - timedelta(days=4, hours=1)).isoformat(), "until": (NOW + timedelta(hours=1)).isoformat()}
    r = client.get(url, params={**span, "limit": 2}, headers=admin)
    assert r.status_code == 200 and len(r.json()) == 2 and r.headers["x-total-count"] == "5"
    seen = [x["id"] for x in r.json()]
    for offset in (2, 4):
        seen += [x["id"] for x in client.get(url, params={**span, "limit": 2, "offset": offset}, headers=admin).json()]
    assert len(set(seen)) == 5, "every row on exactly one page"
    out = client.get(url, params={**span, "format": "csv"}, headers=admin)
    assert out.headers["content-type"].startswith("text/csv") and out.text.startswith("\ufeff")
    rows = list(csv.reader(io.StringIO(out.text[1:])))
    assert len(rows) == 6
    assert not any(c.startswith("=") for row in rows for c in row), "a formula in Excel"
    assert client.get(url, params={"since": "yesterday"}, headers=admin).json()["detail"]["code"] == "BAD_PERIOD"


def test_search_takes_percent_and_underscore_as_letters(lists):
    client, admin = lists
    ids = [x["id"] for x in client.get("/api/transfers", params={"search": "50%_d"}, headers=admin).json()]
    assert ids == ["TX-list0"]
    assert client.get("/api/transfers", params={"search": "5__do"}, headers=admin).json() == []


def test_an_administrator_can_see_only_their_own_transfers(lists):
    client, admin = lists
    assert client.get("/api/transfers", params={"mine": True}, headers=admin).headers["x-total-count"] == "2"
    assert int(client.get("/api/transfers", headers=admin).headers["x-total-count"]) >= 7
    checks = client.get("/api/transfers", params={"status": "check"}, headers=admin).json()
    assert [x["id"] for x in checks] == ["TX-list6"]


def test_events_are_found_by_the_name_on_the_page(lists):
    client, admin = lists
    rows = client.get("/api/admin/audit-logs", params={"search": "خروج", "actions": "auth.logout"}, headers=admin).json()
    assert "list-user0" in {r["actor"] for r in rows} and {r["action"] for r in rows} == {"auth.logout"}


def test_an_export_is_in_the_event_log(lists):
    client, admin = lists
    client.get("/api/admin/quarantine", params={"format": "csv", "status": "purged"}, headers=admin)
    last = next(e for e in client.get("/api/admin/audit-logs", headers=admin).json() if e["action"] == "admin.report_exported")
    assert last["resource_id"] == "quarantine" and "purged" in last["details"]["query"]
