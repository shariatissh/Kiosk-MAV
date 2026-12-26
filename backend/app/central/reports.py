"""2.8.8: transfer reports from a managed kiosk to its central console.

After each check-in the device sends the transfers that finished since the last report (``transfer_cursor`` in the
agent state), oldest first, in batches. The console says how much it wants in its check-in answer
(``transfer_reports``, the console setting ``central.transfer_reports``):

* ``full``: user name, project, destination, the USB drive, counts and sizes, and for each file that was stopped its
  path inside the drive, its status and the threat names;
* ``anonymous``: the same without the user name, the project and file paths;
* ``off``: nothing is sent (and nothing is kept for later).

A console that does not know this (older than 2.8.8) answers nothing, and nothing is sent.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

log = logging.getLogger("kiosk_mav.agent")

BATCH = 100
MAX_BATCHES = 5
MAX_STOPPED_FILES = 20
BACKFILL_DAYS = 7
LEVELS = ("full", "anonymous", "off")
FINISHED = ("completed", "aborted_malware", "aborted_spoof", "aborted_policy", "aborted_user", "failed")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: datetime | None) -> datetime | None:
    return None if dt is None else (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc))


def _iso(dt: datetime | None) -> str:
    dt = _aware(dt)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ") if dt else ""


def _parse(ts: Any) -> datetime | None:
    try:
        return _aware(datetime.fromisoformat(str(ts).replace("Z", "+00:00"))) if ts else None
    except ValueError:
        return None


def _stopped_files(db: Any, session_id: str, full: bool) -> list[dict[str, Any]]:
    from backend.app.db import TransferFile

    rows = (db.query(TransferFile).filter(TransferFile.session_id == session_id,
                                          TransferFile.status.in_(["infected", "spoofed", "blocked_policy", "error"]))
            .order_by(TransferFile.id).limit(MAX_STOPPED_FILES).all())
    out = []
    for f in rows:
        try:
            res = json.loads(f.scan_results_json or "[]")
        except ValueError:
            res = []
        threats = sorted({str(r.get("threat_name")) for r in res if isinstance(r, dict) and r.get("threat_name")})[:5]
        engines = sorted({str(r.get("engine_name")) for r in res if isinstance(r, dict) and r.get("verdict") == "infected"})[:5]
        item = {"status": f.status, "threats": threats, "engines": engines, "size": int(f.size_bytes or 0),
                "sha256": f.sha256 or ""}
        if full:
            item["path"] = (f.relative_path or "")[:512]
        out.append(item)
    return out


def report(t: Any, level: str) -> dict[str, Any]:
    full = level == "full"
    usb = " ".join(x for x in (t.usb_vendor, t.usb_model) if x).strip()
    item = {
        "uid": t.id, "status": t.status, "started_at": _iso(t.started_at), "finished_at": _iso(t.finished_at),
        "destination": t.destination_name or "", "usb": usb[:128], "total_files": t.total_files or 0,
        "clean_files": t.clean_files or 0, "infected_files": t.infected_files or 0,
        "blocked_files": t.blocked_policy_files or 0, "skipped_files": t.skipped_junk_files or 0,
        "total_bytes": int(t.total_bytes or 0), "transferred_bytes": int(t.transferred_bytes or 0),
        "message": (t.status_message or "")[:300] if t.status != "completed" else "",
    }
    if full:
        item.update(user=t.username or "", project=(t.project_name or "")[:255])
    return item


def pending(cursor: str, level: str, limit: int = BATCH) -> list[dict[str, Any]]:
    from backend.app.db import TransferSession, get_session_factory

    since = _parse(cursor) or (_now() - timedelta(days=BACKFILL_DAYS))
    db = get_session_factory()()
    try:
        rows = (db.query(TransferSession).filter(TransferSession.status.in_(FINISHED), TransferSession.kind == "transfer",
                                                 TransferSession.finished_at.isnot(None),
                                                 TransferSession.finished_at > since)
                .order_by(TransferSession.finished_at, TransferSession.id).limit(limit).all())
        out = []
        for t in rows:
            item = report(t, level)
            if t.infected_files or t.blocked_policy_files or t.status in ("aborted_malware", "aborted_spoof"):
                item["stopped"] = _stopped_files(db, t.id, level == "full")
            out.append(item)
        return out
    finally:
        db.close()


def send(level: str) -> int:
    """Sends what finished since the last report. Returns the number of transfers the console took."""
    from backend.app.central import agent as ag

    if level not in ("full", "anonymous"):
        return 0
    sent = 0
    for _ in range(MAX_BATCHES):
        cursor = str(ag.load_state().get("transfer_cursor") or "")
        batch = pending(cursor, level)
        if not batch:
            break
        code, body = ag._call("POST", "/api/agent/v1/transfers", {"transfers": batch, "level": level})
        if code != 200 or not isinstance(body, dict):
            log.info("transfer reports not taken (%s)", code)
            break
        with ag._lock:
            s = ag.load_state()
            s["transfer_cursor"] = batch[-1]["finished_at"]
            s["transfer_reports"] = level
            s["transfers_reported_at"] = _iso(_now())
            ag.save_state(s)
        sent += len(batch)
        if len(batch) < BATCH:
            break
    return sent
