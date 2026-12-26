"""2.9.1: the monitoring dashboard of the central console (Monitoring › Dashboard).

Everything here is computed from what the console already stores: the check-in history (``central_checkins``,
one row every ``central.checkin_minutes``), the power and contact events (``central_events``, 2.8.8) and the
transfer reports (``central_transfers``). Nothing is estimated from a model: a period without check-ins is a
period the device was not in contact, and a period after a device said it was powering off is a planned
shutdown.

For each device and each slice of the chosen period (24 hours: one hour each; 7 days: four hours; 30 days: one
day) the dashboard works out how much of the slice the device was

* **in contact** (``up``): every check-in counts for one check-in interval, never more than the slice;
* **shut down on purpose** (``off``): from a "powering off" message until the next start; a restart or a service
  stop counts as planned only for ``offline_after_minutes`` (one that does not come back is an outage, like
  ``monitor.device_state``);
* **out of contact** (``down``): the rest.

Availability is ``up / (time - off)``: a kiosk switched off every night is not "unavailable" at night. A slice
is shown as up (≥ 75 % in contact), degraded (up, but the device said it was not ready in most check-ins),
partial, down (≤ 15 %), off (mostly shut down on purpose) or none (not connected yet).
"""

from __future__ import annotations

import json
import math
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import Integer, case, cast, func
from sqlalchemy.orm import Session

from backend.app.config import get_config_manager
from backend.app.db import CentralCheckin, CentralDevice, CentralEvent, CentralGroup, CentralTransfer

# range key: (strip slices, slice seconds, chart bars, bar seconds)
RANGES: dict[str, tuple[int, int, int, int]] = {
    "24h": (24, 3600, 24, 3600),
    "7d": (42, 4 * 3600, 7, 86400),
    "30d": (30, 86400, 30, 86400),
}
THREAT_STATUSES = ("aborted_malware", "aborted_spoof")
UP_AT, DOWN_AT = 0.75, 0.15
STATE_RANK = {"offline": 0, "degraded": 1, "never": 2, "online": 3, "off": 4}


def _aware(dt: datetime | None) -> datetime | None:
    return None if dt is None else (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc))


def _iso(dt: datetime | None) -> str:
    dt = _aware(dt)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt else ""


def _epoch(dt: datetime) -> float:
    return _aware(dt).timestamp()  # type: ignore[union-attr]


def _detail(e: CentralEvent) -> dict[str, Any]:
    try:
        d = json.loads(e.detail_json or "{}")
    except ValueError:
        return {}
    return d if isinstance(d, dict) else {}


def window(range_key: str, tz_minutes: int, now: datetime) -> tuple[float, int, int, int, int]:
    """(start epoch, slices, slice seconds, bars, bar seconds). Slices end at the next boundary of the viewer's
    own clock (``tz_minutes`` is the browser's getTimezoneOffset), so a day is the viewer's day."""
    n, size, bars, bar = RANGES[range_key]
    off = -max(-840, min(840, tz_minutes)) * 60
    local = now.timestamp() + off
    end = math.ceil(local / size) * size
    if end == local:
        end += size  # "now" always falls inside the last slice
    return end - n * size - off, n, size, bars, bar


def _overlap(a0: float, a1: float, b0: float, b1: float) -> float:
    return max(0.0, min(a1, b1) - max(a0, b0))


def planned_off(events: list[CentralEvent], start: float, end: float, grace: float) -> list[tuple[float, float]]:
    """Intervals a device was shut down on purpose, from its own shutdown / start messages (oldest first)."""
    out: list[tuple[float, float]] = []
    opened: tuple[float, str] | None = None
    for e in events:
        at = _epoch(e.at)
        if e.kind == "shutdown":
            opened = (at, str(_detail(e).get("how") or ""))
        elif e.kind in ("startup", "service_start") and opened is not None:
            out.append((opened[0], at if opened[1] in ("poweroff", "shutdown") else min(at, opened[0] + grace)))
            opened = None
    if opened is not None:
        out.append((opened[0], end if opened[1] in ("poweroff", "shutdown") else opened[0] + grace))
    return [(a, b) for a, b in out if b > start and a < end]


def _checkin_counts(db: Session, pks: list[int], start: float, size: int, n: int) -> dict[tuple[int, int], tuple[int, int]]:
    """{(device, slice): (check-ins, of which not ready)} for the period, counted by the database."""
    if not pks:
        return {}
    t0 = datetime.fromtimestamp(start, timezone.utc)
    t1 = datetime.fromtimestamp(start + n * size, timezone.utc)
    out: dict[tuple[int, int], tuple[int, int]] = {}
    if db.get_bind().dialect.name == "sqlite":
        idx = cast((cast(func.strftime("%s", CentralCheckin.at), Integer) - int(start)) / size, Integer)
        q = (db.query(CentralCheckin.device_pk, idx.label("i"), func.count(CentralCheckin.id),
                      func.sum(case((CentralCheckin.ready.is_(False), 1), else_=0)))
             .filter(CentralCheckin.device_pk.in_(pks), CentralCheckin.at >= t0, CentralCheckin.at < t1)
             .group_by(CentralCheckin.device_pk, idx))
        for pk, i, c, nr in q.all():
            if i is not None and 0 <= int(i) < n:
                out[(pk, int(i))] = (int(c), int(nr or 0))
        return out
    for pk, at, ready in (db.query(CentralCheckin.device_pk, CentralCheckin.at, CentralCheckin.ready)
                          .filter(CentralCheckin.device_pk.in_(pks), CentralCheckin.at >= t0, CentralCheckin.at < t1)):
        i = int((_epoch(at) - start) // size)
        if 0 <= i < n:
            c, nr = out.get((pk, i), (0, 0))
            out[(pk, i)] = (c + 1, nr + (0 if ready else 1))
    return out


def slice_state(live: float, off: float, length: float, up: float, got: int, not_ready: int) -> str:
    if length <= 0:
        return "none"
    if off >= 0.5 * length or live <= 0:
        return "off"
    frac = up / live
    if frac >= UP_AT:
        return "degraded" if got and not_ready * 2 > got else "up"
    if frac <= DOWN_AT:
        return "down"
    return "partial"


def availability(db: Session, devices: list[CentralDevice], start: float, n: int, size: int, now: datetime,
                 events: dict[int, list[CentralEvent]], states: dict[int, str]) -> dict[int, dict[str, Any]]:
    """Per device: the slices (state, up %, check-ins) and the totals (seconds in contact, planned off, live)."""
    cfg = get_config_manager().config.central
    every = max(1, cfg.checkin_minutes) * 60
    grace = max(3, cfg.offline_after_minutes) * 60
    now_s = now.timestamp()
    # check-ins older than central.history_days are pruned (monitor.sweep): that time is unknown, not "down"
    known = datetime.now(timezone.utc).timestamp() - max(1, cfg.history_days) * 86400
    counts = _checkin_counts(db, [d.id for d in devices], start, size, n)
    out: dict[int, dict[str, Any]] = {}
    for d in devices:
        enrolled = max(_epoch(d.enrolled_at) if d.enrolled_at else start, known)
        seen = _epoch(d.last_seen_at) if d.last_seen_at else None
        offs = planned_off(events.get(d.id, []), start, now_s, grace)
        slices: list[dict[str, Any]] = []
        tot_up = tot_live = tot_off = 0.0
        for i in range(n):
            b0, b1 = start + i * size, start + (i + 1) * size
            s0, s1 = max(b0, enrolled), min(b1, now_s)
            length = max(0.0, s1 - s0)
            if length <= 0:
                slices.append({"s": "none" if b0 < now_s else "future"})
                continue
            off = min(length, sum(_overlap(a, b, s0, s1) for a, b in offs))
            live = length - off
            got, nr = counts.get((d.id, i), (0, 0))
            credit = float(got * every)
            if s1 >= now_s - 1 and states.get(d.id) == "online" and seen is not None:
                credit += min(every, now_s - seen)  # the next check-in is not due yet
            up = min(live, credit)
            st = slice_state(live, off, length, up, got, nr)
            tot_up += up
            tot_live += live
            tot_off += off
            slices.append({"s": st, "up": round(100 * up / live, 1) if live > 0 else None, "n": got, "nr": nr,
                           "off": round(100 * off / length, 1), "lv": int(live), "u": int(up)})
        out[d.id] = {"slices": slices, "up": tot_up, "live": tot_live, "off": tot_off,
                     "availability": round(100 * tot_up / tot_live, 2) if tot_live >= every else None,
                     "downtime": max(0.0, tot_live - tot_up)}
    return out


def _period_events(db: Session, pks: list[int], since: datetime, until: datetime) -> list[CentralEvent]:
    if not pks:
        return []
    return (db.query(CentralEvent).filter(CentralEvent.device_pk.in_(pks), CentralEvent.at >= since, CentralEvent.at < until)
            .order_by(CentralEvent.at, CentralEvent.id).all())


def _incident_counts(evs: list[CentralEvent]) -> dict[int, dict[str, int]]:
    out: dict[int, dict[str, int]] = {}
    for e in evs:
        c = out.setdefault(e.device_pk, {"outages": 0, "unexpected": 0, "crashes": 0})
        if e.kind == "offline":
            c["outages"] += 1
        elif e.kind == "startup" and _detail(e).get("previous") == "unexpected":
            c["unexpected"] += 1
        elif e.kind == "service_start" and _detail(e).get("previous") == "service_crash":
            c["crashes"] += 1
    return out


def _transfers(db: Session, pks: list[int], since: datetime, until: datetime) -> list[CentralTransfer]:
    if not pks:
        return []
    return (db.query(CentralTransfer).filter(CentralTransfer.device_pk.in_(pks), CentralTransfer.finished_at >= since,
                                             CentralTransfer.finished_at < until).all())


def _sum_transfers(rows: list[CentralTransfer]) -> dict[str, int]:
    s = {"count": 0, "files": 0, "bytes": 0, "threats": 0, "infected": 0, "blocked": 0, "failed": 0}
    for t in rows:
        s["count"] += 1
        s["files"] += t.clean_files
        s["bytes"] += t.transferred_bytes
        s["threats"] += 1 if (t.status in THREAT_STATUSES or t.infected_files > 0) else 0
        s["infected"] += t.infected_files
        s["blocked"] += t.blocked_files
        s["failed"] += 1 if t.status not in ("completed", *THREAT_STATUSES) else 0
    return s


def current_state(dev: CentralDevice, now: datetime) -> str:
    """monitor.device_state, plus "degraded": in contact, but the device itself says it is not ready."""
    from backend.app.central import monitor

    st = monitor.device_state(dev, now)
    if st == "online":
        try:
            facts = json.loads(dev.facts_json or "{}")
        except ValueError:
            facts = {}
        if isinstance(facts, dict) and facts.get("ready") is False:
            return "degraded"
    return st


def build(db: Session, range_key: str = "24h", group: int = 0, tz_minutes: int = 0,
          now: datetime | None = None) -> dict[str, Any]:
    from backend.app.central.console import _event_view

    cfg = get_config_manager().config.central
    now = now or datetime.now(timezone.utc)
    range_key = range_key if range_key in RANGES else "24h"
    start, n, size, bars, bar = window(range_key, tz_minutes, now)
    span = n * size
    groups = db.query(CentralGroup).order_by(CentralGroup.name).all()
    gnames = {g.id: g.name for g in groups}
    q = db.query(CentralDevice).filter(CentralDevice.status == "active")
    if group > 0:
        q = q.filter(CentralDevice.group_id == group)
    elif group < 0:
        q = q.filter(CentralDevice.group_id.is_(None))
    devices = q.order_by(CentralDevice.name).all()
    pks = [d.id for d in devices]
    states = {d.id: current_state(d, now) for d in devices}
    t_start = datetime.fromtimestamp(start, timezone.utc)
    t_prev = datetime.fromtimestamp(start - span, timezone.utc)
    # power events from a week before the earlier period: a device shut down before it is "off" at its start
    power_evs = (db.query(CentralEvent).filter(CentralEvent.device_pk.in_(pks or [-1]),
                                               CentralEvent.kind.in_(["shutdown", "startup", "service_start"]),
                                               CentralEvent.at >= t_prev - timedelta(days=7))
                 .order_by(CentralEvent.at, CentralEvent.id).all())
    by_dev: dict[int, list[CentralEvent]] = {}
    for e in power_evs:
        by_dev.setdefault(e.device_pk, []).append(e)
    cur = availability(db, devices, start, n, size, now, by_dev, states)
    prev = availability(db, devices, start - span, n, size, t_start, by_dev, {})
    evs = _period_events(db, pks, t_start, now + timedelta(seconds=1))
    inc, inc_prev = _incident_counts(evs), _incident_counts(_period_events(db, pks, t_prev, t_start))
    trs = _transfers(db, pks, t_start, now + timedelta(seconds=1))
    trs_prev = _transfers(db, pks, t_prev, t_start)

    def fleet(av: dict[int, dict[str, Any]], need: float = 60.0) -> float | None:
        live = sum(v["live"] for v in av.values())
        return round(100 * sum(v["up"] for v in av.values()) / live, 2) if live >= need else None

    series = []
    for i in range(n):
        up = sum(cur[d.id]["slices"][i].get("u", 0) for d in devices)
        live = sum(cur[d.id]["slices"][i].get("lv", 0) for d in devices)
        series.append(round(100 * up / live, 1) if live > 0 else None)

    def sums(key: str, src: dict[int, dict[str, int]]) -> int:
        return sum(v[key] for v in src.values())

    # the transfer chart: bars of the viewer's hours or days
    bstart = start + span - bars * bar
    chart: list[dict[str, Any]] = [{"start": _iso(datetime.fromtimestamp(bstart + i * bar, timezone.utc)), "clean": 0,
                                    "threats": 0, "failed": 0, "files": 0} for i in range(bars)]
    per_dev_tr: dict[int, dict[str, int]] = {}
    for t in trs:
        if t.finished_at is None:
            continue
        threat = t.status in THREAT_STATUSES or t.infected_files > 0
        i = int((_epoch(t.finished_at) - bstart) // bar)
        if 0 <= i < bars:
            k = "threats" if threat else "failed" if t.status != "completed" else "clean"
            chart[i][k] += 1
            chart[i]["files"] += t.clean_files
        pd = per_dev_tr.setdefault(t.device_pk, {"transfers": 0, "threats": 0})
        pd["transfers"] += 1
        pd["threats"] += 1 if threat else 0
    rows = []
    for d in devices:
        a, c = cur[d.id], inc.get(d.id, {"outages": 0, "unexpected": 0, "crashes": 0})
        rows.append({"id": d.id, "name": d.name, "group": gnames.get(d.group_id or -1, ""), "role": d.role,
                     "state": states[d.id], "last_seen": _iso(d.last_seen_at), "availability": a["availability"],
                     "downtime_seconds": int(a["downtime"]), "off_seconds": int(a["off"]), "slices": a["slices"],
                     **c, **per_dev_tr.get(d.id, {"transfers": 0, "threats": 0})})
    rows.sort(key=lambda r: (STATE_RANK.get(r["state"], 5), r["availability"] if r["availability"] is not None else 101,
                             -(r["outages"] + r["unexpected"] + r["crashes"]), r["name"]))
    st = {"online": 0, "degraded": 0, "offline": 0, "off": 0, "never": 0}
    for s in states.values():
        st[s] = st.get(s, 0) + 1
    tsum, tprev = _sum_transfers(trs), _sum_transfers(trs_prev)
    problems = [e for e in reversed(evs) if e.kind in ("offline", "console_unreachable")
                or (e.kind == "startup" and _detail(e).get("previous") == "unexpected")
                or (e.kind == "service_start" and _detail(e).get("previous") == "service_crash")]
    devs = {d.id: d for d in devices}
    return {
        "range": range_key, "ranges": list(RANGES), "group": group,
        "groups": [{"id": g.id, "name": g.name} for g in groups],
        "generated_at": _iso(now), "start": _iso(t_start), "slice_seconds": size, "bar_seconds": bar,
        "slices": [_iso(datetime.fromtimestamp(start + i * size, timezone.utc)) for i in range(n)],
        "devices": len(devices), "states": st,
        "summary": {
            "availability": fleet(cur),
            # the period before is compared only when most of it is still in the check-in history
            "availability_prev": fleet(prev, need=max(60.0, 0.5 * span * sum(1 for v in prev.values() if v["live"] > 0))), "availability_series": series,
            "downtime_seconds": int(sum(v["downtime"] for v in cur.values())),
            "outages": sums("outages", inc), "outages_prev": sums("outages", inc_prev),
            "unexpected": sums("unexpected", inc) + sums("crashes", inc),
            "unexpected_prev": sums("unexpected", inc_prev) + sums("crashes", inc_prev),
            "transfers": tsum, "transfers_prev": tprev,
        },
        "chart": chart, "rows": rows,
        "problems": [_event_view(e, devs) for e in problems[:12]],
        "recent_events": [_event_view(e, devs) for e in list(reversed(evs))[:12]],
        "transfer_reports": cfg.transfer_reports, "offline_after_minutes": cfg.offline_after_minutes,
        "checkin_minutes": cfg.checkin_minutes,
    }
