"""2.14: the licences of the antivirus engines the central console builds.

The console never asks the administrator to hand files over again for a licence. It works like this:

* every build (full or refresh) prints the vendor's own licence status (ESET ``lic -s``, KESL
  ``kesl-control -L --query``) as ``KMAV-LICENCE`` lines; :func:`parse` keeps the state and the expiry date with
  the published engine (``<pack>.json`` → ``licence``);
* :func:`tick` (the console's minute timer, at most once an hour) opens one console alert ``engine_licence``
  30, 14, 7 and 1 days before an expiry, and again when it has passed (acknowledging it does not silence the next
  step), so the alert also reaches the SIEM through the audit chain;
* a licence renewed at the vendor under the same key is picked up by the vendor's product itself: a day before
  the expiry the console refreshes the engine once more, so the new date is read without anyone doing anything;
* a **next licence** given ahead of time is used in time: KESL keeps it as its own reserve key and switches by
  itself; for ESET (no reserve key) the console activates it a day before the current one ends;
* a licence given as the **current licence** is activated at once in a refresh (no installer, no reinstall).
"""

from __future__ import annotations

import logging
import re
import shutil
import secrets
import threading
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

log = logging.getLogger("kiosk_mav.central")

STAGES = (30, 14, 7, 1, 0)  # days before the expiry at which the administrator is reminded
CODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{6,62}[A-Za-z0-9]$")
_DATE_RES = (
    (re.compile(r"\b(\d{4})-(\d{2})-(\d{2})"), lambda m: date(int(m[1]), int(m[2]), int(m[3]))),
    (re.compile(r"\b(\d{4})/(\d{2})/(\d{2})"), lambda m: date(int(m[1]), int(m[2]), int(m[3]))),
    (re.compile(r"\b(\d{2})\.(\d{2})\.(\d{4})"), lambda m: date(int(m[3]), int(m[2]), int(m[1]))),
)
_last_tick: dict[str, datetime] = {}
_tick_lock = threading.Lock()


class LicenceRejected(ValueError):
    pass


def _date(text: str) -> date | None:
    for rx, mk in _DATE_RES:
        m = rx.search(text)
        if m:
            try:
                return mk(m)
            except ValueError:
                continue
    return None


def parse(pack_id: str, lines: list[str]) -> dict[str, Any]:
    """The licence a recipe reported. Returns {} when it reported nothing usable."""
    lines = [str(x)[:300] for x in lines if str(x).strip()][:80]
    if not lines:
        return {}
    out: dict[str, Any] = {"checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "raw": lines[-30:]}
    if pack_id == "eset":
        for ln in lines:
            k, _, v = ln.partition(":")
            k = k.strip().lower()
            if k == "status" and v.strip():
                out["status"] = v.strip()
            elif k in ("validity", "expiration date", "expiration") and _date(v):
                out["expires"] = _date(v).isoformat()  # type: ignore[union-attr]
        if "status" in out:
            out["active"] = out["status"].lower() == "activated"
        return out if ("status" in out or "expires" in out) else {}
    # Kaspersky (and any vendor that prints "active key ... expiration date ... reserve key ..." blocks)
    section = ""
    for ln in lines:
        low = ln.lower()
        if "reserve key" in low or "additional key" in low:
            section = "reserve"
            if re.search(r"\b(none|not (added|installed|found))\b", low):
                out["reserve"] = None
                section = "none"
            continue
        if "active key" in low:
            section = "active"
            if re.search(r"\b(none|not (added|installed|found))\b", low):
                out["active"] = False
            continue
        if section in ("active", "reserve") and ("expir" in low or "valid until" in low) and _date(ln):
            when = _date(ln).isoformat()  # type: ignore[union-attr]
            if section == "active":
                out.setdefault("expires", when)
                out.setdefault("active", True)
            else:
                out["reserve"] = {"expires": when}
        if section == "active" and "status" in low and ":" in ln:
            out.setdefault("status", ln.partition(":")[2].strip())
        if section == "reserve" and out.get("reserve") is None and ("key" in low and ":" in ln):
            out["reserve"] = {}
    return out if ("expires" in out or "status" in out or "active" in out) else {}


def days_left(lic: dict[str, Any], today: date | None = None) -> int | None:
    try:
        exp = date.fromisoformat(str(lic.get("expires") or ""))
    except ValueError:
        return None
    return (exp - (today or date.today())).days


def view(meta: dict[str, Any] | None) -> dict[str, Any] | None:
    lic = (meta or {}).get("licence")
    if not lic:
        return None
    v = {k: lic.get(k) for k in ("status", "expires", "active", "reserve", "checked_at")}
    v["days_left"] = days_left(lic)
    v["raw"] = lic.get("raw") or []
    return v


def stage(days: int) -> int:
    for s in reversed(STAGES):
        if days <= s:
            return s
    return -1


# ------------------------------------------------------------------------------------------ licences from the admin
def _licence_files(pack_id: str, files: list[tuple[str, Path]], code: str) -> list[tuple[str, Path]]:
    from backend.app.central import engines

    r = engines.recipe(pack_id)
    if not (r.get("needs") or {}).get("licence"):
        raise LicenceRejected("this engine needs no licence")
    out: list[tuple[str, Path]] = []
    if code:
        code = code.strip()
        if not CODE_RE.match(code):
            raise LicenceRejected("the licence key or activation code has an invalid form")
        tmp = engines.root() / f".code-{secrets.token_hex(4)}"
        tmp.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(code + "\n", encoding="ascii")
        tmp.chmod(0o600)
        out.append(("key.txt", tmp))
    for name, path in files:
        base = Path(name or "").name
        if engines.slot_of(r, base) != "licence" or (base == "key.txt" and code):
            raise LicenceRejected(f"not a licence file for this engine: {base[:60] or '?'}")
        out.append((base, path))
    if not out:
        raise LicenceRejected("give a licence file or type the licence key")
    if len(out) > 1:
        raise LicenceRejected("give one licence at a time")
    return out


def _start(pack_id: str, files: list[tuple[str, Path]], actor: str) -> str:
    """Starts the build that brings a licence into the published image. Returns what was started."""
    from backend.app.central import engines, vendorfetch

    if pack_id in engines._running:
        return "queued"  # the running build reads its licence already; the next one takes this one
    if engines.can_refresh(pack_id):
        inp = engines.root() / f".in-{pack_id}-{secrets.token_hex(4)}"
        inp.mkdir(parents=True, mode=0o750)
        for n, p in files:
            shutil.copyfile(p, inp / n)
        engines.start_build(pack_id, inp, "kept", actor, mode="refresh")
        return "refresh"
    if not engines.missing_slots(pack_id):
        engines.start_build(pack_id, engines.kept_copy(pack_id), "kept", actor)
        return "full"
    if vendorfetch.url(pack_id) and "installer" in engines.missing_slots(pack_id):
        vendorfetch.start(pack_id, actor, then_build=True)
        return "download"
    return "stored"


def set_current(pack_id: str, files: list[tuple[str, Path]], code: str, actor: str) -> dict[str, Any]:
    """A new current licence: replaces only the licence the console keeps and is activated at once."""
    from backend.app.audit import record_audit
    from backend.app.central import engines

    lf = _licence_files(pack_id, files, code)
    try:
        engines.keep_inputs(pack_id, lf)
        started = _start(pack_id, lf, actor)
    finally:
        for _, p in lf:
            Path(p).unlink(missing_ok=True)
    record_audit(action="central.engine_licence_set", actor=actor, severity="WARNING", resource_type="engine_pack",
                 resource_id=pack_id, details={"which": "current", "kind": "code" if code else "file", "build": started})
    return {"which": "current", "build": started}


def set_next(pack_id: str, files: list[tuple[str, Path]], code: str, actor: str) -> dict[str, Any]:
    """The licence that follows the current one, given ahead of time."""
    from backend.app.audit import record_audit
    from backend.app.central import engines

    r = engines.recipe(pack_id)
    lf = _licence_files(pack_id, files, code)
    d = engines.next_licence_dir(pack_id)
    tmp = d.with_name(f".{d.name}.{secrets.token_hex(3)}")
    tmp.mkdir(parents=True, mode=0o700)
    started = "stored"
    try:
        for n, p in lf:
            shutil.copyfile(p, tmp / n)
            (tmp / n).chmod(0o600)
        shutil.rmtree(d, ignore_errors=True)
        tmp.replace(d)
        if r.get("reserve") == "vendor" and engines.can_refresh(pack_id) and pack_id not in engines._running:
            started = _start(pack_id, [(engines.reserve_name(n), p) for n, p in lf], actor)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        for _, p in lf:
            Path(p).unlink(missing_ok=True)
    record_audit(action="central.engine_licence_set", actor=actor, severity="WARNING", resource_type="engine_pack",
                 resource_id=pack_id, details={"which": "next", "kind": "code" if code else "file", "build": started})
    return {"which": "next", "build": started}


def clear_next(pack_id: str, actor: str) -> None:
    from backend.app.audit import record_audit
    from backend.app.central import engines

    engines.recipe(pack_id)
    shutil.rmtree(engines.next_licence_dir(pack_id), ignore_errors=True)
    record_audit(action="central.engine_licence_cleared", actor=actor, severity="WARNING", resource_type="engine_pack",
                 resource_id=pack_id, details={"which": "next"})


def promote(pack_id: str, actor: str = "licence") -> str:
    """The next licence becomes the current one (ESET: a day before the current one ends)."""
    from backend.app.audit import record_audit
    from backend.app.central import engines

    d = engines.next_licence_dir(pack_id)
    names = engines.next_licence(pack_id)
    if not names:
        return "none"
    stage_dir = engines.root() / f".promote-{pack_id}-{secrets.token_hex(3)}"
    shutil.copytree(d, stage_dir)
    try:
        lf = [(n, stage_dir / n) for n in names]
        engines.keep_inputs(pack_id, lf)
        shutil.rmtree(d, ignore_errors=True)
        started = _start(pack_id, lf, actor)
    finally:
        shutil.rmtree(stage_dir, ignore_errors=True)
    record_audit(action="central.engine_licence_switched", actor=actor, severity="WARNING", resource_type="engine_pack",
                 resource_id=pack_id, details={"build": started})
    return started


def after_publish(pack_id: str, prev: dict[str, Any] | None, meta: dict[str, Any]) -> None:
    """KESL switched to its reserve key by itself: the stored next licence is now the current one."""
    from backend.app.central import engines

    try:
        r = engines.recipe(pack_id)
    except engines.BuildRejected:
        return
    lic, old = meta.get("licence") or {}, (prev or {}).get("licence") or {}
    if r.get("reserve") != "vendor" or not engines.next_licence(pack_id) or not lic or lic.get("reserve"):
        return
    if old.get("reserve") and str(lic.get("expires") or "") > str(old.get("expires") or ""):
        d = engines.next_licence_dir(pack_id)
        names = engines.next_licence(pack_id)
        engines.keep_inputs(pack_id, [(n, d / n) for n in names])
        shutil.rmtree(d, ignore_errors=True)


# ------------------------------------------------------------------------------------------ the minute timer
def tick(db, now: datetime | None = None, force: bool = False) -> dict[str, Any]:
    """Alerts and automatic steps for every licensed engine; runs at most once an hour."""
    from backend.app.central import engines, monitor

    now = now or datetime.now(timezone.utc)
    with _tick_lock:
        last = _last_tick.get("all")
        if not force and last and now - last < timedelta(hours=1):
            return {}
        _last_tick["all"] = now
    today = now.date()
    entries: list[dict[str, Any]] = []
    actions: dict[str, str] = {}
    for r in engines.recipes():
        pid = r["pack_id"]
        if not (r.get("needs") or {}).get("licence"):
            continue
        meta = engines.info(pid)
        lic = (meta or {}).get("licence") or {}
        if not lic:
            continue
        left = days_left(lic, today)
        problem = lic.get("active") is False
        if left is None and not problem:
            continue
        nxt = bool(engines.next_licence(pid))
        if left is not None and left <= 30 or problem:
            entries.append({"pack": pid, "name": (r.get("engine") or {}).get("name", pid), "expires": lic.get("expires", ""),
                            "days_left": left, "next": nxt or bool(lic.get("reserve")), "status": lic.get("status", "")})
        if pid in engines._running:
            continue
        checked = monitor._parse(lic.get("checked_at"))
        try:
            if r.get("reserve") == "console" and nxt and (problem or (left is not None and left <= 1)):
                actions[pid] = promote(pid)
            elif left is not None and left <= 1 and engines.can_refresh(pid) and (not checked or now - checked > timedelta(hours=12)):
                # a renewal under the same key (or KESL's own switch to the reserve key) is read by a refresh
                engines.start_build(pid, None, "kept", "licence", mode="refresh")
                actions[pid] = "refresh"
        except Exception as exc:  # an automatic step never stops the alerts
            log.warning("licence step for %s failed: %s", pid, exc)
    rows = entries
    if rows:
        worst = min((e["days_left"] for e in rows if e["days_left"] is not None), default=0)
        st = stage(worst) if worst is not None else 0
        if any(e["days_left"] is None for e in rows):
            st = 0
        sev = "critical" if st <= 7 else "warning"
        from backend.app.db import CentralAlert

        row = (db.query(CentralAlert).filter(CentralAlert.kind == "engine_licence", CentralAlert.device_pk.is_(None),
                                             CentralAlert.status.in_(["open", "acknowledged"])).first())
        import json as _json

        prev_stage = _json.loads(row.detail_json or "{}").get("stage") if row is not None else None
        a = monitor.open_alert(db, None, "engine_licence", {"engines": rows, "stage": st}, severity=sev)
        if row is not None and prev_stage != st:
            a.status = "open"  # the next reminder step asks for attention again, also after an acknowledgement
            monitor._later(db, dict(action="central.engine_licence_reminder", actor="central",
                                    severity=monitor.AUDIT_SEVERITY[sev], resource_type="central_alert", row=a,
                                    details={"engines": [e["pack"] for e in rows], "stage": st}))
    else:
        monitor.resolve_console(db, {"engine_licence"})
    monitor.commit(db)
    return {"alerts": rows, "actions": actions}
