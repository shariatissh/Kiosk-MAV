"""2.17: closing the drives when a person leaves the kiosk.

A drive opened with its password (BitLocker, LUKS, FileVault) and archives opened with theirs stayed open after
sign-out, so the next person at the kiosk could look into them. Now the kiosk remembers which sessions opened a drive,
and closes it (locks, unmounts, deletes the opened archives) when none of them is alive any more: at sign-out, when
the next person signs in, and by the janitor after an idle or expired session. A drive a transfer reads from is left
alone; the transfer closes it at its end. After a restart nobody is remembered, so a drive found open is closed unless
somebody is signed in on the kiosk's own screen.
"""

from __future__ import annotations

import logging
import threading
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from backend.app.audit import record_audit
from backend.app.auth.security import _aware, ip_in_networks
from backend.app.config import get_config_manager
from backend.app.db import AuthSession, TransferSession

log = logging.getLogger("kiosk_mav.local_screen")
LOOPBACK = ["127.0.0.0/8", "::1/128"]
_lock = threading.Lock()


def is_local(ip: str) -> bool:
    return ip in ("", "testclient") or ip_in_networks(ip, LOOPBACK)


_users: dict[str, set[int]] = {}  # drive id -> sessions that opened it


def note_use(device_id: str, session_id: int | None) -> None:
    if session_id is not None:
        with _lock:
            _users.setdefault(device_id, set()).add(session_id)


def _live_sessions(db: Session) -> list[AuthSession]:
    now = datetime.now(timezone.utc)
    idle = timedelta(minutes=get_config_manager().config.auth.idle_timeout_minutes)
    return [s for s in db.query(AuthSession).filter(AuthSession.revoked_at.is_(None)).all()
            if _aware(s.expires_at) > now and _aware(s.last_seen_at) + idle > now]


def drives_in_use(db: Session) -> set[str]:
    from backend.app.pipeline.engine import ACTIVE_STATUSES
    from backend.app.storage.secure import IN_USE

    rows = db.query(TransferSession.usb_device_id).filter(TransferSession.status.in_(list(ACTIVE_STATUSES))).all()
    return {r[0] for r in rows if r[0]} | set(IN_USE)


def release_left(db: Session, actor: str = "system") -> list[str]:
    """Closes every drive whose people have all left. Never raises: signing in or out must not fail for a drive."""
    from backend.app.usb.monitor import open_drives, release_drives

    try:
        live = _live_sessions(db)
        ids = {s.id for s in live}
        at_screen = any(is_local(s.client_ip or "") for s in live)
        busy = drives_in_use(db)
        with _lock:
            known = {d: set(u) for d, u in _users.items()}
        gone = {d for d in open_drives() | set(known)
                if d not in busy and not (known[d] & ids if d in known else at_screen)}
        if not gone:
            return []
        closed = release_drives(gone)
        with _lock:
            for d in gone:
                _users.pop(d, None)
    except Exception:
        log.exception("closing drives failed")
        return []
    if closed:
        record_audit(action="usb.closed_on_leave", actor=actor, resource_type="usb_device", resource_id=closed[0],
                     details={"devices": closed}, db=db)
    return closed
