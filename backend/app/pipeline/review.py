"""2.8: the review step as a live background job.

Before 2.8 the review was one request: the screen showed a waiting mark until the whole drive had been walked
and every file read, which on a big drive looked like a frozen kiosk. Now ``POST /api/usb/devices/{id}/review``
starts a job and the screen polls ``GET /api/usb/reviews/{id}?since=<seq>`` a few times a second. The job reports
what is really happening, nothing invented:

* phase ``walk``: folders and files found so far, the folder being read, archives being opened;
* phase ``check``: files whose content is read (only files the role's formats allow; the rest are decided from the
  name), with a measured speed and a time estimate once the number of files left is known;
* a feed of decisions (allowed, not allowed with the reason, disguised, system file), newest last;
* phase ``done`` with the same result the old ``/preflight`` endpoint returned, or ``failed`` / ``cancelled``.

A job belongs to the user who started it; starting a new one cancels that user's previous job. Finished jobs are
kept for ``KEEP_SECONDS`` so the start endpoint can reuse the result instead of reading every file again (the
transfer worker still checks every file again before copying, so reusing it never weakens a check).
"""

from __future__ import annotations

import secrets
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from backend.app.scanners.validator import needs_content_check

KEEP_SECONDS = 15 * 60
EVENT_BUFFER = 600       # decisions kept for the feed
EVENTS_PER_POLL = 80     # newest decisions sent per poll; the counters are always exact
SLOW_FILE_SECONDS = 4.0  # after this the screen names the slow file ("reading a big file")


class ReviewCancelled(Exception):
    pass


@dataclass
class ReviewJob:
    id: str
    username: str
    device_id: str
    selected_paths: list[str]
    phase: str = "starting"  # starting | walk | check | done | failed | cancelled
    started: float = field(default_factory=time.monotonic)
    finished: float = 0.0
    folders: int = 0
    n_found: int = 0
    found_bytes: int = 0
    to_read: int = 0         # files whose content must be read (allowed format, not junk, safe name)
    read: int = 0
    n_decided: int = 0
    valid: int = 0
    valid_bytes: int = 0
    blocked: int = 0
    spoofed: int = 0
    junk: int = 0
    archives: int = 0
    current_folder: str = ""
    current_file: str = ""
    current_since: float = 0.0
    check_started: float = 0.0
    seq: int = 0
    events: deque = field(default_factory=lambda: deque(maxlen=EVENT_BUFFER))
    result: dict[str, Any] | None = None
    valid_paths: dict[str, int] = field(default_factory=dict)
    error: dict[str, Any] | None = None
    cancel: threading.Event = field(default_factory=threading.Event)
    lock: threading.Lock = field(default_factory=threading.Lock)
    policy: Any = None

    # ---- callbacks from collect_selected_files / evaluate_preflight (worker threads) ----
    def _stop(self) -> None:
        if self.cancel.is_set():
            raise ReviewCancelled()

    def folder(self, path: str) -> None:
        self._stop()
        with self.lock:
            self.folders += 1
            self.current_folder = path

    def archive(self, path: str) -> None:
        self._stop()
        with self.lock:
            self.archives += 1
            self.current_file = path
            self.current_since = time.monotonic()
            self._event({"path": path, "kind": "archive"})

    def found(self, rel: str, size: int) -> None:
        self._stop()
        with self.lock:
            self.n_found += 1
            self.found_bytes += size
            if self.policy is not None and needs_content_check(rel, self.policy):
                self.to_read += 1

    def reading(self, rel: str) -> None:
        with self.lock:
            self.current_file = rel
            self.current_since = time.monotonic()

    def decided(self, item: Any, kind: str) -> None:
        self._stop()
        with self.lock:
            self.n_decided += 1
            if self.policy is not None and needs_content_check(item.rel, self.policy):
                self.read += 1
            if kind == "valid":
                self.valid += 1
                self.valid_bytes += item.size
            elif kind == "blocked":
                self.blocked += 1
            elif kind == "spoofed":
                self.spoofed += 1
            else:
                self.junk += 1
            if kind != "junk":  # system files only count; they would flood the feed
                ev = {"path": item.rel, "kind": kind, "size": item.size}
                if item.reason and kind != "valid":
                    ev["reason"] = item.reason
                if getattr(item, "verdict", "") and kind != "valid":
                    ev["verdict"] = item.verdict
                if getattr(item, "note", None) and kind == "valid":
                    ev["note"] = item.note  # 2.11: transferred, with a note (e.g. a PNG saved as .jpg)
                self._event(ev)

    def _event(self, ev: dict[str, Any]) -> None:
        self.seq += 1
        ev["seq"] = self.seq
        self.events.append(ev)

    # ---- the poll answer ----
    def snapshot(self, since: int = 0) -> dict[str, Any]:
        now = time.monotonic()
        with self.lock:
            elapsed = (self.finished or now) - self.started
            rate = 0.0
            eta = None
            if self.phase == "check" and self.check_started:
                spent = max(0.001, now - self.check_started)
                rate = self.read / spent
                left = max(0, self.to_read - self.read)
                # an estimate only once it can be honest: enough files read and enough time measured
                if self.read >= 20 and spent >= 2 and rate > 0:
                    eta = int(left / rate) + 1 if left else 0
            elif self.phase == "walk":
                rate = self.n_found / max(0.001, elapsed)
            new = [e for e in self.events if e["seq"] > since]
            dropped = max(0, len(new) - EVENTS_PER_POLL)
            slow = ""
            if self.phase in ("walk", "check") and self.current_file and self.current_since \
                    and now - self.current_since >= SLOW_FILE_SECONDS:
                slow = self.current_file
            out: dict[str, Any] = {
                "id": self.id, "phase": self.phase, "elapsed": round(elapsed, 1),
                "folders": self.folders, "found": self.n_found, "found_bytes": self.found_bytes,
                "to_read": self.to_read, "read": self.read, "decided": self.n_decided,
                "valid": self.valid, "valid_bytes": self.valid_bytes, "blocked": self.blocked,
                "spoofed": self.spoofed, "junk": self.junk, "archives": self.archives,
                "current_folder": self.current_folder, "current_file": self.current_file,
                "slow_file": slow, "rate": round(rate, 1), "eta_seconds": eta,
                "seq": self.seq, "events": new[-EVENTS_PER_POLL:], "dropped": dropped,
            }
            if self.phase == "done":
                out["result"] = self.result
            if self.phase == "failed":
                out["error"] = self.error
        return out


_jobs: dict[str, ReviewJob] = {}
_jobs_lock = threading.Lock()


def _forget_old(now: float) -> None:
    for jid, job in list(_jobs.items()):
        if job.finished and now - job.finished > KEEP_SECONDS:
            _jobs.pop(jid, None)


def start_review(username: str, device_id: str, selected_paths: list[str], policy: Any,
                 work: Callable[[ReviewJob], dict[str, Any]],
                 on_error: Callable[[Exception], dict[str, Any]]) -> ReviewJob:
    """Starts ``work(job)`` in a thread. ``work`` walks and checks with the job as progress and returns the
    review result; ``on_error`` turns an exception into ``{"status": int, "detail": ...}`` for the screen."""
    job = ReviewJob(id=secrets.token_urlsafe(12), username=username, device_id=device_id,
                    selected_paths=list(selected_paths), policy=policy)
    with _jobs_lock:
        now = time.monotonic()
        _forget_old(now)
        for old in _jobs.values():
            if old.username == username and not old.finished:
                old.cancel.set()
        _jobs[job.id] = job

    def run() -> None:
        try:
            result = work(job)
            with job.lock:
                job.result = result
                job.phase = "done"
        except ReviewCancelled:
            with job.lock:
                job.phase = "cancelled"
        except Exception as exc:  # reported to the screen, never raised in the thread
            with job.lock:
                job.error = on_error(exc)
                job.phase = "failed"
        finally:
            with job.lock:
                job.finished = time.monotonic()
                job.current_file = ""

    threading.Thread(target=run, name=f"review-{job.id[:6]}", daemon=True).start()
    return job


def get_review(job_id: str, username: str) -> ReviewJob | None:
    with _jobs_lock:
        job = _jobs.get(job_id)
    if job is None or job.username != username:
        return None
    return job


def set_phase(job: ReviewJob, phase: str) -> None:
    with job.lock:
        job.phase = phase
        if phase == "check":
            job.check_started = time.monotonic()
            job.current_folder = ""


def reusable_review(job_id: str | None, username: str, device_id: str, paths: list[str]) -> ReviewJob | None:
    """A finished review of this user and drive that already approved every path in ``paths``."""
    if not job_id:
        return None
    job = get_review(job_id, username)
    if job is None or job.phase != "done" or job.device_id != device_id or not paths:
        return None
    if time.monotonic() - job.finished > KEEP_SECONDS:
        return None
    if any(p not in job.valid_paths for p in paths):
        return None
    return job
