"""2.13: the administrator's "File test" page (File protection › File test).

An administrator drops one or more files (2.16: up to ``MAX_UPLOADS`` in one test), picks a role and a destination,
and sees what the kiosk would do with each file in a real transfer, and why. Several files are tested together as
**one transfer**: the role's limits on file count and total size apply to them as a whole, and a file that stops the
transfer stops it for all of them. The file runs through the **same code** as a transfer, in a dry run:

  archives opened as the role says (``usb.monitor.collect_selected_files``) -> quick check of names, formats and real
  content (``pipeline.preflight.evaluate_preflight``) -> deep content check (``scanners.validator.validate_media_file``)
  -> every enabled antivirus and YARA (``scan_many``, the transfer's group call) -> the transfer's decisions (scan
  coverage, approved software, CDR, scan policy actions).

Nothing is transferred, quarantined, recorded as a transfer or requested for approval. The file lives only in the
scratch folder (``<scratch>/filetest/<id>``) and is deleted as soon as the test ends (and at start-up if the kiosk
stopped in the middle). One test runs at a time on the whole kiosk, its files together are at most ``MAX_MB``, and the
only record is one ``admin.file_test`` audit line with the files' names and the verdict.

Upload (2.16): the page sends the files one after another to the same address, each as a raw body. The first request
takes the kiosk's test slot and answers with the test's id; the next ones name that id (``test_id``); the one with
``last=1`` starts the test. A test whose upload stopped half way frees the slot by itself after ``IDLE_SECONDS``. The live screen polls
``GET /api/admin/file-test/{id}``: phases, each engine's state and the result are real, nothing is invented.
"""

from __future__ import annotations

import hashlib
import secrets
import shutil
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from backend.app import cdr
from backend.app.auth.security import CurrentUser, require_admin
from backend.app.config import get_config_manager
from backend.app.db import get_db

MAX_MB = 500                 # the files of one test together (2.16: one file before)
MAX_UPLOADS = 100            # 2.16: files an administrator may drop into one test
IDLE_SECONDS = 120           # 2.16: an upload that stopped half way frees the kiosk's test slot after this
MAX_FILES = 1000             # files inside one archive that a test checks
KEEP_SECONDS = 15 * 60       # a finished result stays readable this long (the file itself is already gone)
PHASES = ("open", "type", "content", "antivirus", "decide")

# The verdict of the whole test, worst first. "start" = the transfer would not even start.
ORDER = ("start", "infected", "disguised", "stops", "not_transferred", "held", "ignored", "pass")  # 2.15: held = waits for an administrator


class FileTestBusy(Exception):
    def __init__(self, by: str) -> None:
        super().__init__(by)
        self.by = by


class FileTestCancelled(Exception):
    pass


def work_root() -> Path:
    return Path(get_config_manager().config.paths.scratch_dir) / "filetest"


def cleanup_leftovers() -> int:
    """At start-up: a test interrupted by a restart leaves its folder behind; nothing in it is kept."""
    root = work_root()
    n = 0
    if root.is_dir():
        for p in root.iterdir():
            shutil.rmtree(p, ignore_errors=True)
            n += 1
    return n


def safe_name(raw: str) -> str:
    name = PurePosixPath((raw or "").replace("\\", "/")).name.strip()
    name = "".join(ch for ch in name if ch >= " " and ch not in "\x7f/")
    if name in ("", ".", ".."):
        name = "file"
    return name[:200]


@dataclass
class FileTestJob:
    id: str
    username: str
    role: str
    destination_id: int
    name: str
    folder: Path
    size: int = 0
    sha256: str = ""
    phase: str = "upload"            # upload | open | type | content | antivirus | decide | done | failed | cancelled
    phase_times: dict[str, float] = field(default_factory=dict)
    started: float = field(default_factory=time.monotonic)
    finished: float = 0.0
    files_total: int = 0
    files_done: int = 0
    current: str = ""
    uploads: list[dict[str, Any]] = field(default_factory=list)   # 2.16: the dropped files, {"name", "size"}
    touched: float = field(default_factory=time.monotonic)        # last byte received (upload phase)
    receiving: bool = False
    engines: list[dict[str, Any]] = field(default_factory=list)
    result: dict[str, Any] | None = None
    error: str = ""
    cancel: threading.Event = field(default_factory=threading.Event)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def set_phase(self, phase: str) -> None:
        if self.cancel.is_set():
            raise FileTestCancelled()
        with self.lock:
            self.phase = phase
            self.phase_times[phase] = time.monotonic()

    def snapshot(self) -> dict[str, Any]:
        now = time.monotonic()
        with self.lock:
            out: dict[str, Any] = {
                "id": self.id, "phase": self.phase, "name": self.name, "size": self.size,
                "count": len(self.uploads), "names": [u["name"] for u in self.uploads[:MAX_UPLOADS]],
                "elapsed": round((self.finished or now) - self.started, 1),
                "files_total": self.files_total, "files_done": self.files_done, "current": self.current,
                "engines": [dict(e) for e in self.engines],
                "phases_done": [p for p in PHASES if p in self.phase_times and p != self.phase],
            }
            if self.phase == "done":
                out["result"] = self.result
            if self.phase == "failed":
                out["error"] = self.error
        return out


_jobs: dict[str, FileTestJob] = {}
_jobs_lock = threading.Lock()
_running: list[FileTestJob] = []   # at most one: the test that holds the kiosk's single slot


def reserve(username: str, role: str, destination_id: int, name: str) -> FileTestJob:
    """Takes the kiosk's single test slot before the upload starts (FileTestBusy when another test runs)."""
    with _jobs_lock:
        stale = [j for j in _running if j.phase == "upload" and not j.receiving
                 and time.monotonic() - j.touched > IDLE_SECONDS]
    for j in stale:   # the page that started this upload went away; nothing of it is kept
        release(j, "cancelled")
    with _jobs_lock:
        now = time.monotonic()
        for jid, j in list(_jobs.items()):
            if j.finished and now - j.finished > KEEP_SECONDS:
                _jobs.pop(jid, None)
        if _running:
            raise FileTestBusy(_running[0].username)
        jid = secrets.token_urlsafe(12)
        folder = work_root() / jid
        job = FileTestJob(id=jid, username=username, role=role, destination_id=destination_id, name=safe_name(name),
                          folder=folder)
        _running.append(job)
        _jobs[jid] = job
    return job


def busy() -> bool:
    with _jobs_lock:
        return bool(_running)


def release(job: FileTestJob, phase: str | None = None, error: str = "",
            result: dict[str, Any] | None = None) -> None:
    """Ends a test: the file and anything opened from it are deleted, the slot is freed.

    The files go first and the end state is shown after, so a screen that sees "done" can trust that
    nothing is left on disk; the slot is freed in the same step, so "Test another file" is never busy."""
    from backend.app.usb import archives

    drive = job.folder / "drive"
    try:
        archives.forget(scope=str(drive.resolve()))
    except Exception:  # cleanup must never fail the answer
        pass
    shutil.rmtree(job.folder, ignore_errors=True)
    with job.lock:
        if result is not None:
            job.result = result
        if phase:
            job.phase = phase
        if error:
            job.error = error
        job.finished = job.finished or time.monotonic()
        job.current = ""
        with _jobs_lock:
            if job in _running:
                _running.remove(job)


def get_job(job_id: str) -> FileTestJob | None:
    with _jobs_lock:
        return _jobs.get(job_id)


def drive_dir(job: FileTestJob) -> Path:
    """The uploaded files sit together in a folder that plays the part of the USB drive."""
    return job.folder / "drive"


def drive_path(job: FileTestJob) -> Path:
    """The first uploaded file (2.13 had only one)."""
    return drive_dir(job) / job.name


def unique_name(job: FileTestJob, raw: str) -> str:
    """Two dropped files with the same name (from two folders) both stay: the second becomes ``name (2).ext``."""
    name = safe_name(raw).rstrip(":") or "file"   # "x::" is how the kiosk names an archive's folder
    taken = {u["name"].lower() for u in job.uploads}
    if name.lower() not in taken:
        return name
    p = PurePosixPath(name)
    stem, suf = (p.stem, p.suffix) if p.stem else (name, "")
    i = 2
    while f"{stem} ({i}){suf}".lower() in taken:
        i += 1
    return f"{stem} ({i}){suf}"


def start(job: FileTestJob) -> None:
    def run() -> None:
        try:
            result = _run(job)
            _audit(job, result.get("verdict", ""))
            release(job, "done", result=result)
        except FileTestCancelled:
            release(job, "cancelled")
        except Exception as exc:  # reported to the screen, never raised in the thread
            release(job, "failed", f"{exc.__class__.__name__}: {exc}"[:500])
            _audit(job, "error")

    threading.Thread(target=run, name=f"filetest-{job.id[:6]}", daemon=True).start()


def _audit(job: FileTestJob, verdict: str) -> None:
    from backend.app.audit import record_audit

    # only the files' names and the verdict (plus the role and destination they were tested against); no content,
    # no hash, nothing that could rebuild a file
    names = [u["name"] for u in job.uploads] or [job.name]
    rid = names[0] if len(names) == 1 else f"{names[0]} (+{len(names) - 1})"
    details: dict[str, Any] = {"file": names[0], "verdict": verdict, "role": job.role,
                               "destination_id": job.destination_id}
    if len(names) > 1:
        details.update(files=names[:MAX_UPLOADS], count=len(names))
    record_audit(action="admin.file_test", actor=job.username, resource_type="file_test", resource_id=rid[:200],
                 details=details)


# ------------------------------------------------------------------------------------------------- the dry run
def _ext(rel: str) -> str:
    return PurePosixPath(rel).suffix.lstrip(".").lower()


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def _real_type(path: Path) -> dict[str, str]:
    from backend.app.scanners import filetype

    try:
        rt = filetype.identify(path)
    except Exception:  # only for display
        return {}
    return {"id": rt.id, "label": rt.label, "label_fa": rt.label_fa, "group": rt.group}


def _scan(job: FileTestJob, paths: list[Path], scanners: list[Any]) -> list[list[Any]]:
    """Every engine checks every file once (``scan_many``, as a transfer group does), engines side by side within
    the kiosk's RAM limit; each engine's row on the screen changes when that engine really starts and finishes."""
    from backend.app.enginepack.resources import max_parallel
    from backend.app.scanners.base import ScanResult, ScanVerdict

    if not paths or not scanners:
        return [[] for _ in paths]
    with job.lock:
        job.engines = [{"id": s.engine_id, "name": s.name, "type": s.engine_type, "required": bool(s.required),
                        "state": "wait"} for s in scanners]

    def one(i: int, scanner: Any) -> list[Any]:
        t0 = time.monotonic()
        with job.lock:
            job.engines[i]["state"] = "run"
        try:
            got = scanner.scan_many(paths)
            if len(got) != len(paths):
                raise RuntimeError("the engine returned a wrong number of results")
            for r in got:
                r.counted = scanner.counted
        except Exception as exc:  # an engine failure is an "error" verdict, never "clean"
            got = [ScanResult(engine_id=scanner.engine_id, engine_name=scanner.name, engine_type=scanner.engine_type,
                              verdict=ScanVerdict.ERROR, details=f"{exc}", required=scanner.required) for _ in paths]
        with job.lock:
            e = job.engines[i]
            e["state"] = "done"
            e["ms"] = int((time.monotonic() - t0) * 1000)
            e["db_version"] = next((r.db_version for r in got if r.db_version), "")
            bad = [r for r in got if r.verdict == ScanVerdict.INFECTED]
            err = [r for r in got if r.verdict == ScanVerdict.ERROR]
            skip = [r for r in got if r.verdict == ScanVerdict.SKIPPED_OVERSIZE]
            e["verdict"] = "infected" if bad else "error" if err else "skipped" if skip else "clean"
            e["found"] = len(bad)
            e["threat"] = bad[0].threat_name if bad else ""
            e["details"] = (err[0].details if err else skip[0].details if skip else "")[:300]
        return got

    per_engine: list[list[Any]] = [[] for _ in scanners]
    with ThreadPoolExecutor(max_workers=max(1, max_parallel(len(scanners)))) as pool:
        futs = {pool.submit(one, i, s): i for i, s in enumerate(scanners)}
        for fut in as_completed(futs):
            per_engine[futs[fut]] = fut.result()
    out: list[list[Any]] = []
    for k in range(len(paths)):
        out.append(sorted((per_engine[i][k] for i in range(len(scanners))), key=lambda r: r.engine_id))
    return out


def _file_entry(rel: str, size: int, real: dict[str, str]) -> dict[str, Any]:
    return {"path": rel, "ext": _ext(rel), "size": size, "real": real, "outcome": "", "reason": "", "verdict": "",
            "rule": {}, "note": None, "scanned": False, "engines": [], "in_transfer": True}


def _run(job: FileTestJob) -> dict[str, Any]:
    from backend.app.db import ApprovedSoftware, StorageDestination, get_session_factory
    from backend.app.pipeline.preflight import LEFT_OUT_VERDICTS, evaluate_preflight
    from backend.app.roles import apply_role_to_policy
    from backend.app.scanners.base import ScanVerdict
    from backend.app.scanners.registry import (
        check_fail_closed_gate,
        discount_unhealthy,
        get_active_scanners,
        scan_file_multi_engine,
    )
    from backend.app.scanners.validator import ValidationStatus, validate_media_file
    from backend.app.scanners.verdict import FileVerdict, evaluate_scan_results
    from backend.app.software_gate import is_software
    from backend.app.usb.monitor import collect_selected_files

    cfg = get_config_manager().config
    db = get_session_factory()()
    try:
        policy, role_pol = apply_role_to_policy(job.role, global_policy=cfg.policy, db=db)
        dest = db.query(StorageDestination).filter(StorageDestination.id == job.destination_id).first()
        drive = drive_dir(job)
        if not job.uploads:   # 2.13 callers that wrote a single file themselves
            job.uploads = [{"name": job.name, "size": job.size}]
        tops = [drive / u["name"] for u in job.uploads]
        shas = {u["name"]: _sha256(t) for u, t in zip(job.uploads, tops, strict=True)}
        job.sha256 = shas[job.uploads[0]["name"]]
        start_problems: list[dict[str, Any]] = []

        # the transfer's start conditions: healthy engines, destination switched on and allowed for the role
        gate_ok, gate_msg, snapshots = check_fail_closed_gate(db)
        if not gate_ok:
            start_problems.append({"code": "gate", "reason": gate_msg})
        if dest is None or not dest.enabled:
            start_problems.append({"code": "dest_off", "reason": dest.name if dest else ""})
        elif role_pol.allowed_destination_ids and dest.id not in role_pol.allowed_destination_ids:
            start_problems.append({"code": "dest_role", "reason": dest.name})

        # 1. archives open like on a drive (the role decides); the files sit together in a folder playing the drive.
        # Each dropped file is walked on its own so every file found (an archive's content too) is known to belong
        # to the file that was dropped.
        job.set_phase("open")
        expand = role_pol.archive_action == "extract"
        listed: list[tuple[Path, str, int]] = []
        owner: dict[str, int] = {}          # path in the test -> index of the dropped file it came from
        for i, u in enumerate(job.uploads):
            if job.cancel.is_set():
                raise FileTestCancelled()
            with job.lock:
                job.current = u["name"]
            part = collect_selected_files(drive, [u["name"]], expand_archives=expand,
                                          allowed_exts=role_pol.allowed_extensions, actor=job.username, quiet=True)
            for src, rel, size in part:
                if rel in owner:   # two archives opening into the same folder name (a.zip and a.rar)
                    head, _, rest = rel.partition("/")
                    k = 2
                    while f"{head}-{k}/{rest}" in owner:
                        k += 1
                    rel = f"{head}-{k}/{rest}"
                owner[rel] = i
                listed.append((src, rel, size))
            if len(listed) > MAX_FILES:
                raise ValueError(f"the files hold {len(listed)} files; a test checks at most {MAX_FILES}")
        with job.lock:
            job.files_total = len(listed)
            job.current = ""
        entries: dict[str, dict[str, Any]] = {}
        for src, rel, size in listed:
            entries[rel] = _file_entry(rel, size, _real_type(src))
            entries[rel]["upload"] = owner[rel]

        # 2. quick check: names, role formats, real content against the name, size limits
        job.set_phase("type")
        pre = evaluate_preflight(listed, policy, role_pol)
        srcs = {rel: src for src, rel, _ in listed}
        for kind, items in (("junk", pre.junk), ("blocked", pre.blocked), ("spoofed", pre.spoofed), ("valid", pre.valid)):
            for it in items:
                e = entries[it.rel]
                e["verdict"] = it.verdict or ""
                if it.note:
                    e["note"] = it.note
                if kind == "junk":
                    e.update(outcome="ignored", reason=it.reason, rule={"code": "junk"})
                elif kind == "blocked":
                    code = _blocked_code(it.reason, it.verdict, e["ext"], policy, role_pol)
                    e.update(outcome="not_transferred", reason=it.reason, rule={"code": code})
                elif kind == "spoofed":
                    e.update(outcome="disguised", reason=it.reason, rule={"code": "spoof_action",
                                                                         "value": policy.spoof_action})
        if pre.quota_violations:
            start_problems.append({"code": "quota", "reason": " | ".join(pre.quota_violations)})

        # 3. deep check of the files that passed (structure, ffprobe, macros), on the very bytes that would be sent
        job.set_phase("content")
        vals: dict[str, Any] = {}
        for it in pre.valid:
            if job.cancel.is_set():
                raise FileTestCancelled()
            with job.lock:
                job.current = it.rel
            e = entries[it.rel]
            val = validate_media_file(it.src, it.rel, policy)
            vals[it.rel] = val
            if val.note_dict():
                e["note"] = val.note_dict()
            e["verdict"] = val.verdict or e["verdict"]
            if val.active_content:
                e["active_content"] = list(val.active_content)
            if val.status == ValidationStatus.UNVERIFIABLE:
                e.update(outcome="stops", reason=val.reason, rule={"code": "deep"})
            elif val.status == ValidationStatus.SKIPPED_JUNK:
                e.update(outcome="ignored", reason=val.reason, rule={"code": "junk"})
            elif val.status == ValidationStatus.BLOCKED_POLICY:
                code = _blocked_code(val.reason, val.verdict, e["ext"], policy, role_pol)
                stops = val.verdict not in LEFT_OUT_VERDICTS and policy.unsupported_action in (
                    "strict_abort_rollback", "block_preflight")
                e.update(outcome="stops" if stops else "not_transferred", reason=val.reason, rule={"code": code})
            elif val.status == ValidationStatus.SPOOFED:
                e.update(outcome="disguised", reason=val.reason, rule={"code": "spoof_action",
                                                                      "value": policy.spoof_action})
            if val.media_info:
                e["media"] = {k: val.media_info.get(k) for k in ("format", "duration", "streams") if k in val.media_info}
        with job.lock:
            job.current = ""

        # 4. every enabled antivirus and YARA. A transfer never opens a file it already refused; the test checks
        # those too (marked "for your information") so the administrator sees everything at once.
        job.set_phase("antivirus")
        scanners = discount_unhealthy(get_active_scanners(db), snapshots)
        scan_rels = [rel for rel, e in entries.items() if e["outcome"] != "ignored"]
        results = _scan(job, [srcs[r] for r in scan_rels], scanners)
        with job.lock:
            job.files_done = len(scan_rels)

        # 5. the transfer's decisions for the files still in the running
        job.set_phase("decide")
        for rel, res in zip(scan_rels, results, strict=True):
            e = entries[rel]
            e["scanned"] = True
            e["engines"] = [{"engine": r.engine_name, "type": r.engine_type, "verdict": r.verdict.value,
                             "threat": r.threat_name, "db_version": r.db_version, "ms": r.duration_ms,
                             "required": r.required, "details": (r.details or "")[:300]} for r in res]
            if e["outcome"]:
                e["in_transfer"] = False   # decided before the antivirus; a transfer never scans it
                continue
            decision = evaluate_scan_results(res, policy)
            if decision.verdict == FileVerdict.INFECTED:
                e.update(outcome="infected", reason=decision.reason, rule={"code": "malware_action",
                                                                          "value": policy.malware_action})
                continue
            if not decision.releasable:
                code = "scan_error" if decision.verdict == FileVerdict.ERROR else "votes"
                e.update(outcome="stops", reason=decision.reason, rule={"code": code,
                                                                       "value": int(policy.min_clean_verdicts_per_file)})
                continue
            if is_software(rel):
                from backend.app.software_gate import approved_for, trusted_publisher

                all_clean = bool(res) and len(res) >= max(1, len(scanners)) and all(
                    r.verdict == ScanVerdict.CLEAN for r in res)
                sha = shas[rel] if rel in shas and srcs[rel] in tops else _sha256(srcs[rel])
                row = db.query(ApprovedSoftware).filter(ApprovedSoftware.sha256 == sha).first()
                if not all_clean:
                    e.update(outcome="not_transferred", rule={"code": "software", "value": "not_clean"},
                             reason="همهٔ آنتی‌ویروس‌ها نتیجهٔ «سالم» ندادند")
                    continue
                by = None if approved_for(row, role_pol.name) else trusted_publisher(db, srcs[rel], rel, role_pol.name)
                if by is not None:
                    e["trusted_publisher"] = by.publisher
                elif not approved_for(row, role_pol.name):  # 2.15: held for an administrator, the rest goes on
                    e.update(outcome="held", rule={"code": "software", "value": "held"},
                             reason="در کیوسک نگه داشته می‌شود تا مدیر تأیید کند؛ بعد خودش به مقصد می‌رود")
                    continue
                e["software_approved"] = True
            e.update(outcome="pass", reason=decision.reason, rule={"code": "role_format"})
            if kind := cdr.plan(rel, vals[rel], policy):
                # 2.17: rebuilt for real, as the transfer will do, and the copy is scanned as well
                rebuilt: Path | None = None
                try:
                    rebuilt, _sha, info, saved_as = cdr.prepare(kind, srcs[rel], drive.parent, f"cdr_{secrets.token_hex(6)}", rel,
                                                                vals[rel], {r.lower() for r in srcs})
                    e["cdr"] = True
                    if kind == "document":
                        e["rebuilt"] = {"removed": info["removed"], "saved_as": saved_as}
                    again = evaluate_scan_results(scan_file_multi_engine(rebuilt, scanners), policy)
                    if not again.releasable:
                        e.update(outcome="stops", reason=again.reason, rule={"code": "scan_error"})
                except cdr.CdrError as exc:
                    e.update(outcome="not_transferred", reason=cdr.left_out_reason(exc, kind),
                             rule={"code": "cdr" if kind == "image" else "active_content"})
                finally:
                    if rebuilt is not None:
                        rebuilt.unlink(missing_ok=True)

        files = sorted(entries.values(), key=lambda x: (ORDER.index(x["outcome"] or "pass"), x["path"]))
        worst = min((ORDER.index(f["outcome"] or "pass") for f in files), default=ORDER.index("not_transferred"))
        verdict = "start" if start_problems else ORDER[worst]
        if not files:
            verdict = "start" if start_problems else "not_transferred"
        # what happens to the whole transfer the files would be in
        effect = "none"
        if start_problems:
            effect = "no_start"
        elif any(f["outcome"] == "stops" for f in files):
            effect = "stops"
        elif any(f["outcome"] == "infected" for f in files):
            effect = "stops" if policy.malware_action == "strict_abort_rollback" else "continues"
        elif any(f["outcome"] == "disguised" for f in files):
            effect = "stops" if policy.spoof_action == "strict_abort_rollback" else "continues"
        counts = {k: sum(1 for f in files if f["outcome"] == k) for k in ORDER if k != "start"}
        allowed = _allowed(policy)

        # 2.16: one answer per dropped file (its own verdict, its files, each engine's answer for it)
        uploads: list[dict[str, Any]] = []
        for i, (u, t) in enumerate(zip(job.uploads, tops, strict=True)):
            mine = [f for f in files if f.get("upload") == i]
            w = min((ORDER.index(f["outcome"] or "pass") for f in mine), default=ORDER.index("not_transferred"))
            opened = expand and not (len(mine) == 1 and srcs.get(mine[0]["path"]) == t)
            ext = _ext(u["name"])
            uploads.append({
                "index": i, "name": u["name"], "size": u["size"], "sha256": shas[u["name"]], "ext": ext,
                "real": _real_type(t), "claimed": _claimed(ext), "match": _matches(t, ext),
                "allows_ext": ext in allowed, "verdict": ORDER[w],
                "archive": {"opened": opened, "files": len(mine),
                            "left_out": opened and all(srcs.get(f["path"]) != t for f in mine),
                            "action": role_pol.archive_action} if opened or _is_archive(u["name"]) else None,
                "paths": [f["path"] for f in mine],
                "counts": {k: sum(1 for f in mine if f["outcome"] == k) for k in ORDER if k != "start"},
                "engines": _engines_of(mine, scanners),
            })
        first = uploads[0]
        return {
            "verdict": verdict, "effect": effect, "start_problems": start_problems,
            # the first dropped file's answer at the top, as in 2.13 (the page shows it alone when only one was sent)
            "name": first["name"], "size": first["size"], "sha256": first["sha256"], "ext": first["ext"],
            "real": first["real"], "claimed": first["claimed"], "match": first["match"], "archive": first["archive"],
            "uploads": uploads, "count": len(uploads), "total_size": sum(u["size"] for u in uploads),
            "role": {"name": role_pol.name, "display_name": role_pol.display_name, "allows_ext": first["allows_ext"],
                     "archive_action": role_pol.archive_action, "active_content_action": role_pol.active_content_action,
                     "software_action": role_pol.software_action, "max_file_size_mb": role_pol.max_file_size_mb,
                     "max_files_per_session": role_pol.max_files_per_session,
                     "max_session_size_mb": role_pol.max_session_size_mb},
            "destination": {"id": dest.id, "name": dest.name, "driver": dest.driver, "enabled": dest.enabled}
            if dest else None,
            "policy": {"malware_action": policy.malware_action, "spoof_action": policy.spoof_action,
                       "unsupported_action": policy.unsupported_action,
                       "min_clean_verdicts_per_file": int(policy.min_clean_verdicts_per_file),
                       "reject_trailing_data": bool(policy.reject_trailing_data), "cdr_images": bool(policy.cdr_images)},
            "engines_enabled": len(scanners), "files": files, "counts": counts,
            "seconds": round(time.monotonic() - job.started, 1),
        }
    finally:
        db.close()


def _engines_of(files: list[dict[str, Any]], scanners: list[Any]) -> list[dict[str, Any]]:
    """Each engine's answer for one dropped file (all the files found in it): the worst answer, the first threat,
    the time it spent. Same shape as the live screen's engine rows."""
    out: list[dict[str, Any]] = []
    for s in scanners:
        rows = [e for f in files for e in f.get("engines", []) if e["engine"] == s.name]
        if not rows:
            out.append({"id": s.engine_id, "name": s.name, "type": s.engine_type, "required": bool(s.required),
                        "state": "done", "verdict": "none", "found": 0, "threat": "", "db_version": "", "ms": 0,
                        "details": ""})
            continue
        bad = [r for r in rows if r["verdict"] == "infected"]
        err = [r for r in rows if r["verdict"] == "error"]
        skip = [r for r in rows if r["verdict"].startswith("skipped")]
        out.append({"id": s.engine_id, "name": s.name, "type": s.engine_type, "required": bool(s.required),
                    "state": "done", "verdict": "infected" if bad else "error" if err else "skipped" if skip else "clean",
                    "found": len(bad), "threat": bad[0]["threat"] if bad else "",
                    "db_version": next((r["db_version"] for r in rows if r["db_version"]), ""),
                    "ms": sum(int(r["ms"] or 0) for r in rows),
                    "details": (err[0]["details"] if err else skip[0]["details"] if skip else "")[:300]})
    return out


def _claimed(ext: str) -> dict[str, str]:
    """What the extension says the file is (display only)."""
    from backend.app.scanners import catalog

    if ext in catalog.NAMES:
        en, fa = catalog.NAMES[ext]
        return {"label": en, "label_fa": fa}
    return {}


def _matches(path: Path, ext: str) -> bool:
    from backend.app.scanners import filetype

    try:
        return filetype.same_format(ext, filetype.identify(path))
    except Exception:  # display only
        return False


def _allowed(policy: Any) -> set[str]:
    from backend.app.scanners.validator import allowed_set

    return allowed_set(policy)


def _is_archive(name: str) -> bool:
    from backend.app.usb import archives

    return bool(archives.archive_kind(name))


def _blocked_code(reason: str, verdict: str, ext: str, policy: Any, role_pol: Any) -> str:
    """Which rule left a file out (the screen links each code to the setting or guide section behind it)."""
    reason = reason or ""
    if verdict == "damaged":
        return "trailing" if ("انتها" in reason or "trailing" in reason.lower()) else "damaged"
    if verdict == "other":
        return "other"
    if reason.startswith("نام فایل"):
        return "name"
    if "حجم فایل" in reason:
        return "size"
    if "ماکرو" in reason or "محتوای فعال" in reason or "active" in reason.lower():
        return "active_content"
    if ext not in _allowed(policy):
        return "archive" if _is_archive(f"x.{ext}") and role_pol.archive_action == "extract" else "format"
    if "نمی‌تواند محتوای" in reason:
        return "unsupported"
    return "format"


# ------------------------------------------------------------------------------------------------- HTTP API
router = APIRouter(prefix="/api/admin/file-test", tags=["admin"])


def require_kiosk() -> None:
    if get_config_manager().config.deployment.role != "kiosk":
        raise HTTPException(status_code=404, detail="Not found")


def _admin(_k: None = Depends(require_kiosk), admin: CurrentUser = Depends(require_admin)) -> CurrentUser:
    return admin


@router.get("/options")
def api_options(admin: CurrentUser = Depends(_admin), db: Session = Depends(get_db)):
    """The roles and destinations a test can use, the size limit, and whether another test is running."""
    from backend.app.db import RoleProfile, StorageDestination
    from backend.app.storage.secure import SECURE_DRIVER

    roles = db.query(RoleProfile).order_by(RoleProfile.is_system.desc(), RoleProfile.id.asc()).all()
    dests = (db.query(StorageDestination).filter(StorageDestination.driver != SECURE_DRIVER)
             .order_by(StorageDestination.is_default.desc(), StorageDestination.id.asc()).all())
    with _jobs_lock:
        busy = _running[0].username if _running else ""
    return {
        "max_mb": MAX_MB, "max_files": MAX_UPLOADS, "busy_by": busy,
        "roles": [{"name": r.name, "display_name": r.display_name or r.name, "is_admin": bool(r.is_admin)} for r in roles],
        "destinations": [{"id": d.id, "name": d.name, "driver": d.driver, "enabled": bool(d.enabled),
                          "is_default": bool(d.is_default)} for d in dests],
    }


@router.post("")
async def api_start(request: Request, role: str, destination_id: int, test_id: str = "", last: bool = True,
                    count: int = 1, total: int = 0, admin: CurrentUser = Depends(_admin),
                    db: Session = Depends(get_db)):
    """Sends one file of a test. The page sends each file as the raw body (``application/octet-stream``, its name
    URL-encoded in ``X-File-Name``).

    2.16, several files: the first request (no ``test_id``) takes the kiosk's single test slot before a byte is
    written, so two uploads never fill the scratch disk at once, and may say how many files (``count``) and bytes
    (``total``) will follow so a test that cannot fit is refused at once. The next requests name the test
    (``test_id``); the one with ``last=1`` (the default, so one request is a whole single-file test) starts it. The
    files together are refused as soon as they pass ``MAX_MB``; any refused upload ends the whole test and frees the
    slot."""
    from urllib.parse import unquote

    from backend.app.db import RoleProfile, StorageDestination

    limit = MAX_MB * 1024 * 1024
    too_big = HTTPException(status_code=413, detail={"code": "TOO_BIG",
                                                     "message": f"The files are larger than {MAX_MB} MB together"})
    size = request.headers.get("content-length", "")
    if test_id:
        job = get_job(test_id)
        if job is None or job.username != admin.username or job.phase != "upload" or job.receiving:
            raise HTTPException(status_code=404, detail={"code": "GONE", "message": "This test is no longer kept"})
        if len(job.uploads) >= MAX_UPLOADS:
            release(job, "failed", "upload")
            raise HTTPException(status_code=400, detail={"code": "TOO_MANY", "max": MAX_UPLOADS,
                                                         "message": f"At most {MAX_UPLOADS} files in one test"})
        if size.isdigit() and job.size + int(size) > limit:
            release(job, "failed", "upload")
            raise too_big
    else:
        if not db.query(RoleProfile).filter(RoleProfile.name == role).first():
            raise HTTPException(status_code=400, detail={"code": "ROLE", "message": "Unknown role"})
        if not db.query(StorageDestination).filter(StorageDestination.id == destination_id).first():
            raise HTTPException(status_code=400, detail={"code": "DESTINATION", "message": "Unknown destination"})
        if count > MAX_UPLOADS:
            raise HTTPException(status_code=400, detail={"code": "TOO_MANY", "max": MAX_UPLOADS,
                                                         "message": f"At most {MAX_UPLOADS} files in one test"})
        need = max(int(size) if size.isdigit() else 0, max(0, total))
        if need > limit:
            raise too_big
        cfg = get_config_manager().config
        root = work_root()
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        if need:
            usage = shutil.disk_usage(root)
            if ((usage.used + need) / usage.total) * 100 >= cfg.policy.scratch_max_usage_percent \
                    or usage.free < need + 256 * 1024 * 1024:
                raise HTTPException(status_code=507, detail={"code": "NO_SPACE", "message": "Not enough scratch space"})
        try:
            job = reserve(admin.username, role, destination_id, unquote(request.headers.get("x-file-name", "")))
        except FileTestBusy as exc:
            raise HTTPException(status_code=409, detail={"code": "BUSY", "by": exc.by,
                                                         "message": "Another file test is running"}) from exc
    name = unique_name(job, unquote(request.headers.get("x-file-name", "")))
    target = drive_dir(job) / name
    received = 0
    job.receiving = True
    try:
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with target.open("xb") as out:
            async for chunk in request.stream():
                received += len(chunk)
                if job.size + received > limit:
                    raise too_big
                if job.cancel.is_set():
                    raise HTTPException(status_code=409, detail={"code": "CANCELLED", "message": "The test was stopped"})
                out.write(chunk)
        if received == 0:
            raise HTTPException(status_code=400, detail={"code": "EMPTY", "message": "The file is empty",
                                                         "name": name})
    except BaseException:
        job.receiving = False
        release(job, "failed", "upload")
        raise
    with job.lock:
        if not job.uploads:
            job.name = name
        job.uploads.append({"name": name, "size": received})
        job.size += received
        job.touched = time.monotonic()
        job.receiving = False
    if last:
        start(job)
    return job.snapshot()


@router.get("/{job_id}")
def api_poll(job_id: str, admin: CurrentUser = Depends(_admin)):
    job = get_job(job_id)
    if job is None or job.username != admin.username:
        raise HTTPException(status_code=404, detail={"code": "GONE", "message": "This test is no longer kept"})
    return job.snapshot()


@router.post("/{job_id}/cancel")
def api_cancel(job_id: str, admin: CurrentUser = Depends(_admin)):
    job = get_job(job_id)
    if job is None or job.username != admin.username:
        raise HTTPException(status_code=404, detail={"code": "GONE", "message": "This test is no longer kept"})
    job.cancel.set()
    if job.phase == "upload" and not job.receiving:   # 2.16: between two files no thread runs yet; end it here
        release(job, "cancelled")
    return {"ok": True}
