"""Archives as virtual folders (2.2).

The user's drive is always mounted read-only, so an archive (zip, 7z, rar, tar and its compressed forms) is
never extracted onto it. The kiosk extracts it into its own sandbox folder under the scratch directory and
shows the result as a new folder next to the archive ("<name>-extracted"). Files inside are then treated
exactly like files in a normal folder: role formats, preflight, deep validation, antivirus, CDR, manifest.

Safety, all fail-closed:
* listing first: absolute paths, ``..``, drive letters, NUL, links and device entries reject the archive;
* zip bombs: at most ``MAX_ENTRIES`` entries, ``MAX_EXPANDED`` bytes (and never more than the free scratch
  space minus a reserve), a per-entry compression ratio limit, and the real written bytes are counted;
* nesting: an archive inside an archive opens too, at most ``MAX_NESTING`` levels deep;
* zip and tar are read with Python's own parsers; 7z, rar and AES zip use 7-Zip inside the bubblewrap
  sandbox (no network, only the archive readable and only the target folder writable);
* nothing is overwritten: duplicate names inside an archive get " (2)", " (3)"...;
* encrypted archives need their password; a wrong password extracts nothing. Passwords are never stored.

A virtual path segment is the archive's own name followed by ``::`` (``DCIM/clips.zip::/day1/a.mp4``);
real names ending in ``::`` are not listed.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import tarfile
import threading
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from backend.app.config import get_config_manager

VIRTUAL_MARK = "::"
MAX_ENTRIES = 20_000
MAX_EXPANDED = 8 * 1024**3
MAX_RATIO = 250
RATIO_MIN_BYTES = 1024**2
MAX_NESTING = 3
MAX_NAME_DEPTH = 48
FREE_RESERVE = 2 * 1024**3
SANDBOX_TTL_SECONDS = 12 * 3600
SEVENZIP_TIMEOUT = 900

_SUFFIXES: list[tuple[str, str]] = [
    (".tar.gz", "tar"), (".tar.bz2", "tar"), (".tar.xz", "tar"), (".tgz", "tar"), (".tbz2", "tar"),
    (".tbz", "tar"), (".txz", "tar"), (".tar", "tar"), (".zip", "zip"), (".7z", "7z"), (".rar", "rar"),
]
ARCHIVE_EXTS = {s.lstrip(".").split(".")[-1] for s, _ in _SUFFIXES} | {"gz", "bz2", "xz"}

_locks: dict[str, threading.Lock] = {}
_locks_guard = threading.Lock()


class ArchiveError(ValueError):
    code = "ARCHIVE_REJECTED"


class ArchivePasswordRequired(ArchiveError):
    code = "ARCHIVE_PASSWORD"


class ArchiveWrongPassword(ArchiveError):
    code = "ARCHIVE_WRONG_PASSWORD"


@dataclass
class _Member:
    name: str
    size: int
    packed: int
    is_dir: bool
    is_file: bool
    encrypted: bool


def archive_kind(name: str) -> str | None:
    low = name.lower()
    for suffix, kind in _SUFFIXES:
        if low.endswith(suffix) and len(low) > len(suffix):
            return kind
    return None


def _stem(name: str) -> str:
    low = name.lower()
    for suffix, _ in _SUFFIXES:
        if low.endswith(suffix):
            return name[: len(name) - len(suffix)]
    return name


def virtual_folder_names(names: list[str]) -> dict[str, str]:
    """2.17: archive name -> folder name for one directory's entries. Every archive gets a folder of its own:
    ``a.zip`` and ``a.rar`` side by side become ``a.zip-extracted`` and ``a.rar-extracted`` (before 2.17 both
    became ``a-extracted`` and one archive's files silently disappeared). Never the name of something that
    already exists there. Upper and lower case count as the same name, as on Windows and SMB."""
    arch = sorted(n for n in names if archive_kind(n))
    stems: dict[str, int] = {}
    for n in arch:
        stems[_stem(n).lower()] = stems.get(_stem(n).lower(), 0) + 1
    taken = {n.lower() for n in names}
    out: dict[str, str] = {}
    for n in arch:
        base = f"{_stem(n) if stems[_stem(n).lower()] == 1 else n}-extracted"
        cand, i = base, 2
        while cand.lower() in taken:
            cand = f"{base}-{i}"
            i += 1
        taken.add(cand.lower())
        out[n] = cand
    return out


def virtual_folder_name(parent_dir: Path, archive_name: str) -> str:
    """The new folder shown next to one archive (see ``virtual_folder_names``)."""
    try:
        names = [p.name for p in parent_dir.iterdir()]
    except OSError:
        names = []
    if archive_name not in names:
        names.append(archive_name)
    return virtual_folder_names(names)[archive_name]


def header_matches(path: Path, kind: str) -> bool:
    try:
        with path.open("rb") as f:
            head = f.read(512)
    except OSError:
        return False
    if kind == "zip":
        return head.startswith((b"PK\x03\x04", b"PK\x05\x06"))
    if kind == "7z":
        return head.startswith(b"7z\xbc\xaf\x27\x1c")
    if kind == "rar":
        return head.startswith(b"Rar!\x1a\x07")
    if kind == "tar":
        return (head.startswith((b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00"))
                or head[257:262] == b"ustar")
    return False


def sandbox_root() -> Path:
    return Path(get_config_manager().config.paths.scratch_dir) / "_archives"


def _key(path: Path) -> str:
    st = path.stat()
    raw = f"{path.resolve()}|{st.st_size}|{st.st_mtime_ns}|{st.st_ino}"
    return hashlib.sha256(raw.encode("utf-8", "surrogateescape")).hexdigest()[:40]


def _lock_for(key: str) -> threading.Lock:
    with _locks_guard:
        return _locks.setdefault(key, threading.Lock())


def cached_dir(path: Path) -> Path | None:
    d = sandbox_root() / _key(path)
    return d / "x" if (d / "meta.json").is_file() else None


def _member_problem(m: _Member) -> str | None:
    name = m.name.replace("\\", "/")
    if "\x00" in name:
        return "نام نادرست داخل فایل فشرده"
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if name.startswith("/") or re.match(r"^[A-Za-z]:", name) or ".." in parts:
        return f"مسیر ناامن داخل فایل فشرده (ممکن است بخواهد بیرون از پوشه خودش بنویسد): {m.name[:120]}"
    if len(parts) > MAX_NAME_DEPTH:
        return "پوشه‌های تودرتوی بیش از حد داخل فایل فشرده"
    if m.is_file and m.size > RATIO_MIN_BYTES and m.packed > 0 and m.size / m.packed > MAX_RATIO:
        return f"این فایل فشرده بعد از باز شدن به‌طور مشکوکی بزرگ می‌شود (بمب فشرده): {m.name[:120]}"
    return None


def _budget(root: Path) -> int:
    root.mkdir(parents=True, exist_ok=True)
    free = shutil.disk_usage(root).free - FREE_RESERVE
    return max(0, min(MAX_EXPANDED, free))


def _check_listing(members: list[_Member], budget: int) -> None:
    if len(members) > MAX_ENTRIES:
        raise ArchiveError(f"فایل فشرده بیش از {MAX_ENTRIES} مورد دارد.")
    total = 0
    for m in members:
        problem = _member_problem(m)
        if problem:
            raise ArchiveError(problem)
        if not m.is_dir and not m.is_file:
            raise ArchiveError(f"میان‌بُر (لینک) یا فایل ویژه سیستم داخل فایل فشرده قبول نمی‌شود:  {m.name[:120]}")
        total += m.size
    if total > budget:
        raise ArchiveError("حجم باز شده فایل فشرده از فضای مجاز کیوسک بیشتر است.")


def _target(out: Path, name: str) -> Path:
    parts = [p for p in name.replace("\\", "/").split("/") if p not in ("", ".")]
    dest = out.joinpath(*parts)
    if out not in dest.parents:
        raise ArchiveError("مسیر ناامن داخل فایل فشرده")
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():  # never overwrite: duplicate names inside one archive get a number
        i = 2
        while True:
            cand = dest.with_name(f"{dest.stem} ({i}){dest.suffix}")
            if not cand.exists():
                dest = cand
                break
            i += 1
    return dest


class _Counter:
    def __init__(self, budget: int) -> None:
        self.budget = budget
        self.bytes = 0
        self.files = 0

    def copy(self, src: Any, dest: Path) -> None:
        with dest.open("xb") as out:
            while True:
                chunk = src.read(1024 * 1024)
                if not chunk:
                    break
                self.bytes += len(chunk)
                if self.bytes > self.budget:
                    raise ArchiveError("حجم واقعی باز شده از سقف مجاز بیشتر شد (بمب فشرده).")
                out.write(chunk)
        self.files += 1


# ------------------------------------------------------------------------------------------- zip
def _zip_members(zf: zipfile.ZipFile) -> list[_Member]:
    out = []
    for i in zf.infolist():
        mode = (i.external_attr >> 16) & 0o170000
        is_link = mode == 0o120000
        is_dir = i.is_dir()
        out.append(_Member(i.filename, i.file_size, i.compress_size, is_dir, not is_dir and not is_link,
                           bool(i.flag_bits & 0x1)))
    return out


def _extract_zip(path: Path, out: Path, password: str | None, budget: int) -> tuple[int, int, bool] | None:
    """Returns (files, bytes, encrypted), or None when 7-Zip must do it (AES or an unusual method)."""
    try:
        zf = zipfile.ZipFile(path)
    except zipfile.BadZipFile as exc:
        raise ArchiveError(f"فایل zip خراب است: {exc}") from exc
    with zf:
        members = _zip_members(zf)
        _check_listing(members, budget)
        encrypted = any(m.encrypted for m in members)
        if any(i.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA)
               for i in zf.infolist()):
            return None  # AES (99), deflate64, zstd...: 7-Zip
        if encrypted and password is None:
            raise ArchivePasswordRequired("این فایل فشرده رمز دارد.")
        pwd = password.encode("utf-8") if password is not None else None
        c = _Counter(budget)
        for info in zf.infolist():
            if info.is_dir():
                continue
            try:
                with zf.open(info, pwd=pwd) as src:
                    c.copy(src, _target(out, info.filename))
            except RuntimeError as exc:  # "Bad password for file"
                if "password" in str(exc).lower():
                    raise ArchiveWrongPassword("رمز فایل فشرده درست نیست.") from exc
                raise ArchiveError(f"باز کردن فایل zip ممکن نشد: {exc}") from exc
            except (zipfile.BadZipFile, OSError, EOFError, ValueError) as exc:
                if isinstance(exc, ArchiveError):
                    raise
                if encrypted:  # a wrong ZipCrypto password usually shows up as a CRC/zlib error
                    raise ArchiveWrongPassword("رمز فایل فشرده درست نیست.") from exc
                raise ArchiveError(f"فایل zip خراب است: {exc}") from exc
        return c.files, c.bytes, encrypted


# ------------------------------------------------------------------------------------------- tar
def _extract_tar(path: Path, out: Path, budget: int) -> tuple[int, int, bool]:
    try:
        tf = tarfile.open(path, "r:*")
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise ArchiveError(f"فایل tar خراب است: {exc}") from exc
    with tf:
        try:
            infos = tf.getmembers()
        except (tarfile.TarError, OSError, EOFError) as exc:
            raise ArchiveError(f"فایل tar خراب است: {exc}") from exc
        members = [_Member(i.name, i.size, max(1, i.size), i.isdir(), i.isreg(), False) for i in infos]
        _check_listing(members, budget)
        try:
            packed = path.stat().st_size
            if packed and sum(m.size for m in members) > RATIO_MIN_BYTES and sum(m.size for m in members) / packed > MAX_RATIO:
                raise ArchiveError("این فایل فشرده بعد از باز شدن به‌طور مشکوکی بزرگ می‌شود (بمب فشرده).")
        except OSError:
            pass
        c = _Counter(budget)
        for info in infos:
            if not info.isreg():
                continue
            src = tf.extractfile(info)
            if src is None:
                continue
            with src:
                c.copy(src, _target(out, info.name))
        return c.files, c.bytes, False


# ------------------------------------------------------------------------------------ 7z / rar
def sevenzip_binary() -> str | None:
    for name in ("7zz", "7z", "7za"):
        b = shutil.which(name)
        if b:
            return b
    return None


def _sandboxed(cmd: list[str], read_only: list[Path], writable: list[Path] | None = None) -> list[str]:
    from backend.app.sandbox import SandboxRequired, wrap

    try:
        return wrap(cmd, read_only, writable_dirs=writable)
    except SandboxRequired as exc:
        raise ArchiveError("محیط جداشده برای باز کردن این فایل فشرده روی این دستگاه در دسترس نیست "
                           "(bubblewrap). به مدیر خبر بدهید.") from exc


def _sevenzip_members(binary: str, path: Path, password: str | None) -> list[_Member]:
    cmd = _sandboxed([binary, "l", "-slt", "-ba", "-bd", f"-p{password or ''}", "--", str(path)], [path])
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired as exc:
        raise ArchiveError("خواندن فهرست فایل فشرده بیش از حد طول کشید.") from exc
    text = (proc.stdout or "") + "\n" + (proc.stderr or "")
    low = text.lower()
    if proc.returncode != 0:
        if "wrong password" in low or "encrypted" in low or "password" in low:
            if password is None or password == "":
                raise ArchivePasswordRequired("این فایل فشرده رمز دارد.")
            raise ArchiveWrongPassword("رمز فایل فشرده درست نیست.")
        if "unsupported" in low or "can not open the file as archive" in low or "cannot open the file as archive" in low:
            raise ArchiveError("این نوع فایل فشرده روی این کیوسک باز نمی‌شود (ابزار لازم نصب نیست).")
        raise ArchiveError("فهرست فایل فشرده خوانده نشد؛ احتمالاً خراب است.")
    members: list[_Member] = []
    for block in re.split(r"\n\s*\n", proc.stdout or ""):
        fields = {}
        for line in block.splitlines():
            if " = " in line:
                k, v = line.split(" = ", 1)
                fields[k.strip()] = v.strip()
        if "Path" not in fields:
            continue
        attrs = fields.get("Attributes", "")
        is_dir = fields.get("Folder") == "+" or attrs.startswith("D")
        is_link = bool(fields.get("Symbolic Link") or fields.get("Hard Link")) or bool(re.search(r"(^|\s)l[rwxsStT-]{9}", attrs))
        members.append(_Member(fields["Path"], int(fields.get("Size") or 0), int(fields.get("Packed Size") or 0),
                               is_dir, not is_dir and not is_link, fields.get("Encrypted") == "+"))
    return members


def _extract_sevenzip(path: Path, out: Path, password: str | None, budget: int) -> tuple[int, int, bool]:
    binary = sevenzip_binary()
    if not binary:
        raise ArchiveError("ابزار باز کردن این نوع فایل فشرده (7-Zip) روی کیوسک نصب نیست.")
    members = _sevenzip_members(binary, path, password)
    _check_listing(members, budget)
    encrypted = any(m.encrypted for m in members)
    if encrypted and not password:
        raise ArchivePasswordRequired("این فایل فشرده رمز دارد.")
    cmd = _sandboxed([binary, "x", "-y", "-bd", "-bb0", "-aou", f"-p{password or ''}", f"-o{out}", "--", str(path)],
                     [path], [out])
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=SEVENZIP_TIMEOUT, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired as exc:
        raise ArchiveError("باز کردن فایل فشرده بیش از حد طول کشید.") from exc
    if proc.returncode != 0:
        low = ((proc.stdout or "") + (proc.stderr or "")).lower()
        if "wrong password" in low or "data error in encrypted" in low or "crc failed in encrypted" in low:
            raise ArchiveWrongPassword("رمز فایل فشرده درست نیست.")
        raise ArchiveError("باز کردن فایل فشرده ناموفق بود؛ احتمالاً خراب است.")
    files, total = _sanitize_tree(out, budget)
    return files, total, encrypted


def _sanitize_tree(out: Path, budget: int) -> tuple[int, int]:
    """After an external extractor: drop links and special files, count and cap the real bytes."""
    files = total = 0
    for dirpath, dirnames, filenames in os.walk(out, followlinks=False):
        for d in list(dirnames):
            p = Path(dirpath) / d
            if p.is_symlink():
                p.unlink()
                dirnames.remove(d)
        for fn in filenames:
            p = Path(dirpath) / fn
            st = p.lstat()
            if not p.is_file() or p.is_symlink():
                p.unlink()
                continue
            files += 1
            total += st.st_size
            if files > MAX_ENTRIES or total > budget:
                raise ArchiveError("حجم یا تعداد واقعی باز شده از سقف مجاز بیشتر شد (بمب فشرده).")
    return files, total


# ------------------------------------------------------------------------------------------ main
def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def ensure_extracted(path: Path, archive_rel: str, scope: str, password: str | None = None,
                     actor: str = "system", nesting: int = 1, quiet: bool = False) -> Path:
    """Extracts ``path`` into its sandbox folder once and returns that folder (cached until eject).
    2.13: ``quiet`` (the admin's file test) writes no audit records; the test writes its own single line."""
    from backend.app.audit import record_audit as _record

    def record_audit(**kw: Any) -> None:
        if not quiet:
            _record(**kw)

    if nesting > MAX_NESTING:
        raise ArchiveError(f"فایل فشرده بیش از {MAX_NESTING} لایه تودرتو است.")
    kind = archive_kind(path.name)
    if not kind or path.is_symlink() or not path.is_file():
        raise ArchiveError("فایل فشرده پیدا نشد.")
    if not header_matches(path, kind):
        raise ArchiveError("محتوای فایل با پسوند فایل فشرده نمی‌خواند (فایل جعلی).")
    root = sandbox_root()
    key = _key(path)
    with _lock_for(key):
        final = root / key
        if (final / "meta.json").is_file():
            return final / "x"
        budget = _budget(root)
        tmp = root / f".tmp-{key}-{secrets.token_hex(4)}"
        out = tmp / "x"
        out.mkdir(parents=True, mode=0o750)
        try:
            res: tuple[int, int, bool] | None = None
            if kind == "zip":
                res = _extract_zip(path, out, password, budget)
                if res is None:
                    shutil.rmtree(out)
                    out.mkdir(mode=0o750)
            elif kind == "tar":
                res = _extract_tar(path, out, budget)
            if res is None:
                res = _extract_sevenzip(path, out, password, budget)
            files, total, encrypted = res
            meta = {"archive": archive_rel, "scope": scope, "kind": kind, "files": files, "bytes": total,
                    "encrypted": encrypted, "sha256": _sha256(path), "nesting": nesting,
                    "extracted_at": int(time.time())}
            (tmp / "meta.json").write_text(json.dumps(meta, ensure_ascii=False), encoding="utf-8")
            os.rename(tmp, final)
        except ArchiveWrongPassword:
            shutil.rmtree(tmp, ignore_errors=True)
            record_audit(action="usb.archive_password_failed", actor=actor, severity="WARNING",
                         resource_type="archive", resource_id=archive_rel[:200], details={"kind": kind})
            raise
        except ArchivePasswordRequired:
            shutil.rmtree(tmp, ignore_errors=True)
            raise
        except ArchiveError as exc:
            shutil.rmtree(tmp, ignore_errors=True)
            record_audit(action="usb.archive_rejected", actor=actor, severity="WARNING",
                         resource_type="archive", resource_id=archive_rel[:200], details={"kind": kind, "reason": str(exc)})
            raise
        except Exception as exc:
            shutil.rmtree(tmp, ignore_errors=True)
            raise ArchiveError(f"باز کردن فایل فشرده ناموفق بود: {exc}") from exc
        record_audit(action="usb.archive_extracted", actor=actor, resource_type="archive", resource_id=archive_rel[:200],
                     details={k: meta[k] for k in ("kind", "files", "bytes", "encrypted", "sha256", "nesting")})
        return final / "x"


def archive_origin(file_path: Path) -> dict[str, Any] | None:
    """For a file that came out of an archive: the archive's path on the drive and its SHA-256."""
    root = sandbox_root().resolve()
    try:
        rel = file_path.resolve().relative_to(root)
    except (ValueError, OSError):
        return None
    try:
        meta = json.loads((root / rel.parts[0] / "meta.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, IndexError):
        return None
    return {"archive": meta.get("archive", ""), "archive_sha256": meta.get("sha256", ""),
            "archive_encrypted": bool(meta.get("encrypted"))}


def forget(scope: str | None = None, older_than: float | None = None) -> int:
    """Removes extracted folders of one drive (on unmount/eject), stale ones, or all (scope None)."""
    root = sandbox_root()
    if not root.is_dir():
        return 0
    n = 0
    now = time.time()
    for d in root.iterdir():
        if not d.is_dir():
            continue
        if older_than is not None:
            try:
                if now - d.stat().st_mtime < older_than:
                    continue
            except OSError:
                continue
        elif scope is not None:
            try:
                meta = json.loads((d / "meta.json").read_text(encoding="utf-8"))
            except (OSError, ValueError):
                meta = {}
            if meta.get("scope") != scope:
                continue
        shutil.rmtree(d, ignore_errors=True)
        n += 1
    return n
