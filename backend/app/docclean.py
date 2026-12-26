"""2.17 Rebuilding Office and PDF files without their active content (review item 93, the role setting "clean").

``rebuild`` is what the service calls. It starts this very file as a small program of its own inside the sandbox
(bubblewrap: no network, only the one file, a memory and a time limit), because it takes hostile files apart. The
program therefore uses the standard library only, plus pypdf (pure Python) for PDF.

Rules:

* only a file in which the document check found active content is touched; every other one stays bit-exact;
* what is taken out is named in the result, so the person and the receipt say what is missing;
* the caller checks the copy with the very same checks as any other document (structure and active content) and with
  every antivirus. Whatever cannot be rebuilt cleanly is left out, exactly as without this setting. So a gap in this
  file can cost a document, never let something through;
* a macro document (.docm, .xlsm, .pptm) becomes the same document in the format without macros (.docx, .xlsx, .pptx).

Not rebuilt: old Office files (.doc, .xls, .ppt), Excel 4.0 macro sheets, encrypted files, PDF forms made with XFA only.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any

MAX_BYTES = 200 * 1024 * 1024
MAX_XML = 128 * 1024 * 1024
SECONDS = 180
MEMORY = 3 * 1024 ** 3
WITHOUT_MACROS = {"docm": "docx", "xlsm": "xlsx", "pptm": "pptx"}
OOXML = {"docx", "docm", "dotx", "xlsx", "xlsm", "xltx", "pptx", "pptm", "ppsx", "potx", "vsdx"}
ODF = {"odt", "ods", "odp", "odg", "ott", "ots", "otp"}
EXTS = OOXML | ODF | {"pdf", "rtf", "csv", "tsv"}


class CleanError(ValueError):
    """This document cannot be rebuilt without its active content."""


# ================================================================================================ the service's side
def supports(ext: str) -> bool:
    return ext.lower() in EXTS


def clean_name(rel_path: str, taken: set[str]) -> str:
    """The name of the rebuilt file; ``taken`` = lower-case names already used in this transfer."""
    p = PurePosixPath(rel_path)
    new = WITHOUT_MACROS.get(p.suffix.lstrip(".").lower())
    if not new:
        return rel_path
    out, i = p.with_suffix("." + new), 2
    while str(out).lower() in taken:
        out, i = p.with_name(f"{p.stem} ({i}).{new}"), i + 1
    return str(out)


def rebuild(src: Path, dst: Path, ext: str) -> list[str]:
    """Writes the document without active content to ``dst`` (suffix = the new format); returns what was taken out."""
    from backend.app.sandbox import SandboxRequired, sandbox_status, wrap

    ext = ext.lower()
    if not supports(ext):
        raise CleanError(f".{ext} files are not rebuilt")
    if src.stat().st_size > MAX_BYTES:
        raise CleanError("the file is too large to be rebuilt")
    libs = _pdf_library() if ext == "pdf" else []
    boxed = bool(sandbox_status().get("available"))
    python = "/usr/bin/python3" if boxed and Path("/usr/bin/python3").exists() else sys.executable
    here = Path(__file__).resolve()
    work = dst.parent / f"{dst.name}.d"
    work.mkdir(mode=0o700)
    out = work / f"out{dst.suffix}"
    try:
        cmd = wrap([python, "-I", "-S", str(here), str(src), str(out), ext, *(str(p.parent) for p in libs[:1])], [src, here, *libs], [work])
        done = subprocess.run(cmd, capture_output=True, timeout=SECONDS, check=False)
        try:
            answer = json.loads(done.stdout.decode("utf-8", "replace").strip().splitlines()[-1])
        except (ValueError, IndexError):
            answer = {"error": f"the rebuilding program ended ({done.returncode}): {done.stderr.decode('utf-8', 'replace')[-200:]}"}
        if answer.get("error") or out.is_symlink() or not out.is_file():
            raise CleanError(str(answer.get("error") or "nothing was written")[:300])
        os.replace(out, dst)
        return [str(x)[:200] for x in answer.get("removed") or []][:50]
    except subprocess.TimeoutExpired as exc:
        raise CleanError("rebuilding took too long") from exc
    except SandboxRequired as exc:
        raise CleanError(str(exc)) from exc
    finally:
        for f in work.iterdir():
            f.unlink(missing_ok=True)
        work.rmdir()


def rebuild_checked(src: Path, dst: Path, ext: str) -> list[str]:
    """``rebuild``, and the copy passes the document checks with nothing active left."""
    from backend.app.scanners import documents

    removed = rebuild(src, dst, ext)
    new = dst.suffix.lstrip(".").lower()
    try:
        problem = documents.check_document_structure(new, dst)
        if problem and not _harmless(problem):
            raise CleanError(f"the rebuilt file is not a correct document: {problem}")
        if left := documents.find_active_content(new, dst):
            raise CleanError("still in it: " + ", ".join(left[:3]))
    except CleanError:
        dst.unlink(missing_ok=True)
        raise
    if not removed:  # something was found in it, so something must be gone
        dst.unlink(missing_ok=True)
        raise CleanError("nothing could be taken out")
    os.chmod(dst, 0o640)
    return removed


def _harmless(problem: str) -> bool:
    from backend.app.scanners import filetype

    return filetype.severity_of(problem) == "note"


def _pdf_library() -> list[Path]:
    import importlib.util

    out = []
    for name in ("pypdf", "typing_extensions"):
        spec = importlib.util.find_spec(name)
        if spec and spec.origin:
            o = Path(spec.origin)
            out.append(o.parent if o.name == "__init__.py" else o)
        elif name == "pypdf":
            raise CleanError("the PDF library is missing")
    return out


# =========================================================================== the program inside the sandbox: XML text
NAME = r"(?:[\w.-]+:)?"
ATTR = re.compile(r"""([\w:.-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')""", re.S)


def text_of(data: bytes) -> str:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = data.decode("utf-16")
    elif data[:1] == b"\x00" or data[1:2] == b"\x00":
        text = data.decode("utf-16-be" if data[:1] == b"\x00" else "utf-16-le")
    else:
        text = data.decode("utf-8-sig")
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise CleanError("a part with its own entity definitions")
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    return re.sub(r"^\s*<\?xml[^>]*\?>", "", text)


def bytes_of(text: str) -> bytes:
    from xml.parsers import expat

    data = b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n' + text.encode("utf-8")
    p = expat.ParserCreate(namespace_separator=" ")
    try:
        p.Parse(data, True)
    except expat.ExpatError as exc:
        raise CleanError(f"a part could not be rebuilt ({exc})") from exc
    return data


def attrs(tag: str) -> dict[str, str]:
    from html import unescape

    return {k.rsplit(":", 1)[-1].lower(): unescape(a or b) for k, a, b in ATTR.findall(tag)}


def elements(text: str, names: str) -> list[tuple[int, int, str]]:
    """(start, end, start tag) of every element whose local name matches ``names``; outermost ones only."""
    tag = re.compile(rf"<(/?)({NAME}(?:{names}))((?:\s[^<>]*?)?)(/?)>", re.S)
    out: list[tuple[int, int, str]] = []
    depth, start, first = 0, 0, ""
    for m in tag.finditer(text):
        if m.group(1):
            if depth:
                depth -= 1
                if not depth:
                    out.append((start, m.end(), first))
        elif m.group(4):
            if not depth:
                out.append((m.start(), m.end(), m.group(0)))
        else:
            if not depth:
                start, first = m.start(), m.group(0)
            depth += 1
    if depth:
        raise CleanError("a part that is not correct XML")
    return out


def replace(text: str, spans: list[tuple[int, int, str]]) -> str:
    """Puts the third value in place of every (start, end)."""
    for a, b, new in sorted(spans, reverse=True):
        text = text[:a] + new + text[b:]
    return text


def drop(text: str, names: str, keep: Any = None) -> tuple[str, int]:
    """Without the elements ``names``; ``keep(whole element)`` may give text to leave in its place, or None to keep it."""
    spans = []
    for a, b, _tag in elements(text, names):
        new = keep(text[a:b]) if keep else ""
        if new is not None:
            spans.append((a, b, new))
    return replace(text, spans), len(spans)


# ================================================================================ OOXML (Word, Excel, PowerPoint, Visio)
PLAIN_TYPES = (
    ("application/vnd.ms-word.document.macroEnabled.main+xml", "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"),
    ("application/vnd.ms-word.template.macroEnabledTemplate.main+xml", "application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml"),
    ("application/vnd.ms-excel.sheet.macroEnabled.main+xml", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"),
    ("application/vnd.ms-excel.template.macroEnabled.main+xml", "application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml"),
    ("application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml", "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"),
    ("application/vnd.ms-powerpoint.slideshow.macroEnabled.main+xml", "application/vnd.openxmlformats-officedocument.presentationml.slideshow.main+xml"),
    ("application/vnd.ms-powerpoint.template.macroEnabled.main+xml", "application/vnd.openxmlformats-officedocument.presentationml.template.main+xml"),
    ("application/vnd.ms-visio.drawing.macroEnabled.main+xml", "application/vnd.ms-visio.drawing.main+xml"),
)
REMOTE = ("attachedtemplate", "oleobject", "frame", "subdocument", "package", "control")
PROGRAM = (b"MZ", b"\x7fELF", b"#!", b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa")


def _target(part: str, target: str) -> str:
    """The package path a relationship of ``part`` points to, in lower case."""
    base = [] if target.startswith("/") else part.split("/")[:-1]
    for p in target.split("/"):
        if p == "..":
            base = base[:-1]
        elif p and p != ".":
            base.append(p)
    return "/".join(base).lower()


def _has_macros_inside(data: bytes) -> bool:
    """An Office file inside the document: only one without anything of its own may stay."""
    import io

    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            low = [n.lower() for n in z.namelist()]
            if "[content_types].xml" not in low:
                return True
            if any("vba" in n or "/activex/" in n or "macrosheets/" in n or "/embeddings/" in n or "externallinks/" in n for n in low):
                return True
            return b"macroenabled" in z.read(z.namelist()[low.index("[content_types].xml")]).lower()
    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError, NotImplementedError):
        return True


def _without_dde(text: str) -> tuple[str, int]:
    """Word fields that start another program: the instruction goes, the last shown result stays."""
    from html import unescape

    instr = re.compile(rf"(<{NAME}instrText\b[^>]*>)(.*?)(</{NAME}instrText\s*>)", re.S)
    count = 0
    whole = unescape("".join(re.sub(r"<[^>]+>", "", m.group(2)) for m in instr.finditer(text)))
    across = bool(re.match(r"\s*DDE", whole, re.I))
    out = []
    for piece in re.split(rf"(</{NAME}p\s*>)", text):
        joined = unescape("".join(re.sub(r"<[^>]+>", "", m.group(2)) for m in instr.finditer(piece)))
        if joined and (across or re.search(r"\bDDE(?:AUTO)?\b", joined, re.I)):
            piece, n = instr.subn(r"\1\3", piece)
            count += n
        out.append(piece)
    text = "".join(out)

    def simple(m: re.Match[str]) -> str:
        nonlocal count
        if re.search(r"\bDDE(?:AUTO)?\b", unescape(m.group(2) or m.group(3) or ""), re.I):
            count += 1
            return m.group(1) + '""'
        return m.group(0)

    return re.sub(r"""(\binstr\s*=\s*)(?:"([^"]*)"|'([^']*)')""", simple, text), count


def _without_ids(text: str, ids: set[str]) -> str:
    """Takes out what uses the relationships ``ids``; an embedded object leaves its preview picture behind."""
    refs = re.compile(r"""\s[\w.-]+:(?:id|embed|link|pict|href)\s*=\s*["']([^"']*)["']""")

    def uses(s: str) -> bool:
        return any(i in ids for i in refs.findall(s))

    def frame(whole: str) -> str | None:  # PowerPoint: the whole frame, or the picture inside it
        inner = [whole[a:b] for a, b, tag in elements(whole, "oleObj") if uses(tag)]
        if not inner:
            return None
        pics = [inner[0][a:b] for a, b, _t in elements(inner[0], "pic")]
        return pics[0] if pics else ""

    text, _ = drop(text, "graphicFrame", frame)
    while True:
        m = next((m for m in re.finditer(r"<([\w:.-]+)((?:\s[^<>]*?)?)/?>", text) if uses(m.group(0))), None)
        if m is None:
            break
        text = text[:m.start()] + text[_end_of(text, m):]
    # containers that are empty now would make the document "damaged" for Office
    while True:
        before = text
        text = re.sub(rf"<({NAME}(?:Choice|oleObjects|controls|activeXControls))(?:\s[^<>]*)?>\s*</\1\s*>", "", text)
        text = re.sub(rf"<({NAME}(?:oleObjects|controls))(?:\s[^<>]*)?/>", "", text)

        def unwrap(whole: str) -> str | None:
            if elements(whole[1:], "Choice"):
                return None
            back = elements(whole[1:], "Fallback")
            if not back:
                return ""
            inside = whole[1:][back[0][0]:back[0][1]]
            return "" if inside.endswith("/>") and inside.count("<") == 1 else inside[inside.index(">") + 1: inside.rindex("<")]

        text, _ = drop(text, "AlternateContent", unwrap)
        if text == before:
            return text


def _end_of(text: str, start: re.Match[str]) -> int:
    """Where the element that begins with the tag ``start`` ends."""
    if start.group(0).endswith("/>"):
        return start.end()
    depth = 1
    for m in re.compile(rf"<(/?){re.escape(start.group(1))}(?=[\s/>])[^<>]*?(/?)>", re.S).finditer(text, start.end()):
        depth += -1 if m.group(1) else 0 if m.group(2) else 1
        if not depth:
            return m.end()
    raise CleanError("a part that is not correct XML")


def clean_ooxml(src: Path, dst: Path) -> list[str]:
    removed: dict[str, None] = {}
    with zipfile.ZipFile(src) as z:
        infos = [i for i in z.infolist() if not i.is_dir()]
        low = {i.filename.lower(): i for i in infos}
        if len(low) != len(infos):
            raise CleanError("two parts with the same name")
        if any(n.startswith(("xl/macrosheets/", "xl/intl-macrosheets/")) for n in low):
            raise CleanError("Excel 4.0 macro sheets")
        gone: set[str] = set()
        for n, info in low.items():
            if "vbaproject" in n or n.endswith("vbadata.xml"):
                gone.add(n)
                removed["VBA macros"] = None
            elif "/activex/" in n:
                gone.add(n)
                removed["ActiveX controls"] = None
            elif not n.endswith((".xml", ".rels", ".vml")):
                with z.open(info) as fh:
                    head = fh.read(8)
                if "/embeddings/" in n:
                    if not head.startswith(b"PK\x03\x04") or info.file_size > MAX_XML or _has_macros_inside(z.read(info)):
                        gone.add(n)
                        removed[f"Embedded object ({info.filename.rsplit('/', 1)[-1]})"] = None
                elif head.startswith(PROGRAM):
                    gone.add(n)
                    removed[f"Embedded program ({info.filename.rsplit('/', 1)[-1]})"] = None
        parts: dict[str, bytes] = {}
        for n, info in low.items():
            if n.endswith(".rels") and info.file_size > MAX_XML:
                raise CleanError("a part is too large")
        for n, info in low.items():
            if not n.endswith(".rels") or n in gone:
                continue
            folder, _, name = n.rpartition("_rels/")
            owner = folder + name[:-5]
            if owner in gone:
                gone.add(n)
                continue
            text = text_of(z.read(info))
            ids: set[str] = set()

            def rel(whole: str, owner: str = owner, ids: set[str] = ids) -> str | None:
                a = attrs(whole)
                kind = a.get("type", "").rstrip("/").rsplit("/", 1)[-1].lower()
                external = a.get("targetmode", "").strip().lower() == "external"
                if external and any(t in kind for t in REMOTE):
                    removed["Remote template" if "template" in kind else "Remote object"] = None
                elif external or _target(owner, a.get("target", "")) not in gone:
                    return None
                ids.add(a.get("id", ""))
                return ""

            text, n_rel = drop(text, "Relationship", rel)
            if not n_rel:
                continue
            parts[n] = bytes_of(text)
            if owner in low:
                if low[owner].file_size > MAX_XML:
                    raise CleanError("a part is too large")
                if not owner.endswith((".xml", ".vml")):
                    raise CleanError("a binary part uses what was taken out")
                parts[owner] = bytes_of(_without_ids(text_of(parts.get(owner) or z.read(low[owner])), ids))
        for n, info in low.items():
            if n.startswith("word/") and n.endswith(".xml") and n not in gone and info.file_size <= MAX_XML:
                raw = parts.get(n) or z.read(info)
                if b"DDE" in raw.upper().replace(b"\0", b"") or b"instr" in raw.replace(b"\0", b""):
                    text, k = _without_dde(text_of(raw))
                    if k:
                        parts[n] = bytes_of(text)
                        removed["DDE field"] = None
        ct = low.get("[content_types].xml")
        if ct is None:
            raise CleanError("no list of parts")
        text = text_of(z.read(ct))
        for macro, plain in PLAIN_TYPES:
            if macro.lower() in text.lower():
                text = re.sub(re.escape(macro), plain, text, flags=re.I)
                removed.setdefault("VBA macros", None)
        text, _ = drop(text, "Override", lambda w: "" if attrs(w).get("partname", "").lstrip("/").lower() in gone else None)
        text = re.sub(r'ContentType\s*=\s*"application/vnd\.ms-office\.vbaProject"', 'ContentType="application/vnd.openxmlformats-officedocument.oleObject"', text, flags=re.I)
        parts["[content_types].xml"] = bytes_of(text)
        _write(z, dst, [i for i in infos if i.filename.lower() not in gone], parts)
    return list(removed)


def _write(z: zipfile.ZipFile, dst: Path, infos: list[zipfile.ZipInfo], parts: dict[str, bytes], stored: str = "") -> None:
    with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as out:
        for i in infos:
            new = zipfile.ZipInfo(i.filename, (1980, 1, 1, 0, 0, 0))
            new.compress_type = zipfile.ZIP_STORED if i.filename == stored else zipfile.ZIP_DEFLATED
            data = parts.get(i.filename.lower())
            with out.open(new, "w", force_zip64=i.file_size > 1 << 30) as to:
                if data is not None:
                    to.write(data)
                else:
                    with z.open(i) as fr:
                        while chunk := fr.read(1 << 20):
                            to.write(chunk)


# ================================================================================================ OpenDocument
def clean_odf(src: Path, dst: Path) -> list[str]:
    removed: dict[str, None] = {}
    with zipfile.ZipFile(src) as z:
        infos = [i for i in z.infolist() if not i.is_dir()]
        low = {i.filename.lower(): i for i in infos}
        if len(low) != len(infos):
            raise CleanError("two parts with the same name")
        gone: set[str] = set()
        for n, info in low.items():
            if n.startswith(("basic/", "scripts/")):
                gone.add(n)
                removed["Macros"] = None
            elif re.match(r"object \d+/", n):
                gone.add(n)
                removed["Embedded objects"] = None
            elif not n.endswith(".xml"):
                with z.open(info) as fh:
                    head = fh.read(8)
                if head.startswith(PROGRAM[:2]):
                    gone.add(n)
                    removed["Embedded program"] = None
                elif head.startswith(b"\xd0\xcf\x11\xe0"):
                    gone.add(n)
                    removed["Embedded objects"] = None
        parts: dict[str, bytes] = {}
        for n in ("content.xml", "styles.xml", "meta-inf/manifest.xml"):
            if n not in low:
                continue
            if low[n].file_size > MAX_XML:
                raise CleanError("a part is too large")
            text = text_of(z.read(low[n]))
            if n == "meta-inf/manifest.xml":
                if "encryption-data" in text:
                    raise CleanError("an encrypted document")

                def entry(w: str) -> str | None:
                    p = attrs(w).get("full-path", "").lower()
                    return "" if p in gone or p.startswith(("basic/", "scripts/")) or re.match(r"object \d+/", p) else None

                text, _ = drop(text, "file-entry", entry)
            else:
                text, a = drop(text, "event-listeners")
                text, b = drop(text, "event-listener")
                c = any(re.search(r"<", text[x + len(t): y].rsplit("<", 1)[0]) for x, y, t in elements(text, "scripts"))
                text, _ = drop(text, "scripts")
                text, k = re.subn(r"""=\s*(?:"vnd\.sun\.star\.script[^"]*"|'vnd\.sun\.star\.script[^']*')""", '=""', text)
                if a or b or c or k:
                    removed["Script event handlers"] = None
                text, a = drop(text, "dde-source|dde-connection-decls|dde-links")
                text, b = re.subn(rf"</?{NAME}dde-connection(?:\s[^<>]*)?>", "", text)
                if a or b:
                    removed["DDE link"] = None

                def obj(w: str) -> str | None:
                    href = attrs(w[:w.index(">") + 1]).get("href", "").removeprefix("./").lower()
                    return "" if href in gone or any(g.startswith(href.rstrip("/") + "/") for g in gone if href) else None

                text, _ = drop(text, "object|object-ole", obj)
            parts[n] = bytes_of(text)
        keep = [i for i in infos if i.filename.lower() not in gone]
        keep.sort(key=lambda i: i.filename != "mimetype")
        _write(z, dst, keep, parts, stored="mimetype")
    return list(removed)


# ================================================================================================ RTF
def clean_rtf(src: Path, dst: Path) -> list[str]:
    data = src.read_bytes()
    removed: dict[str, None] = {}
    bad = (
        (re.compile(rb"\{\s*(?:\\\*\s*)?\\(?:object|objdata|objocx|objemb|objlink|objautlink)\b"), "Embedded object"),
        (re.compile(rb"\{\s*\\\*\s*\\template\b"), "Remote template"),
        (re.compile(rb"\{\s*(?:\\\*\s*)?\\fldinst\b"), "DDE field"),
    )
    token = re.compile(rb"\\bin(\d+) ?|\\[a-zA-Z]+-?\d* ?|\\'[0-9a-fA-F]{2}|\\.|[{}]", re.S)
    out = bytearray()
    pos = depth = skip_from = 0
    skipping = 0
    for_end = len(data)
    at = 0
    while True:
        m = token.search(data, at)
        if m is None:
            break
        at = m.end()
        t = m.group(0)
        if m.group(1):
            at += int(m.group(1))
        elif t == b"{":
            depth += 1
            if not skipping:
                for rx, name in bad:
                    if rx.match(data, m.start(), m.start() + 64):
                        if name == "DDE field" and b"DDE" not in _group(data, m.start(), token).upper().replace(b"{", b"").replace(b"}", b""):
                            continue
                        removed[name] = None
                        out += data[pos:m.start()]
                        skipping, skip_from = depth, m.start()
                        break
        elif t == b"}":
            if skipping and depth == skipping:
                skipping, pos = 0, m.end()
            depth -= 1
            if depth <= 0:
                for_end = m.end()
                break
    if skipping or depth > 0:
        raise CleanError(f"a group is not closed (at {skip_from})")
    out += data[pos:for_end]
    if b"\\objupdate" in out:
        raise CleanError("an object outside its group")
    dst.write_bytes(bytes(out))
    return list(removed)


def _group(data: bytes, start: int, token: re.Pattern[bytes]) -> bytes:
    depth, at = 0, start
    while (m := token.search(data, at)) is not None and m.start() - start < 1 << 16:
        at = m.end() + (int(m.group(1)) if m.group(1) else 0)
        depth += {b"{": 1, b"}": -1}.get(m.group(0), 0)
        if depth == 0:
            break
    return re.sub(rb"\\[a-zA-Z]+-?\d* ?|[\r\n]", b"", data[start:at])


# ================================================================================================ CSV
def clean_csv(src: Path, dst: Path) -> list[str]:
    """A cell that calls a program or a web address becomes text, the way Excel itself writes it: with ' in front."""
    raw = src.read_bytes()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        enc = "utf-16"
    elif b"\0" in raw[:64]:
        enc = "utf-16-be" if raw[:1] == b"\0" else "utf-16-le"
    else:
        try:
            raw.decode("utf-8")
            enc = "utf-8"
        except UnicodeDecodeError:
            enc = "cp1256"
    text = raw.decode(enc)
    calls = r"(?:\||\bcmd\b|\bDDE\b|HYPERLINK\(|WEBSERVICE\(|IMPORTXML\(|msexcel)"
    rx = re.compile(rf"((?:^|[,;\t\"])[^\S\n]*)(?=[=+\-@][^,\n\r]*{calls})", re.I | re.M)
    text, n = rx.subn(r"\1'", text)
    dst.write_bytes(text.encode(enc))
    return [f"Formulas that call out ({n})"] if n else []


# ================================================================================================ PDF
BAD_ACTIONS = {"/JavaScript": "JavaScript", "/Launch": "Launch action", "/SubmitForm": "Form that sends data out",
               "/ImportData": "Import data action", "/GoToR": "Link to another document", "/GoToE": "Link to an embedded document",
               "/Rendition": "Rich media", "/RichMediaExecute": "Rich media", "/Movie": "Rich media", "/Sound": "Rich media",
               "/GoTo3DView": "Rich media"}
BAD_KEYS = {"/JS": "JavaScript", "/JavaScript": "JavaScript", "/XFA": "XFA form", "/EmbeddedFiles": "Embedded file", "/EF": "Embedded file",
            "/AF": "Embedded file", "/Collection": "Embedded file", "/RichMedia": "Rich media", "/RichMediaContent": "Rich media",
            "/RichMediaSettings": "Rich media", "/Perms": ""}
BAD_ANNOTS = {"/FileAttachment": "Embedded file", "/RichMedia": "Rich media", "/3D": "Rich media", "/Screen": "Rich media",
              "/Movie": "Rich media", "/Sound": "Rich media"}


def clean_pdf(src: Path, dst: Path) -> list[str]:
    from pypdf import PdfReader, PdfWriter
    from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject

    reader = PdfReader(str(src), strict=False)
    if reader.is_encrypted:
        raise CleanError("an encrypted PDF")
    pages = len(reader.pages)
    if not pages:
        raise CleanError("a PDF without pages")
    root: Any = reader.trailer["/Root"].get_object()
    if root.get("/NeedsRendering"):
        raise CleanError("a form that exists only as XFA")
    w = PdfWriter(clone_from=reader)
    removed: dict[str, None] = {}

    def say(what: str) -> None:
        if what:
            removed[what] = None

    def real(x: Any) -> Any:
        return x.get_object() if isinstance(x, IndirectObject) else x

    def bad_action(x: Any) -> str:
        a = real(x)
        return BAD_ACTIONS.get(str(real(a.get("/S"))), "JavaScript" if "/JS" in a else "") if isinstance(a, DictionaryObject) else ""

    def look(d: DictionaryObject) -> None:
        for key in ("/A", "/PA", "/OpenAction"):
            if key in d and (what := bad_action(d.raw_get(key))):
                say(what)
                del d[key]
        if "/Next" in d and "/S" in d:  # a chain of actions: it ends here
            nxt = real(d.raw_get("/Next"))
            for one in nxt if isinstance(nxt, ArrayObject) else [nxt]:
                say(bad_action(one))
            del d["/Next"]
        if "/AA" in d:
            aa = real(d["/AA"])
            for v in aa.values() if isinstance(aa, DictionaryObject) else []:
                say(bad_action(v) or "Automatic action")
            del d["/AA"]
        for key, what in BAD_KEYS.items():
            if key in d:
                say(what)
                del d[key]
        if "/Annots" in d:
            arr = real(d["/Annots"])
            if isinstance(arr, ArrayObject):
                keep = ArrayObject()
                for a in arr:
                    sub = real(a)
                    kind = str(real(sub.get("/Subtype"))) if isinstance(sub, DictionaryObject) else ""
                    if kind in BAD_ANNOTS:
                        say(BAD_ANNOTS[kind])
                    else:
                        keep.append(a)
                d[_name("/Annots")] = keep

    from pypdf.generic import NameObject as _name

    seen: set[int] = set()
    todo: list[Any] = [o for o in w._objects if o is not None]
    while todo:
        o = todo.pop()
        if isinstance(o, IndirectObject) or id(o) in seen:
            continue
        seen.add(id(o))
        if isinstance(o, DictionaryObject):
            look(o)
            todo.extend(o.raw_get(k) for k in list(o.keys()))
        elif isinstance(o, ArrayObject):
            todo.extend(list(o))
    half = dst.with_suffix(".half")
    with half.open("wb") as fh:
        w.write(fh)
    # the second pass copies only what a page still uses, so what was unhooked above is really gone
    again = PdfWriter(clone_from=PdfReader(str(half), strict=False))
    if len(again.pages) != pages:
        raise CleanError("pages were lost")
    with dst.open("wb") as fh:
        again.write(fh)
    half.unlink()
    return list(removed)


def main(argv: list[str]) -> int:
    import resource

    src, dst, ext = Path(argv[0]), Path(argv[1]), argv[2]
    if len(argv) > 3:
        sys.path.insert(0, argv[3])
    resource.setrlimit(resource.RLIMIT_AS, (MEMORY, MEMORY))
    resource.setrlimit(resource.RLIMIT_CPU, (SECONDS, SECONDS))
    resource.setrlimit(resource.RLIMIT_FSIZE, (4 * MAX_BYTES, 4 * MAX_BYTES))
    sys.setrecursionlimit(5000)
    import logging

    logging.disable(logging.CRITICAL)
    try:
        do = clean_pdf if ext == "pdf" else clean_rtf if ext == "rtf" else clean_csv if ext in ("csv", "tsv") else clean_odf if ext in ODF else clean_ooxml
        answer: dict[str, Any] = {"removed": do(src, dst)}
    except CleanError as exc:
        answer = {"error": str(exc)[:300]}
    except Exception as exc:  # whatever a hostile file makes the libraries say
        answer = {"error": f"{exc.__class__.__name__}: {exc}"[:300]}
    print(json.dumps(answer))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
