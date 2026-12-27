"""2.17: every message of the server reaches a person in Persian and in English (frontend/messages.js)."""

from __future__ import annotations

import ast
import json
import re
from collections.abc import Iterator
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "backend/app"
FA = re.compile("[\u0600-\u06ff]")

# errors that end in a log, or whose kind (not text) decides what the page says
INTERNAL_ERRORS = {"NotImplementedError", "KeyError", "SystemExit", "TimeoutError", "Bad", "PdfInspectError", "OleError", "CAError",
                   "_Kept", "CdrError", "CleanError", "_Cancelled", "NotifyError", "LdapUnavailable", "StateRejected", "_err", "_http",
                   "_mount_error", "_net_error", "SandboxRequired", "HelperUnavailable", "_ReadBackError"}
INTERNAL_FILES = {"auth/qr.py", "signing.py", "quarantine.py", "auth/oidc_auth.py", "scanners/registry.py", "scanners/eset_scanner.py",
                  "scanners/presets.py", "main.py"}
# where the texts of engines, checks and transfers are written
RESULT_FILES = ("pipeline", "scanners", "usb", "storage", "software_gate.py", "software_release.py", "mav.py", "filetest.py", "roles.py")
RESULT_KEYS = {"reason", "status_message", "message", "detail", "note", "abort_reason"}
RESULT_NAMES = RESULT_KEYS | {"msg", "problem", "why", "reasons"}
RESULT_CALLS = {"_emit", "ValidationResult", "ScanResult", "Decision", "FileDecision", "finish"}


def _template(node: ast.AST) -> str | None:
    """A text as it stands in the code, with {1}, {2} … for what is put in."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        out, n = "", 0
        for v in node.values:
            if isinstance(v, ast.Constant):
                out += str(v.value)
            else:
                n += 1
                out += f"{{{n}}}"
        return out
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        a, b = _template(node.left), _template(node.right)
        return ("{1}" if a is None else a) + ("{9}" if b is None else b)
    return None


def _texts(node: ast.AST) -> Iterator[str]:
    if isinstance(node, ast.Dict):
        for k, v in zip(node.keys, node.values, strict=True):
            if getattr(k, "value", "") == "message":
                yield from _texts(v)
    elif isinstance(node, ast.IfExp):
        yield from _texts(node.body)
        yield from _texts(node.orelse)
    elif isinstance(node, ast.BoolOp):
        for v in node.values:
            yield from _texts(v)
    elif isinstance(node, ast.Call) and getattr(node.func, "id", "") in ("_coded", "_helper_error"):
        for a in node.args:
            yield from _texts(a)
    else:
        t = _template(node)
        if t and re.search(r"[^\W\d_]{2}", re.sub(r"\{\d\}", "", t)) and not re.fullmatch(r"\w+", t):
            yield t


def _name(call: ast.Call) -> str:
    return str(getattr(call.func, "id", getattr(call.func, "attr", "")))


def _raised(rel: str, tree: ast.AST) -> Iterator[str]:
    for n in ast.walk(tree):
        args: list[ast.AST] = []
        if isinstance(n, ast.Call) and _name(n) == "HTTPException":
            args = [k.value for k in n.keywords if k.arg == "detail"] or list(n.args[1:2])
        elif isinstance(n, ast.Raise) and isinstance(n.exc, ast.Call):
            if _name(n.exc) != "HTTPException" and _name(n.exc) not in INTERNAL_ERRORS and (rel, _name(n.exc)) != ("setup.py", "RuntimeError"):
                args = list(n.exc.args)
        for a in args:
            yield from _texts(a)


def _results(tree: ast.AST) -> Iterator[str]:
    for n in ast.walk(tree):
        args: list[ast.AST] = []
        if isinstance(n, ast.Call):
            args = [k.value for k in n.keywords if k.arg in RESULT_KEYS]
            if _name(n) in RESULT_CALLS or getattr(n.func, "attr", "") == "append":
                args += n.args
        elif isinstance(n, ast.Assign):
            for t in n.targets:
                if getattr(t, "id", getattr(t, "attr", "")) in RESULT_NAMES:
                    args = [n.value]
                elif isinstance(t, ast.Tuple) and isinstance(n.value, ast.Tuple):
                    args = list(n.value.elts)
        elif isinstance(n, ast.Dict):
            args = [v for k, v in zip(n.keys, n.values, strict=True) if getattr(k, "value", "") in RESULT_KEYS]
        elif isinstance(n, ast.Return) and isinstance(n.value, ast.Tuple):
            args = list(n.value.elts)
        for a in args:
            for x in (a.elts if isinstance(a, ast.Tuple) else [a]):
                yield from (t for t in _texts(x) if " " in t)


def server_texts() -> dict[str, str]:
    out: dict[str, str] = {}
    for path in sorted(APP.rglob("*.py")):
        rel = str(path.relative_to(APP))
        tree = ast.parse(path.read_text(encoding="utf-8"))
        if rel not in INTERNAL_FILES:
            for t in _raised(rel, tree):
                out.setdefault(t, rel)
        if rel.startswith(RESULT_FILES) and rel not in ("scanners/authenticode.py", "scanners/presets.py"):
            for t in _results(tree):
                out.setdefault(t, rel)
    return out


def catalogue(name: str) -> list[list[str]]:
    js = (ROOT / "frontend/messages.js").read_text(encoding="utf-8")
    block = js.split(f"const {name} = [\n", 1)[1].split("\n  ];", 1)[0]
    rows: list[list[str]] = json.loads(f"[{block}]")
    return rows


def _same(text: str) -> str:
    """What the page compares: no doubled spaces, one placeholder for a joined rest, no last full stop."""
    text = re.sub(r"(\{9\})+", "{9}", text)
    return re.sub(r"[.!]$", "", re.sub(r"\s+", " ", text).strip())


def _both_languages(text: str) -> bool:
    fa, sep, en = text.partition(" / ")
    return bool(sep) and bool(FA.search(fa)) and not FA.search(en)


def test_every_server_message_is_in_the_catalogue():
    known = {_same(t) for row in catalogue("MESSAGES") for t in row}
    missing = [f"{where}: {t}" for t, where in server_texts().items()
               if _same(t) not in known and not _both_languages(t) and not re.match(r"Expected ", t) and not re.match(r"\{1\}\W*$", t)]
    assert not missing, "add these to frontend/messages.js:\n" + "\n".join(missing)


def test_the_catalogue_is_in_two_languages_with_the_same_placeholders():
    rows = catalogue("MESSAGES") + catalogue("TYPES")
    assert len(rows) > 900
    for row in rows:
        fa, en = row[0], row[1]
        assert FA.search(fa) or fa == en == "ESET: {1}{2}", row
        assert not FA.search(en), row
        for text in row[:2]:
            assert text == text.strip() or text.startswith(" "), row
        holes = [sorted(set(re.findall(r"\{\d\}", t))) for t in row]
        server = set(max(holes, key=len)) if len(row) == 2 else set(holes[2])  # a page may leave a detail out, never invent one
        assert all(set(h) <= server for h in holes), row
    assert not [r for r in rows if "موتور" in r[0]], "docs/FA-STYLE.md: آنتی‌ویروس"


def test_every_file_type_has_a_name_in_both_languages():
    from backend.app.scanners import filetype

    names = {r[0]: r[1] for r in catalogue("TYPES")}
    src = (APP / "scanners/filetype.py").read_text(encoding="utf-8")
    for n in ast.walk(ast.parse(src)):
        if isinstance(n, ast.Call) and _name(n) == "_rt" and all(isinstance(a, ast.Constant) for a in n.args[1:3]) and len(n.args) >= 3:
            assert names.get(n.args[2].value) == n.args[1].value, n.args[2].value  # type: ignore[attr-defined]
    for v in vars(filetype).values():
        if isinstance(v, filetype.RealType):
            assert v.label_fa in names, v


def _values(node: ast.AST) -> list[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, ast.IfExp):
        return _values(node.body) + _values(node.orelse)
    return []


def test_every_event_has_a_name_in_both_languages():
    """A new audit action needs its line in ACTIONS, or the event log shows a code."""
    used = {"transfer.aborted_user", "transfer.aborted_policy", "transfer.aborted_spoof", "transfer.aborted_malware",
            "system.reboot", "system.poweroff", "system.restore_done", "system.restore_failed", "system.upgrade_done", "system.upgrade_failed",
            *(f"central.rollout_{x}" for x in ("pause", "continue", "retry", "skip", "cancel")),
            *(f"engine.container_{x}" for x in ("start", "stop", "restart", "remove", "rollback", "selftest")), "admin.software_proposed"}
    for path in APP.rglob("*.py"):
        for n in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(n, ast.Call) and _name(n).endswith("record_audit"):
                for a in [k.value for k in n.keywords if k.arg == "action"] or n.args[:1]:
                    used.update(_values(a))
    rows = {r[0]: r for r in catalogue("ACTIONS")}
    assert not (used - set(rows)), "add these to ACTIONS in frontend/messages.js"
    for code, fa, en in rows.values():
        assert FA.search(fa) and not FA.search(en) and "موتور" not in fa, code


def test_every_code_of_the_root_tools_and_jobs_has_words():
    """They answer "CODE: details"; the page shows the words of the code."""
    used: dict[str, str] = {}
    for name in ("system/bin/kiosk-mav-host", "system/bin/kiosk-mav-backup", "system/bin/kiosk-mav-netctl", "system/bin/kiosk-mav-release",
                 "backend/app/backups.py", "backend/app/central/rollouts.py", "backend/app/central/shared.py"):
        path = ROOT / name
        if not path.exists():
            continue
        for call in re.findall(r"(?:raise \w+|_fail)\((.*?)\)(?: from \w+)?\n", path.read_text(encoding="utf-8"), re.S):
            for code in re.findall(r'"([A-Z][A-Z_]{2,})(?::[^"]*)?"', call):
                used.setdefault(code, name)
    assert len(used) > 25, used
    known = {r[0] for r in catalogue("CODES")} | {"CENTRALLY_MANAGED"}  # that one carries its own words in both languages
    assert not {c: w for c, w in used.items() if c not in known}


def test_messages_about_alerts_name_every_part():
    """A new check of the device must not reach an e-mail or SMS as a code."""
    from backend.app import hardening
    from backend.app.central.notify import PART_TEXT

    src = Path(hardening.__file__).read_text(encoding="utf-8")
    ids = set(re.findall(r'_result\("([a-z_0-9]+)"', src))
    assert len(ids) > 5, "the way checks are written has changed"
    assert ids <= set(PART_TEXT), ids - set(PART_TEXT)
    for fa, en in PART_TEXT.values():
        assert fa and en and not FA.search(en)
