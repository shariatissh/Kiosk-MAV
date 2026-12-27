"""2.5.3: offline vulnerability database of the central console (OSV format) and how a device is matched to it.

Source of truth is the open OSV format (https://ossf.github.io/osv-schema/) that Ubuntu, Debian, PyPI and npm
publish: one ``all.zip`` per ecosystem (``https://storage.googleapis.com/osv-vulnerabilities/<Ecosystem>/all.zip``).
The console works **offline**: an administrator downloads those files on any computer with access and uploads them
in the console (like the ClamAV .cvd files). An optional online refresh can fetch the same URLs when the console
has internet access (off by default; external CDNs are often blocked where kiosks run).

The uploaded files stay as they are under ``<data_dir>/vulnfeed/``. From them the console builds a small index of
only the (ecosystem, package) pairs its devices actually have, so the database stays small whatever the size of
the feeds; it is rebuilt when a feed changes or a device reports a package the index has not seen yet.

Kiosk-MAV's own advisories use the same format with the ecosystem ``Kiosk-MAV`` and the package ``kiosk-mav``
(a JSON file or zip uploaded the same way).

This module has no database or web code: version comparison, OSV parsing, CVSS, the index and matching.
"""

from __future__ import annotations

import hashlib
import io
import json
import math
import re
import zipfile
from pathlib import Path
from typing import Any
from collections.abc import Iterable, Iterator

# ------------------------------------------------------------------------------------------------ versions


def _dpkg_order(c: str) -> int:
    if c == "~":
        return -1
    if c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _dpkg_part(a: str, b: str) -> int:
    """dpkg's verrevcmp(): non-digit runs by _dpkg_order, digit runs numerically."""
    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _dpkg_order(a[i]) if i < len(a) else 0
            bc = _dpkg_order(b[j]) if j < len(b) else 0
            if ac != bc:
                return -1 if ac < bc else 1
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        first = 0
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not first:
                first = (a[i] > b[j]) - (a[i] < b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first:
            return first
    return 0


def _dpkg_split(v: str) -> tuple[int, str, str]:
    v = v.strip()
    epoch = 0
    if ":" in v:
        e, v = v.split(":", 1)
        epoch = int(e) if e.isdigit() else 0
    if "-" in v:
        up, rev = v.rsplit("-", 1)
    else:
        up, rev = v, "0"
    return epoch, up, rev


def dpkg_cmp(a: str, b: str) -> int:
    """Debian version comparison (deb-version(7)): -1, 0 or 1."""
    ea, ua, ra = _dpkg_split(a)
    eb, ub, rb = _dpkg_split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _dpkg_part(ua, ub) or _dpkg_part(ra, rb)


_PEP = re.compile(r"^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(a|alpha|b|beta|rc|c|pre|preview)[-_.]?(\d*))?"
                  r"(?:(?:-(\d+))|(?:[-_.]?(post|rev|r)[-_.]?(\d*)))?(?:[-_.]?(dev)[-_.]?(\d*))?(?:\+.*)?$", re.I)


def _pep_key(v: str) -> tuple:
    m = _PEP.match(v.strip().lower())
    if not m:
        return (0, (0,), (3, 0), (-1, 0), (1, 0), v)  # unparsable: compare as a plain string at the end
    epoch = int(m.group(1) or 0)
    rel = [int(x) for x in m.group(2).split(".")]
    while len(rel) > 1 and rel[-1] == 0:
        rel.pop()
    pre_l = m.group(3)
    pre = ({"a": 0, "alpha": 0, "b": 1, "beta": 1}.get(pre_l, 2), int(m.group(4) or 0)) if pre_l else (3, 0)
    post_n = m.group(5) or (m.group(7) if m.group(6) else None)
    post = (0, int(post_n or 0)) if (m.group(5) or m.group(6)) else (-1, 0)
    dev = (0, int(m.group(9) or 0)) if m.group(8) else (1, 0)
    if m.group(8) and not pre_l and not (m.group(5) or m.group(6)):
        pre = (-1, 0)  # 1.0.dev1 sorts before 1.0a1
    return (epoch, tuple(rel), pre, post, dev, "")


def pep440_cmp(a: str, b: str) -> int:
    ka, kb = _pep_key(a), _pep_key(b)
    return (ka > kb) - (ka < kb)


def semver_cmp(a: str, b: str) -> int:
    def key(v: str) -> tuple:
        v = v.strip().lstrip("vV").split("+", 1)[0]
        core, _, pre = v.partition("-")
        nums = [int(x) if x.isdigit() else 0 for x in core.split(".")]
        nums += [0] * (3 - len(nums))
        pre_key: tuple = (1,) if not pre else (0, tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".")))
        return (tuple(nums), pre_key)
    ka, kb = key(a), key(b)
    return (ka > kb) - (ka < kb)


def cmp_for(family: str):
    return {"ubuntu": dpkg_cmp, "debian": dpkg_cmp, "pypi": pep440_cmp}.get(family, semver_cmp)


# ------------------------------------------------------------------------------------------------ ecosystems
def parse_ecosystem(eco: str) -> tuple[str, str, bool] | None:
    """OSV ecosystem -> (family, release, pro). None when Kiosk-MAV does not use it.

    "Ubuntu:24.04:LTS" -> ("ubuntu", "24.04", False); "Ubuntu:Pro:20.04:LTS" -> ("ubuntu", "20.04", True);
    "Debian:12" -> ("debian", "12", False); "PyPI" -> ("pypi", "", False); "npm"; "Kiosk-MAV".
    """
    parts = [p for p in str(eco).split(":") if p]
    if not parts:
        return None
    head = parts[0].lower()
    if head == "ubuntu":
        pro = "Pro" in parts[1:]
        rest = [p for p in parts[1:] if p not in ("Pro", "LTS")]
        if len(rest) != 1 or not re.match(r"^\d+\.\d+$", rest[0]):
            return None  # FIPS, Realtime and other special streams are not what a kiosk runs
        return ("ubuntu", rest[0], pro)
    if head == "debian":
        rel = parts[1] if len(parts) > 1 else ""
        return ("debian", rel.split(".")[0], False) if rel else None
    if head == "pypi":
        return ("pypi", "", False)
    if head == "npm":
        return ("npm", "", False)
    if head == "kiosk-mav":
        return ("kiosk-mav", "", False)
    return None


def device_os_key(os_info: dict[str, Any]) -> tuple[str, str] | None:
    osid = str(os_info.get("id", "")).lower()
    ver = str(os_info.get("version_id", ""))
    if osid == "ubuntu" and ver:
        return ("ubuntu", ver)
    if osid == "debian" and ver:
        return ("debian", ver.split(".")[0])
    return None


def norm_name(family: str, name: str) -> str:
    if family == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    if family == "npm":
        return name.lower()
    return name


# ------------------------------------------------------------------------------------------------ severity
_W = {"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}, "AC": {"L": 0.77, "H": 0.44},
      "UI": {"N": 0.85, "R": 0.62}, "C": {"H": 0.56, "L": 0.22, "N": 0.0}}


def _roundup(x: float) -> float:
    i = int(round(x * 100000))
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_score(vector: str) -> float | None:
    """CVSS v3.0/3.1 base score from its vector string."""
    if not vector.startswith("CVSS:3"):
        return None
    try:
        m = dict(p.split(":", 1) for p in vector.split("/")[1:])
        scope_changed = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if scope_changed else 0.62, "H": 0.5 if scope_changed else 0.27}[m["PR"]]
        iss = 1 - (1 - _W["C"][m["C"]]) * (1 - _W["C"][m["I"]]) * (1 - _W["C"][m["A"]])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
        expl = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * pr * _W["UI"][m["UI"]]
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0
    return _roundup(min(1.08 * (impact + expl), 10)) if scope_changed else _roundup(min(impact + expl, 10))


def cvss4_score(vector: str) -> float | None:
    """2.17: CVSS v4.0 score (newer records have only this one). v4 has no formula, only a table of 270 classes, so
    the reference implementation (package ``cvss``) does it."""
    from cvss import CVSS4
    from cvss.exceptions import CVSSError

    try:
        return float(CVSS4(vector).base_score)
    except (CVSSError, KeyError, ValueError, TypeError):
        return None


LEVELS = ["unknown", "negligible", "low", "medium", "high", "critical"]


def level_of_score(score: float) -> str:
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low" if score > 0 else "negligible"


def _collect_severity(node: Any, out: list[tuple[str, str]], depth: int = 0) -> None:
    if depth > 6:
        return
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "severity":
                if isinstance(v, str):
                    out.append(("word", v))
                elif isinstance(v, list):
                    for s in v:
                        if isinstance(s, dict) and s.get("score"):
                            out.append((str(s.get("type", "")), str(s["score"])))
            else:
                _collect_severity(v, out, depth + 1)
    elif isinstance(node, list):
        for v in node[:200]:
            _collect_severity(v, out, depth + 1)


def severity_of(rec: dict[str, Any]) -> tuple[str, float | None]:
    """(level, CVSS score or None): the highest of the record's own ratings."""
    found: list[tuple[str, str]] = []
    _collect_severity({"severity": rec.get("severity")}, found)
    _collect_severity(rec.get("database_specific") or {}, found)
    for a in rec.get("affected") or []:
        _collect_severity(a.get("ecosystem_specific") or {}, found)
        _collect_severity(a.get("database_specific") or {}, found)
    best, score = "unknown", None
    for _typ, val in found:
        lvl = None
        if val.startswith(("CVSS:3", "CVSS:4")):
            sc = cvss3_score(val) if val.startswith("CVSS:3") else cvss4_score(val)
            if sc is not None:
                score = max(score or 0.0, sc)
                lvl = level_of_score(sc)
        else:
            w = val.strip().lower()
            w = {"moderate": "medium", "important": "high", "urgent": "critical", "unimportant": "negligible"}.get(w, w)
            if w in LEVELS:
                lvl = w
        if lvl and LEVELS.index(lvl) > LEVELS.index(best):
            best = lvl
    return best, score


def cves_of(rec: dict[str, Any]) -> list[str]:
    ids = [rec.get("id", "")] + list(rec.get("aliases") or []) + list(rec.get("upstream") or []) + list(rec.get("related") or [])
    return sorted({i for i in ids if isinstance(i, str) and re.match(r"^CVE-\d{4}-\d{4,}$", i)})


# ------------------------------------------------------------------------------------------------ feed files
def iter_records(path: Path) -> Iterator[dict[str, Any]]:
    """OSV records in a feed file: a zip of .json files (OSV all.zip), a JSON object, or a JSON list."""
    with open(path, "rb") as fh:
        head = fh.read(4)
    if head.startswith(b"PK"):
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                if info.is_dir() or not info.filename.lower().endswith(".json") or info.file_size > 20 * 1024 * 1024:
                    continue
                try:
                    with zf.open(info) as f:
                        doc = json.load(io.TextIOWrapper(f, encoding="utf-8"))
                except (ValueError, UnicodeDecodeError, zipfile.BadZipFile):
                    continue
                yield from _records_in(doc)
        return
    with open(path, encoding="utf-8") as f:
        yield from _records_in(json.load(f))


def _records_in(doc: Any) -> Iterator[dict[str, Any]]:
    if isinstance(doc, list):
        for d in doc:
            if isinstance(d, dict) and d.get("id"):
                yield d
    elif isinstance(doc, dict):
        if isinstance(doc.get("vulns"), list):  # osv.dev API style {"vulns": [...]}
            yield from _records_in(doc["vulns"])
        elif doc.get("id"):
            yield doc


def describe_feed(path: Path) -> dict[str, Any]:
    """Validates a feed file and counts what is in it (records per ecosystem family, newest change)."""
    families: dict[str, int] = {}
    records = 0
    newest = ""
    for rec in iter_records(path):
        fams = set()
        for a in rec.get("affected") or []:
            pe = parse_ecosystem((a.get("package") or {}).get("ecosystem", ""))
            if pe:
                fams.add(pe[0])
        if not fams:
            continue
        records += 1
        for f in fams:
            families[f] = families.get(f, 0) + 1
        mod = str(rec.get("modified") or "")
        if mod > newest:
            newest = mod
    return {"records": records, "families": families, "newest": newest}


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


# ------------------------------------------------------------------------------------------------ index
Wanted = set[tuple[str, str, str]]  # (family, release, package name normalised)


def wanted_from_inventories(invs: Iterable[dict[str, Any]]) -> Wanted:
    from backend.app.inventory import expand

    out: Wanted = set()
    for inv in invs:
        osk = device_os_key(inv.get("os") or {})
        if osk:
            for p in expand(inv):
                out.add((osk[0], osk[1], p["source"]))
                out.add((osk[0], osk[1], p["name"]))
        for b in inv.get("bundled") or []:
            fam = str(b.get("ecosystem", "")).lower()
            if fam in ("pypi", "npm"):
                out.add((fam, "", norm_name(fam, str(b.get("name", "")))))
        out.add(("kiosk-mav", "", "kiosk-mav"))
    return out


def build_index(feeds: list[Path], wanted: Wanted, include_pro: bool = False) -> dict[str, Any]:
    """{"entries": {"family|release|name": [advisory, …]}}; an advisory keeps only what matching and display need."""
    entries: dict[str, list[dict[str, Any]]] = {}
    for path in feeds:
        for rec in iter_records(path):
            meta = None
            for a in rec.get("affected") or []:
                pkg = a.get("package") or {}
                pe = parse_ecosystem(pkg.get("ecosystem", ""))
                if not pe or (pe[2] and not include_pro):
                    continue
                fam, rel, _pro = pe
                name = norm_name(fam, str(pkg.get("name", "")))
                if (fam, rel, name) not in wanted:
                    continue
                if meta is None:
                    sev, score = severity_of(rec)
                    meta = {"id": rec.get("id"), "summary": str(rec.get("summary") or rec.get("details") or "")[:240],
                            "severity": sev, "score": score, "cves": cves_of(rec)[:30],
                            "modified": str(rec.get("modified") or ""), "published": str(rec.get("published") or "")}
                ranges = []
                for r in a.get("ranges") or []:
                    if r.get("type") in ("ECOSYSTEM", "SEMVER"):
                        ev = [{k: str(v) for k, v in e.items() if k in ("introduced", "fixed", "last_affected")}
                              for e in r.get("events") or []]
                        ranges.append([e for e in ev if e])
                versions = [str(v) for v in (a.get("versions") or [])][:500] if not ranges else []
                if not ranges and not versions:
                    continue
                entries.setdefault(f"{fam}|{rel}|{name}", []).append({**meta, "ranges": ranges, "versions": versions})
    # one advisory may list the same package twice (several ranges); keep both, matching handles it
    return {"entries": entries}


def _affected_by_ranges(version: str, ranges: list[list[dict[str, str]]], cmp) -> tuple[bool, str]:
    """(affected?, fixed version of the range that matched or "")."""
    for events in ranges:
        def vkey(e: dict[str, str]) -> str:
            return next(iter(e.values()))

        intro = [e for e in events if "introduced" in e]
        if not intro:
            continue
        state, fixed_v = False, ""
        ordered = sorted(events, key=lambda e: (0 if vkey(e) == "0" else 1, _Cmp(vkey(e), cmp)))
        for e in ordered:
            if "introduced" in e and (e["introduced"] == "0" or cmp(version, e["introduced"]) >= 0):
                state, fixed_v = True, ""
            elif "fixed" in e and cmp(version, e["fixed"]) >= 0:
                state = False
            elif "last_affected" in e and cmp(version, e["last_affected"]) > 0:
                state = False
        if state:
            # the first fix above this version, if any
            fixes = sorted((e["fixed"] for e in events if "fixed" in e and cmp(version, e["fixed"]) < 0),
                           key=lambda x: _Cmp(x, cmp))
            fixed_v = fixes[0] if fixes else ""
            return True, fixed_v
    return False, ""


class _Cmp:
    __slots__ = ("v", "cmp")

    def __init__(self, v: str, cmp):
        self.v, self.cmp = v, cmp

    def __lt__(self, other: _Cmp) -> bool:
        return self.cmp(self.v, other.v) < 0

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _Cmp) and self.cmp(self.v, other.v) == 0


def match(index: dict[str, Any], family: str, release: str, name: str, version: str) -> list[dict[str, Any]]:
    """Advisories in the index that affect ``name`` at ``version``: [{advisory…, "fixed": "" | version}]."""
    cmp = cmp_for(family)
    out = []
    for adv in index.get("entries", {}).get(f"{family}|{release}|{norm_name(family, name)}", []):
        hit, fixed = _affected_by_ranges(version, adv["ranges"], cmp) if adv["ranges"] else (version in adv["versions"], "")
        if hit:
            out.append({k: adv[k] for k in ("id", "summary", "severity", "score", "cves", "modified", "published")}
                       | {"fixed": fixed})
    return out


def max_version(versions: Iterable[str], family: str) -> str:
    cmp = cmp_for(family)
    best = ""
    for v in versions:
        if v and (not best or cmp(v, best) > 0):
            best = v
    return best
