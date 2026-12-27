"""2.17: things in the browser files that must agree with each other and with the server (no browser needed)."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UI = {p.name: p.read_text(encoding="utf-8") for p in (ROOT / "frontend").glob("*.js")}
ALL_UI = "\n".join(UI.values()) + (ROOT / "frontend/index.html").read_text(encoding="utf-8")


def _search_index() -> str:
    app = UI["app.js"]
    return app[app.index("const SEARCH_INDEX = "):app.index("async function searchRecords")]


def test_every_spot_of_the_admin_search_exists():
    """Tapping a result lights the setting up: its element must be on a page."""
    body = _search_index()
    spots = set(re.findall(r"""["']([#\[][^"']*?(?:"[^"]*"\])?)["'](?=, "|\))""", body))
    ids = {i for s in spots for i in re.findall(r"#([a-z][a-z0-9-]+)", s)}
    attrs = {a for s in spots for a in re.findall(r"\[(data-[a-z]+)", s)}
    assert len(ids) > 60
    missing = [i for i in sorted(ids) if not re.search(rf'(id="{i}"|\(\s*"{i}"|id: "{i}"|"{i}": )', ALL_UI)]
    assert not missing, missing
    assert not [a for a in sorted(attrs) if len(re.findall(rf"{a}[=\s>`]", UI["app.js"].replace(body, "") + UI["upkeep.js"] + UI["fleet.js"] + UI["lists.js"])) == 0]


def test_the_search_has_the_pages_added_in_2_17():
    body = _search_index()
    for spot in ("#pol-check", "#pol-qgb", "#pol-hgb", "#sw-publishers", "#ho-clock", "#ho-inst", "#bk-set", "#bk-file", "#nt-sev", "#ro-file"):
        assert spot in body, spot


def test_guide_places_name_existing_pages_and_tabs():
    """`where` and `pages` of the guide are what "Open this page" uses."""
    guide = (ROOT / "backend/app/admin_guide.js").read_text(encoding="utf-8") + UI["guide.js"]
    nav = set(re.findall(r'\["([a-z]+)", "[a-z-]+", L\(', UI["app.js"]))
    assert {"system", "rollout", "notify", "report", "groups"} <= nav
    pages = set(re.findall(r'where: \{ view: "admin", page: "([a-z]+)"', guide))
    assert pages <= nav, pages - nav
    tabs = set(re.findall(r'page: "system", tab: "([a-z]+)"', guide))
    known = set(re.findall(r'\["([a-z]+)", L\(', UI["app.js"][UI["app.js"].index("const SYS_TABS"):][:900]))
    assert tabs <= known, tabs - known


def test_guide_links_lead_to_sections():
    guide = (ROOT / "backend/app/admin_guide.js").read_text(encoding="utf-8")
    ids = set(re.findall(r'\bid: "([a-z0-9-]+)"', guide + UI["guide.js"]))
    links = set(re.findall(r"\[\[([a-z0-9-]+)\]\]", guide + UI["guide.js"]))
    links -= {"id", "admin-section"}  # the two in the files' own comments
    assert links <= ids, links - ids
    quick = re.findall(r'"([a-z0-9-]+)"', re.search(r"quick: \[([^\]]*)\]", guide).group(1))
    assert set(quick) <= ids and len(quick) == len(set(quick))
