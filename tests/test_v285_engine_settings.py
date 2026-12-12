"""2.8.5: the antivirus panel standard (docs/ENGINE-SETTINGS.md).

Every preset follows the same rules: base settings are never engine fields, every field has a Persian and an
English label, advanced/show_if are well formed; and the base settings (required, oversize policy…) can be changed
the same way for every engine type, ESET included.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from backend.app.scanners import presets
from tests.test_kiosk_mav import _login

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("engine_type", sorted(presets.ENGINE_PRESETS))
def test_every_preset_follows_the_standard(engine_type):
    assert presets.check_standard(presets.ENGINE_PRESETS[engine_type]) == []


def test_every_preset_has_defaults_for_the_base_settings():
    for p in presets.ENGINE_PRESETS.values():
        d = p["defaults"]
        for k in ("max_file_size_mb", "oversize_policy", "timeout_seconds", "max_db_age_hours", "required"):
            assert k in d, (p["engine_type"], k)
        assert d["oversize_policy"] in ("skip_with_log", "block")
        # every engine field has a default config value or a field default
        for f in p["fields"]:
            assert "default" in f, (p["engine_type"], f["key"])


def test_check_standard_catches_mistakes():
    bad = {
        "engine_type": "x", "label": "X", "label_fa": "ایکس", "description": "d",
        "fields": [
            {"key": "required", "label": "Required", "label_fa": "الزامی", "type": "boolean", "default": True},
            {"key": "port", "label": "Port", "type": "number", "default": 1},
            {"key": "mode", "label": "Mode", "label_fa": "حالت", "type": "select", "options": ["a", "b"], "default": "a",
             "option_labels": {"a": ["الف", "A"]}},
            {"key": "host", "label": "Host", "label_fa": "میزبان", "type": "text", "default": "", "show_if": {"nope": ["x"]},
             "hint": "only English"},
            {"key": "host", "label": "Host", "label_fa": "میزبان", "type": "weird", "default": ""},
        ],
    }
    problems = " | ".join(presets.check_standard(bad))
    for part in ("required: is a base setting", "port: needs label and label_fa", "option_labels missing",
                 "show_if refers to unknown field nope", "hint and hint_fa go together", "host: defined twice",
                 "unknown type weird"):
        assert part in problems, problems


def test_show_if_targets_and_advanced_split():
    clam = {f["key"]: f for f in presets.ENGINE_PRESETS["clamav"]["fields"]}
    assert clam["tcp_port"]["show_if"] == {"mode": ["tcp"]} and clam["socket_path"]["show_if"] == {"mode": ["socket"]}
    assert not clam["mode"].get("advanced")
    eset = {f["key"]: f for f in presets.ENGINE_PRESETS["eset"]["fields"]}
    # the decisions an administrator makes stay on top; scanner tuning goes under "Advanced settings"
    for k in ("binary_path", "scan_archives", "unscanned_action", "require_rtp_exclusions", "detect_unwanted", "detect_unsafe"):
        assert not eset[k].get("advanced"), k
    for k in ("heuristics", "advanced_heuristics", "scan_sfx", "max_archive_level"):
        assert eset[k].get("advanced"), k
    assert eset["max_archive_level"]["show_if"] == {"scan_archives": [True]}


def test_presets_api_carries_the_layout(env_ctx):
    client = env_ctx["client"]
    hdr = _login(client, "admin", "AdminPass123!")
    got = {p["engine_type"]: p for p in client.get("/api/scanners/presets", headers=hdr).json()}
    eset = {f["key"]: f for f in got["eset"]["fields"]}
    assert eset["heuristics"]["advanced"] is True and eset["heuristics"]["label_fa"]
    assert {f["key"]: f for f in got["clamav"]["fields"]}["tcp_host"]["show_if"] == {"mode": ["tcp"]}


@pytest.mark.parametrize("engine_type", ["eset", "kesl", "clamav", "icap"])
def test_base_settings_are_the_same_for_every_engine(env_ctx, engine_type):
    """Saeed could not find "required" for ESET: the base settings work the same way on every engine type."""
    client = env_ctx["client"]
    hdr = _login(client, "admin", "AdminPass123!")
    p = presets.ENGINE_PRESETS[engine_type]
    body = {"name": f"T {engine_type}", "engine_type": engine_type, "enabled": False, "required": True,
            "config": {**p["defaults"]["config"], "require_rtp_exclusions": False}}  # never touch a real ESET
    r = client.post("/api/scanners", json=body, headers=hdr)
    assert r.status_code == 200, r.text
    eid = r.json()["id"]
    upd = {"required": False, "oversize_policy": "block", "timeout_seconds": 77, "max_db_age_hours": 5, "max_file_size_mb": 9}
    r = client.put(f"/api/scanners/{eid}", json=upd, headers=hdr)
    assert r.status_code == 200, r.text
    row = next(e for e in client.get("/api/scanners", headers=hdr).json() if e["id"] == eid)
    for k, v in upd.items():
        assert row[k] == v, (k, row[k])


def test_panel_and_guide_follow_the_standard():
    app = (ROOT / "frontend" / "app.js").read_text(encoding="utf-8")
    for needle in ('data-etab="base"', 'id="eng-role"', 'id="eng-oversize"', 'id="eng-adv-box"', "function bindShowIf",
                   "data-eng-edit", "oversize_policy: val(\"eng-oversize\")"):
        assert needle in app, needle
    guide = (ROOT / "backend" / "app" / "admin_guide.js").read_text(encoding="utf-8")
    for needle in ("**تنظیمات پایه**", "**Base settings**", "**تنظیمات پیشرفته**", "**Advanced settings**",
                   "**فایل بزرگ‌تر از این حد**", "**A bigger file**", "docs/ENGINE-SETTINGS.md"):
        assert needle in guide, needle
    doc = (ROOT / "docs" / "ENGINE-SETTINGS.md").read_text(encoding="utf-8")
    for k in presets.BASE_SETTINGS:
        assert f"`{k}`" in doc, k
