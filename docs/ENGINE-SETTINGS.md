# Antivirus panel standard (engine settings)

Since 2.8.5 every antivirus engine in the kiosk admin panel is set up on the same two-part screen, whatever the
vendor. An administrator who has set up one engine knows where everything is on the next one. This page is the
standard: every engine type that exists now and every engine type added later must follow it. The test
`tests/test_v285_engine_settings.py` runs the rules on every preset, so a preset that breaks them fails CI.

## 1. The screen

**Antivirus engines › Settings** (the button next to each engine, or **Manage › Settings**) opens a sheet with two tabs:

| Tab | What it holds | Same for every engine? |
|---|---|---|
| **Base settings** | The settings that decide *how the engine takes part in the decision* | Yes: same fields, same order, same words |
| **<Engine> settings** (e.g. "ClamAV settings") | The engine's own options. The usual ones on top; the rarely changed ones under a folded **Advanced settings** | No: comes from the preset |

Actions (health check, database update, EICAR test, ESET exclusions, rollback, turn off, delete) are not settings and
stay in the **Manage** menu.

## 2. Base settings (fixed list)

These are columns of the engine row (`scanner_engines`), not keys of `config`, and the API (`/api/scanners`) takes
them the same way for every engine. `presets.BASE_SETTINGS` lists them in display order.

| Setting | Field | Values | Meaning |
|---|---|---|---|
| Display name | `name` | text, 2+ characters | Shown in reports and alerts |
| Turned on | `enabled` | on/off | An engine that is off checks nothing |
| Role in the decision | `required` | **Required** / **Advisory** | Required: if it is not healthy or cannot check a file, the transfer does not run. Advisory: its failure does not stop transfers, but a file it finds infected is still not transferred |
| Time limit per file | `timeout_seconds` | 5 s or more | Longer counts as a scan error |
| Oldest database allowed | `max_db_age_hours` | hours, 0 = not checked | An older database makes the engine "not healthy" |
| Largest file it checks | `max_file_size_mb` | MB, 0 = no limit | |
| A bigger file | `oversize_policy` | `skip_with_log` / `block` | Left to the other engines (logged), or counted as a scan error for this engine (which stops the file only when the engine is required). A file no engine checked is never transferred (`min_clean_verdicts_per_file`) |
| Database update source | `update_source` | vendor / mirror / console / offline / central | Shown only for engines with more than one source (ClamAV, KESL); it opens the existing **Update source** sheet |

Rules:

* A preset **never** defines a base setting again as one of its own `fields` (no engine-specific "required" or
  "timeout" switch). Defaults for base settings go in the preset's `defaults` block.
* The base tab looks the same for every engine; an engine may not hide or rename a base setting.

## 3. Engine settings (preset `fields`)

Each field is a dict in `backend/app/scanners/presets.py`:

| Key | Required | Meaning |
|---|---|---|
| `key` | yes | The `config` key; unique in the preset |
| `type` | yes | `text`, `number`, `boolean`, `select`, `password`, `list`, `int_list` |
| `label`, `label_fa` | yes | English and Persian label (plain words, see docs/FA-STYLE.md) |
| `hint`, `hint_fa` | together or neither | One short line under the field |
| `default` | yes | Value for a new engine |
| `options`, `option_labels` | for `select` | `option_labels` maps every option to `[fa, en]` |
| `advanced` | no | `True` puts the field under **Advanced settings** |
| `show_if` | no | `{"other_key": [values]}`: the field shows only when the other field has one of those values (e.g. the clamd port only when the mode is `tcp`) |

What is "advanced": program paths, folders that only change on a non-standard install, protocol details (header
names, JSON keys, preview size) and fine tuning of a scanner (heuristics, archive depth, packers). What stays on top:
what an administrator must decide or fill in to make the engine work at all (server address, connection mode, rules
folder, what to do when the engine cannot scan a file, product choice).

A preset may have only advanced fields when a standard install needs nothing (KESL, Defender, Sophos, Bitdefender);
the tab then says so in one line.

## 4. Adding a new engine type

1. Write the driver (`backend/app/scanners/<name>_scanner.py`) and register it.
2. Add the preset: `label`, `label_fa`, `description` (and `description_fa`), `defaults` for the base settings and
   `config`, and `fields` that follow section 3.
3. Run `pytest tests/test_v285_engine_settings.py`: it checks the rules above on every preset.
4. Update the in-app guide (fa + en): the engine's own topic, if it has one, names the fields as they appear.

## 5. Compatibility

Nothing is stored differently: the base settings were already columns and the engine settings were already `config`
keys. `advanced` and `show_if` only change how the panel shows them, so engines made before 2.8.5 open in the new
screen with their values. A hidden `show_if` field keeps its value and is still saved.
