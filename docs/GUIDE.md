# Kiosk-MAV guide: how it works and how to keep it up to date

The guide is part of the web UI (offline, no external files). It follows the same logic as the 360 home
guide: short sections written for people who are not technical, each tied to the screen it explains.

## Where things are

| What | Where |
| --- | --- |
| All guide text (Persian + English) | `frontend/guide.js` (`window.KMGuide`) |
| Guide view, "?" button, "Go to this screen", "Back to the guide" | `renderGuide`, `guideContext`, `guideGo`, `renderGuideBack` in `frontend/app.js` |
| Admin search (pages, settings, records, guide) | `openSearch`, `SEARCH_INDEX`, `searchAll` in `frontend/app.js` |
| Styles | "guide" and "admin search" blocks in `frontend/styles.css` |

## Model

- **Chapters** (`id`, `icon`, `color`, `who`, `title`, `intro`, `sections`).
- **Sections**:
  - `id`: stable, never renamed (the app and other sections link to it).
  - `title`, `summary`: one line, what the person gets.
  - `steps`: one action per step, button names in `**bold**` exactly as on screen in that language.
  - `tips`: optional extra facts.
  - `example`: required, with invented people (Sara Ahmadi the reporter, Reza Karimi the administrator…)
    and concrete names and numbers.
  - `trouble`: "If something goes wrong" lines, `[problem, fix]`, the problem quoted as the screen says it.
  - `keywords`: words people may search for, in both languages (synonyms, English technical terms).
  - `where`: the screen "Go to this screen" opens: `{ view, page, tab, spot }` (`spot` = CSS selector that
    lights up). Not shown when the person cannot open that screen.
  - `pages`: the screens whose "?" opens this section: `"login"`, `"kiosk"`, `"kiosk:1"`…`"kiosk:5"`,
    `"history"`, `"admin:<page>"`, `"admin:<page>:<tab>"` (the most specific match wins).
  - `who: "admin"`: shown only to administrators (also hides `[[links]]` to it for operators).
- `[[section-id]]` in any text becomes a link to that section.
- `` `command` `` in any text is shown as a left-to-right code span (commands an administrator types).
- `WORDS` is the dictionary page; `QUICK` the "How do I…" list on the first page.

## Rules

1. A new screen, setting or renamed button updates its guide section in the same PR, in both languages.
   An admin page, tab or setting is also added to `SEARCH_INDEX` (with its spot).
2. Write for a person in a hurry: the outcome first, one action per step, the exact button names, no engine
   codes. Persian is the default language; the English text uses the English screen names.
3. Every section has an example. Use invented people only.
4. Check with `?` on the screen, the guide search, "Go to this screen" (the spot must light up), Persian and
   English, light and dark, a 390 px phone and touch mode.
