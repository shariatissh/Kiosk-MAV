# Kiosk-MAV design language

One design language for every screen of the kiosk: the operator flow, sign-in, history and the admin panel.
It is adapted from the 360 home panel (Casa360 `docs/DESIGN-LANGUAGE.md`, iOS / Liquid Glass) and changed
where a shared, offline, security appliance needs something else. Read it before any UI change, follow the
tokens and components in `frontend/styles.css`, and update this file in the same PR when a new pattern appears.

## Principles

1. **One question per screen for operators.** The transfer is five steps (drive, files, destination,
   review, scan & transfer) with a step bar on top and one action bar at the bottom. Each step asks one thing.
2. **One primary action per view.** One filled button (`.btn-primary`); everything else is secondary,
   tinted, plain or quiet. Destructive actions are `.btn-danger` / `.btn-danger-text` and always confirmed
   in a sheet that names what is lost.
3. **Say what happens, in the operator's words.** No engine codes or exit statuses on operator screens;
   they live in a "Technical details" fold. Admin pages explain each setting in one line under it.
4. **Never a dead end.** A blocked screen says why, what the operator can do, and keeps checking by itself
   (gate every 30 s, drives every 3 s). A start the policy would abort is blocked on the review screen.
5. **Sheets, not browser dialogs.** `sheet()`, `confirmSheet()` and `menu()` in `app.js`. `alert`,
   `confirm` and `prompt` are never used (they freeze the kiosk browser).
6. **Shared terminal hygiene.** Nothing in web storage, theme choice is per session, sign-out and idle
   timeout wipe the screen, sheets and caches.
7. **Offline.** No external fonts, scripts or images. Everything is under `frontend/` (CSP `'self'`).

## Tokens (`:root` in `styles.css`)

- **Accent `--tint`: blue `#1d5bd6`** (dark `#5b8cff`). 360 home uses red; on this appliance red means a
  threat (malware, disguised file, failure), so the accent is blue and red stays a state colour only.
  The accent is one token: changing it re-brands every screen and the orbs.
- **State colours:** `--ok` green (clean, completed), `--warn` amber (left out, partial, needs a look),
  `--err` red (threat, failure), `--info` blue-grey. Never use a state colour as decoration.
- **Greys** are Apple's system greys (`--label`, `--label-2`, `--label-3`, `--fill`, `--fill-2`, `--line`),
  background `--bg` grouped grey, surfaces white / near-black.
- **Radii:** cards 22 px, tiles 16 px, controls 12 px, pills 999 px. **Touch targets** ≥ 44 px
  (≥ 56 px for the operator's main buttons).
- **Type:** Vazirmatn (OFL, `frontend/vendor/fonts/`), system UI fallback; numbers through `num()` in the
  page language (Persian digits in Persian). Paths, hashes and file extensions are `.mono` and LTR.
- **Light and dark** follow the system; `data-theme` on `<html>` overrides for the session.

## Components

| Pattern | Class / helper |
| --- | --- |
| Top bar (glass) | `.topbar`, brand, `.seg` for Transfer / Admin and language, user chip menu |
| Settings-style list | `.group` + `.item` (`.item-icon`, `.item-title`, `.item-sub`, `.item-end`) |
| Choice tiles (radio) | `.choices` + `.choice` with `aria-pressed` / `aria-checked` |
| On/off setting | `toggleRow()` → `.switch` |
| Tick (multi-select) | `.tick` (check mark is never mirrored in RTL) |
| Banner | `.banner.ok/.warn/.err/.info` with title + one sentence |
| Chip | `stateChip(kind, text)` |
| Tabs inside a page | `tabs(page, list)` + `bindTabs()` |
| Row actions | one "Manage" button (`manageBtn`) opening `menu()`; delete last, red, separated |
| Dirty form | `.actionbar` appears only when something changed; only changed fields are sent |
| Format picker | `.fmt-group` per family with All / None, `.fmt-chip` toggles |
| Empty state | `emptyState(icon, title, text, action)` |
| Toast | `toast(msg, kind)`; long work uses `withPending()` (orb capsule) |
| Search field | `searchField(id, placeholder)` + `bindSearchField()`; matching through `fold()` (case, Persian digits, ی/ک) |
| Admin search | `openSearch()` (magnifier, `/`, Ctrl+K); a new page, tab or setting goes into `SEARCH_INDEX` |
| Guide | content in `guide.js` (`docs/GUIDE.md`), view `renderGuide()`, `openGuide(id)`, "?" = `guideContext()` |
| Light up a spot | `spotlight(selector)` (guide "Go to this screen", search results); "Back to the guide" capsule |

Icons are Lucide (ISC), inlined as an SVG sprite in `index.html` (`ic("name")`). Add a symbol there when a
new icon is needed; do not load icon fonts.

## Waiting marks (orbs)

The thinking-orbs engine (Jakub Antalik, MIT, `frontend/vendor/thinking-orbs.js`) draws every wait, in
the accent colour (white on filled buttons). `KMOrb.html(state, size)` + `KMOrb.scan(root)` in `orbs.js`.
One state per kind of wait, so the motion tells what is happening:

| State | Used for |
| --- | --- |
| `searching` | waiting for a USB drive, reading a folder, the review check, the scan itself |
| `connecting` | talking to a server: LDAP, OIDC, destinations, engine database update |
| `working` | copying, saving (button busy state) |
| `solving` | checking engines (health, EICAR test), the gate re-check on the blocked screen |
| `breathing` | page load, generic wait, service restarting overlay |

Under "reduce motion" the orbs keep turning slowly (a wait must never look like a frozen page); they pause
offscreen and in hidden tabs.

## Touch mode (the kiosk screen)

The kiosk's own touch screen uses the same screens, not a second UI (Saeed, 2026-12-01). Anyone switches it for
the session with the hand button in the top bar (`KMTouch.set()` in `kiosk.js`, nothing stored); it starts on
when "Start in touch mode" (`ui.kiosk_mode`, Settings › General) is set or the page is opened with `?osk=1`
(the kiosk display adds it only for a touch screen). Touch mode always brings the on-screen keyboard; `?kiosk=1` only locks browser shortcuts and never turns touch mode on. Rules in `styles.css` under `html.kiosk-display`:

- Bigger text (17 px base) and targets: buttons 56 px (large 64 px), list rows 64 px, fields 56 px, ticks
  32 px, format chips 44 px, switches 1.2×.
- No hover states (they stick after a tap); a short press-down scale instead.
- With the keyboard open, pages and sheets get room at the bottom so the focused field stays above it;
  ↵ moves to the next empty field (user name → password), then submits.
- The admin panel stays reachable on the kiosk: by default admins may sign in only from the kiosk itself
  (`auth.admin_allowed_networks` = loopback).

A change to a screen is made once and works in both modes; check it at 1280×800 with `?kiosk=1&osk=1`.

## Guide and search

Every screen has a guide section (`frontend/guide.js`) reached with "?" in the top bar, and every admin page,
tab and setting is in the admin search (`SEARCH_INDEX` in `app.js`). A new screen, setting or renamed button
updates both in the same PR (`docs/GUIDE.md`).

## Checklist before merging a UI change

- Persian and English, RTL and LTR, light and dark, 390 px phone, 1280 px desktop and touch mode look right.
- Direction icons: chevrons are drawn for RTL and carry `flip` (mirrored in LTR); check marks are never mirrored.
- One primary button per view; destructive actions confirmed in a sheet.
- Every wait has an orb and a sentence; every error says what to do next.
- No browser dialogs, no web storage for session data, no external asset.
- The guide section and the admin search entry of the changed screen are up to date.
- Admin forms send only what changed (or the full loaded object, never defaults for unseen fields).
