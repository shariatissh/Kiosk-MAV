# Kiosk-MAV guide: how it works and how to keep it up to date

The guide is part of the web UI (offline, no external files). It follows the same logic as the 360 home
guide: short sections written for people who are not technical, each tied to the screen it explains.

## Where things are

| What | Where |
| --- | --- |
| Guide text every user may read (Persian + English) | `frontend/guide.js` (`window.KMGuide`, static) |
| Guide text for administrators only (Persian + English) | `backend/app/admin_guide.js` (`window.KMGuideAdmin`), served only by `GET /api/guide/admin.js` |
| Loading, merging and dropping the admin part | `loadAdminGuide`, `GD`, `dropAdminGuide` in `frontend/app.js` |
| Guide view, "?" button, "Go to this screen", "Back to the guide" | `renderGuide`, `guideContext`, `guideGo`, `renderGuideBack` in `frontend/app.js` |
| Admin search (pages, settings, records, guide) | `openSearch`, `SEARCH_INDEX`, `searchAll` in `frontend/app.js` |
| Screenshots of user screens (2.6) | `frontend/guide-img/<img>-<fa\|en>.webp` (static, `/static/guide-img/`) |
| Screenshots of admin screens (2.6) | `backend/app/guide_img/admin-<page>-<fa\|en>.webp`, served only by `GET /api/guide/img/<name>` |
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
    `"history"`, `"admin:<page>"`, `"admin:<page>:<tab>"`, and (2.4, first-run setup) `"setup"`,
    `"setup:<step>"` with step = welcome, admin, totp, access, organization, engines, policy, roles,
    destinations, signin, review (the most specific match wins).
  - `where` may be `{ view: "setup", step: "<step>", spot }`; inside open setup an `admin` target goes to the setup
    step that holds that page. The public setup steps (welcome, admin) are explained in `frontend/guide.js`
    (`setup-start`, no commands); everything else about setup is in `backend/app/admin_guide.js` (`admin-setup`).
  - `who: "admin"`: marks every admin chapter and section (second line of defence in the client filter).
  - `shots` (2.6, optional): `[{ img: "kiosk-1", cap: T("…", "…") }]`, pictures of the screen the section talks
    about, shown under the summary (two side by side when there are two; tap to enlarge). The app picks
    `<img>-fa.webp` or `<img>-en.webp` by the reader's language. A name starting with `admin-` is an admin screen and
    comes from `GET /api/guide/img/` (admins only); every other name is a public file in `frontend/guide-img/`.
  - `admin` (filled in by the app from `notes` in `admin_guide.js`): the **For administrators** box under a public
    section.
- `[[section-id]]` in any text becomes a link to that section.
- `` `command` `` in any text is shown as a left-to-right code span (commands an administrator types).
- `WORDS` is the dictionary page; `QUICK` the "How do I…" list on the first page.

## Two files: what users may read and what only administrators get

A user must not be able to learn from the guide which setting, screen or command would get round a rule (for
example "ask the admin to turn on X under Settings"). So the guide is split on the server, not only hidden in the UI:

- `frontend/guide.js` is a static file anyone can fetch, even on the sign-in screen. It holds only what every user
  may read. Never name an admin screen, setting, command or `[[admin-section]]` in it; write "ask your
  administrator" / «به مدیر سیستم بگویید».
- `backend/app/admin_guide.js` holds the admin chapters (`chapters`, placed before the chapter named in `before`),
  admin sections added to a public chapter (`append`, e.g. the admin problems), **For administrators** notes under
  public sections (`notes`: the setting or command behind a user-facing rule goes here), admin `words` and admin
  `quick` links. It is outside `frontend/`, so `/static` never serves it; `GET /api/guide/admin.js` sends it only
  through `require_admin` (admin role, management network, two-step sign-in if required) with `no-store`.
- The app loads it after an administrator signs in (`loadAdminGuide`), merges it into the guide, the "?" button and
  the guide search (`GD`), and forgets it on sign-out (`dropAdminGuide`). If the request is refused (e.g. outside
  the management network) the administrator simply sees the public guide.
- Section ids are unique across both files. `tests/test_guide_roles.py` checks the split; run it after every guide
  change.

## Rules

1. A new screen, setting or renamed button updates its guide section in the same PR, in both languages.
   An admin page, tab or setting is also added to `SEARCH_INDEX` (with its spot), and its guide text goes into
   `backend/app/admin_guide.js`, never `frontend/guide.js`.
2. Write for a person in a hurry: the outcome first, one action per step, the exact button names, no engine
   codes. Persian is the default language; the English text uses the English screen names.
3. Every section has an example. Use invented people only.
4. Check with `?` on the screen, the guide search, "Go to this screen" (the spot must light up), Persian and
   English, light and dark, a 390 px phone and touch mode.
5. Since 2.5 an install has a role (kiosk / central / mav). A chapter or section meant for some roles only
   carries `roles: ["central"]` (etc.); without it the text shows on every role. Page keys in `guideContext`
   may be role-prefixed (`central:devices`, `mav:overview`) and win over the plain key. On central and mav,
   a section whose `where` points at a screen or setup step that role does not have is hidden automatically
   (`guideFits` in `frontend/app.js`), and `SEARCH_INDEX` entries are filtered the same way.
6. The guide and `docs/` describe the same product. When a guide text changes a fact that `docs/` also states
   (commands, ports, defaults, menu names, what the installer asks), change both; `docs/README.md` lists the files.
7. Screenshots (2.6; `python -m tests.ui.guide_shots` takes them from the example server since 2.17): a section about a screen gets a picture of it where that helps (`shots`). Pictures of admin
   screens are named `admin-…`, live in `backend/app/guide_img/` and are only used in `admin_guide.js`; pictures in
   `frontend/guide-img/` must show nothing a user should not see. Every picture exists in Persian and English, as
   WebP, 1280×800, under 150 KB (`cwebp -q 80` or Pillow `quality=80`), with invented people and data (Sara
   Ahmadi, "News archive"), no real host names, paths or keys. A change that alters a pictured screen retakes its
   picture in both languages in the same PR. `tests/test_v26_guide_shots.py` checks that every picture exists, that
   none is unused and that admin pictures are not static files.
8. Persian is written from the meaning, for a non-technical operator, with one word per concept. Follow
   [FA-STYLE.md](FA-STYLE.md) (rule and glossary). When a Persian label changes, keep the old word in the section's
   `keywords` and add it to `OLD_WORDS` in `frontend/app.js`, so searches by habit still find it.
