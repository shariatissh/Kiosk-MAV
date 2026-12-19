# Kiosk-MAV documentation / مستندات Kiosk-MAV

Version covered: **2.12.2**. Every document here is checked against the code of that version. The in-app guide
(the **?** button and the **Guide** page, Persian and English) explains each screen to the person using it; these
files are for the people who install, run, audit and develop the appliance.

این پوشه برای نصب‌کننده، مدیر، ممیز امنیتی و توسعه‌دهنده است. کاربر و مدیر روزانه پاسخ بیشتر پرسش‌ها را در
**راهنمای داخل برنامه** (دکمه **?** و صفحه **راهنما**، فارسی و انگلیسی) پیدا می‌کنند.

## Start here / از اینجا شروع کنید

| I want to… / می‌خواهم… | Read |
| :--- | :--- |
| Know what works and what is not yet tested / بدانم چه چیزی آماده است و چه چیزی هنوز آزموده نشده | [STATUS.md](STATUS.md) |
| Install a kiosk, a central console or a web MAV server / نصب کنم | [INSTALL.md](INSTALL.md) |
| Upgrade an existing installation / ارتقا بدهم | [UPGRADE.md](UPGRADE.md) |
| Run the appliance day to day (menus, CLI, system & network console) / مدیریت روزانه | [ADMIN-GUIDE.md](ADMIN-GUIDE.md) |
| Explain the kiosk or the web file check to staff / به کاربران توضیح بدهم | [USER-GUIDE.md](USER-GUIDE.md) (فارسی + English) |
| Manage many kiosks from one place / کنسول مرکزی | [CENTRAL.md](CENTRAL.md) |
| Keep antivirus signatures fresh without internet (ClamAV CDN blocked in Iran) / به‌روزرسانی آنتی‌ویروس | [AV-UPDATES.md](AV-UPDATES.md) |
| Understand Engine Packs, engine runtimes and the RAM budget (2.6) / بسته‌های آنتی‌ویروس و محل اجرای آنتی‌ویروس | [ENGINE-PACKS.md](ENGINE-PACKS.md) |
| The antivirus settings standard (base and advanced settings) / استاندارد تنظیمات آنتی‌ویروس‌ها | [ENGINE-SETTINGS.md](ENGINE-SETTINGS.md) |
| Review the security design / بررسی امنیتی | [SECURITY.md](SECURITY.md) |
| See the whole architecture in diagrams (kiosk, console, link, network, engine containers, updates) / شمای کامل معماری | [ARCHITECTURE-OVERVIEW.md](ARCHITECTURE-OVERVIEW.md) · [architecture-overview.html](architecture-overview.html) (آفلاین، رنگی، روشن/تاریک) |
| Understand how it is built / معماری | [ARCHITECTURE.md](ARCHITECTURE.md) |
| Look up a `config.yaml` setting / مرجع تنظیمات | [CONFIG.md](CONFIG.md) |
| Develop, test or build a release / توسعه و تست | [DEVELOPMENT.md](DEVELOPMENT.md) |
| Change the in-app guide / تغییر راهنمای داخل برنامه | [GUIDE.md](GUIDE.md) |
| Write or change Persian text / نوشتن یا تغییر متن فارسی | [FA-STYLE.md](FA-STYLE.md) |
| Change the UI / تغییر ظاهر | [DESIGN-LANGUAGE.md](DESIGN-LANGUAGE.md) |
| See what changed in each version / تغییرات هر نسخه | [../CHANGELOG.md](../CHANGELOG.md) |

## Keeping the documents true

- A change that alters behaviour updates, in the same pull request: the in-app guide (`frontend/guide.js` for users,
  `backend/app/admin_guide.js` for administrators, both languages, see [GUIDE.md](GUIDE.md)), the admin search
  (`SEARCH_INDEX`), the matching file in `docs/`, `CHANGELOG.md` and the tests.
- Commands, paths, ports, defaults and limits in these files are copied from the code (`system/bin/kiosk-mav-ctl`,
  `wizard/installer.py`, `backend/app/config.py`, `system/nginx/*.conf`). When one of them changes, search `docs/`
  and both guide files for the old value.
- Screen names are written as the English UI shows them, with `›` between menu levels (for example
  **Administration › System & network › Safety rules**).
