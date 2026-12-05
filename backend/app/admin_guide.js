/* Kiosk-MAV guide: the administrators' part, in Persian and English (docs/GUIDE.md).
 *
 * This file is NOT under frontend/ and is never served as a static file. The server sends it only to a
 * signed-in administrator who passes the same checks as the admin API (admin role, management network,
 * two-step sign-in if required): GET /api/guide/admin.js, with Cache-Control: no-store. app.js loads it
 * after an administrator signs in and forgets it on sign-out, and merges it into window.KMGuide:
 *
 *   chapters  admin chapters, shown before the chapter named in `before`
 *   append    admin sections added to the end of a public chapter ({ chapterId: [sections] })
 *   notes     "For administrators" lines shown under a public section ({ sectionId: [T()] }); this is where
 *             the screen, setting or command behind a user-facing rule goes, never in frontend/guide.js
 *   words     admin words for the words page
 *   quick     admin "How do I…" links
 *
 * Same section model as frontend/guide.js. Section ids are stable and unique across both files.
 */
(function () {
  "use strict";
  const T = (fa, en) => ({ fa, en });

  const CHAPTERS = [
    /* ================================================================ admin: first-run setup (2.4) */
    {
      id: "admin-setup", icon: "check-circle", color: "#1d5bd6", who: "admin",
      title: T("نصب و راه‌اندازی اولیه", "Installation and first-run setup"),
      intro: T("نصب پایه در خط فرمان بدون هیچ سؤالی؛ بقیه کار گام‌به‌گام در «راه‌اندازی اولیه» مرورگر.", "A base install on the command line with no questions; the rest step by step in the browser's “first-run setup”."),
      sections: [
        {
          id: "setup-install", who: "admin", title: T("نصب کیوسک و کد راه‌اندازی", "Installing the kiosk and the setup code"),
          summary: T("یک فرمان نصب، بدون سؤال؛ در پایان نشانی کیوسک و کد راه‌اندازی یک‌بارمصرف چاپ می‌شود.", "One install command, no questions; at the end the kiosk address and a one-time setup code are printed."),
          pages: [], where: null,
          steps: [
            T("روی اوبونتو ۲۲.۰۴ یا ۲۴.۰۴ (با IP ثابتی که هنگام نصب اوبونتو داده‌اید) بسته Kiosk-MAV را باز کنید و `sudo ./install.sh` را اجرا کنید. نصب‌کننده هیچ سؤالی نمی‌پرسد.", "On Ubuntu 22.04 or 24.04 (with the fixed IP you gave while installing Ubuntu) unpack Kiosk-MAV and run `sudo ./install.sh`. The installer asks no questions."),
            T("نصب‌کننده بسته‌ها، حساب سرویس، سرویس کمکی، واحدهای سخت‌شده systemd، قفل USB (جلوگیری از mount خودکار و USBGuard)، آماده‌سازی ClamAV، گواهی TLS و سرویس‌ها را راه می‌اندازد.", "The installer sets up the packages, service account, helper daemon, hardened systemd units, USB lock-down (no auto-mount, USBGuard), ClamAV preparation, the TLS certificate and the services."),
            T("در پایان، کادر سبز **نشانی** (https://IP-کیوسک/) و **کد راه‌اندازی** ۱۶ حرفی را نشان می‌دهد. آن را در مرورگر رایانه‌ای در همان شبکه یا روی صفحه خود کیوسک باز کنید و گام‌ها را دنبال کنید ([[setup-start]]).", "At the end a green box shows the **address** (https://kiosk-IP/) and the 16-character **setup code**. Open it in a browser on a computer in the same network, or on the kiosk's own screen, and follow the steps ([[setup-start]])."),
            T("کد را گم کردید یا منقضی شد؟ روی کیوسک `sudo kiosk-mav-ctl setup-code` را بزنید؛ کد تازه چاپ و کد قبلی باطل می‌شود. `sudo kiosk-mav-ctl setup-status` می‌گوید راه‌اندازی باز است یا تمام شده.", "Lost the code, or did it expire? On the kiosk run `sudo kiosk-mav-ctl setup-code`; a new code is printed and the old one stops working. `sudo kiosk-mav-ctl setup-status` says whether setup is open or completed."),
          ],
          tips: [
            T("گزینه‌های نصب: `--kiosk-screen` (صفحه تمام‌صفحه کیوسک روی مانیتور؛ با `--touch` برای صفحه لمسی و `--rotate left|right|inverted`)، `--no-usbguard` (اگر از راه دور با کارت شبکه USB نصب می‌کنید) و `--classic` (جادوگر قدیمی تمام در خط فرمان، بدون صفحه راه‌اندازی).", "Install options: `--kiosk-screen` (the full-screen kiosk on the monitor; `--touch` for a touch screen and `--rotate left|right|inverted`), `--no-usbguard` (when installing remotely over a USB network adapter) and `--classic` (the old all-in-the-terminal wizard, no setup screen)."),
            T("کارهایی که فقط root می‌تواند، مثل نصب بسته .deb کسپرسکی (KESL) و فعال‌سازی مجوزش، هنوز در خط فرمان‌اند: `sudo kiosk-mav-ctl reconfigure`. بعد از نصب KESL، آن را در گام آنتی‌ویروس‌ها اضافه کنید.", "Jobs only root can do, such as installing the Kaspersky (KESL) .deb and activating its licence, stay on the command line: `sudo kiosk-mav-ctl reconfigure`. After installing KESL, add it in the antivirus step."),
            T("امنیت: کد ۱۶ حرفی (حدود ۸۰ بیت)، یک‌بارمصرف، ۷۲ ساعت اعتبار و ۱۰ تلاش. به‌صورت هش در /etc/kiosk-mav/setup-code.json نگه داشته می‌شود و هر تلاش اشتباه با setup.code_failed ثبت می‌شود ([[audit]]).", "Security: a 16-character code (about 80 bits), one use, valid 72 hours, 10 tries. It is kept hashed in /etc/kiosk-mav/setup-code.json and every wrong try is logged as setup.code_failed ([[audit]])."),
            T("ارتقای نصب موجود هیچ‌وقت صفحه راه‌اندازی را باز نمی‌کند: نصب‌هایی که مدیر دارند «تمام‌شده» حساب می‌شوند.", "Upgrading an existing installation never opens setup: installations that already have an administrator count as completed."),
          ],
          example: T("مهندس شبکه `sudo ./install.sh --kiosk-screen --touch` را اجرا کرد. در پایان «https://192.168.10.20/» و کد «DCE3-UYPX-SDJF-HGPA» چاپ شد و آن را تلفنی به رضا، مدیر کیوسک، داد.", "The network engineer ran `sudo ./install.sh --kiosk-screen --touch`. At the end “https://192.168.10.20/” and the code “DCE3-UYPX-SDJF-HGPA” were printed, and he read them to Reza, the kiosk administrator, over the phone."),
          trouble: [
            [T("«no setup code: this kiosk is already set up»", "“no setup code: this kiosk is already set up”"), T("راه‌اندازی قبلاً تمام شده و دوباره باز نمی‌شود. مدیر را در پنل مدیریت بسازید یا در آخرین راه `sudo kiosk-mav-ctl create-admin NAME`.", "Setup has finished and does not open again. Create administrators in the admin panel or, as a last resort, `sudo kiosk-mav-ctl create-admin NAME`.")],
            [T("«the first administrator already exists»", "“the first administrator already exists”"), T("مدیر اصلی ساخته شده؛ با آن وارد شوید تا راه‌اندازی ادامه یابد. رمز را فراموش کرده‌اید؟ `sudo kiosk-mav-ctl create-admin NAME` رمز تازه می‌گذارد.", "The first administrator exists; sign in with it to continue setup. Forgot the password? `sudo kiosk-mav-ctl create-admin NAME` sets a new one.")],
            [T("مرورگر صفحه را باز نمی‌کند.", "The browser does not open the page."), T("`sudo kiosk-mav-ctl status` را ببینید؛ پورت 443 باید در دیوار آتش شبکه از رایانه شما باز باشد.", "Check `sudo kiosk-mav-ctl status`; port 443 must be open in the network firewall from your computer.")],
          ],
          keywords: T("نصب install.sh کد راه اندازی setup-code setup-status بدون سوال کیوسک تازه classic reconfigure kesl", "install install.sh setup code setup-code setup-status no questions new kiosk classic reconfigure kesl"),
        },
        {
          id: "setup-first-admin", who: "admin", title: T("راه‌اندازی: ورود دومرحله‌ای و شبکه مدیریت", "Setup: two-step sign-in and management network"),
          summary: T("مدیر اصلی پیش از هر گام دیگر باید ورود دومرحله‌ای را با اسکن کد QR فعال کند؛ بعد شبکه‌هایی که مدیران از آن کار می‌کنند.", "Before any other step the first administrator turns on two-step sign-in by scanning a QR code; then the networks administrators work from."),
          pages: ["setup:totp", "setup:access"], where: { view: "setup", step: "totp" },
          steps: [
            T("در گام **ورود دومرحله‌ای** برنامه تأیید هویت گوشی را باز کنید، «افزودن حساب» و اسکن کد QR را بزنید و دوربین را روی کد بگیرید.", "In the **Two-step sign-in** step open the authenticator app on your phone, choose “Add account” and scan a QR code, and point the camera at the code."),
            T("کد ۶ رقمی برنامه را بنویسید و **فعال کن و ادامه** را بزنید. تا این کار انجام نشود بقیه گام‌ها قفل‌اند (سرور هم هیچ کار مدیریتی دیگری را نمی‌پذیرد).", "Type the app's 6-digit code and tap **Turn on and continue**. Until then the other steps are locked (the server also refuses any other admin action)."),
            T("در گام **شبکه مدیریت** نشانی کیوسک و رایانه خودتان را می‌بینید. در **شبکه‌های مدیریت** محدوده‌ها را با ویرگول بنویسید (مثلاً 192.168.10.0/24, 10.0.0.5) و **ذخیره** را بزنید.", "In the **Management network** step you see the kiosk's and your own computer's address. Type the ranges in **Management networks**, separated by commas (for example 192.168.10.0/24, 10.0.0.5), and tap **Save**."),
          ],
          tips: [
            T("صفحه خود کیوسک همیشه مجاز است. اگر از رایانه دیگری کار می‌کنید، شبکه آن رایانه نمی‌تواند حذف شود تا خودتان را بیرون نیندازید.", "The kiosk's own screen is always allowed. When you work from another computer, its network cannot be removed, so you cannot lock yourself out."),
            T("پس از راه‌اندازی، این فهرست با `sudo kiosk-mav-ctl admin-networks` دیده و عوض می‌شود (و بعد `sudo kiosk-mav-ctl restart`).", "After setup this list is shown and changed with `sudo kiosk-mav-ctl admin-networks` (then `sudo kiosk-mav-ctl restart`)."),
            T("نشانی IP، DNS و دروازه خود کیوسک را بعد از راه‌اندازی در **سیستم و شبکه** تغییر دهید ([[system-network]]).", "Change the kiosk's own IP address, DNS and gateway after setup under **System & network** ([[system-network]])."),
            T("ورود دومرحله‌ای هر کاربر محلی دیگر هم با همین کد QR از منوی نام او فعال می‌شود ([[password]]).", "Every other local user turns on two-step sign-in with the same QR code from the menu under their name ([[password]])."),
          ],
          example: T("رضا کد QR را با Microsoft Authenticator اسکن کرد و ۳۸۱۹۰۴ را زد. در شبکه مدیریت «192.168.10.0/24» از قبل بود؛ «10.20.0.0/24» شبکه همکارش را هم اضافه کرد.", "Reza scanned the QR code with Microsoft Authenticator and typed 381904. “192.168.10.0/24” was already under management networks; he added his colleague's network “10.20.0.0/24”."),
          trouble: [
            [T("«کد نادرست است» (Invalid code)", "“Invalid code”"), T("ساعت گوشی و کیوسک باید درست باشند (کیوسک با NTP). کد تازه را بزنید.", "The phone's and the kiosk's clocks must be right (the kiosk via NTP). Type the newest code.")],
            [T("گوشی مدیر اصلی گم شده.", "The first administrator's phone is lost."), T("با مدیر دیگری وارد شوید، یا روی کیوسک `sudo kiosk-mav-ctl create-admin NAME` بزنید و با حساب تازه ورود دومرحله‌ای را دوباره فعال کنید.", "Sign in as another administrator, or on the kiosk run `sudo kiosk-mav-ctl create-admin NAME` and turn on two-step sign-in again with the new account.")],
            [T("«شبکه‌های مدیریت باید این رایانه را شامل شوند»", "“The management networks must include this computer”"), T("شبکه یا نشانی رایانه‌ای را که از آن کار می‌کنید در فهرست نگه دارید.", "Keep the network or address of the computer you work from in the list.")],
          ],
          keywords: T("ورود دومرحله ای totp کد qr اسکن شبکه مدیریت رنج ip راه اندازی", "two-step totp qr code scan management network ip range setup"),
        },
        {
          id: "setup-config", who: "admin", title: T("راه‌اندازی: نام، آنتی‌ویروس‌ها، سیاست، نقش‌ها، مقصدها و ورود", "Setup: name, antivirus, policy, roles, destinations and sign-in"),
          summary: T("هر گام همان صفحه پنل مدیریت است، با توضیح و وضعیت بالای آن؛ هر چه اینجا تنظیم شود بعداً در پنل مدیریت هم هست.", "Each step is the same page as in the admin panel, with an explanation and status on top; whatever you set here is in the admin panel later too."),
          pages: ["setup:organization", "setup:engines", "setup:policy", "setup:roles", "setup:destinations", "setup:signin"], where: { view: "setup", step: "engines" },
          steps: [
            T("**نام و ظاهر** (اختیاری): نام کیوسک، زبان پیش‌فرض و حالت لمسی در **عمومی**؛ لوگو، رنگ و نام نمایشی سازمان در **ظاهر سازمان** ([[settings-general]]، [[branding]]).", "**Name and look** (optional): kiosk name, default language and touch mode under **General**; logo, colour and display name under **Branding** ([[settings-general]], [[branding]])."),
            T("**آنتی‌ویروس‌ها** (لازم): **افزودن آنتی‌ویروس** را بزنید، ClamAV، کسپرسکی (KESL) یا YARA را انتخاب و ذخیره کنید و **آزمایش سلامت** و آزمایش EICAR را بزنید. بنر بالای گام می‌گوید چند موتور سالم دارید و چند تا لازم است ([[engines]]). بدون اینترنت، بسته به‌روزرسانی امضاشده را بارگذاری کنید ([[update-sources]]).", "**Antivirus engines** (required): tap **Add engine**, pick ClamAV, Kaspersky (KESL) or YARA, save, and run the **health test** and the EICAR test. The banner on top says how many healthy engines you have and how many are needed ([[engines]]). Without internet, upload a signed update package ([[update-sources]])."),
            T("**سیاست بررسی** (اختیاری): پیش‌فرض‌ها امن‌اند؛ اگر لازم است رفتار با فایل آلوده یا جعلی و حداقل موتور سالم را عوض کنید ([[policy]]).", "**Scan policy** (optional): the defaults are safe; change what happens to infected or disguised files and the minimum of healthy engines if needed ([[policy]])."),
            T("**نقش‌ها و فرمت‌ها** (پیشنهادی): برای هر نقش کاربری فرمت‌های مجاز، سقف‌ها و مقصدها را تعیین کنید؛ نقشی بدون فرمت هیچ فایلی منتقل نمی‌کند ([[roles]]).", "**Roles and formats** (recommended): set each user role's allowed formats, limits and destinations; a role without formats transfers nothing ([[roles]])."),
            T("**مقصدها** (لازم): **افزودن مقصد** را بزنید (SMB، SFTP، NFS یا پوشه محلی)، ذخیره و **آزمایش** کنید ([[destinations]]).", "**Destinations** (required): tap **Add destination** (SMB, SFTP, NFS or a local folder), save and **Test** ([[destinations]])."),
            T("**کاربران و ورود سازمانی** (اختیاری): Active Directory در تب LDAP، SSO در تب SSO (OIDC)؛ حساب محلی کاربران را بعداً در **کاربران** بسازید ([[ldap]]، [[oidc]]، [[users]]).", "**Users and company sign-in** (optional): Active Directory on the LDAP tab, SSO on the SSO (OIDC) tab; make local user accounts later under **Users** ([[ldap]], [[oidc]], [[users]])."),
          ],
          tips: [
            T("**بعدی** و **قبلی** بالای هر گام، و فهرست گام‌ها در کنار صفحه، هر وقت خواستید جابه‌جا می‌کنند؛ تیک سبز یعنی آن گام کامل است و «لازم» یعنی بدون آن نمی‌شود تمام کرد.", "**Next** and **Back** on top of each step, and the step list at the side, move you around at any time; a green tick means the step is complete and “Required” means you cannot finish without it."),
            T("می‌توانید وسط کار خارج شوید؛ با ورود دوباره، راه‌اندازی همان‌جا باز می‌شود.", "You can sign out half way; when you sign in again setup opens where it was."),
          ],
          example: T("رضا ClamAV را اضافه کرد و آزمایش سلامت «سالم» شد. بسته به‌روزرسانی ClamAV را از فلش سازمان بارگذاری کرد، به نقش «user» فرمت‌های عکس و ویدیو داد و پوشه اشتراکی \\\\nas01\\ingest را به‌عنوان مقصد ساخت و آزمایش کرد.", "Reza added ClamAV and the health test said “Healthy”. He uploaded the ClamAV update package from the company stick, gave the “user” role the photo and video formats, and created and tested the share \\\\nas01\\ingest as a destination."),
          trouble: [
            [T("«موتور سالم: ۰ از ۱ لازم»", "“Healthy engines: 0 of 1 needed”"), T("موتور را اضافه و **آزمایش سلامت** را بزنید. اگر ناسالم است، [[p-engine]] را ببینید.", "Add the engine and run the **health test**. If it is unhealthy, see [[p-engine]].")],
            [T("«مقصد فعال هست ولی هنوز آزمایش موفق نداشته»", "“A destination is enabled but has not passed a test yet”"), T("نام کاربری و رمز حساب سرویس و دسترسی نوشتن را بررسی و دوباره **آزمایش** کنید ([[destinations]]).", "Check the service account's user name, password and write access, and **Test** again ([[destinations]]).")],
          ],
          keywords: T("راه اندازی آنتی ویروس موتور سیاست نقش فرمت مقصد ldap sso نام لوگو گام", "setup antivirus engine policy role format destination ldap sso name logo step"),
        },
        {
          id: "setup-finish", who: "admin", title: T("راه‌اندازی: بررسی نهایی و پایان", "Setup: final check and finish"),
          summary: T("همه گام‌ها یک‌جا بررسی می‌شوند؛ «پایان راه‌اندازی» کیوسک را برای کاربران باز و راه‌اندازی را برای همیشه قفل می‌کند.", "All steps are checked in one place; “Finish setup” opens the kiosk to users and locks setup for good."),
          pages: ["setup:review"], where: { view: "setup", step: "review", spot: "#su-finish" },
          steps: [
            T("در **بررسی نهایی** هر گام با تیک سبز (کامل)، علامت زرد (پیشنهادی) یا ضربدر قرمز (لازم) دیده می‌شود؛ روی هر ردیف بزنید تا به همان گام بروید.", "In **Final check** each step shows a green tick (complete), a yellow mark (recommended) or a red cross (required); tap a row to go to that step."),
            T("هشدارهای سلامت سیستم (مثلاً هسته وصله‌نشده یا نبودن ffprobe) زیر فهرست دیده می‌شوند؛ مانع پایان نیستند ولی بهتر است رفع شوند ([[overview]]).", "System health warnings (for example an unpatched kernel or missing ffprobe) show under the list; they do not block Finish but should be fixed ([[overview]])."),
            T("**ورود دومرحله‌ای برای همه مدیران اجباری باشد** را روشن بگذارید (پیشنهادی). اگر مدیران با Active Directory وارد می‌شوند، آن را خاموش کنید یا برایشان SSO یا حساب محلی بگذارید.", "Leave **Require two-step sign-in for every administrator** on (recommended). If administrators sign in with Active Directory, turn it off or give them SSO or local accounts."),
            T("**پایان راه‌اندازی** را بزنید. صفحه «کیوسک آماده است» باز می‌شود؛ **رفتن به پنل مدیریت** را بزنید.", "Tap **Finish setup**. The “The kiosk is ready” screen opens; tap **Open the admin panel**."),
          ],
          tips: [
            T("**پایان راه‌اندازی** فقط وقتی فعال است که ورود دومرحله‌ای مدیر، دست‌کم تعداد لازم موتور سالم و یک مقصد فعال آماده باشند.", "**Finish setup** works only when the administrator's two-step sign-in, at least the required number of healthy engines and one enabled destination are ready."),
            T("پس از پایان، همه نشانی‌های /api/setup جز وضعیت «بسته» پاسخ 404 می‌دهند و هیچ چیزی در وب آن را دوباره باز نمی‌کند. رویدادهای setup.admin_created و setup.completed ثبت می‌شوند ([[audit]]).", "After Finish every /api/setup address except the “closed” status answers 404 and nothing on the web opens it again. The events setup.admin_created and setup.completed are logged ([[audit]])."),
            T("اجباری بودن ورود دومرحله‌ای مدیران را بعداً در [[auth-general]] عوض کنید.", "Change whether administrators must use two-step sign-in later in [[auth-general]]."),
          ],
          example: T("همه ردیف‌ها سبز بودند جز «نام و ظاهر» که زرد بود. رضا آن را برای بعد گذاشت، **پایان راه‌اندازی** را زد و کاربران از همان لحظه توانستند پشت کیوسک وارد شوند.", "Every row was green except “Name and look”, which was yellow. Reza left it for later, tapped **Finish setup**, and users could sign in at the kiosk from that moment."),
          trouble: [
            [T("«هنوز نمی‌شود تمام کرد»", "“You cannot finish yet”"), T("گام‌های نام‌برده در بنر قرمز (ورود دومرحله‌ای، آنتی‌ویروس‌ها یا مقصدها) را کامل کنید.", "Complete the steps named in the red banner (two-step sign-in, antivirus engines or destinations).")],
            [T("کاربران پیام «این کیوسک هنوز در حال راه‌اندازی است» می‌گیرند.", "Users get “This kiosk is still being set up”."), T("راه‌اندازی تمام نشده؛ وارد شوید و **پایان راه‌اندازی** را بزنید.", "Setup is not finished; sign in and tap **Finish setup**.")],
          ],
          keywords: T("پایان راه اندازی بررسی نهایی قفل اتمام آماده دومرحله ای اجباری مدیران", "finish setup final check lock complete ready two-step required administrators"),
        },
      ],
    },
    /* ================================================================ admin: daily */
    {
      id: "admin-daily", icon: "dashboard", color: "#e11d48", who: "admin",
      title: T("کار روزانه مدیر", "Daily admin work"),
      intro: T("وضعیت کیوسک، آنتی‌ویروس‌ها، قرنطینه و گزارش‌ها.", "Kiosk status, antivirus engines, quarantine and reports."),
      sections: [
        {
          id: "overview", who: "admin", title: T("نمای کلی", "Overview"),
          summary: T("در یک نگاه: آیا انتقال ممکن است، آنتی‌ویروس‌ها سالم‌اند، فضای کار و قرنطینه چه وضعی دارند.", "At a glance: can transfers run, are the engines healthy, how are scratch space and quarantine."),
          pages: ["admin:overview"], where: { view: "admin", page: "overview", spot: "#ov-audit" },
          steps: [
            T("از **مدیریت** در نوار بالا وارد پنل شوید؛ **نمای کلی** اولین صفحه است.", "Open the panel with **Admin** in the top bar; **Overview** is the first page."),
            T("اگر بنر قرمز **انتقال‌ها فعلاً مسدودند** دیده شد، دلیلش در همان بنر است.", "If the red **Transfers are blocked** banner shows, the reason is in the banner."),
            T("چهار کاشی بالای صفحه: **آنتی‌ویروس سالم**، **فضای آزاد کار موقت**، **انتقال موفق** و **در قرنطینه**.", "The four tiles on top: **Healthy engines**, **Free scratch space**, **Completed transfers** and **In quarantine**."),
            T("**سلامت سیستم** هر بخش را با سالم یا مشکل نشان می‌دهد.", "**System health** shows each part as OK or Problem."),
            T("**حافظه‌هایی که کیوسک می‌خواند** نشان می‌دهد کدام قالب‌ها (APFS، BitLocker، NTFS و …) آماده‌اند و برای هر کدام که نیست، چه بسته‌ای باید نصب شود ([[drive-support]]).", "**Drives this kiosk can read** shows which formats (APFS, BitLocker, NTFS…) are ready and which package to install for any that is not ([[drive-support]])."),
            T("در **ابزارها**، **بررسی زنجیره رویدادها** نشان می‌دهد سوابق دست‌کاری نشده‌اند و **کلید عمومی امضای مانیفست** کلید لازم برای kiosk-mav-verify است.", "Under **Tools**, **Verify the event chain** shows the records were not altered and **Manifest signing key** is the key kiosk-mav-verify needs."),
          ],
          example: T("رضا صبح نمای کلی را باز می‌کند: «آنتی‌ویروس سالم ۲ از ۳». روی کاشی می‌زند و در صفحه آنتی‌ویروس‌ها می‌بیند دیتابیس ClamAV قدیمی است ([[engines]]).", "Reza opens the overview in the morning: “Healthy engines 2 of 3”. He taps the tile and on the engines page sees ClamAV's database is old ([[engines]])."),
          trouble: [
            [T("«هسته … وصله نشده است»", "“Kernel … is not patched”"), T("[[p-kernel]] را ببینید.", "See [[p-kernel]].")],
          ],
          keywords: T("نمای کلی داشبورد سلامت وضعیت مسدود کاشی", "overview dashboard health status blocked tiles"),
        },
        {
          id: "support", who: "admin", title: T("پشتیبانی و جلسه از راه دور", "Support and remote sessions"),
          summary: T("درخواست‌های کمک کاربران را ببینید و در صورت نیاز صفحه کیوسک را امن و با زمان محدود از راه دور ببینید.", "See users' help requests and, when needed, view the kiosk screen remotely, securely and for a limited time."),
          pages: ["admin:support"], where: { view: "admin", page: "support" },
          steps: [
            T("**پشتیبانی** را در بخش وضعیت باز کنید. درخواست‌های منتظر بالای فهرست‌اند؛ اگر درخواستی منتظر باشد، **نمای کلی** هم بنر زرد نشان می‌دهد.", "Open **Support** under Status. Waiting requests are at the top; when one is waiting, **Overview** shows a yellow banner too."),
            T("هر درخواست نشان می‌دهد چه کسی، کی، از کدام کیوسک و نشانی، در کدام صفحه و با چه پیام یا خطایی کمک خواسته است.", "Each request shows who asked, when, from which kiosk and address, on which screen and with what message or error."),
            T("پس از کمک، **رسیدگی شد** را بزنید.", "After helping, tap **Done**."),
            T("برای دیدن صفحه کیوسک: کنار درخواست **دیدن صفحه** یا بالای صفحه **شروع جلسه از راه دور** را بزنید، **روش اتصال** (**در مرورگر**، پیشنهادی، یا **برنامه VNC**)، **فقط مشاهده** یا **مشاهده و کنترل** و **مدت** را انتخاب کنید و **شروع** را بزنید.", "To see the kiosk screen: tap **View screen** next to the request or **Start a remote session** at the top, choose **In the browser** (suggested) or **VNC app**, **View only** or **View and control**, and the **Duration**, and tap **Start**."),
            T("با **در مرورگر**، صفحه کیوسک همان لحظه در یک پنجره تمام‌صفحه در همین مرورگر باز می‌شود (نیازی به نصب برنامه یا رمز جدا نیست). اگر آن را بستید، در بنر زرد **باز کردن نمایشگر در مرورگر** را بزنید.", "With **In the browser**, the kiosk screen opens at once in a full-screen window in this browser (nothing to install, no separate password). If you closed it, tap **Open the viewer in the browser** in the yellow banner."),
            T("با **برنامه VNC**، نشانی، نام کاربری support و **رمز یک‌بارمصرف** نشان داده می‌شود. با TigerVNC یا RealVNC (با TLS) وصل شوید و اگر پرسید، **اثرانگشت گواهی** را مقایسه کنید.", "With **VNC app**, the address, the user name support and the **One-time password** are shown. Connect with TigerVNC or RealVNC (with TLS) and, if asked, compare the **Certificate fingerprint**."),
            T("کار که تمام شد **پایان جلسه** را بزنید؛ در غیر این صورت جلسه در پایان مدت خودش بسته می‌شود.", "When you are done tap **End session**; otherwise it closes by itself at the end of the duration."),
          ],
          tips: [
            T("برای امنیت، جلسه از راه دور پیش‌فرض خاموش است و فقط با دسترسی root روی خود کیوسک روشن می‌شود: `sudo kiosk-mav-ctl remote-support on` (و با `off` خاموش).", "For security, remote sessions are off by default and only root on the kiosk itself can turn them on: `sudo kiosk-mav-ctl remote-support on` (and `off` again)."),
            T("در حالت مرورگر، نمایشگر با نشست ورود خود مدیر و از همان رایانه کار می‌کند و سرور VNC فقط روی خود کیوسک (loopback) شنود می‌کند؛ هیچ درگاه تازه‌ای باز نمی‌شود (فقط HTTPS معمول). فقط رایانه‌ای که جلسه را شروع کرده می‌تواند وصل شود (دیوار آتش nftables)، ارتباط با TLS رمز می‌شود، رمز فقط یک بار نشان داده می‌شود و جایی ذخیره نمی‌شود، و مدت جلسه حداکثر ۶۰ دقیقه است (remote_support.max_minutes).", "Only the computer that started the session can connect (nftables firewall), the connection is TLS-encrypted, the password is shown once and stored nowhere, and a session lasts at most 60 minutes (remote_support.max_minutes)."),
            T("پنل مدیریت باید از رایانه خودتان باز شده باشد، نه روی خود کیوسک. روی کیوسک نوار زرد نشان می‌دهد چه کسی صفحه را می‌بیند و کاربر می‌تواند جلسه را تمام کند.", "Open the admin panel from your own computer, not on the kiosk. The kiosk shows a yellow bar with who is viewing, and the user can end the session."),
            T("نیازها: wayvnc (نمایش cage، پیش‌فرض) یا x11vnc (Xorg)، nftables و openssl؛ نصب‌کننده آن‌ها را اضافه می‌کند. درگاه 5900 را در دیوار آتش شبکه فقط از شبکه مدیران باز کنید.", "Needs: wayvnc (cage display, the default) or x11vnc (Xorg), nftables and openssl; the installer adds them. Open port 5900 in the network firewall only from the admins' network."),
            T("همه چیز ثبت می‌شود: support.requested (هشدار، به SIEM هم می‌رود)، support.handled، remote.session_started، remote.viewer_connected، remote.session_ended، remote.session_expired ([[audit]]).", "Everything is logged: support.requested (a warning, also sent to the SIEM), support.handled, remote.session_started, remote.viewer_connected, remote.session_ended, remote.session_expired ([[audit]])."),
          ],
          example: T("درخواست مریم می‌رسد: «قدم ۲: فایل‌ها · فایل‌ها را نمی‌بینم». رضا از رایانه‌اش جلسه ۱۵ دقیقه‌ای فقط مشاهده را شروع می‌کند، می‌بیند مریم داخل پوشه اشتباه است، تلفنی راهنمایی‌اش می‌کند و «پایان جلسه» و «رسیدگی شد» را می‌زند.", "Maryam's request arrives: “Step 2: Files · I can't see my files”. Reza starts a 15-minute view-only session from his computer, sees she is in the wrong folder, guides her by phone and taps “End session” and “Done”."),
          trouble: [
            [T("«پشتیبانی از راه دور روی این کیوسک خاموش است»", "“Remote support is off on this kiosk”"), T("روی کیوسک با root اجرا کنید: sudo kiosk-mav-ctl remote-support on", "On the kiosk, as root, run: sudo kiosk-mav-ctl remote-support on")],
            [T("«جلسه از راه دور برای وصل شدن از رایانه دیگری است»", "“A remote session is for connecting from another computer”"), T("پنل مدیریت را از رایانه خودتان باز کنید (نشانی آن باید در شبکه‌های مجاز مدیر باشد).", "Open the admin panel from your own computer (its address must be in the admin networks).")],
            [T("«ابزار جلسه از راه دور کامل نیست»", "“Remote session tools are missing”"), T("wayvnc یا x11vnc و nftables را نصب کنید (sudo apt install wayvnc nftables).", "Install wayvnc or x11vnc and nftables (sudo apt install wayvnc nftables).")],
            [T("نمایشگر مرورگر خالی می‌ماند یا «اتصال برقرار نشد».", "The browser viewer stays empty or says “Could not connect”."), T("همان رایانه و همان مرورگری که جلسه را شروع کرد باید باشد؛ nginx باید به‌روز باشد (ارتقا آن را اصلاح می‌کند)؛ جلسه شاید تمام شده است. اگر نشد، با «برنامه VNC» شروع کنید.", "It must be the same computer and browser that started the session; nginx must be up to date (an upgrade does that); the session may have ended. If it still fails, start with “VNC app”.")],
            [T("برنامه VNC وصل نمی‌شود.", "The VNC app does not connect."), T("درگاه 5900 در دیوار آتش شبکه بین شما و کیوسک باز باشد، برنامه از TLS (VeNCrypt) پشتیبانی کند و از همان رایانه‌ای وصل شوید که جلسه را شروع کرد.", "Port 5900 must be open in the network firewall between you and the kiosk, the app must support TLS (VeNCrypt), and you must connect from the computer that started the session.")],
          ],
          keywords: T("پشتیبانی درخواست کمک ریموت راه دور novnc مرورگر vnc wayvnc x11vnc صفحه کیوسک دیدن کنترل رمز یکبار مصرف", "support request help remote novnc browser viewer vnc wayvnc x11vnc kiosk screen view control one-time password"),
        },
        {
          id: "drive-support", who: "admin", title: T("پشتیبانی از حافظه‌ها و قالب‌ها", "Drive and format support"),
          summary: T("ببینید کیوسک کدام قالب‌های مک، ویندوز و حافظه‌های رمزگذاری‌شده را می‌خواند و قطعه کم را نصب کنید.", "See which Mac, Windows and encrypted drives the kiosk reads, and install anything missing."),
          pages: [], where: { view: "admin", page: "overview", spot: "#ov-media" },
          steps: [
            T("در **نمای کلی**، بخش **حافظه‌هایی که کیوسک می‌خواند** را ببینید. هر قالب **آماده** یا **نصب نیست** است.", "On **Overview**, look at **Drives this kiosk can read**. Each format is **Ready** or **Not installed**."),
            T("برای هر قالبی که **نصب نیست**، نام بسته جلویش نوشته شده است (مثلاً apfs-fuse یا cryptsetup-bin). نصب‌کننده کیوسک این بسته‌ها را خودش نصب می‌کند؛ اگر کیوسک بدون اینترنت نصب شده، بسته را از مخزن داخلی نصب کنید و سرویس را دوباره راه بیندازید.", "For any format that is **Not installed**, the package name is next to it (for example apfs-fuse or cryptsetup-bin). The kiosk installer adds these itself; if the kiosk was installed offline, install the package from your internal mirror and restart the service."),
            T("NVMe تاندربولت/USB4 پیش‌فرض **خاموش** است. فقط اگر لازم است، روی کیوسک بزنید: `sudo kiosk-mav-ctl external-nvme on` (و برای خاموش کردن: `off`).", "Thunderbolt/USB4 NVMe is **Off** by default. Only if you need it, run on the kiosk: `sudo kiosk-mav-ctl external-nvme on` (and `off` to turn it off again)."),
          ],
          tips: [
            T("همه حافظه‌ها فقط‌خواندنی باز می‌شوند: دستگاه بلاکی هم فقط‌خواندنی می‌شود، ژورنال NTFS/ext4/XFS بازپخش نمی‌شود و BitLocker/LUKS با نگاشت فقط‌خواندنی باز می‌شوند.", "Every drive opens read-only: the block device is set read-only, NTFS/ext4/XFS journals are not replayed and BitLocker/LUKS open through a read-only mapping."),
            T("NVMe تاندربولت دستگاه PCIe است و می‌تواند مستقیم به حافظه رایانه دسترسی داشته باشد (DMA). فقط وقتی روشنش کنید که IOMMU روشن است و دستگاه‌ها را می‌شناسید.", "Thunderbolt NVMe is a PCIe device that can reach the computer's memory directly (DMA). Turn it on only with the IOMMU enabled and devices you trust."),
            T("کلید بازیابی و رمز حافظه هرگز ذخیره یا ثبت نمی‌شود. رویدادهای usb.unlocked_ro و usb.unlock_failed در [[audit]] می‌آیند؛ پنج تلاش ناموفق پشت هم، حافظه را ۱۵ دقیقه قفل و رویداد بحرانی ثبت می‌کند.", "Recovery keys and drive passwords are never stored or logged. The usb.unlocked_ro and usb.unlock_failed events appear in [[audit]]; five failed tries in a row lock the drive for 15 minutes and log a critical event."),
          ],
          example: T("رضا در نمای کلی می‌بیند APFS «نصب نیست، نصب: apfs-fuse». بسته را از مخزن داخلی نصب می‌کند و سرویس را دوباره راه می‌اندازد؛ حالا APFS «آماده» است و SSD مک سارا باز می‌شود.", "Reza sees on the overview that APFS is “Not installed, install: apfs-fuse”. He installs it from the internal mirror and restarts the service; APFS is now “Ready” and Sara's Mac SSD opens."),
          trouble: [
            [T("حافظه مک یا BitLocker «پشتیبانی نمی‌شود» یا باز نمی‌شود.", "A Mac or BitLocker drive is “not supported” or won't open."), T("در نمای کلی ببینید آن قالب **آماده** است؛ اگر نیست بسته‌اش را نصب کنید.", "Check on the overview that the format is **Ready**; if not, install its package.")],
          ],
          keywords: T("پشتیبانی حافظه apfs hfs bitlocker filevault luks ntfs exfat nvme تاندربولت thunderbolt usb4 بسته نصب dislocker apfs-fuse cryptsetup", "drive support apfs hfs bitlocker filevault luks ntfs exfat nvme thunderbolt usb4 package install dislocker apfs-fuse cryptsetup"),
        },
        {
          id: "engines", who: "admin", title: T("آنتی‌ویروس‌ها", "Antivirus engines"),
          summary: T("آنتی‌ویروس اضافه کنید، سلامتشان را بسنجید، دیتابیس را به‌روز کنید و با فایل EICAR آزمایش کنید.", "Add engines, check their health, update their database and test them with the EICAR file."),
          pages: ["admin:engines"], where: { view: "admin", page: "engines", spot: "#add-engine" },
          steps: [
            T("**افزودن آنتی‌ویروس** را بزنید و **نوع آنتی‌ویروس** را انتخاب کنید (KESL، ClamAV، YARA، ICAP و…).", "Tap **Add engine** and pick the **Engine type** (KESL, ClamAV, YARA, ICAP…)."),
            T("**نام نمایشی**، **مهلت بررسی هر فایل** و بخش **اتصال** را پر کنید. **الزامی** یعنی اگر این موتور سالم نباشد، انتقال‌ها متوقف می‌شوند.", "Fill in **Display name**, **Time limit per file** and the **Connection** part. **Required** means transfers stop if this engine is not healthy."),
            T("**افزودن** را بزنید، بعد در منوی **مدیریت** همان موتور **بررسی سلامت** را بزنید.", "Tap **Add**, then **Check health** in that engine's **Manage** menu."),
            T("با **آزمایش با فایل EICAR** مطمئن شوید موتور فایل سالم را سالم و فایل آزمایشی را آلوده می‌شناسد.", "Use **Test with EICAR** to make sure the engine passes a clean file and catches the test file."),
            T("**به‌روزرسانی دیتابیس** امضاهای تازه را از منبعی که برای موتور انتخاب شده می‌گیرد؛ **خاموش کردن** موتور را موقتاً کنار می‌گذارد.", "**Update database** fetches new signatures from the source chosen for the engine; **Turn off** puts the engine aside for now."),
            T("برای ClamAV و کسپرسکی، **منبع به‌روزرسانی…** تعیین می‌کند امضاها از کجا بیایند: سرورهای سازنده، آینه داخلی، کنسول کسپرسکی، بسته آفلاین یا مدیریت متمرکز ([[update-sources]]).", "For ClamAV and Kaspersky, **Update source…** decides where signatures come from: vendor servers, a company mirror, the Kaspersky console, an offline package or central management ([[update-sources]])."),
          ],
          tips: [
            T("**بزرگ‌ترین فایل قابل بررسی**: فایل بزرگ‌تر را موتورهای دیگر بررسی می‌کنند. **بیشترین عمر دیتابیس**: صفر یعنی بررسی نشود.", "**Largest file it checks**: bigger files are left to the other engines. **Oldest database allowed**: 0 means not checked."),
            T("موتور **مشورتی** نتیجه‌اش ثبت می‌شود ولی خراب بودنش انتقال را متوقف نمی‌کند.", "An **Advisory** engine's verdict is recorded, but its failure doesn't stop transfers."),
            T("تعداد موتور سالم و رأی لازم برای هر فایل در «سیاست بررسی» تعیین می‌شود ([[policy]]).", "How many healthy engines and clean verdicts are needed is set in “Scan policy” ([[policy]])."),
          ],
          example: T("رضا موتور «ClamAV» را با حالت socket و مسیر /var/run/clamav/clamd.ctl اضافه می‌کند، **بررسی سلامت** را می‌زند (سالم) و آزمایش EICAR را اجرا می‌کند: «آزمایش موفق بود».", "Reza adds “ClamAV” in socket mode with /var/run/clamav/clamd.ctl, taps **Check health** (Healthy) and runs the EICAR test: “The test passed”."),
          trouble: [
            [T("موتور «خراب» یا «ناقص» است.", "An engine is “Unhealthy” or “Degraded”."), T("[[p-engine]] را ببینید.", "See [[p-engine]].")],
            [T("«آزمایش رد شد»", "“The test failed”"), T("**خروجی کامل** را باز کنید؛ معمولاً مسیر برنامه یا دسترسی سوکت اشتباه است.", "Open **Full output**; usually the program path or socket permission is wrong.")],
          ],
          keywords: T("آنتی ویروس موتور کسپرسکی kesl clamav yara icap سلامت دیتابیس eicar آزمایش الزامی مشورتی", "antivirus engine kaspersky kesl clamav yara icap health database signatures eicar test required advisory"),
        },
        {
          id: "update-sources", who: "admin", title: T("منبع به‌روزرسانی آنتی‌ویروس", "Antivirus update source"),
          summary: T("برای هر آنتی‌ویروس انتخاب کنید امضاهای تازه از کجا بیایند؛ کیوسک بدون اینترنت هم به‌روز می‌ماند.", "Choose for each engine where new signatures come from; a kiosk without internet stays up to date too."),
          pages: [], where: { view: "admin", page: "engines", spot: "[data-eng]" },
          steps: [
            T("در **آنتی‌ویروس‌ها** منوی **مدیریت** موتور (ClamAV یا کسپرسکی) را باز کنید و **منبع به‌روزرسانی…** را بزنید.", "In **Antivirus engines**, open the engine's **Manage** menu (ClamAV or Kaspersky) and tap **Update source…**."),
            T("یکی را انتخاب کنید: **سرورهای سازنده** (کیوسک اینترنت دارد)، **آینه داخلی سازمان** (نشانی را بنویسید)، **کنسول مدیریت کسپرسکی (KSC)** (فقط کسپرسکی)، **بسته آفلاین امضاشده** یا **از مدیریت متمرکز**.", "Pick one: **Vendor servers** (the kiosk has internet), **Company mirror** (type its address), **Kaspersky Security Center (KSC)** (Kaspersky only), **Signed offline package** or **From central management**."),
            T("برای آینه و مدیریت متمرکز، **به‌روزرسانی خودکار هر چند ساعت** را بنویسید (۴ پیشنهادی؛ ۰ یعنی دستی).", "For a mirror and central management, set **Update automatically every (hours)** (4 suggested; 0 means manual)."),
            T("**ذخیره و به‌روزرسانی** را بزنید؛ نتیجه همان‌جا نشان داده می‌شود.", "Tap **Save and update**; the result is shown right away."),
            T("برای بسته آفلاین: روی رایانه‌ای که اینترنت دارد بسته را بسازید (پایین‌تر)، فایل .kmavpack را در **فایل بسته** انتخاب کنید و **بارگذاری و اعمال بسته** را بزنید.", "For an offline package: build it on a computer with internet (below), choose the .kmavpack file under **Package file** and tap **Upload and apply package**."),
          ],
          tips: [
            T("ساخت بسته: `kiosk-mav-avpack build --engine clamav --from /var/lib/clamav --key org.pem` (برای کسپرسکی، `--engine kesl --from` پوشه خروجی Kaspersky Update Utility). کلید همان کلید سازمان است که با `kiosk-mav-policy keygen` ساخته شده؛ `kiosk-mav-avpack verify` بسته را پیش از بردن بررسی می‌کند.", "Building a package: `kiosk-mav-avpack build --engine clamav --from /var/lib/clamav --key org.pem` (for Kaspersky, `--engine kesl --from` the Kaspersky Update Utility output folder). The key is the organisation key made with `kiosk-mav-policy keygen`; `kiosk-mav-avpack verify` checks a package before you take it over."),
            T("بسته فقط وقتی اعمال می‌شود که امضای کلید سازمان را داشته باشد (کلید عمومی فقط در config.yaml خود کیوسک، fleet.trusted_public_keys)، هیچ فایلی دست نخورده یا اضافه نشده باشد و از بسته قبلی جدیدتر باشد. ClamAV و کسپرسکی امضای خودشان را هم دوباره بررسی می‌کنند.", "A package is applied only if it carries the organisation key's signature (the public key is set only in the kiosk's own config.yaml, fleet.trusted_public_keys), no file was changed or added and it is newer than the previous one. ClamAV and Kaspersky check their own signatures again too."),
            T("مدیریت متمرکز: بسته را یک بار روی سرور در `<پوشه سیاست>/avpacks/clamav.kmavpack` (یا kesl) بگذارید؛ همه کیوسک‌هایی که منبعشان «از مدیریت متمرکز» است آن را خودشان می‌گیرند. نشانی دقیق در **تنظیمات › مدیریت متمرکز** نوشته شده است ([[fleet]]).", "Central management: put the package once on the server at `<policy folder>/avpacks/clamav.kmavpack` (or kesl); every kiosk whose source is “From central management” fetches it by itself. The exact address is shown under **Settings › Central management** ([[fleet]])."),
            T("آینه ClamAV را می‌توان با ابزار cvdupdate روی یک وب‌سرور داخلی ساخت. با آینه، بسته یا مدیریت متمرکز، به‌روزرسانی خودکار از سرورهای ClamAV خاموش می‌شود تا دیتابیس سازمان را بازنویسی نکند.", "A ClamAV mirror can be made with cvdupdate on an internal web server. With a mirror, package or central management, ClamAV's own automatic vendor updates are turned off so they don't overwrite the organisation's database."),
            T("هر تغییر منبع و هر بسته پذیرفته یا ردشده در رویدادها ثبت می‌شود: admin.scanner_update_source، scanner.update_pack_applied، scanner.update_pack_rejected ([[audit]]).", "Every source change and every accepted or refused package is logged: admin.scanner_update_source, scanner.update_pack_applied, scanner.update_pack_rejected ([[audit]])."),
          ],
          example: T("شبکه آرشیو سازمان اینترنت ندارد. رضا هر روز روی رایانه دفتر `kiosk-mav-avpack build --engine clamav` را اجرا می‌کند و فایل را روی سرور مدیریت متمرکز می‌گذارد. هر سه کیوسک با منبع «از مدیریت متمرکز» ظرف چهار ساعت آن را می‌گیرند و ClamAV سالم می‌ماند.", "The company's archive network has no internet. Every day Reza runs `kiosk-mav-avpack build --engine clamav` on an office computer and puts the file on the central server. All three kiosks with the source “From central management” pick it up within four hours and ClamAV stays healthy."),
          trouble: [
            [T("«هیچ کلید عمومی مورد اعتمادی تنظیم نشده است»", "“No trusted public key is configured”"), T("کلید عمومی سازمان (خروجی kiosk-mav-policy keygen) را روی کیوسک در config.yaml زیر fleet.trusted_public_keys وارد کنید و سرویس را دوباره راه بیندازید.", "Put the organisation's public key (from kiosk-mav-policy keygen) into config.yaml on the kiosk under fleet.trusted_public_keys and restart the service.")],
            [T("«امضای بسته معتبر نیست»", "“The package signature is not valid”"), T("بسته با کلید دیگری امضا شده یا در راه تغییر کرده است. آن را با kiosk-mav-avpack verify بررسی و دوباره بسازید.", "The package was signed with another key or changed on the way. Check it with kiosk-mav-avpack verify and build it again.")],
            [T("«این بسته از بسته‌ای که قبلاً اعمال شده جدیدتر نیست»", "“This package is not newer than the one already applied”"), T("بسته تازه‌تری بسازید؛ بسته قدیمی برای جلوگیری از برگرداندن دیتابیس پذیرفته نمی‌شود.", "Build a newer package; an older one is refused so the database cannot be rolled back.")],
            [T("«ClamAV signature check failed …»", "“ClamAV signature check failed …”"), T("فایل‌های دیتابیس ClamAV ناقص یا دست‌کاری‌شده‌اند؛ دیتابیس را دوباره دریافت و بسته را بسازید.", "The ClamAV database files are incomplete or altered; download the database again and rebuild the package.")],
          ],
          keywords: T("به روزرسانی آپدیت آنتی ویروس دیتابیس آفلاین بسته آینه mirror ksc کنسول کسپرسکی مدیریت متمرکز kmavpack avpack freshclam cvd", "update antivirus database offline package mirror ksc kaspersky security center central management kmavpack avpack freshclam cvd signatures"),
        },
        {
          id: "quarantine", who: "admin", title: T("قرنطینه", "Quarantine"),
          summary: T("فایل‌های آلوده یا جعلی رمزنگاری‌شده و جدا نگه داشته می‌شوند و بعد از مدت تعیین‌شده خودشان پاک می‌شوند.", "Infected or disguised files are kept encrypted and isolated, and deleted automatically after the set time."),
          pages: ["admin:quarantine"], where: { view: "admin", page: "quarantine" },
          steps: [
            T("از منوی کناری **قرنطینه** را باز کنید.", "Open **Quarantine** in the side menu."),
            T("هر ردیف نام فایل، موتوری که آن را یافته و تاریخ **پاک شدن خودکار** را نشان می‌دهد.", "Each row shows the file name, the engine that found it and the **Deleted automatically** date."),
            T("برای پاک کردن زودتر، **پاک کردن** را بزنید و تأیید کنید. کلید رمزنگاری هم از بین می‌رود.", "To delete earlier, tap **Delete** and confirm. Its encryption key is destroyed too."),
          ],
          tips: [
            T("بیرون آوردن فایل از قرنطینه فقط با تأیید دوم روی خود دستگاه ممکن است.", "Taking a file out of quarantine needs a second confirmation on the appliance itself."),
            T("مدت نگه‌داری در «سیاست بررسی › پیشرفته › نگه‌داری قرنطینه» است.", "The retention time is in “Scan policy › Advanced › Keep quarantine for”."),
          ],
          example: T("فایل «invoice.jpg» حافظه علی در قرنطینه است، یافته KESL. واحد امنیت نمونه را لازم ندارد؛ رضا آن را پاک می‌کند.", "Ali's file “invoice.jpg” is in quarantine, found by KESL. The security team doesn't need a sample, so Reza deletes it."),
          keywords: T("قرنطینه فایل آلوده بدافزار پاک کردن رمزنگاری نگه داری", "quarantine infected malware delete encrypted retention"),
        },
        {
          id: "reports", who: "admin", title: T("گزارش انتقال‌ها و بررسی فایل‌ها", "Transfer and file-check reports"),
          summary: T("همه انتقال‌ها با رسید، و نتیجه هر فایل با رأی تک‌تک آنتی‌ویروس‌ها.", "Every transfer with its receipt, and every file with each engine's verdict."),
          pages: ["admin:transfers", "admin:scanlogs"], where: { view: "admin", page: "transfers", spot: "#tx-q" },
          steps: [
            T("**انتقال‌ها**: در **جستجوی پروژه، کاربر، مقصد…** بنویسید و با فیلتر وضعیت (کامل شده، با تهدید، ناموفق، لغو شده) محدود کنید. روی ردیف بزنید تا رسید باز شود.", "**Transfers**: type in **Search project, user, destination…** and narrow with the status filter (Completed, With a threat, Failed, Cancelled). Tap a row to open the receipt."),
            T("**بررسی فایل‌ها**: نام فایل، کاربر، پروژه یا SHA-256 را بنویسید و **جستجو** را بزنید. روی ردیف بزنید تا مسیر، نوع واقعی، دلیل و رأی هر موتور را ببینید.", "**File checks**: type a file name, user, project or SHA-256 and tap **Search**. Tap a row to see the path, real type, reason and each engine's verdict."),
          ],
          tips: [T("برای پیدا کردن یک فایل مشخص، SHA-256 دقیق‌ترین راه است.", "To find one exact file, the SHA-256 is the most precise way.")],
          example: T("آرشیو می‌پرسد فایل «clip_0412.mp4» از کجا آمده. رضا آن را در بررسی فایل‌ها جستجو می‌کند: کاربر s.ahmadi، پروژه «مصاحبه وزیر»، سه رأی سالم.", "The archive asks where “clip_0412.mp4” came from. Reza searches for it in File checks: user s.ahmadi, project “Minister interview”, three clean verdicts."),
          keywords: T("گزارش انتقال ها بررسی فایل ها رسید جستجو sha256 رای موتور", "reports transfers file checks receipt search sha256 verdict"),
        },
        {
          id: "audit", who: "admin", title: T("رویدادهای سیستم و زنجیره ممیزی", "System events and the audit chain"),
          summary: T("سابقه زنجیره‌ای و ضددست‌کاری همه کارهای مهم: ورودها، تغییر تنظیمات، انتقال‌ها و قرنطینه.", "A chained, tamper-evident record of every important action: sign-ins, setting changes, transfers, quarantine."),
          pages: ["admin:audit"], where: { view: "admin", page: "audit", spot: "#au-verify" },
          steps: [
            T("**رویدادهای سیستم** را باز کنید و با **کاربر، کار یا شناسه…** و فیلتر سطح جستجو کنید.", "Open **System events** and search with **User, action or ID…** and the level filter."),
            T("روی ردیف بزنید تا کاربر، نشانی، موضوع و جزئیات ثبت را ببینید.", "Tap a row to see the user, address, subject and the recorded details."),
            T("**بررسی زنجیره** را بزنید؛ اگر همه چیز سالم باشد می‌گوید «زنجیره سالم است».", "Tap **Verify chain**; when nothing was changed it says “The chain is intact”."),
          ],
          tips: [T("رویدادها را می‌توان هم‌زمان به SIEM فرستاد ([[siem]]).", "Events can also be forwarded to a SIEM ([[siem]]).")],
          example: T("بازرس امنیت می‌پرسد چه کسی دیروز سیاست بررسی را عوض کرد. رضا «policy» را جستجو می‌کند: ساعت ۱۶:۴۲، کاربر admin از 127.0.0.1.", "The security auditor asks who changed the scan policy yesterday. Reza searches “policy”: 16:42, user admin from 127.0.0.1."),
          trouble: [[T("«زنجیره در رکورد … شکسته است»", "“The chain breaks at record …”"), T("[[p-chain]] را ببینید.", "See [[p-chain]].")]],
          keywords: T("رویداد ممیزی لاگ زنجیره دستکاری بازرسی audit", "audit events log chain tamper evident"),
        },
      ],
    },

    /* ================================================================ admin: access */
    {
      id: "admin-access", icon: "key", color: "#059669", who: "admin",
      title: T("نقش‌ها، فرمت‌ها و کاربران", "Roles, formats and users"),
      intro: T("چه کسی وارد می‌شود و هر نقش چه چیزی را به کجا منتقل می‌کند.", "Who can sign in, and what each role transfers where."),
      sections: [
        {
          id: "roles", who: "admin", title: T("نقش‌ها و فرمت‌ها", "Roles and formats"),
          summary: T("هر کاربر یک نقش دارد. نقش تعیین می‌کند چه فرمت‌هایی، چه حجمی و به کدام مقصد. فرمت‌ها هیچ جای دیگری تعیین نمی‌شوند.", "Every user has one role. The role decides which formats, how much and to which destination. Formats are set nowhere else."),
          pages: ["admin:roles"], where: { view: "admin", page: "roles", spot: "#add-role" },
          steps: [
            T("**نقش‌ها و فرمت‌ها** را باز کنید و **نقش تازه** را بزنید (یا در منوی **مدیریت** یک نقش، **ویرایش نقش و فرمت‌ها**).", "Open **Roles & formats** and tap **New role** (or **Edit role and formats** in a role's **Manage** menu)."),
            T("**نام فنی** (فقط حروف انگلیسی، عدد، - و _؛ بعداً عوض نمی‌شود)، **نام نمایشی** و **توضیح** را بنویسید.", "Type the **Technical name** (Latin letters, digits, - and _; cannot be changed later), **Display name** and **Description**."),
            T("در **فرمت‌های مجاز** روی هر فرمت بزنید تا آبی (مجاز) شود. **همه** و **هیچ** کنار هر خانواده (عکس، خام دوربین، ویدیو…) همه را یک‌جا انتخاب یا برمی‌دارند.", "Under **Allowed formats** tap each format to turn it blue (allowed). **All** and **None** next to each family (Photos, Camera RAW, Video…) pick or drop them at once."),
            T("در جستجوی فرمت‌ها بنویسید، مثلاً mp4 یا raw یا «صدا»؛ فقط همان‌ها نشان داده می‌شوند و **انتخاب همه نتیجه‌ها** همه را تیک می‌زند. **انتخاب‌شده** فقط فرمت‌های مجاز فعلی را نشان می‌دهد.", "Type in the format search, for example mp4, raw or “audio”; only those are shown and **Tick all matches** ticks them all. **Ticked** shows only the formats allowed now."),
            T("در **فایل‌های فشرده (zip، 7z، rar، tar)** انتخاب کنید فایل‌های فشرده **مثل پوشه باز شوند (پیشنهادی)** یا **باز نشوند** ([[archives]]).", "Under **Archives (zip, 7z, rar, tar)** choose **Open them like folders (recommended)** or **Don't open them** ([[archives]])."),
            T("در **سقف‌ها** **بزرگ‌ترین فایل**، **حجم هر انتقال** و **تعداد فایل در هر انتقال** را بنویسید (صفر یعنی بدون سقف).", "Under **Limits** set **Largest file**, **Size per transfer** and **Files per transfer** (0 means no limit)."),
            T("در **مقصدهای مجاز** مقصدها را تیک بزنید؛ اگر هیچ‌کدام تیک نخورد، همه مقصدهای روشن مجازند.", "Tick destinations under **Allowed destinations**; if none is ticked, every enabled destination is allowed."),
            T("**ساختن نقش** یا **ذخیره تغییرات** را بزنید.", "Tap **Create role** or **Save changes**."),
          ],
          tips: [
            T("فقط فرمت‌هایی در فهرست هستند که کیوسک می‌تواند محتوای واقعی‌شان را بررسی کند. هر فایل دیگری پیش از اسکن کنار گذاشته می‌شود.", "Only formats whose real content the kiosk can verify are listed. Every other file is left out before the scan."),
            T("نقش بدون فرمت ذخیره نمی‌شود، چون چیزی منتقل نمی‌کند.", "A role without formats cannot be saved, because it transfers nothing."),
            T("**دسترسی مدیریت** به کاربران این نقش اجازه می‌دهد تنظیمات، کاربران و گزارش‌ها را ببینند و تغییر دهند.", "**Admin access** lets this role's users see and change settings, users and reports."),
            T("فقط نقشی که به هیچ کاربری داده نشده حذف می‌شود.", "Only a role that no user has can be deleted."),
            T("فایل فشرده در محیط ایزوله کیوسک باز می‌شود (بدون شبکه، فقط پوشه خودش قابل نوشتن)، با سقف ۲۰٬۰۰۰ فایل و ۸ گیگابایت، و هر فایل داخلش مثل بقیه بررسی و اسکن می‌شود. رویدادهای usb.archive_extracted، usb.archive_rejected و usb.archive_password_failed در [[audit]] می‌آیند و مانیفست برای هر فایل، فایل فشرده مبدأ و SHA-256 آن را دارد.", "Archives are opened in the kiosk's isolated area (no network, only their own folder writable), with a limit of 20,000 files and 8 GB, and every file inside is checked and scanned like any other. The usb.archive_extracted, usb.archive_rejected and usb.archive_password_failed events appear in [[audit]], and the manifest records each file's source archive and its SHA-256."),
          ],
          example: T("رضا برای تصویربردارها نقش «camera» با نام نمایشی «تصویربردار» می‌سازد: همه فرمت‌های ویدیو و دوربین سینمایی، به‌علاوه wav از صدا؛ بزرگ‌ترین فایل ۶۴۰۰۰ مگابایت، حجم هر انتقال ۵۰۰۰۰۰ مگابایت؛ فقط مقصد «آرشیو ویدیو».", "Reza makes a role “camera” shown as “Camera operator”: every Video and Cinema cameras format, plus wav from Audio; largest file 64000 MB, size per transfer 500000 MB; only the “Video archive” destination."),
          trouble: [
            [T("فرمتی که لازم دارم در فهرست نیست.", "The format I need is not in the list."), T("اگر فایل اختصاصی یک نرم‌افزار است، آن را در **فرمت‌های سفارشی** تعریف کنید ([[custom-formats]]). فرمت‌های رایج (رسانه، آفیس، PDF، متن، CSV و JSON) از قبل در فهرست هستند.", "If it is one application's own file, define it under **Custom formats** ([[custom-formats]]). Common formats (media, Office, PDF, text, CSV and JSON) are already listed.")],
            [T("کاربر می‌گوید فرمتش رد شد.", "A user says their format was refused."), T("نقش او را ببینید ([[users]]) و فرمت را به همان نقش اضافه کنید.", "Look up their role ([[users]]) and add the format to that role.")],
          ],
          keywords: T("نقش فرمت پسوند مجاز سقف حجم مقصد دسترسی مدیر mp4 raw mov jpg pdf docx آفیس سند", "role formats extensions allowed limits size destination admin access mp4 raw mov jpg pdf docx office document"),
        },
        {
          id: "active-content", who: "admin", title: T("ماکرو و محتوای فعال در اسناد", "Macros and active content in documents"),
          summary: T("سند Word، Excel یا PDF می‌تواند کد اجرایی داشته باشد. هر نقش تعیین می‌کند چنین سندی مسدود شود (پیش‌فرض) یا با ثبت در گزارش منتقل شود.", "A Word, Excel or PDF document can carry running code. Each role decides whether such a document is blocked (the default) or transferred and logged."),
          pages: ["admin:roles"], where: { view: "admin", page: "roles", spot: "#add-role" },
          steps: [
            T("در **نقش‌ها و فرمت‌ها** منوی **مدیریت** نقش را باز کنید و **ویرایش نقش و فرمت‌ها** را بزنید.", "In **Roles & formats** open the role's **Manage** menu and tap **Edit role and formats**."),
            T("پایین فهرست فرمت‌ها، در **ماکرو و محتوای فعال در اسناد** یکی را انتخاب کنید: **مسدود شود (پیشنهادی)** یا **مجاز باشد، ولی ثبت شود**.", "Below the formats, under **Macros and active content in documents**, pick **Block it (recommended)** or **Allow it, but log it**."),
            T("**ذخیره تغییرات** را بزنید.", "Tap **Save changes**."),
          ],
          tips: [
            T("کیوسک این‌ها را محتوای فعال می‌داند: ماکروی VBA و Excel 4.0، کنترل ActiveX، شیء یا فایل اجرایی جاسازی‌شده، الگوی راه دور، فیلد DDE، JavaScript و دستور Launch در PDF، فایل ضمیمه در PDF، فرمول خطرناک در CSV، و سندی که با رمز قفل شده و محتوایش دیده نمی‌شود.", "The kiosk treats these as active content: VBA and Excel 4.0 macros, ActiveX controls, embedded objects or executables, remote templates, DDE fields, JavaScript and Launch actions in PDF, files attached inside a PDF, dangerous formulas in CSV, and a password-locked document whose content cannot be seen."),
            T("سندی که محتوای واقعی‌اش با پسوندش نمی‌خواند (مثلاً فایل اجرایی با نام docx) همیشه «جعلی» است، هر تنظیمی که نقش داشته باشد.", "A document whose real content does not match its extension (an executable named docx, for example) is always “disguised”, whatever the role says."),
            T("وقتی مجاز باشد، نام یافته‌ها در **رویدادهای سیستم** و در مانیفست انتقال ثبت می‌شود.", "When allowed, the findings are written to **System events** and the transfer manifest."),
          ],
          example: T("نقش «حسابداری» فایل‌های xlsx و pdf دارد و مسدود می‌ماند. نقش «فناوری اطلاعات» برای ماکروهای داخلی سازمان «مجاز باشد، ولی ثبت شود» را دارد.", "The “accounting” role has xlsx and pdf and stays on block. The “IT” role uses “Allow it, but log it” for the company's own macros."),
          trouble: [
            [T("یک PDF عادی مسدود شد.", "An ordinary PDF was blocked."), T("دلیل در قدم بررسی نوشته شده است. فرم‌های PDF گاهی JavaScript دارند. اگر آن فایل لازم است، نسخه چاپی PDF (Print to PDF) معمولاً بدون اسکریپت است.", "The reason is on the review step. PDF forms sometimes carry JavaScript. If the file is needed, a printed copy (Print to PDF) usually has no script.")],
          ],
          keywords: T("ماکرو vba محتوای فعال اسکریپت javascript pdf word excel dde activex رمزدار", "macro vba active content script javascript pdf word excel dde activex password"),
        },
        {
          id: "custom-formats", who: "admin", title: T("فرمت‌های سفارشی", "Custom formats"),
          summary: T("برای فایل‌های اختصاصی یک مشتری (خروجی نرم‌افزار خاص) پسوند و امضای ابتدای فایل را تعریف کنید و بعد در نقش‌ها تیکش بزنید.", "For a customer's own file types (one application's export) define the extension and the file's leading signature, then tick it in the roles."),
          pages: ["admin:roles:custom"], where: { view: "admin", page: "roles", tab: "custom", spot: "#add-cfmt" },
          steps: [
            T("**نقش‌ها و فرمت‌ها** را باز کنید و زبانه **فرمت‌های سفارشی** را بزنید.", "Open **Roles & formats** and tap the **Custom formats** tab."),
            T("**فرمت سفارشی تازه** را بزنید و **پسوند** (بدون نقطه) و **نام نمایشی** را بنویسید.", "Tap **New custom format** and type the **Extension** (without the dot) and **Display name**."),
            T("در **نوع بررسی**، **امضای ابتدای فایل** را انتخاب کنید و بایت‌هایی را که همیشه در ابتدای این نوع فایل هستند به هگز بنویسید (چند امضا را با | جدا کنید). برای فایل‌های متنی **متن ساده** را انتخاب کنید.", "Under **Check** pick **Leading signature** and type, in hex, the bytes that are always at the start of this kind of file (separate several with |). For text files pick **Plain text**."),
            T("در صورت نیاز **بزرگ‌ترین فایل** را بنویسید و **ساختن فرمت** را بزنید.", "Optionally set **Largest file**, then tap **Create format**."),
            T("حالا در [[roles]] فرمت را در نقش‌هایی که لازم دارند تیک بزنید. فرمت سفارشی در خانواده **فرمت‌های سفارشی** دیده می‌شود.", "Now tick the format in the roles that need it ([[roles]]). It appears in the **Custom formats** family."),
          ],
          tips: [
            T("فرمت سفارشی فقط امضای ابتدای فایل و اسکن آنتی‌ویروس را دارد، نه بررسی کامل ساختار. فقط برای فایل‌هایی که واقعاً لازم است تعریفش کنید.", "A custom format gets only the leading-signature check and the antivirus scan, not a full structure check. Define it only when really needed."),
            T("فایل اجرایی، اسکریپت، نصب‌کننده، فایل دیسک و HTML هرگز قابل تعریف نیستند، و فایلی که محتوایش اجرایی است همیشه رد می‌شود.", "Executables, scripts, installers, disk images and HTML can never be defined, and a file whose content is executable is always refused."),
            T("امضای یک فرمت را از مستندات نرم‌افزار، یا با باز کردن یک فایل نمونه در یک ویرایشگر هگز پیدا کنید.", "Find a format's signature in the application's documentation, or by opening a sample file in a hex editor."),
          ],
          example: T("نرم‌افزار نقشه‌برداری یک مشتری فایل «.svy» می‌سازد که همیشه با «SURV» شروع می‌شود. ادمین فرمت svy را با امضای 53 55 52 56 تعریف می‌کند و در نقش «نقشه‌بردار» تیک می‌زند.", "A customer's survey software writes “.svy” files that always start with “SURV”. The admin defines svy with the signature 53 55 52 56 and ticks it in the “surveyor” role."),
          trouble: [
            [T("«از قبل در فهرست هست».", "“Already in the list”."), T("این فرمت از قبل اعتبارسنج کامل دارد؛ فقط در نقش تیکش بزنید.", "That format already has a full validator; just tick it in the role.")],
            [T("فایل درست هم «جعلی» نشان داده می‌شود.", "A genuine file shows as “disguised”."), T("امضا یا فاصله از ابتدا درست نیست. با یک فایل نمونه دوباره بررسی کنید و فرمت را حذف و دوباره تعریف کنید.", "The signature or offset is wrong. Check again with a sample file, then delete and define the format again.")],
          ],
          keywords: T("فرمت سفارشی امضا هگز magic پسوند جدید اختصاصی", "custom format signature hex magic new extension proprietary"),
        },
        {
          id: "users", who: "admin", title: T("کاربران", "Users"),
          summary: T("حساب محلی بسازید، نقش بدهید، رمز تازه بگذارید یا حساب را غیرفعال کنید.", "Create local accounts, give roles, set new passwords or deactivate accounts."),
          pages: ["admin:users", "admin:users:users"], where: { view: "admin", page: "users", tab: "users", spot: "#add-user" },
          steps: [
            T("**کاربران** را باز کنید و **کاربر تازه** را بزنید.", "Open **Users** and tap **New user**."),
            T("**نام کاربری**، **نام نمایشی**، **ایمیل** (اختیاری)، **نقش** و **رمز اولیه** را بنویسید. **در اولین ورود رمز را عوض کند** را روشن نگه دارید.", "Fill in **User name**, **Display name**, **Email** (optional), **Role** and **First password**. Keep **Must change it on first sign-in** on."),
            T("**ساختن حساب** را بزنید.", "Tap **Create account**."),
            T("در منوی **مدیریت** هر کاربر: **تغییر نقش**، **رمز تازه**، **حافظه امن سازمانی…** ([[secure-storage-admin]])، **غیرفعال کردن**، **بستن همه نشست‌ها** و (آخر، قرمز) **حذف**.", "In each user's **Manage** menu: **Change role**, **Set a new password**, **Secure org storage…** ([[secure-storage-admin]]), **Deactivate**, **Sign out everywhere** and (last, red) **Delete**."),
          ],
          tips: [
            T("رمز: دست‌کم ۱۲ حرف، با سه نوع از حروف کوچک، بزرگ، عدد و نماد، و متفاوت با نام کاربری.", "Password: at least 12 characters using three of lower case, upper case, digits and symbols, and not the user name."),
            T("کاربران LDAP و SSO با اولین ورودشان خودبه‌خود اینجا ظاهر می‌شوند.", "LDAP and SSO users appear here on their first sign-in."),
            T("با تغییر نقش یا رمز، نشست‌های باز آن کاربر بسته می‌شود. با حذف حساب، سوابق انتقال‌هایش می‌ماند.", "Changing the role or password signs the user out. Deleting an account keeps its transfer records."),
          ],
          example: T("خبرنگار تازه، نیما صادقی، می‌آید. رضا حساب «n.sadeghi» با نقش «خبرنگار» و رمز اولیه «Welcome-Kiosk-26» می‌سازد. نیما بار اول رمز خودش را انتخاب می‌کند.", "A new reporter, Nima Sadeghi, joins. Reza creates “n.sadeghi” with role “Reporter” and first password “Welcome-Kiosk-26”. Nima picks his own password on first sign-in."),
          trouble: [
            [T("ساختن حساب با خطای رمز رد می‌شود.", "Creating the account fails with a password error."), T("قانون رمز را بالا ببینید؛ پیام زیر فرم می‌گوید کدام بخش کم است.", "Check the password rule above; the message under the form says what is missing.")],
          ],
          keywords: T("کاربر حساب ساختن رمز تازه نقش غیرفعال حذف خروج", "user account create new password role deactivate delete sign out"),
        },
        {
          id: "secure-storage-admin", who: "admin", title: T("حافظه امن سازمانی کاربران", "Users' secure org storage"),
          summary: T("به هر کاربر یک مقصد امن و شخصی بدهید: یک حافظه سازمانی ثبت‌شده (فلش یا هارد) یا پوشه شخصی روی سرور سازمان.", "Give each user their own protected destination: a registered org drive (stick or disk) or a personal folder on a company server."),
          pages: ["admin:users:secure"], where: { view: "admin", page: "users", tab: "secure", spot: "#reg-drive" },
          steps: [
            T("در **کاربران** زبانه **حافظه امن سازمانی** را بزنید.", "In **Users**, tap the **Secure org storage** tab."),
            T("برای حافظه سازمانی: حافظه را به کیوسک وصل کنید، **ثبت حافظه سازمانی** را بزنید، آن را از فهرست انتخاب کنید، یک **نام حافظه** بنویسید (همان را روی برچسبش هم بنویسید) و **ثبت حافظه** را بزنید.", "For an org drive: plug it into the kiosk, tap **Register an org drive**, pick it from the list, type a **Drive name** (write the same on its sticker) and tap **Register drive**."),
            T("در **مقصد امن هر کاربر**، کنار کاربر **تعیین** (یا **تغییر**) را بزنید.", "Under **Each user's secure destination**, tap **Assign** (or **Change**) next to the user."),
            T("یکی را انتخاب کنید: **حافظه سازمانی ثبت‌شده** (و از فهرست، کدام حافظه) یا **پوشه شخصی روی سرور** (سرور و **پوشه شخصی**؛ پیش‌فرض {username}). زیر فرم دقیقاً نوشته می‌شود فایل‌ها کجا می‌روند.", "Pick one: **Registered org drive** (and which drive) or **Personal folder on a server** (the server and the **Personal folder**; {username} by default). Under the form you see exactly where files will go."),
            T("**ذخیره** را بزنید. با **آزمایش** همان‌جا بررسی می‌شود که کیوسک می‌تواند در آن بنویسد.", "Tap **Save**. **Test** checks right there that the kiosk can write to it."),
          ],
          tips: [
            T("ثبت حافظه دو فایل کوچک نشانه (.kiosk-mav-orgdrive.json و .sig) با امضای کلید همین کیوسک روی آن می‌نویسد و فایل‌های دیگر دست نمی‌خورند. حافظه با شماره سریال و همین نشانه شناخته می‌شود، پس کپی کردن نشانه روی حافظه دیگر کار نمی‌کند.", "Registering writes two small marker files (.kiosk-mav-orgdrive.json and .sig), signed with this kiosk's key, and leaves other files alone. The drive is known by its serial number and that marker, so copying the marker to another drive does not work."),
            T("حافظه سازمانی باید exFAT، FAT32، NTFS یا ext4 باشد و شماره سریال داشته باشد. هر حافظه فقط به یک کاربر داده می‌شود.", "An org drive must be exFAT, FAT32, NTFS or ext4 and have a serial number. Each drive goes to one user only."),
            T("پوشه شخصی روی یکی از **مقصدها** ساخته می‌شود (SMB، SFTP، NFS یا پوشه محلی) و همه فایل‌های کاربر زیر <سرور>/<پوشه شخصی>/ و الگوی پوشه همان مقصد قرار می‌گیرند. حداکثر چهار سطح و فقط {username} مجاز است.", "A personal folder lives on one of the **Destinations** (SMB, SFTP, NFS or a local folder) and all the user's files go under <server>/<personal folder>/ and that destination's folder pattern. At most four levels, and only {username} is allowed."),
            T("حافظه امن به هر کاربر جدا داده می‌شود، پس محدودیت مقصد نقش روی آن اثری ندارد؛ بقیه قوانین نقش (فرمت‌ها و سقف‌ها) مثل همیشه اعمال می‌شوند.", "Secure storage is given per user, so the role's destination limit does not apply to it; the rest of the role's rules (formats and limits) apply as always."),
            T("کاربر LDAP یا SSO را که هنوز وارد نشده هم می‌توانید با **تعیین با نام کاربری…** تعیین کنید.", "You can also assign an LDAP or SSO user who has not signed in yet with **Assign by user name…**."),
            T("اگر حافظه‌ای گم یا دزدیده شد، از منوی **مدیریت** آن **کنار گذاشتن حافظه** را بزنید؛ از کاربرش گرفته می‌شود و دیگر هیچ فایلی رویش نوشته نمی‌شود. برای استفاده دوباره همان حافظه را دوباره ثبت کنید.", "If a drive is lost or stolen, tap **Retire drive** in its **Manage** menu; it is taken from its user and nothing is written to it again. To use it again, register it again."),
            T("همه کارها در رویدادها ثبت می‌شود: admin.org_drive_registered، admin.org_drive_retired، admin.secure_storage_assigned و admin.secure_storage_removed ([[audit]]).", "Everything is logged: admin.org_drive_registered, admin.org_drive_retired, admin.secure_storage_assigned and admin.secure_storage_removed ([[audit]])."),
          ],
          example: T("رضا برای واحد مالی سه فلش سازمانی می‌خرد، هر سه را با exFAT فرمت می‌کند و با نام‌های «مالی ۱» تا «مالی ۳» ثبت می‌کند و به سه کارمند می‌دهد. برای مدیرعامل هم پوشه شخصی «people/{username}» روی سرور «آرشیو مرکزی» تعیین می‌کند.", "Reza buys three company sticks for Finance, formats them as exFAT, registers them as “Finance 01” to “Finance 03” and gives one to each of three staff. For the CEO he sets the personal folder “people/{username}” on the “Central archive” server."),
          trouble: [
            [T("«حافظه تازه‌ای وصل نیست»", "“No new drive is connected”"), T("حافظه وصل نیست، قفل است یا قبلاً ثبت شده است. اگر رمزگذاری شده، ابتدا در قدم ۱ قفلش را باز کنید.", "The drive is not plugged in, is locked or is already registered. If it is encrypted, unlock it first in step 1.")],
            [T("«فرمت … برای حافظه سازمانی پشتیبانی نمی‌شود»", "“The format … is not supported for an org drive”"), T("حافظه را با exFAT، FAT32، NTFS یا ext4 فرمت کنید و دوباره ثبت کنید. APFS و HFS+ مک فقط خواندنی‌اند.", "Format the drive as exFAT, FAT32, NTFS or ext4 and register it again. Mac APFS and HFS+ are read-only.")],
            [T("«این حافظه شماره سریال ندارد…»", "“This drive has no serial number…”"), T("برخی فلش‌های ارزان سریال ندارند و نمی‌توانند حافظه سازمانی باشند. حافظه دیگری انتخاب کنید.", "Some cheap sticks have no serial number and cannot be an org drive. Choose another drive.")],
            [T("«حافظه «…» قبلاً به کاربر «…» داده شده است»", "“The drive “…” already belongs to “…”"), T("ابتدا آن را از کاربر قبلی بگیرید (گزینه **ندارد**) یا حافظه دیگری ثبت کنید.", "First take it from the other user (choose **None**) or register another drive.")],
            [T("**آزمایش** «نشانه ثبت … معتبر نیست» می‌گوید.", "**Test** says “The registration marker … is not valid”."), T("فایل‌های نشانه روی حافظه پاک یا عوض شده‌اند. حافظه را کنار بگذارید و دوباره ثبت کنید.", "The marker files on the drive were deleted or changed. Retire the drive and register it again.")],
          ],
          keywords: T("حافظه امن سازمانی فلش هارد سازمانی ثبت سریال نشانه پوشه شخصی کاربر تعیین کنار گذاشتن گم دزدیده", "secure org storage company drive register serial marker personal folder assign user retire lost stolen"),
        },
        {
          id: "sessions", who: "admin", title: T("نشست‌های باز", "Signed-in sessions"),
          summary: T("چه کسی الان وارد است، از کجا، و تا کی؛ هر نشست را می‌توانید ببندید.", "Who is signed in now, from where and until when; you can close any session."),
          pages: ["admin:users:sessions"], where: { view: "admin", page: "users", tab: "sessions" },
          steps: [
            T("در **کاربران** زبانه **نشست‌های باز** را بزنید.", "In **Users**, tap the **Signed-in sessions** tab."),
            T("ستون‌ها: کاربر، روش، نشانی، آخرین فعالیت و پایان.", "Columns: user, method, address, last activity and end."),
            T("برای بیرون کردن کسی **بستن** را بزنید.", "To sign someone out, tap **Close**."),
          ],
          example: T("نیما گوشی‌اش را با نشست باز در اتاق خبر جا گذاشته است. رضا نشست او را از نشانی 10.0.4.17 می‌بندد.", "Nima left a signed-in session on a newsroom PC. Reza closes his session from 10.0.4.17."),
          keywords: T("نشست باز سشن بستن آنلاین خروج", "sessions signed in online close sign out"),
        },
        {
          id: "auth-general", who: "admin", title: T("روش‌های ورود: عمومی", "Sign-in methods: general"),
          summary: T("ورود با حساب محلی، ورود اضطراری ادمین محلی، طول نشست و خروج خودکار پس از بی‌کاری.", "Local accounts, emergency local admin sign-in, session length and sign-out after idle."),
          pages: ["admin:auth", "admin:auth:general"], where: { view: "admin", page: "auth", tab: "general", spot: "#au-idle" },
          steps: [
            T("**روش‌های ورود** را باز کنید؛ زبانه **عمومی**.", "Open **Sign-in methods**, tab **General**."),
            T("**ورود با حساب محلی**: حساب‌هایی که در «کاربران» ساخته می‌شوند.", "**Local accounts**: the accounts made under “Users”."),
            T("**ورود اضطراری ادمین محلی روی صفحه کیوسک** (پیشنهاد: روشن): اگر حساب محلی خاموش باشد و شبکه یا سرور AD در دسترس نباشد، ادمین محلی باز هم روی صفحه خود کیوسک وارد می‌شود؛ هرگز از شبکه ([[system-console]]).", "**Emergency local admin sign-in at the kiosk screen** (suggested: on): if local accounts are off and the network or AD server is unreachable, a local admin can still sign in at the kiosk's own screen; never from the network ([[system-console]])."),
            T("**بیشترین طول نشست** و **خروج خودکار پس از بی‌کاری** را به دقیقه بنویسید.", "Set **Longest session** and **Sign out after idle** in minutes."),
            T("**ذخیره** را بزنید.", "Tap **Save**."),
          ],
          tips: [T("روی کیوسک مشترک بی‌کاری را کوتاه نگه دارید (مثلاً ۵ تا ۱۰ دقیقه)؛ وسط انتقال هرگز کسی خارج نمی‌شود.", "Keep idle short on a shared kiosk (for example 5 to 10 minutes); nobody is signed out during a transfer.")],
          example: T("رضا خروج خودکار را از ۱۵ به ۵ دقیقه کم می‌کند چون کیوسک در راهروی شلوغ است.", "Reza lowers sign-out after idle from 15 to 5 minutes because the kiosk stands in a busy corridor."),
          keywords: T("روش ورود حساب محلی طول نشست بیکاری تایم اوت ورود اضطراری ادمین محلی شبکه قطع", "sign-in methods local accounts session length idle timeout break glass emergency local admin network down"),
        },
        {
          id: "ldap", who: "admin", title: T("ورود با Active Directory (LDAP)", "Sign-in with Active Directory (LDAP)"),
          summary: T("کاربران با نام کاربری شبکه سازمان وارد شوند و نقششان از گروهشان بیاید.", "Users sign in with their company network account and get their role from their group."),
          pages: ["admin:auth:ldap"], where: { view: "admin", page: "auth", tab: "ldap", spot: "#ld-on" },
          steps: [
            T("در **روش‌های ورود** زبانه **LDAP / Active Directory** را بزنید و **ورود با LDAP روشن باشد** را روشن کنید.", "In **Sign-in methods**, tab **LDAP / Active Directory**, turn on **LDAP sign-in on**."),
            T("**نشانی سرور** (مثلاً ldaps://dc1.example.local:636)، Base DN، Bind DN و **رمز Bind** را بنویسید.", "Fill in **Server URL** (for example ldaps://dc1.example.local:636), Base DN, Bind DN and **Bind password**."),
            T("**نقش پیش‌فرض** و **گروه مدیران (DN)** را تعیین کنید. در **گروه به نقش** هر خط «DN گروه = نام فنی نقش».", "Pick the **Default role** and **Admin group (DN)**. In **Group to role** each line is “group DN = role name”."),
            T("**آزمایش اتصال** را بزنید، بعد **ذخیره**.", "Tap **Test connection**, then **Save**."),
          ],
          tips: [
            T("**بررسی گواهی سرور** را روشن نگه دارید و از ldaps استفاده کنید.", "Keep **Verify the server certificate** on and use ldaps."),
            T("خانه رمز خالی یعنی رمز ذخیره‌شده تغییر نکند.", "An empty password field keeps the saved password."),
          ],
          example: T("گروه «CN=Reporters,OU=News,DC=example,DC=local = reporter» همه خبرنگارها را با نقش خبرنگار وارد می‌کند و گروه IT-Admins مدیر می‌شود.", "“CN=Reporters,OU=News,DC=example,DC=local = reporter” signs every reporter in with the reporter role, and the IT-Admins group become admins."),
          trouble: [[T("آزمایش اتصال ناموفق است.", "Test connection fails."), T("درگاه ۶۳۶، گواهی و Bind DN را بررسی کنید؛ **مهلت اتصال** را کمی بیشتر کنید.", "Check port 636, the certificate and the Bind DN; raise **Timeout** a little.")]],
          keywords: T("ldap اکتیو دایرکتوری ad دامنه گروه نقش bind", "ldap active directory ad domain group role bind"),
        },
        {
          id: "oidc", who: "admin", title: T("ورود سازمانی (SSO / OIDC)", "Company sign-in (SSO / OIDC)"),
          summary: T("یک دکمه ورود سازمانی روی صفحه ورود، با Keycloak، Azure AD یا هر سرور OIDC.", "A company sign-in button on the sign-in screen, with Keycloak, Azure AD or any OIDC server."),
          pages: ["admin:auth:oidc"], where: { view: "admin", page: "auth", tab: "oidc", spot: "#oi-on" },
          steps: [
            T("زبانه **SSO (OIDC)** را بزنید و **ورود با SSO روشن باشد** را روشن کنید.", "Tap the **SSO (OIDC)** tab and turn on **SSO sign-in on**."),
            T("**نام روی دکمه ورود**، Issuer URL، Client ID و Client secret را بنویسید. Redirect URI خالی یعنی خودکار.", "Fill in **Name on the sign-in button**, Issuer URL, Client ID and Client secret. An empty Redirect URI means automatic."),
            T("**نقش پیش‌فرض**، **گروه‌های مدیر** و **گروه به نقش** را تعیین کنید.", "Set **Default role**, **Admin groups** and **Group to role**."),
            T("**آزمایش تنظیمات** و بعد **ذخیره** را بزنید.", "Tap **Test settings**, then **Save**."),
          ],
          example: T("نام دکمه «ورود با حساب خبرگزاری» است و Issuer آن https://sso.example.org/realms/news. خبرنگارها بدون رمز جدا وارد می‌شوند.", "The button says “Sign in with the newsroom account” and the issuer is https://sso.example.org/realms/news. Reporters sign in without a separate password."),
          keywords: T("sso oidc ورود سازمانی keycloak azure گوگل", "sso oidc single sign-on keycloak azure openid"),
        },
      ],
    },

    /* ================================================================ admin: system */
    {
      id: "admin-system", icon: "sliders", color: "#6b7280", who: "admin",
      title: T("مقصدها، سیاست و تنظیمات", "Destinations, policy and settings"),
      intro: T("فایل‌ها به کجا بروند، با فایل خطرناک چه شود و تنظیمات کیوسک.", "Where files go, what happens with dangerous files, and the kiosk's settings."),
      sections: [
        {
          id: "destinations", who: "admin", title: T("مقصدها", "Destinations"),
          summary: T("جایی که فایل‌های سالم کپی می‌شوند: پوشه محلی، SMB، SFTP یا NFS.", "Where clean files are copied: a local folder, SMB, SFTP or NFS."),
          pages: ["admin:destinations"], where: { view: "admin", page: "destinations", spot: "#add-dest" },
          steps: [
            T("**مقصدها** را باز کنید و **مقصد تازه** را بزنید.", "Open **Destinations** and tap **New destination**."),
            T("**نوع مقصد** را انتخاب کنید و **نام** را بنویسید.", "Pick the **Kind** and type a **Name**."),
            T("**الگوی پوشه** تعیین می‌کند فایل‌ها در چه پوشه‌ای بروند؛ می‌توانید {date}، {username}، {project} و {transfer_id} را به کار ببرید.", "**Folder pattern** decides the folder files go into; you can use {date}, {username}, {project} and {transfer_id}."),
            T("بخش **اتصال** را پر کنید، **افزودن** را بزنید و بعد از منوی **مدیریت**، **آزمایش اتصال** را بزنید.", "Fill in the **Connection** part, tap **Add**, then **Test connection** in its **Manage** menu."),
            T("**پیش‌فرض شود** این مقصد را برای همه نقش‌ها اول انتخاب می‌کند.", "**Make default** puts this destination first for every role."),
          ],
          tips: [
            T("حساب سرویس مقصد فقط باید اجازه نوشتن داشته باشد، نه خواندن یا پاک کردن.", "The destination's service account should only be able to write, not read or delete."),
            T("با حذف مقصد، فایل‌هایی که قبلاً کپی شده‌اند سر جایشان می‌مانند.", "Deleting a destination leaves the files already copied where they are."),
            T("حافظه امن سازمانی اینجا فهرست نمی‌شود؛ آن را در **کاربران › حافظه امن سازمانی** برای هر کاربر تعیین کنید. پوشه شخصی کاربران روی یکی از همین مقصدها ساخته می‌شود ([[secure-storage-admin]]).", "Secure org storage is not listed here; set it per user under **Users › Secure org storage**. Users' personal folders live on one of these destinations ([[secure-storage-admin]])."),
          ],
          example: T("رضا مقصد SMB «آرشیو خبر» را روی \\\\nas01\\news با الگوی {date}/{project}_{transfer_id} می‌سازد؛ آزمایش اتصال «اتصال سالم» می‌دهد.", "Reza adds an SMB destination “News archive” on \\\\nas01\\news with the pattern {date}/{project}_{transfer_id}; Test connection says “Connected”."),
          trouble: [[T("«اتصال ناموفق»", "“Connection failed”"), T("[[p-dest]] را ببینید.", "See [[p-dest]].")]],
          keywords: T("مقصد آرشیو smb sftp nfs nas پوشه الگو پیش فرض اتصال", "destination archive smb sftp nfs nas folder pattern default connection"),
        },
        {
          id: "policy", who: "admin", title: T("سیاست بررسی", "Scan policy"),
          summary: T("کیوسک با فایل آلوده، جعلی یا غیرمجاز چه کند، چند موتور لازم است و کدام محافظت‌ها روشن باشد.", "What the kiosk does with infected, disguised or disallowed files, how many engines are needed and which protections are on."),
          pages: ["admin:policy"], where: { view: "admin", page: "policy", spot: "#pol-min" },
          steps: [
            T("**سیاست بررسی** را باز کنید.", "Open **Scan policy**."),
            T("**وقتی بدافزار پیدا شد** و **وقتی فایل جعلی پیدا شد**: **کل انتقال متوقف شود** (پیشنهادی) یا **فقط همان فایل قرنطینه شود**.", "**When malware is found** and **When a disguised file is found**: **Stop the whole transfer** (recommended) or **Quarantine only that file**."),
            T("**فایل‌هایی که نقش کاربر اجازه نمی‌دهد**: **پیش از اسکن کنار گذاشته شوند** (پیشنهادی)، **بی‌صدا رد و ثبت شوند** یا **کل انتقال متوقف شود**.", "**Files the user's role does not allow**: **Leave them out before the scan** (recommended), **Skip and log them** or **Stop the whole transfer**."),
            T("در **موتورها**، **کمترین تعداد موتور سالم** و **کمترین رأی «سالم» برای هر فایل** را تعیین کنید.", "Under **Engines**, set **Fewest healthy engines** and **Fewest “clean” verdicts per file**."),
            T("در **محافظت‌ها** و **پیشرفته** بقیه را تنظیم کنید. وقتی چیزی تغییر کند، نوار **تغییرات ذخیره نشده** پایین صفحه می‌آید؛ **ذخیره تغییرات** را بزنید یا **برگرداندن**.", "Adjust the rest under **Protections** and **Advanced**. When anything changes, the **Unsaved changes** bar appears at the bottom; tap **Save changes** or **Undo**."),
          ],
          tips: [
            T("فرمت‌های مجاز اینجا نیستند؛ برای هر نقش در «نقش‌ها و فرمت‌ها» تعیین می‌شوند ([[roles]]).", "Allowed formats are not here; they are set per role in “Roles & formats” ([[roles]])."),
            T("محافظت‌های اصلی فقط روی خود دستگاه (config.yaml) خاموش می‌شوند.", "The main protections can only be turned off on the appliance itself (config.yaml)."),
            T("**بازسازی عکس‌ها (CDR)** عکس‌ها را دوباره می‌سازد و متادیتا را پاک می‌کند؛ پس فایل دیگر بیت به بیت همان نیست.", "**Rebuild photos (CDR)** re-encodes photos and removes metadata, so the file is no longer bit-identical."),
          ],
          example: T("کیوسک دو موتور الزامی دارد. رضا **کمترین رأی «سالم»** را ۲ می‌گذارد تا هر فایل از هر دو موتور رأی سالم بگیرد.", "The kiosk has two required engines. Reza sets **Fewest “clean” verdicts** to 2, so every file needs a clean verdict from both."),
          keywords: T("سیاست بررسی بدافزار جعلی غیرمجاز قرنطینه رای موتور cdr ffprobe sha256 محافظت نگه داری", "scan policy malware disguised not allowed quarantine verdicts engines cdr ffprobe sha256 protections retention"),
        },
        {
          id: "settings-general", who: "admin", title: T("تنظیمات عمومی", "General settings"),
          summary: T("نام کیوسک، زبان پیش‌فرض و شروع در حالت لمسی.", "Kiosk name, default language and starting in touch mode."),
          pages: ["admin:settings", "admin:settings:general"], where: { view: "admin", page: "settings", tab: "general", spot: "#ui-kiosk" },
          steps: [
            T("**تنظیمات** را باز کنید؛ زبانه **عمومی**.", "Open **Settings**, tab **General**."),
            T("**نام کیوسک** در صفحه ورود و نوار بالا دیده می‌شود، مگر در **ظاهر سازمان** نام نمایشی گذاشته باشید ([[branding]]).", "**Kiosk name** is shown on the sign-in screen and the top bar, unless you set a display name in **Branding** ([[branding]])."),
            T("**زبان پیش‌فرض**: فارسی یا English.", "**Default language**: فارسی or English."),
            T("**شروع در حالت لمسی** برای نمایشگر لمسی: دکمه‌های بزرگ و صفحه‌کلید روی صفحه از صفحه ورود ([[touch]]).", "**Start in touch mode** for a touch screen: big buttons and the on-screen keyboard from the sign-in screen on ([[touch]])."),
            T("**ذخیره** را بزنید.", "Tap **Save**."),
          ],
          example: T("رضا نام کیوسک را «کیوسک طبقه دوم» می‌گذارد و شروع در حالت لمسی را روشن می‌کند، چون این کیوسک فقط صفحه لمسی دارد.", "Reza names the kiosk “Second floor kiosk” and turns on Start in touch mode, because this kiosk has only a touch screen."),
          keywords: T("تنظیمات نام کیوسک زبان پیش فرض حالت لمسی", "settings kiosk name default language touch mode"),
        },
        {
          id: "branding", who: "admin", title: T("ظاهر سازمان: نام، لوگو و رنگ", "Branding: name, logo and colour"),
          summary: T("نام، لوگو، رنگ و پس‌زمینه صفحه ورود سازمان خودتان را روی صفحه‌هایی بگذارید که کاربران می‌بینند.", "Put your own organisation's name, logo, colour and sign-in background on the screens users see."),
          pages: ["admin:settings:branding"], where: { view: "admin", page: "settings", tab: "branding", spot: "#br-name" },
          steps: [
            T("**تنظیمات** را باز کنید؛ زبانه **ظاهر سازمان**.", "Open **Settings**, tab **Branding**."),
            T("**نام نمایشی** (حداکثر ۴۰ حرف) و در صورت نیاز **زیرعنوان** (حداکثر ۸۰ حرف) را بنویسید. این نام در صفحه ورود، صفحه‌های انتقال و عنوان مرورگر به جای نام محصول می‌نشیند.", "Type a **Display name** (at most 40 characters) and, if you like, a **Tagline** (at most 80). The name replaces the product name on sign-in, the transfer screens and the browser title."),
            T("**رنگ سازمان** را از رنگ‌های آماده بزنید یا کد آن را بنویسید (مثل #0f766e). زیر آن کنتراست متن روی دکمه و هر هشدار دیده می‌شود.", "Pick an **Organisation colour** from the ready swatches or type its code (such as #0f766e). Below it you see the contrast of text on buttons and any warning."),
            T("**لوگو** را انتخاب کنید و **بارگذاری** را بزنید. بهترین: SVG، یا PNG با زمینه شفاف، دست‌کم ۵۱۲ پیکسل در ضلع بزرگ‌تر و حداکثر ۱ مگابایت. اگر لوگو روی زمینه تیره خوانا نیست، **لوگو برای ظاهر تیره** را هم بدهید.", "Choose the **Logo** and tap **Upload**. Best: SVG, or PNG with a transparent background, at least 512 pixels on the longer side and at most 1 MB. If the logo is hard to read on a dark background, also give a **Logo for dark mode**."),
            T("در صورت تمایل **پس‌زمینه صفحه ورود**: JPEG، PNG یا WebP، دست‌کم ۱۲۸۰ پیکسل عرض (۱۹۲۰×۱۰۸۰ پیشنهادی)، حداکثر ۴ مگابایت. تصویری آرام و کم‌جزئیات بهتر است.", "Optionally a **Sign-in background**: JPEG, PNG or WebP, at least 1280 pixels wide (1920×1080 suggested), at most 4 MB. A calm image with little detail works best."),
            T("**پیش‌نمایش زنده** را نگاه کنید و **ذخیره** را بزنید. **بازگشت به پیش‌فرض** همه را به حالت اول برمی‌گرداند.", "Check the **Live preview** and tap **Save**. **Back to default** returns everything to how it was."),
          ],
          tips: [
            T("پنل مدیریت، گزارش‌ها، رویدادها و مانیفست‌ها همیشه نام واقعی Kiosk-MAV را نگه می‌دارند. در صفحه‌های عمومی نسخه محصول هم نشان داده نمی‌شود.", "The admin panel, reports, events and manifests always keep the real name Kiosk-MAV. The public screens also do not show the product version."),
            T("رنگ قرمز یا نزدیک به قرمز پذیرفته نمی‌شود، چون در کیوسک قرمز یعنی خطر و بدافزار. برای سبز و نارنجی هم هشدار می‌آید، چون معنی «سالم» و «هشدار» دارند.", "Red or near-red is refused, because on the kiosk red means danger and malware. Green and amber get a warning too, since they mean “clean” and “warning”."),
            T("کیوسک هر تصویر را دوباره می‌سازد: از SVG فقط بخش‌های امن نگه داشته می‌شود (بدون اسکریپت یا پیوند بیرونی) و عکس‌ها از نو ذخیره می‌شوند تا متادیتا پاک شود.", "The kiosk rebuilds every image: only safe parts of an SVG are kept (no scripts or outside links) and photos are saved again so their metadata is removed."),
          ],
          example: T("رضا نام «درگاه امن اکمه» و زیرعنوان «ورود فایل به شبکه اداری» را می‌نویسد، رنگ سبزآبی سازمان را می‌زند، لوگوی SVG را بارگذاری می‌کند و ذخیره می‌کند. کارکنان در صفحه ورود نام و لوگوی سازمان را می‌بینند؛ رضا در پنل مدیریت همچنان Kiosk-MAV را می‌بیند.", "Reza types the name “ACME Secure Gateway” and the tagline “File import to the office network”, picks the company's teal, uploads the SVG logo and saves. Staff see the company's name and logo on sign-in; in the admin panel Reza still sees Kiosk-MAV."),
          keywords: T("ظاهر سازمان برند لوگو رنگ نام نمایشی زیرعنوان پس زمینه تم white label", "branding brand logo colour color display name tagline background theme white label"),
        },
        {
          id: "siem", who: "admin", title: T("ارسال رویدادها به SIEM", "Forwarding events to a SIEM"),
          summary: T("هر رویداد ممیزی به‌صورت Syslog (RFC 5424) به سرور SIEM سازمان فرستاده شود.", "Every audit event is sent as Syslog (RFC 5424) to the company SIEM."),
          pages: ["admin:settings:siem"], where: { view: "admin", page: "settings", tab: "siem", spot: "#si-on" },
          steps: [
            T("در **تنظیمات** زبانه **ارسال رویدادها (SIEM)** را بزنید و **ارسال رویدادها به SIEM** را روشن کنید.", "In **Settings**, tab **Event forwarding (SIEM)**, turn on **Send events to the SIEM**."),
            T("**پروتکل** (TLS پیشنهادی است)، **سرور**، **پورت** و Facility را بنویسید.", "Fill in **Protocol** (TLS is recommended), **Server**, **Port** and Facility."),
            T("برای TLS **فایل CA برای TLS** را بدهید و **بررسی گواهی سرور** را روشن نگه دارید، بعد **ذخیره**.", "For TLS give the **CA file for TLS** and keep **Verify the server certificate** on, then **Save**."),
          ],
          tips: [T("UDP و TCP رویدادها را رمزنگاری‌نشده می‌فرستند.", "UDP and TCP send events unencrypted.")],
          example: T("رضا رویدادها را با TLS به siem.example.local روی پورت 6514 می‌فرستد.", "Reza forwards events over TLS to siem.example.local on port 6514."),
          keywords: T("siem syslog ارسال رویداد tls پورت لاگ", "siem syslog forward events tls port log"),
        },
        {
          id: "fleet", who: "admin", title: T("مدیریت متمرکز", "Central management"),
          summary: T("کیوسک سیاست امضاشده را از سرور مرکزی بگیرد.", "The kiosk takes signed policy from a central server."),
          pages: ["admin:settings:fleet"], where: { view: "admin", page: "settings", tab: "fleet" },
          steps: [
            T("در **تنظیمات** زبانه **مدیریت متمرکز** را بزنید.", "In **Settings**, open the **Central management** tab."),
            T("**شناسه کیوسک**، **نشانی سیاست**، **کلیدهای مورد اعتماد**، **سیاست فعلی** و **آخرین دریافت** را ببینید.", "See the **Kiosk ID**, **Policy URL**, **Trusted keys**, **Applied policy** and **Last poll**."),
            T("**الان دریافت کن** سیاست را فوراً از مرکز می‌گیرد.", "**Poll now** fetches the policy from the centre right away."),
            T("**بسته‌های به‌روزرسانی آنتی‌ویروس** نشانی‌ای است که کیوسک بسته امضاشده آنتی‌ویروس را از آن می‌گیرد ({engine} یعنی clamav یا kesl) ([[update-sources]]).", "**Antivirus update packages** is the address the kiosk fetches signed antivirus packages from ({engine} means clamav or kesl) ([[update-sources]])."),
          ],
          tips: [T("روشن کردن آن و کلیدهای مورد اعتماد فقط در config.yaml روی دستگاه تعیین می‌شوند. همان کلید، بسته‌های به‌روزرسانی آنتی‌ویروس را هم امضا می‌کند؛ نشانی دیگری برای بسته‌ها را می‌توان در fleet.avpack_url گذاشت.", "Turning it on and the trusted keys are set only in config.yaml on the appliance. The same key also signs antivirus update packages; a different package address can be set in fleet.avpack_url.")],
          example: T("سه کیوسک در سه ساختمان یک سیاست دارند. بعد از تغییر در مرکز، رضا **الان دریافت کن** را می‌زند تا منتظر دوره بعد نماند.", "Three kiosks in three buildings share one policy. After a change at the centre, Reza taps **Poll now** instead of waiting."),
          keywords: T("مدیریت متمرکز fleet مرکز سیاست امضا شده کلید", "central management fleet signed policy trusted keys"),
        },
        {
          id: "search", who: "admin", title: T("جستجوی سراسری در پنل مدیریت", "Global search in the admin panel"),
          summary: T("هر صفحه، تنظیم، کاربر، نقش، فرمت، مقصد، آنتی‌ویروس، انتقال یا بخش راهنما را از یک جا پیدا کنید.", "Find any page, setting, user, role, format, destination, engine, transfer or guide section from one place."),
          pages: [],
          steps: [
            T("دکمه ذره‌بین بالای صفحه را بزنید، یا کلید **/** (یا Ctrl+K) را فشار دهید.", "Tap the magnifier at the top, or press **/** (or Ctrl+K)."),
            T("بنویسید، مثلاً «بی‌کاری»، «mov»، «سارا» یا «ClamAV». نتیجه‌ها گروه‌بندی می‌شوند: صفحه‌ها و تنظیمات، کاربران، نقش‌ها، فرمت‌ها، مقصدها، آنتی‌ویروس‌ها، انتقال‌ها و راهنما.", "Type, for example “idle”, “mov”, “sara” or “ClamAV”. Results are grouped: pages and settings, users, roles, formats, destinations, engines, transfers and guide."),
            T("با فلش بالا و پایین حرکت کنید و Enter بزنید، یا روی نتیجه بزنید. صفحه درست باز می‌شود و همان تنظیم برای لحظه‌ای روشن می‌شود.", "Move with the up and down arrows and press Enter, or tap a result. The right screen opens and that setting lights up for a moment."),
          ],
          tips: [T("جستجوی یک فرمت (مثلاً mov) نشان می‌دهد کدام نقش‌ها اجازه‌اش را دارند.", "Searching a format (for example mov) shows which roles allow it.")],
          example: T("رضا نمی‌داند «مدت نگه‌داری قرنطینه» کجاست. / را می‌زند، «قرنطینه» می‌نویسد و «نگه‌داری قرنطینه — سیاست بررسی › پیشرفته» را انتخاب می‌کند.", "Reza doesn't remember where quarantine retention is. He presses /, types “quarantine” and picks “Keep quarantine for — Scan policy › Advanced”."),
          keywords: T("جستجو سراسری پیدا کردن تنظیم ذره بین میانبر", "search global find setting magnifier shortcut"),
        },
      ],
    },

    /* ================================================================ system & network (2.3) */
    {
      id: "admin-sysnet", icon: "activity", color: "#0f766e", who: "admin",
      title: T("سیستم، شبکه و عیب‌یابی", "System, network and troubleshooting"),
      intro: T("وقتی شبکه بالا نمی‌آید یا پنل از راه دور باز نمی‌شود: روی صفحه خود کیوسک با ادمین محلی وارد شوید، وضعیت را ببینید، شبکه را درست کنید، دسترسی‌ها را بسنجید و گزارش بگیرید.", "When the network does not come up or the panel cannot be reached remotely: sign in with a local admin at the kiosk's own screen, see the state, fix the network, test what is reachable and export a report."),
      sections: [
        {
          id: "system-console", who: "admin", title: T("سیستم و شبکه در یک نگاه", "System and network at a glance"),
          summary: T("سلامت پردازنده، حافظه، دیسک، سرویس‌ها، ساعت و وضعیت شبکه؛ حتی وقتی شبکه قطع است.", "CPU, memory, disk, services, clock and network state, even when the network is down."),
          pages: ["admin:system", "admin:system:status"], where: { view: "admin", page: "system", tab: "status", spot: "#sys-netline" },
          steps: [
            T("اگر شبکه قطع است، کنار خود کیوسک بروید و با **حساب ادمین محلی** وارد شوید (حساب‌هایی که در «کاربران» ساخته شده‌اند، نه حساب Active Directory). روی صفحه خود کیوسک این کار به شبکه نیازی ندارد.", "If the network is down, go to the kiosk and sign in with a **local admin account** (one made under “Users”, not an Active Directory account). At the kiosk's own screen this needs no network."),
            T("**مدیریت** › **سیستم و شبکه** را باز کنید؛ زبانه **وضعیت**.", "Open **Admin** › **System & network**, tab **Status**."),
            T("بنر بالا می‌گوید شبکه وصل است یا نه، با نشانی IP، **دروازه** و DNS. **عیب‌یابی کامل شبکه** همه چیز را از کابل تا سرویس‌ها می‌سنجد ([[system-tools]]).", "The banner at the top says whether the network is connected, with the IP address, **gateway** and DNS. **Full network check** tests everything from the cable to the services ([[system-tools]])."),
            T("کارت‌های **پردازنده**، **حافظه (RAM)**، **دیسک داده** و **روشن از** وضعیت دستگاه را نشان می‌دهند؛ زرد یعنی بالای ۸۰ تا ۹۰ درصد.", "The **CPU**, **Memory (RAM)**, **Data disk** and **Up for** cards show the device's state; yellow means above 80 to 90 percent."),
            T("**سرویس‌ها**: سرویس اصلی کیوسک، سرویس کمکی سیستم، نمایشگر، وب‌سرور، آنتی‌ویروس‌ها، USBGuard و شبکه. قرمز یعنی خطا یا متوقف.", "**Services**: the kiosk service, the system helper, the display, the web server, the antivirus engines, USBGuard and networking. Red means failed or stopped."),
            T("**ساعت و سیستم**: ساعت کیوسک، همگام بودن با ساعت شبکه (NTP)، نام دستگاه، سیستم‌عامل و نسخه.", "**Time and system**: the kiosk clock, whether it is in sync with network time (NTP), host name, operating system and version."),
          ],
          tips: [
            T("اگر در «روش‌های ورود» حساب محلی خاموش است (فقط LDAP یا SSO)، **ورود اضطراری ادمین محلی روی صفحه کیوسک** (پیش‌فرض روشن) باز هم اجازه می‌دهد ادمین محلی روی صفحه خود کیوسک وارد شود؛ هرگز از شبکه. این ورود با عنوان auth.breakglass_login ثبت می‌شود ([[auth-general]]).", "If local accounts are off under “Sign-in methods” (LDAP or SSO only), **Emergency local admin sign-in at the kiosk screen** (on by default) still lets a local admin sign in at the kiosk's own screen; never from the network. It is logged as auth.breakglass_login ([[auth-general]])."),
            T("همیشه دست‌کم یک حساب ادمین محلی با رمز قوی داشته باشید. اگر رمزش فراموش شد، روی کیوسک با root: `sudo kiosk-mav-ctl create-admin NAME`", "Always keep at least one local admin account with a strong password. If its password is forgotten, on the kiosk as root: `sudo kiosk-mav-ctl create-admin NAME`"),
            T("ساعت نادرست کد دومرحله‌ای، گواهی‌های TLS و به‌روزرسانی آنتی‌ویروس را خراب می‌کند؛ اگر «همگام با ساعت شبکه» «خیر» است، سرور زمان سازمان را در دسترس قرار دهید.", "A wrong clock breaks two-step codes, TLS certificates and antivirus updates; if “In sync with network time” says “No”, make the company time server reachable."),
          ],
          example: T("صبح شنبه کیوسک ساختمان ۲ از شبکه دیده نمی‌شود. رضا کریمی کنار کیوسک با حساب محلی «kiosk-admin» وارد می‌شود. بنر قرمز می‌گوید «شبکه وصل نیست» و کارت enp1s0 «کابل وصل نیست». کابل از پریز جدا شده بود؛ وصلش می‌کند و بنر سبز می‌شود.", "On Saturday morning the kiosk in building 2 cannot be reached. Reza Karimi signs in at the kiosk with the local account “kiosk-admin”. The red banner says “The network is not connected” and card enp1s0 shows “No cable”. The cable had come out of the wall socket; he plugs it back and the banner turns green."),
          trouble: [
            [T("حساب Active Directory وارد نمی‌شود چون شبکه قطع است.", "The Active Directory account cannot sign in because the network is down."), T("با حساب ادمین محلی وارد شوید؛ حساب سازمانی به سرور AD نیاز دارد.", "Sign in with a local admin account; a company account needs the AD server.")],
            [T("«سرویس کمکی سیستم در دسترس نیست»", "“The system helper is not available”"), T("روی کیوسک: sudo systemctl restart kiosk-mav-helperd — بدون آن تغییر شبکه، خاموش کردن و گزارش سیستم کار نمی‌کند.", "On the kiosk: sudo systemctl restart kiosk-mav-helperd — without it changing the network, power and the system journal do not work.")],
            [T("سرویس اصلی کیوسک «خطا» است و صفحه کیوسک هم باز نمی‌شود.", "The kiosk service is “Failed” and the kiosk screen does not open either."), T("با Ctrl+Alt+F2 (اگر نمایشگر کیوسک اجازه دهد) یا SSH وارد شوید و `sudo kiosk-mav-ctl status` و `sudo kiosk-mav-ctl diagnostics` را اجرا کنید.", "Log in with Ctrl+Alt+F2 (if the kiosk display allows it) or SSH and run `sudo kiosk-mav-ctl status` and `sudo kiosk-mav-ctl diagnostics`.")],
          ],
          keywords: T("سیستم شبکه وضعیت سلامت cpu رم دیسک سرویس ساعت ntp شبکه قطع ادمین محلی ورود اضطراری", "system network status health cpu ram memory disk services clock ntp network down local admin break glass emergency"),
        },
        {
          id: "system-network", who: "admin", title: T("دیدن و تغییر تنظیمات شبکه", "Seeing and changing the network settings"),
          summary: T("IP، دروازه و DNS هر کارت شبکه را ببینید و بین خودکار (DHCP) و IP ثابت عوض کنید؛ اگر ارتباط قطع شد، خودکار برمی‌گردد.", "See each network card's IP, gateway and DNS and switch between automatic (DHCP) and a static IP; if the connection drops, it comes back by itself."),
          pages: ["admin:system:network"], where: { view: "admin", page: "system", tab: "network", spot: "[data-iface]" },
          steps: [
            T("**سیستم و شبکه** › زبانه **شبکه**. هر کارت شبکه با وضعیت (**وصل**، **کابل وصل، بدون IP** یا **کابل وصل نیست**)، روش (**خودکار (DHCP)** یا **دستی (IP ثابت)**)، IP، **دروازه**، DNS و MAC دیده می‌شود.", "**System & network** › tab **Network**. Each network card shows its state (**Connected**, **Cable in, no address** or **No cable**), method (**Automatic (DHCP)** or **Manual (static IP)**), IP, **Gateway**, DNS and MAC."),
            T("کنار کارت **تغییر** را بزنید.", "Tap **Change** next to the card."),
            T("**روش گرفتن نشانی** را انتخاب کنید. با **خودکار (DHCP)** خانه‌های نشانی IP، ماسک و دروازه پنهان می‌شوند (آن‌ها را سرور DHCP شبکه می‌دهد) و فقط نشانی فعلی نوشته می‌شود. برای **دستی (IP ثابت)**، **نشانی IP**، **ماسک یا طول پیشوند** (مثلاً 24 یا 255.255.255.0) و **دروازه (Gateway)** را بنویسید.", "Choose **How it gets an address**. With **Automatic (DHCP)** the IP address, mask and gateway boxes are hidden (the network's DHCP server hands them out) and only the current address is shown. For **Manual (static IP)** enter the **IP address**, the **Subnet mask or prefix** (for example 24 or 255.255.255.0) and the **Gateway**."),
            T("در صورت نیاز **سرورهای DNS (اختیاری)** را با کاما بنویسید (حداکثر سه). در حالت خودکار، خالی یعنی همان DNS که شبکه می‌دهد.", "If needed enter **DNS servers (optional)**, comma separated (at most three). With automatic, empty means the DNS the network hands out."),
            T("**اعمال** را بزنید و تأیید کنید. شبکه چند ثانیه قطع و دوباره وصل می‌شود.", "Tap **Apply** and confirm. The network drops for a few seconds and comes back."),
            T("بنر زرد با شمارش معکوس ظاهر می‌شود. اگر شبکه درست کار می‌کند (مثلاً **عیب‌یابی کامل شبکه** سبز است) **نگه‌داشتن تنظیمات تازه** را بزنید. اگر نه، **برگرداندن تنظیمات قبلی** را بزنید یا صبر کنید تا خودش برگردد.", "A yellow banner with a countdown appears. If the network works (for example **Full network check** is green) tap **Keep the new settings**. If not, tap **Undo now** or just wait for it to come back by itself."),
          ],
          tips: [
            T("بازگشت خودکار را خود سیستم‌عامل انجام می‌دهد (یک تایمر systemd)، پس حتی اگر صفحه بسته شود، ارتباط شما قطع شود یا برق برود و کیوسک دوباره روشن شود، تنظیمات تأییدنشده برمی‌گردد. مدت آن در «تنظیمات» این صفحه است (پیش‌فرض ۹۰ ثانیه) ([[system-settings]]).", "The automatic undo is done by the operating system itself (a systemd timer), so even if the page closes, your connection drops or the power fails and the kiosk restarts, unconfirmed settings come back. Its length is under “Settings” on this page (90 seconds by default) ([[system-settings]])."),
            T("برای امنیت، تغییر شبکه پیش‌فرض فقط روی صفحه خود کیوسک ممکن است؛ از رایانه دیگر فقط وقتی «تغییر شبکه از رایانه دیگر» روشن باشد.", "For safety, network changes are only possible at the kiosk's own screen by default; from another computer only when “Network changes from another computer” is on."),
            T("کیوسک دروازه را بررسی می‌کند: باید داخل همان زیرشبکه IP باشد. نشانی شبکه و broadcast پذیرفته نمی‌شود. فعلاً IP ثابت فقط IPv4 است؛ IPv6 دست نمی‌خورد.", "The kiosk checks the gateway: it must be inside the IP's subnet. The network and broadcast addresses are refused. Static IPs are IPv4 only for now; IPv6 is left as it is."),
            T("NetworkManager و netplan (systemd-networkd) پشتیبانی می‌شوند. با netplan، تنظیم در /etc/netplan/90-kiosk-mav.yaml نوشته می‌شود و بقیه تنظیمات کارت (مثل MTU و IPv6) حفظ می‌شود. هر تغییر، نگه‌داشتن و برگرداندن ثبت می‌شود (system.network_changed، system.network_kept، system.network_rolled_back).", "NetworkManager and netplan (systemd-networkd) are supported. With netplan the setting is written to /etc/netplan/90-kiosk-mav.yaml and the card's other settings (such as MTU and IPv6) are kept. Every change, keep and undo is logged (system.network_changed, system.network_kept, system.network_rolled_back)."),
            T("روی کیوسک با root: `sudo kiosk-mav-ctl network status`، `sudo kiosk-mav-ctl network undo` و `sudo kiosk-mav-ctl network keep`.", "On the kiosk as root: `sudo kiosk-mav-ctl network status`, `sudo kiosk-mav-ctl network undo` and `sudo kiosk-mav-ctl network keep`."),
          ],
          example: T("واحد شبکه به رضا می‌گوید کیوسک باید IP ثابت 192.168.10.25/24 با دروازه 192.168.10.1 و DNS 10.0.0.53 بگیرد. رضا روی صفحه کیوسک این‌ها را وارد و **اعمال** می‌کند، **عیب‌یابی کامل شبکه** سبز می‌شود و **نگه‌داشتن تنظیمات تازه** را می‌زند. هفته بعد اشتباهاً دروازه را 192.168.11.1 می‌نویسد؛ کیوسک می‌گوید دروازه باید داخل همان زیرشبکه باشد.", "The network team tells Reza the kiosk needs the static IP 192.168.10.25/24 with gateway 192.168.10.1 and DNS 10.0.0.53. Reza enters them at the kiosk screen and taps **Apply**; **Full network check** turns green and he taps **Keep the new settings**. A week later he types the gateway 192.168.11.1 by mistake; the kiosk says the gateway must be inside the same subnet."),
          trouble: [
            [T("«تغییر شبکه از رایانه دیگر خاموش است»", "“Network changes from another computer are off”"), T("روی صفحه خود کیوسک انجام دهید، یا در «سیستم و شبکه › تنظیمات» اجازه دهید.", "Do it at the kiosk's own screen, or allow it under “System & network › Settings”.")],
            [T("«دروازه باید نشانی دیگری داخل همان زیرشبکه باشد»", "“The gateway must be another address inside the same subnet”"), T("ماسک یا دروازه را از واحد شبکه بپرسید؛ با /24 دروازه باید سه عدد اول IP را داشته باشد.", "Ask the network team for the mask or gateway; with /24 the gateway shares the first three numbers of the IP.")],
            [T("«تغییر دیگری منتظر تأیید است»", "“Another network change is waiting for confirmation”"), T("ابتدا تغییر قبلی را نگه دارید یا برگردانید (بنر زرد).", "Keep or undo the previous change first (yellow banner).")],
            [T("«مدیر شبکه پشتیبانی‌شده‌ای پیدا نشد»", "“No supported network manager found”"), T("کیوسک به NetworkManager یا netplan نیاز دارد (Ubuntu هر دو را دارد).", "The kiosk needs NetworkManager or netplan (Ubuntu has both).")],
            [T("پس از اعمال، از رایانه خودم به پنل دسترسی ندارم.", "After applying I cannot reach the panel from my computer."), T("کاری نکنید؛ پس از شمارش معکوس تنظیمات قبلی برمی‌گردد و دوباره وصل می‌شوید. برای IP تازه، پنل را با نشانی تازه باز کنید و «نگه‌داشتن» را بزنید.", "Do nothing; after the countdown the previous settings come back and you can reconnect. For a new IP, open the panel at the new address and tap “Keep”.")],
          ],
          keywords: T("شبکه آی پی ip ثابت استاتیک dhcp خودکار دروازه گیت وی gateway dns ماسک کارت شبکه برگشت تایید", "network ip static dhcp automatic gateway dns mask subnet prefix interface ethernet rollback undo keep netplan networkmanager"),
        },
        {
          id: "system-tools", who: "admin", title: T("پینگ، مسیریابی و بررسی دسترسی‌ها", "Ping, traceroute and the reachability check"),
          summary: T("با یک دکمه ببینید زنجیره از کجا قطع است: کابل، دروازه، DNS، منابع به‌روزرسانی آنتی‌ویروس، کنسول مرکزی و بقیه سرویس‌ها.", "With one button see where the chain breaks: cable, gateway, DNS, antivirus update sources, central console and the other services."),
          pages: ["admin:system:tools"], where: { view: "admin", page: "system", tab: "tools", spot: "#rc-run" },
          steps: [
            T("**سیستم و شبکه** › زبانه **عیب‌یابی** (یا **عیب‌یابی کامل شبکه** در زبانه وضعیت).", "**System & network** › tab **Troubleshoot** (or **Full network check** on the Status tab)."),
            T("در **بررسی دسترسی‌ها**، **بررسی کن** را بزنید. چند ثانیه بعد یک جمله می‌گوید مشکل کجاست، مثلاً «DNS کار نمی‌کند» یا «همه چیز در دسترس است».", "Under **Reachability check**, tap **Check now**. A few seconds later one sentence says where the problem is, for example “DNS is not working” or “Everything is reachable”."),
            T("زیرش، **شبکه محلی** (کابل و IP، دروازه، DNS) و هر سرویس با **در دسترس** یا **ناموفق** و دلیلش آمده است: **منابع به‌روزرسانی آنتی‌ویروس**، **کنسول مرکزی (مدیریت متمرکز)**، SIEM، **ورود سازمانی**، **مقصدها** و **مقصدهای دیگر**.", "Below it, **Local network** (cable and IP, gateway, DNS) and each service with **Reachable** or **Failed** and the reason: **Antivirus update sources**, **Central console (central management)**, SIEM, **Company sign-in**, **Destinations** and **Other targets**."),
            T("برای یک مقصد خاص، نام یا IP را در **پینگ و مسیریابی (traceroute)** بنویسید (یا روی **دروازه** یا **DNS** زیر کادر بزنید) و **پینگ** یا **مسیریابی** را بزنید.", "For one host, type its name or IP under **Ping and traceroute** (or tap **Gateway** or **DNS** below the box) and tap **Ping** or **Traceroute**."),
          ],
          tips: [
            T("دلیل‌ها به زبان ساده‌اند: «نام پیدا نشد» یعنی DNS؛ «سرور جواب نداد یا پورت بسته است» یعنی دیوار آتش یا سرور خاموش؛ «اتصال امن برقرار نشد» یعنی گواهی یا ساعت کیوسک.", "The reasons are plain: “Name not found” means DNS; “The server did not answer or the port is closed” means a firewall or a server that is off; “The secure connection failed” means the certificate or the kiosk clock."),
            T("بررسی فقط نام را پیدا می‌کند، وصل می‌شود و در صورت HTTPS دست می‌دهد؛ هیچ چیزی دانلود یا فرستاده نمی‌شود. مقصدها از تنظیمات خود کیوسک می‌آیند: منبع به‌روزرسانی هر آنتی‌ویروس (سرور سازنده، آینه داخلی یا مرکز)، مدیریت متمرکز، SIEM، LDAP، SSO و مقصدهای SMB/SFTP/NFS.", "The check only resolves the name, connects and, for HTTPS, does the handshake; nothing is downloaded or sent. The targets come from the kiosk's own settings: each engine's update source (vendor, company mirror or central), central management, SIEM, LDAP, SSO and SMB/SFTP/NFS destinations."),
            T("نشانی کنسول کسپرسکی (KSC) در تنظیمات کیوسک نیست؛ آن را در «تنظیمات › مقصدهای دیگر» بنویسید، مثلاً ksc.example.local:13000 ([[system-settings]]).", "The Kaspersky Security Center address is not in the kiosk's settings; add it under “Settings › Other targets”, for example ksc.example.local:13000 ([[system-settings]])."),
            T("ممکن است دروازه فقط پینگ را بسته باشد؛ اگر بقیه موارد سبزند، جای نگرانی نیست. پینگ حداکثر ۱۰ بسته و مسیریابی حداکثر ۲۰ گام است. همه بررسی‌ها ثبت می‌شوند (system.reachability_checked، system.ping، system.traceroute).", "The gateway may only block ping; if everything else is green, there is nothing to worry about. Ping sends at most 10 packets and traceroute goes at most 20 hops. Every check is logged (system.reachability_checked, system.ping, system.traceroute)."),
          ],
          example: T("آنتی‌ویروس کیوسک «دیتابیس قدیمی» نشان می‌دهد. رضا **بررسی کن** را می‌زند: شبکه محلی سبز است ولی «ClamAV (database.clamav.net): سرور جواب نداد یا پورت 443 بسته است». به واحد شبکه می‌گوید پورت 443 را برای کیوسک باز کنند، یا منبع به‌روزرسانی را آینه داخلی کند ([[update-sources]]).", "The kiosk's antivirus shows an “old database”. Reza taps **Check now**: the local network is green but “ClamAV (database.clamav.net): The server did not answer or port 443 is closed”. He asks the network team to open port 443 for the kiosk, or switches the update source to the company mirror ([[update-sources]])."),
          trouble: [
            [T("«کابل شبکه وصل نیست یا کارت شبکه نشانی ندارد»", "“No network cable, or the network card has no address”"), T("کابل و چراغ پورت را ببینید؛ در حالت خودکار سرور DHCP باید جواب دهد، یا IP ثابت بدهید ([[system-network]]).", "Check the cable and the port light; with automatic the DHCP server must answer, or set a static IP ([[system-network]]).")],
            [T("«DNS کار نمی‌کند»", "“DNS is not working”"), T("نشانی DNS را پینگ کنید؛ اگر جواب نداد، DNS درست را در «شبکه» وارد کنید.", "Ping the DNS address; if it does not answer, enter the right DNS under “Network”.")],
            [T("«نام یا نشانی مقصد درست نیست»", "“The host name or address is not valid”"), T("فقط نام یا IP بنویسید، بدون http:// یا فاصله؛ مثال: 192.168.10.1 یا update.example.local", "Type only a name or IP, without http:// or spaces; for example 192.168.10.1 or update.example.local")],
          ],
          keywords: T("پینگ تریس روت مسیریابی دسترسی عیب یابی شبکه dns دروازه آپدیت آنتی ویروس کنسول مرکزی ksc دیوار آتش پورت", "ping traceroute tracepath reachability diagnose network dns gateway antivirus update central console ksc firewall port"),
        },
        {
          id: "system-maint", who: "admin", title: T("گزارش عیب‌یابی، راه‌اندازی مجدد و خاموش کردن", "Diagnostic report, restart and shut down"),
          summary: T("یک فایل کامل برای واحد پشتیبانی روی حافظه امن خودتان بگیرید و کیوسک را امن ری‌استارت یا خاموش کنید.", "Save one complete file for the support team to your own secure storage, and restart or shut down the kiosk safely."),
          pages: ["admin:system:maint"], where: { view: "admin", page: "system", tab: "maint", spot: "#dx-secure" },
          steps: [
            T("**سیستم و شبکه** › زبانه **نگه‌داری**.", "**System & network** › tab **Maintenance**."),
            T("حافظه امن سازمانی خودتان (فلشی که برای حساب شما ثبت شده) را به کیوسک وصل کنید. زیر **خروجی گزارش عیب‌یابی** نام آن و «مقصد» دیده می‌شود.", "Plug in your own secure org storage (the drive registered for your account). Its name shows under **Export a diagnostic report** as “Destination”."),
            T("**ذخیره روی حافظه امن من** را بزنید. گزارش در پوشه Kiosk-MAV/Diagnostics با اثرانگشت SHA-256 نوشته می‌شود. از رایانه دیگر می‌توانید **دانلود در همین مرورگر** را بزنید.", "Tap **Save to my secure storage**. The report is written to the Kiosk-MAV/Diagnostics folder with its SHA-256 fingerprint. From another computer you can tap **Download in this browser**."),
            T("برای راه‌اندازی مجدد یا خاموش کردن، **راه‌اندازی مجدد** یا **خاموش کردن** را بزنید و تأیید کنید. اگر انتقالی در حال اجراست، دوباره پرسیده می‌شود.", "To restart or shut down, tap **Restart** or **Shut down** and confirm. If a transfer is running you are asked again."),
          ],
          tips: [
            T("گزارش شامل سلامت سیستم، وضعیت و تنظیمات شبکه، نتیجه بررسی دسترسی‌ها (اگر روشن باشد)، تنظیمات کیوسک بدون هیچ رمز یا کلید، ۲۰۰۰ رویداد اخیر و لاگ سرویس‌ها و هشدارهای هسته است.", "The report holds system health, network status and settings, the reachability check (if on), the kiosk's settings without any password or key, the last 2000 events and the service logs and kernel warnings."),
            T("حافظه امن را مدیر در «کاربران › حافظه امن سازمانی» به حساب شما می‌دهد ([[secure-storage-admin]]). پوشه شخصی روی سرور هم کار می‌کند، به شرط اینکه شبکه وصل باشد.", "The administrator gives your account its secure storage under “Users › Secure org storage” ([[secure-storage-admin]]). A personal folder on a server works too, as long as the network is up."),
            T("انتقال قطع‌شده با خاموش کردن، پس از روشن شدن مثل هر انتقال ناتمام برگردانده و ثبت می‌شود. پس از **راه‌اندازی مجدد** این صفحه خودش دوباره باز می‌شود؛ پس از **خاموش کردن** فقط دکمه پاور دستگاه آن را روشن می‌کند.", "A transfer cut off by a shutdown is rolled back and recorded like any unfinished transfer when the kiosk comes back. After **Restart** this page opens again by itself; after **Shut down** only the device's power button turns it on."),
            T("روی کیوسک با root: `sudo kiosk-mav-ctl diagnostics` همان گزارش را در /var/backups/kiosk-mav می‌سازد. ثبت‌ها: system.diagnostics_exported، system.reboot، system.poweroff.", "On the kiosk as root: `sudo kiosk-mav-ctl diagnostics` makes the same report in /var/backups/kiosk-mav. Logged as system.diagnostics_exported, system.reboot, system.poweroff."),
          ],
          example: T("کیوسک گاهی کند می‌شود. رضا فلش سازمانی‌اش را وصل می‌کند، **ذخیره روی حافظه امن من** را می‌زند و فایل kiosk-mav-diag-kiosk2-….tar.gz را برای پشتیبانی می‌فرستد. بعد، چون کسی کار نمی‌کند، **راه‌اندازی مجدد** را می‌زند.", "The kiosk is sometimes slow. Reza plugs in his org drive, taps **Save to my secure storage** and sends kiosk-mav-diag-kiosk2-….tar.gz to support. Then, since nobody is working, he taps **Restart**."),
          trouble: [
            [T("«برای حساب شما حافظه امن سازمانی تعیین نشده است»", "“No secure org storage is assigned to your account”"), T("در «کاربران › حافظه امن سازمانی» یک حافظه یا پوشه به حساب خودتان بدهید، یا **دانلود در همین مرورگر** را بزنید.", "Assign a drive or folder to your own account under “Users › Secure org storage”, or tap **Download in this browser**.")],
            [T("«حافظه سازمانی … وصل نیست»", "“Org drive … is not plugged in”"), T("همان حافظه ثبت‌شده را وصل کنید و چند ثانیه صبر کنید.", "Plug in that registered drive and wait a few seconds.")],
            [T("«خاموش و راه‌اندازی مجدد از پنل مدیریت خاموش است»", "“Restart and shut down from the admin panel are off”"), T("در «سیستم و شبکه › تنظیمات» روشن کنید.", "Turn it on under “System & network › Settings”.")],
          ],
          keywords: T("لاگ گزارش عیب یابی خروجی فلش حافظه امن پشتیبانی ری استارت راه اندازی مجدد خاموش", "logs diagnostic report export usb secure storage support bundle restart reboot shut down power off"),
        },
        {
          id: "admin-terminal", who: "admin", title: T("ترمینال مدیر (shell لینوکس)", "Admin terminal (Linux shell)"),
          summary: T("برای کارهایی که در پنل نیست، صفحه ورود خود لینوکس روی صفحه کیوسک؛ پیش‌فرض خاموش و فقط با اجازه root.", "For work the panel does not cover, Linux's own login prompt on the kiosk screen; off by default and only with root's permission."),
          pages: ["admin:system:terminal"], where: { view: "admin", page: "system", tab: "terminal", spot: "#sh-open" },
          steps: [
            T("یک بار، کسی که روی خود کیوسک دسترسی root دارد اجرا کند: `sudo kiosk-mav-ctl admin-shell on` (و برای خاموش کردن `off`).", "Once, someone with root on the kiosk itself runs: `sudo kiosk-mav-ctl admin-shell on` (and `off` to turn it off)."),
            T("روی صفحه خود کیوسک، **سیستم و شبکه** › زبانه **ترمینال** › **باز کردن ترمینال** را بزنید.", "At the kiosk's own screen, tap **System & network** › tab **Terminal** › **Open the terminal**."),
            T("رمز حساب ادمین خود (و اگر فعال است کد دومرحله‌ای) را دوباره وارد کنید و **ادامه** را بزنید.", "Enter your admin password again (and the two-step code if it is on) and tap **Continue**."),
            T("صفحه ورود لینوکس (login) باز می‌شود: با یک حساب کاربری لینوکس وارد شوید و برای کارهای مدیریتی sudo بزنید.", "Linux's login prompt opens: sign in with a Linux user account and use sudo for administrative work."),
            T("کارتان که تمام شد exit بزنید یا **بستن ترمینال** را بزنید.", "When you are done type exit or tap **Close the terminal**."),
          ],
          tips: [
            T("چرا این‌قدر محدود؟ shell یعنی کنترل کامل دستگاه؛ اگر برنامه وب خودش shell باز می‌کرد، یک رمز ادمین لو رفته یا یک باگ در برنامه برابر با گرفتن کل کیوسک بود. برای همین: روشن کردن فقط با root، فقط روی صفحه خود کیوسک (هرگز از شبکه)، تأیید دوباره رمز، و برنامه فقط یک صفحه ورود لینوکس نشان می‌دهد؛ خود سیستم‌عامل حساب لینوکس را می‌خواهد.", "Why so limited? A shell means full control of the device; if the web app opened a shell itself, one leaked admin password or a bug in the app would mean losing the whole kiosk. So: only root can turn it on, only at the kiosk's own screen (never from the network), your password again, and the app only shows a Linux login prompt; the operating system itself asks for a Linux account."),
            T("پس از بی‌کاری (پیش‌فرض ۱۰ دقیقه) و حداکثر پس از مدت تعیین‌شده (پیش‌فرض ۶۰ دقیقه) بسته می‌شود؛ هم‌زمان فقط یک ترمینال. اگر root آن را خاموش کند، ترمینال باز هم در چند ثانیه بسته می‌شود.", "It closes after inactivity (10 minutes by default) and at the latest after the set length (60 minutes by default); only one terminal at a time. If root turns it off, an open terminal closes within seconds."),
            T("باز و بسته شدن ثبت می‌شود (system.shell_opened، system.shell_closed، system.shell_reauth_failed). خود فرمان‌ها را برنامه ذخیره نمی‌کند (ممکن است رمز داشته باشند)؛ اگر لازم است، auditd یا pam_tty_audit سیستم‌عامل را روشن کنید.", "Opening and closing are logged (system.shell_opened, system.shell_closed, system.shell_reauth_failed). The app does not store the commands themselves (they may contain passwords); turn on the OS's auditd or pam_tty_audit if you need that."),
            T("برای کار از راه دور، SSH سازمان (با کلید) راه درست است، نه این ترمینال. ورود SSO دوباره قابل تأیید نیست؛ با حساب محلی یا Active Directory وارد شوید. به صفحه‌کلید فیزیکی نیاز دارد.", "For remote work your company's SSH (with keys) is the right tool, not this terminal. An SSO sign-in cannot be re-confirmed; sign in with a local or Active Directory account. It needs a physical keyboard."),
          ],
          example: T("پشتیبان سازنده از رضا می‌خواهد خروجی یک فرمان را بفرستد. رضا که root دارد `sudo kiosk-mav-ctl admin-shell on` را اجرا کرده، روی صفحه کیوسک ترمینال را باز می‌کند، رمزش را دوباره می‌زند، با حساب لینوکس «rkarimi» وارد می‌شود، فرمان را اجرا می‌کند و بعد ترمینال را می‌بندد و آن را با `off` خاموش می‌کند.", "The vendor's support asks Reza for the output of a command. Reza, who has root, has run `sudo kiosk-mav-ctl admin-shell on`; he opens the terminal at the kiosk screen, enters his password again, signs in with the Linux account “rkarimi”, runs the command, closes the terminal and turns it off with `off`."),
          trouble: [
            [T("«ترمینال مدیر خاموش است»", "“The admin terminal is off”"), T("روی کیوسک با root: sudo kiosk-mav-ctl admin-shell on", "On the kiosk as root: sudo kiosk-mav-ctl admin-shell on")],
            [T("«ترمینال فقط روی صفحه خود کیوسک باز می‌شود»", "“The terminal only opens at the kiosk's own screen”"), T("کنار کیوسک بروید؛ از راه دور از SSH استفاده کنید.", "Go to the kiosk; remotely use SSH.")],
            [T("«یک ترمینال دیگر باز است»", "“Another terminal is open”"), T("ترمینال قبلی را ببندید یا تا بسته شدن خودکارش صبر کنید.", "Close the other terminal or wait until it closes by itself.")],
            [T("در صفحه login، حساب لینوکس رد می‌شود.", "At the login prompt the Linux account is refused."), T("این حساب خود سیستم‌عامل است (نه حساب کیوسک)؛ از مدیر سرور بخواهید یک حساب لینوکس با sudo برایتان بسازد.", "This is an operating-system account (not a kiosk account); ask the server administrator to create a Linux account with sudo for you.")],
          ],
          keywords: T("ترمینال شل shell bash لینوکس خط فرمان کنسول sudo ssh root", "terminal shell bash linux command line console sudo ssh root"),
        },
        {
          id: "system-settings", who: "admin", title: T("تنظیمات سیستم و شبکه", "System & network settings"),
          summary: T("فرصت تأیید تغییر شبکه، تغییر از راه دور، اجازه خاموش کردن، مقصدهای بیشتر برای بررسی و محدودیت ترمینال.", "Time to keep a network change, remote changes, power permission, more targets to check and terminal limits."),
          pages: ["admin:system:sysset"], where: { view: "admin", page: "system", tab: "sysset", spot: "#sc-targets" },
          steps: [
            T("**سیستم و شبکه** › زبانه **تنظیمات**.", "**System & network** › tab **Settings**."),
            T("**فرصت تأیید تغییر شبکه**: چند ثانیه تا بازگشت خودکار (۳۰ تا ۶۰۰، پیش‌فرض ۹۰).", "**Time to keep a network change**: seconds until the automatic undo (30 to 600, default 90)."),
            T("**تغییر شبکه از رایانه دیگر** (پیشنهاد: خاموش) و **راه‌اندازی مجدد و خاموش کردن از پنل** (پیش‌فرض روشن).", "**Network changes from another computer** (suggested: off) and **Restart and shut down from the panel** (on by default)."),
            T("**مقصدهای دیگر برای بررسی دسترسی**: هر خط یک host:port یا https://… مثل کنسول Kaspersky Security Center یا سرور زمان (حداکثر ۳۰).", "**Other targets for the reachability check**: one host:port or https://… per line, such as the Kaspersky Security Center console or a time server (at most 30)."),
            T("**بستن ترمینال پس از بی‌کاری** و **بیشترین مدت ترمینال** به دقیقه، سپس **ذخیره**.", "**Close the terminal after idle** and **Longest terminal session** in minutes, then **Save**."),
          ],
          tips: [T("کلید روشن کردن ترمینال عمداً اینجا نیست؛ فقط root روی خود کیوسک ([[admin-terminal]]). ذخیره با admin.system_console_settings_updated ثبت می‌شود.", "The switch that turns the terminal on is deliberately not here; only root on the kiosk itself ([[admin-terminal]]). Saving is logged as admin.system_console_settings_updated.")],
          example: T("کیوسک‌ها با کنسول KSC به‌روز می‌شوند. رضا ksc.corp.local:13000 را در **مقصدهای دیگر** می‌نویسد تا **بررسی دسترسی‌ها** آن را هم بسنجد.", "The kiosks update through a KSC console. Reza adds ksc.corp.local:13000 under **Other targets** so the **Reachability check** tests it too."),
          trouble: [[T("«مقصد … درست نیست»", "“Target … is not valid”"), T("به شکل host:port (مثل ksc.example.local:13000) یا https://نام/ بنویسید.", "Write host:port (like ksc.example.local:13000) or https://name/.")]],
          keywords: T("تنظیمات سیستم شبکه بازگشت خودکار مقصد دیگر ksc خاموش کردن ترمینال", "system network settings rollback time other targets ksc power terminal limits"),
        },
      ],
    },
  ];

  /* Admin problems, added to the end of the public "If something goes wrong" chapter. */
  const PROBLEMS = [
        {
          id: "p-engine", who: "admin", title: T("آنتی‌ویروس «خراب» یا «ناقص» است", "An engine is “Unhealthy” or “Degraded”"),
          summary: T("سرویس موتور در دسترس نیست یا دیتابیسش قدیمی است.", "The engine's service is unreachable or its database is old."),
          pages: [],
          steps: [
            T("در **آنتی‌ویروس‌ها** منوی **مدیریت** موتور را باز کنید و **بررسی سلامت** را بزنید؛ خروجی را بخوانید.", "In **Antivirus engines**, open the engine's **Manage** menu and tap **Check health**; read the output."),
            T("اگر دیتابیس قدیمی است، **به‌روزرسانی دیتابیس** را بزنید. اگر کیوسک اینترنت ندارد، منبع به‌روزرسانی را آینه داخلی، بسته آفلاین یا مدیریت متمرکز کنید ([[update-sources]]).", "If the database is old, tap **Update database**. If the kiosk has no internet, set the update source to a company mirror, an offline package or central management ([[update-sources]])."),
            T("اگر سرویس پاسخ نمی‌دهد، سرویس را روی دستگاه دوباره راه بیندازید (مثلاً systemctl restart clamav-daemon).", "If the service doesn't answer, restart it on the appliance (for example systemctl restart clamav-daemon)."),
            T("موتوری را که مدتی لازم نیست **خاموش کردن** کنید تا انتقال‌ها مسدود نمانند (اگر تعداد موتور سالم کافی بماند).", "**Turn off** an engine you don't need for now so transfers aren't blocked (if enough healthy engines remain)."),
          ],
          example: T("کیوسک دو هفته به اینترنت دسترسی نداشت و دیتابیس KESL قدیمی شد. رضا بسته به‌روزرسانی آفلاین را نصب کرد و موتور دوباره سالم شد.", "The kiosk had no internet for two weeks and KESL's database got old. Reza installed the offline update package and the engine was healthy again."),
          keywords: T("موتور خراب ناقص سلامت دیتابیس قدیمی", "engine unhealthy degraded health old database"),
        },
        {
          id: "p-dest", who: "admin", title: T("«اتصال ناموفق» برای مقصد", "A destination says “Connection failed”"),
          summary: T("نشانی، اعتبارنامه یا دسترسی نوشتن مقصد درست نیست.", "The destination's address, credentials or write permission is wrong."),
          pages: [],
          steps: [
            T("**ویرایش** را بزنید و نشانی سرور، نام اشتراک و حساب سرویس را بررسی کنید.", "Tap **Edit** and check the server address, share name and service account."),
            T("مطمئن شوید حساب سرویس اجازه نوشتن در پوشه مقصد را دارد.", "Make sure the service account may write to the destination folder."),
            T("دوباره **آزمایش اتصال** را بزنید.", "Tap **Test connection** again."),
          ],
          example: T("رمز حساب سرویس NAS عوض شده بود. رضا رمز تازه را در مقصد گذاشت و اتصال سالم شد.", "The NAS service account's password had changed. Reza entered the new one and the connection worked."),
          keywords: T("مقصد اتصال ناموفق smb sftp دسترسی", "destination connection failed smb sftp permission"),
        },
        {
          id: "p-network", who: "admin", title: T("شبکه کیوسک بالا نمی‌آید یا پنل از راه دور باز نمی‌شود", "The kiosk's network is down or the panel cannot be reached remotely"),
          summary: T("روی صفحه خود کیوسک با ادمین محلی وارد شوید و «عیب‌یابی کامل شبکه» را بزنید.", "Sign in with a local admin at the kiosk's own screen and tap “Full network check”."),
          pages: [], where: { view: "admin", page: "system", tab: "status", spot: "#sys-diagnose" },
          steps: [
            T("کنار کیوسک بروید و با **حساب ادمین محلی** وارد شوید ([[system-console]]).", "Go to the kiosk and sign in with a **local admin account** ([[system-console]])."),
            T("**مدیریت** › **سیستم و شبکه** › **عیب‌یابی کامل شبکه** را بزنید؛ جمله بالا می‌گوید زنجیره از کجا قطع است ([[system-tools]]).", "Tap **Admin** › **System & network** › **Full network check**; the sentence at the top says where the chain breaks ([[system-tools]])."),
            T("کابل قطع: کابل و پریز را بررسی کنید. IP یا دروازه یا DNS اشتباه: در زبانه **شبکه** درست کنید ([[system-network]]). یک سرویس خاص ناموفق: دلیلش (DNS، پورت بسته، گواهی) را به واحد شبکه بدهید.", "Cable out: check the cable and socket. Wrong IP, gateway or DNS: fix it on the **Network** tab ([[system-network]]). One service failing: give its reason (DNS, closed port, certificate) to the network team."),
            T("اگر شبکه درست است ولی از رایانه خودتان پنل باز نمی‌شود، نشانی رایانه شما باید در شبکه‌های مجاز مدیر باشد: `sudo kiosk-mav-ctl admin-networks`", "If the network is fine but the panel does not open from your computer, your computer's address must be in the admin networks: `sudo kiosk-mav-ctl admin-networks`"),
            T("برای پشتیبانی، **نگه‌داری** › **ذخیره روی حافظه امن من** ([[system-maint]]).", "For support, **Maintenance** › **Save to my secure storage** ([[system-maint]])."),
          ],
          example: T("پس از جابه‌جایی کیوسک به طبقه دیگر، پنل از راه دور باز نمی‌شود. رضا روی کیوسک می‌بیند «دروازه به پینگ جواب نمی‌دهد» و IP قدیمی طبقه قبل است؛ روش را خودکار (DHCP) می‌کند، **نگه‌داشتن** را می‌زند و پنل دوباره از رایانه‌اش باز می‌شود.", "After the kiosk moves to another floor, the panel cannot be reached. At the kiosk Reza sees “The gateway does not answer ping” and the old floor's IP; he switches to automatic (DHCP), taps **Keep** and the panel opens from his computer again."),
          keywords: T("شبکه قطع وصل نمی شود پنل باز نمی شود از راه دور ip dns دروازه کابل", "network down not connecting panel unreachable remote ip dns gateway cable"),
        },
        {
          id: "p-kernel", who: "admin", title: T("«هسته وصله نشده است»", "“Kernel is not patched”"),
          summary: T("هسته لینوکس در برابر حمله‌های USB هنگام وصل کردن حافظه (پیش از هر اسکن) آسیب‌پذیر است.", "The Linux kernel is vulnerable to USB attacks that happen when a drive is plugged in, before any scan."),
          pages: [],
          steps: [
            T("هسته را به‌روز کنید و دستگاه را دوباره راه بیندازید.", "Update the kernel and reboot."),
            T("تا آن موقع حالت حافظه‌های تأییدشده USBGuard را روشن کنید.", "Until then turn on USBGuard's approved-media mode."),
            T("اگر بنر می‌گوید هسته تازه نصب شده، فقط راه‌اندازی مجدد لازم است.", "If the banner says a new kernel is installed, only a reboot is needed."),
          ],
          example: T("بعد از به‌روزرسانی ماهانه، بنر زرد می‌گوید هسته تازه نصب شده؛ رضا شب دستگاه را دوباره راه می‌اندازد.", "After the monthly update, a yellow banner says a new kernel is installed; Reza reboots the appliance at night."),
          keywords: T("هسته کرنل وصله usb2shell آسیب پذیری usbguard", "kernel patch usb2shell vulnerability usbguard reboot"),
        },
        {
          id: "p-chain", who: "admin", title: T("«زنجیره رویدادها شکسته است»", "“The event chain breaks”"),
          summary: T("یکی از سوابق ممیزی تغییر کرده یا پاک شده است؛ این یک رخداد امنیتی است.", "An audit record was changed or removed; this is a security incident."),
          pages: [],
          steps: [
            T("شماره رکوردی را که پیام می‌گوید یادداشت کنید.", "Note the record number in the message."),
            T("به واحد امنیت خبر دهید و از پایگاه داده نسخه پشتیبان بگیرید؛ چیزی را پاک نکنید.", "Tell the security team and back up the database; don't delete anything."),
            T("رویدادهای اطراف آن رکورد را در **رویدادهای سیستم** و SIEM مقایسه کنید.", "Compare the events around that record in **System events** and the SIEM."),
          ],
          example: T("بازرس با **بررسی زنجیره** می‌بیند زنجیره در رکورد ۸۴۱۲ شکسته است و همان رکورد را با نسخه SIEM مقایسه می‌کند.", "The auditor runs **Verify chain**, sees it breaks at record 8412 and compares that record with the SIEM copy."),
          keywords: T("زنجیره شکسته ممیزی دستکاری امنیت", "chain broken audit tamper security incident"),
        },
  ];

  /* "For administrators" notes under public sections: what to change behind a rule users only see the effect of. */
  const NOTES = {
    "guide-use": [T("مدیرها فصل‌های مدیریت و کادرهای «برای مدیر سیستم» را هم می‌بینند. کاربر عادی این بخش‌ها را اصلاً دریافت نمی‌کند؛ نه در راهنما، نه در جستجوی آن. اگر از رایانه‌ای بیرون از رنج IP مدیریت وارد شده‌اید، فقط راهنمای عمومی را می‌بینید.", "Administrators also see the admin chapters and the “For administrators” boxes. Other users never receive them, neither in the guide nor in its search. If you signed in from a computer outside the management IP range, you see the public guide only.")],
    "sign-in": [
      T("مدیرها فقط از دستگاه کیوسک و از «رنج IP مدیریت» که هنگام نصب داده شده می‌توانند وارد پنل مدیریت شوند. اگر رایانه شما بیرون از آن رنج است، روی کیوسک `sudo kiosk-mav-ctl admin-networks 192.168.101.0/24` و بعد `sudo kiosk-mav-ctl restart` را اجرا کنید (به‌جای رنج مثال، رنج شبکه مدیریت خودتان را بنویسید).", "Admins may open the admin panel only from the kiosk itself and from the “management IP range” given at installation. If your computer is outside that range, run `sudo kiosk-mav-ctl admin-networks 192.168.101.0/24` and then `sudo kiosk-mav-ctl restart` on the kiosk (use your own management network instead of the example)."),
      T("روش‌های ورود (Active Directory، SSO) در [[auth-general]]، [[ldap]] و [[oidc]] تنظیم می‌شوند.", "Sign-in methods (Active Directory, SSO) are set up in [[auth-general]], [[ldap]] and [[oidc]]."),
    ],
    "setup-start": [T("نصب، کد راه‌اندازی، گزینه‌های نصب و بقیه گام‌ها: [[setup-install]]، [[setup-first-admin]]، [[setup-config]] و [[setup-finish]].", "Installation, the setup code, install options and the remaining steps: [[setup-install]], [[setup-first-admin]], [[setup-config]] and [[setup-finish]].")],
    "password": [
      T("اینکه همه مدیران باید ورود دومرحله‌ای داشته باشند در [[auth-general]] تعیین می‌شود (هنگام راه‌اندازی در [[setup-finish]]).", "Whether every administrator must use two-step sign-in is set in [[auth-general]] (during setup in [[setup-finish]])."),
      T("رمز تازه برای کاربر محلی: منوی **مدیریت** همان کاربر › **رمز تازه** ([[users]]).", "A new password for a local user: that user's **Manage** menu › **Set a new password** ([[users]])."),
      T("دکمه‌ای برای بازنشانی ورود دومرحله‌ای یک کاربر نیست؛ حساب محلی را **حذف** کنید و با همان نام کاربری دوباره بسازید (سوابق انتقال‌هایش می‌ماند). کاربر بعد از ورود، ورود دومرحله‌ای را دوباره روشن می‌کند.", "There is no button to reset one user's two-step sign-in; **Delete** the local account and create it again with the same user name (their transfer records stay). After signing in, the user turns two-step sign-in on again."),
    ],
    "touch": [T("برای اینکه کیوسک همیشه در حالت لمسی شروع شود، **شروع در حالت لمسی** را در [[settings-general]] روشن کنید.", "To make the kiosk always start in touch mode, turn on **Start in touch mode** in [[settings-general]].")],
    "look": [T("زبان پیش‌فرض در [[settings-general]] و رنگ و نام سازمان در [[branding]] تعیین می‌شوند.", "The default language is set in [[settings-general]], the organisation's colour and name in [[branding]].")],
    "idle": [T("مدت بی‌کاری در **خروج خودکار پس از بی‌کاری** در [[auth-general]] تعیین می‌شود.", "The idle time is **Sign out after idle** in [[auth-general]].")],
    "drives-supported": [T("NVMe تاندربولت یا USB4 و قالب‌های حافظه در [[drive-support]] روشن و خاموش می‌شوند.", "Thunderbolt or USB4 NVMe and drive formats are turned on and off in [[drive-support]].")],
    "p-no-drive": [
      T("NVMe تاندربولت یا USB4: [[drive-support]].", "Thunderbolt or USB4 NVMe: [[drive-support]]."),
      T("در حالت حافظه‌های تأییدشده (USBGuard)، `sudo kiosk-mav-ctl usb-list-present` حافظه‌های وصل‌شده را نشان می‌دهد؛ حافظه را به /etc/kiosk-mav/approved-media.list اضافه و `sudo kiosk-mav-ctl usb-approved-media` را دوباره اجرا کنید ([[p-kernel]]).", "In approved-media mode (USBGuard), `sudo kiosk-mav-ctl usb-list-present` shows the drives plugged in now; add the drive to /etc/kiosk-mav/approved-media.list and run `sudo kiosk-mav-ctl usb-approved-media` again ([[p-kernel]])."),
    ],
    "step-files": [T("فرمت‌های هر نقش فقط در [[roles]] تعیین می‌شوند؛ فرمت اختصاصی سازمان در [[custom-formats]].", "Each role's formats are set only in [[roles]]; an organisation's own format in [[custom-formats]].")],
    "archives": [T("اینکه نقشی فایل فشرده را باز کند در **فایل‌های فشرده** همان نقش در [[roles]] تعیین می‌شود.", "Whether a role opens archives is set under **Archives** on that role in [[roles]].")],
    "step-dest": [T("مقصدها در [[destinations]] ساخته و در **مقصدهای مجاز** هر نقش در [[roles]] محدود می‌شوند.", "Destinations are created in [[destinations]] and limited per role under **Allowed destinations** in [[roles]].")],
    "secure-storage": [T("حافظه امن هر کاربر در [[secure-storage-admin]] تعیین می‌شود.", "Each user's secure storage is set in [[secure-storage-admin]].")],
    "request-support": [T("درخواست‌ها و جلسه از راه دور در [[support]].", "Requests and remote sessions are in [[support]].")],
    "p-paused": [T("در **نمای کلی** و **آنتی‌ویروس‌ها** موتور ناسالم را پیدا کنید ([[p-engine]]، [[policy]]).", "Find the unhealthy engine in **Overview** and **Antivirus engines** ([[p-engine]], [[policy]]).")],
    "p-format": [
      T("فرمت را به نقش کاربر اضافه کنید ([[roles]]).", "Add the format to the user's role ([[roles]])."),
      T("ماکرو و محتوای فعال برای هر نقش در [[active-content]] تعیین می‌شود.", "Macros and active content are set per role in [[active-content]]."),
    ],
    "p-disguised": [T("اینکه یک فایل جعلی کل انتقال را متوقف کند در [[policy]] تعیین می‌شود.", "Whether one disguised file stops the whole transfer is set in [[policy]].")],
    "p-malware": [T("فایل در **قرنطینه** رمزنگاری‌شده است؛ رأی موتورها در **بررسی فایل‌ها** دیده می‌شود ([[quarantine]]، [[reports]]).", "The file is encrypted in **Quarantine**; the engines' verdicts are in **File checks** ([[quarantine]], [[reports]]).")],
    "p-login": [
      T("اگر شبکه یا سرور Active Directory قطع است، حساب سازمانی وارد نمی‌شود؛ روی صفحه خود کیوسک با حساب ادمین محلی وارد شوید ([[system-console]]).", "If the network or the Active Directory server is down, company accounts cannot sign in; sign in with a local admin account at the kiosk's own screen ([[system-console]])."),
      T("رمز تازه، فعال کردن حساب و نشست‌های باز: [[users]] و [[sessions]].", "New password, activating an account and open sessions: [[users]] and [[sessions]]."),
      T("پیام «این کیوسک هنوز در حال راه‌اندازی است» یعنی راه‌اندازی اولیه تمام نشده ([[setup-finish]]).", "“This kiosk is still being set up” means first-run setup is not finished ([[setup-finish]])."),
    ],
  };

  /* Admin words (added to the words page for administrators). */
  const WORDS = [
    [T("فرمت سفارشی", "Custom format"), T("فرمتی که مدیر برای فایل اختصاصی یک مشتری با پسوند و امضای ابتدای فایل تعریف می‌کند.", "A format the administrator defines for a customer's own file, by extension and leading signature.")],
    [T("بسته به‌روزرسانی (kmavpack)", "Update package (kmavpack)"), T("فایلی با دیتابیس تازه آنتی‌ویروس که با کلید سازمان امضا شده و برای کیوسک بدون اینترنت به کار می‌رود.", "A file with a fresh antivirus database, signed with the organisation's key, for kiosks without internet.")],
    [T("آینه داخلی", "Company mirror"), T("سروری در شبکه سازمان که نسخه‌ای از دیتابیس آنتی‌ویروس را نگه می‌دارد تا کیوسک‌ها بدون اینترنت به‌روز شوند.", "A server in the company network that keeps a copy of the antivirus database so kiosks update without internet.")],
    [T("نام نمایشی", "Display name"), T("نام سازمان که در صفحه‌های کاربران به جای نام محصول دیده می‌شود؛ پنل مدیریت و گزارش‌ها نام واقعی را نگه می‌دارند.", "The organisation's name shown on user screens instead of the product name; the admin panel and reports keep the real name.")],
    [T("کنتراست", "Contrast"), T("تفاوت روشنایی متن و زمینه‌اش. دست‌کم ۴٫۵ به ۱ لازم است تا متن برای همه خوانا باشد.", "The difference in brightness between text and its background. At least 4.5:1 is needed so everyone can read it.")],
    [T("DHCP / IP ثابت", "DHCP / static IP"), T("دو روش گرفتن نشانی شبکه: خودکار از سرور شبکه (DHCP)، یا نشانی دستی که واحد شبکه می‌دهد.", "Two ways to get a network address: automatically from the network's server (DHCP), or a manual address the network team gives you.")],
    [T("دروازه (Gateway)", "Gateway"), T("دستگاهی (معمولاً روتر) که کیوسک از طریق آن به شبکه‌های دیگر می‌رسد؛ باید داخل همان زیرشبکه باشد.", "The device (usually a router) the kiosk reaches other networks through; it must be in the same subnet.")],
    [T("DNS", "DNS"), T("سروری که نام‌ها (مثل update.example.local) را به نشانی IP تبدیل می‌کند.", "The server that turns names (such as update.example.local) into IP addresses.")],
    [T("ماسک / طول پیشوند", "Subnet mask / prefix"), T("اندازه زیرشبکه؛ 24 همان 255.255.255.0 است.", "The size of the subnet; 24 is the same as 255.255.255.0.")],
    [T("پینگ و مسیریابی", "Ping and traceroute"), T("پینگ می‌پرسد «آنجا هستی؟»؛ مسیریابی نشان می‌دهد بسته از چه دستگاه‌هایی می‌گذرد و کجا گم می‌شود.", "Ping asks “are you there?”; traceroute shows which devices a packet passes and where it gets lost.")],
    [T("بازگشت خودکار", "Automatic undo"), T("اگر تغییر شبکه به‌موقع «نگه داشته» نشود، تنظیمات قبلی خودش برمی‌گردد تا کیوسک از دسترس خارج نماند.", "If a network change is not “kept” in time, the previous settings come back by themselves so the kiosk is never left unreachable.")],
    [T("ادمین محلی / ورود اضطراری", "Local admin / emergency sign-in"), T("حساب مدیری که روی خود کیوسک ساخته شده و بدون شبکه و سرور AD کار می‌کند؛ روی صفحه کیوسک همیشه می‌تواند وارد شود.", "An admin account made on the kiosk itself that works without the network or AD server; it can always sign in at the kiosk screen.")],
    [T("ترمینال (shell)", "Terminal (shell)"), T("خط فرمان لینوکس برای کارهای پیشرفته؛ در کیوسک فقط با اجازه root، روی صفحه خود کیوسک و با حساب لینوکس.", "The Linux command line for advanced work; on the kiosk only with root's permission, at the kiosk's own screen and with a Linux account.")],
    [T("الزامی / مشورتی", "Required / Advisory"), T("اگر موتور الزامی سالم نباشد انتقال‌ها متوقف می‌شوند؛ موتور مشورتی فقط نظر می‌دهد.", "If a required engine is not healthy transfers stop; an advisory engine only gives an opinion.")],
    [T("رأی سالم", "Clean verdict"), T("نتیجه یک موتور که می‌گوید فایل مشکلی ندارد. سیاست می‌گوید هر فایل چند رأی سالم لازم دارد.", "One engine's result saying the file is fine. The policy says how many each file needs.")],
    [T("الگوی پوشه", "Folder pattern"), T("قالب نام پوشه در مقصد، با {date}، {username}، {project} و {transfer_id}.", "The shape of the folder name at the destination, with {date}, {username}, {project} and {transfer_id}.")],
    [T("EICAR", "EICAR"), T("یک فایل آزمایشی بی‌خطر که همه آنتی‌ویروس‌ها باید آن را آلوده بشناسند.", "A harmless test file every antivirus should report as infected.")],
    [T("زنجیره ممیزی", "Audit chain"), T("هر رویداد به رویداد قبلی گره خورده است، پس تغییر یا پاک کردن یکی دیده می‌شود.", "Each event is linked to the one before it, so changing or removing one shows.")],
    [T("شبکه مدیریت", "Management network"), T("محدوده‌های IP که مدیران از آن‌ها می‌توانند وارد پنل مدیریت شوند؛ صفحه خود کیوسک همیشه مجاز است.", "The IP ranges administrators may open the admin panel from; the kiosk's own screen is always allowed.")],
    [T("SIEM", "SIEM"), T("سامانه مرکزی امنیت سازمان که رویدادها را جمع و تحلیل می‌کند.", "The company's central security system that collects and analyses events.")],
  ];

  window.KMGuideAdmin = {
    chapters: CHAPTERS,
    before: "problems",
    append: { problems: PROBLEMS },
    notes: NOTES,
    words: WORDS,
    quick: ["setup-install", "support", "system-console", "system-network", "system-tools", "roles", "users", "secure-storage-admin", "engines", "update-sources", "destinations", "policy", "branding", "search"],
  };
})();
