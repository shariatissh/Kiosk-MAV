/* Kiosk-MAV guide: every text in Persian and English (docs/GUIDE.md explains how to keep it up to date).
 *
 * Model (same logic as the 360 home guide): chapters hold sections; every section has a stable id, a title,
 * a one-line summary, numbered steps with the button names in **bold** exactly as on screen, an example with
 * invented people, "If something goes wrong" lines, keywords for search, and `where` (the screen the
 * "Open" button goes to, with the spot it lights up). `pages` ties a section to screens, so the "?" button
 * in the top bar opens the section of the screen the person is on:
 *   "login", "kiosk:1".."kiosk:5", "history", "mav" (2.5 web file check), "admin:<page>" or "admin:<page>:<tab>",
 *   and for a page of one installation role "<role>:<page>[:<tab>]" (role = kiosk | central | mav).
 * 2.5: `roles: [...]` on a chapter or section shows it only on installations of those roles (docs/GUIDE.md).
 * This file holds only what every user may read. Everything for administrators (admin chapters, admin
 * problems, "For administrators" notes on the sections below, admin words and admin quick links) lives in
 * backend/app/admin_guide.js, which the server sends only to a signed-in administrator
 * (GET /api/guide/admin.js). Never name an admin screen, setting, command or [[admin-section]] here:
 * a user must not learn from the guide what to change to get round a rule. Say "ask your administrator".
 * Section ids never change: they are linked from the app and from other sections ([[id]]).
 */
(function () {
  "use strict";
  const T = (fa, en) => ({ fa, en });

  const CHAPTERS = [
    /* ================================================================ start */
    {
      id: "start", icon: "book", color: "#1d5bd6", who: "all",
      title: T("شروع کار", "Getting started"),
      intro: T("کیوسک چه می‌کند، چطور وارد شوید و صفحه را برای خودتان راحت کنید.", "What the kiosk does, how to sign in and how to make the screen comfortable."),
      sections: [
        {
          id: "what-is", title: T("کیوسک چه کار می‌کند؟", "What does the kiosk do?"),
          summary: T("فایل‌های حافظه USB را با چند آنتی‌ویروس بررسی می‌کند و فقط فایل‌های سالم را به آرشیو می‌فرستد.", "It checks the files on a USB drive with several antivirus engines and sends only clean files to the archive."),
          pages: [],
          steps: [
            T("حافظه USB یا هارد بیرونی را به کیوسک وصل می‌کنید.", "You plug a USB stick or external disk into the kiosk."),
            T("کیوسک نوع واقعی هر فایل را می‌خواند؛ فایلی که اسمش عکس یا سند است ولی محتوایش چیز دیگری است «جعلی» شناخته می‌شود. در سندها (Word، Excel، PDF…) ماکرو و اسکریپت هم بررسی می‌شود.", "The kiosk reads what each file really is; a file named like a photo or document that contains something else is “disguised”. Documents (Word, Excel, PDF…) are also checked for macros and scripts."),
            T("هر فایل با همه آنتی‌ویروس‌های روشن بررسی می‌شود.", "Every file is checked by every active antivirus engine."),
            T("فایل‌های سالم بیت به بیت در مقصد کپی و با SHA-256 کنترل می‌شوند. فایل آلوده رمزنگاری‌شده در قرنطینه می‌ماند.", "Clean files are copied bit for bit to the destination and verified with SHA-256. Infected files stay encrypted in quarantine."),
            T("برای هر انتقال یک رسید با نتیجه تک‌تک فایل‌ها ثبت می‌شود.", "Every transfer gets a receipt with the result for each file."),
          ],
          tips: [T("نقش هر کاربر تعیین می‌کند چه فرمت‌هایی (عکس و ویدیو، اسناد اداری، متن و داده یا فرمت‌های اختصاصی سازمان)، چه حجمی و به کدام مقصد منتقل کند.", "Each user's role decides which formats (photos and video, office documents, text and data or the organisation's own formats), how much and to which destination.")],
          example: T("سارا احمدی، خبرنگار، بعد از مصاحبه کارت حافظه دوربین را با کارت‌خوان USB به کیوسک می‌زند. هشت دقیقه بعد ۲۴۰ فایل ویدیو و عکس در پوشه «مصاحبه وزیر» آرشیو است و سارا رسیدش را در «انتقال‌های من» می‌بیند.",
            "Sara Ahmadi, a reporter, plugs her camera card into the kiosk with a USB reader after an interview. Eight minutes later 240 video and photo files are in the archive folder “Minister interview”, and Sara sees the receipt in “My transfers”."),
          keywords: T("معرفی کیوسک آنتی ویروس اسکن usb آرشیو", "about intro antivirus scan usb archive kiosk"),
        },
        {
          id: "guide-use", title: T("از این راهنما چطور استفاده کنم؟", "How do I use this guide?"),
          summary: T("دکمه ؟ راهنمای همان صفحه را باز می‌کند، و «برو به این صفحه» شما را به جای درست می‌برد.", "The ? button opens the guide for the screen you are on, and “Go to this screen” takes you to the right place."),
          shots: [{ img: "guide-home", cap: T("صفحه اول راهنما: جستجو، «چطور…» و فصل‌ها.", "The guide's first page: search, “How do I…” and the chapters.") }],
          pages: [],
          steps: [
            T("در هر صفحه دکمه **؟** بالای صفحه را بزنید؛ بخشی از راهنما که درباره همان صفحه است باز می‌شود.", "On any screen, tap **?** at the top; the part of the guide about that screen opens."),
            T("در صفحه اول راهنما، کار موردنظرتان را در جستجو بنویسید، مثلاً «فرمت» یا «رمز».", "On the guide's first page, type what you want to do in the search, for example “format” or “password”."),
            T("در هر بخش، **برو به این صفحه** را بزنید؛ صفحه مربوط باز می‌شود و جای دقیق آن برای لحظه‌ای روشن می‌شود.", "In a section, tap **Go to this screen**; that screen opens and the exact spot lights up for a moment."),
            T("با **بازگشت به راهنما** که پایین صفحه ظاهر می‌شود، به همان بخش برمی‌گردید.", "Tap **Back to the guide** at the bottom of the screen to return to the same section."),
          ],
          tips: [T("در هر بخش یک مثال واقعی و قسمت «اگر چیزی درست کار نکرد» هست.", "Every section has a real example and an “If something goes wrong” part."),
            T("در بسیاری از بخش‌ها تصویر همان صفحه آمده است؛ روی تصویر بزنید تا بزرگ شود و با **×** آن را ببندید.", "Many sections show a picture of the screen; tap the picture to see it larger and close it with **×**.")],
          example: T("سارا احمدی در قدم «فایل‌ها» است و نمی‌داند فایل mov او مجاز است یا نه. دکمه ؟ را می‌زند و بخش «قدم ۲: انتخاب فایل‌ها» باز می‌شود که می‌گوید فهرست فرمت‌های مجاز کجاست.",
            "Sara Ahmadi is on the “Files” step and doesn't know whether her mov file is allowed. She taps ? and “Step 2: Choosing the files” opens and tells her where the list of allowed formats is."),
          keywords: T("راهنما کمک آموزش علامت سوال جستجو", "help guide manual question mark how search"),
        },
        {
          id: "sign-in", title: T("ورود به کیوسک", "Signing in"),
          summary: T("با نام کاربری و رمز، حساب سازمانی (Active Directory) یا دکمه ورود سازمانی (SSO) وارد شوید.", "Sign in with your user name and password, your company account (Active Directory) or the company sign-in (SSO) button."),
          shots: [{ img: "login", cap: T("صفحه ورود: نام کاربری و رمز خود را بنویسید.", "The sign-in screen: type your user name and password.") }],
          pages: ["login"], where: { view: "login", spot: "#login-username" },
          steps: [
            T("در **نام کاربری** نام خودتان را بنویسید (همان نامی که مدیر سیستم داده یا نام کاربری شبکه سازمان).", "Type your name in **User name** (the one your administrator gave you, or your company network user name)."),
            T("در **رمز عبور** رمزتان را بنویسید و **ورود** را بزنید.", "Type your password in **Password** and tap **Sign in**."),
            T("اگر ورود دومرحله‌ای دارید، خانه **کد تأیید دومرحله‌ای** ظاهر می‌شود؛ کد ۶ رقمی برنامه گوشی را بنویسید و دوباره **ورود** را بزنید.", "If you use two-step sign-in, the **Two-step code** field appears; type the 6-digit code from your phone app and tap **Sign in** again."),
            T("اگر سازمان ورود سازمانی دارد، به‌جای رمز، دکمه زیر **یا** را بزنید (مثلاً **ورود سازمانی (SSO)**).", "If your company has single sign-on, tap the button under **or** instead (for example **Company sign-in (SSO)**)."),
          ],
          tips: [
            T("در **روش ورود** (اگر دیده شود) می‌توانید حساب محلی یا Active Directory را انتخاب کنید؛ **خودکار** معمولاً کافی است.", "Under **Sign-in method** (when shown) you can pick a local or Active Directory account; **Automatic** is usually enough."),
            T("روی کیوسک مشترک، کار که تمام شد حتماً از منوی نام خودتان **خروج** را بزنید.", "On a shared kiosk, always tap **Sign out** in the menu under your name when you are done."),
          ],
          example: T("سارا نام کاربری شبکه‌اش «s.ahmadi» و رمز همیشگی‌اش را می‌نویسد. چون ورود دومرحله‌ای دارد، کد ۴۸۲۹۱۷ را از برنامه گوشی وارد می‌کند و صفحه «حافظه را به کیوسک وصل کنید» باز می‌شود.",
            "Sara types her network user name “s.ahmadi” and her usual password. Because she uses two-step sign-in, she enters 482917 from her phone app, and “Plug in your drive” opens."),
          trouble: [
            [T("«نام کاربری یا رمز عبور درست نیست.»", "“Wrong user name or password.”"), T("حروف بزرگ و کوچک و زبان صفحه‌کلید را بررسی کنید. رمز همیشه با حروف انگلیسی است.", "Check upper and lower case and the keyboard language. Passwords are typed in Latin letters.")],
            [T("«به‌خاطر چند تلاش ناموفق، ورود چند دقیقه قفل است.»", "“Too many failed attempts. Try again in a few minutes.”"), T("چند دقیقه صبر کنید. اگر رمز را فراموش کرده‌اید، از مدیر سیستم بخواهید یک رمز تازه برایتان بگذارد.", "Wait a few minutes. If you forgot the password, ask your administrator to set a new one for you.")],
          ],
          keywords: T("ورود لاگین رمز نام کاربری sso اکتیو دایرکتوری ldap کد دومرحله ای قفل", "login sign in password username sso active directory ldap two-step code locked"),
        },
        {
          id: "password", title: T("تغییر رمز و ورود دومرحله‌ای", "Changing your password and two-step sign-in"),
          summary: T("رمز حساب محلی را از منوی نام خودتان عوض کنید و برای امنیت بیشتر ورود دومرحله‌ای را روشن کنید.", "Change a local account's password from the menu under your name, and turn on two-step sign-in for more safety."),
          pages: [],
          steps: [
            T("بالای صفحه روی نام خودتان بزنید.", "Tap your name at the top of the screen."),
            T("**تغییر رمز عبور** را بزنید، رمز فعلی و دو بار رمز تازه را بنویسید و ذخیره کنید.", "Tap **Change password**, type the current password and the new one twice, and save."),
            T("برای ورود دومرحله‌ای **فعال‌سازی ورود دومرحله‌ای** را بزنید. یک کد QR روی صفحه ظاهر می‌شود.", "For two-step sign-in tap **Turn on two-step sign-in**. A QR code appears on the screen."),
            T("در برنامه تأیید هویت گوشی (Google Authenticator، Microsoft Authenticator یا هر برنامه TOTP) «افزودن حساب» و بعد اسکن کد QR را بزنید و دوربین را روی کد بگیرید.", "In an authenticator app on your phone (Google Authenticator, Microsoft Authenticator or any TOTP app) choose “Add account”, then scan a QR code, and point the camera at the code."),
            T("کد ۶ رقمی‌ای را که برنامه نشان می‌دهد در خانه پایین بنویسید و **فعال کن** را بزنید.", "Type the 6-digit code the app shows in the box below and tap **Turn on**."),
          ],
          tips: [
            T("رمز تازه: دست‌کم ۱۲ حرف، با سه نوع از حروف کوچک، بزرگ، عدد و نماد، و متفاوت با نام کاربری.", "New password: at least 12 characters using three of lower case, upper case, digits and symbols, and not the user name."),
            T("اگر بار اول با رمزی که مدیر داده وارد شوید، کیوسک پیش از هر کاری رمز تازه می‌خواهد.", "When you first sign in with a password your administrator gave you, the kiosk asks for a new one before anything else."),
            T("حساب‌های Active Directory و SSO رمزشان را در سیستم سازمان عوض می‌کنند، نه اینجا.", "Active Directory and SSO accounts change their password in the company system, not here."),
          ],
          example: T("رضا برای سارا حساب محلی با رمز موقت «Kiosk-Start-2026» ساخته است. سارا بار اول که وارد می‌شود، رمز «Mosahebe#Vazir7» را انتخاب می‌کند و بعد ورود دومرحله‌ای را با گوشی‌اش روشن می‌کند.",
            "Reza created a local account for Sara with the temporary password “Kiosk-Start-2026”. The first time she signs in she picks “Interview#Minister7”, then turns on two-step sign-in with her phone."),
          trouble: [
            [T("«تکرار رمز با رمز تازه یکی نیست.»", "“The two new passwords are different.”"), T("رمز تازه را دوباره با دقت در هر دو خانه بنویسید.", "Type the new password again carefully in both fields.")],
            [T("گوشی با برنامه تأیید هویت گم شده.", "I lost the phone with the authenticator app."), T("از مدیر سیستم بخواهید ورود دومرحله‌ای حسابتان را بازنشانی کند.", "Ask your administrator to reset two-step sign-in for your account.")],
            [T("دوربین گوشی کد QR را نمی‌خواند.", "The phone camera does not read the QR code."), T("صفحه را روشن‌تر کنید و گوشی را کمی دورتر نگه دارید. اگر نشد، **دوربین ندارید؟ کلید را دستی وارد کنید** را بزنید و آن کلید ۳۲ حرفی را در برنامه بنویسید (گزینه «وارد کردن کلید»).", "Make the screen brighter and hold the phone a little further away. If it still fails, tap **No camera? Type the key instead** and type that 32-character key in the app (its “Enter a setup key” option).")],
            [T("«کد نادرست است» با اینکه کد را درست زدم.", "“Invalid code” although I typed it right."), T("ساعت گوشی باید خودکار (از شبکه) تنظیم باشد؛ کد هر ۳۰ ثانیه عوض می‌شود، کد تازه را بزنید.", "The phone's clock must be set automatically (from the network); the code changes every 30 seconds, so type the new one.")],
          ],
          keywords: T("تغییر رمز پسورد دو مرحله ای totp گوگل آتنتیکیتور امنیت کد qr کیو آر اسکن دوربین", "change password two-step 2fa totp authenticator security qr code scan camera"),
        },
        {
          id: "setup-start", title: T("راه‌اندازی اولیه کیوسک: شروع", "First-run setup of the kiosk: getting started"),
          summary: T("کیوسک تازه‌نصب پیش از اولین ورود، صفحه «راه‌اندازی اولیه» را نشان می‌دهد: کد راه‌اندازی و ساختن مدیر اصلی.", "A freshly installed kiosk shows the “first-run setup” screen before anyone signs in: the setup code and creating the first administrator."),
          pages: ["setup:welcome", "setup:admin", "setup"], where: { view: "setup", step: "welcome", spot: "#su-code" },
          steps: [
            T("نشانی کیوسک را که نصب‌کننده در پایان نصب چاپ کرده (مثل https://192.168.10.20/) در مرورگر رایانه‌ای در همان شبکه باز کنید، یا از صفحه خود کیوسک استفاده کنید. هشدار گواهی را یک بار بپذیرید.", "Open the kiosk address the installer printed at the end (such as https://192.168.10.20/) in a browser on a computer in the same network, or use the kiosk's own screen. Accept the certificate warning once."),
            T("در **خوش آمدید** زبان را انتخاب کنید و **کد راه‌اندازی** ۱۶ حرفی را که نصب‌کننده چاپ کرده بنویسید (خط تیره و حروف کوچک و بزرگ مهم نیست) و **ادامه** را بزنید.", "In **Welcome** choose the language, type the 16-character **Setup code** the installer printed (dashes and upper or lower case do not matter) and tap **Continue**."),
            T("در **مدیر اصلی** نام کاربری، نام نمایشی و دو بار رمز را بنویسید. فهرست زیر رمز، شرط‌هایی را که هنوز برآورده نشده‌اند قرمز نشان می‌دهد.", "In **First administrator** type the user name, display name and the password twice. The list under the password shows in red the rules not met yet."),
            T("در **شبکه مدیریت** شبکه رایانه‌ای که با آن کار می‌کنید از پیش نوشته شده؛ آن را نگه دارید و اگر لازم است شبکه‌های دیگر را با ویرگول اضافه کنید.", "Under **Management network** the network of the computer you are using is filled in; keep it, and add other networks separated by commas if needed."),
            T("**ساختن مدیر و ادامه** را بزنید. از اینجا به بعد با همین حساب وارد شده‌اید و گام‌های بعدی (ورود دومرحله‌ای با کد QR و بقیه) در همین صفحه ادامه پیدا می‌کنند.", "Tap **Create administrator and continue**. From here on you are signed in with this account, and the next steps (two-step sign-in with a QR code and the rest) continue on the same screen."),
          ],
          tips: [
            T("کد راه‌اندازی فقط یک بار و تا ۷۲ ساعت کار می‌کند و پس از ۱۰ تلاش اشتباه باطل می‌شود. کسی که کیوسک را نصب کرده می‌تواند روی خود کیوسک کد تازه بگیرد.", "The setup code works once and for 72 hours, and is cancelled after 10 wrong tries. Whoever installed the kiosk can get a new one on the kiosk itself."),
            T("وقتی مدیر اصلی ساخته شد، این صفحه عمومی برای همیشه بسته می‌شود؛ دیگر هیچ‌کس با کد نمی‌تواند مدیر بسازد.", "Once the first administrator exists this public screen closes for good; nobody can create an administrator with a code any more."),
            T("تا راه‌اندازی تمام نشده، صفحه ورود پیام «راه‌اندازی کیوسک هنوز تمام نشده» را نشان می‌دهد و فقط مدیر می‌تواند وارد شود.", "Until setup is finished the sign-in screen says “The kiosk is still being set up” and only the administrator can sign in."),
          ],
          example: T("مهندس شبکه کیوسک را نصب کرد و کد DCE3-UYPX-SDJF-HGPA را به رضا داد. رضا از رایانه‌اش در شبکه 192.168.10.0/24 نشانی کیوسک را باز کرد، کد را زد، مدیر «reza.admin» را با رمز «Kiosk#Archive-2026» ساخت و به گام ورود دومرحله‌ای رسید.", "The network engineer installed the kiosk and gave Reza the code DCE3-UYPX-SDJF-HGPA. From his computer in 192.168.10.0/24 Reza opened the kiosk address, typed the code, created the administrator “reza.admin” with the password “Kiosk#Archive-2026” and reached the two-step sign-in step."),
          trouble: [
            [T("«کد درست نیست. … تلاش دیگر باقی است.»", "“Wrong code. … tries left.”"), T("کد را دوباره با دقت بنویسید؛ در کد حرف O و I و رقم 0 و 1 وجود ندارد.", "Type the code again carefully; codes never contain the letters O and I or the digits 0 and 1.")],
            [T("«کد راه‌اندازی معتبری وجود ندارد»", "“There is no valid setup code”"), T("کد استفاده شده، منقضی شده یا باطل شده است. از کسی که کیوسک را نصب کرده بخواهید کد تازه بگیرد؛ فرمانش روی همین صفحه نوشته شده است.", "The code was used, expired or cancelled. Ask whoever installed the kiosk for a new one; the command is shown on this screen.")],
            [T("«شبکه‌های مدیریت باید این رایانه را شامل شوند…»", "“The management networks must include this computer…”"), T("شبکه رایانه خودتان را از خانه **شبکه مدیریت** پاک نکنید (یا نشانی رایانه را مثل 192.168.10.7 اضافه کنید).", "Do not remove your own computer's network from **Management network** (or add the computer's address, such as 192.168.10.7).")],
            [T("«مدیر از قبل وجود دارد. وارد شوید.»", "“An administrator already exists. Sign in.”"), T("مدیر اصلی قبلاً ساخته شده؛ با همان حساب در صفحه ورود وارد شوید تا راه‌اندازی ادامه پیدا کند.", "The first administrator already exists; sign in with that account on the sign-in screen to continue setup.")],
          ],
          keywords: T("راه اندازی اولیه نصب کد راه اندازی ستاپ ویزارد مدیر اصلی اولین بار کیوسک تازه", "first run setup install setup code wizard first administrator new kiosk"),
        },
        {
          id: "touch", title: T("حالت لمسی و صفحه‌کلید روی صفحه", "Touch mode and the on-screen keyboard"),
          summary: T("دکمه دست بالای صفحه همه دکمه‌ها را بزرگ‌تر می‌کند و برای هر خانه متنی صفحه‌کلید روی صفحه باز می‌کند.", "The hand button at the top makes every button bigger and opens an on-screen keyboard for every text field."),
          pages: [],
          steps: [
            T("بالای صفحه دکمه **حالت لمسی** (شکل دست) را بزنید. وقتی روشن است، آبی می‌شود.", "Tap the **Touch mode** button (a hand) at the top. It turns blue while it is on."),
            T("روی هر خانه متنی بزنید؛ صفحه‌کلید پایین صفحه باز می‌شود. **EN / فا** زبان را عوض می‌کند و **⇧** حروف بزرگ انگلیسی می‌دهد.", "Tap any text field; the keyboard opens at the bottom. **EN / فا** switches the language and **⇧** gives capital Latin letters."),
            T("**↵** به خانه خالی بعدی می‌رود (مثلاً از نام کاربری به رمز) و در خانه آخر فرم را می‌فرستد.", "**↵** moves to the next empty field (for example from user name to password) and submits on the last one."),
            T("برای خاموش کردن، همان دکمه دست را دوباره بزنید.", "To turn it off, tap the hand button again."),
          ],
          tips: [
            T("انتخاب شما فقط برای همین نشست است؛ با بستن مرورگر یا بارگذاری دوباره، کیوسک به حالت پیش‌فرض برمی‌گردد.", "Your choice lasts for this session only; when the browser is closed or reloaded, the kiosk goes back to its default."),
            T("برای رمزها و نام کاربری، صفحه‌کلید خودبه‌خود انگلیسی باز می‌شود.", "For passwords and user names the keyboard opens in English by itself."),
          ],
          example: T("کیوسک خبرگزاری یک نمایشگر لمسی دیواری دارد. مریم توکلی، تصویربردار، دستکش به دست دارد؛ دکمه دست را می‌زند، دکمه‌ها بزرگ می‌شوند و نام کاربری‌اش را با صفحه‌کلید روی صفحه می‌نویسد.",
            "The newsroom kiosk has a wall-mounted touch screen. Maryam Tavakoli, a camera operator, is wearing gloves; she taps the hand button, the buttons grow, and she types her user name on the on-screen keyboard."),
          trouble: [
            [T("صفحه‌کلید روی دکمه **ورود** افتاده.", "The keyboard covers the **Sign in** button."), T("**↵** را بزنید تا فرم فرستاده شود، یا صفحه را کمی بالا بکشید.", "Tap **↵** to submit, or scroll the page up a little.")],
            [T("صفحه‌کلید باز نمی‌شود.", "The keyboard doesn't open."), T("مطمئن شوید دکمه دست آبی است، بعد دوباره روی خانه بزنید.", "Make sure the hand button is blue, then tap the field again.")],
          ],
          keywords: T("لمسی تاچ صفحه کلید مجازی دکمه بزرگ کیوسک دیواری دست", "touch screen on-screen keyboard osk bigger buttons kiosk hand"),
        },
        {
          id: "look", title: T("زبان، ظاهر روشن و تیره", "Language, light and dark look"),
          summary: T("فارسی یا انگلیسی و ظاهر روشن یا تیره را از نوار بالا انتخاب کنید.", "Pick Persian or English and a light or dark look from the top bar."),
          pages: [],
          steps: [
            T("در نوار بالا **فا** یا **EN** را بزنید.", "Tap **فا** or **EN** in the top bar."),
            T("دکمه ماه یا خورشید ظاهر تیره یا روشن را انتخاب می‌کند.", "The moon or sun button picks the dark or light look."),
            T("روی گوشی، و برای مدیران همیشه، این دو گزینه در منوی نام شما (بالای صفحه) هستند.", "On a phone, and always for administrators, both options are in the menu under your name (top of the screen)."),
          ],
          tips: [T("هر دو انتخاب فقط برای همین نشست است؛ نفر بعدی کیوسک را با زبان و ظاهر پیش‌فرض سازمان می‌بیند.", "Both choices last for this session only; the next person sees the kiosk in the organisation's default language and look.")],
          example: T("جان، همکار خارجی، روی کیوسک EN را می‌زند و همه صفحه‌ها چپ‌به‌راست و انگلیسی می‌شوند.", "John, a foreign colleague, taps EN on the kiosk and every screen turns English, left to right."),
          keywords: T("زبان انگلیسی فارسی تیره روشن دارک تم", "language english persian farsi dark light theme"),
        },
        {
          id: "idle", title: T("خروج خودکار و کیوسک مشترک", "Automatic sign-out on a shared kiosk"),
          summary: T("اگر چند دقیقه کاری نکنید، کیوسک برای امنیت شما را خارج می‌کند؛ وسط انتقال هرگز.", "If you do nothing for a few minutes, the kiosk signs you out for safety; never during a transfer."),
          pages: [],
          steps: [
            T("سی ثانیه پیش از خروج پیام «به‌خاطر عدم فعالیت تا ۳۰ ثانیه دیگر خارج می‌شوید» می‌آید؛ هر جای صفحه بزنید تا بمانید.", "Thirty seconds before, “Signing out in 30 seconds because of inactivity” appears; tap anywhere to stay."),
            T("بعد از خروج، صفحه، پنجره‌ها و اطلاعات نشست شما پاک می‌شوند تا نفر بعدی چیزی نبیند.", "After sign-out the screen, sheets and session data are wiped so the next person sees nothing."),
          ],
          tips: [T("مدت بی‌کاری را سازمان شما تعیین کرده است؛ اگر برای کارتان کوتاه است، به مدیر سیستم بگویید.", "Your organisation sets how long the kiosk waits; if it is too short for your work, tell your administrator.")],
          example: T("سارا انتقال را شروع می‌کند و برای قهوه می‌رود. انتقال ۲۰ دقیقه طول می‌کشد و او خارج نمی‌شود؛ ده دقیقه بعد از پایان، کیوسک خودش خارج می‌شود.", "Sara starts a transfer and goes for coffee. The transfer takes 20 minutes and she is not signed out; ten minutes after it ends, the kiosk signs her out."),
          keywords: T("خروج خودکار بی کاری تایم اوت نشست امنیت مشترک", "idle timeout automatic sign out session shared security"),
        },
      ],
    },

    /* ================================================================ transfer */
    {
      id: "transfer", icon: "usb", color: "#059669", who: "all", roles: ["kiosk"],
      title: T("انتقال فایل، قدم به قدم", "Transferring files, step by step"),
      intro: T("پنج قدم: حافظه، فایل‌ها، مقصد، بررسی، و اسکن و انتقال. هر قدم فقط یک سؤال می‌پرسد.", "Five steps: drive, files, destination, review, and scan & transfer. Each step asks one question."),
      sections: [
        {
          id: "flow", title: T("پنج قدم در یک نگاه", "The five steps at a glance"),
          summary: T("نوار بالای صفحه نشان می‌دهد کجای کار هستید؛ دکمه اصلی همیشه پایین صفحه است.", "The bar at the top shows where you are; the main button is always at the bottom."),
          pages: ["kiosk"], where: { view: "kiosk" },
          steps: [
            T("**حافظه**: حافظه را وصل کنید و رویش بزنید ([[step-drive]]).", "**Drive**: plug in the drive and tap it ([[step-drive]])."),
            T("**فایل‌ها**: همه فایل‌های مجاز یا فقط پوشه‌ها و فایل‌های مشخص ([[step-files]]).", "**Files**: all allowed files, or only chosen folders and files ([[step-files]])."),
            T("**مقصد**: نام پروژه و جایی که فایل‌ها می‌روند ([[step-dest]]).", "**Destination**: a project name and where the files go ([[step-dest]])."),
            T("**بررسی**: کیوسک نوع واقعی فایل‌ها را می‌خواند و فهرست نهایی را نشان می‌دهد ([[step-review]]).", "**Review**: the kiosk reads what the files really are and shows the final list ([[step-review]])."),
            T("**اسکن و انتقال**: آنتی‌ویروس‌ها فایل‌ها را بررسی می‌کنند و فایل‌های سالم کپی می‌شوند ([[step-run]]).", "**Scan & transfer**: the engines check the files and clean files are copied ([[step-run]])."),
          ],
          tips: [T("با دکمه برگشت کنار دکمه اصلی (پایین صفحه) به قدم قبل برمی‌گردید؛ چیزی که انتخاب کرده‌اید می‌ماند.", "The back button next to the main button (at the bottom) returns to the previous step; your choices are kept.")],
          example: T("سارا: حافظه «SanDisk 64GB» ← همه فایل‌های مجاز ← پروژه «مصاحبه وزیر» به «آرشیو خبر» ← ۲۴۰ فایل آماده ← شروع اسکن و انتقال.", "Sara: drive “SanDisk 64GB” → All allowed files → project “Minister interview” to “News archive” → 240 files ready → Scan and transfer."),
          keywords: T("مراحل قدم ها روند انتقال شروع", "steps flow how to transfer start"),
        },
        {
          id: "step-drive", title: T("قدم ۱: وصل کردن حافظه", "Step 1: Plugging in the drive"),
          summary: T("فلش، هارد یا SSD اکسترنال، یا کارت حافظه را وصل کنید؛ خودش در صفحه ظاهر می‌شود.", "Plug in a USB stick, an external disk or SSD, or a memory card; it appears on the screen by itself."),
          shots: [{ img: "kiosk-1", cap: T("قدم ۱: حافظه وصل‌شده پیدا شده؛ روی آن بزنید.", "Step 1: the drive you plugged in was found; tap it.") }],
          pages: ["kiosk:1"], where: { view: "kiosk" },
          steps: [
            T("حافظه را وصل کنید: فلش USB، هارد یا SSD اکسترنال، NVMe در قاب USB، یا کارت حافظه دوربین با کارت‌خوان. صفحه **حافظه را به کیوسک وصل کنید** هر چند ثانیه خودش دوباره نگاه می‌کند.", "Plug in the drive: a USB stick, an external hard disk or SSD, an NVMe in a USB enclosure, or a camera card in a card reader. The **Plug in your drive** screen looks again every few seconds by itself."),
            T("وقتی **حافظه شما پیدا شد** آمد، روی کارت حافظه بزنید. زیر نام، نوع حافظه، قالب آن (مثلاً APFS مک یا NTFS ویندوز) و حجمش نوشته شده است.", "When **Your drive is here** appears, tap the drive's card. Under the name you see the kind of drive, its format (for example Mac APFS or Windows NTFS) and its size."),
            T("اگر چند حافظه وصل است، یا حافظه چند بخش (پارتیشن) دارد، صفحه **کدام حافظه؟** را نشان می‌دهد. بخش‌های یک حافظه زیر نام همان حافظه کنار هم می‌آیند؛ همان را که فایل‌هایتان رویش است بزنید.", "With several drives, or a drive with several parts (partitions), the screen shows **Which drive?**. The parts of one drive are listed together under its name; tap the one your files are on."),
            T("اگر کنار حافظه قفل و **رمزگذاری‌شده؛ برای باز کردن بزنید** آمد، رویش بزنید و رمز را وارد کنید ([[unlock-drive]]).", "If the drive shows a lock and **Encrypted. Tap to unlock**, tap it and enter the password ([[unlock-drive]])."),
          ],
          tips: [
            T("**جدا کردن** کنار هر حافظه، آن را امن جدا می‌کند تا فایل‌ها خراب نشوند.", "**Eject** next to a drive removes it safely so no file is damaged."),
            T("کیوسک حافظه را فقط‌خواندنی باز می‌کند؛ هیچ فایلی روی حافظه شما تغییر نمی‌کند، حتی حافظه‌های مک و ویندوز.", "The kiosk opens the drive read-only; nothing on your drive is changed, Mac and Windows drives included."),
            T("بخشی که کم‌رنگ است و دلیلش زیرش نوشته شده (مثلاً «فایل‌سیستمی پیدا نشد») قابل خواندن نیست. فهرست حافظه‌هایی که کیوسک می‌خواند در [[drives-supported]] است.", "A greyed-out part with a reason under it (for example “No file system found”) cannot be read. The drives the kiosk reads are listed in [[drives-supported]]."),
            T("حافظه امن سازمانی (با نشان سپر و «فقط مقصد است») هم در فهرست دیده می‌شود ولی انتخاب نمی‌شود؛ فایل‌ها از حافظه خودتان خوانده و در قدم ۳ روی آن نوشته می‌شوند ([[secure-storage]]).", "A secure org drive (with a shield and “It is a destination only”) is listed too but cannot be picked; files are read from your own drive and written to it in step 3 ([[secure-storage]])."),
          ],
          example: T("سارا کارت CFexpress دوربین را در کارت‌خوان می‌گذارد و وصل می‌کند؛ بعد از دو ثانیه «EOS_DIGITAL، کارت حافظه · exFAT · ۱۲۸ گیگابایت» ظاهر می‌شود. رویش می‌زند و ادامه.", "Sara puts the camera's CFexpress card in the reader and plugs it in; after two seconds “EOS_DIGITAL, Memory card · exFAT · 128 GB” appears. She taps it and continues."),
          trouble: [
            [T("صفحه **انتقال فعلاً ممکن نیست** آمده.", "The **Transfers are paused** screen appears."), T("آنتی‌ویروس‌های کیوسک آماده نیستند. صفحه هر ۳۰ ثانیه خودش دوباره بررسی می‌کند؛ به مدیر سیستم خبر دهید ([[p-paused]]).", "The kiosk's engines are not ready. The screen checks again every 30 seconds by itself; tell your administrator ([[p-paused]]).")],
            [T("حافظه ظاهر نمی‌شود.", "The drive doesn't appear."), T("درگاه دیگری را امتحان کنید و [[p-no-drive]] را ببینید.", "Try another port and see [[p-no-drive]].")],
            [T("بخشی از حافظه کم‌رنگ است.", "A part of the drive is greyed out."), T("دلیلش زیر همان بخش نوشته شده است. [[p-drive-unreadable]] را ببینید.", "The reason is written under it. See [[p-drive-unreadable]].")],
          ],
          keywords: T("وصل کردن حافظه فلش usb هارد اس اس دی ssd nvme کارت خوان کارت حافظه دوربین sd cfexpress پارتیشن جدا کردن eject", "plug drive usb stick flash disk ssd nvme card reader memory card camera sd cfexpress partition eject"),
        },
        {
          id: "drives-supported", title: T("چه حافظه‌هایی را می‌توانم وصل کنم؟", "Which drives can I plug in?"),
          summary: T("تقریباً هر حافظه بیرونی، با قالب مک، ویندوز یا لینوکس؛ همه فقط‌خواندنی باز می‌شوند.", "Almost any external drive, formatted on a Mac, Windows or Linux; all open read-only."),
          pages: [], where: { view: "kiosk" },
          steps: [
            T("نوع حافظه: فلش USB، هارد اکسترنال (قدیمی یا جدید)، SSD اکسترنال، NVMe در قاب USB، کارت‌خوان با کارت‌های SD و microSD و CFexpress و CFast و XQD و CompactFlash، و دیسک داده CD/DVD/Blu-ray.", "Kinds of drive: USB sticks, external hard disks (old or new), external SSDs, NVMe in a USB enclosure, card readers with SD, microSD, CFexpress, CFast, XQD and CompactFlash cards, and CD/DVD/Blu-ray data discs."),
            T("قالب ویندوز: NTFS، exFAT و FAT32. حافظه BitLocker با رمز یا کلید بازیابی باز می‌شود ([[unlock-drive]]).", "Windows formats: NTFS, exFAT and FAT32. A BitLocker drive opens with its password or recovery key ([[unlock-drive]])."),
            T("قالب مک: APFS (مک‌های امروزی)، Mac OS Extended یا HFS+ (مک‌های قدیمی‌تر) و exFAT. APFS رمزگذاری‌شده با FileVault با رمزش باز می‌شود.", "Mac formats: APFS (today's Macs), Mac OS Extended or HFS+ (older Macs) and exFAT. An APFS drive encrypted with FileVault opens with its password."),
            T("قالب لینوکس: ext4، XFS و Btrfs، و LUKS رمزگذاری‌شده با رمزش.", "Linux formats: ext4, XFS and Btrfs, and encrypted LUKS with its password."),
          ],
          tips: [
            T("فایل‌های سیستمی مک و ویندوز (.DS_Store، ._ ، .Trashes، $RECYCLE.BIN، فایل‌های فهرست دوربین و مانند آن‌ها) خودکار کنار گذاشته می‌شوند و جزو فایل‌های شما شمرده نمی‌شوند.", "Mac and Windows system files (.DS_Store, ._ files, .Trashes, $RECYCLE.BIN, camera index files and the like) are left out by themselves and are not counted as your files."),
            T("بخش‌های مخفی (EFI، بازیابی، بوت مک) نشان داده نمی‌شوند؛ فقط بخشی که فایل‌های شما رویش است دیده می‌شود.", "Hidden parts (EFI, recovery, Mac boot) are not shown; you only see the part your files are on."),
            T("NVMe تاندربولت یا USB4 برای امنیت پیش‌فرض خاموش است چون به حافظه کیوسک دسترسی مستقیم دارد؛ همان NVMe در قاب USB همیشه کار می‌کند. اگر لازمش دارید، از مدیر سیستم بپرسید.", "Thunderbolt or USB4 NVMe is off by default for security, because it gets direct access to the kiosk's memory; the same NVMe in a USB enclosure always works. If you need it, ask your administrator."),
          ],
          example: T("سارا یک SSD سامسونگ T7 دارد که روی مک با APFS قالب خورده و یک هارد قدیمی WD با NTFS ویندوز. هر دو را وصل می‌کند؛ هر دو با نوع و قالبشان در صفحه می‌آیند و فایل‌هایشان خوانده می‌شود.", "Sara has a Samsung T7 SSD formatted APFS on a Mac and an old WD hard disk with Windows NTFS. She plugs in both; both appear with their kind and format and their files can be read."),
          trouble: [
            [T("«فایل‌سیستم … پشتیبانی نمی‌شود»", "“File system … is not supported”"), T("[[p-drive-unreadable]] را ببینید.", "See [[p-drive-unreadable]].")],
          ],
          keywords: T("مک ویندوز apfs hfs ntfs exfat fat32 ext4 bitlocker filevault luks قالب فرمت حافظه پشتیبانی کارت حافظه دوربین cfexpress dvd", "mac windows apfs hfs ntfs exfat fat32 ext4 bitlocker filevault luks format file system supported camera card cfexpress dvd"),
        },
        {
          id: "unlock-drive", title: T("باز کردن حافظه رمزگذاری‌شده (BitLocker، FileVault)", "Opening an encrypted drive (BitLocker, FileVault)"),
          summary: T("رمز حافظه یا کلید بازیابی BitLocker را یک بار وارد کنید؛ حافظه فقط‌خواندنی باز می‌شود و رمز ذخیره نمی‌شود.", "Enter the drive's password or BitLocker recovery key once; the drive opens read-only and the password is not stored."),
          pages: [], where: { view: "kiosk" },
          steps: [
            T("روی حافظه‌ای که قفل دارد و **رمزگذاری‌شده؛ برای باز کردن بزنید** نوشته، بزنید.", "Tap the drive with the lock that says **Encrypted. Tap to unlock**."),
            T("در پنجره **باز کردن قفل حافظه**، رمز را بنویسید. برای BitLocker می‌توانید به جای رمز، کلید بازیابی ۴۸ رقمی را با یا بدون خط تیره بنویسید.", "In **Unlock the drive**, type the password. For BitLocker you can type the 48-digit recovery key instead, with or without dashes."),
            T("**باز کردن** را بزنید. حافظه باز می‌شود و قدم ۲ (انتخاب فایل‌ها) می‌آید.", "Tap **Unlock**. The drive opens and step 2 (choosing files) appears."),
          ],
          tips: [
            T("رمز فقط برای همین یک بار به کار می‌رود؛ در هیچ گزارش یا فایلی نوشته نمی‌شود. با جدا کردن حافظه، دوباره قفل می‌شود.", "The password is used only this once; it is never written to a report or file. When the drive is ejected it is locked again."),
            T("پنج بار رمز اشتباه، حافظه را ۱۵ دقیقه قفل می‌کند و مدیر سیستم در رویدادها می‌بیند.", "Five wrong passwords lock the drive for 15 minutes, and the administrator sees it in the events."),
            T("کلید بازیابی BitLocker معمولاً در حساب مایکروسافت صاحب حافظه (account.microsoft.com/devicerecoverykey)، در فایل یا برگه‌ای که هنگام روشن کردن BitLocker ذخیره شد، یا نزد واحد IT است.", "The BitLocker recovery key is usually in the owner's Microsoft account (account.microsoft.com/devicerecoverykey), in the file or printout saved when BitLocker was turned on, or with IT."),
          ],
          example: T("حافظه سازمانی علی با BitLocker قفل است. علی روی آن می‌زند، رمز «Ali-Proj-2026» را می‌نویسد و **باز کردن** را می‌زند؛ فایل‌های پروژه‌اش نشان داده می‌شوند.", "Ali's company stick is locked with BitLocker. He taps it, types the password “Ali-Proj-2026” and taps **Unlock**; his project files appear."),
          trouble: [
            [T("«رمز یا کلید بازیابی درست نیست. … بار دیگر می‌توانید امتحان کنید.»", "“The password or recovery key is wrong. … tries left.”"), T("حروف بزرگ و کوچک و زبان صفحه‌کلید را بررسی کنید. اگر رمز را نمی‌دانید، کلید بازیابی را امتحان کنید.", "Check upper and lower case and the keyboard language. If you don't know the password, try the recovery key.")],
            [T("«رمز این حافظه چند بار اشتباه وارد شد. … دقیقه دیگر دوباره امتحان کنید.»", "“The password was wrong too many times. Try again in … minutes.”"), T("صبر کنید تا زمان بگذرد، یا با مدیر سیستم تماس بگیرید.", "Wait for the time to pass, or contact your administrator.")],
            [T("حافظه رمز ندارد ولی باز نمی‌شود.", "The drive has no password but won't open."), T("[[p-drive-unreadable]] را ببینید.", "See [[p-drive-unreadable]].")],
          ],
          keywords: T("بیت لاکر bitlocker filevault فایل والت luks رمز حافظه کلید بازیابی recovery key قفل رمزگذاری باز کردن", "bitlocker filevault luks drive password recovery key locked encrypted unlock"),
        },
        {
          id: "step-files", title: T("قدم ۲: انتخاب فایل‌ها", "Step 2: Choosing the files"),
          summary: T("یا همه فایل‌های مجاز حافظه را بفرستید، یا خودتان پوشه‌ها و فایل‌ها را تیک بزنید.", "Either send every allowed file on the drive, or tick folders and files yourself."),
          shots: [{ img: "kiosk-2", cap: T("قدم ۲: «همه فایل‌های مجاز» یا «خودم انتخاب می‌کنم».", "Step 2: “All allowed files” or “Let me choose”.") }, { img: "kiosk-2-pick", cap: T("با «خودم انتخاب می‌کنم» پوشه‌ها یا فایل‌ها را تیک بزنید.", "With “Let me choose”, tick the folders or files you want.") }],
          pages: ["kiosk:2"], where: { view: "kiosk" },
          steps: [
            T("**همه فایل‌های مجاز** ساده‌ترین راه است: همه فایل‌هایی که نقش شما اجازه می‌دهد.", "**All allowed files** is the simplest: every file your role allows."),
            T("یا **خودم انتخاب می‌کنم** را بزنید؛ پوشه‌ها باز می‌شوند. روی نام پوشه بزنید تا داخلش بروید و جلوی هر چیزی که می‌خواهید تیک بزنید.", "Or tap **Let me choose**; the folders open. Tap a folder name to go inside it and tick whatever you want."),
            T("**انتخاب همه موارد این پوشه** همه را یک‌جا تیک می‌زند و **برداشتن همه** همه را برمی‌دارد.", "**Select all here** ticks everything at once and **Clear all** unticks it."),
            T("**ادامه** را بزنید.", "Tap **Continue**."),
          ],
          tips: [
            T("زیر گزینه‌ها **فرمت‌هایی که نقش … می‌تواند منتقل کند** را باز کنید تا فهرست فرمت‌های مجاز را ببینید. اگر فهرست بلند است، در جستجوی آن فرمت فایل‌تان را بنویسید، مثلاً mov.", "Open **Formats your role … can transfer** under the options to see the allowed formats. If the list is long, type your file's format in its search, for example mov."),
            T("فایل‌هایی که فرمتشان مجاز نیست در قدم بررسی جدا نشان داده می‌شوند و منتقل نمی‌شوند.", "Files whose format is not allowed are shown apart on the review step and are not transferred."),
            T("کنار هر فایل فشرده (zip، 7z، rar، tar) یک پوشه تازه با نام «…-extracted» می‌آید؛ مثل پوشه معمولی بازش کنید و تیک بزنید ([[archives]]).", "Next to every archive (zip, 7z, rar, tar) a new folder named “…-extracted” appears; open and tick it like a normal folder ([[archives]])."),
          ],
          example: T("سارا فقط پوشه «DCIM/101CANON» را لازم دارد. **خودم انتخاب می‌کنم** را می‌زند، وارد DCIM می‌شود و جلوی 101CANON تیک می‌زند. پایین صفحه نوشته «۱ مورد انتخاب شد».", "Sara only needs the folder “DCIM/101CANON”. She taps **Let me choose**, goes into DCIM and ticks 101CANON. The bottom bar says “1 selected”."),
          trouble: [
            [T("«یکی از دو گزینه را انتخاب کنید.»", "“Choose one of the two options.”"), T("پیش از **ادامه** یکی از دو کارت را بزنید.", "Tap one of the two cards before **Continue**.")],
            [T("«هیچ فرمتی برای نقش شما مجاز نیست»", "“Your role allows no file formats”"), T("نقش شما هنوز فرمتی ندارد؛ به مدیر سیستم بگویید.", "Your role has no formats yet; tell your administrator.")],
            [T("فرمت فایل من در فهرست نیست.", "My file's format is not in the list."), T("[[p-format]] را ببینید.", "See [[p-format]].")],
          ],
          keywords: T("انتخاب فایل پوشه همه فایل ها تیک فرمت مجاز", "choose files folders select all tick allowed formats"),
        },
        {
          id: "archives", title: T("فایل‌های فشرده (zip، rar، 7z، tar)", "Archives (zip, rar, 7z, tar)"),
          summary: T("فایل فشرده مثل یک پوشه باز می‌شود؛ کیوسک آن را در محیط امن خودش باز می‌کند و روی حافظه شما چیزی نمی‌نویسد.", "An archive opens like a folder; the kiosk opens it in its own safe area and writes nothing to your drive."),
          pages: [], where: { view: "kiosk" },
          steps: [
            T("در قدم ۲ **خودم انتخاب می‌کنم** را بزنید. کنار فایل فشرده، مثلاً «photos.zip»، پوشه تازه «photos-extracted» را می‌بینید.", "In step 2 tap **Let me choose**. Next to the archive, for example “photos.zip”, you see the new folder “photos-extracted”."),
            T("روی پوشه تازه بزنید تا محتوای فایل فشرده را ببینید، یا جلویش تیک بزنید تا همه آن منتقل شود. باز شدن فایل بزرگ چند ثانیه طول می‌کشد.", "Tap the new folder to see what is inside, or tick it to send all of it. A big archive takes a few seconds to open."),
            T("اگر فایل فشرده رمز دارد، پنجره **رمز فایل فشرده** باز می‌شود؛ رمز را بنویسید و **باز کردن** را بزنید.", "If the archive has a password, the **Archive password** window opens; type the password and tap **Open**."),
            T("بقیه کار مثل همیشه است: هر فایل داخل آن جدا بررسی و اسکن می‌شود و در مقصد داخل پوشه «…-extracted» قرار می‌گیرد.", "The rest is as usual: every file inside is checked and scanned on its own, and at the destination it lands inside the “…-extracted” folder."),
          ],
          tips: [
            T("با **همه فایل‌های مجاز** هم فایل‌های فشرده خودکار باز می‌شوند. فقط فایل فشرده رمزدار باید با **خودم انتخاب می‌کنم** باز شود.", "With **All allowed files** archives are opened automatically too. Only an archive with a password has to be opened with **Let me choose**."),
            T("پوشه تازه هیچ‌وقت هم‌نام پوشه‌ای که روی حافظه هست نمی‌شود و هیچ فایلی بازنویسی نمی‌شود؛ دو فایل هم‌نام داخل یک فایل فشرده «(2)» می‌گیرند.", "The new folder never takes the name of a folder already on the drive and no file is overwritten; two files with the same name inside one archive get “(2)”."),
            T("فایل فشرده داخل فایل فشرده هم تا سه لایه باز می‌شود. رمز ذخیره نمی‌شود؛ با جدا کردن حافظه، محتوای باز شده از کیوسک پاک می‌شود.", "An archive inside an archive opens too, up to three levels. The password is not stored; when the drive is ejected, the opened content is removed from the kiosk."),
            T("خود فایل فشرده فقط وقتی منتقل می‌شود که فرمتش (مثلاً zip) برای نقش شما مجاز باشد.", "The archive file itself is transferred only if its format (for example zip) is allowed for your role."),
          ],
          example: T("خبرنگار همکار سارا عکس‌ها را در «gallery.rar» با رمز فرستاده است. سارا روی «gallery-extracted» می‌زند، رمز را می‌نویسد، پوشه را تیک می‌زند و ادامه می‌دهد. در آرشیو، عکس‌ها در «gallery-extracted» هستند.", "Sara's fellow reporter sent the photos in “gallery.rar” with a password. Sara taps “gallery-extracted”, types the password, ticks the folder and continues. In the archive the photos are in “gallery-extracted”."),
          trouble: [
            [T("«این فایل فشرده باز نشد: …»", "“This archive was not opened: …”"), T("دلیل در همان پیام است: فایل خراب است، مسیر ناامن یا لینک دارد، از سقف حجم کیوسک (۸ گیگابایت) بزرگ‌تر است یا «بمب فشرده» است. فایل‌ها را بدون فشرده‌سازی روی حافظه بیاورید.", "The reason is in the message: the file is damaged, has unsafe paths or links, is larger than the kiosk's limit (8 GB) or is a “zip bomb”. Bring the files on the drive without compressing them.")],
            [T("«رمز فایل فشرده درست نیست.»", "“The archive password is wrong.”"), T("حروف بزرگ و کوچک و زبان صفحه‌کلید را بررسی کنید و دوباره امتحان کنید.", "Check upper and lower case and the keyboard language and try again.")],
            [T("«این نوع فایل فشرده روی این کیوسک باز نمی‌شود»", "“This kind of archive cannot be opened on this kiosk”"), T("ابزار باز کردن آن (مثلاً برای rar) نصب نیست؛ به مدیر سیستم بگویید یا فایل را zip کنید.", "The tool for it (for example for rar) is not installed; tell your administrator or use zip instead.")],
            [T("پوشه «…-extracted» دیده نمی‌شود.", "No “…-extracted” folder appears."), T("نقش شما اجازه باز کردن فایل فشرده را ندارد؛ از مدیر سیستم بپرسید.", "Your role does not open archives; ask your administrator.")],
          ],
          keywords: T("فایل فشرده زیپ zip rar 7z tar gz باز کردن استخراج extract رمز فایل فشرده پوشه", "archive zip rar 7z tar gz open extract unzip password compressed folder"),
        },
        {
          id: "step-dest", title: T("قدم ۳: نام پروژه و مقصد", "Step 3: Project name and destination"),
          summary: T("یک نام برای انتقال بنویسید تا در آرشیو پیدا شود، و اگر چند مقصد دارید یکی را انتخاب کنید.", "Give the transfer a name so it can be found in the archive, and pick a destination if you have several."),
          shots: [{ img: "kiosk-3", cap: T("قدم ۳: نام پروژه را بنویسید و مقصد را ببینید.", "Step 3: type a project name and check the destination.") }],
          pages: ["kiosk:3"], where: { view: "kiosk", spot: "#tx-project" },
          steps: [
            T("در **نام پروژه یا رویداد** یک نام کوتاه و روشن بنویسید، مثلاً «گزارش خبری امروز».", "Type a short, clear name in **Project or event name**, for example “Today's news report”."),
            T("در **مقصد** جای فایل‌ها را انتخاب کنید. اگر نقش شما فقط یک مقصد دارد، خودش انتخاب شده است. اگر مدیر برایتان حافظه امن تعیین کرده، **حافظه امن سازمانی من** هم اینجاست ([[secure-storage]]).", "Pick where the files go under **Destination**. If your role has only one destination, it is already chosen. If the administrator gave you secure storage, **My secure org storage** is here too ([[secure-storage]])."),
            T("**بررسی فایل‌ها** را بزنید.", "Tap **Check files**."),
          ],
          tips: [
            T("**محدودیت‌های نقش شما** زیر فرم نشان می‌دهد بزرگ‌ترین فایل، حجم هر انتقال و تعداد فایل چقدر است.", "**Your role's limits** under the form shows the largest file, the size per transfer and the number of files."),
            T("نام پروژه نام پوشه آرشیو می‌شود، پس از تاریخ یا نام خودتان استفاده نکنید؛ کیوسک آن‌ها را خودش اضافه می‌کند.", "The project name becomes the archive folder name, so don't add the date or your name; the kiosk adds them itself."),
          ],
          example: T("سارا «مصاحبه وزیر» را می‌نویسد و «آرشیو خبر» را انتخاب می‌کند. فایل‌ها در آرشیو در پوشه‌ای مثل 2026-12-01/s.ahmadi/مصاحبه وزیر_… قرار می‌گیرند.", "Sara types “Minister interview” and picks “News archive”. In the archive the files land in a folder like 2026-12-01/s.ahmadi/Minister interview_…"),
          trouble: [
            [T("«برای ادامه لازم است: نام پروژه و مقصد»", "“To continue, add a project name and a destination.”"), T("هر دو خانه را پر کنید.", "Fill in both fields.")],
            [T("«مقصدی برای نقش شما تعریف نشده»", "“No destination for your role”"), T("هنوز مقصدی برای نقش شما تعیین نشده؛ به مدیر سیستم بگویید.", "No destination has been set for your role yet; tell your administrator.")],
          ],
          keywords: T("نام پروژه رویداد مقصد آرشیو پوشه محدودیت سقف", "project event name destination archive folder limits"),
        },
        {
          id: "secure-storage", title: T("حافظه امن سازمانی من", "My secure org storage"),
          summary: T("اگر مدیر برایتان حافظه امن تعیین کرده، می‌توانید فایل‌ها را پس از بررسی کامل روی حافظه سازمانی خودتان یا در پوشه شخصی‌تان بفرستید.", "If the administrator gave you secure storage, you can send files, after the full check, to your own company drive or your personal folder."),
          pages: ["kiosk:3"], where: { view: "kiosk" },
          steps: [
            T("مثل همیشه حافظه خودتان را در قدم ۱ انتخاب کنید و فایل‌ها را در قدم ۲ بردارید.", "As usual, pick your own drive in step 1 and choose the files in step 2."),
            T("اگر حافظه امن شما یک **حافظه سازمانی** است، آن را هم به کیوسک وصل کنید. در قدم ۱ با نشان سپر و «حافظه امن سازمانی شما؛ فقط مقصد است» دیده می‌شود.", "If your secure storage is an **org drive**, plug it into the kiosk as well. In step 1 it shows a shield and “Your secure org storage. It is a destination only”."),
            T("در قدم ۳، در **مقصد**، **حافظه امن سازمانی من** را بزنید. زیرش نوشته فایل‌ها کجا می‌روند: «روی حافظه سازمانی …» یا «در پوشه شخصی شما: …».", "In step 3, under **Destination**, tap **My secure org storage**. Under it you see where the files go: “On the org drive …” or “In your personal folder: …”."),
            T("ادامه دهید؛ بررسی و انتقال درست مثل هر مقصد دیگری است و نتیجه در **انتقال‌های من** ثبت می‌شود.", "Continue; the check and transfer are exactly like any other destination and the result is kept in **My transfers**."),
            T("پس از پایان، هر دو حافظه را با **جدا کردن** امن جدا کنید.", "When it is done, remove both drives safely with **Eject**."),
          ],
          tips: [
            T("روی حافظه سازمانی، فایل‌ها در پوشه **Kiosk-MAV** و زیرپوشه همان پروژه قرار می‌گیرند، همراه مانیفست امضاشده.", "On the org drive, files go into the **Kiosk-MAV** folder under the project's folder, with the signed manifest."),
            T("حافظه سازمانی فقط در طول انتقال برای نوشتن باز می‌شود و کیوسک پیش از آن بررسی می‌کند که همان حافظه ثبت‌شده شما باشد. حافظه خودتان مثل همیشه فقط خوانده می‌شود.", "The org drive is opened for writing only during the transfer, and the kiosk first checks it is the drive registered to you. Your own drive is only read, as always."),
            T("هیچ کاربر دیگری حافظه امن شما را در فهرست مقصدها نمی‌بیند.", "No other user sees your secure storage among their destinations."),
          ],
          example: T("مریم از واحد مالی فایل‌های اکسل یک پیمانکار را روی فلش او می‌آورد. فلش پیمانکار و حافظه سازمانی خودش «مالی ۱» را وصل می‌کند، فایل‌ها را انتخاب می‌کند و در قدم ۳ «حافظه امن سازمانی من» را می‌زند. پس از بررسی، فایل‌ها روی «مالی ۱» در پوشه Kiosk-MAV هستند.", "Maryam from Finance brings a contractor's Excel files on his stick. She plugs in his stick and her own org drive “Finance 01”, picks the files and taps “My secure org storage” in step 3. After the check the files are on “Finance 01” in the Kiosk-MAV folder."),
          trouble: [
            [T("«حافظه سازمانی «…» را به کیوسک وصل کنید»", "“Plug the org drive “…” into the kiosk”"), T("حافظه امن شما وصل نیست یا آماده نیست. آن را وصل کنید؛ چند ثانیه بعد گزینه خودش فعال می‌شود. اگر رمزگذاری شده، ابتدا قفلش را باز کنید.", "Your secure drive is not plugged in or not ready. Plug it in; the choice turns on by itself a few seconds later. If it is encrypted, unlock it first.")],
            [T("«نشانه ثبت روی این حافظه معتبر نیست…»", "“The registration marker on this drive is not valid…”"), T("این همان حافظه ثبت‌شده شما نیست، یا فایل‌های نشانه روی آن پاک یا عوض شده‌اند. چیزی روی آن نوشته نشد؛ به مدیر سیستم خبر دهید.", "This is not the drive registered to you, or its marker files were deleted or changed. Nothing was written to it; tell your administrator.")],
            [T("«این حافظه، حافظه امن سازمانی ثبت‌شده است و فقط مقصد انتقال است…»", "“This is a registered secure org drive and is a destination only…”"), T("حافظه سازمانی را نمی‌توان به عنوان مبدأ انتخاب کرد. حافظه‌ای را انتخاب کنید که فایل‌هایتان رویش است.", "An org drive cannot be picked as the source. Pick the drive your files are on.")],
            [T("گزینه **حافظه امن سازمانی من** را نمی‌بینم.", "I don't see **My secure org storage**."), T("مدیر سیستم هنوز برایتان حافظه امن تعیین نکرده است.", "The administrator has not given you secure storage yet.")],
          ],
          keywords: T("حافظه امن سازمانی فلش سازمانی پوشه شخصی مقصد امن شخصی من", "secure org storage company drive personal folder my own destination"),
        },
        {
          id: "step-review", title: T("قدم ۴: بررسی پیش از انتقال", "Step 4: Review before the transfer"),
          summary: T("کیوسک نوع واقعی هر فایل را می‌خواند و نشان می‌دهد چه چیزی منتقل می‌شود و چه چیزی نه.", "The kiosk reads what each file really is and shows what will and won't be transferred."),
          shots: [{ img: "kiosk-4", cap: T("قدم ۴: فهرست فایل‌هایی که منتقل می‌شوند و فایل‌هایی که منتقل نمی‌شوند.", "Step 4: the files that will be transferred and the ones that won't.") }],
          pages: ["kiosk:4"], where: { view: "kiosk" },
          steps: [
            T("صبر کنید تا **در حال بررسی فایل‌ها** تمام شود؛ برای حافظه‌های بزرگ ممکن است کمی طول بکشد.", "Wait until **Checking your files** finishes; large drives can take a moment."),
            T("در **بررسی پیش از انتقال** فهرست فایل‌ها با تیک آمده است. فایلی را که نمی‌خواهید، تیکش را بردارید.", "Under **Check before transfer** the files are listed with ticks. Untick any file you don't want."),
            T("**فایل‌هایی که منتقل نمی‌شوند** را باز کنید تا دلیلش را ببینید (غیرمجاز، جعلی، فایل سیستمی).", "Open **Files that will not be transferred** to see why (not allowed, disguised, system file)."),
            T("**شروع اسکن و انتقال** را بزنید.", "Tap **Scan and transfer**."),
          ],
          tips: [
            T("فایل‌های سیستمی مثل .DS_Store یا Thumbs.db خودبه‌خود نادیده گرفته می‌شوند.", "System files such as .DS_Store or Thumbs.db are ignored by themselves."),
            T("اگر انتقالی را سیاست امنیتی متوقف می‌کرد، کیوسک همین‌جا جلوی شروعش را می‌گیرد و دلیل را می‌گوید.", "If the security policy would stop the transfer, the kiosk blocks it right here and says why."),
          ],
          example: T("کیوسک ۲۴۲ فایل پیدا می‌کند: ۲۴۰ فایل آماده برای «آرشیو خبر» و ۲ فایل سیستمی که نادیده گرفته می‌شوند. سارا یک کلیپ تکراری را برمی‌دارد و ۲۳۹ فایل می‌فرستد.", "The kiosk finds 242 files: 240 ready for “News archive” and 2 system files that are ignored. Sara unticks a duplicate clip and sends 239 files."),
          trouble: [
            [T("«فایل جعلی پیدا شد»", "“Disguised file(s) found”"), T("اسم فایل با محتوای واقعی‌اش نمی‌خواند (مثلاً برنامه‌ای با نام عکس یا سند). [[p-disguised]] را ببینید.", "A file's name does not match its real content (a program named like a photo or document, for example). See [[p-disguised]].")],
            [T("«فایل مجازی برای انتقال پیدا نشد»", "“No file can be transferred”"), T("فایل‌های انتخابی با فرمت‌ها یا سقف‌های نقش شما جور نیستند. [[p-format]] را ببینید.", "The chosen files don't match your role's formats or limits. See [[p-format]].")],
            [T("«نقش شما در هر انتقال … فایل اجازه می‌دهد»", "“Your role allows … files per transfer”"), T("چند فایل را بردارید یا انتقال را در دو بخش انجام دهید.", "Untick some files or split the transfer in two.")],
          ],
          keywords: T("بررسی پیش نمایش فهرست فایل جعلی غیرمجاز سیستمی تیک برداشتن", "review preflight list disguised not allowed system files untick"),
        },
        {
          id: "step-run", title: T("قدم ۵: اسکن و انتقال", "Step 5: Scan and transfer"),
          summary: T("هر فایل با همه آنتی‌ویروس‌ها بررسی، کپی و با SHA-256 کنترل می‌شود. حافظه را برندارید.", "Every file is checked by every engine, copied and verified with SHA-256. Don't remove the drive."),
          shots: [{ img: "kiosk-5-run", cap: T("در حین اسکن: پیشرفت، زمان باقی‌مانده و تعداد فایل‌های سالم.", "While scanning: progress, time left and how many files are clean.") }, { img: "kiosk-5", cap: T("پایان کار: فایل‌های سالم به مقصد رسیده‌اند؛ حافظه را جدا کنید.", "Done: the clean files reached the destination; remove the drive safely.") }],
          pages: ["kiosk:5"], where: { view: "kiosk" },
          steps: [
            T("نوار پیشرفت تعداد فایل‌های انجام‌شده، سرعت و زمان باقی‌مانده را نشان می‌دهد.", "The progress bar shows the files done, the speed and the time left."),
            T("شمارنده‌های رنگی می‌گویند چند فایل سالم، غیرمجاز یا آلوده بوده است.", "The coloured counters say how many files were clean, not allowed or infected."),
            T("اگر لازم شد، **لغو انتقال** را بزنید و در پنجره تأیید دوباره **لغو انتقال** را بزنید.", "If needed, tap **Cancel transfer** and confirm with **Cancel transfer** in the sheet."),
            T("در پایان صفحه نتیجه می‌آید ([[results]]).", "At the end the result screen appears ([[results]])."),
          ],
          tips: [
            T("با لغو، فایل‌هایی که تا آن لحظه کپی شده‌اند هم از مقصد پاک می‌شوند.", "Cancelling also removes the files already copied to the destination."),
            T("**جزئیات فنی** شناسه انتقال و رویدادهای لحظه‌ای را برای مدیر سیستم نشان می‌دهد.", "**Technical details** shows the transfer ID and the live events for your administrator."),
            T("گاهی اسکن چند ثانیه مکث می‌کند، مثلاً وقتی یک آنتی‌ویروس امضاهای تازه را بار می‌کند. عادی است؛ حافظه را برندارید.", "Sometimes the scan pauses for a few seconds, for example while an antivirus loads new signatures. That is normal; leave the drive in."),
            T("هر آنتی‌ویروس جدا از برنامه کیوسک کار می‌کند. اگر یکی از آن‌ها وسط بررسی یک فایل از کار بیفتد، آن فایل هرگز «سالم» حساب نمی‌شود و منتقل نمی‌شود؛ دوباره امتحان کنید یا به مدیر خبر دهید.", "Each antivirus works separately from the kiosk application. If one of them fails while checking a file, that file is never counted as clean and is not transferred; try again or tell your administrator."),
          ],
          example: T("انتقال ۲۳۹ فایل (۱۸ گیگابایت) با سرعت ۴۵ مگابایت بر ثانیه حدود هفت دقیقه طول می‌کشد. سارا در این مدت حافظه را برنمی‌دارد.", "The transfer of 239 files (18 GB) at 45 MB/s takes about seven minutes. Sara leaves the drive in."),
          trouble: [
            [T("«حافظه جدا شد»", "“The drive was removed”"), T("حافظه را دوباره وصل کنید و انتقال را از نو شروع کنید.", "Plug the drive in again and start the transfer again.")],
          ],
          keywords: T("اسکن انتقال پیشرفت لغو سرعت sha256", "scan transfer progress cancel speed sha256"),
        },
        {
          id: "results", title: T("نتیجه انتقال یعنی چه؟", "What does the result mean?"),
          summary: T("شش نتیجه ممکن است؛ هر کدام می‌گوید چه شد و قدم بعدی چیست.", "There are six possible results; each says what happened and what to do next."),
          shots: [{ img: "kiosk-5-details", cap: T("«گزارش فایل به فایل»: نتیجه هر آنتی‌ویروس برای هر فایل.", "“File-by-file report”: every engine's result for each file.") }],
          pages: [],
          steps: [
            T("**انتقال کامل شد**: همه فایل‌های سالم در مقصد هستند.", "**Transfer complete**: every clean file is at the destination."),
            T("**انتقال با استثنا انجام شد**: فایل‌های سالم رفتند، فایل‌های آلوده یا جعلی در قرنطینه ماندند. حافظه را به واحد فناوری اطلاعات نشان دهید.", "**Transferred with exceptions**: clean files went through, infected or disguised ones stayed in quarantine. Show the drive to IT."),
            T("**بدافزار پیدا شد** یا **فایل جعلی پیدا شد**: برای امنیت هیچ فایلی از این انتقال در آرشیو نمانده. حافظه را بردارید و به فناوری اطلاعات بدهید.", "**Malware found** or **A disguised file was found**: for safety no file from this transfer was kept. Remove the drive and hand it to IT."),
            T("**انتقال لغو شد**: فایل‌های نیمه‌کاره پاک شدند؛ هر وقت خواستید دوباره شروع کنید.", "**Transfer cancelled**: partly copied files were removed; start again any time."),
            T("**انتقال طبق سیاست متوقف شد** و **انتقال انجام نشد**: دوباره امتحان کنید یا به مدیر خبر دهید.", "**Stopped by policy** and **The transfer failed**: try again or tell your administrator."),
            T("در پایان **جدا کردن امن حافظه**، **انتقال جدید** یا **خروج** را بزنید. **گزارش فایل به فایل** رسید کامل را باز می‌کند.", "Then tap **Eject the drive**, **New transfer** or **Sign out**. **File-by-file report** opens the full receipt."),
          ],
          example: T("حافظه علی رضایی یک فایل «report.pdf.exe» با اسم عکس دارد. نتیجه «فایل جعلی پیدا شد» است، هیچ فایلی آرشیو نمی‌شود و علی حافظه را به واحد فناوری اطلاعات می‌برد.", "Ali Rezaei's drive has a file named like a photo that is really a program. The result is “A disguised file was found”, no file is archived and Ali takes the drive to IT."),
          keywords: T("نتیجه کامل استثنا بدافزار جعلی لغو ناموفق سیاست رسید", "result complete exceptions malware disguised cancelled failed policy receipt"),
        },
        {
          id: "history", title: T("انتقال‌های من و رسیدها", "My transfers and receipts"),
          summary: T("هر انتقالی که انجام داده‌اید با نتیجه تک‌تک فایل‌ها اینجاست.", "Every transfer you made is here, with the result for each file."),
          shots: [{ img: "history", cap: T("«انتقال‌های من»: همه انتقال‌ها با نتیجه؛ روی هر کدام بزنید تا رسیدش باز شود.", "“My transfers”: every transfer with its result; tap one to open its receipt.") }],
          pages: ["history"], where: { view: "history" },
          steps: [
            T("در نوار بالا **انتقال‌های من** را بزنید.", "Tap **My transfers** in the top bar."),
            T("روی یک انتقال بزنید تا **رسید انتقال** با کاربر، مقصد، حافظه، نتیجه و شناسه باز شود.", "Tap a transfer to open its **Transfer receipt** with the user, destination, drive, result and ID."),
            T("جدول پایین رسید، وضعیت و نتیجه بررسی هر فایل را نشان می‌دهد.", "The table under the receipt shows each file's status and check result."),
            T("**انتقال جدید** شما را به قدم اول برمی‌گرداند.", "**New transfer** takes you back to step one."),
          ],
          tips: [T("شناسه انتقال را هنگام تماس با فناوری اطلاعات بگویید؛ همه چیز با آن پیدا می‌شود.", "Give the transfer ID when you call IT; everything can be found with it.")],
          example: T("دبیر بخش می‌پرسد عکس‌های دیروز کجا رفتند. سارا در «انتقال‌های من» انتقال «نمایشگاه کتاب» را باز می‌کند: ۱۱۲ فایل سالم به «آرشیو عکس».", "The section editor asks where yesterday's photos went. Sara opens the “Book fair” transfer in “My transfers”: 112 clean files to “Photo archive”."),
          keywords: T("انتقال های من سابقه تاریخچه رسید گزارش شناسه", "my transfers history receipt report id"),
        },
        {
          id: "request-support", roles: ["kiosk"], title: T("درخواست پشتیبانی", "Requesting support"),
          summary: T("اگر گیر کرده‌اید، با یک دکمه به مدیر سیستم خبر دهید؛ حتی پیش از ورود.", "If you are stuck, tell the administrator with one button, even before signing in."),
          pages: [], where: { view: "kiosk", spot: "#support-btn" },
          steps: [
            T("در نوار بالا **درخواست پشتیبانی** را بزنید (نشان حلقه نجات).", "Tap **Request support** in the top bar (the life-ring icon)."),
            T("اگر خواستید، در **پیام** بنویسید مشکل چیست، مثلاً «فلش من پیدا نمی‌شود».", "If you like, write the problem under **Message**, for example “My USB stick doesn't appear”."),
            T("**فرستادن درخواست** را بزنید. مدیر سیستم در پنل مدیریت و سامانه رویدادها باخبر می‌شود.", "Tap **Send request**. The administrator is told in the admin panel and the event system."),
            T("با زدن دوباره همان دکمه می‌بینید درخواست کی فرستاده شد، و اگر مشکل حل شد می‌توانید **لغو درخواست** را بزنید.", "Tapping the button again shows when the request was sent, and if the problem is solved you can tap **Cancel request**."),
          ],
          tips: [
            T("همراه درخواست این‌ها فرستاده می‌شود: نام و نشانی کیوسک، نام شما (اگر وارد شده‌اید)، زمان، صفحه‌ای که در آن هستید و آخرین پیام خطا. فایل‌ها و رمزها فرستاده نمی‌شوند.", "The request carries the kiosk's name and address, your name (if signed in), the time, the screen you are on and the last error message. No files or passwords are sent."),
            T("اگر مدیر صفحه کیوسک را از راه دور ببیند، بالای صفحه یک نوار زرد نشان می‌دهد چه کسی و تا کی صفحه را می‌بیند. هر وقت خواستید **پایان دادن** را بزنید.", "If the administrator looks at the kiosk screen remotely, a yellow bar at the top shows who and until when. Tap **End it** whenever you want."),
          ],
          example: T("مریم رمز BitLocker فلشش را نمی‌داند. «درخواست پشتیبانی» را می‌زند و می‌نویسد «کلید بازیابی ندارم». رضا در پنل درخواست را با «قدم ۱: حافظه» می‌بیند و کلید را از Active Directory پیدا می‌کند.", "Maryam doesn't know her stick's BitLocker password. She taps “Request support” and writes “I don't have the recovery key”. Reza sees the request with “Step 1: Drive” in the panel and finds the key in Active Directory."),
          trouble: [
            [T("«درخواست‌های زیادی از این کیوسک فرستاده شده است…»", "“Too many requests from this kiosk…”"), T("در یک ساعت تعداد درخواست‌ها محدود است. کمی صبر کنید؛ درخواست قبلی شما به مدیر رسیده است.", "Requests per hour are limited. Wait a little; your earlier request has reached the administrator.")],
          ],
          keywords: T("درخواست پشتیبانی کمک مدیر گیر کردم تماس ریموت راه دور", "request support help administrator stuck contact remote"),
        },
      ],
    },

    /* ================================================================ web file check (2.5, role "mav") */
    {
      id: "mav-use", icon: "scan", color: "#7c3aed", who: "all", roles: ["mav"],
      title: T("بررسی فایل با چند آنتی‌ویروس", "Checking a file with several antivirus engines"),
      intro: T("فایل را در مرورگر بفرستید؛ چند آنتی‌ویروس هم‌زمان بررسی‌اش می‌کنند و نتیجه را می‌بینید.", "Send a file in the browser; several antivirus engines check it at once and you see the result."),
      sections: [
        {
          id: "mav-scan", roles: ["mav"], title: T("فرستادن فایل برای بررسی", "Sending a file to be checked"),
          summary: T("فایل را روی کادر رها کنید یا برای انتخاب بزنید؛ چند ثانیه بعد نتیجه در «فایل‌های من» است.", "Drop the file on the box or tap it to choose; a few seconds later the result is under “My files”."),
          pages: ["mav"], where: { view: "kiosk", spot: "#mav-drop" },
          steps: [
            T("نشانی سرور بررسی فایل را در مرورگر رایانه خودتان باز کنید و با نام کاربری و رمز سازمان وارد شوید.", "Open the file check server's address in a browser on your own computer and sign in with your company user name and password."),
            T("پس از ورود، صفحه **بررسی فایل** باز است.", "After signing in, the **Check a file** page is open."),
            T("فایل را روی کادر **فایل را اینجا رها کنید یا برای انتخاب بزنید** بکشید یا روی آن بزنید و فایل را انتخاب کنید. هر بار حداکثر سه فایل.", "Drag the file onto **Drop a file here or tap to choose**, or tap it and choose the file. At most three files at a time."),
            T("نوار پیشرفت فرستادن را نشان می‌دهد؛ بعد فایل با «در حال بررسی…» در **فایل‌های من** دیده می‌شود.", "A progress bar shows the upload; then the file shows under **My files** as “Checking…”."),
            T("وقتی نتیجه آمد روی فایل بزنید تا رأی تک‌تک آنتی‌ویروس‌ها، اندازه و اثر انگشت SHA-256 آن را ببینید ([[mav-results]]).", "When the result is in, tap the file to see each engine's verdict, its size and its SHA-256 fingerprint ([[mav-results]])."),
          ],
          tips: [
            T("فایل فقط برای بررسی روی سرور می‌ماند و بلافاصله پس از آن پاک می‌شود؛ نسخه خودتان را نگه دارید. فقط نام، اندازه، اثر انگشت و نتیجه ثبت می‌شود.", "The file stays on the server only for the check and is deleted right after; keep your own copy. Only the name, size, fingerprint and result are recorded."),
            T("بزرگ‌ترین اندازه مجاز زیر کادر نوشته شده است.", "The largest allowed size is written under the box."),
          ],
          example: T("سارا پیوست ایمیل «فاکتور.zip» را پیش از باز کردن روی کادر رها کرد؛ ده ثانیه بعد نتیجه «پاک» بود.", "Sara dropped the email attachment “invoice.zip” on the box before opening it; ten seconds later the result was “Clean”."),
          trouble: [
            [T("«فایل از حد مجاز بزرگ‌تر است.»", "“The file is larger than allowed.”"), T("فایل را کوچک‌تر کنید (مثلاً جدا فشرده کنید) یا از مدیر بپرسید.", "Make the file smaller (for example split it) or ask your administrator.")],
            [T("«سه فایل شما در حال بررسی است»", "“Three of your files are being checked”"), T("کمی صبر کنید تا یکی تمام شود.", "Wait a moment for one to finish.")],
          ],
          keywords: T("بررسی فایل اسکن آپلود آنتی ویروس ویروس پیوست ایمیل", "check file scan upload antivirus virus email attachment"),
        },
        {
          id: "mav-results", roles: ["mav"], title: T("نتیجه بررسی یعنی چه؟", "What does the result mean?"),
          summary: T("چهار نتیجه ممکن است؛ فقط «پاک» یعنی فایل را می‌شود باز کرد.", "There are four possible results; only “Clean” means the file may be opened."),
          pages: [], where: { view: "kiosk" },
          steps: [
            T("**پاک**: هیچ آنتی‌ویروسی تهدیدی پیدا نکرد و تعداد بررسی‌ها کافی بود.", "**Clean**: no engine found a threat and enough engines checked it."),
            T("**آلوده**: دست‌کم یک آنتی‌ویروس تهدید پیدا کرد. فایل را باز نکنید، پاکش کنید و به واحد امنیت خبر دهید.", "**Infected**: at least one engine found a threat. Do not open the file; delete it and tell your security team."),
            T("**نامشخص**: بررسی کامل نشد (مثلاً یک آنتی‌ویروس خطا داد)، پس فایل پاک اعلام نمی‌شود. دوباره بفرستید.", "**Undecided**: the check did not complete (for example an engine failed), so the file is not called clean. Send it again."),
            T("**بررسی ناکافی**: تعداد آنتی‌ویروس‌هایی که فایل را پاک دانستند کمتر از حد لازم بود. بعداً دوباره بفرستید یا از مدیر بپرسید.", "**Not enough checks**: fewer engines than required called the file clean. Send it again later or ask your administrator."),
          ],
          example: T("نتیجه فایل علی «آلوده» بود و یک آنتی‌ویروس نام تهدید را نوشته بود. علی فایل را پاک کرد و به واحد امنیت ایمیل زد.", "Ali's file came back “Infected” and one engine named the threat. Ali deleted the file and emailed the security team."),
          keywords: T("نتیجه پاک آلوده نامشخص ناکافی رای آنتی ویروس", "result clean infected undecided not enough verdict antivirus"),
        },
      ],
    },

    /* ================================================================ problems */
    {
      id: "problems", icon: "alert", color: "#b45309", who: "all",
      title: T("اگر مشکلی پیش آمد", "If something goes wrong"),
      intro: T("رایج‌ترین گرفتاری‌ها و راه‌حلشان.", "The most common problems and how to solve them."),
      sections: [
        {
          id: "p-paused", roles: ["kiosk"], title: T("«انتقال فعلاً ممکن نیست»", "“Transfers are paused”"),
          summary: T("آنتی‌ویروس‌های کیوسک آماده نیستند، پس هیچ فایلی منتقل نمی‌شود تا آماده شوند.", "The kiosk's antivirus engines are not ready, so no file is transferred until they are."),
          pages: [],
          steps: [
            T("صبر کنید؛ صفحه هر ۳۰ ثانیه خودش دوباره بررسی می‌کند. **بررسی دوباره** همین الان بررسی می‌کند.", "Wait; the screen checks again every 30 seconds by itself. **Check again** checks right now."),
            T("**جزئیات برای مدیر سیستم** را باز کنید و آن را به مدیر نشان دهید، یا **درخواست پشتیبانی** را بزنید ([[request-support]]).", "Open **Details for the administrator** and show it to your administrator, or tap **Request support** ([[request-support]])."),
          ],
          example: T("صبح بعد از قطعی برق، ClamAV هنوز دیتابیسش را بار نکرده است. سه دقیقه بعد صفحه خودش به «حافظه را به کیوسک وصل کنید» برمی‌گردد.", "In the morning after a power cut, ClamAV hasn't loaded its database yet. Three minutes later the screen returns to “Plug in your drive” by itself."),
          keywords: T("انتقال ممکن نیست مسدود موتور آماده نیست", "transfers paused blocked engines not ready"),
        },
        {
          id: "p-no-drive", roles: ["kiosk"], title: T("حافظه پیدا نمی‌شود", "The drive doesn't appear"),
          summary: T("بیشتر وقت‌ها درگاه، کابل یا قالب حافظه مشکل دارد.", "Most of the time it's the port, the cable or the drive's format."),
          pages: [],
          steps: [
            T("ده ثانیه صبر کنید؛ صفحه هر ۳ ثانیه دوباره نگاه می‌کند.", "Wait ten seconds; the screen looks again every 3 seconds."),
            T("حافظه را در درگاه دیگری بزنید؛ اگر از هاب USB استفاده می‌کنید، مستقیم وصل کنید.", "Try another port; if you use a USB hub, plug in directly instead."),
            T("کارت‌خوان بدون کارت دیده نمی‌شود؛ کارت را تا ته در کارت‌خوان فشار دهید. هارد اکسترنال بزرگ ممکن است برق بیشتری بخواهد؛ آداپتور برقش را وصل کنید یا درگاه آبی (USB 3) را امتحان کنید.", "A card reader without a card is not shown; push the card all the way in. A large external disk may need more power; connect its power adapter or try a blue (USB 3) port."),
            T("NVMe تاندربولت یا USB4 پیش‌فرض خاموش است؛ همان NVMe را در قاب USB وصل کنید یا از مدیر سیستم بخواهید.", "Thunderbolt or USB4 NVMe is off by default; put the NVMe in a USB enclosure or ask your administrator."),
            T("اگر کیوسک فقط حافظه‌های تأییدشده را می‌پذیرد، مدیر سیستم باید اول حافظه شما را تأیید کند.", "If the kiosk accepts only approved drives, your administrator has to approve yours first."),
          ],
          example: T("حافظه علی از طریق هاب چهارتایی وصل بود و برق کافی نمی‌گرفت. مستقیم که وصلش کرد، ظاهر شد.", "Ali's drive was on a four-port hub without enough power. Plugged in directly, it appeared."),
          keywords: T("حافظه پیدا نمی شود فلش شناسایی درگاه usb", "drive not found not detected usb port"),
        },
        {
          id: "p-drive-unreadable", roles: ["kiosk"], title: T("حافظه پیدا می‌شود ولی باز نمی‌شود", "The drive appears but won't open"),
          summary: T("دلیل زیر همان حافظه نوشته شده است؛ بیشتر وقت‌ها قالب ناشناخته یا حافظه آسیب‌دیده است.", "The reason is written under the drive; most often an unknown format or a damaged drive."),
          pages: [],
          steps: [
            T("«فایل‌سیستمی پیدا نشد (فرمت‌نشده یا آسیب‌دیده)»: حافظه را روی رایانه خودتان باز کنید. اگر آنجا هم باز نمی‌شود، حافظه آسیب دیده است.", "“No file system found (not formatted or damaged)”: open the drive on your own computer. If it won't open there either, the drive is damaged."),
            T("«فایل‌سیستم … پشتیبانی نمی‌شود» یا «دیسک LVM لینوکس پشتیبانی نمی‌شود»: فایل‌ها را روی حافظه‌ای با قالب exFAT، NTFS یا APFS کپی کنید ([[drives-supported]]).", "“File system … is not supported” or “Linux LVM disks are not supported”: copy the files to a drive formatted exFAT, NTFS or APFS ([[drives-supported]])."),
            T("حافظه ویندوزی که درست جدا نشده (Fast Startup یا خاموشی ناگهانی) هم فقط‌خواندنی باز می‌شود؛ اگر باز نشد، روی ویندوز «Eject» کنید و دوباره بیاورید.", "A Windows drive that was not ejected properly (Fast Startup or a sudden power-off) still opens read-only; if it doesn't, eject it properly on Windows and bring it again."),
            T("حافظه قفل‌دار را با رمزش باز کنید ([[unlock-drive]]).", "Open a locked drive with its password ([[unlock-drive]])."),
          ],
          example: T("هارد قدیمی رضا «فایل‌سیستم zfs_member پشتیبانی نمی‌شود» نشان می‌دهد. فایل‌ها را روی یک SSD با exFAT کپی می‌کند و دوباره می‌آورد.", "Reza's old disk shows “File system zfs_member is not supported”. He copies the files to an exFAT SSD and comes back."),
          keywords: T("حافظه باز نمی شود پشتیبانی نمی شود فرمت نشده آسیب دیده قالب lvm zfs", "drive won't open not supported not formatted damaged format lvm zfs"),
        },
        {
          id: "p-format", roles: ["kiosk"], title: T("فایل من منتقل نشد یا کنار گذاشته شد", "My file was left out"),
          summary: T("یا فرمتش برای نقش شما مجاز نیست، یا از سقف حجم و تعداد نقش بزرگ‌تر است.", "Either its format is not allowed for your role, or it is over your role's size or count limit."),
          pages: [],
          steps: [
            T("در قدم **بررسی**، **فایل‌هایی که منتقل نمی‌شوند** را باز کنید؛ دلیل هر فایل آنجاست.", "On the **Review** step, open **Files that will not be transferred**; each file's reason is there."),
            T("در قدم **فایل‌ها**، فهرست فرمت‌های مجاز نقش‌تان را باز کنید و فرمت را جستجو کنید.", "On the **Files** step, open your role's allowed formats and search for the format."),
            T("اگر به آن فرمت نیاز دارید، از مدیر بخواهید به نقش شما اضافه‌اش کند.", "If you need that format, ask your administrator to add it to your role."),
          ],
          example: T("سارا فایل «notes.docx» را هم انتخاب کرده بود. نقش خبرنگار فقط عکس، ویدیو و صدا دارد، پس این فایل «منتقل نمی‌شود» نشان داده شد.", "Sara had picked “notes.docx” too. The reporter role allows only photos, video and audio, so that file was shown as “won't transfer”."),
          trouble: [
            [T("دلیل نوشته «محتوای فعال در سند».", "The reason says “active content in the document”."), T("سند ماکرو، اسکریپت یا شیء جاسازی‌شده دارد و نقش شما آن را مجاز نمی‌داند. نسخه بدون ماکرو را ذخیره کنید (مثلاً docx به‌جای docm، یا Print to PDF) یا از مدیر بپرسید.", "The document has macros, scripts or an embedded object and your role does not allow them. Save a copy without macros (docx instead of docm, or Print to PDF) or ask your administrator.")],
          ],
          keywords: T("فرمت غیرمجاز منتقل نشد کنار گذاشته شد سقف حجم ماکرو محتوای فعال", "format not allowed left out skipped limit size macro active content"),
        },
        {
          id: "p-disguised", roles: ["kiosk"], title: T("«فایل جعلی پیدا شد»", "“A disguised file was found”"),
          summary: T("اسم فایل با محتوای واقعی‌اش نمی‌خواند (مثلاً برنامه‌ای با نام عکس یا سند)؛ این نشانه حمله است.", "A file's name does not match its real content (a program named like a photo or document); this is a sign of attack."),
          shots: [{ img: "kiosk-5-disguised", cap: T("وقتی فایل جعلی پیدا شود هیچ فایلی از آن انتقال ذخیره نمی‌شود.", "When a disguised file is found, no file from that transfer is saved.") }],
          pages: [],
          steps: [
            T("فایل را باز نکنید و حافظه را روی رایانه دیگری هم نزنید.", "Don't open the file and don't plug the drive into another computer."),
            T("**جدا کردن امن حافظه** را بزنید و حافظه را به واحد فناوری اطلاعات بدهید.", "Tap **Eject the drive** and hand the drive to IT."),
            T("شناسه انتقال را از **جزئیات فنی** یا رسید یادداشت کنید.", "Note the transfer ID from **Technical details** or the receipt."),
          ],
          tips: [T("معمولاً با یک فایل جعلی کل انتقال متوقف می‌شود و هیچ فایلی آرشیو نمی‌شود.", "Usually one disguised file stops the whole transfer and nothing is archived.")],
          example: T("«photo_2041.jpg» در حافظه علی در واقع یک برنامه ویندوز بود. کیوسک انتقال را متوقف کرد و واحد امنیت حافظه را بررسی کرد.", "“photo_2041.jpg” on Ali's drive was really a Windows program. The kiosk stopped the transfer and the security team examined the drive."),
          keywords: T("فایل جعلی پسوند تقلبی حمله spoof", "disguised fake extension spoof attack"),
        },
        {
          id: "p-malware", roles: ["kiosk"], title: T("«بدافزار پیدا شد»", "“Malware found”"),
          summary: T("یکی از آنتی‌ویروس‌ها فایلی را آلوده شناخته است.", "One of the engines found an infected file."),
          pages: [],
          steps: [
            T("حافظه را جدا کنید و به واحد فناوری اطلاعات بدهید.", "Eject the drive and hand it to IT."),
            T("فایل آلوده رمزنگاری‌شده در قرنطینه کیوسک می‌ماند و به هیچ مقصدی نمی‌رود؛ لازم نیست کاری با آن بکنید.", "The infected file stays encrypted in the kiosk's quarantine and goes to no destination; you don't need to do anything with it."),
          ],
          example: T("KESL در یک فایل ZIP داخل پوشه عکس‌ها تروجان پیدا کرد. هیچ فایلی از آن انتقال آرشیو نشد.", "KESL found a trojan in a file inside the photo folder. No file from that transfer was archived."),
          keywords: T("بدافزار ویروس آلوده تروجان", "malware virus infected trojan"),
        },
        {
          id: "p-login", title: T("نمی‌توانم وارد شوم", "I can't sign in"),
          summary: T("رمز اشتباه، قفل موقت یا حساب غیرفعال.", "Wrong password, a temporary lock or an inactive account."),
          pages: [],
          steps: [
            T("زبان صفحه‌کلید و Caps Lock را بررسی کنید.", "Check the keyboard language and Caps Lock."),
            T("بعد از چند تلاش ناموفق، چند دقیقه صبر کنید.", "After several failed attempts, wait a few minutes."),
            T("اگر باز هم نشد، از مدیر بخواهید رمز تازه بگذارد یا حسابتان را فعال کند. **درخواست پشتیبانی** در نوار بالا بدون ورود هم کار می‌کند ([[request-support]]).", "If it still fails, ask your administrator to set a new password or activate your account. **Request support** in the top bar works without signing in too ([[request-support]])."),
          ],
          example: T("نیما صفحه‌کلید فارسی را روشن گذاشته بود؛ با EN روی صفحه‌کلید روی صفحه، وارد شد.", "Nima had left the keyboard in Persian; with EN on the on-screen keyboard he got in."),
          trouble: [
            [T("«Operator sign-in is only allowed at the kiosk terminal»", "“Operator sign-in is only allowed at the kiosk terminal”"), T("کیوسک فقط پشت صفحه خودش ورود کاربران را می‌پذیرد. پای خود کیوسک وارد شوید.", "The kiosk accepts users only at its own screen. Sign in at the kiosk itself.")],
          ],
          keywords: T("ورود نمی شود رمز فراموش قفل شبکه قطع ادمین محلی", "can't sign in forgot password locked network down local admin"),
        },
      ],
    },
  ];

  /* Words used on the screens, explained once (the "words" page of the guide). */
  const WORDS = [
    [T("نقش", "Role"), T("گروهی از قوانین برای کاربران: فرمت‌های مجاز، سقف‌ها و مقصدها. هر کاربر یک نقش دارد.", "A set of rules for users: allowed formats, limits and destinations. Every user has one role.")],
    [T("فرمت", "Format"), T("نوع فایل، از روی پسوند و محتوای واقعی‌اش، مثل mp4 یا jpg.", "The kind of file, by its extension and real content, such as mp4 or jpg.")],
    [T("محتوای فعال", "Active content"), T("کدی که داخل یک سند اجرا می‌شود: ماکرو، JavaScript، شیء جاسازی‌شده، DDE یا الگوی راه دور.", "Code that runs inside a document: macros, JavaScript, embedded objects, DDE or a remote template.")],
    [T("فایل‌سیستم (قالب حافظه)", "File system (drive format)"), T("روشی که فایل‌ها روی حافظه چیده شده‌اند، مثل NTFS ویندوز، APFS مک یا exFAT کارت دوربین.", "How files are laid out on a drive, such as Windows NTFS, Mac APFS or a camera card's exFAT.")],
    [T("BitLocker / FileVault", "BitLocker / FileVault"), T("رمزگذاری حافظه در ویندوز و مک. بدون رمز یا کلید بازیابی، محتوای حافظه خواندنی نیست.", "Drive encryption on Windows and Mac. Without the password or recovery key, nothing on the drive can be read.")],
    [T("کلید بازیابی", "Recovery key"), T("عدد ۴۸ رقمی BitLocker که به جای رمز، حافظه را باز می‌کند.", "BitLocker's 48-digit number that opens the drive instead of the password.")],
    [T("فایل فشرده", "Archive"), T("یک فایل (zip، rar، 7z، tar) که چند فایل و پوشه را در خود دارد. کیوسک آن را مثل یک پوشه تازه با نام «…-extracted» نشان می‌دهد.", "One file (zip, rar, 7z, tar) that holds several files and folders. The kiosk shows it as a new folder named “…-extracted”.")],
    [T("بمب فشرده", "Zip bomb"), T("فایل فشرده کوچکی که باز شده‌اش بسیار بزرگ است تا دستگاه را از کار بیندازد؛ کیوسک آن را باز نمی‌کند.", "A small archive that expands to a huge size to break the computer; the kiosk refuses to open it.")],
    [T("فایل جعلی", "Disguised file"), T("فایلی که اسم و پسوندش با محتوای واقعی‌اش نمی‌خواند، مثلاً برنامه‌ای با نام عکس یا سند.", "A file whose name and extension do not match its real content, such as a program named like a photo or document.")],
    [T("حافظه امن سازمانی", "Secure org storage"), T("مقصدی که مدیر فقط برای یک کاربر تعیین می‌کند: یک حافظه سازمانی ثبت‌شده یا پوشه شخصی روی سرور سازمان.", "A destination the administrator gives to one user only: a registered org drive or a personal folder on a company server.")],
    [T("نشانه ثبت", "Registration marker"), T("دو فایل کوچک امضاشده که کیوسک هنگام ثبت روی حافظه سازمانی می‌نویسد تا آن را از حافظه‌های دیگر تشخیص دهد.", "Two small signed files the kiosk writes to an org drive when registering it, so it can tell it apart from other drives.")],
    [T("جلسه از راه دور", "Remote session"), T("دیدن (و در صورت اجازه کار با) صفحه کیوسک از رایانه مدیر، با رمز یک‌بارمصرف و زمان محدود؛ روی کیوسک نوار هشدار دیده می‌شود.", "Seeing (and, if allowed, using) the kiosk screen from the admin's computer, with a one-time password and a time limit; the kiosk shows a warning bar.")],
    [T("قرنطینه", "Quarantine"), T("جای امن و رمزنگاری‌شده برای فایل‌های آلوده یا جعلی، که بعد از مدتی خودش پاک می‌شود.", "A safe, encrypted place for infected or disguised files, emptied automatically after a while.")],
    [T("آنتی‌ویروس (موتور)", "Antivirus engine"), T("برنامه‌ای که فایل را بررسی می‌کند و رأی «سالم» یا «آلوده» می‌دهد.", "A program that checks a file and gives a “clean” or “infected” verdict.")],
    [T("مقصد", "Destination"), T("جایی که فایل‌های سالم کپی می‌شوند، مثل یک پوشه شبکه.", "Where clean files are copied, such as a network folder.")],
    [T("SHA-256", "SHA-256"), T("اثرانگشت یکتای هر فایل؛ اگر یک بیت تغییر کند، عوض می‌شود. برای اطمینان از کپی بی‌نقص به کار می‌رود.", "A unique fingerprint of a file that changes if one bit changes. Used to prove the copy is exact.")],
    [T("CDR", "CDR"), T("بازسازی محتوا: عکس دوباره ساخته می‌شود تا هر چیز پنهانی در آن از بین برود.", "Content disarm and reconstruction: a photo is rebuilt so anything hidden in it is removed.")],
    [T("مانیفست امضاشده", "Signed manifest"), T("فایل _SCAN_MANIFEST.json کنار فایل‌های آرشیو، با امضای کیوسک؛ kiosk-mav-verify آن را بررسی می‌کند.", "The _SCAN_MANIFEST.json file next to archived files, signed by the kiosk; kiosk-mav-verify checks it.")],
    [T("بررسی ناکافی", "Not enough checks"), T("وقتی تعداد آنتی‌ویروس‌هایی که فایل را پاک دانسته‌اند کمتر از حد لازم است؛ فایل پاک اعلام نمی‌شود.", "When fewer engines than required called the file clean; the file is not declared clean.")],
    [T("نشست", "Session"), T("از ورود تا خروج یک کاربر.", "One user's time from sign-in to sign-out.")],
    [T("کد راه‌اندازی", "Setup code"), T("کد ۱۶ حرفی یک‌بارمصرفی که نصب‌کننده چاپ می‌کند تا فقط کسی که کیوسک را نصب کرده بتواند مدیر اصلی را بسازد.", "The one-time 16-character code the installer prints, so only whoever installed the kiosk can create the first administrator.")],
    [T("ورود دومرحله‌ای (TOTP)", "Two-step sign-in (TOTP)"), T("علاوه بر رمز، کد ۶ رقمی‌ای که برنامه گوشی هر ۳۰ ثانیه می‌سازد؛ با اسکن یک کد QR راه‌اندازی می‌شود.", "Besides the password, a 6-digit code a phone app makes every 30 seconds; set up by scanning a QR code.")],
    [T("حالت لمسی", "Touch mode"), T("دکمه‌های بزرگ‌تر و صفحه‌کلید روی صفحه، روی همان صفحه‌ها.", "Bigger buttons and an on-screen keyboard, on the same screens.")],
    [T("LDAP / Active Directory", "LDAP / Active Directory"), T("فهرست کاربران شبکه سازمان؛ کاربران با همان نام و رمز شبکه وارد می‌شوند.", "The company's network user directory; users sign in with their network name and password.")],
    [T("SSO / OIDC", "SSO / OIDC"), T("ورود سازمانی یک‌جا: با حساب سازمان و بدون رمز جدا برای کیوسک.", "Single sign-on: with the company account, no separate kiosk password.")],
  ];

  /* "How do I…" list on the guide's first page (section ids). The admin list is in backend/app/admin_guide.js. */
  const QUICK = {
    all: ["mav-scan", "mav-results", "flow", "step-files", "archives", "unlock-drive", "secure-storage", "results", "p-format", "history"],
  };

  window.KMGuide = { chapters: CHAPTERS, words: WORDS, quick: QUICK };
})();
