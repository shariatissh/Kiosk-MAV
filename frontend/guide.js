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
      intro: T("کیوسک به چه کاری می‌آید، چطور وارد شوید و صفحه را چطور برای خودتان راحت‌تر کنید.", "What the kiosk does, how to sign in and how to make the screen comfortable."),
      sections: [
        {
          id: "what-is", title: T("کیوسک چه کار می‌کند؟", "What does the kiosk do?"),
          summary: T("فایل‌های فلش یا هارد شما را با چند آنتی‌ویروس بررسی می‌کند و فقط فایل‌های سالم را به آرشیو سازمان می‌فرستد.", "It checks the files on a USB drive with several antivirus engines and sends only clean files to the archive."),
          pages: [],
          steps: [
            T("حافظه USB یا هارد بیرونی را به کیوسک وصل می‌کنید.", "You plug a USB stick or external disk into the kiosk."),
            T("کیوسک فقط به پسوند فایل اعتماد نمی‌کند و محتوای واقعی آن را نگاه می‌کند. اگر پسوند اشتباه است ولی محتوا بی‌خطر و از همان نوع است (مثلاً عکس PNG که اسمش .jpg است)، فایل با محتوای واقعی‌اش بررسی و با یک یادداشت منتقل می‌شود. فقط وقتی فایل «جعلی» حساب می‌شود که چیز خطرناکی پشت یک اسم بی‌خطر پنهان شده باشد، مثل برنامه، اسکریپت یا فایل فشرده‌ای که اسمش شبیه عکس یا سند است. در سندها (Word، Excel، PDF و…) کدهای خودکار مثل ماکرو و اسکریپت هم بررسی می‌شوند.", "The kiosk reads what each file really is. If the extension is wrong but the content is harmless and of the same kind (a PNG photo named .jpg, for example), the file is checked as what it really is and transferred with a note. A file is “disguised” only when something dangerous hides behind a harmless name, such as a program, script or archive named like a photo or document. Documents (Word, Excel, PDF…) are also checked for macros and scripts."),
            T("هر فایل با همه آنتی‌ویروس‌هایی که روشن هستند بررسی می‌شود.", "Every file is checked by every active antivirus engine."),
            T("فایل‌های سالم بدون هیچ تغییری در مقصد ذخیره می‌شوند و کیوسک مطمئن می‌شود نسخه ذخیره‌شده دقیقاً همان فایل اصلی است. فایل آلوده به جای آرشیو، رمزگذاری‌شده در قرنطینه (یک انبار امن و بسته) نگه داشته می‌شود.", "Clean files are copied bit for bit to the destination and verified with SHA-256. Infected files stay encrypted in quarantine."),
            T("برای هر انتقال یک رسید ثبت می‌شود که نتیجه تک‌تک فایل‌ها را نشان می‌دهد.", "Every transfer gets a receipt with the result for each file."),
          ],
          tips: [T("«نقش» هر کاربر (مثلاً عکاس، کارمند اداری یا مهندس) مشخص می‌کند چه نوع فایل‌هایی را می‌تواند منتقل کند (مثلاً عکس و ویدیو، اسناد اداری، نقشه‌های مهندسی، داده‌های علمی یا فرمت‌های خاص سازمان)، تا چه حجمی و به کدام مقصد.", "Each user's role decides which formats (for example photos and video, office documents, engineering drawings, scientific data or the organisation's own formats), how much and to which destination.")],
          example: T("سارا احمدی، خبرنگار، بعد از مصاحبه کارت حافظه دوربین را با یک کارت‌خوان USB به کیوسک وصل می‌کند. هشت دقیقه بعد ۲۴۰ فایل ویدیو و عکس در پوشه «مصاحبه وزیر» آرشیو است و سارا رسیدش را در «انتقال‌های من» می‌بیند.",
            "Sara Ahmadi, a reporter, plugs her camera card into the kiosk with a USB reader after an interview. Eight minutes later 240 video and photo files are in the archive folder “Minister interview”, and Sara sees the receipt in “My transfers”."),
          keywords: T("معرفی کیوسک آنتی ویروس اسکن usb آرشیو", "about intro antivirus scan usb archive kiosk"),
        },
        {
          id: "guide-use", title: T("از این راهنما چطور استفاده کنم؟", "How do I use this guide?"),
          summary: T("دکمه ؟ راهنمای همان صفحه‌ای را که در آن هستید باز می‌کند و دکمه «برو به این صفحه» شما را مستقیم به جای مورد نظر می‌برد.", "The ? button opens the guide for the screen you are on, and “Go to this screen” takes you to the right place."),
          shots: [{ img: "guide-home", cap: T("صفحه اول راهنما: جستجو، «چطور…» و فصل‌ها.", "The guide's first page: search, “How do I…” and the chapters.") }],
          pages: [],
          steps: [
            T("در هر صفحه، دکمه **؟** بالای صفحه را بزنید تا توضیح همان صفحه باز شود.", "On any screen, tap **?** at the top; the part of the guide about that screen opens."),
            T("در صفحه اول راهنما، کاری را که می‌خواهید انجام دهید در کادر جستجو بنویسید؛ مثلاً «فرمت» یا «رمز».", "On the guide's first page, type what you want to do in the search, for example “format” or “password”."),
            T("در هر بخش، **برو به این صفحه** را بزنید؛ همان صفحه باز می‌شود و جایی که باید روی آن کار کنید چند لحظه پررنگ می‌شود.", "In a section, tap **Go to this screen**; that screen opens and the exact spot lights up for a moment."),
            T("برای برگشتن به همان بخش راهنما، دکمه **بازگشت به راهنما** را که پایین صفحه پیدا می‌شود بزنید.", "Tap **Back to the guide** at the bottom of the screen to return to the same section."),
          ],
          tips: [T("هر بخش یک مثال از کار واقعی دارد و یک قسمت «اگر چیزی درست کار نکرد».", "Every section has a real example and an “If something goes wrong” part."),
            T("بیشتر بخش‌ها تصویری از همان صفحه دارند؛ برای دیدن تصویر بزرگ‌تر رویش بزنید و با **×** آن را ببندید.", "Many sections show a picture of the screen; tap the picture to see it larger and close it with **×**.")],
          example: T("سارا احمدی در قدم «فایل‌ها» است و نمی‌داند فایل mov او مجاز است یا نه. دکمه ؟ را می‌زند و بخش «قدم ۲: انتخاب فایل‌ها» باز می‌شود و نشان می‌دهد فهرست فرمت‌های مجاز را کجا ببیند.",
            "Sara Ahmadi is on the “Files” step and doesn't know whether her mov file is allowed. She taps ? and “Step 2: Choosing the files” opens and tells her where the list of allowed formats is."),
          keywords: T("راهنما کمک آموزش علامت سوال جستجو", "help guide manual question mark how search"),
        },
        {
          id: "sign-in", title: T("ورود به کیوسک", "Signing in"),
          summary: T("با نام کاربری و رمز خودتان، با حساب شبکه سازمان (Active Directory) یا با دکمه ورود سازمانی (SSO) وارد شوید.", "Sign in with your user name and password, your company account (Active Directory) or the company sign-in (SSO) button."),
          shots: [{ img: "login", cap: T("صفحه ورود: نام کاربری و رمز خود را بنویسید.", "The sign-in screen: type your user name and password.") }],
          pages: ["login"], where: { view: "login", spot: "#login-username" },
          steps: [
            T("در کادر **نام کاربری**، نام کاربری خودتان را بنویسید (همانی که مدیر سیستم به شما داده، یا همان نامی که با آن به شبکه سازمان وارد می‌شوید).", "Type your name in **User name** (the one your administrator gave you, or your company network user name)."),
            T("در **رمز عبور** رمزتان را بنویسید و **ورود** را بزنید.", "Type your password in **Password** and tap **Sign in**."),
            T("اگر ورود دومرحله‌ای برایتان روشن است، کادر **کد تأیید دومرحله‌ای** هم نمایش داده می‌شود؛ کد ۶ رقمی را از برنامه گوشی‌تان بخوانید، بنویسید و دوباره **ورود** را بزنید.", "If you use two-step sign-in, the **Two-step code** field appears; type the 6-digit code from your phone app and tap **Sign in** again."),
            T("اگر سازمان شما ورود یکپارچه (SSO) دارد، به جای نوشتن رمز می‌توانید دکمه‌ای را که زیر کلمه **یا** است بزنید (مثلاً **ورود سازمانی (SSO)**).", "If your company has single sign-on, tap the button under **or** instead (for example **Company sign-in (SSO)**)."),
          ],
          tips: [
            T("اگر گزینه **روش ورود** را می‌بینید، می‌توانید نوع حساب را انتخاب کنید: حسابی که مدیر روی همین کیوسک ساخته (محلی) یا حساب شبکه سازمان (Active Directory). معمولاً همان **خودکار** درست کار می‌کند.", "Under **Sign-in method** (when shown) you can pick a local or Active Directory account; **Automatic** is usually enough."),
            T("کیوسک را دیگران هم استفاده می‌کنند؛ پس کارتان که تمام شد، روی نام خودتان در بالای صفحه بزنید و **خروج** را انتخاب کنید.", "On a shared kiosk, always tap **Sign out** in the menu under your name when you are done."),
          ],
          example: T("سارا نام کاربری شبکه‌اش «s.ahmadi» و رمز همیشگی‌اش را می‌نویسد. چون ورود دومرحله‌ای دارد، کد ۴۸۲۹۱۷ را از برنامه گوشی وارد می‌کند و صفحه «حافظه را به کیوسک وصل کنید» باز می‌شود.",
            "Sara types her network user name “s.ahmadi” and her usual password. Because she uses two-step sign-in, she enters 482917 from her phone app, and “Plug in your drive” opens."),
          trouble: [
            [T("«نام کاربری یا رمز عبور درست نیست.»", "“Wrong user name or password.”"), T("ببینید صفحه‌کلید روی انگلیسی باشد و Caps Lock روشن نباشد؛ رمز همیشه با حروف انگلیسی نوشته می‌شود و حروف بزرگ و کوچک در آن فرق دارند.", "Check upper and lower case and the keyboard language. Passwords are typed in Latin letters.")],
            [T("«به‌خاطر چند تلاش ناموفق، ورود چند دقیقه قفل است.»", "“Too many failed attempts. Try again in a few minutes.”"), T("چند دقیقه صبر کنید. اگر رمز را فراموش کرده‌اید، از مدیر سیستم بخواهید یک رمز تازه برایتان بگذارد.", "Wait a few minutes. If you forgot the password, ask your administrator to set a new one for you.")],
          ],
          keywords: T("ورود لاگین رمز نام کاربری sso اکتیو دایرکتوری ldap کد دومرحله ای قفل", "login sign in password username sso active directory ldap two-step code locked"),
        },
        {
          id: "password", title: T("تغییر رمز و ورود دومرحله‌ای", "Changing your password and two-step sign-in"),
          summary: T("رمزتان را از منوی زیر نام خودتان عوض کنید، و برای امنیت بیشتر ورود دومرحله‌ای را روشن کنید.", "Change a local account's password from the menu under your name, and turn on two-step sign-in for more safety."),
          pages: [],
          steps: [
            T("بالای صفحه روی نام خودتان بزنید.", "Tap your name at the top of the screen."),
            T("**تغییر رمز عبور** را بزنید، رمز فعلی را بنویسید، رمز تازه را دو بار بنویسید و ذخیره کنید.", "Tap **Change password**, type the current password and the new one twice, and save."),
            T("برای روشن کردن ورود دومرحله‌ای، **فعال‌سازی ورود دومرحله‌ای** را بزنید تا یک کد QR (مربع سیاه‌وسفید) روی صفحه نمایش داده شود.", "For two-step sign-in tap **Turn on two-step sign-in**. A QR code appears on the screen."),
            T("یک برنامه تأیید هویت روی گوشی‌تان باز کنید (مثل Google Authenticator یا Microsoft Authenticator)، گزینه «افزودن حساب» و بعد «اسکن کد QR» را بزنید و دوربین گوشی را جلوی کد روی صفحه بگیرید.", "In an authenticator app on your phone (Google Authenticator, Microsoft Authenticator or any TOTP app) choose “Add account”, then scan a QR code, and point the camera at the code."),
            T("برنامه یک کد ۶ رقمی نشان می‌دهد؛ آن را در کادر پایین بنویسید و **فعال کن** را بزنید.", "Type the 6-digit code the app shows in the box below and tap **Turn on**."),
          ],
          tips: [
            T("رمز تازه باید دست‌کم ۱۲ حرف باشد، دست‌کم سه نوع از این‌ها را داشته باشد: حرف کوچک، حرف بزرگ، عدد و نماد (مثل # یا !)، و نام کاربری شما در آن نباشد.", "New password: at least 12 characters using three of lower case, upper case, digits and symbols, and not the user name."),
            T("اولین بار که با رمزی که مدیر به شما داده وارد می‌شوید، کیوسک پیش از هر کاری از شما می‌خواهد رمز تازه‌ای برای خودتان بگذارید.", "When you first sign in with a password your administrator gave you, the kiosk asks for a new one before anything else."),
            T("اگر با حساب شبکه سازمان (Active Directory) یا ورود سازمانی (SSO) وارد می‌شوید، رمزتان را باید در سیستم خود سازمان عوض کنید، نه اینجا.", "Active Directory and SSO accounts change their password in the company system, not here."),
          ],
          example: T("رضا برای سارا حساب محلی با رمز موقت «Kiosk-Start-2026» ساخته است. سارا بار اول که وارد می‌شود، رمز «Mosahebe#Vazir7» را انتخاب می‌کند و بعد ورود دومرحله‌ای را با گوشی‌اش روشن می‌کند.",
            "Reza created a local account for Sara with the temporary password “Kiosk-Start-2026”. The first time she signs in she picks “Interview#Minister7”, then turns on two-step sign-in with her phone."),
          trouble: [
            [T("«تکرار رمز با رمز تازه یکی نیست.»", "“The two new passwords are different.”"), T("رمز تازه را دوباره با دقت در هر دو خانه بنویسید.", "Type the new password again carefully in both fields.")],
            [T("گوشی‌ای که برنامه تأیید هویت روی آن بود گم شده است.", "I lost the phone with the authenticator app."), T("از مدیر سیستم بخواهید ورود دومرحله‌ای حسابتان را بازنشانی کند.", "Ask your administrator to reset two-step sign-in for your account.")],
            [T("دوربین گوشی کد QR را نمی‌خواند.", "The phone camera does not read the QR code."), T("نور صفحه را بیشتر کنید و گوشی را کمی دورتر بگیرید. اگر باز هم نشد، **دوربین ندارید؟ کلید را دستی وارد کنید** را بزنید و کلید ۳۲ حرفی را که نشان داده می‌شود، در برنامه گوشی با گزینه «وارد کردن کلید» بنویسید.", "Make the screen brighter and hold the phone a little further away. If it still fails, tap **No camera? Type the key instead** and type that 32-character key in the app (its “Enter a setup key” option).")],
            [T("«کد نادرست است» با اینکه کد را درست زدم.", "“Invalid code” although I typed it right."), T("ساعت گوشی باید روی «تنظیم خودکار» باشد. کد هر ۳۰ ثانیه عوض می‌شود؛ صبر کنید کد تازه بیاید و همان را بنویسید.", "The phone's clock must be set automatically (from the network); the code changes every 30 seconds, so type the new one.")],
          ],
          keywords: T("تغییر رمز پسورد دو مرحله ای totp گوگل آتنتیکیتور امنیت کد qr کیو آر اسکن دوربین", "change password two-step 2fa totp authenticator security qr code scan camera"),
        },
        {
          id: "setup-start", title: T("راه‌اندازی اولیه کیوسک: شروع", "First-run setup of the kiosk: getting started"),
          summary: T("کیوسکی که تازه نصب شده، پیش از اینکه کسی وارد شود صفحه «راه‌اندازی اولیه» را نشان می‌دهد. اینجا کد راه‌اندازی را وارد می‌کنید و حساب مدیر اصلی را می‌سازید.", "A freshly installed kiosk shows the “first-run setup” screen before anyone signs in: the setup code and creating the first administrator."),
          pages: ["setup:welcome", "setup:admin", "setup"], where: { view: "setup", step: "welcome", spot: "#su-code" },
          steps: [
            T("نشانی‌ای را که در پایان نصب روی صفحه نوشته شده (مثل https://192.168.10.20/) در مرورگر یک رایانه در همان شبکه باز کنید، یا مستقیم با صفحه خود کیوسک کار کنید. مرورگر یک بار هشدار امنیتی (گواهی) نشان می‌دهد؛ آن را بپذیرید.", "Open the kiosk address the installer printed at the end (such as https://192.168.10.20/) in a browser on a computer in the same network, or use the kiosk's own screen. Accept the certificate warning once."),
            T("در مرحله **خوش آمدید** زبان را انتخاب کنید، **کد راه‌اندازی** ۱۶ حرفی را که در پایان نصب نشان داده شده بنویسید و **ادامه** را بزنید. لازم نیست خط تیره بگذارید و فرقی ندارد حروف را بزرگ بنویسید یا کوچک.", "In **Welcome** choose the language, type the 16-character **Setup code** the installer printed (dashes and upper or lower case do not matter) and tap **Continue**."),
            T("در مرحله **مدیر اصلی** نام کاربری، نامی که روی صفحه نشان داده می‌شود و رمز را (دو بار) بنویسید. هر شرطی از رمز که هنوز رعایت نشده، در فهرست زیر رمز به رنگ قرمز است.", "In **First administrator** type the user name, display name and the password twice. The list under the password shows in red the rules not met yet."),
            T("در کادر **شبکه مدیریت** نشانی شبکه همین رایانه‌ای که با آن کار می‌کنید از قبل نوشته شده است. این کادر مشخص می‌کند مدیر از کدام شبکه‌ها اجازه ورود دارد؛ آن را پاک نکنید و اگر لازم است شبکه‌های دیگر را با ویرگول جدا کنید و اضافه کنید.", "Under **Management network** the network of the computer you are using is filled in; keep it, and add other networks separated by commas if needed."),
            T("**ساختن مدیر و ادامه** را بزنید. از این لحظه با همین حساب وارد شده‌اید و بقیه مرحله‌ها (مثل ورود دومرحله‌ای با کد QR) در همین صفحه ادامه پیدا می‌کنند.", "Tap **Create administrator and continue**. From here on you are signed in with this account, and the next steps (two-step sign-in with a QR code and the rest) continue on the same screen."),
          ],
          tips: [
            T("کد راه‌اندازی فقط یک بار و فقط تا ۷۲ ساعت بعد از نصب کار می‌کند، و اگر ۱۰ بار اشتباه وارد شود باطل می‌شود. کسی که کیوسک را نصب کرده می‌تواند روی خود کیوسک کد تازه‌ای بگیرد.", "The setup code works once and for 72 hours, and is cancelled after 10 wrong tries. Whoever installed the kiosk can get a new one on the kiosk itself."),
            T("وقتی مدیر اصلی ساخته شد، این صفحه برای همیشه بسته می‌شود و دیگر هیچ‌کس نمی‌تواند با کد، مدیر تازه بسازد.", "Once the first administrator exists this public screen closes for good; nobody can create an administrator with a code any more."),
            T("تا وقتی راه‌اندازی تمام نشده، صفحه ورود پیام «راه‌اندازی کیوسک هنوز تمام نشده» را نشان می‌دهد و فقط مدیر می‌تواند وارد شود.", "Until setup is finished the sign-in screen says “The kiosk is still being set up” and only the administrator can sign in."),
          ],
          example: T("مهندس شبکه کیوسک را نصب کرد و کد DCE3-UYPX-SDJF-HGPA را به رضا داد. رضا از رایانه‌اش در شبکه 192.168.10.0/24 نشانی کیوسک را باز کرد، کد را زد، مدیر «reza.admin» را با رمز «Kiosk#Archive-2026» ساخت و به گام ورود دومرحله‌ای رسید.", "The network engineer installed the kiosk and gave Reza the code DCE3-UYPX-SDJF-HGPA. From his computer in 192.168.10.0/24 Reza opened the kiosk address, typed the code, created the administrator “reza.admin” with the password “Kiosk#Archive-2026” and reached the two-step sign-in step."),
          trouble: [
            [T("«کد درست نیست. … تلاش دیگر باقی است.»", "“Wrong code. … tries left.”"), T("کد را دوباره با دقت بنویسید. در این کدها حرف O و I و عدد 0 و 1 هیچ‌وقت به کار نمی‌رود، پس اگر چیزی شبیه آن‌ها می‌بینید، حرف دیگری است.", "Type the code again carefully; codes never contain the letters O and I or the digits 0 and 1.")],
            [T("«کد راه‌اندازی معتبری وجود ندارد»", "“There is no valid setup code”"), T("کد قبلاً استفاده شده، وقتش تمام شده یا باطل شده است. از کسی که کیوسک را نصب کرده بخواهید کد تازه‌ای بگیرد؛ دستور گرفتن کد تازه روی همین صفحه نوشته شده است.", "The code was used, expired or cancelled. Ask whoever installed the kiosk for a new one; the command is shown on this screen.")],
            [T("«شبکه‌های مدیریت باید این رایانه را شامل شوند…»", "“The management networks must include this computer…”"), T("شبکه رایانه خودتان را از کادر **شبکه مدیریت** پاک نکنید؛ وگرنه خودتان دیگر نمی‌توانید وارد شوید. به جای آن می‌توانید فقط نشانی همین رایانه را بنویسید (مثل 192.168.10.7).", "Do not remove your own computer's network from **Management network** (or add the computer's address, such as 192.168.10.7).")],
            [T("«مدیر از قبل وجود دارد. وارد شوید.»", "“An administrator already exists. Sign in.”"), T("حساب مدیر اصلی قبلاً ساخته شده است؛ با همان حساب از صفحه ورود وارد شوید تا راه‌اندازی را ادامه دهید.", "The first administrator already exists; sign in with that account on the sign-in screen to continue setup.")],
          ],
          keywords: T("راه اندازی اولیه نصب کد راه اندازی ستاپ ویزارد مدیر اصلی اولین بار کیوسک تازه", "first run setup install setup code wizard first administrator new kiosk"),
        },
        {
          id: "touch", title: T("حالت لمسی و صفحه‌کلید روی صفحه", "Touch mode and the on-screen keyboard"),
          summary: T("با دکمه‌ای که شکل دست دارد (بالای صفحه)، همه دکمه‌ها بزرگ‌تر می‌شوند و هر جا لازم باشد چیزی بنویسید، یک صفحه‌کلید روی خود صفحه باز می‌شود.", "The hand button at the top makes every button bigger and opens an on-screen keyboard for every text field."),
          pages: [],
          steps: [
            T("دکمه **حالت لمسی** (شکل دست) را بالای صفحه بزنید. تا وقتی این حالت روشن است، دکمه آبی می‌ماند.", "Tap the **Touch mode** button (a hand) at the top. It turns blue while it is on."),
            T("روی هر کادری که باید در آن چیزی بنویسید بزنید تا صفحه‌کلید پایین صفحه باز شود. با **EN / فا** زبان صفحه‌کلید عوض می‌شود و با **⇧** حروف بزرگ انگلیسی می‌نویسید.", "Tap any text field; the keyboard opens at the bottom. **EN / فا** switches the language and **⇧** gives capital Latin letters."),
            T("دکمه **↵** شما را به کادر خالی بعدی می‌برد (مثلاً از نام کاربری به رمز) و در کادر آخر، فرم را می‌فرستد.", "**↵** moves to the next empty field (for example from user name to password) and submits on the last one."),
            T("برای خاموش کردن، همان دکمه دست را دوباره بزنید.", "To turn it off, tap the hand button again."),
          ],
          tips: [
            T("این انتخاب فقط تا وقتی کیوسک باز است می‌ماند؛ اگر صفحه بسته یا دوباره باز شود، کیوسک به حالت همیشگی‌اش برمی‌گردد.", "Your choice lasts for this session only; when the browser is closed or reloaded, the kiosk goes back to its default."),
            T("برای نوشتن رمز و نام کاربری، صفحه‌کلید خودش روی انگلیسی باز می‌شود.", "For passwords and user names the keyboard opens in English by itself."),
          ],
          example: T("کیوسک خبرگزاری یک نمایشگر لمسی دیواری دارد. مریم توکلی، تصویربردار، دستکش به دست دارد؛ دکمه دست را می‌زند، دکمه‌ها بزرگ می‌شوند و نام کاربری‌اش را با صفحه‌کلید روی صفحه می‌نویسد.",
            "The newsroom kiosk has a wall-mounted touch screen. Maryam Tavakoli, a camera operator, is wearing gloves; she taps the hand button, the buttons grow, and she types her user name on the on-screen keyboard."),
          trouble: [
            [T("صفحه‌کلید روی دکمه **ورود** افتاده.", "The keyboard covers the **Sign in** button."), T("**↵** را بزنید تا ورود انجام شود، یا صفحه را کمی به بالا بکشید.", "Tap **↵** to submit, or scroll the page up a little.")],
            [T("صفحه‌کلید باز نمی‌شود.", "The keyboard doesn't open."), T("ببینید دکمه دست آبی باشد، بعد دوباره روی کادر بزنید.", "Make sure the hand button is blue, then tap the field again.")],
          ],
          keywords: T("لمسی تاچ صفحه کلید مجازی دکمه بزرگ کیوسک دیواری دست", "touch screen on-screen keyboard osk bigger buttons kiosk hand"),
        },
        {
          id: "look", title: T("زبان، ظاهر روشن و تیره", "Language, light and dark look"),
          summary: T("زبان (فارسی یا انگلیسی) و رنگ صفحه (روشن یا تیره) را از نوار بالای صفحه انتخاب کنید.", "Pick Persian or English and a light or dark look from the top bar."),
          pages: [],
          steps: [
            T("در نوار بالا **فا** یا **EN** را بزنید.", "Tap **فا** or **EN** in the top bar."),
            T("با دکمه ماه یا خورشید، صفحه تیره یا روشن می‌شود.", "The moon or sun button picks the dark or light look."),
            T("روی گوشی (و برای مدیران همیشه) این دو گزینه در منویی است که با زدن روی نام خودتان بالای صفحه باز می‌شود.", "On a phone, and always for administrators, both options are in the menu under your name (top of the screen)."),
          ],
          tips: [T("این دو انتخاب فقط تا وقتی شما وارد هستید می‌ماند؛ نفر بعدی کیوسک را با زبان و رنگی می‌بیند که سازمان انتخاب کرده است.", "Both choices last for this session only; the next person sees the kiosk in the organisation's default language and look.")],
          example: T("جان، همکار خارجی، روی کیوسک EN را می‌زند و همه صفحه‌ها چپ‌به‌راست و انگلیسی می‌شوند.", "John, a foreign colleague, taps EN on the kiosk and every screen turns English, left to right."),
          keywords: T("زبان انگلیسی فارسی تیره روشن دارک تم", "language english persian farsi dark light theme"),
        },
        {
          id: "idle", title: T("خروج خودکار و کیوسک مشترک", "Automatic sign-out on a shared kiosk"),
          summary: T("اگر چند دقیقه با کیوسک کاری نکنید، کیوسک برای امنیت، شما را از حسابتان خارج می‌کند؛ ولی وسط انتقال فایل هیچ‌وقت این کار را نمی‌کند.", "If you do nothing for a few minutes, the kiosk signs you out for safety; never during a transfer."),
          pages: [],
          steps: [
            T("سی ثانیه پیش از خروج، پیامی می‌آید که می‌گوید به‌زودی خارج می‌شوید؛ اگر می‌خواهید بمانید، هر جای صفحه را بزنید.", "Thirty seconds before, “Signing out in 30 seconds because of inactivity” appears; tap anywhere to stay."),
            T("بعد از خروج، هر چه روی صفحه بود و هر اطلاعاتی از کار شما پاک می‌شود تا نفر بعدی چیزی از آن نبیند.", "After sign-out the screen, sheets and session data are wiped so the next person sees nothing."),
          ],
          tips: [T("این چند دقیقه را سازمان شما تعیین کرده است؛ اگر برای کارتان کم است، به مدیر سیستم بگویید.", "Your organisation sets how long the kiosk waits; if it is too short for your work, tell your administrator.")],
          example: T("سارا انتقال را شروع می‌کند و برای قهوه می‌رود. انتقال ۲۰ دقیقه طول می‌کشد و او خارج نمی‌شود؛ ده دقیقه بعد از پایان، کیوسک خودش خارج می‌شود.", "Sara starts a transfer and goes for coffee. The transfer takes 20 minutes and she is not signed out; ten minutes after it ends, the kiosk signs her out."),
          keywords: T("خروج خودکار بی کاری تایم اوت نشست امنیت مشترک", "idle timeout automatic sign out session shared security"),
        },
      ],
    },

    /* ================================================================ transfer */
    {
      id: "transfer", icon: "usb", color: "#059669", who: "all", roles: ["kiosk"],
      title: T("انتقال فایل، قدم به قدم", "Transferring files, step by step"),
      intro: T("انتقال پنج قدم دارد: حافظه، فایل‌ها، مقصد، بررسی، و اسکن و انتقال. در هر قدم فقط یک چیز از شما پرسیده می‌شود.", "Five steps: drive, files, destination, review, and scan & transfer. Each step asks one question."),
      sections: [
        {
          id: "flow", title: T("پنج قدم در یک نگاه", "The five steps at a glance"),
          summary: T("نوار بالای صفحه نشان می‌دهد در کدام قدم هستید؛ دکمه‌ای که شما را جلو می‌برد همیشه پایین صفحه است.", "The bar at the top shows where you are; the main button is always at the bottom."),
          pages: ["kiosk"], where: { view: "kiosk" },
          steps: [
            T("**حافظه**: فلش یا هارد را وصل کنید و وقتی روی صفحه پیدا شد، رویش بزنید ([[step-drive]]).", "**Drive**: plug in the drive and tap it ([[step-drive]])."),
            T("**فایل‌ها**: انتخاب کنید همه فایل‌های مجاز منتقل شوند یا فقط چند پوشه و فایل مشخص ([[step-files]]).", "**Files**: all allowed files, or only chosen folders and files ([[step-files]])."),
            T("**مقصد**: یک نام برای این کار بنویسید و جایی را که فایل‌ها باید ذخیره شوند انتخاب کنید ([[step-dest]]).", "**Destination**: a project name and where the files go ([[step-dest]])."),
            T("**بررسی**: کیوسک محتوای فایل‌ها را نگاه می‌کند تا نوع واقعی آن‌ها را بفهمد و فهرست نهایی را نشان می‌دهد ([[step-review]]).", "**Review**: the kiosk reads what the files really are and shows the final list ([[step-review]])."),
            T("**اسکن و انتقال**: آنتی‌ویروس‌ها فایل‌ها را بررسی می‌کنند و فقط فایل‌های سالم به مقصد فرستاده می‌شوند ([[step-run]]).", "**Scan & transfer**: the engines check the files and clean files are copied ([[step-run]])."),
          ],
          tips: [T("با دکمه برگشت (پایین صفحه، کنار دکمه اصلی) به قدم قبل برمی‌گردید و انتخاب‌هایتان از بین نمی‌رود.", "The back button next to the main button (at the bottom) returns to the previous step; your choices are kept.")],
          example: T("سارا: حافظه «SanDisk 64GB» ← همه فایل‌های مجاز ← پروژه «مصاحبه وزیر» به «آرشیو خبر» ← ۲۴۰ فایل آماده ← شروع اسکن و انتقال.", "Sara: drive “SanDisk 64GB” → All allowed files → project “Minister interview” to “News archive” → 240 files ready → Scan and transfer."),
          keywords: T("مراحل قدم ها روند انتقال شروع", "steps flow how to transfer start"),
        },
        {
          id: "step-drive", title: T("قدم ۱: وصل کردن حافظه", "Step 1: Plugging in the drive"),
          summary: T("فلش، هارد یا SSD بیرونی، یا کارت حافظه را وصل کنید؛ کیوسک خودش آن را پیدا می‌کند و روی صفحه نشان می‌دهد.", "Plug in a USB stick, an external disk or SSD, or a memory card; it appears on the screen by itself."),
          shots: [{ img: "kiosk-1", cap: T("قدم ۱: کیوسک حافظه‌ای را که وصل کردید پیدا کرده است؛ رویش بزنید.", "Step 1: the drive you plugged in was found; tap it.") }],
          pages: ["kiosk:1"], where: { view: "kiosk" },
          steps: [
            T("حافظه را وصل کنید: فلش USB، هارد یا SSD بیرونی، NVMe در قاب USB، یا کارت حافظه دوربین با کارت‌خوان. تا وقتی صفحه **حافظه را به کیوسک وصل کنید** باز است، کیوسک هر چند ثانیه یک بار خودش دنبال حافظه می‌گردد.", "Plug in the drive: a USB stick, an external hard disk or SSD, an NVMe in a USB enclosure, or a camera card in a card reader. The **Plug in your drive** screen looks again every few seconds by itself."),
            T("وقتی پیام **حافظه شما پیدا شد** آمد، روی کادر حافظه بزنید. زیر نام حافظه، نوع آن، سیستمی که با آن ساخته شده (مثلاً APFS برای مک یا NTFS برای ویندوز) و ظرفیتش نوشته شده است.", "When **Your drive is here** appears, tap the drive's card. Under the name you see the kind of drive, its format (for example Mac APFS or Windows NTFS) and its size."),
            T("اگر چند حافظه وصل است، یا حافظه شما به چند بخش (پارتیشن) تقسیم شده، صفحه **کدام حافظه؟** نمایش داده می‌شود. بخش‌های هر حافظه زیر نام خودش آمده‌اند؛ بخشی را بزنید که فایل‌هایتان روی آن است.", "With several drives, or a drive with several parts (partitions), the screen shows **Which drive?**. The parts of one drive are listed together under its name; tap the one your files are on."),
            T("اگر کنار حافظه علامت قفل و عبارت **رمزگذاری‌شده؛ برای باز کردن بزنید** را دیدید، رویش بزنید و رمز حافظه را وارد کنید ([[unlock-drive]]).", "If the drive shows a lock and **Encrypted. Tap to unlock**, tap it and enter the password ([[unlock-drive]])."),
          ],
          tips: [
            T("پیش از بیرون کشیدن حافظه، دکمه **جدا کردن** کنار آن را بزنید تا فایل‌ها آسیب نبینند.", "**Eject** next to a drive removes it safely so no file is damaged."),
            T("کیوسک فقط فایل‌های حافظه شما را می‌خواند و هیچ چیزی روی آن نمی‌نویسد یا پاک نمی‌کند؛ چه حافظه مک باشد، چه ویندوز.", "The kiosk opens the drive read-only; nothing on your drive is changed, Mac and Windows drives included."),
            T("بخشی که کم‌رنگ است، خواندنی نیست و دلیلش زیر آن نوشته شده (مثلاً «فایل‌سیستمی پیدا نشد»). حافظه‌هایی که کیوسک می‌تواند بخواند در [[drives-supported]] آمده‌اند.", "A greyed-out part with a reason under it (for example “No file system found”) cannot be read. The drives the kiosk reads are listed in [[drives-supported]]."),
            T("حافظه امن سازمانی (با علامت سپر و عبارت «فقط مقصد است») هم در فهرست دیده می‌شود ولی نمی‌توانید آن را اینجا انتخاب کنید؛ چون فایل‌ها از حافظه خودتان خوانده می‌شوند و این حافظه فقط جای ذخیره آن‌هاست که در قدم ۳ انتخابش می‌کنید ([[secure-storage]]).", "A secure org drive (with a shield and “It is a destination only”) is listed too but cannot be picked; files are read from your own drive and written to it in step 3 ([[secure-storage]])."),
          ],
          example: T("سارا کارت CFexpress دوربین را در کارت‌خوان می‌گذارد و وصل می‌کند؛ بعد از دو ثانیه «EOS_DIGITAL، کارت حافظه · exFAT · ۱۲۸ گیگابایت» ظاهر می‌شود. رویش می‌زند و ادامه می‌دهد.", "Sara puts the camera's CFexpress card in the reader and plugs it in; after two seconds “EOS_DIGITAL, Memory card · exFAT · 128 GB” appears. She taps it and continues."),
          trouble: [
            [T("صفحه **انتقال فعلاً ممکن نیست** آمده.", "The **Transfers are paused** screen appears."), T("آنتی‌ویروس‌های کیوسک آماده کار نیستند و تا آماده نشوند هیچ فایلی منتقل نمی‌شود. صفحه هر ۳۰ ثانیه خودش دوباره امتحان می‌کند؛ به مدیر سیستم خبر دهید ([[p-paused]]).", "The kiosk's engines are not ready. The screen checks again every 30 seconds by itself; tell your administrator ([[p-paused]]).")],
            [T("حافظه ظاهر نمی‌شود.", "The drive doesn't appear."), T("حافظه را به درگاه USB دیگری بزنید و [[p-no-drive]] را ببینید.", "Try another port and see [[p-no-drive]].")],
            [T("بخشی از حافظه کم‌رنگ است.", "A part of the drive is greyed out."), T("دلیلش زیر همان بخش نوشته شده است. [[p-drive-unreadable]] را ببینید.", "The reason is written under it. See [[p-drive-unreadable]].")],
          ],
          keywords: T("وصل کردن حافظه فلش usb هارد اس اس دی ssd nvme کارت خوان کارت حافظه دوربین sd cfexpress پارتیشن جدا کردن eject", "plug drive usb stick flash disk ssd nvme card reader memory card camera sd cfexpress partition eject"),
        },
        {
          id: "drives-supported", title: T("چه حافظه‌هایی را می‌توانم وصل کنم؟", "Which drives can I plug in?"),
          summary: T("تقریباً هر حافظه بیرونی که با مک، ویندوز یا لینوکس آماده شده باشد. کیوسک هیچ‌وقت روی آن‌ها چیزی نمی‌نویسد.", "Almost any external drive, formatted on a Mac, Windows or Linux; all open read-only."),
          pages: [], where: { view: "kiosk" },
          steps: [
            T("نوع حافظه: فلش USB، هارد بیرونی (قدیمی یا جدید)، SSD بیرونی، NVMe در قاب USB، کارت‌خوان با کارت‌های SD و microSD و CFexpress و CFast و XQD و CompactFlash، و دیسک داده CD/DVD/Blu-ray.", "Kinds of drive: USB sticks, external hard disks (old or new), external SSDs, NVMe in a USB enclosure, card readers with SD, microSD, CFexpress, CFast, XQD and CompactFlash cards, and CD/DVD/Blu-ray data discs."),
            T("حافظه‌های ویندوزی: NTFS، exFAT و FAT32. حافظه‌ای که با BitLocker قفل شده با رمز یا کلید بازیابی‌اش باز می‌شود ([[unlock-drive]]).", "Windows formats: NTFS, exFAT and FAT32. A BitLocker drive opens with its password or recovery key ([[unlock-drive]])."),
            T("حافظه‌های مک: APFS (مک‌های امروزی)، Mac OS Extended یا HFS+ (مک‌های قدیمی‌تر) و exFAT. حافظه APFS که با FileVault رمز دارد، با همان رمز باز می‌شود.", "Mac formats: APFS (today's Macs), Mac OS Extended or HFS+ (older Macs) and exFAT. An APFS drive encrypted with FileVault opens with its password."),
            T("حافظه‌های لینوکسی: ext4، XFS و Btrfs، و حافظه رمزدار LUKS با رمزش.", "Linux formats: ext4, XFS and Btrfs, and encrypted LUKS with its password."),
          ],
          tips: [
            T("فایل‌هایی که مک، ویندوز یا دوربین برای کار خودشان می‌سازند (مثل .DS_Store، ._ ، .Trashes، $RECYCLE.BIN و فایل‌های فهرست دوربین) خودکار کنار گذاشته می‌شوند و جزو فایل‌های شما حساب نمی‌شوند.", "Mac and Windows system files (.DS_Store, ._ files, .Trashes, $RECYCLE.BIN, camera index files and the like) are left out by themselves and are not counted as your files."),
            T("بخش‌های پنهانی که خود سیستم‌عامل لازم دارد (مثل EFI، بازیابی و راه‌اندازی مک) نشان داده نمی‌شوند؛ فقط بخشی را می‌بینید که فایل‌های شما روی آن است.", "Hidden parts (EFI, recovery, Mac boot) are not shown; you only see the part your files are on."),
            T("حافظه NVMe که با درگاه Thunderbolt یا USB4 وصل شود، برای امنیت به طور پیش‌فرض کار نمی‌کند، چون این نوع اتصال می‌تواند مستقیم به حافظه داخلی کیوسک دسترسی پیدا کند. همان NVMe اگر در قاب USB باشد همیشه کار می‌کند. اگر واقعاً به آن نیاز دارید، از مدیر سیستم بپرسید.", "Thunderbolt or USB4 NVMe is off by default for security, because it gets direct access to the kiosk's memory; the same NVMe in a USB enclosure always works. If you need it, ask your administrator."),
          ],
          example: T("سارا یک SSD سامسونگ T7 دارد که روی مک با APFS آماده شده و یک هارد قدیمی WD که در ویندوز با NTFS آماده شده. هر دو را وصل می‌کند؛ هر دو با نوعشان روی صفحه می‌آیند و فایل‌هایشان خوانده می‌شود.", "Sara has a Samsung T7 SSD formatted APFS on a Mac and an old WD hard disk with Windows NTFS. She plugs in both; both appear with their kind and format and their files can be read."),
          trouble: [
            [T("«فایل‌سیستم … پشتیبانی نمی‌شود»", "“File system … is not supported”"), T("[[p-drive-unreadable]] را ببینید.", "See [[p-drive-unreadable]].")],
          ],
          keywords: T("مک ویندوز apfs hfs ntfs exfat fat32 ext4 bitlocker filevault luks قالب فرمت حافظه پشتیبانی کارت حافظه دوربین cfexpress dvd", "mac windows apfs hfs ntfs exfat fat32 ext4 bitlocker filevault luks format file system supported camera card cfexpress dvd"),
        },
        {
          id: "unlock-drive", title: T("باز کردن حافظه رمزگذاری‌شده (BitLocker، FileVault)", "Opening an encrypted drive (BitLocker, FileVault)"),
          summary: T("رمز حافظه یا کلید بازیابی BitLocker را یک بار وارد کنید. حافظه باز می‌شود (فقط برای خواندن) و رمز شما جایی ذخیره نمی‌شود.", "Enter the drive's password or BitLocker recovery key once; the drive opens read-only and the password is not stored."),
          pages: [], where: { view: "kiosk" },
          steps: [
            T("روی حافظه‌ای بزنید که علامت قفل دارد و زیرش نوشته **رمزگذاری‌شده؛ برای باز کردن بزنید**.", "Tap the drive with the lock that says **Encrypted. Tap to unlock**."),
            T("در پنجره **باز کردن قفل حافظه**، رمز را بنویسید. برای BitLocker می‌توانید به جای رمز، کلید بازیابی ۴۸ رقمی را بنویسید؛ خط تیره‌ها را بگذارید یا نگذارید فرقی ندارد.", "In **Unlock the drive**, type the password. For BitLocker you can type the 48-digit recovery key instead, with or without dashes."),
            T("**باز کردن** را بزنید. حافظه باز می‌شود و قدم ۲ (انتخاب فایل‌ها) می‌آید.", "Tap **Unlock**. The drive opens and step 2 (choosing files) appears."),
          ],
          tips: [
            T("رمز فقط برای همین یک بار به کار می‌رود؛ در هیچ گزارش یا فایلی نوشته نمی‌شود. با جدا کردن حافظه، دوباره قفل می‌شود.", "The password is used only this once; it is never written to a report or file. When the drive is ejected it is locked again."),
            T("اگر رمز پنج بار اشتباه وارد شود، تا ۱۵ دقیقه دیگر نمی‌توانید آن حافظه را باز کنید و مدیر سیستم هم از آن باخبر می‌شود.", "Five wrong passwords lock the drive for 15 minutes, and the administrator sees it in the events."),
            T("کلید بازیابی BitLocker معمولاً یکی از این جاهاست: حساب مایکروسافتِ صاحب حافظه (account.microsoft.com/devicerecoverykey)، فایل یا کاغذی که موقع روشن کردن BitLocker ذخیره یا چاپ شد، یا نزد واحد فناوری اطلاعات.", "The BitLocker recovery key is usually in the owner's Microsoft account (account.microsoft.com/devicerecoverykey), in the file or printout saved when BitLocker was turned on, or with IT."),
          ],
          example: T("حافظه سازمانی علی با BitLocker قفل است. علی روی آن می‌زند، رمز «Ali-Proj-2026» را می‌نویسد و **باز کردن** را می‌زند؛ فایل‌های پروژه‌اش نشان داده می‌شوند.", "Ali's company stick is locked with BitLocker. He taps it, types the password “Ali-Proj-2026” and taps **Unlock**; his project files appear."),
          trouble: [
            [T("«رمز یا کلید بازیابی درست نیست. … بار دیگر می‌توانید امتحان کنید.»", "“The password or recovery key is wrong. … tries left.”"), T("ببینید صفحه‌کلید روی زبان درست باشد و Caps Lock روشن نباشد. اگر رمز را نمی‌دانید، کلید بازیابی را امتحان کنید.", "Check upper and lower case and the keyboard language. If you don't know the password, try the recovery key.")],
            [T("«رمز این حافظه چند بار اشتباه وارد شد. … دقیقه دیگر دوباره امتحان کنید.»", "“The password was wrong too many times. Try again in … minutes.”"), T("صبر کنید تا زمان بگذرد، یا با مدیر سیستم تماس بگیرید.", "Wait for the time to pass, or contact your administrator.")],
            [T("حافظه رمز ندارد ولی باز نمی‌شود.", "The drive has no password but won't open."), T("[[p-drive-unreadable]] را ببینید.", "See [[p-drive-unreadable]].")],
          ],
          keywords: T("بیت لاکر bitlocker filevault فایل والت luks رمز حافظه کلید بازیابی recovery key قفل رمزگذاری باز کردن", "bitlocker filevault luks drive password recovery key locked encrypted unlock"),
        },
        {
          id: "step-files", title: T("قدم ۲: انتخاب فایل‌ها", "Step 2: Choosing the files"),
          summary: T("یا همه فایل‌های مجاز روی حافظه را بفرستید، یا خودتان پوشه‌ها و فایل‌هایی را که می‌خواهید علامت بزنید.", "Either send every allowed file on the drive, or tick folders and files yourself."),
          shots: [{ img: "kiosk-2", cap: T("قدم ۲: «همه فایل‌های مجاز» یا «خودم انتخاب می‌کنم».", "Step 2: “All allowed files” or “Let me choose”.") }, { img: "kiosk-2-pick", cap: T("با «خودم انتخاب می‌کنم» پوشه‌ها یا فایل‌ها را علامت بزنید.", "With “Let me choose”, tick the folders or files you want.") }],
          pages: ["kiosk:2"], where: { view: "kiosk" },
          steps: [
            T("ساده‌ترین راه **همه فایل‌های مجاز** است: هر فایلی که شما اجازه انتقالش را دارید فرستاده می‌شود.", "**All allowed files** is the simplest: every file your role allows."),
            T("یا **خودم انتخاب می‌کنم** را بزنید تا پوشه‌های حافظه را ببینید. با زدن روی نام هر پوشه داخل آن می‌روید؛ کنار هر چه می‌خواهید بفرستید علامت بزنید.", "Or tap **Let me choose**; the folders open. Tap a folder name to go inside it and tick whatever you want."),
            T("با **انتخاب همه موارد این پوشه** همه چیز یک‌جا علامت می‌خورد و با **برداشتن همه** همه علامت‌ها برداشته می‌شوند.", "**Select all here** ticks everything at once and **Clear all** unticks it."),
            T("**ادامه** را بزنید.", "Tap **Continue**."),
          ],
          tips: [
            T("برای دیدن نوع فایل‌هایی که اجازه انتقالشان را دارید، **فرمت‌هایی که نقش … می‌تواند منتقل کند** را (زیر گزینه‌ها) باز کنید. اگر فهرست بلند است، پسوند فایل‌تان (مثلاً mov) را در کادر جستجوی آن بنویسید.", "Open **Formats your role … can transfer** under the options to see the allowed formats. If the list is long, type your file's format in its search, for example mov."),
            T("فایل‌هایی که فرمتشان مجاز نیست، در قدم «بررسی» جداگانه نشان داده می‌شوند و منتقل نمی‌شوند.", "Files whose format is not allowed are shown apart on the review step and are not transferred."),
            T("کنار هر فایل فشرده (zip، 7z، rar، tar) یک پوشه تازه با نام «…-extracted» دیده می‌شود که محتوای همان فایل فشرده است؛ مثل یک پوشه معمولی بازش کنید و علامت بزنید ([[archives]]).", "Next to every archive (zip, 7z, rar, tar) a new folder named “…-extracted” appears; open and tick it like a normal folder ([[archives]])."),
          ],
          example: T("سارا فقط پوشه «DCIM/101CANON» را لازم دارد. **خودم انتخاب می‌کنم** را می‌زند، وارد DCIM می‌شود و جلوی 101CANON علامت می‌زند. پایین صفحه نوشته می‌شود «۱ مورد انتخاب شد».", "Sara only needs the folder “DCIM/101CANON”. She taps **Let me choose**, goes into DCIM and ticks 101CANON. The bottom bar says “1 selected”."),
          trouble: [
            [T("«یکی از دو گزینه را انتخاب کنید.»", "“Choose one of the two options.”"), T("پیش از زدن **ادامه**، یکی از دو گزینه را انتخاب کنید.", "Tap one of the two cards before **Continue**.")],
            [T("«هیچ فرمتی برای نقش شما مجاز نیست»", "“Your role allows no file formats”"), T("هنوز هیچ نوع فایلی برای شما مجاز نشده است؛ به مدیر سیستم بگویید.", "Your role has no formats yet; tell your administrator.")],
            [T("فرمت فایل من در فهرست نیست.", "My file's format is not in the list."), T("[[p-format]] را ببینید.", "See [[p-format]].")],
          ],
          keywords: T("انتخاب فایل پوشه همه فایل ها تیک فرمت مجاز", "choose files folders select all tick allowed formats"),
        },
        {
          id: "archives", title: T("فایل‌های فشرده (zip، rar، 7z، tar)", "Archives (zip, rar, 7z, tar)"),
          summary: T("فایل فشرده مثل یک پوشه باز می‌شود. کیوسک آن را در فضای امن خودش باز می‌کند و روی حافظه شما چیزی نمی‌نویسد.", "An archive opens like a folder; the kiosk opens it in its own safe area and writes nothing to your drive."),
          pages: [], where: { view: "kiosk" },
          steps: [
            T("در قدم ۲ **خودم انتخاب می‌کنم** را بزنید. کنار فایل فشرده، مثلاً «photos.zip»، پوشه تازه «photos-extracted» را می‌بینید.", "In step 2 tap **Let me choose**. Next to the archive, for example “photos.zip”, you see the new folder “photos-extracted”."),
            T("روی این پوشه بزنید تا ببینید داخل فایل فشرده چیست، یا کنارش علامت بزنید تا همه محتوایش فرستاده شود. باز شدن فایل فشرده بزرگ چند ثانیه طول می‌کشد.", "Tap the new folder to see what is inside, or tick it to send all of it. A big archive takes a few seconds to open."),
            T("اگر فایل فشرده رمز دارد، پنجره **رمز فایل فشرده** باز می‌شود؛ رمز را بنویسید و **باز کردن** را بزنید.", "If the archive has a password, the **Archive password** window opens; type the password and tap **Open**."),
            T("بقیه کار مثل همیشه است: هر فایلِ داخل آن جداگانه بررسی می‌شود و در مقصد، داخل پوشه «…-extracted» ذخیره می‌شود.", "The rest is as usual: every file inside is checked and scanned on its own, and at the destination it lands inside the “…-extracted” folder."),
          ],
          tips: [
            T("اگر **همه فایل‌های مجاز** را انتخاب کنید هم، فایل‌های فشرده خودکار باز می‌شوند. فقط فایل فشرده‌ای که رمز دارد را باید از راه **خودم انتخاب می‌کنم** باز کنید تا رمزش را بنویسید.", "With **All allowed files** archives are opened automatically too. Only an archive with a password has to be opened with **Let me choose**."),
            T("هیچ فایلی جای فایل دیگری را نمی‌گیرد: نام پوشه تازه هیچ‌وقت با پوشه‌ای که روی حافظه هست یکی نمی‌شود، و اگر داخل فایل فشرده دو فایل هم‌نام باشد، به آخر نام یکی از آن‌ها «(2)» اضافه می‌شود.", "The new folder never takes the name of a folder already on the drive and no file is overwritten; two files with the same name inside one archive get “(2)”."),
            T("اگر داخل فایل فشرده، فایل فشرده دیگری باشد، تا سه لایه باز می‌شود. رمز جایی ذخیره نمی‌شود و وقتی حافظه را جدا کنید، هر چه باز شده بود از کیوسک پاک می‌شود.", "An archive inside an archive opens too, up to three levels. The password is not stored; when the drive is ejected, the opened content is removed from the kiosk."),
            T("خودِ فایل فشرده منتقل نمی‌شود؛ فایل‌های داخل آن منتقل می‌شوند.", "The archive file itself is not transferred; the files inside it are."),
          ],
          example: T("همکار سارا عکس‌ها را در فایل رمزدار «gallery.rar» برایش فرستاده است. سارا روی «gallery-extracted» می‌زند، رمز را می‌نویسد، پوشه را علامت می‌زند و ادامه می‌دهد. در آرشیو، عکس‌ها در «gallery-extracted» هستند.", "Sara's fellow reporter sent the photos in “gallery.rar” with a password. Sara taps “gallery-extracted”, types the password, ticks the folder and continues. In the archive the photos are in “gallery-extracted”."),
          trouble: [
            [T("«این فایل فشرده باز نشد: …»", "“This archive was not opened: …”"), T("دلیلش در همان پیام نوشته شده است. معمولاً یکی از این‌هاست: فایل خراب است؛ داخلش مسیر یا میان‌بُری هست که می‌خواهد بیرون از پوشه خودش بنویسد؛ بزرگ‌تر از ۸ گیگابایت است؛ یا «بمب فشرده» است (فایل کوچکی که باز شدنش حجم بسیار زیادی می‌سازد). راه ساده: فایل‌ها را بدون فشرده کردن روی حافظه بریزید.", "The reason is in the message: the file is damaged, has unsafe paths or links, is larger than the kiosk's limit (8 GB) or is a “zip bomb”. Bring the files on the drive without compressing them.")],
            [T("«رمز فایل فشرده درست نیست.»", "“The archive password is wrong.”"), T("ببینید صفحه‌کلید روی زبان درست باشد و Caps Lock روشن نباشد، و دوباره امتحان کنید.", "Check upper and lower case and the keyboard language and try again.")],
            [T("«این نوع فایل فشرده روی این کیوسک باز نمی‌شود»", "“This kind of archive cannot be opened on this kiosk”"), T("برنامه‌ای که این نوع فایل (مثلاً rar) را باز می‌کند روی کیوسک نصب نیست؛ به مدیر سیستم بگویید، یا فایل‌ها را با zip فشرده کنید.", "The tool for it (for example for rar) is not installed; tell your administrator or use zip instead.")],
            [T("پوشه «…-extracted» دیده نمی‌شود.", "No “…-extracted” folder appears."), T("برای شما باز کردن فایل فشرده مجاز نشده است؛ از مدیر سیستم بپرسید.", "Your role does not open archives; ask your administrator.")],
          ],
          keywords: T("فایل فشرده زیپ zip rar 7z tar gz باز کردن استخراج extract رمز فایل فشرده پوشه", "archive zip rar 7z tar gz open extract unzip password compressed folder"),
        },
        {
          id: "step-dest", title: T("قدم ۳: نام پروژه و مقصد", "Step 3: Project name and destination"),
          summary: T("یک نام برای این انتقال بنویسید تا بعداً در آرشیو پیدایش کنید، و اگر چند مقصد دارید، یکی را انتخاب کنید.", "Give the transfer a name so it can be found in the archive, and pick a destination if you have several."),
          shots: [{ img: "kiosk-3", cap: T("قدم ۳: نام پروژه را بنویسید و مقصد را بررسی کنید.", "Step 3: type a project name and check the destination.") }],
          pages: ["kiosk:3"], where: { view: "kiosk", spot: "#tx-project" },
          steps: [
            T("در **نام پروژه یا رویداد** یک نام کوتاه و روشن بنویسید، مثلاً «گزارش خبری امروز».", "Type a short, clear name in **Project or event name**, for example “Today's news report”."),
            T("در **مقصد** انتخاب کنید فایل‌ها کجا ذخیره شوند. اگر فقط یک مقصد دارید، از قبل انتخاب شده است. اگر مدیر برایتان حافظه امن تعیین کرده، گزینه **حافظه امن سازمانی من** هم اینجا هست ([[secure-storage]]).", "Pick where the files go under **Destination**. If your role has only one destination, it is already chosen. If the administrator gave you secure storage, **My secure org storage** is here too ([[secure-storage]])."),
            T("**بررسی فایل‌ها** را بزنید.", "Tap **Check files**."),
          ],
          tips: [
            T("در **محدودیت‌های نقش شما** (زیر فرم) می‌بینید هر فایل حداکثر چقدر می‌تواند بزرگ باشد، هر انتقال حداکثر چه حجمی و چند فایل می‌تواند داشته باشد.", "**Your role's limits** under the form shows the largest file, the size per transfer and the number of files."),
            T("نام پروژه، نام پوشه‌ای می‌شود که فایل‌ها در آرشیو در آن ذخیره می‌شوند. لازم نیست تاریخ یا نام خودتان را در آن بنویسید؛ کیوسک خودش آن‌ها را اضافه می‌کند.", "The project name becomes the archive folder name, so don't add the date or your name; the kiosk adds them itself."),
          ],
          example: T("سارا «مصاحبه وزیر» را می‌نویسد و «آرشیو خبر» را انتخاب می‌کند. فایل‌ها در آرشیو در پوشه‌ای مثل 2026-12-01/s.ahmadi/مصاحبه وزیر_… ذخیره می‌شوند.", "Sara types “Minister interview” and picks “News archive”. In the archive the files land in a folder like 2026-12-01/s.ahmadi/Minister interview_…"),
          trouble: [
            [T("«برای ادامه لازم است: نام پروژه و مقصد»", "“To continue, add a project name and a destination.”"), T("هر دو خانه را پر کنید.", "Fill in both fields.")],
            [T("«مقصدی برای نقش شما تعریف نشده»", "“No destination for your role”"), T("هنوز هیچ مقصدی برای شما تعیین نشده است؛ به مدیر سیستم بگویید.", "No destination has been set for your role yet; tell your administrator.")],
          ],
          keywords: T("نام پروژه رویداد مقصد آرشیو پوشه محدودیت سقف", "project event name destination archive folder limits"),
        },
        {
          id: "secure-storage", title: T("حافظه امن سازمانی من", "My secure org storage"),
          summary: T("اگر مدیر برایتان حافظه امن تعیین کرده، می‌توانید فایل‌ها را بعد از بررسی کامل، روی فلش یا هارد سازمانی خودتان یا در پوشه شخصی‌تان روی سرور ذخیره کنید.", "If the administrator gave you secure storage, you can send files, after the full check, to your own company drive or your personal folder."),
          pages: ["kiosk:3"], where: { view: "kiosk" },
          steps: [
            T("مثل همیشه، در قدم ۱ حافظه‌ای را که فایل‌ها روی آن است انتخاب کنید و در قدم ۲ فایل‌ها را انتخاب کنید.", "As usual, pick your own drive in step 1 and choose the files in step 2."),
            T("اگر حافظه امن شما یک **حافظه سازمانی** (فلش یا هارد) است، آن را هم به کیوسک وصل کنید. در قدم ۱ با علامت سپر و عبارت «حافظه امن سازمانی شما؛ فقط مقصد است» دیده می‌شود.", "If your secure storage is an **org drive**, plug it into the kiosk as well. In step 1 it shows a shield and “Your secure org storage. It is a destination only”."),
            T("در قدم ۳، در **مقصد**، **حافظه امن سازمانی من** را بزنید. زیر آن نوشته شده فایل‌ها کجا ذخیره می‌شوند: «روی حافظه سازمانی …» یا «در پوشه شخصی شما: …».", "In step 3, under **Destination**, tap **My secure org storage**. Under it you see where the files go: “On the org drive …” or “In your personal folder: …”."),
            T("ادامه دهید؛ بررسی و انتقال درست مثل هر مقصد دیگری انجام می‌شود و نتیجه در **انتقال‌های من** ثبت می‌شود.", "Continue; the check and transfer are exactly like any other destination and the result is kept in **My transfers**."),
            T("کار که تمام شد، برای هر دو حافظه **جدا کردن** را بزنید و بعد آن‌ها را بیرون بکشید.", "When it is done, remove both drives safely with **Eject**."),
          ],
          tips: [
            T("روی حافظه سازمانی، فایل‌ها در پوشه **Kiosk-MAV** و داخل پوشه‌ای به نام همان پروژه ذخیره می‌شوند. فقط خود فایل‌های شما آنجاست، مگر اینکه سازمان خواسته باشد رسید امضاشده انتقال (دو فایل _SCAN_MANIFEST.json و _SCAN_MANIFEST.json.sig) هم کنارشان باشد ([[p-json-files]]).", "On the org drive, files go into the **Kiosk-MAV** folder under the project's folder. Only your own files are there, unless your organisation asked for the transfer's signed receipt (_SCAN_MANIFEST.json and _SCAN_MANIFEST.json.sig) to sit next to them ([[p-json-files]])."),
            T("کیوسک فقط در طول انتقال روی حافظه سازمانی می‌نویسد و پیش از آن مطمئن می‌شود که این همان حافظه‌ای است که به نام شما ثبت شده. روی حافظه خودتان، مثل همیشه، چیزی نوشته نمی‌شود.", "The org drive is opened for writing only during the transfer, and the kiosk first checks it is the drive registered to you. Your own drive is only read, as always."),
            T("هیچ کاربر دیگری حافظه امن شما را در فهرست مقصدها نمی‌بیند.", "No other user sees your secure storage among their destinations."),
          ],
          example: T("مریم از واحد مالی، فایل‌های اکسل یک پیمانکار را روی فلشِ همان پیمانکار آورده است. فلش پیمانکار و حافظه سازمانی خودش «مالی ۱» را وصل می‌کند، فایل‌ها را انتخاب می‌کند و در قدم ۳ «حافظه امن سازمانی من» را می‌زند. پس از بررسی، فایل‌ها روی «مالی ۱» در پوشه Kiosk-MAV هستند.", "Maryam from Finance brings a contractor's Excel files on his stick. She plugs in his stick and her own org drive “Finance 01”, picks the files and taps “My secure org storage” in step 3. After the check the files are on “Finance 01” in the Kiosk-MAV folder."),
          trouble: [
            [T("«حافظه سازمانی «…» را به کیوسک وصل کنید»", "“Plug the org drive “…” into the kiosk”"), T("حافظه امن شما وصل نیست یا هنوز آماده نشده است. آن را وصل کنید؛ چند ثانیه بعد این گزینه خودش قابل انتخاب می‌شود. اگر حافظه رمز دارد، اول قفلش را باز کنید.", "Your secure drive is not plugged in or not ready. Plug it in; the choice turns on by itself a few seconds later. If it is encrypted, unlock it first.")],
            [T("«نشانه ثبت روی این حافظه معتبر نیست…»", "“The registration marker on this drive is not valid…”"), T("این حافظه همانی نیست که به نام شما ثبت شده، یا فایل‌های شناسایی روی آن پاک یا دست‌کاری شده‌اند. چیزی روی آن نوشته نشد؛ به مدیر سیستم خبر دهید.", "This is not the drive registered to you, or its marker files were deleted or changed. Nothing was written to it; tell your administrator.")],
            [T("«این حافظه، حافظه امن سازمانی ثبت‌شده است و فقط مقصد انتقال است…»", "“This is a registered secure org drive and is a destination only…”"), T("حافظه سازمانی فقط برای ذخیره فایل‌هاست و نمی‌شود فایل‌ها را از آن خواند. حافظه‌ای را انتخاب کنید که فایل‌هایتان روی آن است.", "An org drive cannot be picked as the source. Pick the drive your files are on.")],
            [T("گزینه **حافظه امن سازمانی من** را نمی‌بینم.", "I don't see **My secure org storage**."), T("مدیر سیستم هنوز برایتان حافظه امن تعیین نکرده است.", "The administrator has not given you secure storage yet.")],
          ],
          keywords: T("حافظه امن سازمانی فلش سازمانی پوشه شخصی مقصد امن شخصی من", "secure org storage company drive personal folder my own destination"),
        },
        {
          id: "step-review", title: T("قدم ۴: بررسی پیش از انتقال", "Step 4: Review before the transfer"),
          summary: T("کیوسک پوشه‌ها را می‌گردد، فایل‌هایی را که نقش شما اجازه می‌دهد جدا می‌کند و محتوای واقعی هر کدام را نگاه می‌کند. همهٔ این کارها را همان لحظه که انجام می‌شوند روی صفحه می‌بینید؛ بعد فهرست نهایی می‌آید.", "The kiosk walks the folders, keeps the files your role allows and reads what each one really is. You watch all of it live on the screen; then the final list appears."),
          shots: [{ img: "kiosk-4-live", cap: T("در حین بررسی: مرحله‌ها، جریان فایل‌ها، پوشه یا فایلی که همین حالا خوانده می‌شود، شمارنده‌ها و نتیجهٔ هر فایل.", "While checking: the stages, the flow of files, the folder or file being read right now, the counters and each file's result.") }, { img: "kiosk-4", cap: T("بعد از بررسی: فهرست فایل‌هایی که منتقل می‌شوند و فایل‌هایی که منتقل نمی‌شوند.", "After the check: the files that will be transferred and the ones that won't.") }],
          pages: ["kiosk:4"], where: { view: "kiosk" },
          steps: [
            T("در **در حال بررسی فایل‌ها** نوار بالا چهار مرحله را نشان می‌دهد: **گشتن پوشه‌ها**، **جدا کردن فرمت‌های مجاز**، **بررسی محتوای فایل‌ها** و **نتیجه**. مرحله‌ای که الان در حال انجام است آبی است و زیرش عدد واقعی‌اش نوشته شده (مثلاً «۷۰۱ از ۸۴۶ با فرمت مجاز»).", "Under **Checking your files** the bar on top shows four stages: **Walking folders**, **Sorting out allowed formats**, **Checking file contents** and **Result**. The stage in progress is blue, with its real numbers under it (for example “701 of 846 allowed”)."),
            T("در تصویر زیر آن، هر نقطه یک فایل واقعی است: از حافظه بیرون می‌آید، از خط بررسی رد می‌شود و در یکی از سه دسته می‌نشیند: آبی **مجاز**، نارنجی **منتقل نمی‌شود** و قرمز **جعلی**. وقتی هنوز پوشه‌ها گشته می‌شوند، فایل‌های پیداشده جلوی خط بررسی جمع می‌شوند.", "In the picture below it every dot is a real file: it leaves the drive, passes the check line and lands in one of three groups: blue **Allowed**, amber **Won't transfer** and red **Disguised**. While folders are still being walked, the files found gather in front of the check line."),
            T("زیر تصویر می‌بینید کیوسک همین حالا چه می‌کند و کدام پوشه یا فایل را می‌خواند، و ساعت کنارش زمان سپری‌شده را نشان می‌دهد. تا وقتی این ساعت جلو می‌رود، کیوسک کار می‌کند.", "Under the picture you see what the kiosk is doing right now and which folder or file it is reading; the clock next to it shows the time spent. As long as the clock moves, the kiosk is working."),
            T("خط زیر نوار پیشرفت تعداد فایل‌های بررسی‌شده، سرعت (فایل در ثانیه) و زمان باقی‌مانده را می‌گوید. زمان باقی‌مانده فقط وقتی نشان داده می‌شود که تعداد کل فایل‌ها معلوم شده و سرعت اندازه گرفته شده باشد؛ تا آن موقع می‌نویسد «تعداد کل هنوز معلوم نیست» یا «در حال اندازه‌گیری سرعت».", "The line under the progress bar gives the files checked, the speed (files per second) and the time left. The time left appears only once the total is known and the speed has been measured; until then it says “The total is not known yet” or “Measuring the speed”."),
            T("در **نتیجهٔ هر فایل، همین لحظه** فایل‌ها یکی‌یکی با نتیجه‌شان می‌آیند. **منتقل نمی‌شوند** فقط فایل‌های کنارگذاشته را با دلیلشان نشان می‌دهد و **خطرناک** فقط فایل‌های جعلی را.", "Under **Each file's result, as it happens** the files appear one by one with their result. **Left out** shows only the files left out, with the reason, and **Threats** only the disguised files."),
            T("وقتی بررسی تمام شد، **بررسی پیش از انتقال** باز می‌شود و همه فایل‌های مجاز علامت‌خورده‌اند. بالای آن نوشته چند فایل در چند پوشه و در چه مدت بررسی شد. علامت هر فایلی را که نمی‌خواهید بفرستید بردارید؛ پوشه‌ها بسته‌اند و با زدن رویشان باز می‌شوند.", "When the check is done, **Check before transfer** opens with every allowed file ticked. On top it says how many files in how many folders were checked, and how long it took. Untick any file you don't want; folders are closed and open when you tap them."),
            T("**فایل‌هایی که منتقل نمی‌شوند** را باز کنید تا دلیل هر کدام را ببینید. کنار دلیل یک برچسب هست: **جعلی** (چیز خطرناکی پشت اسم فایل پنهان است)، **خراب** (فایل نیمه‌کاره یا خراب است، یا محتوایش شناخته نمی‌شود) یا **فرمت دیگر** (محتوا فرمت دیگری است که برای شما مجاز نیست). بقیه فرمت غیرمجاز یا بزرگ‌تر از حد مجازند.", "Open **Files that will not be transferred** to see why. Next to the reason there is a tag: **disguised** (something dangerous hides behind the name), **damaged** (the file is cut short or broken, or its content is not recognised) or **another format** (the content is another format you are not allowed). The rest are formats you are not allowed or larger than your limit."),
            T("زیر اسم بعضی فایل‌های مجاز یک یادداشت کوچک می‌بینید، مثلاً «در واقع تصویر PNG است؛ محتوای واقعی بررسی شد و بی‌خطر است». یعنی پسوند فایل با محتوایش جور نیست ولی محتوا بی‌خطر است؛ فایل بدون هیچ تغییری (با همان اسم) منتقل می‌شود. تعداد این فایل‌ها کنار شمارنده‌ها با **پسوند نادرست ولی بی‌خطر** آمده است ([[p-renamed]]).", "Under some allowed files there is a small note, such as “Really a PNG image; checked as what it is, and safe”. It means the extension does not match the content, but the content is safe; the file is transferred unchanged, with the same name. The counters show how many under **wrong name, but safe** ([[p-renamed]])."),
            T("**شروع اسکن و انتقال** را بزنید. انتقال بلافاصله شروع می‌شود و فایل‌ها دوباره یکی‌یکی خوانده نمی‌شوند تا شروع شود.", "Tap **Scan and transfer**. The transfer starts right away; the files are not all read again before it starts."),
          ],
          tips: [
            T("فایلی که نوعش برای نقش شما مجاز نیست اصلاً باز نمی‌شود و فقط از روی اسمش کنار می‌رود. برای همین «همه فایل‌های مجاز» روی یک حافظه پر از فایل‌های دیگر هم سریع است؛ فقط محتوای فایل‌های مجاز خوانده می‌شود.", "A file whose format your role does not allow is never opened; it is left out by its name alone. So “All allowed files” is quick even on a drive full of other files; only the allowed files are read."),
            T("فایل‌های سیستمی مثل .DS_Store یا Thumbs.db خودکار کنار گذاشته می‌شوند و فقط شمرده می‌شوند.", "System files such as .DS_Store or Thumbs.db are ignored by themselves and only counted."),
            T("اگر خواندن یک فایل بزرگ یا یک حافظه کند چند ثانیه طول بکشد، صفحه صریح می‌نویسد «یک فایل بزرگ یا کند در حال خواندن است؛ کیوسک کار می‌کند» و نام همان فایل را نشان می‌دهد.", "If a big file or a slow drive takes a few seconds, the screen says so plainly (“Reading a big or slow file; the kiosk is working”) and names that file."),
            T("اگر قوانین امنیتی سازمان اجازه این انتقال را نمی‌دهند، کیوسک همین‌جا، پیش از شروع، جلوی آن را می‌گیرد و دلیلش را می‌گوید.", "If the security policy would stop the transfer, the kiosk blocks it right here and says why."),
            T("فهرست زنده آخرین فایل‌ها را نشان می‌دهد. وقتی هزاران فایل پشت سر هم تمام می‌شوند، همهٔ آن‌ها در فهرست نمی‌آیند، ولی شمارنده‌ها همیشه دقیق‌اند و فهرست کامل در **بررسی پیش از انتقال** هست.", "The live list shows the latest files. When thousands finish in a row not all of them are listed, but the counters are always exact and the full list is in **Check before transfer**."),
          ],
          example: T("سارا روی کارت حافظه دوربین «همه فایل‌های مجاز» را انتخاب می‌کند. کیوسک ۱۰ پوشه را می‌گردد و ۸۴۶ فایل پیدا می‌کند؛ ۱۴۳ سند Word و PDF همان لحظه کنار می‌روند و ۷۰۱ عکس خوانده می‌شوند. یک فایل «photo_042.jpg» در واقع برنامه است و قرمز می‌شود. ۱۱ ثانیه بعد فهرست ۷۰۰ عکس آماده است و سارا «شروع اسکن و انتقال» را می‌زند.", "Sara chooses “All allowed files” on her camera card. The kiosk walks 10 folders and finds 846 files; 143 Word and PDF files are left out at once and 701 photos are read. One file, “photo_042.jpg”, is really a program and turns red. 11 seconds later the list of 700 photos is ready and Sara taps “Scan and transfer”."),
          trouble: [
            [T("بررسی خیلی طول می‌کشد؛ آیا کیوسک هنگ کرده است؟", "The check takes long; is the kiosk frozen?"), T("به ساعت کنار «کیوسک همین حالا چه می‌کند» و به نام پوشه یا فایلی که زیرش نوشته نگاه کنید. اگر ساعت جلو می‌رود و عددها بالا می‌روند، کیوسک کار می‌کند. حافظه‌های بزرگ با ده‌ها هزار فایل یا حافظه‌های کند چند دقیقه وقت می‌گیرند. اگر فقط چند پوشه لازم دارید، **توقف بررسی** را بزنید، به قدم ۲ برگردید و **خودم انتخاب می‌کنم** را بزنید.", "Look at the clock next to what the kiosk is doing, and at the folder or file name under it. If the clock moves and the numbers go up, the kiosk is working. Big drives with tens of thousands of files, or slow drives, take a few minutes. If you need only a few folders, tap **Stop the check**, go back to step 2 and use **Let me choose**.")],
            [T("ساعت هم جلو نمی‌رود.", "The clock does not move either."), T("ارتباط صفحه با کیوسک قطع شده است. چند ثانیه صبر کنید؛ صفحه خودش دوباره وصل می‌شود. اگر نشد، **درخواست پشتیبانی** را بزنید.", "The screen lost its connection to the kiosk. Wait a few seconds; it reconnects by itself. If not, tap **Request support**.")],
            [T("«نتیجهٔ بررسی قدیمی شده است…»", "“The check result is out of date…”"), T("بین بررسی و زدن **شروع اسکن و انتقال** بیش از ۱۵ دقیقه گذشته است. کیوسک فایل‌ها را خودش یک بار دیگر بررسی می‌کند؛ فقط صبر کنید.", "More than 15 minutes passed between the check and **Scan and transfer**. The kiosk checks the files once more by itself; just wait.")],
            [T("«فایل جعلی پیدا شد»", "“Disguised file(s) found”"), T("چیز خطرناکی پشت اسم یک فایل پنهان شده است؛ مثلاً یک برنامه اجرایی که اسمش شبیه عکس یا سند است. [[p-disguised]] را ببینید.", "Something dangerous hides behind a file's name (a program named like a photo or document, for example). See [[p-disguised]].")],
            [T("کنار یک فایل نوشته **خراب**.", "A file is tagged **damaged**."), T("فایل نیمه‌کاره، خراب یا ناشناخته است و منتقل نمی‌شود، ولی بقیه فایل‌ها منتقل می‌شوند. [[p-damaged]] را ببینید.", "The file is cut short, broken or unknown and is not transferred; the other files are. See [[p-damaged]].")],
            [T("کنار یک فایل نوشته **فرمت دیگر**.", "A file is tagged **another format**."), T("محتوای فایل فرمت دیگری است (مثلاً آهنگی که اسمش .jpg است) و نقش شما آن فرمت را اجازه نمی‌دهد. [[p-damaged]] را ببینید.", "The content is another format (a song named .jpg, for example) that your role does not allow. See [[p-damaged]].")],
            [T("«فایل مجازی برای انتقال پیدا نشد»", "“No file can be transferred”"), T("فایل‌هایی که انتخاب کرده‌اید یا از نوعی هستند که برای شما مجاز نیست، یا از حد مجاز بزرگ‌ترند. [[p-format]] را ببینید.", "The chosen files don't match your role's formats or limits. See [[p-format]].")],
            [T("«نقش شما در هر انتقال … فایل اجازه می‌دهد»", "“Your role allows … files per transfer”"), T("علامت چند فایل را بردارید، یا فایل‌ها را در دو نوبت بفرستید.", "Untick some files or split the transfer in two.")],
          ],
          keywords: T("بررسی پیش نمایش فهرست فایل جعلی غیرمجاز سیستمی تیک برداشتن هنگ کند طول می‌کشد گیر کرده پیشرفت زنده زمان باقی‌مانده توقف بررسی خراب فرمت دیگر یادداشت پسوند نادرست بی‌خطر", "review preflight list disguised not allowed system files damaged another format note wrong name safe untick frozen stuck slow hang takes long live progress time left stop the check"),
        },
        {
          id: "step-run", title: T("قدم ۵: اسکن و انتقال", "Step 5: Scan and transfer"),
          summary: T("هر فایل جدا کپی و بررسی می‌شود، با همه آنتی‌ویروس‌ها اسکن می‌شود و فقط اگر سالم بود در مقصد ذخیره می‌شود؛ کیوسک مطمئن می‌شود نسخه ذخیره‌شده دقیقاً همان فایل اصلی است. همهٔ این‌ها را زنده روی صفحه می‌بینید. تا پایان کار حافظه را بیرون نکشید.", "Each file is copied and checked, scanned by every engine, and saved only if clean; the kiosk makes sure the saved copy is exactly the original. You watch it all live. Don't remove the drive."),
          shots: [{ img: "kiosk-5-run", cap: T("در حین اسکن: مرحله‌ها، کاری که روی فایل فعلی انجام می‌شود، پیشرفت، زمان باقی‌مانده و نتیجهٔ هر فایل.", "While scanning: the stages, what is being done to the current file, progress, time left and each file's result.") }, { img: "kiosk-5", cap: T("پایان کار: فایل‌های سالم در مقصد ذخیره شده‌اند؛ حافظه را با «جدا کردن» بیرون بیاورید.", "Done: the clean files reached the destination; remove the drive safely.") }],
          pages: ["kiosk:5"], where: { view: "kiosk" },
          steps: [
            T("نوار بالا مرحله‌های کار را نشان می‌دهد: **فهرست فایل‌ها**، **بررسی سریع دوباره** (درست پیش از کپی، چون ممکن است حافظه عوض شده باشد)، **اسکن و انتقال** و **ثبت نهایی**.", "The bar on top shows the stages: **Listing files**, **Quick re-check** (right before copying, in case the drive changed), **Scan and transfer** and **Finishing**."),
            T("در مرحله اسکن، زیر نام فایل فعلی چهار گام دیده می‌شود: **کپی امن در کیوسک**، **بررسی محتوا**، **آنتی‌ویروس‌ها** و **ذخیره و تطبیق در مقصد**. گامی که الان انجام می‌شود آبی است و در گام آنتی‌ویروس نام آنتی‌ویروس‌ها هم نوشته می‌شود.", "During the scan four steps appear under the current file: **Safe copy to the kiosk**, **Content check**, **Antivirus** and **Save and verify**. The step in progress is blue; at the antivirus step the engines are named."),
            T("اگر یکی از آنتی‌ویروس‌ها ESET باشد، فایل‌ها گروه‌گروه به آنتی‌ویروس‌ها داده می‌شوند. اندازه هر گروه خودکار تنظیم می‌شود: گروه اول کوچک است (۸ فایل، ۳۲ مگابایت یا ۳ ثانیه کپی) تا اولین نتیجه‌ها در چند ثانیه دیده شوند، و هر گروه بعدی دو برابر بزرگ‌تر می‌شود تا حداکثر ۶۴ فایل، ۲۵۶ مگابایت یا ۱۵ ثانیه کپی. اگر جای خالی کیوسک کم باشد، گروه‌ها کوچک‌تر می‌مانند. یک فیلم بزرگ خودش یک گروه است. اول فایل‌های یک گروه یکی‌یکی کپی و بررسی می‌شوند، بعد آنتی‌ویروس‌ها کل گروه را با هم اسکن می‌کنند و بعد فایل‌ها یکی‌یکی ذخیره می‌شوند. برای همین گاهی چند ثانیه روی گام **آنتی‌ویروس‌ها** می‌ماند و بعد چند فایل پشت سر هم سبز می‌شوند. هر فایل باز هم نتیجه جداگانه خودش را دارد.", "When one of the engines is ESET, files reach the engines in groups. Each group sizes itself: the first group is small (8 files, 32 MB or 3 seconds of copying) so the first results show within seconds, and each next group is twice as big, up to 64 files, 256 MB or 15 seconds of copying. When the kiosk is short of free space the groups stay smaller. A large video is a group of its own. the files of a group are copied and checked one by one, then the engines scan the whole group at once, then the files are saved one by one. So the screen may stay a few seconds on **Antivirus** and then several files turn green in a row. Every file still gets its own result."),
            T("هر نقطه در تصویر یک فایل تمام‌شده است: سبز **سالم، منتقل شد**، نارنجی **منتقل نمی‌شود** و قرمز **آلوده یا جعلی**. شمارنده‌ها همین سه دسته و فایل‌های سیستمی را دقیق می‌شمارند.", "Each dot in the picture is a finished file: green **Clean, sent**, amber **Won't transfer** and red **Infected or disguised**. The counters count these and the system files exactly."),
            T("نوار پیشرفت تعداد فایل‌های انجام‌شده، سرعت و زمان باقی‌مانده را نشان می‌دهد و ساعت کنار عنوان، زمان سپری‌شده را.", "The progress bar shows the files done, the speed and the time left; the clock shows the time spent."),
            T("در **نتیجهٔ هر فایل، همین لحظه** نتیجهٔ هر فایل با دلیلش می‌آید؛ **خطرناک** فقط فایل‌های آلوده و جعلی را نشان می‌دهد.", "Under **Each file's result, as it happens** every file's result appears with its reason; **Threats** shows only infected and disguised files."),
            T("اگر لازم شد، **لغو انتقال** را بزنید و در پنجره‌ای که باز می‌شود، برای تأیید دوباره **لغو انتقال** را بزنید.", "If needed, tap **Cancel transfer** and confirm with **Cancel transfer** in the sheet."),
            T("در پایان، صفحه نتیجه نمایش داده می‌شود ([[results]]).", "At the end the result screen appears ([[results]])."),
          ],
          tips: [
            T("اگر انتقال را لغو کنید، فایل‌هایی هم که تا آن لحظه به مقصد رسیده بودند پاک می‌شوند. لغو حتی وسط فهرست کردن یا بررسی سریع هم کار می‌کند.", "Cancelling also removes the files already copied to the destination. It works even while listing or during the quick re-check."),
            T("**جزئیات فنی** شماره انتقال و آخرین پیام کیوسک را نشان می‌دهد؛ این‌ها به درد مدیر سیستم می‌خورد.", "**Technical details** shows the transfer ID and the kiosk's latest message, for your administrator."),
            T("گاهی اسکن چند ثانیه روی یک فایل می‌ماند، مثلاً وقتی فایل بزرگ است یا یک آنتی‌ویروس در حال خواندن به‌روزرسانی تازه‌اش است. تا وقتی ساعت جلو می‌رود، کیوسک کار می‌کند؛ حافظه را بیرون نکشید.", "Sometimes the scan stays on one file for a few seconds, for example a big file or an antivirus loading new signatures. As long as the clock moves, the kiosk is working; leave the drive in."),
            T("هر آنتی‌ویروس جدا از خود کیوسک کار می‌کند. اگر یکی از آن‌ها وسط بررسی یک فایل از کار بیفتد، آن فایل «سالم» حساب نمی‌شود و منتقل نمی‌شود؛ دوباره امتحان کنید یا به مدیر خبر دهید.", "Each antivirus works separately from the kiosk application. If one of them fails while checking a file, that file is never counted as clean and is not transferred; try again or tell your administrator."),
          ],
          example: T("انتقال ۲۳۹ فایل (۱۸ گیگابایت) با سرعت ۴۵ مگابایت بر ثانیه حدود هفت دقیقه طول می‌کشد. سارا می‌بیند که هر فایل از «کپی امن» تا «ذخیره و تطبیق» جلو می‌رود و نقطه‌های سبز یکی‌یکی جمع می‌شوند، و در این مدت حافظه را برنمی‌دارد.", "The transfer of 239 files (18 GB) at 45 MB/s takes about seven minutes. Sara watches each file go from “Safe copy” to “Save and verify” and the green dots pile up, and leaves the drive in."),
          trouble: [
            [T("«حافظه جدا شد»", "“The drive was removed”"), T("حافظه را دوباره وصل کنید و انتقال را از نو شروع کنید.", "Plug the drive in again and start the transfer again.")],
            [T("اسکن روی یک فایل مانده است.", "The scan is stuck on one file."), T("به ساعت و نام فایل نگاه کنید. فایل‌های بزرگ (مثلاً ویدیوی چند گیگابایتی) در هر گام چند ده ثانیه وقت می‌گیرند. اگر چند دقیقه هیچ تغییری نکرد، **درخواست پشتیبانی** را بزنید.", "Look at the clock and the file name. Big files (a video of several GB, for example) take tens of seconds per step. If nothing changes for several minutes, tap **Request support**.")],
          ],
          keywords: T("اسکن انتقال پیشرفت لغو سرعت sha256 زنده مرحله آنتی‌ویروس کپی ذخیره تطبیق گیر کرده هنگ گروه کند", "scan transfer progress cancel speed sha256 live stage antivirus copy save verify stuck frozen group slow"),
        },
        {
          id: "results", title: T("نتیجه انتقال یعنی چه؟", "What does the result mean?"),
          summary: T("انتقال شش نتیجه ممکن دارد؛ هر کدام می‌گوید چه اتفاقی افتاد و حالا باید چه کنید.", "There are six possible results; each says what happened and what to do next."),
          shots: [{ img: "kiosk-5-details", cap: T("«گزارش فایل به فایل»: نظر هر آنتی‌ویروس درباره تک‌تک فایل‌ها.", "“File-by-file report”: every engine's result for each file.") }],
          pages: [],
          steps: [
            T("**انتقال کامل شد**: همه فایل‌های سالم در مقصد هستند.", "**Transfer complete**: every clean file is at the destination."),
            T("**انتقال با استثنا انجام شد**: فایل‌های سالم منتقل شدند، ولی فایل‌های آلوده یا جعلی در قرنطینه نگه داشته شدند. حافظه را به واحد فناوری اطلاعات نشان دهید.", "**Transferred with exceptions**: clean files went through, infected or disguised ones stayed in quarantine. Show the drive to IT."),
            T("**بدافزار پیدا شد** یا **فایل جعلی پیدا شد**: برای امنیت، هیچ فایلی از این انتقال در آرشیو نگه داشته نشد. حافظه را بیرون بیاورید و به واحد فناوری اطلاعات بدهید.", "**Malware found** or **A disguised file was found**: for safety no file from this transfer was kept. Remove the drive and hand it to IT."),
            T("**انتقال لغو شد**: فایل‌هایی که نیمه‌کاره منتقل شده بودند پاک شدند؛ هر وقت خواستید دوباره شروع کنید.", "**Transfer cancelled**: partly copied files were removed; start again any time."),
            T("**انتقال طبق قوانین سازمان متوقف شد** و **انتقال انجام نشد**: دوباره امتحان کنید یا به مدیر خبر دهید.", "**Stopped by policy** and **The transfer failed**: try again or tell your administrator."),
            T("در پایان یکی از این‌ها را بزنید: **جدا کردن امن حافظه**، **انتقال جدید** یا **خروج**. با **گزارش فایل به فایل** رسید کامل باز می‌شود.", "Then tap **Eject the drive**, **New transfer** or **Sign out**. **File-by-file report** opens the full receipt."),
          ],
          example: T("روی حافظه علی رضایی فایلی هست که اسمش شبیه عکس است ولی در واقع یک برنامه است. نتیجه «فایل جعلی پیدا شد» است، هیچ فایلی آرشیو نمی‌شود و علی حافظه را به واحد فناوری اطلاعات می‌برد.", "Ali Rezaei's drive has a file named like a photo that is really a program. The result is “A disguised file was found”, no file is archived and Ali takes the drive to IT."),
          keywords: T("نتیجه کامل استثنا بدافزار جعلی لغو ناموفق سیاست رسید تنظیمات بررسی قوانین", "result complete exceptions malware disguised cancelled failed policy receipt"),
        },
        {
          id: "history", title: T("انتقال‌های من و رسیدها", "My transfers and receipts"),
          summary: T("همه انتقال‌هایی که انجام داده‌اید، همراه با نتیجه تک‌تک فایل‌ها، اینجا هستند.", "Every transfer you made is here, with the result for each file."),
          shots: [{ img: "history", cap: T("«انتقال‌های من»: همه انتقال‌های شما و نتیجه‌شان؛ روی هر کدام بزنید تا رسیدش باز شود.", "“My transfers”: every transfer with its result; tap one to open its receipt.") }],
          pages: ["history"], where: { view: "history" },
          steps: [
            T("در نوار بالا **انتقال‌های من** را بزنید.", "Tap **My transfers** in the top bar."),
            T("روی یک انتقال بزنید تا **رسید انتقال** باز شود؛ در آن کاربر، مقصد، حافظه، نتیجه و شماره انتقال آمده است.", "Tap a transfer to open its **Transfer receipt** with the user, destination, drive, result and ID."),
            T("جدول پایین رسید نشان می‌دهد هر فایل چه شد و نتیجه بررسی‌اش چه بود.", "The table under the receipt shows each file's status and check result."),
            T("اگر نرم‌افزاری منتظر تأیید مدیر بوده، بالای جدول وضعیتش آمده است: **منتظر تأیید مدیر**، **تأیید شد و به مقصد رسید** (با پوشه‌ای که در آن ذخیره شد)، **رد شد** (با توضیح مدیر) یا **کسی تأیید نکرد و پاک شد** ([[software-wait]]).", "If a program waited for an administrator, its state is above the table: **Waiting for approval**, **Approved and delivered** (with the folder it went to), **Turned down** (with the administrator's note) or **Nobody approved it; deleted** ([[software-wait]])."),
            T("با **انتقال جدید** به قدم اول برمی‌گردید.", "**New transfer** takes you back to step one."),
          ],
          tips: [T("وقتی با واحد فناوری اطلاعات تماس می‌گیرید، شماره انتقال را بگویید؛ با آن همه جزئیات پیدا می‌شود.", "Give the transfer ID when you call IT; everything can be found with it.")],
          example: T("دبیر بخش می‌پرسد عکس‌های دیروز کجا رفتند. سارا در «انتقال‌های من» انتقال «نمایشگاه کتاب» را باز می‌کند: ۱۱۲ فایل سالم به «آرشیو عکس».", "The section editor asks where yesterday's photos went. Sara opens the “Book fair” transfer in “My transfers”: 112 clean files to “Photo archive”."),
          keywords: T("انتقال های من سابقه تاریخچه رسید گزارش شناسه", "my transfers history receipt report id"),
        },
        {
          id: "software-wait", roles: ["kiosk"], title: T("برنامه یا فایل نصبم «منتظر تأیید مدیر» است", "My program or installer is “Waiting for approval”"),
          summary: T("برنامه، فایل نصب، اسکریپت، ایمیج دیسک و فرم‌ور فقط با تأیید مدیر وارد سازمان می‌شوند. فایل شما امن در کیوسک می‌ماند و بعد از تأیید خودش به همان مقصد می‌رود؛ لازم نیست دوباره بیایید.", "Programs, installers, scripts, disk images and firmware come in only with an administrator's approval. Your file waits safely on the kiosk and, once approved, goes to the same destination by itself; you do not need to come back."),
          shots: [{ img: "software-wait", cap: T("«انتقال‌های من»: دو نرم‌افزار با کد پیگیری و دلیلشان، منتظر تأیید مدیر.", "“My transfers”: two programs with their tracking codes and reasons, waiting for an administrator.") }],
          pages: ["history"], where: { view: "history" },
          steps: [
            T("انتقال را مثل همیشه انجام دهید. اگر نقش شما اجازه آوردن نرم‌افزار را داشته باشد و همه آنتی‌ویروس‌ها فایل را سالم بدانند، بقیه فایل‌ها منتقل می‌شوند و این فایل در صفحه پایان زیر **نرم‌افزار منتظر تأیید مدیر است** با یک **کد پیگیری** (مثل R-482113) می‌آید.", "Transfer as usual. If your role may bring software and every antivirus calls the file clean, the other files are transferred and this one shows on the last screen under **software file(s) waiting for an administrator**, with a **tracking code** (like R-482113)."),
            T("در کادر **برای چه لازم است؟** بنویسید فایل برای چه کاری است و **ثبت دلیل** را بزنید. مدیر این را می‌بیند و زودتر تصمیم می‌گیرد.", "Under **Why is it needed?** write what the file is for and tap **Save reason**. The administrator sees it and can decide sooner."),
            T("حافظه را جدا کنید و بروید. بعد از تأیید، فایل در پوشه همین انتقال، داخل پوشه‌ای به نام **approved-** و کد پیگیری، ذخیره می‌شود.", "Eject the drive and go. After approval the file is saved in this transfer's folder, inside a folder named **approved-** plus the tracking code."),
            T("نتیجه را هر وقت خواستید در **انتقال‌های من** با باز کردن همین انتقال ببینید ([[history]]).", "Check the result any time in **My transfers** by opening this transfer ([[history]])."),
          ],
          tips: [
            T("پیش از رفتن به مقصد، فایل یک بار دیگر با بانک ویروس همان روز بررسی می‌شود. اگر این بار ویروسی پیدا شود، فایل به مقصد نمی‌رود.", "Before it goes to the destination the file is scanned once more with that day's virus databases. If a virus is found this time, it does not go."),
            T("اگر تا ۷ روز کسی تصمیم نگیرد، فایل پاک می‌شود و باید دوباره بیاورید. اگر عجله دارید، کد پیگیری را به مدیر بگویید.", "If nobody decides within 7 days, the file is deleted and you have to bring it again. If it is urgent, give the administrator the tracking code."),
            T("اگر همان فایل را دوباره بیاورید و هنوز منتظر تأیید باشد، درخواست تازه‌ای ساخته نمی‌شود و همان کد پیگیری قبلی نشان داده می‌شود.", "If you bring the same file again while it is still waiting, no new request is made and the earlier tracking code is shown."),
          ],
          example: T("علی از واحد فناوری اطلاعات فرم‌ور تازه سوییچ‌ها و ۴۰ سند را می‌آورد. سندها همان لحظه منتقل می‌شوند و فرم‌ور با کد R-482113 منتظر می‌ماند. علی می‌نویسد «به‌روزرسانی سوییچ‌های طبقه ۳» و می‌رود. یک ساعت بعد در «انتقال‌های من» می‌بیند: «تأیید شد و به مقصد رسید».", "Ali from IT brings new switch firmware and 40 documents. The documents go at once and the firmware waits with code R-482113. Ali writes “update for the 3rd-floor switches” and leaves. An hour later “My transfers” says “Approved and delivered”."),
          trouble: [
            [T("وضعیت نوشته «رد شد».", "It says “Turned down”."), T("مدیر این فایل را نپذیرفته و توضیحش، اگر نوشته باشد، کنار آن آمده است. فایل از کیوسک پاک شده است؛ برای پرسیدن دلیل، کد پیگیری را به مدیر بگویید.", "The administrator did not accept the file; their note, if any, is next to it. The file was deleted from the kiosk; give the administrator the tracking code to ask why.")],
            [T("وضعیت مدتی است «تأیید شد، در حال ارسال به مقصد» مانده است.", "It has said “Approved, being sent” for a long time."), T("احتمالاً مقصد در دسترس نبوده (مثلاً سرور خاموش بوده یا حافظه امن سازمانی وصل نبوده). کد پیگیری را به مدیر بگویید تا دوباره بفرستد.", "The destination was probably unreachable (for example the server was off, or the secure org drive was not attached). Give the administrator the tracking code so they can send it again.")],
          ],
          keywords: T("نرم افزار برنامه فایل نصب exe msi iso فرم ور اسکریپت منتظر تأیید مدیر کد پیگیری نگه داشته approved", "software program installer exe msi iso firmware script waiting approval administrator tracking code held approved"),
        },
        {
          id: "request-support", roles: ["kiosk"], title: T("درخواست پشتیبانی", "Requesting support"),
          summary: T("اگر به مشکل خوردید، با یک دکمه به مدیر سیستم خبر دهید؛ حتی پیش از اینکه وارد شوید.", "If you are stuck, tell the administrator with one button, even before signing in."),
          pages: [], where: { view: "kiosk", spot: "#support-btn" },
          steps: [
            T("در نوار بالا **درخواست پشتیبانی** را بزنید (علامت حلقه نجات).", "Tap **Request support** in the top bar (the life-ring icon)."),
            T("اگر خواستید، در **پیام** بنویسید مشکل چیست، مثلاً «فلش من پیدا نمی‌شود».", "If you like, write the problem under **Message**, for example “My USB stick doesn't appear”."),
            T("**فرستادن درخواست** را بزنید تا مدیر سیستم باخبر شود.", "Tap **Send request**. The administrator is told in the admin panel and the event system."),
            T("اگر دوباره همان دکمه را بزنید، می‌بینید درخواست کی فرستاده شده است؛ اگر مشکل حل شد، **لغو درخواست** را بزنید.", "Tapping the button again shows when the request was sent, and if the problem is solved you can tap **Cancel request**."),
          ],
          tips: [
            T("همراه درخواست این‌ها فرستاده می‌شود: نام و نشانی کیوسک، نام شما (اگر وارد شده‌اید)، زمان درخواست، صفحه‌ای که در آن هستید و آخرین پیام خطا. فایل‌ها و رمزهای شما فرستاده نمی‌شوند.", "The request carries the kiosk's name and address, your name (if signed in), the time, the screen you are on and the last error message. No files or passwords are sent."),
            T("اگر مدیر از راه دور صفحه کیوسک را ببیند، یک نوار زرد بالای صفحه نشان می‌دهد چه کسی و تا چه ساعتی صفحه را می‌بیند. هر وقت خواستید می‌توانید با **پایان دادن** آن را قطع کنید.", "If the administrator looks at the kiosk screen remotely, a yellow bar at the top shows who and until when. Tap **End it** whenever you want."),
          ],
          example: T("مریم رمز BitLocker فلشش را نمی‌داند. «درخواست پشتیبانی» را می‌زند و می‌نویسد «کلید بازیابی ندارم». رضا درخواست را در پنل مدیریت می‌بیند و می‌فهمد مریم در «قدم ۱: حافظه» مانده است؛ کلید را از Active Directory پیدا می‌کند و به او می‌دهد.", "Maryam doesn't know her stick's BitLocker password. She taps “Request support” and writes “I don't have the recovery key”. Reza sees the request with “Step 1: Drive” in the panel and finds the key in Active Directory."),
          trouble: [
            [T("«درخواست‌های زیادی از این کیوسک فرستاده شده است…»", "“Too many requests from this kiosk…”"), T("در هر ساعت فقط چند درخواست می‌شود فرستاد. کمی صبر کنید؛ درخواست قبلی شما به مدیر رسیده است.", "Requests per hour are limited. Wait a little; your earlier request has reached the administrator.")],
          ],
          keywords: T("درخواست پشتیبانی کمک مدیر گیر کردم تماس ریموت راه دور ارتباط", "request support help administrator stuck contact remote"),
        },
      ],
    },

    /* ================================================================ web file check (2.5, role "mav") */
    {
      id: "mav-use", icon: "scan", color: "#7c3aed", who: "all", roles: ["mav"],
      title: T("بررسی فایل با چند آنتی‌ویروس", "Checking a file with several antivirus engines"),
      intro: T("فایل را از مرورگر بفرستید؛ چند آنتی‌ویروس هم‌زمان آن را بررسی می‌کنند و نتیجه را همان‌جا می‌بینید.", "Send a file in the browser; several antivirus engines check it at once and you see the result."),
      sections: [
        {
          id: "mav-scan", roles: ["mav"], title: T("فرستادن فایل برای بررسی", "Sending a file to be checked"),
          summary: T("فایل را روی کادر بکشید و رها کنید، یا روی کادر بزنید و فایل را انتخاب کنید؛ چند ثانیه بعد نتیجه در «فایل‌های من» آمده است.", "Drop the file on the box or tap it to choose; a few seconds later the result is under “My files”."),
          pages: ["mav"], where: { view: "kiosk", spot: "#mav-drop" },
          steps: [
            T("نشانی سرور بررسی فایل را در مرورگر رایانه خودتان باز کنید و با نام کاربری و رمز سازمان وارد شوید.", "Open the file check server's address in a browser on your own computer and sign in with your company user name and password."),
            T("پس از ورود، صفحه **بررسی فایل** باز می‌شود.", "After signing in, the **Check a file** page is open."),
            T("فایل را روی کادر **فایل را اینجا رها کنید یا برای انتخاب بزنید** بکشید، یا روی همین کادر بزنید و فایل را انتخاب کنید. هم‌زمان حداکثر سه فایل می‌توانید بفرستید.", "Drag the file onto **Drop a file here or tap to choose**, or tap it and choose the file. At most three files at a time."),
            T("یک نوار پیشرفت فرستادن فایل را نشان می‌دهد؛ بعد فایل با عبارت «در حال بررسی…» در **فایل‌های من** دیده می‌شود.", "A progress bar shows the upload; then the file shows under **My files** as “Checking…”."),
            T("وقتی نتیجه آمد، روی فایل بزنید تا نظر تک‌تک آنتی‌ویروس‌ها، اندازه فایل و «اثر انگشت» آن (کد SHA-256 که هر فایل را یکتا مشخص می‌کند) را ببینید ([[mav-results]]).", "When the result is in, tap the file to see each engine's verdict, its size and its SHA-256 fingerprint ([[mav-results]])."),
          ],
          tips: [
            T("فایل فقط تا پایان بررسی روی سرور می‌ماند و بلافاصله بعد از آن پاک می‌شود؛ پس نسخه خودتان را نگه دارید. فقط نام، اندازه، اثر انگشت و نتیجه بررسی ثبت می‌شود.", "The file stays on the server only for the check and is deleted right after; keep your own copy. Only the name, size, fingerprint and result are recorded."),
            T("بزرگ‌ترین اندازه مجاز زیر کادر نوشته شده است.", "The largest allowed size is written under the box."),
          ],
          example: T("سارا پیش از باز کردن پیوست ایمیل «فاکتور.zip»، آن را روی کادر رها کرد؛ ده ثانیه بعد نتیجه «پاک» بود.", "Sara dropped the email attachment “invoice.zip” on the box before opening it; ten seconds later the result was “Clean”."),
          trouble: [
            [T("«فایل از حد مجاز بزرگ‌تر است.»", "“The file is larger than allowed.”"), T("فایل را کوچک‌تر کنید (مثلاً آن را در چند فایل فشرده جدا بفرستید) یا از مدیر بپرسید.", "Make the file smaller (for example split it) or ask your administrator.")],
            [T("«سه فایل شما در حال بررسی است»", "“Three of your files are being checked”"), T("کمی صبر کنید تا بررسی یکی از آن‌ها تمام شود.", "Wait a moment for one to finish.")],
          ],
          keywords: T("بررسی فایل اسکن آپلود آنتی ویروس ویروس پیوست ایمیل", "check file scan upload antivirus virus email attachment"),
        },
        {
          id: "mav-results", roles: ["mav"], title: T("نتیجه بررسی یعنی چه؟", "What does the result mean?"),
          summary: T("بررسی چهار نتیجه ممکن دارد؛ فقط وقتی نتیجه «پاک» است می‌توانید فایل را باز کنید.", "There are four possible results; only “Clean” means the file may be opened."),
          pages: [], where: { view: "kiosk" },
          steps: [
            T("**پاک**: هیچ آنتی‌ویروسی خطری در فایل پیدا نکرد و به تعداد کافی آنتی‌ویروس آن را بررسی کردند.", "**Clean**: no engine found a threat and enough engines checked it."),
            T("**آلوده**: دست‌کم یک آنتی‌ویروس در فایل خطر پیدا کرد. فایل را باز نکنید، پاکش کنید و به واحد امنیت خبر دهید.", "**Infected**: at least one engine found a threat. Do not open the file; delete it and tell your security team."),
            T("**نامشخص**: بررسی کامل نشد (مثلاً یکی از آنتی‌ویروس‌ها خطا داد)، پس نمی‌شود گفت فایل پاک است. دوباره بفرستید.", "**Undecided**: the check did not complete (for example an engine failed), so the file is not called clean. Send it again."),
            T("**بررسی ناکافی**: تعداد آنتی‌ویروس‌هایی که فایل را پاک دانستند کمتر از حدی بود که سازمان لازم دانسته است. بعداً دوباره بفرستید یا از مدیر بپرسید.", "**Not enough checks**: fewer engines than required called the file clean. Send it again later or ask your administrator."),
          ],
          example: T("نتیجه فایل علی «آلوده» بود و یکی از آنتی‌ویروس‌ها نام ویروس را هم نوشته بود. علی فایل را پاک کرد و به واحد امنیت ایمیل زد.", "Ali's file came back “Infected” and one engine named the threat. Ali deleted the file and emailed the security team."),
          keywords: T("نتیجه پاک آلوده نامشخص ناکافی رای آنتی ویروس تشخیص", "result clean infected undecided not enough verdict antivirus"),
        },
      ],
    },

    /* ================================================================ problems */
    {
      id: "problems", icon: "alert", color: "#b45309", who: "all",
      title: T("اگر مشکلی پیش آمد", "If something goes wrong"),
      intro: T("رایج‌ترین مشکل‌ها و راه حل هر کدام.", "The most common problems and how to solve them."),
      sections: [
        {
          id: "p-paused", roles: ["kiosk"], title: T("«انتقال فعلاً ممکن نیست»", "“Transfers are paused”"),
          summary: T("آنتی‌ویروس‌های کیوسک آماده کار نیستند، و تا آماده نشوند هیچ فایلی منتقل نمی‌شود.", "The kiosk's antivirus engines are not ready, so no file is transferred until they are."),
          pages: [],
          steps: [
            T("صبر کنید؛ صفحه هر ۳۰ ثانیه خودش دوباره امتحان می‌کند. اگر نمی‌خواهید صبر کنید، **بررسی دوباره** را بزنید.", "Wait; the screen checks again every 30 seconds by itself. **Check again** checks right now."),
            T("**جزئیات برای مدیر سیستم** را باز کنید و به مدیر نشان دهید، یا **درخواست پشتیبانی** را بزنید ([[request-support]]).", "Open **Details for the administrator** and show it to your administrator, or tap **Request support** ([[request-support]])."),
          ],
          example: T("صبح بعد از قطعی برق، آنتی‌ویروس ClamAV هنوز در حال آماده شدن است. سه دقیقه بعد صفحه خودش به «حافظه را به کیوسک وصل کنید» برمی‌گردد.", "In the morning after a power cut, ClamAV hasn't loaded its database yet. Three minutes later the screen returns to “Plug in your drive” by itself."),
          keywords: T("انتقال ممکن نیست مسدود موتور آماده نیست آنتی ویروس", "transfers paused blocked engines not ready"),
        },
        {
          id: "p-no-drive", roles: ["kiosk"], title: T("حافظه پیدا نمی‌شود", "The drive doesn't appear"),
          summary: T("بیشتر وقت‌ها مشکل از درگاه USB، کابل یا نوع حافظه است.", "Most of the time it's the port, the cable or the drive's format."),
          pages: [],
          steps: [
            T("ده ثانیه صبر کنید؛ کیوسک هر ۳ ثانیه یک بار دوباره دنبال حافظه می‌گردد.", "Wait ten seconds; the screen looks again every 3 seconds."),
            T("حافظه را به درگاه USB دیگری بزنید؛ اگر از سه‌راهی (هاب) USB استفاده می‌کنید، حافظه را مستقیم به کیوسک وصل کنید.", "Try another port; if you use a USB hub, plug in directly instead."),
            T("کارت‌خوانِ بدون کارت روی صفحه نمی‌آید؛ کارت را تا ته در کارت‌خوان فرو کنید. هارد بیرونی بزرگ ممکن است برق بیشتری لازم داشته باشد؛ آداپتور برقش را وصل کنید یا درگاه آبی‌رنگ (USB 3) را امتحان کنید.", "A card reader without a card is not shown; push the card all the way in. A large external disk may need more power; connect its power adapter or try a blue (USB 3) port."),
            T("حافظه NVMe با اتصال Thunderbolt یا USB4 به طور پیش‌فرض کار نمی‌کند؛ همان NVMe را در قاب USB بگذارید و وصل کنید، یا از مدیر سیستم بپرسید.", "Thunderbolt or USB4 NVMe is off by default; put the NVMe in a USB enclosure or ask your administrator."),
            T("بعضی کیوسک‌ها فقط حافظه‌هایی را می‌پذیرند که از قبل تأیید شده‌اند؛ در این حالت مدیر سیستم باید اول حافظه شما را تأیید کند.", "If the kiosk accepts only approved drives, your administrator has to approve yours first."),
          ],
          example: T("حافظه علی به یک سه‌راهی USB چهارتایی وصل بود و برق کافی نمی‌گرفت. وقتی آن را مستقیم به کیوسک وصل کرد، روی صفحه آمد.", "Ali's drive was on a four-port hub without enough power. Plugged in directly, it appeared."),
          keywords: T("حافظه پیدا نمی شود فلش شناسایی درگاه usb", "drive not found not detected usb port"),
        },
        {
          id: "p-drive-unreadable", roles: ["kiosk"], title: T("حافظه پیدا می‌شود ولی باز نمی‌شود", "The drive appears but won't open"),
          summary: T("دلیلش زیر همان حافظه نوشته شده است؛ بیشتر وقت‌ها حافظه با سیستمی آماده شده که کیوسک نمی‌شناسد، یا حافظه آسیب دیده است.", "The reason is written under the drive; most often an unknown format or a damaged drive."),
          pages: [],
          steps: [
            T("«فایل‌سیستمی پیدا نشد (فرمت‌نشده یا آسیب‌دیده)»: حافظه را روی رایانه خودتان امتحان کنید. اگر آنجا هم باز نمی‌شود، حافظه آسیب دیده است.", "“No file system found (not formatted or damaged)”: open the drive on your own computer. If it won't open there either, the drive is damaged."),
            T("«فایل‌سیستم … پشتیبانی نمی‌شود» یا «دیسک LVM لینوکس پشتیبانی نمی‌شود»: فایل‌ها را روی حافظه دیگری کپی کنید که با exFAT، NTFS یا APFS آماده شده باشد ([[drives-supported]]).", "“File system … is not supported” or “Linux LVM disks are not supported”: copy the files to a drive formatted exFAT, NTFS or APFS ([[drives-supported]])."),
            T("حافظه ویندوزی که درست جدا نشده (مثلاً رایانه ناگهان خاموش شده یا Fast Startup روشن بوده) معمولاً باز هم خوانده می‌شود؛ اگر نشد، آن را به رایانه ویندوزی وصل کنید، با «Eject» درست جدا کنید و دوباره بیاورید.", "A Windows drive that was not ejected properly (Fast Startup or a sudden power-off) still opens read-only; if it doesn't, eject it properly on Windows and bring it again."),
            T("حافظه قفل‌دار را با رمزش باز کنید ([[unlock-drive]]).", "Open a locked drive with its password ([[unlock-drive]])."),
          ],
          example: T("زیر هارد قدیمی رضا نوشته «فایل‌سیستم zfs_member پشتیبانی نمی‌شود». او فایل‌ها را روی یک SSD با exFAT کپی می‌کند و دوباره می‌آورد.", "Reza's old disk shows “File system zfs_member is not supported”. He copies the files to an exFAT SSD and comes back."),
          keywords: T("حافظه باز نمی شود پشتیبانی نمی شود فرمت نشده آسیب دیده قالب lvm zfs", "drive won't open not supported not formatted damaged format lvm zfs"),
        },
        {
          id: "p-format", roles: ["kiosk"], title: T("فایل من منتقل نشد یا کنار گذاشته شد", "My file was left out"),
          summary: T("یا نوع فایل برای شما مجاز نیست، یا حجم یا تعداد فایل‌ها از حدی که برای شما تعیین شده بیشتر است.", "Either its format is not allowed for your role, or it is over your role's size or count limit."),
          pages: [],
          steps: [
            T("در قدم **بررسی**، **فایل‌هایی که منتقل نمی‌شوند** را باز کنید؛ دلیل هر فایل آنجا نوشته شده است. در حین بررسی هم زبانهٔ **منتقل نمی‌شوند** همین فایل‌ها را با دلیلشان همان لحظه نشان می‌دهد.", "On the **Review** step, open **Files that will not be transferred**; each file's reason is there. During the check, the **Left out** tab shows the same files with their reasons as they are found."),
            T("در قدم **فایل‌ها**، فهرست فرمت‌هایی را که برای شما مجاز است باز کنید و پسوند فایل را جستجو کنید.", "On the **Files** step, open your role's allowed formats and search for the format."),
            T("اگر برای کارتان به آن نوع فایل نیاز دارید، از مدیر بخواهید آن را برایتان مجاز کند.", "If you need that format, ask your administrator to add it to your role."),
          ],
          example: T("سارا فایل «notes.docx» را هم انتخاب کرده بود. خبرنگارها فقط اجازه انتقال عکس، ویدیو و صدا را دارند، پس این فایل در فهرست «منتقل نمی‌شود» آمد.", "Sara had picked “notes.docx” too. The reporter role allows only photos, video and audio, so that file was shown as “won't transfer”."),
          trouble: [
            [T("کنار یک برنامه یا فایل نصب نوشته «منتظر تأیید مدیر».", "A program or installer says “Waiting for approval”."), T("این فایل کنار گذاشته نشده است؛ آنتی‌ویروس‌ها آن را سالم دانستند و تا تأیید مدیر امن در کیوسک نگه داشته شده است. لازم نیست دوباره بیایید ([[software-wait]]).", "It was not left out: every antivirus called it clean and it waits safely on the kiosk until an administrator approves. You do not need to come back ([[software-wait]]).")],
            [T("دلیل نوشته «همه آنتی‌ویروس‌ها نتیجه «سالم» نداده‌اند».", "The reason says “not every antivirus said clean”."), T("برنامه و فایل نصب فقط وقتی پذیرفته می‌شوند که همه آنتی‌ویروس‌ها آن را سالم بدانند. فایل را از منبع اصلی دوباره بگیرید یا کد فایلی را که در پیام آمده به مدیر بگویید.", "Programs and installers are accepted only when every antivirus says clean. Get the file again from its original source, or tell your administrator the file code in the message.")],
            [T("دلیل نوشته «کلید خصوصی» یا «پیوست خطرناک».", "The reason says “private key” or “dangerous attachment”."), T("فایل گواهی کلید خصوصی دارد، یا ایمیل پیوستی دارد که برنامه است. این برای شما مجاز نیست؛ گواهی را بدون کلید خصوصی بیاورید یا ایمیل را بدون آن پیوست ذخیره کنید، یا از مدیر بپرسید.", "The certificate holds a private key, or the e-mail has an attachment that is a program. Your role does not allow that; bring the certificate without its private key or save the e-mail without that attachment, or ask your administrator.")],
            [T("دلیل نوشته «خطای آنتی‌ویروس» و «still starting» (در حال آماده شدن).", "The reason says “AV engine error” and “still starting”."), T("کیوسک تازه روشن شده و یکی از آنتی‌ویروس‌ها هنوز آماده نیست. کیوسک تا آماده شدنش هیچ رأیی از آن قبول نمی‌کند، تا فایل سالمی به‌اشتباه آلوده حساب نشود. دو سه دقیقه صبر کنید و دوباره منتقل کنید؛ اگر باز تکرار شد، به مدیر خبر دهید.", "The kiosk has just been turned on and one engine is not ready yet. Until it is, the kiosk accepts no verdict from it, so a clean file is never called infected by mistake. Wait two or three minutes and transfer again; if it happens again, tell your administrator.")],
            [T("دلیل نوشته «محتوای فعال در سند».", "The reason says “active content in the document”."), T("داخل سند کدی هست که می‌تواند خودکار اجرا شود (ماکرو، اسکریپت یا شیء جاسازی‌شده)، و این برای شما مجاز نیست. یک نسخه بدون ماکرو از سند بسازید (مثلاً به جای docm با پسوند docx ذخیره کنید، یا با Print to PDF یک PDF بگیرید)، یا از مدیر بپرسید.", "The document has macros, scripts or an embedded object and your role does not allow them. Save a copy without macros (docx instead of docm, or Print to PDF) or ask your administrator.")],
          ],
          keywords: T("فرمت غیرمجاز منتقل نشد کنار گذاشته شد سقف حجم ماکرو محتوای فعال نرم افزار برنامه نصب تأیید منتظر تأیید کلید خصوصی", "format not allowed left out skipped limit size macro active content software installer approval waiting private key"),
        },
        {
          id: "p-json-files", roles: ["kiosk"], title: T("دو فایل json کنار فایل‌های منتقل‌شده", "Two .json files next to my transferred files"),
          summary: T("دو فایل _SCAN_MANIFEST.json و _SCAN_MANIFEST.json.sig رسید امضاشده همان انتقال‌اند. فقط وقتی کنار فایل‌ها ذخیره می‌شوند که سازمان برای آن مقصد خواسته باشد؛ معمولاً برای آرشیو یا ممیزی.", "_SCAN_MANIFEST.json and _SCAN_MANIFEST.json.sig are that transfer's signed receipt. They are saved next to the files only where your organisation asked for it, usually for the archive or an audit."),
          pages: [],
          steps: [
            T("این دو فایل خطری ندارند و به عکس‌ها، فیلم‌ها یا اسناد شما چیزی اضافه نمی‌کنند. فهرست فایل‌های آن انتقال، اثر انگشت هرکدام و نتیجه بررسی آنتی‌ویروس‌هاست، با امضای کیوسک.", "They are harmless and change nothing in your photos, videos or documents. They list that transfer's files, each file's fingerprint and the antivirus results, signed by the kiosk."),
            T("اگر پوشه مقصد، آرشیو مشترک سازمان است، آن‌ها را پاک یا جابه‌جا نکنید؛ آرشیو با همین دو فایل ثابت می‌کند فایل‌ها بعد از بررسی دست نخورده‌اند.", "If the destination is the organisation's shared archive, do not delete or move them; the archive uses them to prove the files were not changed after the check."),
            T("اگر برای کار شما لازم نیستند و نمی‌خواهید دیگر کنار فایل‌هایتان بیایند، از مدیر بخواهید آن‌ها را برای مقصد شما خاموش کند. رسید در هر حال در کیوسک می‌ماند و چیزی از دست نمی‌رود.", "If you do not need them and would rather not get them any more, ask your administrator to turn them off for your destination. The receipt stays on the kiosk either way, so nothing is lost."),
          ],
          example: T("پویا، عکاس، بعد از انتقال عکس‌های یک مراسم در پوشه‌اش دو فایل json دید. مدیر توضیح داد این رسید انتقال است و چون آرشیو عکس‌ها آن را لازم ندارد، آن را برای مقصد «عکس‌ها» خاموش کرد. از انتقال بعدی فقط خود عکس‌ها در پوشه بودند.", "Pouya, a photographer, saw two .json files in his folder after transferring an event's photos. The administrator explained they were the transfer receipt and, since the photo archive did not need them, turned them off for the “Photos” destination. From the next transfer on, only the photos were in the folder."),
          keywords: T("json فایل اضافه _SCAN_MANIFEST sig مانیفست رسید امضا فهرست فایل ها چرا کپی شد کنار فایل ها پوشه مقصد", "json extra files _SCAN_MANIFEST sig manifest receipt signature why copied next to files destination folder"),
        },
        {
          id: "p-disguised", roles: ["kiosk"], title: T("«فایل جعلی پیدا شد»", "“A disguised file was found”"),
          summary: T("چیز خطرناکی پشت اسم یک فایل بی‌خطر پنهان شده است؛ مثلاً یک برنامه اجرایی اسمی شبیه عکس یا سند دارد. این کار معمولاً برای فریب دادن انجام می‌شود و نشانه حمله است.", "Something dangerous hides behind a harmless file name, such as a program named like a photo or document. This is usually done to trick people and is a sign of an attack."),
          shots: [{ img: "kiosk-5-disguised", cap: T("وقتی فایل جعلی پیدا شود، هیچ‌کدام از فایل‌های آن انتقال ذخیره نمی‌شود.", "When a disguised file is found, no file from that transfer is saved.") }],
          pages: [],
          steps: [
            T("فایل را باز نکنید و حافظه را به هیچ رایانه دیگری هم وصل نکنید.", "Don't open the file and don't plug the drive into another computer."),
            T("**جدا کردن امن حافظه** را بزنید و حافظه را به واحد فناوری اطلاعات بدهید.", "Tap **Eject the drive** and hand the drive to IT."),
            T("شماره انتقال را از **جزئیات فنی** یا رسید یادداشت کنید.", "Note the transfer ID from **Technical details** or the receipt."),
          ],
          tips: [
            T("معمولاً حتی یک فایل جعلی کافی است تا کل انتقال متوقف شود و هیچ فایلی به آرشیو نرود.", "Usually one disguised file stops the whole transfer and nothing is archived."),
            T("این‌ها جعلی‌اند: برنامه (exe، برنامه لینوکس یا مک، برنامه جاوا یا اندروید)، اسکریپت، میان‌بر ویندوز، فایل نصب، فایل فشرده (zip، rar، 7z…)، صفحهٔ وب یا SVG دارای اسکریپت، و سند PDF یا آفیسی که نقش شما اجازه‌اش را نمی‌دهد ولی اسمش شبیه عکس، صدا یا ویدیو است. فایلی هم که پشت یک عکس یا سند واقعی، یک برنامه یا فایل فشرده چسبانده شده باشد (فایل چندچهره) جعلی است.", "These are disguised: programs (exe, Linux or Mac programs, Java or Android apps), scripts, Windows shortcuts, installers, archives (zip, rar, 7z…), web pages or SVG with scripts, and a PDF or Office document your role does not allow named like a photo, sound or video. A real photo or document with a program or archive glued after it (a polyglot) is disguised too."),
            T("این‌ها جعلی **نیستند**: عکسی که با پسوند عکس دیگری ذخیره شده (PNG با اسم .jpg)، سند Word جدید با پسوند .doc، خروجی بانک یا حسابداری که در واقع جدول HTML یا CSV با اسم .xls است، ویدیوی MKV با اسم .mp4، و عکس‌های گوشی که بعد از تصویر یک ویدیوی کوتاه دارند. این‌ها با محتوای واقعی‌شان بررسی می‌شوند و با یادداشت منتقل می‌شوند ([[p-renamed]]).", "These are **not** disguised: a photo saved with another photo extension (a PNG named .jpg), a new Word file named .doc, a bank or accounting export that is really an HTML table or CSV named .xls, an MKV video named .mp4, and phone photos that carry a short video after the picture. They are checked as what they really are and transferred with a note ([[p-renamed]])."),
          ],
          example: T("«photo_2041.jpg» در حافظه علی در واقع یک برنامه ویندوز بود. کیوسک انتقال را متوقف کرد و واحد امنیت حافظه را بررسی کرد.", "“photo_2041.jpg” on Ali's drive was really a Windows program. The kiosk stopped the transfer and the security team examined the drive."),
          keywords: T("فایل جعلی پسوند تقلبی حمله spoof چندچهره polyglot برنامه اسکریپت فایل فشرده", "disguised fake extension spoof attack polyglot program script archive"),
        },
        {
          id: "p-renamed", roles: ["kiosk"], title: T("زیر اسم فایل نوشته «در واقع … است»", "A file says “Really a …”"),
          summary: T("پسوند فایل با محتوایش جور نیست ولی محتوا بی‌خطر است؛ کیوسک آن را با محتوای واقعی‌اش بررسی کرده و بدون تغییر منتقل می‌کند.", "The extension does not match the content, but the content is safe; the kiosk checked it as what it really is and transfers it unchanged."),
          pages: [],
          steps: [
            T("کاری لازم نیست. فایل با همان اسم و بدون هیچ تغییری منتقل می‌شود و یادداشت در رسید هم می‌آید.", "Nothing to do. The file is transferred unchanged under the same name, and the note appears on the receipt."),
            T("اگر در مقصد فایل باز نشد، پسوندش را با نوعی که یادداشت گفته عوض کنید (مثلاً .jpg را .png کنید).", "If the file does not open at the destination, change its extension to the kind the note says (for example .jpg to .png)."),
          ],
          tips: [
            T("یادداشت‌های دیگر: «بعد از عکس، داده‌های دوربین هست (مثل ویدیوی کوتاه «عکس زنده»)»، «چند بایت دادهٔ اضافه در انتهای فایل هست…»، «متن است ولی دقیقاً در قالب این پسوند نوشته نشده»، «دستگاه ضبط، اندازهٔ فایل را در سرآیند ننوشته است»، «پیش از شروع PDF چند خط خالی هست» و «علامت پایان تصویر نیست یا بین بخش‌هایش چند بایت اضافه هست». همه بی‌خطرند.", "Other notes: “Camera data follows the picture (such as a motion-photo clip)”, “A few extra bytes at the end…”, “Text, but not exactly in this format's layout”, “The recorder did not write the file size”, “A few blank lines come before the PDF starts” and “The picture has no end marker or a few stray bytes between its parts”. All are safe."),
            T("عکس‌هایی که از تلگرام، واتس‌اپ یا برنامه‌های ویرایش عکس ذخیره شده‌اند گاهی علامت پایان JPEG را ندارند یا بین بخش‌هایشان چند بایت اضافه دارند. همهٔ نمایشگرهای عکس آن‌ها را باز می‌کنند و کیوسک هم آن‌ها را با یادداشت منتقل می‌کند؛ فقط اگر پایین عکس خاکستری دیده شد، فایل اصلی کامل ذخیره نشده بوده است.", "Photos saved from Telegram, WhatsApp or photo editors sometimes have no JPEG end marker or a few stray bytes between their parts. Every viewer opens them and the kiosk transfers them with a note; only if the bottom of the picture is grey was the original not saved completely."),
            T("پسوندهای هم‌ارز یک فرمت‌اند و یادداشتی ندارند: .jpg، .jpeg، .jpe و .jfif؛ .tif و .tiff؛ .aif و .aiff؛ .mpg و .mpeg؛ .yml و .yaml؛ .heic و .heif.", "Equivalent extensions are one format and get no note: .jpg, .jpeg, .jpe and .jfif; .tif and .tiff; .aif and .aiff; .mpg and .mpeg; .yml and .yaml; .heic and .heif."),
          ],
          example: T("سارا اسکرین‌شات‌های گوشی را با پسوند .jpg ذخیره کرده بود، ولی در واقع PNG بودند. هر ۱۲ فایل با یادداشت «در واقع تصویر PNG است» منتقل شدند.", "Sara had saved phone screenshots as .jpg, but they were really PNG. All 12 files went through with the note “Really a PNG image”."),
          keywords: T("یادداشت در واقع پسوند نادرست اشتباه بی‌خطر تغییر نام png jpg webp docx doc xls html csv عکس زنده motion photo هم‌ارز jpeg tiff تلگرام واتس اپ علامت پایان", "note really wrong extension name safe renamed png jpg webp docx doc xls html csv motion photo equivalent jpeg tiff telegram whatsapp end marker"),
        },
        {
          id: "p-damaged", roles: ["kiosk"], title: T("کنار فایل نوشته «خراب» یا «فرمت دیگر»", "A file is tagged “damaged” or “another format”"),
          summary: T("آن فایل منتقل نمی‌شود، ولی جعلی هم نیست و بقیه فایل‌ها عادی منتقل می‌شوند.", "That file is not transferred, but it is not disguised either, and the other files go through as usual."),
          pages: [],
          steps: [
            T("**خراب**: فایل نیمه‌کاره است (مثلاً کارت حافظه وسط کپی بیرون کشیده شده)، خراب است، یا محتوایش برای هیچ فرمت شناخته‌شده‌ای جور نیست. فایل را روی رایانه خودتان باز کنید؛ اگر باز نشد، نسخهٔ سالمش را از منبع اصلی بگیرید.", "**Damaged**: the file is cut short (a memory card pulled out during a copy, for example), broken, or its content fits no known format. Open it on your own computer; if it does not open, get a good copy from the source."),
            T("**فرمت دیگر**: محتوای فایل فرمت دیگری است (مثلاً آهنگ MP3 با اسم .jpg) که نقش شما اجازه‌اش را نمی‌دهد. اگر این فایل را لازم دارید، به مدیر سیستم بگویید.", "**Another format**: the content is another format (an MP3 song named .jpg, for example) that your role does not allow. If you need the file, ask your administrator."),
            T("دلیل دقیق کنار اسم فایل در **فایل‌هایی که منتقل نمی‌شوند** و در رسید نوشته شده است.", "The exact reason is next to the file under **Files that will not be transferred** and on the receipt."),
          ],
          tips: [T("این فایل‌ها انتقال را متوقف نمی‌کنند و به قرنطینه هم نمی‌روند؛ فقط کنار گذاشته می‌شوند.", "These files do not stop the transfer and do not go to quarantine; they are only left out.")],
          example: T("یکی از ویدیوهای سارا وسط ضبط با تمام شدن باتری قطع شده بود. کنارش «خراب» آمد و ۲۳۹ فایل دیگر منتقل شدند.", "One of Sara's videos had stopped when the camera battery died. It was tagged “damaged” and the other 239 files went through."),
          keywords: T("خراب نیمه کاره ناقص شناخته نشد فرمت دیگر منتقل نشد کارت حافظه باتری", "damaged broken truncated cut short unrecognised another format not transferred memory card battery"),
        },
        {
          id: "p-malware", roles: ["kiosk"], title: T("«بدافزار پیدا شد»", "“Malware found”"),
          summary: T("یکی از آنتی‌ویروس‌ها تشخیص داده که فایلی آلوده است.", "One of the engines found an infected file."),
          pages: [],
          steps: [
            T("حافظه را جدا کنید و به واحد فناوری اطلاعات بدهید.", "Eject the drive and hand it to IT."),
            T("فایل آلوده به هیچ مقصدی نمی‌رود و به‌صورت رمزگذاری‌شده در قرنطینه کیوسک نگه داشته می‌شود؛ لازم نیست شما کاری با آن بکنید.", "The infected file stays encrypted in the kiosk's quarantine and goes to no destination; you don't need to do anything with it."),
          ],
          example: T("آنتی‌ویروس کسپرسکی (KESL) در یک فایل ZIP داخل پوشه عکس‌ها ویروس تروجان پیدا کرد. هیچ فایلی از آن انتقال آرشیو نشد.", "KESL found a trojan in a file inside the photo folder. No file from that transfer was archived."),
          keywords: T("بدافزار ویروس آلوده تروجان", "malware virus infected trojan"),
        },
        {
          id: "p-login", title: T("نمی‌توانم وارد شوم", "I can't sign in"),
          summary: T("معمولاً رمز اشتباه است، حساب چند دقیقه قفل شده، یا حساب غیرفعال است.", "Wrong password, a temporary lock or an inactive account."),
          pages: [],
          steps: [
            T("ببینید صفحه‌کلید روی انگلیسی باشد و Caps Lock روشن نباشد.", "Check the keyboard language and Caps Lock."),
            T("بعد از چند تلاش ناموفق، چند دقیقه صبر کنید.", "After several failed attempts, wait a few minutes."),
            T("اگر باز هم نشد، از مدیر بخواهید رمز تازه‌ای برایتان بگذارد یا حسابتان را فعال کند. دکمه **درخواست پشتیبانی** در نوار بالا بدون ورود هم کار می‌کند ([[request-support]]).", "If it still fails, ask your administrator to set a new password or activate your account. **Request support** in the top bar works without signing in too ([[request-support]])."),
          ],
          example: T("صفحه‌کلید نیما روی فارسی مانده بود؛ با زدن EN روی صفحه‌کلیدِ روی صفحه، توانست وارد شود.", "Nima had left the keyboard in Persian; with EN on the on-screen keyboard he got in."),
          trouble: [
            [T("«Operator sign-in is only allowed at the kiosk terminal»", "“Operator sign-in is only allowed at the kiosk terminal”"), T("کاربران فقط از روی صفحه خود کیوسک می‌توانند وارد شوند، نه از رایانه دیگر. کنار خود کیوسک بروید و از همان‌جا وارد شوید.", "The kiosk accepts users only at its own screen. Sign in at the kiosk itself.")],
          ],
          keywords: T("ورود نمی شود رمز فراموش قفل شبکه قطع ادمین محلی", "can't sign in forgot password locked network down local admin"),
        },
      ],
    },
  ];

  /* Words used on the screens, explained once (the "words" page of the guide). */
  const WORDS = [
    [T("نقش", "Role"), T("مجموعه‌ای از اجازه‌ها برای یک گروه از کاربران: چه نوع فایل‌هایی، تا چه حجمی و به کدام مقصدها. هر کاربر یک نقش دارد.", "A set of rules for users: allowed formats, limits and destinations. Every user has one role.")],
    [T("فرمت", "Format"), T("نوع فایل، مثل mp4 یا jpg. کیوسک آن را هم از روی پسوند و هم از روی محتوای واقعی فایل تشخیص می‌دهد.", "The kind of file, by its extension and real content, such as mp4 or jpg.")],
    [T("محتوای فعال", "Active content"), T("کدی که داخل یک سند پنهان است و می‌تواند خودکار اجرا شود، مثل ماکرو، JavaScript، شیء جاسازی‌شده، DDE یا الگویی که از اینترنت خوانده می‌شود.", "Code that runs inside a document: macros, JavaScript, embedded objects, DDE or a remote template.")],
    [T("فایل‌سیستم (قالب حافظه)", "File system (drive format)"), T("روشی که فایل‌ها روی حافظه نگه داشته می‌شوند؛ مثل NTFS در ویندوز، APFS در مک یا exFAT در کارت دوربین.", "How files are laid out on a drive, such as Windows NTFS, Mac APFS or a camera card's exFAT.")],
    [T("BitLocker / FileVault", "BitLocker / FileVault"), T("قفل رمزی حافظه در ویندوز و مک. بدون رمز یا کلید بازیابی، هیچ فایلی روی حافظه خواندنی نیست.", "Drive encryption on Windows and Mac. Without the password or recovery key, nothing on the drive can be read.")],
    [T("کلید بازیابی", "Recovery key"), T("یک عدد ۴۸ رقمی که حافظه BitLocker را به جای رمز باز می‌کند.", "BitLocker's 48-digit number that opens the drive instead of the password.")],
    [T("فایل فشرده", "Archive"), T("یک فایل (zip، rar، 7z، tar) که چند فایل و پوشه را در خودش جا داده است. کیوسک محتوای آن را به شکل یک پوشه تازه با نام «…-extracted» نشان می‌دهد.", "One file (zip, rar, 7z, tar) that holds several files and folders. The kiosk shows it as a new folder named “…-extracted”.")],
    [T("بمب فشرده", "Zip bomb"), T("فایل فشرده کوچکی که وقتی باز شود، حجم بسیار زیادی می‌سازد تا دستگاه را از کار بیندازد. کیوسک چنین فایلی را باز نمی‌کند.", "A small archive that expands to a huge size to break the computer; the kiosk refuses to open it.")],
    [T("فایل خراب", "Damaged file"), T("فایلی که نیمه‌کاره یا خراب است یا محتوایش برای هیچ فرمت شناخته‌شده‌ای جور نیست. منتقل نمی‌شود، ولی جعلی هم حساب نمی‌شود و انتقال بقیه فایل‌ها را متوقف نمی‌کند.", "A file that is cut short, broken or whose content fits no known format. It is not transferred, but it is not disguised and does not stop the other files.")],
    [T("فرمت دیگر", "Another format"), T("محتوای واقعی فایل یک فرمت بی‌خطر دیگر است که نقش شما اجازه‌اش را نمی‌دهد (مثلاً آهنگی که اسمش .jpg است). فقط همان فایل کنار گذاشته می‌شود.", "The file's real content is another, harmless format your role does not allow (a song named .jpg, for example). Only that file is left out.")],
    [T("پسوند نادرست ولی بی‌خطر", "Wrong name, but safe"), T("پسوند فایل با محتوایش جور نیست، ولی محتوا بی‌خطر و از همان نوع است (مثلاً عکس PNG با اسم .jpg). کیوسک آن را با محتوای واقعی‌اش بررسی می‌کند و با یک یادداشت منتقل می‌کند.", "The extension does not match the content, but the content is safe and of the same kind (a PNG photo named .jpg). The kiosk checks it as what it really is and transfers it with a note.")],
    [T("پسوند هم‌ارز", "Equivalent extension"), T("چند پسوند برای یک فرمت، مثل .jpg و .jpeg و .jfif، یا .tif و .tiff. اگر نقش شما یکی را اجازه دهد، بقیه هم مجازند.", "Several extensions for one format, such as .jpg, .jpeg and .jfif, or .tif and .tiff. If your role allows one, the others are allowed too.")],
    [T("فایل چندچهره (polyglot)", "Polyglot file"), T("یک فایل واقعی (مثلاً عکس یا PDF) که پشتش فایل خطرناک دیگری، مثل برنامه یا فایل فشرده، چسبانده شده است. کیوسک آن را جعلی می‌داند.", "A real file (a photo or PDF, for example) with another, dangerous file such as a program or archive glued after it. The kiosk treats it as disguised.")],
    [T("کد پیگیری", "Tracking code"), T("کدی مثل R-482113 که کیوسک به نرم‌افزارِ منتظر تأیید مدیر می‌دهد. با آن، مدیر و شما همان فایل را پیدا می‌کنید.", "A code like R-482113 the kiosk gives a program waiting for an administrator's approval. You and the administrator find the file with it.")],
    [T("فایل جعلی", "Disguised file"), T("فایلی که چیز خطرناکی پشت اسم بی‌خطرش پنهان است؛ مثلاً یک برنامه اجرایی، اسکریپت یا فایل فشرده که اسمش شبیه عکس یا سند است. پسوند اشتباهِ یک فایل بی‌خطر از همان نوع (مثل PNG با اسم .jpg) جعلی حساب نمی‌شود.", "A file that hides something dangerous behind a harmless name, such as a program, script or archive named like a photo or document. A wrong extension on a harmless file of the same kind (a PNG named .jpg) is not disguised.")],
    [T("حافظه امن سازمانی", "Secure org storage"), T("جایی برای ذخیره فایل‌ها که مدیر فقط برای یک کاربر تعیین می‌کند: یا یک فلش و هارد سازمانی که به نام او ثبت شده، یا یک پوشه شخصی روی سرور سازمان.", "A destination the administrator gives to one user only: a registered org drive or a personal folder on a company server.")],
    [T("نشانه ثبت", "Registration marker"), T("دو فایل کوچک که کیوسک هنگام ثبت حافظه سازمانی روی آن می‌نویسد تا بعداً بتواند آن را از حافظه‌های دیگر تشخیص دهد.", "Two small signed files the kiosk writes to an org drive when registering it, so it can tell it apart from other drives.")],
    [T("جلسه از راه دور", "Remote session"), T("مدیر از رایانه خودش صفحه کیوسک را می‌بیند (و اگر اجازه داشته باشد با آن کار می‌کند)، با یک رمز یک‌بارمصرف و فقط برای مدت محدود. در این مدت یک نوار هشدار بالای صفحه کیوسک دیده می‌شود.", "Seeing (and, if allowed, using) the kiosk screen from the admin's computer, with a one-time password and a time limit; the kiosk shows a warning bar.")],
    [T("قرنطینه", "Quarantine"), T("جای امن و رمزگذاری‌شده‌ای که فایل‌های آلوده یا جعلی در آن نگه داشته می‌شوند تا به جایی نروند؛ بعد از مدتی خودکار پاک می‌شود.", "A safe, encrypted place for infected or disguised files, emptied automatically after a while.")],
    [T("آنتی‌ویروس", "Antivirus engine"), T("برنامه‌ای که فایل را بررسی می‌کند و می‌گوید «سالم» است یا «آلوده». کیوسک چند آنتی‌ویروس را با هم به کار می‌برد.", "A program that checks a file and gives a “clean” or “infected” verdict.")],
    [T("مقصد", "Destination"), T("جایی که فایل‌های سالم در آن ذخیره می‌شوند، مثل یک پوشه در شبکه سازمان.", "Where clean files are copied, such as a network folder.")],
    [T("SHA-256", "SHA-256"), T("«اثر انگشت» هر فایل: کدی که از محتوای فایل ساخته می‌شود و با کوچک‌ترین تغییری در فایل عوض می‌شود. با آن مطمئن می‌شوند نسخه کپی‌شده دقیقاً همان فایل اصلی است.", "A unique fingerprint of a file that changes if one bit changes. Used to prove the copy is exact.")],
    [T("CDR", "CDR"), T("بازسازی عکس: عکس از نو ساخته می‌شود تا هر چیز پنهانی که داخلش بوده از بین برود و فقط خود تصویر بماند.", "Content disarm and reconstruction: a photo is rebuilt so anything hidden in it is removed.")],
    [T("رسید امضاشده (فهرست فایل‌ها یا مانیفست)", "Signed receipt (manifest)"), T("سند هر انتقال: فهرست فایل‌ها با اثر انگشت (SHA-256) و نتیجه بررسی هرکدام، که کیوسک آن را امضا کرده؛ پس می‌شود ثابت کرد فایل‌ها بعد از بررسی عوض نشده‌اند. همیشه در خود کیوسک نگه داشته می‌شود. فقط اگر سازمان بخواهد، به شکل دو فایل _SCAN_MANIFEST.json و _SCAN_MANIFEST.json.sig کنار فایل‌ها هم ذخیره می‌شود.", "Each transfer's record: the list of files with their SHA-256 fingerprints and check results, signed by the kiosk, so anyone can prove the files did not change after the check. It is always kept on the kiosk; only if your organisation asks for it is it also saved next to the files as _SCAN_MANIFEST.json and _SCAN_MANIFEST.json.sig.")],
    [T("بررسی ناکافی", "Not enough checks"), T("یعنی تعداد آنتی‌ویروس‌هایی که فایل را پاک دانسته‌اند کمتر از حدی است که سازمان تعیین کرده؛ پس فایل پاک اعلام نمی‌شود.", "When fewer engines than required called the file clean; the file is not declared clean.")],
    [T("نشست", "Session"), T("فاصله زمانی از وقتی کاربر وارد می‌شود تا وقتی خارج می‌شود.", "One user's time from sign-in to sign-out.")],
    [T("کد راه‌اندازی", "Setup code"), T("کد ۱۶ حرفی یک‌بارمصرفی که در پایان نصب نشان داده می‌شود، تا فقط کسی که کیوسک را نصب کرده بتواند حساب مدیر اصلی را بسازد.", "The one-time 16-character code the installer prints, so only whoever installed the kiosk can create the first administrator.")],
    [T("ورود دومرحله‌ای (TOTP)", "Two-step sign-in (TOTP)"), T("یعنی برای ورود، علاوه بر رمز، یک کد ۶ رقمی هم لازم است که برنامه‌ای روی گوشی شما هر ۳۰ ثانیه می‌سازد. برای راه‌اندازی‌اش یک بار کد QR را با گوشی اسکن می‌کنید.", "Besides the password, a 6-digit code a phone app makes every 30 seconds; set up by scanning a QR code.")],
    [T("حالت لمسی", "Touch mode"), T("حالتی که در آن دکمه‌ها بزرگ‌تر می‌شوند و برای نوشتن، صفحه‌کلید روی خود صفحه باز می‌شود؛ مناسب نمایشگرهای لمسی.", "Bigger buttons and an on-screen keyboard, on the same screens.")],
    [T("LDAP / Active Directory", "LDAP / Active Directory"), T("سیستم حساب‌های کاربری شبکه سازمان؛ کاربران با همان نام کاربری و رمزی که با آن وارد رایانه اداره می‌شوند، وارد کیوسک هم می‌شوند.", "The company's network user directory; users sign in with their network name and password.")],
    [T("SSO / OIDC", "SSO / OIDC"), T("ورود یکپارچه سازمانی: با همان حساب سازمان وارد می‌شوید و رمز جداگانه‌ای برای کیوسک لازم ندارید.", "Single sign-on: with the company account, no separate kiosk password.")],
  ];

  /* "How do I…" list on the guide's first page (section ids). The admin list is in backend/app/admin_guide.js. */
  const QUICK = {
    all: ["mav-scan", "mav-results", "flow", "step-files", "step-review", "archives", "unlock-drive", "secure-storage", "results", "p-format", "history"],
  };

  window.KMGuide = { chapters: CHAPTERS, words: WORDS, quick: QUICK };
})();
