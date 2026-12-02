/* Kiosk-MAV guide: every text in Persian and English (docs/GUIDE.md explains how to keep it up to date).
 *
 * Model (same logic as the 360 home guide): chapters hold sections; every section has a stable id, a title,
 * a one-line summary, numbered steps with the button names in **bold** exactly as on screen, an example with
 * invented people, "If something goes wrong" lines, keywords for search, and `where` (the screen the
 * "Open" button goes to, with the spot it lights up). `pages` ties a section to screens, so the "?" button
 * in the top bar opens the section of the screen the person is on:
 *   "login", "kiosk:1".."kiosk:5", "history", "admin:<page>" or "admin:<page>:<tab>".
 * `who: "admin"` sections are shown only to administrators.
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
          pages: [],
          steps: [
            T("در هر صفحه دکمه **؟** بالای صفحه را بزنید؛ بخشی از راهنما که درباره همان صفحه است باز می‌شود.", "On any screen, tap **?** at the top; the part of the guide about that screen opens."),
            T("در صفحه اول راهنما، کار موردنظرتان را در جستجو بنویسید، مثلاً «فرمت» یا «رمز».", "On the guide's first page, type what you want to do in the search, for example “format” or “password”."),
            T("در هر بخش، **برو به این صفحه** را بزنید؛ صفحه مربوط باز می‌شود و جای دقیق آن برای لحظه‌ای روشن می‌شود.", "In a section, tap **Go to this screen**; that screen opens and the exact spot lights up for a moment."),
            T("با **بازگشت به راهنما** که پایین صفحه ظاهر می‌شود، به همان بخش برمی‌گردید.", "Tap **Back to the guide** at the bottom of the screen to return to the same section."),
          ],
          tips: [T("در هر بخش یک مثال واقعی و قسمت «اگر چیزی درست کار نکرد» هست.", "Every section has a real example and an “If something goes wrong” part.")],
          example: T("رضا کریمی، مدیر سیستم، در صفحه کاربران است و نمی‌داند رمز چند حرفی لازم است. دکمه ؟ را می‌زند و بخش «کاربران» با قانون رمز باز می‌شود.",
            "Reza Karimi, the system administrator, is on the Users screen and doesn't know how long a password must be. He taps ? and the “Users” section opens with the password rule."),
          keywords: T("راهنما کمک آموزش علامت سوال جستجو", "help guide manual question mark how search"),
        },
        {
          id: "sign-in", title: T("ورود به کیوسک", "Signing in"),
          summary: T("با نام کاربری و رمز، حساب سازمانی (Active Directory) یا دکمه ورود سازمانی (SSO) وارد شوید.", "Sign in with your user name and password, your company account (Active Directory) or the company sign-in (SSO) button."),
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
            [T("«به‌خاطر چند تلاش ناموفق، ورود چند دقیقه قفل است.»", "“Too many failed attempts. Try again in a few minutes.”"), T("چند دقیقه صبر کنید. اگر رمز را فراموش کرده‌اید، مدیر سیستم در «کاربران» یک رمز تازه برایتان می‌گذارد.", "Wait a few minutes. If you forgot the password, your administrator sets a new one under “Users”.")],
            [T("مدیر هستم ولی ورود به پنل مدیریت رد می‌شود.", "I am an admin but the admin panel refuses me."), T("به‌طور پیش‌فرض مدیرها فقط از خود دستگاه کیوسک می‌توانند وارد شوند (auth.admin_allowed_networks).", "By default admins may sign in only from the kiosk itself (auth.admin_allowed_networks).")],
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
            T("برای ورود دومرحله‌ای **فعال‌سازی ورود دومرحله‌ای** را بزنید، کد QR یا کلید را در برنامه تأیید هویت گوشی (مثل Google Authenticator) وارد کنید و کد ۶ رقمی را بنویسید.", "For two-step sign-in tap **Turn on two-step sign-in**, add the QR code or key to an authenticator app on your phone (such as Google Authenticator) and type the 6-digit code."),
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
          ],
          keywords: T("تغییر رمز پسورد دو مرحله ای totp گوگل آتنتیکیتور امنیت", "change password two-step 2fa totp authenticator security"),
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
            T("مدیر سیستم می‌تواند در «تنظیمات › عمومی» کاری کند که کیوسک همیشه در حالت لمسی شروع شود ([[settings-general]]).", "An administrator can make the kiosk always start in touch mode under “Settings › General” ([[settings-general]])."),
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
            T("روی گوشی این دو گزینه در منوی نام شما هستند.", "On a phone both options are in the menu under your name."),
          ],
          tips: [T("هر دو انتخاب فقط برای همین نشست است. زبان پیش‌فرض را مدیر در «تنظیمات › عمومی» تعیین می‌کند.", "Both choices last for this session only. The default language is set by an administrator under “Settings › General”.")],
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
          tips: [T("مدت بی‌کاری را مدیر در «روش‌های ورود › عمومی › خروج خودکار پس از بی‌کاری» تعیین می‌کند ([[auth-general]]).", "The idle time is set by an administrator under “Sign-in methods › General › Sign out after idle” ([[auth-general]]).")],
          example: T("سارا انتقال را شروع می‌کند و برای قهوه می‌رود. انتقال ۲۰ دقیقه طول می‌کشد و او خارج نمی‌شود؛ ده دقیقه بعد از پایان، کیوسک خودش خارج می‌شود.", "Sara starts a transfer and goes for coffee. The transfer takes 20 minutes and she is not signed out; ten minutes after it ends, the kiosk signs her out."),
          keywords: T("خروج خودکار بی کاری تایم اوت نشست امنیت مشترک", "idle timeout automatic sign out session shared security"),
        },
      ],
    },

    /* ================================================================ transfer */
    {
      id: "transfer", icon: "usb", color: "#059669", who: "all",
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
            T("NVMe تاندربولت یا USB4 برای امنیت پیش‌فرض خاموش است چون به حافظه کیوسک دسترسی مستقیم دارد؛ همان NVMe در قاب USB همیشه کار می‌کند. مدیر سیستم می‌تواند آن را روشن کند ([[drive-support]]).", "Thunderbolt or USB4 NVMe is off by default for security, because it gets direct access to the kiosk's memory; the same NVMe in a USB enclosure always works. Your administrator can turn it on ([[drive-support]])."),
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
            [T("«هیچ فرمتی برای نقش شما مجاز نیست»", "“Your role allows no file formats”"), T("مدیر سیستم باید برای نقش شما فرمت انتخاب کند ([[roles]]).", "Your administrator must pick formats for your role ([[roles]]).")],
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
            [T("پوشه «…-extracted» دیده نمی‌شود.", "No “…-extracted” folder appears."), T("نقش شما اجازه باز کردن فایل فشرده را ندارد؛ از مدیر سیستم بپرسید ([[roles]]).", "Your role does not open archives; ask your administrator ([[roles]]).")],
          ],
          keywords: T("فایل فشرده زیپ zip rar 7z tar gz باز کردن استخراج extract رمز فایل فشرده پوشه", "archive zip rar 7z tar gz open extract unzip password compressed folder"),
        },
        {
          id: "step-dest", title: T("قدم ۳: نام پروژه و مقصد", "Step 3: Project name and destination"),
          summary: T("یک نام برای انتقال بنویسید تا در آرشیو پیدا شود، و اگر چند مقصد دارید یکی را انتخاب کنید.", "Give the transfer a name so it can be found in the archive, and pick a destination if you have several."),
          pages: ["kiosk:3"], where: { view: "kiosk", spot: "#tx-project" },
          steps: [
            T("در **نام پروژه یا رویداد** یک نام کوتاه و روشن بنویسید، مثلاً «گزارش خبری امروز».", "Type a short, clear name in **Project or event name**, for example “Today's news report”."),
            T("در **مقصد** جای فایل‌ها را انتخاب کنید. اگر نقش شما فقط یک مقصد دارد، خودش انتخاب شده است.", "Pick where the files go under **Destination**. If your role has only one destination, it is already chosen."),
            T("**بررسی فایل‌ها** را بزنید.", "Tap **Check files**."),
          ],
          tips: [
            T("**محدودیت‌های نقش شما** زیر فرم نشان می‌دهد بزرگ‌ترین فایل، حجم هر انتقال و تعداد فایل چقدر است.", "**Your role's limits** under the form shows the largest file, the size per transfer and the number of files."),
            T("نام پروژه نام پوشه آرشیو می‌شود، پس از تاریخ یا نام خودتان استفاده نکنید؛ کیوسک آن‌ها را خودش اضافه می‌کند.", "The project name becomes the archive folder name, so don't add the date or your name; the kiosk adds them itself."),
          ],
          example: T("سارا «مصاحبه وزیر» را می‌نویسد و «آرشیو خبر» را انتخاب می‌کند. فایل‌ها در آرشیو در پوشه‌ای مثل 2026-12-01/s.ahmadi/مصاحبه وزیر_… قرار می‌گیرند.", "Sara types “Minister interview” and picks “News archive”. In the archive the files land in a folder like 2026-12-01/s.ahmadi/Minister interview_…"),
          trouble: [
            [T("«برای ادامه لازم است: نام پروژه و مقصد»", "“To continue, add a project name and a destination.”"), T("هر دو خانه را پر کنید.", "Fill in both fields.")],
            [T("«مقصدی برای نقش شما تعریف نشده»", "“No destination for your role”"), T("مدیر سیستم باید در «نقش‌ها و فرمت‌ها» یا «مقصدها» مقصدی روشن کند ([[destinations]]).", "Your administrator must enable a destination under “Roles & formats” or “Destinations” ([[destinations]]).")],
          ],
          keywords: T("نام پروژه رویداد مقصد آرشیو پوشه محدودیت سقف", "project event name destination archive folder limits"),
        },
        {
          id: "step-review", title: T("قدم ۴: بررسی پیش از انتقال", "Step 4: Review before the transfer"),
          summary: T("کیوسک نوع واقعی هر فایل را می‌خواند و نشان می‌دهد چه چیزی منتقل می‌شود و چه چیزی نه.", "The kiosk reads what each file really is and shows what will and won't be transferred."),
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
            T("**به‌روزرسانی دیتابیس** امضاهای تازه را می‌گیرد؛ **خاموش کردن** موتور را موقتاً کنار می‌گذارد.", "**Update database** fetches new signatures; **Turn off** puts the engine aside for now."),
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
            T("در منوی **مدیریت** هر کاربر: **تغییر نقش**، **رمز تازه**، **غیرفعال کردن**، **بستن همه نشست‌ها** و (آخر، قرمز) **حذف**.", "In each user's **Manage** menu: **Change role**, **Set a new password**, **Deactivate**, **Sign out everywhere** and (last, red) **Delete**."),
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
          summary: T("ورود با حساب محلی، طول نشست و خروج خودکار پس از بی‌کاری.", "Local accounts, session length and sign-out after idle."),
          pages: ["admin:auth", "admin:auth:general"], where: { view: "admin", page: "auth", tab: "general", spot: "#au-idle" },
          steps: [
            T("**روش‌های ورود** را باز کنید؛ زبانه **عمومی**.", "Open **Sign-in methods**, tab **General**."),
            T("**ورود با حساب محلی**: حساب‌هایی که در «کاربران» ساخته می‌شوند.", "**Local accounts**: the accounts made under “Users”."),
            T("**بیشترین طول نشست** و **خروج خودکار پس از بی‌کاری** را به دقیقه بنویسید.", "Set **Longest session** and **Sign out after idle** in minutes."),
            T("**ذخیره** را بزنید.", "Tap **Save**."),
          ],
          tips: [T("روی کیوسک مشترک بی‌کاری را کوتاه نگه دارید (مثلاً ۵ تا ۱۰ دقیقه)؛ وسط انتقال هرگز کسی خارج نمی‌شود.", "Keep idle short on a shared kiosk (for example 5 to 10 minutes); nobody is signed out during a transfer.")],
          example: T("رضا خروج خودکار را از ۱۵ به ۵ دقیقه کم می‌کند چون کیوسک در راهروی شلوغ است.", "Reza lowers sign-out after idle from 15 to 5 minutes because the kiosk stands in a busy corridor."),
          keywords: T("روش ورود حساب محلی طول نشست بیکاری تایم اوت", "sign-in methods local accounts session length idle timeout"),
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
            T("**نام کیوسک** در صفحه ورود و نوار بالا دیده می‌شود.", "**Kiosk name** is shown on the sign-in screen and the top bar."),
            T("**زبان پیش‌فرض**: فارسی یا English.", "**Default language**: فارسی or English."),
            T("**شروع در حالت لمسی** برای نمایشگر لمسی: دکمه‌های بزرگ و صفحه‌کلید روی صفحه از صفحه ورود ([[touch]]).", "**Start in touch mode** for a touch screen: big buttons and the on-screen keyboard from the sign-in screen on ([[touch]])."),
            T("**ذخیره** را بزنید.", "Tap **Save**."),
          ],
          example: T("رضا نام کیوسک را «کیوسک طبقه دوم» می‌گذارد و شروع در حالت لمسی را روشن می‌کند، چون این کیوسک فقط صفحه لمسی دارد.", "Reza names the kiosk “Second floor kiosk” and turns on Start in touch mode, because this kiosk has only a touch screen."),
          keywords: T("تنظیمات نام کیوسک زبان پیش فرض حالت لمسی", "settings kiosk name default language touch mode"),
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
          ],
          tips: [T("روشن کردن آن و کلیدهای مورد اعتماد فقط در config.yaml روی دستگاه تعیین می‌شوند.", "Turning it on and the trusted keys are set only in config.yaml on the appliance.")],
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

    /* ================================================================ problems */
    {
      id: "problems", icon: "alert", color: "#b45309", who: "all",
      title: T("اگر مشکلی پیش آمد", "If something goes wrong"),
      intro: T("رایج‌ترین گرفتاری‌ها و راه‌حلشان.", "The most common problems and how to solve them."),
      sections: [
        {
          id: "p-paused", title: T("«انتقال فعلاً ممکن نیست»", "“Transfers are paused”"),
          summary: T("آنتی‌ویروس‌های کیوسک آماده نیستند، پس هیچ فایلی منتقل نمی‌شود تا آماده شوند.", "The kiosk's antivirus engines are not ready, so no file is transferred until they are."),
          pages: [],
          steps: [
            T("صبر کنید؛ صفحه هر ۳۰ ثانیه خودش دوباره بررسی می‌کند. **بررسی دوباره** همین الان بررسی می‌کند.", "Wait; the screen checks again every 30 seconds by itself. **Check again** checks right now."),
            T("**جزئیات برای مدیر سیستم** را باز کنید و آن را به مدیر نشان دهید.", "Open **Details for the administrator** and show it to your administrator."),
            T("مدیر: در **نمای کلی** و **آنتی‌ویروس‌ها** موتور ناسالم را پیدا کنید ([[p-engine]]).", "Admin: find the unhealthy engine in **Overview** and **Antivirus engines** ([[p-engine]])."),
          ],
          example: T("صبح بعد از قطعی برق، ClamAV هنوز دیتابیسش را بار نکرده است. سه دقیقه بعد صفحه خودش به «حافظه را به کیوسک وصل کنید» برمی‌گردد.", "In the morning after a power cut, ClamAV hasn't loaded its database yet. Three minutes later the screen returns to “Plug in your drive” by itself."),
          keywords: T("انتقال ممکن نیست مسدود موتور آماده نیست", "transfers paused blocked engines not ready"),
        },
        {
          id: "p-no-drive", title: T("حافظه پیدا نمی‌شود", "The drive doesn't appear"),
          summary: T("بیشتر وقت‌ها درگاه، کابل یا قالب حافظه مشکل دارد.", "Most of the time it's the port, the cable or the drive's format."),
          pages: [],
          steps: [
            T("ده ثانیه صبر کنید؛ صفحه هر ۳ ثانیه دوباره نگاه می‌کند.", "Wait ten seconds; the screen looks again every 3 seconds."),
            T("حافظه را در درگاه دیگری بزنید؛ اگر از هاب USB استفاده می‌کنید، مستقیم وصل کنید.", "Try another port; if you use a USB hub, plug in directly instead."),
            T("کارت‌خوان بدون کارت دیده نمی‌شود؛ کارت را تا ته در کارت‌خوان فشار دهید. هارد اکسترنال بزرگ ممکن است برق بیشتری بخواهد؛ آداپتور برقش را وصل کنید یا درگاه آبی (USB 3) را امتحان کنید.", "A card reader without a card is not shown; push the card all the way in. A large external disk may need more power; connect its power adapter or try a blue (USB 3) port."),
            T("NVMe تاندربولت یا USB4 پیش‌فرض خاموش است؛ همان NVMe را در قاب USB وصل کنید یا از مدیر سیستم بخواهید ([[drive-support]]).", "Thunderbolt or USB4 NVMe is off by default; put the NVMe in a USB enclosure or ask your administrator ([[drive-support]])."),
            T("اگر کیوسک فقط حافظه‌های تأییدشده را می‌پذیرد (USBGuard)، مدیر باید حافظه را تأیید کند.", "If the kiosk accepts only approved media (USBGuard), your administrator has to approve the drive."),
          ],
          example: T("حافظه علی از طریق هاب چهارتایی وصل بود و برق کافی نمی‌گرفت. مستقیم که وصلش کرد، ظاهر شد.", "Ali's drive was on a four-port hub without enough power. Plugged in directly, it appeared."),
          keywords: T("حافظه پیدا نمی شود فلش شناسایی درگاه usb", "drive not found not detected usb port"),
        },
        {
          id: "p-drive-unreadable", title: T("حافظه پیدا می‌شود ولی باز نمی‌شود", "The drive appears but won't open"),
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
          id: "p-format", title: T("فایل من منتقل نشد یا کنار گذاشته شد", "My file was left out"),
          summary: T("یا فرمتش برای نقش شما مجاز نیست، یا از سقف حجم و تعداد نقش بزرگ‌تر است.", "Either its format is not allowed for your role, or it is over your role's size or count limit."),
          pages: [],
          steps: [
            T("در قدم **بررسی**، **فایل‌هایی که منتقل نمی‌شوند** را باز کنید؛ دلیل هر فایل آنجاست.", "On the **Review** step, open **Files that will not be transferred**; each file's reason is there."),
            T("در قدم **فایل‌ها**، فهرست فرمت‌های مجاز نقش‌تان را باز کنید و فرمت را جستجو کنید.", "On the **Files** step, open your role's allowed formats and search for the format."),
            T("اگر به آن فرمت نیاز دارید، از مدیر بخواهید به نقش شما اضافه‌اش کند ([[roles]]).", "If you need that format, ask your administrator to add it to your role ([[roles]])."),
          ],
          example: T("سارا فایل «notes.docx» را هم انتخاب کرده بود. نقش خبرنگار فقط عکس، ویدیو و صدا دارد، پس این فایل «منتقل نمی‌شود» نشان داده شد.", "Sara had picked “notes.docx” too. The reporter role allows only photos, video and audio, so that file was shown as “won't transfer”."),
          trouble: [
            [T("دلیل نوشته «محتوای فعال در سند».", "The reason says “active content in the document”."), T("سند ماکرو، اسکریپت یا شیء جاسازی‌شده دارد و نقش شما آن را مجاز نمی‌داند. نسخه بدون ماکرو را ذخیره کنید (مثلاً docx به‌جای docm، یا Print to PDF) یا از مدیر بپرسید ([[active-content]]).", "The document has macros, scripts or an embedded object and your role does not allow them. Save a copy without macros (docx instead of docm, or Print to PDF) or ask your administrator ([[active-content]]).")],
          ],
          keywords: T("فرمت غیرمجاز منتقل نشد کنار گذاشته شد سقف حجم ماکرو محتوای فعال", "format not allowed left out skipped limit size macro active content"),
        },
        {
          id: "p-disguised", title: T("«فایل جعلی پیدا شد»", "“A disguised file was found”"),
          summary: T("اسم فایل با محتوای واقعی‌اش نمی‌خواند (مثلاً برنامه‌ای با نام عکس یا سند)؛ این نشانه حمله است.", "A file's name does not match its real content (a program named like a photo or document); this is a sign of attack."),
          pages: [],
          steps: [
            T("فایل را باز نکنید و حافظه را روی رایانه دیگری هم نزنید.", "Don't open the file and don't plug the drive into another computer."),
            T("**جدا کردن امن حافظه** را بزنید و حافظه را به واحد فناوری اطلاعات بدهید.", "Tap **Eject the drive** and hand the drive to IT."),
            T("شناسه انتقال را از **جزئیات فنی** یا رسید یادداشت کنید.", "Note the transfer ID from **Technical details** or the receipt."),
          ],
          tips: [T("طبق سیاست پیشنهادی، با یک فایل جعلی کل انتقال متوقف می‌شود و هیچ فایلی آرشیو نمی‌شود ([[policy]]).", "With the recommended policy, one disguised file stops the whole transfer and nothing is archived ([[policy]]).")],
          example: T("«photo_2041.jpg» در حافظه علی در واقع یک برنامه ویندوز بود. کیوسک انتقال را متوقف کرد و واحد امنیت حافظه را بررسی کرد.", "“photo_2041.jpg” on Ali's drive was really a Windows program. The kiosk stopped the transfer and the security team examined the drive."),
          keywords: T("فایل جعلی پسوند تقلبی حمله spoof", "disguised fake extension spoof attack"),
        },
        {
          id: "p-malware", title: T("«بدافزار پیدا شد»", "“Malware found”"),
          summary: T("یکی از آنتی‌ویروس‌ها فایلی را آلوده شناخته است.", "One of the engines found an infected file."),
          pages: [],
          steps: [
            T("حافظه را جدا کنید و به واحد فناوری اطلاعات بدهید.", "Eject the drive and hand it to IT."),
            T("مدیر: فایل در **قرنطینه** رمزنگاری‌شده است؛ رأی موتورها در **بررسی فایل‌ها** دیده می‌شود ([[quarantine]]).", "Admin: the file is encrypted in **Quarantine**; the engines' verdicts are in **File checks** ([[quarantine]])."),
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
            T("اگر باز هم نشد، از مدیر بخواهید رمز تازه بگذارد یا حسابتان را فعال کند ([[users]]).", "If it still fails, ask your administrator to set a new password or activate your account ([[users]])."),
          ],
          example: T("نیما صفحه‌کلید فارسی را روشن گذاشته بود؛ با EN روی صفحه‌کلید روی صفحه، وارد شد.", "Nima had left the keyboard in Persian; with EN on the on-screen keyboard he got in."),
          keywords: T("ورود نمی شود رمز فراموش قفل", "can't sign in forgot password locked"),
        },
        {
          id: "p-engine", who: "admin", title: T("آنتی‌ویروس «خراب» یا «ناقص» است", "An engine is “Unhealthy” or “Degraded”"),
          summary: T("سرویس موتور در دسترس نیست یا دیتابیسش قدیمی است.", "The engine's service is unreachable or its database is old."),
          pages: [],
          steps: [
            T("در **آنتی‌ویروس‌ها** منوی **مدیریت** موتور را باز کنید و **بررسی سلامت** را بزنید؛ خروجی را بخوانید.", "In **Antivirus engines**, open the engine's **Manage** menu and tap **Check health**; read the output."),
            T("اگر دیتابیس قدیمی است، **به‌روزرسانی دیتابیس** را بزنید.", "If the database is old, tap **Update database**."),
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
      ],
    },
  ];

  /* Words used on the screens, explained once (the "words" page of the guide). */
  const WORDS = [
    [T("نقش", "Role"), T("گروهی از قوانین برای کاربران: فرمت‌های مجاز، سقف‌ها و مقصدها. هر کاربر یک نقش دارد.", "A set of rules for users: allowed formats, limits and destinations. Every user has one role.")],
    [T("فرمت", "Format"), T("نوع فایل، از روی پسوند و محتوای واقعی‌اش، مثل mp4 یا jpg.", "The kind of file, by its extension and real content, such as mp4 or jpg.")],
    [T("محتوای فعال", "Active content"), T("کدی که داخل یک سند اجرا می‌شود: ماکرو، JavaScript، شیء جاسازی‌شده، DDE یا الگوی راه دور.", "Code that runs inside a document: macros, JavaScript, embedded objects, DDE or a remote template.")],
    [T("فرمت سفارشی", "Custom format"), T("فرمتی که مدیر برای فایل اختصاصی یک مشتری با پسوند و امضای ابتدای فایل تعریف می‌کند.", "A format the administrator defines for a customer's own file, by extension and leading signature.")],
    [T("فایل‌سیستم (قالب حافظه)", "File system (drive format)"), T("روشی که فایل‌ها روی حافظه چیده شده‌اند، مثل NTFS ویندوز، APFS مک یا exFAT کارت دوربین.", "How files are laid out on a drive, such as Windows NTFS, Mac APFS or a camera card's exFAT.")],
    [T("BitLocker / FileVault", "BitLocker / FileVault"), T("رمزگذاری حافظه در ویندوز و مک. بدون رمز یا کلید بازیابی، محتوای حافظه خواندنی نیست.", "Drive encryption on Windows and Mac. Without the password or recovery key, nothing on the drive can be read.")],
    [T("کلید بازیابی", "Recovery key"), T("عدد ۴۸ رقمی BitLocker که به جای رمز، حافظه را باز می‌کند.", "BitLocker's 48-digit number that opens the drive instead of the password.")],
    [T("فایل فشرده", "Archive"), T("یک فایل (zip، rar، 7z، tar) که چند فایل و پوشه را در خود دارد. کیوسک آن را مثل یک پوشه تازه با نام «…-extracted» نشان می‌دهد.", "One file (zip, rar, 7z, tar) that holds several files and folders. The kiosk shows it as a new folder named “…-extracted”.")],
    [T("بمب فشرده", "Zip bomb"), T("فایل فشرده کوچکی که باز شده‌اش بسیار بزرگ است تا دستگاه را از کار بیندازد؛ کیوسک آن را باز نمی‌کند.", "A small archive that expands to a huge size to break the computer; the kiosk refuses to open it.")],
    [T("فایل جعلی", "Disguised file"), T("فایلی که اسم و پسوندش با محتوای واقعی‌اش نمی‌خواند، مثلاً برنامه‌ای با نام عکس یا سند.", "A file whose name and extension do not match its real content, such as a program named like a photo or document.")],
    [T("قرنطینه", "Quarantine"), T("جای امن و رمزنگاری‌شده برای فایل‌های آلوده یا جعلی، که بعد از مدتی خودش پاک می‌شود.", "A safe, encrypted place for infected or disguised files, emptied automatically after a while.")],
    [T("آنتی‌ویروس (موتور)", "Antivirus engine"), T("برنامه‌ای که فایل را بررسی می‌کند و رأی «سالم» یا «آلوده» می‌دهد.", "A program that checks a file and gives a “clean” or “infected” verdict.")],
    [T("الزامی / مشورتی", "Required / Advisory"), T("اگر موتور الزامی سالم نباشد انتقال‌ها متوقف می‌شوند؛ موتور مشورتی فقط نظر می‌دهد.", "If a required engine is not healthy transfers stop; an advisory engine only gives an opinion.")],
    [T("رأی سالم", "Clean verdict"), T("نتیجه یک موتور که می‌گوید فایل مشکلی ندارد. سیاست می‌گوید هر فایل چند رأی سالم لازم دارد.", "One engine's result saying the file is fine. The policy says how many each file needs.")],
    [T("مقصد", "Destination"), T("جایی که فایل‌های سالم کپی می‌شوند، مثل یک پوشه شبکه.", "Where clean files are copied, such as a network folder.")],
    [T("الگوی پوشه", "Folder pattern"), T("قالب نام پوشه در مقصد، با {date}، {username}، {project} و {transfer_id}.", "The shape of the folder name at the destination, with {date}, {username}, {project} and {transfer_id}.")],
    [T("SHA-256", "SHA-256"), T("اثرانگشت یکتای هر فایل؛ اگر یک بیت تغییر کند، عوض می‌شود. برای اطمینان از کپی بی‌نقص به کار می‌رود.", "A unique fingerprint of a file that changes if one bit changes. Used to prove the copy is exact.")],
    [T("EICAR", "EICAR"), T("یک فایل آزمایشی بی‌خطر که همه آنتی‌ویروس‌ها باید آن را آلوده بشناسند.", "A harmless test file every antivirus should report as infected.")],
    [T("CDR", "CDR"), T("بازسازی محتوا: عکس دوباره ساخته می‌شود تا هر چیز پنهانی در آن از بین برود.", "Content disarm and reconstruction: a photo is rebuilt so anything hidden in it is removed.")],
    [T("زنجیره ممیزی", "Audit chain"), T("هر رویداد به رویداد قبلی گره خورده است، پس تغییر یا پاک کردن یکی دیده می‌شود.", "Each event is linked to the one before it, so changing or removing one shows.")],
    [T("مانیفست امضاشده", "Signed manifest"), T("فایل _SCAN_MANIFEST.json کنار فایل‌های آرشیو، با امضای کیوسک؛ kiosk-mav-verify آن را بررسی می‌کند.", "The _SCAN_MANIFEST.json file next to archived files, signed by the kiosk; kiosk-mav-verify checks it.")],
    [T("نشست", "Session"), T("از ورود تا خروج یک کاربر.", "One user's time from sign-in to sign-out.")],
    [T("حالت لمسی", "Touch mode"), T("دکمه‌های بزرگ‌تر و صفحه‌کلید روی صفحه، روی همان صفحه‌ها.", "Bigger buttons and an on-screen keyboard, on the same screens.")],
    [T("SIEM", "SIEM"), T("سامانه مرکزی امنیت سازمان که رویدادها را جمع و تحلیل می‌کند.", "The company's central security system that collects and analyses events.")],
    [T("LDAP / Active Directory", "LDAP / Active Directory"), T("فهرست کاربران شبکه سازمان؛ کاربران با همان نام و رمز شبکه وارد می‌شوند.", "The company's network user directory; users sign in with their network name and password.")],
    [T("SSO / OIDC", "SSO / OIDC"), T("ورود سازمانی یک‌جا: با حساب سازمان و بدون رمز جدا برای کیوسک.", "Single sign-on: with the company account, no separate kiosk password.")],
  ];

  /* "How do I…" list on the guide's first page (section ids). */
  const QUICK = {
    all: ["flow", "step-files", "archives", "unlock-drive", "results", "p-format", "history"],
    admin: ["roles", "users", "engines", "destinations", "policy", "search"],
  };

  window.KMGuide = { chapters: CHAPTERS, words: WORDS, quick: QUICK };
})();
