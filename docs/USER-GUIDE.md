# راهنمای کاربر / User guide (2.17.0)

این خلاصه برای آموزش کارکنان است. راهنمای کامل، با مثال و راه‌حل هر مشکل، روی خود کیوسک است: دکمه **?** بالای
هر صفحه بخش همان صفحه را باز می‌کند و از ۲.۶ تصویر همان صفحه را هم نشان می‌دهد (برای بزرگ‌نمایی روی تصویر بزنید). This
is a summary for staff training; the full guide, with examples, fixes and (since 2.6) pictures of each screen, is on
the kiosk itself: the **?** button at the top of each screen opens the section for that screen.

---

## فارسی

### کیوسک چیست؟
کیوسک فایل‌های حافظه بیرونی شما (فلش، هارد، SSD، کارت دوربین، دیسک نوری) را پیش از ورود به شبکه سازمان با چند
آنتی‌ویروس بررسی می‌کند و فقط فایل‌های سالم را، دقیقاً همان‌طور که هستند و با همه اطلاعات همراهشان، به مقصد می‌فرستد. حافظه
شما همیشه فقط‌خواندنی باز می‌شود؛ کیوسک چیزی رویش نمی‌نویسد.

### ورود
با نام کاربری و رمز سازمان (یا دکمه ورود با حساب سازمان) وارد شوید. اگر ورود دومرحله‌ای دارید، کد شش‌رقمی برنامه تأیید هویت
گوشی را هم بزنید. برای روشن کردن آن از منوی زیر نامتان **فعال‌سازی ورود دومرحله‌ای** را بزنید و **کد QR** را با برنامه
تأیید هویت گوشی اسکن کنید. اگر چند دقیقه کاری نکنید، کیوسک برای امنیت شما را از حسابتان خارج می‌کند؛ ولی وسط انتقال هرگز.

### پنج قدم انتقال
1. **حافظه**: حافظه را وصل کنید و رویش بزنید. حافظه رمزگذاری‌شده (BitLocker، FileVault، LUKS) رمز یا کلید بازیابی می‌خواهد که ذخیره نمی‌شود.
2. **فایل‌ها**: همه فایل‌های مجاز را انتخاب کنید، یا فقط پوشه‌ها و فایل‌هایی که لازم دارید. فایل‌های فشرده (zip، 7z، rar، tar) مثل پوشه باز می‌شوند.
3. **مقصد**: نام پروژه و جایی که فایل‌ها می‌روند؛ اگر مدیر برایتان حافظه امن سازمانی تعیین کرده، آن هم اینجاست.
4. **بررسی**: کیوسک پوشه‌ها را می‌گردد، فایل‌هایی را که فرمتشان برای نقش شما مجاز نیست همان لحظه و بدون باز کردن کنار می‌گذارد و نوع واقعی بقیه را می‌خواند. همهٔ این‌ها را زنده می‌بینید: مرحله‌ها، پوشه یا فایلی که الان خوانده می‌شود، شمارنده‌ها، سرعت، زمان سپری‌شده و نتیجهٔ هر فایل با دلیلش. زمان باقی‌مانده فقط وقتی گفته می‌شود که تعداد کل معلوم باشد. تا وقتی ساعت جلو می‌رود، کیوسک کار می‌کند. بعد فهرست نهایی می‌آید.
5. **اسکن و انتقال**: آنتی‌ویروس‌ها فایل‌ها را بررسی می‌کنند، فایل‌های سالم کپی می‌شوند و کیوسک مطمئن می‌شود که هر فایل در مقصد دقیقاً همان فایل اصلی است (SHA-256). صفحه نشان می‌دهد روی فایل فعلی چه کاری انجام می‌شود (کپی امن، بررسی محتوا، آنتی‌ویروس‌ها، ذخیره و تطبیق) و نتیجهٔ هر فایل همان لحظه می‌آید.

با دکمه برگشت کنار دکمه اصلی (پایین صفحه) به قدم قبل برمی‌گردید و انتخاب‌هایتان می‌ماند.

### نتیجه‌ها
- **انتقال کامل شد**: همه فایل‌های سالم در مقصد هستند.
- **انتقال با استثنا انجام شد**: فایل‌های سالم رفتند و فایل‌های آلوده یا جعلی در قرنطینه ماندند. حافظه را به واحد فناوری اطلاعات نشان دهید.
- **بدافزار پیدا شد** یا **فایل جعلی پیدا شد**: برای امنیت، هیچ فایلی از این انتقال در مقصد نمانده. حافظه را بردارید و به فناوری اطلاعات بدهید.
  «جعلی» یعنی چیز خطرناکی (برنامه، اسکریپت، فایل فشرده…) پشت اسم بی‌خطر فایل پنهان شده است. پسوند اشتباهِ یک فایل
  بی‌خطر از همان نوع (مثل عکس PNG با اسم .jpg) جعلی نیست: فایل با یادداشت «در واقع … است» منتقل می‌شود. فایل خراب یا
  «فرمت دیگر» فقط کنار گذاشته می‌شود و انتقال بقیه ادامه دارد.
- **انتقال لغو شد**: فایل‌های نیمه‌کاره پاک شدند.
- **انتقال طبق قوانین سازمان متوقف شد** یا **انتقال انجام نشد**: دوباره امتحان کنید یا به مدیر خبر دهید.

**فقط بررسی (۲.۱۷):** اگر فقط می‌خواهید بدانید حافظه‌تان آلوده است یا نه، در قدم فایل‌ها **فقط بررسی، بدون انتقال** را
بزنید. چیزی منتقل نمی‌شود.

در پایان **جدا کردن امن حافظه** را بزنید. **انتقال‌های من** همه انتقال‌های شما را با نتیجه تک‌تک فایل‌ها نشان می‌دهد.

### گیر کرده‌اید؟
دکمه **درخواست پشتیبانی** (حتی پیش از ورود) به مدیر خبر می‌دهد که از کدام کیوسک و در کدام صفحه کمک می‌خواهید. اگر مدیر
جلسه از راه دور باز کند، نوار هشداری روی صفحه می‌بینید و خودتان می‌توانید آن را تمام کنید.
«انتقال فعلاً ممکن نیست» یعنی آنتی‌ویروس‌های کیوسک آماده نیستند؛ تا وقتی آماده شوند هیچ فایلی منتقل نمی‌شود.

### بررسی فایل تحت وب (سرور MAV)
اگر سازمان سرور بررسی فایل دارد: نشانی آن را در مرورگر باز کنید و وارد شوید، فایل را روی کادر رها کنید یا برای
انتخاب بزنید؛ نتیجه در «فایل‌های من» است. **پاک** یعنی هیچ آنتی‌ویروسی تهدیدی پیدا نکرد و به تعداد لازم آنتی‌ویروس فایل را بررسی کردند.
**آلوده**: فایل را باز نکنید، پاکش کنید و به واحد امنیت خبر دهید. **نامشخص** یا **بررسی ناکافی**: فایل پاک اعلام
نشده؛ دوباره بفرستید یا از مدیر بپرسید. فایل بلافاصله پس از بررسی از سرور پاک می‌شود.

---

## English

### What the kiosk does
The kiosk checks the files on your external drive (USB stick, hard disk, SSD, camera card, optical disc) with several
antivirus engines before they enter the company network, and sends only clean files to the destination, bit for bit
with their metadata. Your drive is always opened read-only; the kiosk never writes to it.

### Signing in
Use your company user name and password (or the company sign-in button). With two-step sign-in, also type the
six-digit code from your phone app. To turn it on, choose **Turn on two-step sign-in** in the menu under your name and
scan the **QR code** with an authenticator app. After a few idle minutes the kiosk signs you out; never during a transfer.

### The five steps
1. **Drive**: plug in the drive and tap it. An encrypted drive (BitLocker, FileVault, LUKS) asks for its password or recovery key, which is not stored.
2. **Files**: all allowed files, or only chosen folders and files. Archives (zip, 7z, rar, tar) open like folders.
3. **Destination**: a project name and where the files go; your secure company storage is here too if the administrator gave you one.
4. **Review**: the kiosk walks the folders, leaves out files whose format your role may not transfer at once (without opening them) and reads what the others really are. You watch it live: the stages, the folder or file being read, counters, speed, elapsed time and each file's result with its reason. A time estimate appears only once the total is known. As long as the clock moves, the kiosk is working. Then the final list appears.
5. **Scan & transfer**: the engines check the files; clean files are copied and verified with SHA-256. The screen shows what is being done to the current file (safe copy, content check, antivirus, save and verify) and each file's result as it happens.

The back button next to the main button returns to the previous step and keeps your choices.

### Results
- **Transfer complete**: every clean file is at the destination.
- **Transferred with exceptions**: clean files went through, infected or disguised ones stayed in quarantine. Show the drive to IT.
- **Malware found** or **A disguised file was found**: for safety no file from this transfer was kept. Remove the drive and hand it to IT.
  “Disguised” means something dangerous (a program, script, archive…) hides behind a harmless name. A wrong extension
  on a harmless file of the same kind (a PNG photo named .jpg) is not disguised: the file goes through with the note
  “Really a …”. A damaged file or “another format” is only left out; the other files go on.
- **Transfer cancelled**: partly copied files were removed.
- **Stopped by policy** or **The transfer failed**: try again or tell your administrator.

**Check only (2.17)**: to know only whether your drive is infected, choose **Check only, no transfer** in the Files step.
Nothing is transferred.

Then tap **Eject the drive**. **My transfers** lists every transfer you made with the result for each file.

### Stuck?
**Request support** (also before signing in) tells the administrator which kiosk and screen you are on. During a
remote session a banner stays on the screen and you can end it yourself. "Transfers are paused" means the kiosk's
engines are not ready; nothing is transferred until they are.

### Web file check (MAV server)
If your organisation runs a file check server: open its address, sign in, drop the file on the box or tap to choose
it; the result appears under "My files". **Clean**: no engine found a threat and enough engines checked it.
**Infected**: do not open the file, delete it and tell your security team. **Undecided** or **Not enough checks**: the
file was not called clean; send it again or ask your administrator. The file is deleted from the server right after the check.
