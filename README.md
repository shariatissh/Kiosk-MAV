# Kiosk-MAV — Enterprise Multi-AV Media Sanitization & Secure Transfer Kiosk

> **Kiosk-MAV 2.17.0** · one package, three install roles: kiosk, central management console, web file check (MAV).
> Fresh install: `sudo ./install.sh` ([docs/INSTALL.md](docs/INSTALL.md)) · Upgrade: `sudo ./upgrade.sh` ([docs/UPGRADE.md](docs/UPGRADE.md))
> · Status and known limitations: [docs/STATUS.md](docs/STATUS.md) · All documents: [docs/README.md](docs/README.md) · [CHANGELOG](CHANGELOG.md)
> · English summary: [below](#english-summary)

**کیوسک سازمانی برای انتقال امن فایل‌ها با بررسی اجباری چند آنتی‌ویروس، همراه با کنسول مدیریت مرکزی و بررسی فایل تحت وب**

---

## ویژگی‌های اصلی (Key Features)

1. **افزودن و مدیریت آنتی‌ویروس‌ها از پنل مدیریت، بدون برنامه‌نویسی (Multi-AV):**
   * افزودن، ویرایش، خاموش کردن و حذف آنتی‌ویروس‌ها مستقیم از پنل وب، بدون برنامه‌نویسی و بدون راه‌اندازی مجدد.
   * پشتیبانی آماده از: **Kaspersky Endpoint Security for Linux (KESL)**، **ClamAV**، **YARA**، **Microsoft Defender (MDATP)**، **ESET**، **Sophos**، **Bitdefender**، سرورهای آنتی‌ویروس شبکه‌ای **ICAP (RFC 3507)**، سرویس‌های **REST API** و هر آنتی‌ویروس خط فرمانی دیگر با سازنده امن **Custom CLI** (`shell=False`).
   * **آزمایش EICAR با یک کلیک** برای هر آنتی‌ویروس، تعیین **کمترین تعداد آنتی‌ویروس آماده**، و قاعده «در شک، رد کن» (**Fail-Closed**): تا بررسی کامل نشده، هیچ فایلی سالم اعلام نمی‌شود.
2. **فایل‌های بزرگ رسانه و تدوین دقیقاً همان‌طور که هستند منتقل می‌شوند:**
   * پشتیبانی کامل از RAW، ProRes، MXF، MOV، MP4، BRAW، R3D و فایل‌های جانبی تدوین (`XMP, SRT, XML, EDL, LUT`).
   * مقایسه اثر انگشت (**SHA-256**) هر فایل در مبدأ و مقصد، بدون تبدیل دوباره (Re-encode) و بدون دست زدن به اطلاعات همراه فایل (EXIF / Timecode).
   * انتقال فایل‌به‌فایل از راه فضای موقت **NVMe** (هاردهای چندترابایتی بدون پر شدن دیسک کیوسک) و بررسی هوشمند فایل‌های بالای ۲ گیگابایت با **KESL + ffprobe + YARA**.
3. **قوانین امنیتی چندلایه و برگرداندن کامل انتقال در صورت خطر (Atomic Rollback):**
   * کنار گذاشتن خودکار فایل‌های سیستمی بی‌ارزش (`.DS_Store`, `Thumbs.db`).
   * مسدود کردن فایل‌هایی که فرمتشان برای **نقش کاربر** مجاز نیست (فرمت‌های مجاز فقط در «نقش‌ها و فرمت‌ها» و برای هر نقش جداگانه تعیین می‌شوند؛ فهرست سراسری از نسخه ۲.۱ حذف شده است).
   * (۲.۷) **بیش از ۲۰۰ فرمت برای همه نوع سازمان، نه فقط رسانه**، دسته‌بندی‌شده بر اساس کاربرد: اسناد و آفیس، ایمیل و تقویم، داده، طراحی، **مهندسی و نقشه‌کشی** (اتوکد، STEP، IFC، STL و برد مدار)، **نقشه و جی‌آی‌اس** (Shapefile، KML، GPX)، **داده‌های علمی** (HDF5، NetCDF)، **تصویر پزشکی DICOM**، **گواهی دیجیتال**، **فناوری اطلاعات** (pcap، evtx، SQL) و پایگاه داده؛ هر کدام با بررسی محتوای خودش. **سطح خطر** برای هر فرمت، **الگوهای آماده نقش** (رسانه، اداری، مهندسی، جی‌آی‌اس، فناوری اطلاعات، پژوهش، پزشکی) و جستجو با نام برنامه.
   * (۲.۷، بازطراحی ۲.۱۵) **نرم‌افزار فقط با تأیید مدیر**: برنامه، فایل نصب، اسکریپت، ایمیج دیسک و فرم‌ور فقط برای نقشی که مدیر اجازه داده و فقط وقتی همه آنتی‌ویروس‌ها سالم بدانند. فایل رمزشده در کیوسک منتظر می‌ماند، بقیه انتقال ادامه پیدا می‌کند و مدیر با دیدن آورنده، مقصد، دلیل، نوع واقعی، نام ناشر در امضای دیجیتال و نتیجه آنتی‌ویروس‌ها تأیید می‌کند (یک یا دو مدیر، برای هر نقش)؛ بعد فایل خودش به مقصد کاربر می‌رود و کاربر لازم نیست دوباره بیاید.
   * پیدا کردن بدافزار یا برنامه اجرایی‌ای که نامش را `.mp4`/`.jpg` گذاشته‌اند (از روی بایت‌های اول فایل و `ffprobe`) ← **توقف کل انتقال، پاک کردن همه فایل‌های نیمه‌کاره `.inflight`، نگه‌داری فایل در قرنطینه رمزنگاری‌شده و فرستادن هشدار به SIEM**.
4. **انواع مقصد برای فایل‌ها:**
   * چند مقصد هم‌زمان: **Windows Server / NAS (SMBv3 با رمزنگاری)**، **Linux NAS (SFTP/SSH)**، **NFSv4** و پوشه‌ای روی خود دستگاه.
   * (۲.۲) **حافظه امن سازمانی** برای هر کاربر: یک فلش یا هارد سازمانی ثبت‌شده (شناسایی با شماره سریال و فایل شناسایی امضاشده با کلید کیوسک؛ فقط در طول انتقال برای نوشتن باز می‌شود) یا پوشه شخصی روی سرور سازمان.
   * برای هر انتقال یک **رسید امضاشده** (فایل `_SCAN_MANIFEST.json` و امضای آن) با اثر انگشت SHA-256 همه فایل‌ها، شماره سریال حافظه USB و نسخه بانک ویروس هر آنتی‌ویروس. رسید همیشه در کیوسک می‌ماند و مدیر آن را از «انتقال‌ها» دریافت می‌کند؛ (۲.۱۱) کنار فایل‌های مقصد فقط وقتی ذخیره می‌شود که مدیر برای آن مقصد روشن کرده باشد، تا عکاس و کارمند اداری فایل اضافه‌ای در پوشه‌اش نبیند.
5. **سه روش ورود:**
   * **OAuth2 / OIDC SSO** (Keycloak, Authentik, Azure AD/Entra ID) + **LDAP / LDAPS (Active Directory)** + **Local Users (Break-Glass Admin)**.
6. **پشتیبانی (۲.۲):** دکمه «درخواست پشتیبانی» روی کیوسک (حتی پیش از ورود) به مدیر با نام و نشانی کیوسک، کاربر، زمان و صفحه خبر می‌دهد؛ جلسه از راه دور در خود مرورگر (noVNC، بدون نصب برنامه) یا با برنامه VNC (TLS و رمز یک‌بارمصرف)، با زمان محدود، فقط برای رایانه همان مدیر، از اول «فقط مشاهده» و با نوار هشدار روی کیوسک (از اول خاموش است: `kiosk-mav-ctl remote-support on`).
7. **ظاهر سازمان (۲.۲):** نام نمایشی، زیرعنوان، لوگو (و نسخه ظاهر تیره)، رنگ سازمان و پس‌زمینه صفحه ورود فقط در صفحه‌هایی که کاربران می‌بینند (ورود، صفحه‌های انتقال و عنوان مرورگر) به جای نام محصول؛ پنل مدیریت و گزارش‌ها نام واقعی را نگه می‌دارند. SVG فقط با بخش‌های بی‌خطر از نو ساخته و عکس‌ها دوباره ذخیره می‌شوند، رنگ قرمز قبول نمی‌شود و خوانایی متن روی رنگ بررسی می‌شود.
8. **صفحه سیستم و شبکه برای مدیر محلی (۲.۳):** وقتی شبکه وصل نمی‌شود یا پنل از راه دور در دسترس نیست، مدیر محلی روی صفحه خود کیوسک وارد می‌شود (حتی اگر ورود محلی خاموش و فقط LDAP/SSO فعال باشد: «ورود اضطراری»). سلامت پردازنده، حافظه، دیسک، سرویس‌ها و ساعت/NTP؛ وضعیت و تغییر شبکه (DHCP یا IP ثابت، دروازه، DNS) با **بازگشت خودکار** اگر «نگه‌داشتن» زده نشود (تایمر systemd، حتی پس از قطع برق)؛ پینگ و traceroute؛ **بررسی دسترسی** منابع به‌روزرسانی آنتی‌ویروس، کنسول مرکزی، SIEM، LDAP/SSO و مقصدها با دلیل ساده هر خطا؛ خروجی گزارش عیب‌یابی (بدون هیچ رمزی) روی حافظه امن خود مدیر؛ راه‌اندازی مجدد و خاموش کردن؛ و **ترمینال مدیر** (از اول خاموش، فقط با `kiosk-mav-ctl admin-shell on`، فقط روی صفحه کیوسک، با تأیید دوباره رمز و صفحه ورود خود لینوکس). همه کارها در سوابق رویدادها ثبت می‌شوند، طوری که دست‌کاری‌شان معلوم می‌شود.
9. **ایمن‌سازی دستگاه و درگاه‌های USB:**
   * جلوگیری از **BadUSB** (حافظه‌ای که خودش را صفحه‌کلید یا کارت شبکه جا می‌زند) با **USBGuard** (فقط دستگاه‌های ذخیره‌سازی، کلاس `Mass Storage 08:*:*`، قبول می‌شوند).
   * خاموش کردن باز شدن خودکار حافظه‌ها (`udev`) و باز کردن اجباری فقط‌خواندنی (`ro,noexec,nosuid,nodev`) با یک برنامه کمکی جدا (`kiosk-mav-mount`).
   * (۲.۲) همه نوع حافظه بیرونی (فلش، هارد، SSD، NVMe در قاب USB، کارت‌خوان و کارت‌های دوربین، دیسک نوری) با قالب‌های ویندوز (NTFS، exFAT، FAT32)، مک (APFS، HFS+) و لینوکس، و حافظه‌های رمزگذاری‌شده BitLocker، FileVault و LUKS؛ همه فقط‌خواندنی. NVMe تاندربولت از اول خاموش است (`kiosk-mav-ctl external-nvme on`).
10. **راه‌اندازی اولیه در مرورگر (۲.۴):** نصب‌کننده فقط نقش نصب را می‌پرسد؛ بقیه کار در «راه‌اندازی اولیه» مرورگر با کد یک‌بارمصرف انجام می‌شود: مدیر اصلی با رمز قوی، **ورود دومرحله‌ای با اسکن کد QR** (برای همه کاربران)، شبکه مدیریت، آنتی‌ویروس‌ها، تنظیمات بررسی، نقش‌ها، مقصدها و ورود سازمانی. پس از «پایان»، راه‌اندازی برای همیشه بسته می‌شود.
11. **سه نقش نصب در یک بسته (۲.۵):** **کیوسک** (پیش‌فرض)، **کنسول مدیریت مرکزی** و **سرور بررسی فایل تحت وب (MAV)**. نقش فقط هنگام نصب تعیین می‌شود و منو، گام‌های راه‌اندازی، بررسی سلامت، راهنما و جست‌وجو به آن بستگی دارند.
12. **کنسول مدیریت مرکزی (۲.۵):** اتصال دستگاه با **کد اتصال یک‌بارمصرف** که اثر انگشت گواهی کنسول را دارد، ارتباط فقط با **mTLS روی درگاه 8443** و فقط از دستگاه به کنسول، **تنظیمات گروه امضاشده** (فقط تنظیم‌های مجاز، شماره نسخه رو به بالا، یا همه اعمال می‌شود یا هیچ)، **قفل اختیاری** هر گروه (خاموش / عادی / سخت‌گیرانه) با کاربران استثنا، **کد اضطراری** درخواست‌وپاسخ که بدون شبکه هم کار می‌کند، هشدارها (به SIEM هم می‌رود) و پخش به‌روزرسانی آنتی‌ویروس. دستگاهی که جدا شود همان لحظه دوباره مستقل است.
13. **بررسی فایل تحت وب (۲.۵):** کاربر از رایانه خودش فایل را در مرورگر می‌فرستد (تا ۳ گیگابایت)، همه آنتی‌ویروس‌ها هم‌زمان با همان قاعده «در شک، رد کن» کیوسک بررسی می‌کنند و نتیجه هر آنتی‌ویروس نشان داده می‌شود؛ فایل بلافاصله پس از بررسی پاک می‌شود.
14. **بسته آنتی‌ویروس و جابه‌جایی امن بانک ویروس (۲.۶):** قرارداد «بسته آنتی‌ویروس» (Engine Pack) با امضای Ed25519 و پروتکل `kmav-shim/1` روی socket محلی برای جدا کردن آنتی‌ویروس‌ها از برنامه (آماده اجرای جداشده در ۲.۶.۱)، صفحه آنتی‌ویروس‌ها با محل اجرا، نسخه و اثر انگشت هر آنتی‌ویروس، تعداد آنتی‌ویروس‌های هم‌زمان بر اساس رم (کیوسک ۴ یا ۸ گیگابایت)، و دو نسخه A/B از بانک ویروس ClamAV: بانک ویروس جدید پیش از جایگزینی با EICAR و یک فایل سالم امتحان می‌شود و اگر درست کار نکند خودکار به بانک ویروس قبلی برمی‌گردد. جزئیات: [docs/ENGINE-PACKS.md](docs/ENGINE-PACKS.md).
15. **راهنمای داخل برنامه و منوهای ساده (۲.۳.۱ تا ۲.۵.۱):** راهنمای کامل فارسی و انگلیسی با دکمه **?** در هر صفحه و «برو به این صفحه»؛ بخش مدیران فقط بعد از ورود مدیر از سرور فرستاده می‌شود تا کاربر راه دور زدن قوانین را از راهنما یاد نگیرد. منوی مدیریت بر اساس کار گروه‌بندی شده (روزانه، حفاظت فایل، انتقال، گزارش‌ها، مدیریت)، کلید «انتقال / مدیریت» در وسط نوار بالا ثابت است و هر مشکل در نمای کلی دکمه **رفع مشکل** دارد.
16. **امنیت دستگاه‌ها در کنسول مرکزی (۲.۵.۳):** هر دستگاه در هر ارتباط **ایمن‌سازی** خود را گزارش می‌کند (تنظیمات امنیتی هسته، قانون udev، مالکیت root ابزارها و کد، فایل‌های خصوصی، سرویس‌ها، USBGuard، وصله USB هسته، راه‌اندازی مجددِ لازم و توصیه‌های Secure Boot/AppArmor/SSH) با راه رفع فارسی و انگلیسی هر مورد (`sudo kiosk-mav-ctl harden`). کنسول فهرست سیستم‌عامل، هسته و بسته‌های هر دستگاه را **به‌صورت دوره‌ای** با بانک آسیب‌پذیری **OSV** (Ubuntu، Debian، PyPI) مقایسه می‌کند که **بدون اینترنت** بارگذاری می‌شود، هشدار می‌دهد و می‌گوید کدام مورد با به‌روزرسانی سیستم‌عامل رفع می‌شود و کدام **نسخه جدید Kiosk-MAV** لازم دارد.
17. **نگه‌داری آسان‌تر (۲.۱۷):** نصب و ارتقای کاملاً آفلاین با بسته امضاشده، ارتقای همه دستگاه‌ها از کنسول (اول دستگاه آزمایشی، با توقف در اولین خطا و برگشت خودکار)، پشتیبان‌گیری خودکار و بازیابی از پنل، تنظیم نام، ساعت، گواهی HTTPS، Wi-Fi و IPv6 از پنل، خبر دادن هشدارها با ایمیل، پیامک و وب‌هوک، و دادن نقش‌ها و مقصدهای یکسان به همه کیوسک‌های یک گروه.
18. **کار روزانه کامل‌تر (۲.۱۷):** «فقط بررسی» حافظه بدون انتقال، رسید چاپی و گزارش ماهانه، آزاد کردن فایل قرنطینه با تأیید دو مدیر، بازسازی امن فایل‌های Office و PDF، نرم‌افزارِ ناشران مورد اعتماد با بررسی واقعی امضا، و خواندن گوشی اندرویدی و دوربین با کابل (از اول خاموش).

---

## نصب سریع روی Ubuntu 24.04 / 26.04 LTS

پیش از نصب برای مشتری [docs/STATUS.md](docs/STATUS.md) را بخوانید؛ آنجا نوشته چه چیزی روی دستگاه واقعی آزموده شده و چه چیزی نه. برای دستگاه بدون اینترنت، بسته `kiosk-mav-<نسخه>-offline-ubuntu<نسخه>.tar.gz` را بگیرید؛ دستورها همان است.

```bash
tar -xzf kiosk-mav-2.17.0.tar.gz && cd kiosk-mav-2.17.0
sudo ./install.sh                                  # فقط یک سؤال: ۱ کیوسک / ۲ کنسول مرکزی / ۳ سرور MAV
sudo ./install.sh --role kiosk --kiosk-screen --touch   # بدون سؤال + صفحه تمام‌صفحه روی مانیتور لمسی
sudo ./install.sh --role central                   # کنسول مدیریت مرکزی
```

در پایان نشانی (`https://IP/`) و یک **کد راه‌اندازی یک‌بارمصرف** ۱۶ حرفی (۷۲ ساعت، ۱۰ تلاش) چاپ می‌شود. نشانی را در مرورگر رایانه‌ای در همان شبکه یا روی صفحه خود کیوسک باز کنید و گام‌ها را دنبال کنید. کد گم شد؟ `sudo kiosk-mav-ctl setup-code`.

گزینه‌های دیگر: `--no-usbguard` (نصب از راه دور با کارت شبکه USB)، `--rotate left|right|inverted`، `--classic` (روش قدیمی: همه سؤال‌ها در خط فرمان، فقط کیوسک). کسپرسکی (KESL): فایل‌های `.deb` و مجوز را در `packages/` بگذارید و `sudo kiosk-mav-ctl reconfigure` را اجرا کنید.

جزئیات کامل، گام‌های راه‌اندازی هر نقش و جدول دیوار آتش: [docs/INSTALL.md](docs/INSTALL.md). ارتقا: `sudo ./upgrade.sh` ([docs/UPGRADE.md](docs/UPGRADE.md)).

> **ClamAV در ایران:** سرورهای ClamAV (`database.clamav.net`) به ایران پاسخ 403 می‌دهند. از سرور به‌روزرسانی داخلی سازمان (آینه، با `cvdupdate`) استفاده کنید یا فایل‌های رسمی `main.cvd`، `daily.cvd` و `bytecode.cvd` را در «آنتی‌ویروس‌ها › منبع به‌روزرسانی… › بسته آفلاین» بارگذاری کنید: [docs/AV-UPDATES.md](docs/AV-UPDATES.md).

---

## دستورات مدیریتی پرکاربرد

```bash
sudo kiosk-mav-ctl status            # سرویس‌ها، نسخه، نقش و سلامت
sudo kiosk-mav-ctl selftest          # آزمون پذیرش (EICAR، فایل جعلی، ذخیره‌سازی، USB)
sudo kiosk-mav-ctl create-admin NAME # مدیر محلی اضطراری (وقتی شبکه قطع است)
sudo kiosk-mav-ctl backup-config kiosk.kmavbak   # کپی رمزگذاری‌شده از کاربران، تنظیمات و کلیدها
sudo kiosk-mav-ctl restore-config kiosk.kmavbak  # برگرداندن آن، روی همین یا دستگاه تازه
sudo kiosk-mav-ctl network status|undo|keep
sudo kiosk-mav-ctl diagnostics       # گزارش عیب‌یابی بدون رمز و کلید
sudo kiosk-mav-ctl role              # kiosk | central | mav
sudo kiosk-mav-ctl central-connect 'kmav://…'   # اتصال به کنسول مرکزی
sudo kiosk-mav-ctl central-leave     # جدا شدن از کنسول در هر حالت قفل (در سوابق ثبت می‌شود)
sudo kiosk-mav-ctl logs
```

فهرست کامل دستورها و منوهای هر نقش: [docs/ADMIN-GUIDE.md](docs/ADMIN-GUIDE.md).

---

## مستندات

| موضوع | فایل |
| :--- | :--- |
| فهرست همه مستندات | [docs/README.md](docs/README.md) |
| وضعیت، محدودیت‌ها و آنچه هنوز آزموده نشده | [docs/STATUS.md](docs/STATUS.md) |
| نصب و راه‌اندازی اولیه | [docs/INSTALL.md](docs/INSTALL.md) |
| ارتقا و بازگشت | [docs/UPGRADE.md](docs/UPGRADE.md) |
| راهنمای مدیر (منوها، کنسول سیستم و شبکه، دستورها) | [docs/ADMIN-GUIDE.md](docs/ADMIN-GUIDE.md) |
| راهنمای کاربر (فارسی و انگلیسی) | [docs/USER-GUIDE.md](docs/USER-GUIDE.md) |
| کنسول مدیریت مرکزی و قفل | [docs/CENTRAL.md](docs/CENTRAL.md) |
| به‌روزرسانی آنتی‌ویروس بدون اینترنت | [docs/AV-UPDATES.md](docs/AV-UPDATES.md) |
| بسته آنتی‌ویروس، محل اجرا و رم لازم (۲.۶) | [docs/ENGINE-PACKS.md](docs/ENGINE-PACKS.md) |
| نکات امنیتی | [docs/SECURITY.md](docs/SECURITY.md) |
| معماری | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| مرجع config.yaml | [docs/CONFIG.md](docs/CONFIG.md) |
| توسعه، تست و انتشار | [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) |
| تغییرات نسخه‌ها | [CHANGELOG.md](CHANGELOG.md) |

---

## English summary

Kiosk-MAV is an on-premise appliance (Ubuntu 24.04/26.04) with three install roles from one package:

- **Kiosk**: a person brings an external drive; files are opened read-only, classified by content, checked by several
  antivirus engines (ClamAV, YARA, Kaspersky KESL, Defender/ESET/Sophos/Bitdefender presets, ICAP, REST, custom
  CLI) with fail-closed rules, and only clean files are delivered bit for bit to SMBv3, SFTP, NFS or local
  destinations with end-to-end SHA-256 and a signed receipt (`_SCAN_MANIFEST.json`, kept on the kiosk; written next
  to the files only where the administrator turns it on, 2.11). Malware or a disguised file (2.12: really dangerous content only; harmless wrong names pass
  with a note) rolls the
  whole session back and quarantines the evidence.
- **Central management console** (2.5): vCenter-style management of kiosks and MAV servers: one-time connect codes,
  mutual TLS on port 8443 (devices pull, the console never connects to them), signed group profiles, optional
  lockdown per group (off / normal / strict) with offline emergency codes, alerts to the SIEM and antivirus package
  distribution. Since 2.5.3 also **device security**: each device's hardening baseline with a fix for every problem,
  and periodic vulnerability assessment of its OS, kernel and packages against an offline OSV database, including
  whether a new Kiosk-MAV release is needed.
- **Web MAV server** (2.5): users upload a file in the browser and see every engine's verdict; the file is deleted
  after the check.
- **Engine Packs** (2.6): a signed engine contract and a local `kmav-shim/1` socket protocol that separate engines
  from the application (isolated Incus containers since 2.10), engine source/version/digest on the Engines page, a
  RAM-based limit on parallel engines, and an A/B ClamAV database that is tested (EICAR + clean file) after every
  update and rolled back automatically if it does not work.
- **Formats for every organisation** (2.7): over 200 content-checked formats grouped by use (documents and Office,
  e-mail, data, design, engineering/CAD, GIS, scientific data, DICOM, certificates, IT logs and captures,
  databases, media), a risk level per format, role templates per kind of work, and software (installers, scripts,
  disk images, firmware) only for an allowed role, only when every engine says clean and only when two different
  administrators approved the exact SHA-256.

Installation asks one question (the role); the rest is a step-by-step browser setup with a one-time code and
mandatory two-step sign-in (QR) for the first administrator. Administrators also get a system & network console
(network changes with automatic rollback, reachability checks, diagnostics, an optional Linux login terminal at the
kiosk's own screen). The UI and the in-app guide are fully Persian and English, work offline, and support touch
screens.

- **Easier to run** (2.17): offline and signed releases, upgrades of every device from the console (trial devices first,
  stop at the first failure, automatic way back), scheduled backups with restore, host name, clock, HTTPS certificate,
  Wi-Fi and IPv6 from the panel, alert messages by e-mail, SMS and webhook, shared roles and destinations for a group,
  "check only", a printable receipt and monthly report, release from quarantine by two administrators, rebuilt
  Office/PDF files, trusted software publishers, and phones and cameras by cable (off by default).

**Status**: covered by about 1000 automated tests, including the pages in a real browser; what has and has not run on
real hardware is listed in the status file. See
[docs/STATUS.md](docs/STATUS.md). Start with [docs/INSTALL.md](docs/INSTALL.md); all documents are listed in
[docs/README.md](docs/README.md).

---

## قوانین فایروال پیشنهادی (VLAN ایزوله کیوسک)

کیوسک را در VLAN جداگانه بدون اینترنت مستقیم بگذارید و فقط این‌ها را باز کنید (جدول کامل در [docs/INSTALL.md](docs/INSTALL.md#6-firewall)):

| مقصد | پورت / پروتکل | کاربرد |
| :--- | :--- | :--- |
| رایانه مدیران و کاربران ← کیوسک / کنسول / MAV | `TCP 443` | رابط وب (80 به 443 هدایت می‌شود) |
| Windows Server / NAS (SMB) | `TCP 445` | مقصد SMBv3 رمزگذاری‌شده |
| Linux NAS (SFTP) | `TCP 22` | مقصد SFTP |
| NFS | `TCP 2049` | مقصد NFSv4 |
| Kaspersky Security Center (KSC) | `TCP 13000 / 14000` | به‌روزرسانی KESL |
| سرور داخلی (آینه) ClamAV (`cvdupdate`) | `TCP 80 / 443` | به‌روزرسانی ClamAV (CDN رسمی به ایران 403 می‌دهد) |
| Active Directory / LDAPS | `TCP 636` | ورود کاربران دامنه |
| OIDC / SSO | `TCP 443` | ورود یکپارچه |
| SIEM / Syslog | `TCP 6514` (TLS، پیش‌فرض) یا `514` TCP/UDP | رویدادها و هشدارها |
| کیوسک / MAV ← کنسول مرکزی (۲.۵) | `TCP 8443` (mTLS؛ از ۲.۸.۳ قابل تغییر با `--agent-port` یا `kiosk-mav-ctl central-port`) | از کنسول به دستگاه هیچ درگاهی لازم نیست |
| رایانه مدیر ← کیوسک (اختیاری) | `TCP 5900` | فقط پشتیبانی از راه دور در حالت «برنامه VNC»؛ حالت مرورگر از همان 443 می‌گذرد |

---

## اجرای محیط توسعه و تست خودکار

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/pytest -q
```

اجرای برنامه در حالت توسعه، قواعد هر تغییر (به‌روزرسانی کامل راهنمای فارسی و انگلیسی) و ساخت نسخه: [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).
