# Kiosk-MAV — Enterprise Multi-AV Media Sanitization & Secure Transfer Kiosk

> **Kiosk-MAV 2.0.0** – first production release. Fresh install: `sudo ./install.sh`.
> Upgrade from v1: `sudo ./upgrade.sh` (backup + automatic rollback, see [docs/UPGRADE.md](docs/UPGRADE.md)).
> Security notes incl. USB2Shell (CVE-2026-98232): [docs/SECURITY.md](docs/SECURITY.md) · [CHANGELOG](CHANGELOG.md)


**کیوسک سازمانی اسکن اجباری چندموتوره آنتی‌ویروس و انتقال امن فایل‌های حجیم عکس، فیلم و خروجی تدوین**

---

## ویژگی‌های کلیدی انترپرایز (Key Enterprise Features)

1. **مدیریت پویا و بدون کدنویسی آنتی‌ویروس‌ها در پنل ادمین (Dynamic No-Code Multi-AV):**
   * افزودن، ویرایش، غیرفعال‌سازی و حذف آنتی‌ویروس‌ها مستقیماً از پنل وب بدون نیاز به کدنویسی یا ری‌استارت.
   * پشتیبانی بومی از: **Kaspersky Endpoint Security for Linux (KESL)**، **ClamAV Daemon**، **YARA Rules**، **Microsoft Defender (MDATP)**، **ESET**، **Sophos**، **Bitdefender**، سرورهای شبکه‌ای **ICAP (RFC 3507)**، سرویس‌های **REST API** و سازنده **Custom CLI** امن (`shell=False`).
   * **تست زنده EICAR با یک کلیک** برای هر موتور در پنل ادمین + محافظ **حداقل موتور فعال (`Min Required Engines`)** + دروازه **Fail-Closed**.
2. **حفظ ۱۰۰٪ بیت‌به‌بیت و متادیتا برای فایل‌های حجیم رسانه و تدوین:**
   * پشتیبانی کامل از RAW، ProRes، MXF، MOV، MP4، BRAW، R3D و فایل‌های جانبی تدوین (`XMP, SRT, XML, EDL, LUT`).
   * تایید یکپارچگی **End-to-End SHA-256** بدون هیچ‌گونه Re-encode یا دستکاری متادیتا (EXIF / Timecode).
   * پایپ‌لاین جریانی فایل‌به‌فایل روی **NVMe Scratch** (انتقال هاردهای چندترابایتی بدون پر شدن دیسک) + اسکن هوشمند فایل‌های بالای ۲ گیگابایت با **KESL + ffprobe + YARA**.
3. **سیاست امنیتی سه‌سطحی + Rollback اتمیک (NIST / Enterprise Best Practice):**
   * رد کردن خودکار فایل‌های سیستمی بی‌ضرر (`.DS_Store`, `Thumbs.db`).
   * مسدودسازی فایل‌هایی که فرمتشان برای **نقش کاربر** مجاز نیست (فرمت‌های مجاز فقط در «نقش‌ها و فرمت‌ها» و برای هر نقش جداگانه تعیین می‌شوند؛ لیست سراسری از نسخه ۲.۱ حذف شده است).
   * شناسایی بدافزار یا فایل اجرایی تغییرنام‌یافته به `.mp4`/`.jpg` (Magic-Byte + `ffprobe`) ← **توقف کل جلسه، پاک‌سازی کامل فایل‌های `.inflight` (Atomic Rollback)، ذخیره مدرک در Quarantine Vault و ارسال هشدار به SIEM**.
4. **مقاصد خروجی بدون محدودیت (Pluggable Staging Drivers):**
   * پشتیبانی هم‌زمان و چندپروفایله از **Windows Server / NAS (SMBv3 با رمزنگاری)**، **Linux NAS (SFTP/SSH)**، **NFSv4** و **Local Staging**.
   * (۲.۲) **حافظه امن سازمانی** برای هر کاربر: یک فلش یا هارد سازمانی ثبت‌شده (سریال + نشانه امضاشده با کلید کیوسک؛ فقط در طول انتقال برای نوشتن باز می‌شود) یا پوشه شخصی روی سرور سازمان.
   * تولید خودکار فایل شناسنامه **`_SCAN_MANIFEST.json`** در پوشه خروجی (شامل SHA-256 همه فایل‌ها، سریال سخت‌افزاری USB و نسخه دیتابیس هر آنتی‌ویروس).
5. **احراز هویت سه‌گانه یکپارچه:**
   * **OAuth2 / OIDC SSO** (Keycloak, Authentik, Azure AD/Entra ID) + **LDAP / LDAPS (Active Directory)** + **Local Users (Break-Glass Admin)**.
6. **پشتیبانی (۲.۲):** دکمه «درخواست پشتیبانی» روی کیوسک (حتی پیش از ورود) به مدیر با نام و نشانی کیوسک، کاربر، زمان و صفحه خبر می‌دهد؛ جلسه از راه دور در خود مرورگر (noVNC، بدون نصب برنامه) یا با برنامه VNC (TLS و رمز یک‌بارمصرف)، زمان محدود، فقط برای رایانه همان مدیر، پیش‌فرض فقط‌مشاهده و با نوار هشدار روی کیوسک (پیش‌فرض خاموش: `kiosk-mav-ctl remote-support on`).
7. **ظاهر سازمان (۲.۲):** نام نمایشی، زیرعنوان، لوگو (و نسخه ظاهر تیره)، رنگ سازمان و پس‌زمینه صفحه ورود فقط در لایه عمومی (ورود، صفحه‌های انتقال و عنوان مرورگر) به جای نام محصول؛ پنل مدیریت و گزارش‌ها نام واقعی را نگه می‌دارند. SVG از فهرست مجاز بازسازی و عکس‌ها دوباره ذخیره می‌شوند، رنگ قرمز پذیرفته نمی‌شود و کنتراست بررسی می‌شود.
8. **کنسول سیستم و شبکه برای ادمین محلی (۲.۳):** وقتی شبکه بالا نمی‌آید یا پنل از راه دور در دسترس نیست، ادمین محلی روی صفحه خود کیوسک وارد می‌شود (حتی اگر ورود محلی خاموش و فقط LDAP/SSO فعال باشد: «ورود اضطراری»). سلامت پردازنده، حافظه، دیسک، سرویس‌ها و ساعت/NTP؛ وضعیت و تغییر شبکه (DHCP یا IP ثابت، دروازه، DNS) با **بازگشت خودکار** اگر «نگه‌داشتن» زده نشود (تایمر systemd، حتی پس از قطع برق)؛ پینگ و traceroute؛ **بررسی دسترسی** منابع به‌روزرسانی آنتی‌ویروس، کنسول مرکزی، SIEM، LDAP/SSO و مقصدها با دلیل ساده هر خطا؛ خروجی گزارش عیب‌یابی (بدون هیچ رمزی) روی حافظه امن خود ادمین؛ راه‌اندازی مجدد و خاموش کردن؛ و **ترمینال مدیر** (پیش‌فرض خاموش، فقط با `kiosk-mav-ctl admin-shell on`، فقط روی صفحه کیوسک، با تأیید دوباره رمز و صفحه ورود خود لینوکس). همه اقدام‌ها در زنجیره ممیزی ثبت می‌شوند.
9. **سخت‌سازی سخت‌افزاری و پورت USB:**
   * مسدودسازی **BadUSB** (کیبورد/کارت شبکه جعلی) با **USBGuard** (مجوز فقط برای کلاس `Mass Storage 08:*:*`).
   * غیرفعال‌سازی Auto-Mount دسکتاپ (`udev`) و مانت اجباری فقط‌خواندنی (`ro,noexec,nosuid,nodev`) با جداسازی دسترسی (`kiosk-mav-mount`).
   * (۲.۲) همه نوع حافظه بیرونی (فلش، هارد، SSD، NVMe در قاب USB، کارت‌خوان و کارت‌های دوربین، دیسک نوری) با قالب‌های ویندوز (NTFS، exFAT، FAT32)، مک (APFS، HFS+) و لینوکس، و حافظه‌های رمزگذاری‌شده BitLocker، FileVault و LUKS؛ همه فقط‌خواندنی. NVMe تاندربولت پیش‌فرض خاموش است (`kiosk-mav-ctl external-nvme on`).

---

## نصب سریع و کاملاً ویزاردی روی Ubuntu 22.04 / 24.04 LTS

روی سیستم اوبونتوی مقصد، این مخزن را کپی کرده و فقط دستور زیر را اجرا کنید:

```bash
chmod +x install.sh
sudo ./install.sh
```

> **نکته برای نصب کسپرسکی (KESL):** فایل `.deb` نسخه سازمانی Kaspersky Endpoint Security for Linux (و در صورت استفاده از KSC، فایل `klnagent64.deb` و کلید `.key`) را می‌توانید در پوشه `packages/` قرار دهید تا ویزارد به صورت خودکار آن را شناسایی، نصب، فعال‌سازی و در پنل ثبت کند.

### مراحل ۸گانه ویزارد نصب:
1. نصب پیش‌نیازهای سیستمی (`ffmpeg`, `exiftool`, `libmagic`, `smbclient`, `nfs-common`, `nginx`, `usbguard`, `yara`, `clamav`) و ساخت سرویس‌اکانت ایزوله `kiosk-mav`.
2. سخت‌سازی پورت USB (`udev` + `USBGuard`) و فعال‌سازی اختیاری حالت تمام‌صفحه قفل‌شده (`Chromium Kiosk Mode`).
3. پیکربندی خودکار **ClamAV** (تیونینگ ۲ گیگابایت + آنلاین یا میرور داخلی)، نصب و ثبت **Kaspersky KESL** و **YARA**.
4. تنظیم مسیر NVMe Scratch، قرنطینه و سیاست امنیتی (`strict_abort_rollback`).
5. تعریف ادمین محلی + اتصال اختیاری **LDAP/AD** و **OAuth2/OIDC** همراه با **تست اتصال زنده**.
6. تعریف یک یا چند مقصد آرشیو (**SMBv3 / SFTP / NFS / Local**) همراه با **تست نوشتن و تایید SHA-256 زنده**.
7. تولید گواهی HTTPS TLS، تنظیم Nginx، ارسال لاگ به **SIEM/Syslog** و راه‌اندازی سرویس Systemd.
8. اجرای خودکار **آزمون پذیرش ۷گانه (Post-Install Self-Test Suite)** و نمایش گزارش سبز/قرمز.

---

## دستورات مدیریتی پس از نصب

```bash
# مشاهده وضعیت سرویس‌ها، ClamAV، USBGuard و Kaspersky KESL
sudo kiosk-mav-ctl status

# اجرای مجدد ویزارد برای تغییر تنظیمات یا افزودن مقصد/آنتی‌ویروس
sudo kiosk-mav-ctl reconfigure

# اجرای مجدد آزمون ۷گانه پذیرش امنیتی (EICAR، Spoof، Storage، USB)
sudo kiosk-mav-ctl selftest

# مشاهده لاگ زنده سرویس
sudo kiosk-mav-ctl logs

# پشتیبان‌گیری از تنظیمات و دیتابیس
sudo kiosk-mav-ctl backup-config

# (۲.۳) وضعیت شبکه، برگرداندن یا نگه‌داشتن تغییری که از پنل داده شده
sudo kiosk-mav-ctl network status|undo|keep

# (۲.۳) گزارش عیب‌یابی کامل (بدون رمز و کلید) در /var/backups/kiosk-mav
sudo kiosk-mav-ctl diagnostics

# (۲.۳) روشن/خاموش کردن ترمینال مدیر (فقط روی صفحه خود کیوسک)
sudo kiosk-mav-ctl admin-shell on|off
```

---

## قوانین فایروال پیشنهادی (VLAN ایزوله کیوسک)

برای حداکثر امنیت سازمانی، سیستم کیوسک را در یک VLAN جداگانه بدون اینترنت مستقیم قرار دهید و فقط این پورت‌های خروجی را باز بگذارید:

| مقصد | پورت / پروتکل | کاربرد |
| :--- | :--- | :--- |
| Windows Archive Server / NAS (SMB) | `TCP 445` | انتقال امن به مسیر Staging با SMBv3 |
| Linux NAS / Archive Server (SFTP) | `TCP 22` | انتقال امن فایل‌های حجیم با SFTP |
| Kaspersky Security Center (KSC) | `TCP 13000 / 14000` | دریافت آفلاین آپدیت دیتابیس KESL |
| Internal ClamAV Mirror (`cvdupdate`) | `TCP 80 / 443` | دریافت آفلاین آپدیت امضاهای ClamAV |
| Active Directory / LDAPS | `TCP 636` | احراز هویت کاربران دامین |
| OIDC / SSO Provider | `TCP 443` | ورود یکپارچه OAuth2/OIDC |
| — (بدون شبکه) | — | ClamAV در ایران از CDN رسمی (`database.clamav.net`) دیتابیس نمی‌گیرد (HTTP 403). آینه داخلی (`cvdupdate`) یا بارگذاری فایل‌های رسمی `.cvd` در «آنتی‌ویروس‌ها › منبع به‌روزرسانی › بسته آفلاین» (۲.۳.۲) |
| SIEM / Syslog Collector | `UDP/TCP 514` | ارسال لاگ‌های ممیزی و هشدار بدافزار |
| رایانه‌های مدیران ← کیوسک (۲.۲، اختیاری) | `TCP 5900` | فقط برای حالت «برنامه VNC» (با TLS)؛ حالت مرورگر درگاه تازه‌ای نمی‌خواهد و از همان HTTPS می‌گذرد |

---

## اجرای محیط توسعه و تست خودکار (Developer / Lab Mode)

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/pytest -v
```
