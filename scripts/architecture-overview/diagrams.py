from svg import Svg

def d_overview():
    s = Svg(1100, 640, "تصویر کلی اجزای Kiosk-MAV")
    s.box(20, 24, 190, 56, "کاربر کیوسک", "فلش را وصل می‌کند", "gray")
    s.box(455, 24, 190, 56, "مدیر (مرورگر)", "پنل مدیریت، HTTPS", "gray")
    s.group(20, 130, 380, 330, "کیوسک (نقش kiosk)", "blue")
    s.box(40, 165, 160, 78, "صفحه کیوسک و پنل وب", "Chromium قفل‌شده · nginx برای شبکه", c="blue")
    s.box(220, 165, 160, 78, "سرویس برنامه", "FastAPI روی ۱۲۷٫۰٫۰٫۱:۸۴۴۰", c="blue")
    s.box(40, 270, 160, 78, "کمک‌کار root", "kiosk-mav-helperd", "عملیات نام‌دار", "amber")
    s.box(220, 270, 160, 78, "آنتی‌ویروس‌ها", "کانتینرهای Incus", "ClamAV · YARA · ESET …", "red")
    s.box(40, 370, 340, 68, "مرجع خوداتکا: SQLite + config.yaml + سوابق امضاشده", "همه چیز روی خود دستگاه؛ بدون وابستگی به شبکه", c="gray")
    s.group(700, 130, 380, 330, "کنسول مرکزی (نقش central)", "green")
    s.box(720, 165, 160, 78, "سرویس برنامه", "FastAPI + nginx روی ۴۴۳ و ۸۴۴۳", c="green")
    s.box(900, 165, 160, 78, "مرجع گواهی داخلی", "CA (EC P-256) + کلید امضا", c="green")
    s.box(720, 270, 160, 78, "پایش و هشدار", "رویدادها، دسترس‌پذیری، گزارش", c="green")
    s.box(900, 270, 160, 78, "ساخت آنتی‌ویروس", "Incus → بسته .kmavengine", c="red")
    s.box(720, 370, 340, 68, "بانک داده کنسول: SQLite", "دستگاه‌ها، گروه‌ها، هشدارها، بسته‌ها، بانک آسیب‌پذیری", c="gray")
    s.box(425, 190, 250, 100, "سرور بررسی فایل (نقش mav)", "کاربر فایل را در مرورگر بارگذاری می‌کند", "همان برنامه، بدون انتقال USB", "violet")
    s.box(20, 520, 190, 60, "فلش / دیسک USB", "فقط‌خواندنی، noexec", c="gray")
    s.box(250, 520, 210, 60, "مقصد انتقال", "SMB · SFTP · NFS · محلی", c="teal")
    s.box(500, 520, 190, 60, "SIEM", "syslog (TLS ۶۵۱۴)", c="gray", dash=True)
    s.box(730, 520, 330, 60, "اینترنت (اختیاری)", "بانک ClamAV، OSV، تصویر رسمی ClamAV", c="gray", dash=True)
    s.arrow([(115, 80), (115, 130)], "", "gray")
    s.arrow([(550, 80), (550, 108), (230, 108), (230, 130)], "HTTPS ۴۴۳", "gray", dash=True, lx=390, ly=102)
    s.arrow([(550, 80), (550, 108), (890, 108), (890, 130)], "HTTPS ۴۴۳", "gray", dash=True, lx=720, ly=102)
    s.arrow([(115, 520), (115, 460)], "USB", "gray", lx=96, ly=494)
    s.arrow([(355, 460), (355, 520)], "کپی تأییدشده", "teal", lx=300, ly=506)
    s.arrow([(400, 395), (700, 395)], "mTLS TCP ۸۴۴۳ — کیوسک آغازگر است", "blue", both=True, lx=550, ly=388)
    s.arrow([(550, 290), (550, 330), (700, 330)], "همان کانال", "violet", both=True, lx=640, ly=324)
    s.arrow([(880, 460), (880, 520)], "اختیاری", "gray", dash=True, lx=916, ly=494)
    s.arrow([(400, 300), (440, 300), (440, 330)], None, "gray") if False else None
    s.arrow([(250, 460), (250, 478), (595, 478), (595, 520)], "رویدادهای حسابرسی", "gray", dash=True, lx=500, ly=472)
    s.text(550, 620, "کنسول هرگز به دستگاه‌ها وصل نمی‌شود؛ هر دستگاه خودش به کنسول زنگ می‌زند.", "t2")
    return s.render()

def d_kiosk():
    s = Svg(1100, 700, "اجزای داخلی کیوسک")
    s.group(10, 10, 1080, 100, "لایه کاربر و شبکه", "gray")
    s.box(30, 40, 200, 56, "Chromium حالت کیوسک", "kiosk-mav-display.service", c="gray")
    s.box(260, 40, 200, 56, "مرورگر مدیر / کاربر", "از راه شبکه، HTTPS ۴۴۳", c="gray")
    s.box(490, 40, 280, 56, "nginx", "TLS · محدودیت حجم ۲ مگابایت · WebSocket", c="blue")
    s.box(800, 40, 270, 56, "nginx حلقه‌ی داخلی ۱۲۷٫۰٫۰٫۱:۸۴۴۷", "آینه‌ی به‌روزرسانی ESET (فقط loopback)", c="blue")
    s.group(10, 130, 1080, 300, "کاربر بدون امتیاز kiosk-mav — kiosk-mav.service (ProtectSystem=strict)", "blue")
    s.box(30, 165, 230, 70, "FastAPI (uvicorn)", "پورت ۸۴۴۰، فقط loopback", c="blue")
    s.box(280, 165, 230, 70, "احراز هویت و نقش‌ها", "محلی Argon2 · LDAP · OIDC · TOTP", c="blue")
    s.box(530, 165, 250, 70, "خط لوله انتقال", "بازبینی ← کپی ← اعتبارسنجی ← اسکن", c="blue")
    s.box(800, 165, 270, 70, "مقصدها و حافظه امن", "SMB · SFTP · NFS · محلی", c="teal")
    s.box(30, 255, 230, 70, "ریسمان‌های پس‌زمینه", "کارگر انتقال، janitor، زمان‌بند به‌روزرسانی", c="blue")
    s.box(280, 255, 230, 70, "عامل کنسول (agent)", "ورود دوره‌ای + کانال فرمان", c="violet")
    s.box(530, 255, 250, 70, "سوابق حسابرسی", "زنجیره‌ی هش + ارسال به SIEM", c="gray")
    s.box(800, 255, 270, 70, "داده روی دیسک", "SQLite · config.yaml · رازها با systemd", c="gray")
    s.box(30, 345, 1040, 62, "PackScanner — زبان کیوسک با هر آنتی‌ویروس: پروتکل kmav-shim/1 روی سوکت یونیکس", "فایل جریانی فرستاده می‌شود، هرگز mount نمی‌شود؛ هر خطا = «خطا» نه «سالم» (fail-closed)", c="red")
    s.group(10, 450, 1080, 240, "لایه امتیازدار و سخت‌افزار", "amber")
    s.box(30, 485, 300, 78, "kiosk-mav-helperd (root)", "سوکت helper.sock + SO_PEERCRED", "عملیات ثابت: usb، av، engine، net، remote…", "amber")
    s.box(360, 485, 340, 78, "ابزارهای تخصصی root", "kiosk-mav-mount · av-update · netctl · remote · engine", "هر کدام آرگومان را دوباره اعتبارسنجی می‌کنند", "amber")
    s.box(730, 485, 340, 78, "کانتینرهای Incus (بدون کارت شبکه)", "/run/kiosk-mav-engines/:pack/engine.sock", "تنها پوشه‌ی مشترک با میزبان", "red")
    s.box(30, 585, 300, 86, "محافظ USB", "USBGuard + قانون udev (بدون mount خودکار)", "mount: ro,noexec,nosuid,nodev", "gray")
    s.box(360, 585, 340, 86, "net-guard.service", "برگرداندن تغییر شبکه‌ی تأییدنشده در بوت", "کنسول سیستم و شبکه، ترمینال مدیر", "gray")
    s.box(730, 585, 340, 86, "ClamAV میزبان (اختیاری)", "clamd + دو اسلات بانک slot-a / slot-b", "سوییچ اتمی و بازگشت خودکار", "gray")
    s.arrow([(630, 96), (630, 130)], None, "blue")
    s.arrow([(130, 96), (130, 165)], None, "gray")
    s.arrow([(145, 235), (145, 255)], None, "blue") if False else None
    s.arrow([(165, 345), (165, 485)], "درخواست نام‌دار", "amber", lx=118, ly=420)
    s.arrow([(905, 407), (905, 485)], "سوکت شیم", "red", both=True, lx=940, ly=450)
    return s.render()

def d_console():
    s = Svg(1100, 600, "اجزای داخلی کنسول مرکزی")
    s.group(10, 10, 1080, 110, "ورودی‌ها", "gray")
    s.box(30, 40, 300, 62, "پورت ۴۴۳ — مدیران", "HTTPS، ورود دومرحله‌ای، شبکه‌ی مدیریت", c="gray")
    s.box(390, 40, 320, 62, "پورت ۸۴۴۳ — دستگاه‌ها", "mTLS؛ nginx گواهی را می‌سنجد و راز مشترک می‌افزاید", c="green")
    s.box(770, 40, 300, 62, "‎/api/agent/v1/ روی ۴۴۳ = ۴۰۴", "مسیر عامل فقط روی پورت دستگاه‌ها", c="gray", dash=True)
    s.group(10, 140, 1080, 300, "kiosk-mav.service (نقش central) — روی ۱۲۷٫۰٫۰٫۱:۸۴۴۰", "green")
    s.box(30, 175, 240, 70, "API دستگاه‌ها", "enroll · checkin · state · events · commands", c="green")
    s.box(290, 175, 240, 70, "API مدیر", "دستگاه‌ها، گروه‌ها، هشدارها، بسته‌ها", c="green")
    s.box(550, 175, 240, 70, "گروه و پروفایل", "فهرست مجاز تنظیمات + قفل: off/normal/strict", c="green")
    s.box(810, 175, 260, 70, "حالت مطلوب امضاشده", "kiosk-mav-state/1 · Ed25519 · شماره‌ی افزایشی", c="green")
    s.box(30, 265, 240, 70, "مرجع گواهی (CA)", "ca.py — گواهی کلاینت ۳۶۵ روزه", c="green")
    s.box(290, 265, 240, 70, "پایش (هر دقیقه)", "monitor.py: آفلاین، قدیمی، هشدار", c="green")
    s.box(550, 265, 240, 70, "ارزیابی آسیب‌پذیری", "OSV آفلاین ← تطبیق با فهرست بسته‌ها", c="green")
    s.box(810, 265, 260, 70, "بسته‌ها و ساخت", "avpack (.kmavpack) · engines (.kmavengine)", c="red")
    s.box(30, 355, 500, 66, "کانال فرمان", "long-poll: GET /commands?wait=25 — فرمان صف می‌شود و همان لحظه پاسخ می‌گیرد", c="violet")
    s.box(550, 355, 520, 66, "داشبورد و گزارش", "دسترس‌پذیری، تاریخچه‌ی وضعیت، گزارش انتقال، خروجی CSV", c="green")
    s.group(10, 460, 1080, 130, "ذخیره‌سازی و ابزارها", "amber")
    s.box(30, 495, 330, 80, "SQLite + پوشه‌ی داده", "دستگاه‌ها، گروه‌ها، هشدارها، ثبت‌ها", "central/ · packs/ · vulnfeed/ · engines/", "gray")
    s.box(385, 495, 330, 80, "کمک‌کار root + Incus", "engine.build / engine.fetch-clamav", "ساخت تصویر در کانتینر موقت Ubuntu 24.04", "amber")
    s.box(740, 495, 330, 80, "کلیدها", "CA، کلید امضای حالت و بسته", "رمزشده با کلید خزانه‌ی systemd", "amber")
    s.arrow([(540, 102), (540, 140)], None, "green")
    s.arrow([(180, 102), (180, 140)], None, "gray")
    return s.render()

def d_comms():
    s = Svg(1100, 760, "گفت‌وگوی کیوسک و کنسول")
    X1, X2, X3 = 170, 560, 930
    for x, t, sub, c in ((X1, "عامل دستگاه", "کیوسک یا سرور mav", "blue"), (X2, "nginx ‏:۸۴۴۳", "mTLS", "amber"), (X3, "سرویس کنسول", "۱۲۷٫۰٫۰٫۱:۸۴۴۰", "green")):
        s.box(x-110, 14, 220, 56, t, sub, c=c)
        s.raw(f'<line class="lf" x1="{x}" y1="70" x2="{x}" y2="740"/>')
    def msg(y, a, b, label, c="gray", dash=False, sub=None):
        s.arrow([(a, y), (b, y)], label, c, dash=dash, lx=(a+b)/2, ly=y-8)
        if sub: s.text((a+b)/2, y+16, sub, "t3")
    s.raw('<rect class="ph" x="20" y="88" width="1060" height="22" rx="6"/><text class="tp" x="1070" y="104" text-anchor="start">۱ — اتصال اولیه (یک بار، با کد یک‌بارمصرف)</text>')
    msg(130, X1, X2, "GET /ca (بدون گواهی کلاینت)", "gray")
    msg(130, X2, X3, "", "gray")
    s.text(X1+190, 158, "اثر انگشت CA باید با کد اتصال برابر باشد", "t3")
    msg(184, X1, X2, "POST /enroll {کد، CSR}", "amber")
    msg(184, X2, X3, "", "amber")
    msg(214, X3, X1, "گواهی کلاینت + کلید امضای حالت + راز اضطراری", "green")
    s.raw('<rect class="ph" x="20" y="240" width="1060" height="22" rx="6"/><text class="tp" x="1070" y="256" text-anchor="start">۲ — ورود دوره‌ای (هر ۵ دقیقه + چند ثانیه تأخیر تصادفی)</text>')
    msg(292, X1, X2, "POST /checkin {facts}", "blue")
    msg(292, X2, X3, "", "blue")
    msg(322, X3, X1, "desired_serial · inventory_wanted · engines[] · transfer_reports", "green")
    msg(352, X1, X3, "GET /state ← حالت امضاشده (فقط اگر شماره بزرگ‌تر)", "blue", dash=True)
    msg(382, X1, X3, "POST /applied · /inventory · /events · /transfers · /support", "blue", dash=True)
    msg(412, X1, X3, "GET /engines/:pack · /avpacks/:engine (بسته‌ی جدید)", "red", dash=True)
    s.raw('<rect class="ph" x="20" y="440" width="1060" height="22" rx="6"/><text class="tp" x="1070" y="456" text-anchor="start">۳ — کانال فرمان (همیشه باز، ولی با کیوسک آغاز می‌شود)</text>')
    msg(498, X1, X3, "GET /commands?wait=25  ← درخواست معلق می‌ماند", "violet")
    msg(536, X3, X1, "فرمان صف شد → همان لحظه پاسخ: {commands:[…]}", "violet")
    msg(574, X1, X3, "POST /commands/:id {ok، result}", "violet")
    msg(612, X3, X1, "پاسخ خالی پس از ۲۵ ثانیه → کیوسک فوراً دوباره می‌پرسد", "gray", dash=True)
    s.raw('<rect class="ph" x="20" y="640" width="1060" height="22" rx="6"/><text class="tp" x="1070" y="656" text-anchor="start">۴ — تمدید و خروج</text>')
    msg(692, X1, X3, "تمدید گواهی وقتی کمتر از ۳۰ روز مانده · POST /renew", "blue", dash=True)
    msg(726, X1, X3, "POST /leave (خروج، کد اضطراری یا root) → دستگاه کاملاً محلی", "red", dash=True)
    return s.render()

def d_network():
    s = Svg(1100, 712, "نقشه‌ی پورت‌ها و ارتباطات شبکه")
    s.group(20, 20, 250, 625, "شبکه‌ی مدیران، کاربران و سامانه‌های سازمان", "gray")
    s.box(40, 130, 210, 66, "مرورگر مدیر", "از شبکه‌ی مدیریت", c="gray")
    s.box(40, 215, 210, 66, "کاربر سرور mav", "از هر شبکه (از ۲٫۵٫۲)", c="gray")
    s.box(40, 300, 210, 66, "بیننده‌ی VNC", "فقط نشانی مدیر (nftables)", c="gray", dash=True)
    s.box(40, 410, 210, 60, "SIEM", "syslog، پیش‌فرض TLS ۶۵۱۴", c="gray", dash=True)
    s.box(40, 490, 210, 60, "LDAP / OIDC", "ورود سازمانی (اختیاری)", c="gray", dash=True)
    s.box(40, 570, 210, 60, "مقصدها", "SMB · SFTP · NFS", c="teal")
    s.group(420, 20, 270, 625, "کیوسک / سرور mav", "blue")
    s.box(440, 60, 230, 62, "عامل کنسول", "فقط خروجی، بدون پورت ورودی", c="violet")
    s.box(440, 140, 230, 62, "TCP ۴۴۳ (۸۰ ← ۳۰۱)", "nginx ← FastAPI ‏۸۴۴۰", c="blue")
    s.box(440, 220, 230, 62, "TCP ۵۹۰۰", "VNC، فقط هنگام جلسه‌ی پشتیبانی", c="blue", dash=True)
    s.box(440, 300, 230, 62, "۱۲۷٫۰٫۰٫۱:۸۴۴۷", "آینه‌ی ESET (فقط loopback)", c="gray")
    s.box(440, 380, 230, 62, "سوکت‌های Unix", "helper.sock و engine.sock", c="amber")
    s.box(440, 460, 230, 62, "کانتینر آنتی‌ویروس", "بدون کارت شبکه", c="red")
    s.box(440, 560, 230, 62, "اتصال‌های خروجی", "مقصد، SIEM، LDAP، OIDC", c="blue")
    s.group(830, 20, 250, 625, "کنسول مرکزی", "green")
    s.box(850, 60, 210, 62, "TCP ۸۴۴۳ (قابل تغییر)", "mTLS دستگاه‌ها", c="green")
    s.box(850, 140, 210, 62, "پل شبکه‌ی ساخت", "incusbr0 فقط هنگام ساخت", c="red", dash=True)
    s.box(850, 220, 210, 62, "اینترنت (اختیاری)", "OSV، Docker Hub، ClamAV", c="gray", dash=True)
    s.box(850, 330, 210, 62, "TCP ۴۴۳", "پنل مدیر کنسول", c="green")
    s.box(850, 450, 210, 62, "مرورگر مدیر", "HTTPS", c="gray")
    s.arrow([(250, 163), (440, 171)], "۴۴۳", "gray", dash=True, lx=345, ly=158)
    s.arrow([(250, 248), (440, 178)], None, "gray", dash=True)
    s.arrow([(250, 333), (440, 251)], "ورودی", "gray", dash=True, lx=330, ly=300)
    s.arrow([(670, 91), (850, 91)], "mTLS ‏۸۴۴۳", "violet", lx=760, ly=80)
    s.text(760, 112, "دستگاه آغازگر است", "t3")
    s.arrow([(440, 591), (250, 440)], None, "gray", dash=True)
    s.arrow([(440, 591), (250, 520)], None, "gray", dash=True)
    s.arrow([(440, 591), (250, 600)], None, "teal")
    s.arrow([(955, 450), (955, 392)], "۴۴۳", "gray", lx=980, ly=426)
    s.text(550, 672, "پورت‌های ۸۴۴۰ و ۸۴۴۷ فقط روی loopback‌اند. کنسول به هیچ دستگاهی اتصال ورودی نمی‌زند.", "t2")
    s.text(550, 696, "دیوار آتش: دستگاه‌ها ← کنسول: ۸۴۴۳ · مدیران ← کنسول و دستگاه: ۴۴۳", "t2")
    return s.render()

def d_transfer():
    s = Svg(1100, 520, "جریان داده‌ی یک انتقال روی کیوسک")
    steps = [("۱ دروازه", "آنتی‌ویروس سالم و بانک تازه؟", "وگرنه «انتقال متوقف»", "amber"),
             ("۲ نصب فقط‌خواندنی", "ro,noexec,nosuid,nodev", "بدون بازپخش ژورنال", "gray"),
             ("۳ بازبینی", "نام و magic bytes", "نقش کاربر تعیین می‌کند", "blue"),
             ("۴ کپی به scratch", "SHA-256 هنگام کپی", "یک‌به‌یک، جریانی", "blue"),
             ("۵ اعتبارسنجی", "ffprobe، داده‌ی انتهایی", "CDR تصویر (اختیاری)", "blue"),
             ("۶ اسکن موازی", "همه‌ی آنتی‌ویروس‌های روشن", "رأی سالم کافی، بدون خطا", "red"),
             ("۷ بارگذاری", "پوشه‌ی پنهان inflight.", "بازخوانی و تطبیق SHA-256", "teal"),
             ("۸ پایان", "مانیفست امضاشده", "ارتقای اتمی به پوشه‌ی نهایی", "green")]
    w, h = 240, 120
    xs = [1100 - 20 - w - c * (w + 30) for c in range(4)]
    for i, (t, a, b, c) in enumerate(steps):
        r, col = divmod(i, 4)
        x = xs[col]
        y = 40 + r * 190
        s.box(x, y, w, h, t, a, b, c)
    for r in (0, 1):
        for col in range(3):
            s.arrow([(xs[col], 40 + r * 190 + 60), (xs[col + 1] + w, 40 + r * 190 + 60)], None, "gray")
    s.arrow([(xs[3] + w / 2, 160), (xs[3] + w / 2, 230)], None, "gray")
    s.box(20, 400, 500, 90, "تهدید یا فایل مبدّل در حالت سخت‌گیر", "کل نشست برگردانده می‌شود؛ شواهد به قرنطینه و هشدار به SIEM", c="red")
    s.box(560, 400, 520, 90, "هر مرحله حسابرسی می‌شود", "زنجیره‌ی هش + گزارش به کنسول (کامل / ناشناس / خاموش)", c="gray")
    return s.render()

def d_engine_pipeline():
    s = Svg(1100, 600, "مسیر ساخت و توزیع آنتی‌ویروس کانتینری")
    s.group(10, 10, 540, 580, "کنسول مرکزی", "green")
    s.box(30, 50, 500, 60, "ورودی‌ها", "نصب‌کننده‌ی فروشنده + لایسنس، یا بانک ClamAV / قواعد YARA", c="gray")
    s.box(30, 135, 500, 60, "kiosk-mav-engine build :pack", "کانتینر موقت Ubuntu 24.04 ← build.sh دستور ساخت", c="red")
    s.box(30, 220, 500, 60, "انتشار تصویر Incus", "incus publish ← export ← SHA-256 برابر اثر انگشت", c="red")
    s.box(30, 305, 500, 60, "مانیفست امضاشده", "kiosk-mav-enginepack/1، serial = آخرین + ۱، Ed25519", c="green")
    s.box(30, 390, 500, 60, "بسته‌ی ‎:pack.kmavengine", "manifest.json + manifest.sig + image.tar.gz", c="green")
    s.box(30, 475, 500, 90, "زمان‌بند ساخت خودکار", "ساعت + هر ۱، ۲، ۳، ۷ یا ۱۴ روز", "ESET/کسپرسکی/دیفندر: فایل‌های آخرین ساخت دستی", "amber")
    s.group(570, 10, 520, 580, "کیوسک یا سرور mav", "blue")
    s.box(590, 50, 480, 60, "ورود دوره‌ای: engines[] در پاسخ", "pack_id، serial، sha256، size، auto_install", c="violet")
    s.box(590, 135, 480, 60, "دانلود mTLS", "GET /api/agent/v1/engines/:pack؛ سنجش sha256", c="violet")
    s.box(590, 220, 480, 60, "بازبینی دوباره‌ی امضا (root)", "کلیدهای مورد اعتماد + serial جدیدتر + SHA-256 تصویر", c="amber")
    s.box(590, 305, 480, 60, "کانتینر نامزد کنار کانتینر فعلی", "شروع ← سلامت ← آزمون EICAR و فایل سالم", c="red")
    s.box(590, 390, 480, 60, "سوییچ یا بازگشت", "موفق: current ← previous؛ ناموفق: فعلی دوباره بالا می‌آید", c="red")
    s.box(590, 475, 480, 90, "بازگشت با یک کلیک", "kiosk-mav-engine rollback — دو بار = برگشت به نسخه‌ی اول", c="gray")
    for y in (110, 195, 280, 365, 450):
        s.arrow([(280, y), (280, y+25)], None, "gray")
        s.arrow([(830, y), (830, y+25)], None, "gray")
    s.arrow([(530, 420), (590, 80)], None, "gray") if False else None
    s.arrow([(530, 420), (560, 420), (560, 80), (590, 80)], "توزیع", "violet", lx=548, ly=250)
    return s.render()

def d_container():
    s = Svg(1100, 520, "کالبد کانتینر آنتی‌ویروس")
    s.group(10, 10, 640, 500, "کانتینر Incus (Ubuntu 24.04 + systemd، بدون امتیاز)", "red")
    s.box(30, 50, 600, 64, "kmav-shim.service (kmav-shim/1)", "تنها بخش آگاه از کیوسک؛ فایل را می‌گیرد و حکم برمی‌گرداند", c="violet")
    s.box(30, 130, 290, 70, "درایور clamd", "INSTREAM، بدون فایل روی دیسک", c="red")
    s.box(340, 130, 290, 70, "درایور command", "scratch در tmpfs ← kmav-scan :path", c="red")
    s.box(30, 216, 600, 70, "بسته‌ی اصلی فروشنده (بدون تغییر)", "ClamAV · YARA · ESET Server Security · KESL · Defender", c="red")
    s.box(30, 302, 600, 60, "حفاظت لحظه‌ای و ماژول‌های دیگر خاموش", "فقط اسکن درخواستی؛ KESL: ptrace فقط‌خواندنی اگر دستور ساخت بخواهد", c="gray")
    s.box(30, 378, 600, 110, "محدودیت‌ها (از مانیفست امضاشده)", "limits.memory (سخت، بدون swap) · limits.cpu · limits.processes=1024", "بدون کارت شبکه (فقط lo) · security.nesting=false · بدون mknod", "gray")
    s.group(690, 10, 400, 500, "میزبان کیوسک", "blue")
    s.box(710, 50, 360, 72, "/run/kiosk-mav-engines/:pack", "0750 root:kiosk-mav، دیسک مشترک shift=true", "← /kmav/sock داخل کانتینر", "amber")
    s.box(710, 140, 360, 72, "PackScanner", "کلید امضا، digest تصویر، سلامت، سن بانک", c="blue")
    s.box(710, 230, 360, 72, "برچسب‌ها", "user.kmav.pack · role: current/previous/candidate · serial", c="gray")
    s.box(710, 320, 360, 72, "boot.autostart", "فقط کانتینر current", c="gray")
    s.box(710, 410, 360, 80, "بودجه‌ی رم", "۱٫۵ گیگابایت برای سیستم؛ ۲ آنتی‌ویروس موازی (۴GB) یا ۳ (۸GB)", c="gray")
    s.arrow([(630, 82), (710, 82)], "socket", "violet", both=True, lx=670, ly=74)
    return s.render()

def d_updates():
    s = Svg(1100, 560, "منابع به‌روزرسانی بانک ویروس")
    s.box(20, 20, 220, 60, "سرور فروشنده", "اینترنت: freshclam / ESET / KESL", c="gray", dash=True)
    s.box(20, 100, 220, 60, "آینه‌ی سازمانی", "HTTP(S) داخلی (cvdupdate، Mirror Tool)", c="gray")
    s.box(20, 180, 220, 60, "کنسول فروشنده", "Kaspersky SC · ESET PROTECT", c="gray")
    s.box(20, 260, 220, 60, "بسته‌ی آفلاین", ".kmavpack امضاشده یا .cvd رسمی", c="amber")
    s.box(20, 340, 220, 60, "کنسول مرکزی Kiosk-MAV", "بسته با کلید کنسول، mTLS", c="green")
    s.box(20, 420, 220, 60, "ساخت در کنسول", "ClamAV · KESL · ESET (بسته از پوشه)", c="green")
    s.box(340, 200, 230, 130, "kiosk-mav-av-update", "root، یک مسیر برای همه‌ی منابع", "sigtool · ضدبازگشت · فضای دیسک", "amber")
    s.group(680, 20, 400, 520, "چه روی آنتی‌ویروس اتفاق می‌افتد", "red")
    s.box(700, 60, 360, 130, "ClamAV میزبان: دو اسلات", "slot-a / slot-b + پیوند current", "کپی ← به‌روزرسانی ← sigtool ← سوییچ ← آزمون EICAR", "red")
    s.box(700, 210, 360, 90, "بازگشت خودکار", "آزمون زنده ناموفق: KMAV-ROLLED-BACK، خروج ۴۰", c="red")
    s.box(700, 320, 360, 90, "ESET و KESL", "ابزار به‌روزرسانی خود فروشنده؛ ESET با بسته: ‎127.0.0.1:8447/eset", c="red")
    s.box(700, 430, 360, 90, "آنتی‌ویروس کانتینری", "بانک داخل تصویر است؛ ساخت دوباره = بانک تازه", "بسته‌ی .kmavengine جدید", "red")
    for y in (50, 130, 210, 290, 370, 450):
        s.arrow([(240, y), (340, 255)], None, "gray")
    s.arrow([(570, 255), (700, 125)], None, "red")
    s.arrow([(570, 275), (700, 365)], None, "red")
    s.arrow([(240, 450), (700, 475)], None, "green", dash=True)
    s.text(460, 540, "کانتینرها از مسیر ساخت کنسول (نمودار پیشین) می‌آیند، نه از av-update.", "t3")
    return s.render()

def d_system():
    s = Svg(1100, 520, "کنسول سیستم و شبکه و لایه‌های امتیاز")
    s.box(20, 30, 250, 80, "پنل: سیستم و شبکه", "وضعیت، شبکه، عیب‌یابی، ثبت‌ها، توان", "ترمینال مدیر", "blue")
    s.box(20, 140, 250, 80, "API مدیر (بدون امتیاز)", "مسیر admin/system", "نیاز به نقش مدیر + شبکه‌ی مدیریت", "blue")
    s.box(20, 250, 250, 80, "helperd (root)", "فهرست ثابت OPS؛ سوکت helper.sock", "SO_PEERCRED: فقط root و kiosk-mav", "amber")
    s.box(20, 360, 250, 100, "حداکثر ۴ عملیات موازی", "هر عملیات: argv ثابت + تعداد آرگومان", "+ مهلت زمانی؛ هرگز shell", "gray")
    ops = [("گروه usb", "mount ro، unlock، probe، eject"), ("av.update", "clamav | kesl | eset"), ("گروه eset و kesl", "اطلاعات، استثنا، اسکن، به‌روزرسانی"),
           ("گروه net", "status، apply، confirm، rollback، ping، trace"), ("sys.power / sys.journal", "reboot | poweroff · ژورنال"),
           ("گروه remote", "start/stop/status پشتیبانی راه دور"), ("گروه engine", "install، rollback، ctl، status، build، diag، fetch-clamav"),
           ("console.open", "ترمینال: /bin/login روی PTY جدید (PAM)")]
    for i, (a, b) in enumerate(ops):
        x = 340 + (i % 2) * 380
        y = 30 + (i // 2) * 105
        s.box(x, y, 360, 85, a, b, c="amber")
    s.arrow([(145, 110), (145, 140)], None, "gray")
    s.arrow([(145, 220), (145, 250)], None, "gray")
    s.arrow([(270, 290), (340, 290)], None, "amber") if False else None
    s.text(550, 480, "ترمینال مدیر فقط با پرچم فایل root، فقط روی صفحه‌ی خود کیوسک، با رمز دوباره، و با حسابرسی کار می‌کند.", "t2")
    s.text(550, 504, "تغییر شبکه‌ی تأییدنشده در مهلت خود برگردانده می‌شود (net-guard).", "t2")
    return s.render()

ALL = [("overview", d_overview), ("kiosk", d_kiosk), ("console", d_console), ("comms", d_comms), ("network", d_network),
       ("transfer", d_transfer), ("pipeline", d_engine_pipeline), ("container", d_container), ("updates", d_updates), ("system", d_system)]
