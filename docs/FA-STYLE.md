# Persian writing style / شیوه نگارش فارسی

Every Persian text in Kiosk-MAV (screens, messages, both in-app guides, installer, `docs/`) follows this page.
Since the 2.6 rewrite the Persian is written from the meaning, for a non-technical operator, not translated word by
word from the English. The English stays the reference for behaviour; the Persian does not have to mirror its
sentence shape.

## The rule / قاعده

1. **از روی معنا بنویسید، نه کلمه‌به‌کلمه.** اول بپرسید «کاربر اینجا چه باید بفهمد یا چه کاری بکند؟» و همان را
   با جمله کامل فارسی بنویسید. ساختار جمله انگلیسی را تقلید نکنید («توسط کاربر لغو شد» ← «کاربر لغو کرد»).
2. **یک مفهوم، یک واژه.** از جدول زیر استفاده کنید. اگر مفهوم تازه‌ای آمد، واژه‌اش را همین‌جا اضافه کنید.
3. **اصطلاح فنی را یا حذف کنید یا بار اول توضیح دهید.** مثلاً «دروازه (gateway)»، «اثر انگشت فایل (SHA-256)».
   نام فرمان‌ها، فایل‌ها و نشانی‌ها (`kiosk-mav-ctl`، `config.yaml`، `https://…`) دست نمی‌خورند.
4. **نام دکمه و صفحه در راهنما دقیقاً همان است که روی صفحه هست**، داخل `**…**` یا «…». اگر برچسبی را عوض
   کردید، همه جاهایی را که در `frontend/guide.js`، `backend/app/admin_guide.js` و `docs/` به آن اشاره می‌کنند هم
   عوض کنید (و تصویرش را، [GUIDE.md](GUIDE.md) قاعده ۷).
5. **پیام خطا می‌گوید چه شد و چه باید کرد**، بدون «نامعتبر/ناموفق» خشک: «کد اتصال اشتباه است، مهلتش تمام شده یا
   قبلاً استفاده شده. در کنسول مرکزی کد تازه بسازید.»
6. **واژه قدیمی در جست‌وجو کار می‌کند.** وقتی واژه‌ای عوض می‌شود، واژه قدیمی در `keywords` بخش راهنما می‌ماند و
   برای جست‌وجوی پنل در `OLD_WORDS` (`frontend/app.js`) اضافه می‌شود.

## Glossary / واژه‌نامه

| English | فارسی (از این به بعد) | دیگر استفاده نشود |
|---|---|---|
| antivirus engine, engine | آنتی‌ویروس | موتور |
| healthy engine | آنتی‌ویروس آماده | موتور سالم |
| signature database | بانک ویروس | دیتابیس، امضاها (برای کاربر) |
| stale database | بانک ویروس قدیمی | کهنه |
| verdict, vote | نتیجه، تشخیص | رأی، حکم |
| scan policy | تنظیمات بررسی؛ برای کاربر: قوانین سازمان | سیاست، سیاست بررسی |
| check-in (device → console) | ارتباط، وصل شدن به کنسول | تماس |
| offline (device state) | قطع | بی‌ارتباط |
| group profile | تنظیمات گروه | پروفایل |
| non-compliant | متفاوت با تنظیمات گروه | ناسازگار |
| managed setting | تنظیمی که از کنسول تعیین می‌شود | تنظیم مدیریت‌شده |
| hardening | ایمن‌سازی | هاردنینگ، سخت‌سازی |
| audit chain | دست‌نخوردگی سوابق؛ سوابق رویدادها | زنجیره ممیزی، رکورد |
| local admin | مدیر محلی | ادمین محلی |
| banner | نوار (بالای صفحه) | بنر |
| host (where an engine runs) | روی همین دستگاه | میزبان، هاست |
| internal mirror | سرور به‌روزرسانی داخلی سازمان (آینه) | آینه داخلی |
| apply (a pack) | نصب کردن | اعمال |
| retire (an org drive) | بازنشسته کردن | کنار گذاشتن |
| registration marker | فایل شناسایی | نشانه |
| magic bytes, file signature | بایت‌های شناسایی اول فایل | امضای ابتدای فایل |
| manifest | فهرست فایل‌ها (مانیفست) | مانیفست تنها |
| digest | اثر انگشت (digest) | — |
| credentials | نام کاربری و رمز | اعتبارنامه |
| IP range | محدوده IP | رنج |
| tick | علامت زدن | تیک |
| Engine Pack | بسته آنتی‌ویروس | بسته موتور |
| transfer ID | شماره انتقال | شناسه انتقال |
| fail-closed | «در شک، رد کن» | — |
| disguised file | فایل جعلی (چیز خطرناکی پشت اسم فایل پنهان است) | تغییرنام‌یافته |
| harmless wrong name (2.12) | پسوند نادرست ولی بی‌خطر؛ یادداشت: «در واقع … است» | تغییرنام بی‌خطر |
| damaged file (2.12) | فایل خراب | ناقص، معیوب |
| another format (2.12) | فرمت دیگر | نوع دیگر |
| equivalent extension | پسوند هم‌ارز | پسوند معادل |
| polyglot | فایل چندچهره (polyglot) | پلی‌گلات |
| format a drive | قالب‌بندی کردن | فرمت کردن |
| live progress (2.8) | نمایش زنده؛ «همین لحظه» | پیشرفت لایو |
| elapsed time | زمان سپری‌شده | زمان گذشته |
| left out (file) | منتقل نمی‌شود؛ کنارگذاشته | ردشده، بلاک‌شده |
| quick re-check (before copying) | بررسی سریع دوباره | پیش‌بررسی |

Keep "آسیب‌پذیری", "قرنطینه", "مقصد", "نقش", "کنسول مرکزی", "ورود دومرحله‌ای" and "SIEM" as they are.
