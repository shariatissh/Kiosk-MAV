M = {}
M["overview"] = '''flowchart LR
  U["کاربر + فلش USB"] -->|فقط‌خواندنی| K
  A["مدیر (مرورگر)"] -. "HTTPS 443" .-> K
  A -. "HTTPS 443" .-> C
  subgraph K["کیوسک (نقش kiosk)"]
    direction TB
    K1["صفحه کیوسک و پنل وب"] --> K2["سرویس برنامه FastAPI :8440"]
    K2 --> K3["برنامه‌ی دسترسی کامل (helperd)"]
    K2 <--> K4["آنتی‌ویروس‌ها: کانتینرهای Incus"]
  end
  subgraph C["کنسول مرکزی (نقش central)"]
    direction TB
    C1["سرویس برنامه + nginx :443 و :8443"] --- C2["گواهی‌ساز داخلی + کلید امضا"]
    C1 --- C3["پایش و هشدار"]
    C1 --- C4["ساخت آنتی‌ویروس (Incus)"]
  end
  M["سرور بررسی فایل (نقش mav)"]
  K <-->|"اتصال امن دوطرفه TCP 8443 — کیوسک شروع می‌کند"| C
  M <-->|"همان کانال"| C
  K --> D["مقصد: SMB / SFTP / NFS / محلی"]
  K -.-> S["SIEM"]
  C -.->|اختیاری| I["اینترنت: ClamAV، OSV، Docker Hub"]'''
M["kiosk"] = '''flowchart TB
  subgraph L1["لایه کاربر و شبکه"]
    CH["Chromium حالت کیوسک"]
    NG["nginx :443 (+ آینه ESET روی 127.0.0.1:8447)"]
  end
  subgraph L2["برنامه‌ی اصلی با کاربر کم‌دسترسی"]
    API["FastAPI :8440 (فقط loopback)"]
    AUTH["احراز هویت: محلی، LDAP، OIDC، TOTP"]
    PIPE["مراحل انتقال"]
    ST["مقصدها و حافظه امن"]
    AG["برنامه‌ی ارتباط با کنسول"]
    AUD["سوابق دست‌کاری‌ناپذیر"]
    PS["رابط کیوسک با آنتی‌ویروس"]
  end
  subgraph L3["لایه‌ی دسترسی کامل"]
    H["helperd (دسترسی کامل) — فقط کارهای مجاز"]
    T["ابزارهای دسترسی کامل: mount، av-update، netctl، remote، engine"]
    EC["کانتینرهای Incus بدون شبکه"]
  end
  CH -->|127.0.0.1:8440| API
  NG --> API
  API --> AUTH & PIPE & AG & AUD
  PIPE --> ST
  PIPE --> PS
  PS <-->|کانال داخلی| EC
  API -->|کار مجاز| H --> T'''
M["console"] = '''flowchart TB
  A["مدیران :443"] --> NG
  D["دستگاه‌ها :8443 (mTLS)"] --> NG["nginx: سنجش گواهی"]
  NG --> SV["kiosk-mav.service (central) 127.0.0.1:8440"]
  SV --> DA["بخش دستگاه‌ها"]
  SV --> AD["بخش مدیر"]
  SV --> PR["گروه و تنظیمات گروه (فهرست مجاز)"]
  SV --> ST["تنظیمات امضاشده‌ی دستگاه (kiosk-mav-state/1)"]
  SV --> CA["گواهی‌ساز داخلی (CA)"]
  SV --> MO["پایش هر دقیقه"]
  SV --> VU["آسیب‌پذیری نرم‌افزارها (OSV)"]
  SV --> PK["بسته‌ها: .kmavpack و .kmavengine"]
  SV --> CM["فرمان به دستگاه (درخواست منتظرمانده)"]
  SV --> DB[("SQLite + پوشه داده")]
  PK --> RT["برنامه‌ی دسترسی کامل + Incus: ساخت"]'''
M["comms"] = '''sequenceDiagram
  autonumber
  participant D as برنامه‌ی ارتباط دستگاه
  participant N as nginx :8443
  participant C as سرویس کنسول
  Note over D,C: اتصال اولیه (کد یک‌بارمصرف)
  D->>N: GET /ca (بدون گواهی)
  N->>C: ...
  D->>N: POST /enroll {کد، CSR}
  N->>C: ...
  C-->>D: گواهی دستگاه + کلید امضا + رمز اضطراری
  Note over D,C: ارتباط دوره‌ای هر ۵ دقیقه
  D->>C: POST /checkin {facts}
  C-->>D: شماره‌ی تنظیمات، درخواست فهرست نرم‌افزار، آنتی‌ویروس‌های تازه، گزارش انتقال
  D->>C: GET /state (تنظیمات امضاشده، فقط اگر شماره بزرگ‌تر)
  D->>C: POST /applied، /inventory، /events، /transfers، /support
  D->>C: GET /engines/:pack یا /avpacks/:engine
  Note over D,C: فرمان به دستگاه (دستگاه شروع می‌کند)
  D->>C: GET /commands?wait=25 (منتظر می‌ماند)
  C-->>D: فرمان رسید ← جواب فوری
  D->>C: POST /commands/:id {ok، result}
  C-->>D: پس از ۲۵ ثانیه جواب خالی؛ دستگاه دوباره می‌پرسد
  Note over D,C: تمدید و خروج
  D->>C: POST /renew (کمتر از ۳۰ روز مانده)
  D->>C: POST /leave (کد اضطراری یا مدیر سیستم)'''
M["network"] = '''flowchart LR
  AB["مرورگر مدیر"] -->|"TCP 443"| K443["کیوسک / mav: nginx 443"]
  MU["کاربر سرور mav"] -->|"TCP 443 از هر شبکه"| K443
  VV["برنامه‌ی VNC مدیر (فقط نشانی مدیر)"] -.->|"TCP 5900 هنگام جلسه"| KV["کیوسک: VNC"]
  AGT["کیوسک / mav: برنامه‌ی ارتباط با کنسول"] ==>|"mTLS TCP 8443 — دستگاه آغازگر"| C8443["کنسول: 8443"]
  AB2["مرورگر مدیر"] -->|"TCP 443"| C443["کنسول: 443 (پنل مدیر)"]
  KO["کیوسک: ارتباط‌های خروجی"] -.->|"syslog TLS 6514"| SI["SIEM"]
  KO -.->|"LDAP / OIDC"| LD["ورود سازمانی"]
  KO -->|"SMB / SFTP / NFS"| DS["مقصدها"]
  CB["کنسول: ساخت"] -.->|"فقط هنگام ساخت"| NET["اینترنت (اختیاری)"]
  K443 --> LB["127.0.0.1:8440 (فقط از خود دستگاه)"]
  CT["کانتینر آنتی‌ویروس: بدون کارت شبکه"]'''
M["transfer"] = '''flowchart LR
  G["۱ شرط شروع"] --> MN["۲ وصل کردن فلش"] --> PF["۳ بررسی سریع اولیه"] --> CP["۴ کپی موقت + اثر انگشت فایل"]
  CP --> VA["۵ بررسی ساختار فایل"] --> SC["۶ بررسی با آنتی‌ویروس‌ها"] --> UP["۷ ارسال به مقصد (.inflight)"] --> FN["۸ فهرست امضاشده + جابه‌جایی یک‌جا"]
  SC -. "بدافزار در حالت سخت‌گیر" .-> RB["لغو انتقال + قرنطینه + هشدار SIEM"]'''
M["pipeline"] = '''flowchart TB
  subgraph CON["کنسول مرکزی"]
    I["ورودی‌ها: نصب‌کننده + مجوز یا بانک/قواعد"] --> B["kiosk-mav-engine build :pack"]
    B --> P["incus publish + export + SHA-256"]
    P --> MF["فهرست امضاشده (شماره‌ی نسخه + 1)"]
    MF --> BN[":pack.kmavengine"]
    SCH["ساخت خودکار"] -.-> B
  end
  subgraph DEV["کیوسک یا سرور mav"]
    CK["ورود دوره‌ای: engines[] در پاسخ"] --> DL["دانلود با اتصال امن و سنجش اثر انگشت"]
    DL --> VR["بررسی امضا (دسترسی کامل)"]
    VR --> CD["کانتینر جدید کنار فعلی + آزمایش EICAR"]
    CD -->|موفق| SW["جدید می‌شود «فعلی»"]
    CD -->|ناموفق| KP["فعلی دوباره روشن می‌شود"]
    SW --> RB["برگشت با یک کلیک"]
  end
  BN --> CK'''
M["container"] = '''flowchart LR
  subgraph IC["کانتینر Incus (بدون دسترسی ویژه، بدون کارت شبکه)"]
    SH["kmav-shim.service (رابط آنتی‌ویروس)"] --> DR["روش clamd یا خط فرمان"] --> AV["بسته‌ی فروشنده: ClamAV، YARA، ESET، KESL، Defender"]
  end
  subgraph HO["میزبان"]
    SOCK["/run/kiosk-mav-engines/:pack"] --> PSC["PackScanner"]
  end
  SH <-->|"رابط آنتی‌ویروس روی کانال داخلی"| SOCK'''
M["updates"] = '''flowchart LR
  V["سرور شرکت سازنده"] --> U
  MI["سرور داخلی سازمان (آینه)"] --> U
  VC["کنسول شرکت سازنده"] --> U
  OF["بسته آفلاین .kmavpack / .cvd"] --> U
  CE["کنسول مرکزی Kiosk-MAV"] --> U
  U["kiosk-mav-av-update (root)"] --> S1["ClamAV: slot-a / slot-b"]
  S1 --> T1["آزمایش زنده EICAR"] -->|ناموفق| RB["برگشت خودکار، خروج 40"]
  U --> ES["ESET و KESL: ابزار خود شرکت سازنده"]
  CB["ساخت کانتینر در کنسول"] -.-> AC["آنتی‌ویروس کانتینری: بسته .kmavengine"]'''
M["system"] = '''flowchart LR
  P["پنل سیستم و شبکه"] --> API["بخش مدیر (نقش + شبکه‌ی مدیریت)"] --> H["helperd (دسترسی کامل): فهرست ثابت OPS"]
  H --> O1["usb، av، eset، kesl"]
  H --> O2["net، sys، remote"]
  H --> O3["engine.*"]
  H --> O4["console.open: ورود لینوکس روی ترمینال تازه"]'''
