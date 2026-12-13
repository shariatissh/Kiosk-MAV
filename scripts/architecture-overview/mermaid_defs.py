# -*- coding: utf-8 -*-
M = {}
M["overview"] = '''flowchart LR
  U["کاربر + فلش USB"] -->|فقط‌خواندنی| K
  A["مدیر (مرورگر)"] -. "HTTPS 443" .-> K
  A -. "HTTPS 443" .-> C
  subgraph K["کیوسک (نقش kiosk)"]
    direction TB
    K1["صفحه کیوسک و پنل وب"] --> K2["سرویس برنامه FastAPI :8440"]
    K2 --> K3["کمک‌کار root (helperd)"]
    K2 <--> K4["آنتی‌ویروس‌ها: کانتینرهای Incus"]
  end
  subgraph C["کنسول مرکزی (نقش central)"]
    direction TB
    C1["سرویس برنامه + nginx :443 و :8443"] --- C2["CA داخلی + کلید امضا"]
    C1 --- C3["پایش و هشدار"]
    C1 --- C4["ساخت آنتی‌ویروس (Incus)"]
  end
  M["سرور بررسی فایل (نقش mav)"]
  K <-->|"mTLS TCP 8443 — کیوسک آغازگر"| C
  M <-->|"همان کانال"| C
  K --> D["مقصد: SMB / SFTP / NFS / محلی"]
  K -.-> S["SIEM"]
  C -.->|اختیاری| I["اینترنت: ClamAV، OSV، Docker Hub"]'''
M["kiosk"] = '''flowchart TB
  subgraph L1["لایه کاربر و شبکه"]
    CH["Chromium حالت کیوسک"]
    NG["nginx :443 (+ آینه ESET روی 127.0.0.1:8447)"]
  end
  subgraph L2["کاربر kiosk-mav (ProtectSystem=strict)"]
    API["FastAPI :8440 (فقط loopback)"]
    AUTH["احراز هویت: محلی، LDAP، OIDC، TOTP"]
    PIPE["خط لوله انتقال"]
    ST["مقصدها و حافظه امن"]
    AG["عامل کنسول"]
    AUD["حسابرسی زنجیره‌ی هش"]
    PS["PackScanner (kmav-shim/1)"]
  end
  subgraph L3["لایه امتیازدار"]
    H["helperd (root) — helper.sock + SO_PEERCRED"]
    T["ابزارهای root: mount، av-update، netctl، remote، engine"]
    EC["کانتینرهای Incus بدون شبکه"]
  end
  CH -->|127.0.0.1:8440| API
  NG --> API
  API --> AUTH & PIPE & AG & AUD
  PIPE --> ST
  PIPE --> PS
  PS <-->|سوکت یونیکس| EC
  API -->|عملیات نام‌دار| H --> T'''
M["console"] = '''flowchart TB
  A["مدیران :443"] --> NG
  D["دستگاه‌ها :8443 (mTLS)"] --> NG["nginx: سنجش گواهی + راز مشترک"]
  NG --> SV["kiosk-mav.service (central) 127.0.0.1:8440"]
  SV --> DA["API دستگاه‌ها"]
  SV --> AD["API مدیر"]
  SV --> PR["گروه و پروفایل (فهرست مجاز)"]
  SV --> ST["حالت مطلوب امضاشده kiosk-mav-state/1"]
  SV --> CA["CA داخلی (EC P-256)"]
  SV --> MO["پایش هر دقیقه"]
  SV --> VU["ارزیابی آسیب‌پذیری OSV"]
  SV --> PK["بسته‌ها: .kmavpack و .kmavengine"]
  SV --> CM["کانال فرمان long-poll"]
  SV --> DB[("SQLite + پوشه داده")]
  PK --> RT["helperd + Incus: engine.build"]'''
M["comms"] = '''sequenceDiagram
  autonumber
  participant D as عامل دستگاه
  participant N as nginx :8443
  participant C as سرویس کنسول
  Note over D,C: اتصال اولیه (کد یک‌بارمصرف)
  D->>N: GET /ca (بدون گواهی)
  N->>C: ...
  D->>N: POST /enroll {کد، CSR}
  N->>C: ...
  C-->>D: گواهی کلاینت + کلید امضای حالت + راز اضطراری
  Note over D,C: ورود دوره‌ای هر ۵ دقیقه
  D->>C: POST /checkin {facts}
  C-->>D: desired_serial، inventory_wanted، engines، transfer_reports
  D->>C: GET /state (فقط اگر شماره بزرگ‌تر)
  D->>C: POST /applied، /inventory، /events، /transfers، /support
  D->>C: GET /engines/:pack یا /avpacks/:engine
  Note over D,C: کانال فرمان (دستگاه آغاز می‌کند)
  D->>C: GET /commands?wait=25 (معلق می‌ماند)
  C-->>D: فرمان صف شد ← پاسخ فوری
  D->>C: POST /commands/:id {ok، result}
  C-->>D: پس از ۲۵ ثانیه خالی؛ دستگاه دوباره می‌پرسد
  Note over D,C: تمدید و خروج
  D->>C: POST /renew (کمتر از ۳۰ روز مانده)
  D->>C: POST /leave (کد اضطراری یا root)'''
M["network"] = '''flowchart LR
  AB["مرورگر مدیر"] -->|"TCP 443"| K443["کیوسک / mav: nginx 443"]
  MU["کاربر سرور mav"] -->|"TCP 443 از هر شبکه"| K443
  VV["بیننده VNC (فقط نشانی مدیر)"] -.->|"TCP 5900 هنگام جلسه"| KV["کیوسک: VNC"]
  AGT["کیوسک / mav: عامل کنسول"] ==>|"mTLS TCP 8443 — دستگاه آغازگر"| C8443["کنسول: 8443"]
  AB2["مرورگر مدیر"] -->|"TCP 443"| C443["کنسول: 443 (پنل مدیر)"]
  KO["کیوسک: اتصال‌های خروجی"] -.->|"syslog TLS 6514"| SI["SIEM"]
  KO -.->|"LDAP / OIDC"| LD["ورود سازمانی"]
  KO -->|"SMB / SFTP / NFS"| DS["مقصدها"]
  CB["کنسول: ساخت"] -.->|"فقط هنگام ساخت"| NET["اینترنت (اختیاری)"]
  K443 --> LB["127.0.0.1:8440 (loopback)"]
  CT["کانتینر آنتی‌ویروس: بدون کارت شبکه"]'''
M["transfer"] = '''flowchart LR
  G["۱ دروازه"] --> MN["۲ نصب فقط‌خواندنی"] --> PF["۳ بازبینی"] --> CP["۴ کپی به scratch + SHA-256"]
  CP --> VA["۵ اعتبارسنجی ساختار"] --> SC["۶ اسکن موازی"] --> UP["۷ بارگذاری در .inflight"] --> FN["۸ مانیفست امضاشده + ارتقای اتمی"]
  SC -. "تهدید در حالت سخت‌گیر" .-> RB["برگشت نشست + قرنطینه + هشدار SIEM"]'''
M["pipeline"] = '''flowchart TB
  subgraph CON["کنسول مرکزی"]
    I["ورودی‌ها: نصب‌کننده + لایسنس یا بانک/قواعد"] --> B["kiosk-mav-engine build :pack"]
    B --> P["incus publish + export + SHA-256"]
    P --> MF["مانیفست امضاشده (serial + 1)"]
    MF --> BN[":pack.kmavengine"]
    SCH["ساخت خودکار"] -.-> B
  end
  subgraph DEV["کیوسک یا سرور mav"]
    CK["ورود دوره‌ای: engines[] در پاسخ"] --> DL["دانلود mTLS و سنجش sha256"]
    DL --> VR["بازبینی امضا (root)"]
    VR --> CD["کانتینر نامزد کنار فعلی + آزمون EICAR"]
    CD -->|موفق| SW["current ← previous"]
    CD -->|ناموفق| KP["فعلی دوباره بالا می‌آید"]
    SW --> RB["بازگشت با یک کلیک"]
  end
  BN --> CK'''
M["container"] = '''flowchart LR
  subgraph IC["کانتینر Incus (بدون امتیاز، بدون کارت شبکه)"]
    SH["kmav-shim.service"] --> DR["درایور clamd یا command"] --> AV["بسته‌ی فروشنده: ClamAV، YARA، ESET، KESL، Defender"]
  end
  subgraph HO["میزبان"]
    SOCK["/run/kiosk-mav-engines/:pack"] --> PSC["PackScanner"]
  end
  SH <-->|"kmav-shim/1 روی سوکت (shift=true)"| SOCK'''
M["updates"] = '''flowchart LR
  V["سرور فروشنده"] --> U
  MI["آینه سازمانی"] --> U
  VC["کنسول فروشنده"] --> U
  OF["بسته آفلاین .kmavpack / .cvd"] --> U
  CE["کنسول مرکزی Kiosk-MAV"] --> U
  U["kiosk-mav-av-update (root)"] --> S1["ClamAV: slot-a / slot-b"]
  S1 --> T1["آزمون زنده EICAR"] -->|ناموفق| RB["برگشت خودکار، خروج 40"]
  U --> ES["ESET و KESL: ابزار خود فروشنده"]
  CB["ساخت کانتینر در کنسول"] -.-> AC["آنتی‌ویروس کانتینری: بسته .kmavengine"]'''
M["system"] = '''flowchart LR
  P["پنل سیستم و شبکه"] --> API["API مدیر (نقش + شبکه‌ی مدیریت)"] --> H["helperd root: فهرست ثابت OPS"]
  H --> O1["usb، av، eset، kesl"]
  H --> O2["net، sys، remote"]
  H --> O3["engine.*"]
  H --> O4["console.open: /bin/login روی PTY"]'''
