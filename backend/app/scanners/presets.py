"""Built-in No-Code Antivirus Presets for the Kiosk-MAV Admin Panel.

2.8.5: the engine settings standard (docs/ENGINE-SETTINGS.md). Every engine's settings sheet has the same two parts:

* **Base settings** (``BASE_SETTINGS``), identical for every engine, in the same order, kept on the engine row itself
  (not in ``config``): name, on/off, role (required / advisory), time limit per file, largest file it checks and what
  happens to a bigger one, oldest database allowed, and the update source where the engine has more than one.
  A preset never defines these again as its own fields.
* **Engine settings**: the preset's ``fields``. Each field has ``label`` and ``label_fa`` (and ``hint``/``hint_fa``
  when it needs one). Fields that are rarely changed carry ``advanced: True`` and are shown under a collapsed
  "Advanced settings"; ``show_if: {key: [values]}`` hides a field that does not apply (e.g. the TCP port when ClamAV
  uses its socket). ``check_standard()`` enforces this and a test runs it on every preset.
"""

from __future__ import annotations

from typing import Any

# the base settings every engine has, in the order the sheet shows them (ScannerEngine columns, see router.py)
BASE_SETTINGS: tuple[str, ...] = ("name", "enabled", "required", "timeout_seconds", "max_file_size_mb",
                                  "oversize_policy", "max_db_age_hours", "update_source")
FIELD_TYPES = {"text", "number", "boolean", "select", "password", "list", "int_list"}

ENGINE_PRESETS: dict[str, dict[str, Any]] = {
    "kesl": {
        "engine_type": "kesl",
        "label": "Kaspersky Endpoint Security for Linux (KESL)",
        "label_fa": "کسپرسکی سازمانی لینوکس (KESL)",
        "category": "native",
        "description": "Enterprise Kaspersky Linux scanner using kesl-control. Supports unlimited large video files and KSC managed updates.",
        "defaults": {
            "max_file_size_mb": 0,
            "oversize_policy": "skip_with_log",
            "timeout_seconds": 600,
            "max_db_age_hours": 72,
            "required": True,
            "config": {
                "binary_path": "/opt/kaspersky/kesl/bin/kesl-control",

                "scan_action": "Skip",
            },
        },
        "fields": [
            {"key": "binary_path", "label": "kesl-control path", "label_fa": "مسیر برنامه kesl-control", "type": "text",
             "default": "/opt/kaspersky/kesl/bin/kesl-control", "advanced": True,
             "hint": "Change only if Kaspersky is installed somewhere else.", "hint_fa": "فقط اگر کسپرسکی جای دیگری نصب شده عوض کنید."},
        ],
    },
    "clamav": {
        "engine_type": "clamav",
        "label": "ClamAV Daemon (clamd / clamdscan)",
        "label_fa": "ClamAV (رایگان و متن‌باز)",
        "category": "native",
        "description": "Open-source multi-threaded AV daemon. Recommended max file size 2048 MB (ClamAV internal limit); larger videos are scanned by KESL + ffprobe.",
        "defaults": {
            "max_file_size_mb": 2048,
            "oversize_policy": "skip_with_log",
            "timeout_seconds": 300,
            "max_db_age_hours": 72,
            "required": True,
            "config": {
                "mode": "socket",
                "socket_path": "/var/run/clamav/clamd.ctl",
                "tcp_host": "127.0.0.1",
                "tcp_port": 3310,
                "binary_path": "/usr/bin/clamdscan",
                "db_dir": "/var/lib/clamav",
            },
        },
        "fields": [
            {"key": "mode", "label": "How Kiosk-MAV talks to ClamAV", "label_fa": "روش ارتباط با ClamAV", "type": "select",
             "options": ["socket", "tcp", "cli"], "default": "socket",
             "option_labels": {"socket": ["سوکت محلی clamd (پیشنهادی)", "Local clamd socket (recommended)"],
                               "tcp": ["clamd روی شبکه (TCP)", "clamd over the network (TCP)"],
                               "cli": ["برنامه clamdscan", "The clamdscan program"]}},
            {"key": "socket_path", "label": "clamd socket", "label_fa": "مسیر سوکت clamd", "type": "text",
             "default": "/var/run/clamav/clamd.ctl", "show_if": {"mode": ["socket"]}, "advanced": True},
            {"key": "tcp_host", "label": "clamd server address", "label_fa": "نشانی سرور clamd", "type": "text", "default": "127.0.0.1",
             "show_if": {"mode": ["tcp"]}},
            {"key": "tcp_port", "label": "clamd port", "label_fa": "درگاه (پورت) clamd", "type": "number", "default": 3310,
             "show_if": {"mode": ["tcp"]}},
            {"key": "binary_path", "label": "clamdscan program", "label_fa": "مسیر برنامه clamdscan", "type": "text",
             "default": "/usr/bin/clamdscan", "show_if": {"mode": ["cli"]}, "advanced": True},
            {"key": "db_dir", "label": "ClamAV database folder", "label_fa": "پوشه بانک ویروس ClamAV", "type": "text",
             "default": "/var/lib/clamav", "advanced": True},
        ],
    },
    "yara": {
        "engine_type": "yara",
        "label": "YARA Custom Rules Engine",
        "label_fa": "YARA (قانون‌های شناسایی اختصاصی سازمان)",
        "category": "native",
        "description": "Scans files (or head+tail chunks on giant videos) against all .yar/.yara rules in a configured directory.",
        "defaults": {
            "max_file_size_mb": 0,
            "oversize_policy": "skip_with_log",
            "timeout_seconds": 120,
            "max_db_age_hours": 0,
            "required": False,
            "config": {
                "binary_path": "/usr/bin/yara",
                "rules_dir": "/etc/kiosk-mav/yara",
                "large_file_head_tail_mb": 32,
            },
        },
        "fields": [
            {"key": "rules_dir", "label": "Rules folder (.yar / .yara)", "label_fa": "پوشه قانون‌ها (‎.yar و ‎.yara)", "type": "text",
             "default": "/etc/kiosk-mav/yara"},
            {"key": "large_file_head_tail_mb", "label": "Files over 512 MB: MB checked at the start and at the end",
             "label_fa": "فایل‌های بزرگ‌تر از ۵۱۲ مگابایت: چند مگابایت از ابتدا و انتها بررسی شود", "type": "number", "default": 32,
             "advanced": True},
            {"key": "binary_path", "label": "yara program", "label_fa": "مسیر برنامه yara", "type": "text", "default": "/usr/bin/yara",
             "advanced": True},
        ],
    },
    "icap": {
        "engine_type": "icap",
        "label": "ICAP Enterprise AV Appliance (RFC 3507)",
        "label_fa": "سرور آنتی‌ویروس شبکه‌ای (ICAP)",
        "category": "network",
        "description": "Connects to any ICAP-compatible AV appliance (Kaspersky KWTS, Symantec, ESET ICAP, Sophos ICAP, C-ICAP).",
        "defaults": {
            "max_file_size_mb": 1024,
            "oversize_policy": "skip_with_log",
            "timeout_seconds": 300,
            "max_db_age_hours": 0,
            "required": False,
            "config": {
                "host": "127.0.0.1",
                "port": 1344,
                "service": "avscan",
                "preview_bytes": 1024,
            },
        },
        "fields": [
            {"key": "host", "label": "ICAP server address", "label_fa": "نشانی سرور ICAP", "type": "text", "default": "127.0.0.1"},
            {"key": "port", "label": "ICAP port", "label_fa": "درگاه (پورت) ICAP", "type": "number", "default": 1344},
            {"key": "service", "label": "ICAP service (e.g. avscan, srv_clamav)", "label_fa": "نام سرویس ICAP (مثلاً avscan یا srv_clamav)",
             "type": "text", "default": "avscan"},
            {"key": "preview_bytes", "label": "Preview size (bytes)", "label_fa": "اندازه پیش‌نمایش (بایت)", "type": "number", "default": 1024,
             "advanced": True},
        ],
    },
    "rest": {
        "engine_type": "rest",
        "label": "REST API / Sandbox Scanner",
        "label_fa": "آنتی‌ویروس تحت شبکه با API (REST)",
        "category": "network",
        "description": "Uploads file via HTTP multipart POST to an internal AV gateway (MetaDefender Core, ClamAV-REST, custom sandbox).",
        "defaults": {
            "max_file_size_mb": 512,
            "oversize_policy": "skip_with_log",
            "timeout_seconds": 180,
            "max_db_age_hours": 0,
            "required": False,
            "config": {
                "scan_url": "http://127.0.0.1:8080/scan",
                "health_url": "http://127.0.0.1:8080/health",
                "file_field": "file",
                "auth_header_name": "Authorization",
                "auth_header_value": "",
                "infected_json_key": "infected",
                "threat_json_key": "threat",
                "verify_tls": True,
            },
        },
        "fields": [
            {"key": "scan_url", "label": "Scan address (POST)", "label_fa": "نشانی بررسی فایل (POST)", "type": "text",
             "default": "http://127.0.0.1:8080/scan"},
            {"key": "health_url", "label": "Health address (GET)", "label_fa": "نشانی بررسی سلامت (GET)", "type": "text",
             "default": "http://127.0.0.1:8080/health"},
            {"key": "auth_header_value", "label": "Access key / token", "label_fa": "کلید یا توکن دسترسی", "type": "password", "default": ""},
            {"key": "verify_tls", "label": "Check the server's TLS certificate", "label_fa": "بررسی گواهی TLS سرور", "type": "boolean",
             "default": True},
            {"key": "auth_header_name", "label": "Header that carries the key", "label_fa": "نام سرآیندی که کلید را می‌برد", "type": "text",
             "default": "Authorization", "advanced": True},
            {"key": "file_field", "label": "Form field of the file", "label_fa": "نام فیلد فایل در فرم", "type": "text", "default": "file",
             "advanced": True},
            {"key": "infected_json_key", "label": "Answer field that says “infected” (true/false)", "label_fa": "فیلد پاسخ که «آلوده» را می‌گوید (true/false)",
             "type": "text", "default": "infected", "advanced": True},
            {"key": "threat_json_key", "label": "Answer field with the threat name", "label_fa": "فیلد پاسخ با نام تهدید", "type": "text",
             "default": "threat", "advanced": True},
        ],
    },
    "mdatp": {
        "engine_type": "mdatp",
        "label": "Microsoft Defender for Endpoint (Linux)",
        "label_fa": "مایکروسافت دیفندر لینوکس (MDATP)",
        "category": "preset_cli",
        "description": "Microsoft Defender for Endpoint CLI scanner on Ubuntu.",
        "defaults": {
            "max_file_size_mb": 0,
            "oversize_policy": "skip_with_log",
            "timeout_seconds": 300,
            "max_db_age_hours": 72,
            "required": False,
            "config": {
                "binary_path": "/usr/bin/mdatp",
                "args": ["scan", "custom", "--path", "{file_path}"],
                "clean_exit_codes": [0],
                "infected_exit_codes": [2],
                "threat_regex": r"Threat\s*:\s*(.+)",
                "health_args": ["health", "--field", "healthy"],
            },
        },
        "fields": [
            {"key": "binary_path", "label": "mdatp path", "label_fa": "مسیر برنامه mdatp", "type": "text", "default": "/usr/bin/mdatp",
             "advanced": True},
        ],
    },
    # 2.8.2: native driver (eset_scanner.py) for current ESET for Linux versions (8.x-13.x); report-only scans
    "eset": {
        "engine_type": "eset",
        "label": "ESET for Linux (Server Security / Endpoint Antivirus)",
        "label_fa": "ESET لینوکس (Server Security یا Endpoint Antivirus)",
        "category": "native",
        "description": "ESET Server Security (efs) or ESET Endpoint Antivirus (eea) for Linux 8.x-13.x, scanned with ESET's own "
                       "command-line scanner in report-only mode: ESET never deletes or moves a file, Kiosk-MAV quarantines and reports. "
                       "Licence, detection-engine age and the real-time-protection exclusion of the kiosk work area are checked.",
        "description_fa": "ESET Server Security یا ESET Endpoint Antivirus نسخه ۸ تا ۱۳ لینوکس، با اسکنر خط فرمان خود ESET و فقط در حالت گزارش: "
                          "ESET هیچ فایلی را پاک یا جابه‌جا نمی‌کند و قرنطینه و گزارش با Kiosk-MAV است. فعال بودن مجوز، تاریخ بانک ویروس و "
                          "مستثنا بودن محل کار کیوسک از محافظت بلادرنگ ESET هم بررسی می‌شود.",
        "defaults": {
            "max_file_size_mb": 0,
            "oversize_policy": "skip_with_log",
            "timeout_seconds": 600,
            "max_db_age_hours": 72,
            "required": True,
            "config": {
                "binary_path": "auto",
                "scan_archives": True,
                "max_archive_level": 10,
                "max_archive_file_mb": 0,
                "archive_timeout_seconds": 0,
                "max_object_mb": 0,
                "scan_sfx": True,
                "scan_runtime_packers": True,
                "scan_email_files": True,
                "scan_mailboxes": False,
                "heuristics": True,
                "advanced_heuristics": True,
                "detect_unwanted": False,
                "detect_unsafe": False,
                "detect_suspicious": True,
                "unscanned_action": "error",
                "require_rtp_exclusions": True,
            },
        },
        "fields": [
            {"key": "binary_path", "label": "ESET product", "label_fa": "محصول ESET", "type": "select",
             "options": ["auto", "/opt/eset/efs/sbin/cls/cls", "/opt/eset/eea/sbin/cls/cls"], "default": "auto",
             "option_labels": {"auto": ["خودکار (هر کدام نصب است)", "Automatic (whichever is installed)"],
                               "/opt/eset/efs/sbin/cls/cls": ["ESET Server Security (efs)", "ESET Server Security (efs)"],
                               "/opt/eset/eea/sbin/cls/cls": ["ESET Endpoint Antivirus (eea)", "ESET Endpoint Antivirus (eea)"]}},
            {"key": "scan_archives", "label": "Scan inside archives (zip, rar, 7z…)", "label_fa": "بررسی داخل فایل‌های فشرده (zip، rar، 7z و…)",
             "type": "boolean", "default": True},
            {"key": "max_archive_level", "advanced": True, "show_if": {"scan_archives": [True]}, "label": "Archives inside archives: how many levels deep", "label_fa": "فایل فشرده داخل فایل فشرده: تا چند لایه",
             "type": "number", "default": 10, "hint": "0 = ESET default", "hint_fa": "۰ یعنی پیش‌فرض ESET"},
            {"key": "max_archive_file_mb", "advanced": True, "show_if": {"scan_archives": [True]}, "label": "Largest file inside an archive that is scanned (MB)", "label_fa": "بزرگ‌ترین فایل داخل فایل فشرده که بررسی می‌شود (مگابایت)",
             "type": "number", "default": 0, "hint": "0 = ESET default", "hint_fa": "۰ یعنی پیش‌فرض ESET"},
            {"key": "archive_timeout_seconds", "advanced": True, "show_if": {"scan_archives": [True]}, "label": "Time limit for one archive (seconds)", "label_fa": "مهلت بررسی هر فایل فشرده (ثانیه)",
             "type": "number", "default": 0, "hint": "0 = no limit", "hint_fa": "۰ یعنی بدون محدودیت"},
            {"key": "max_object_mb", "advanced": True, "label": "Largest file ESET scans (MB)", "label_fa": "بزرگ‌ترین فایلی که ESET بررسی می‌کند (مگابایت)",
             "type": "number", "default": 0, "hint": "0 = no limit. A bigger file is not scanned and is rejected (see “When ESET cannot scan a file”).",
             "hint_fa": "۰ یعنی بدون محدودیت. فایل بزرگ‌تر بررسی نمی‌شود و رد می‌شود (بند «وقتی ESET نتوانست فایلی را بررسی کند»)."},
            {"key": "scan_sfx", "advanced": True, "label": "Self-extracting archives", "label_fa": "فایل‌های فشرده خوداجرا (SFX)", "type": "boolean", "default": True},
            {"key": "scan_runtime_packers", "advanced": True, "label": "Runtime packers (packed programs)", "label_fa": "برنامه‌های فشرده‌شده (Runtime packer)", "type": "boolean", "default": True},
            {"key": "scan_email_files", "advanced": True, "label": "Email files (.eml, .msg)", "label_fa": "فایل‌های ایمیل (‎.eml و ‎.msg)", "type": "boolean", "default": True},
            {"key": "scan_mailboxes", "advanced": True, "label": "Mailboxes (mbox)", "label_fa": "صندوق‌های ایمیل (mbox)", "type": "boolean", "default": False},
            {"key": "heuristics", "advanced": True, "label": "Heuristics", "label_fa": "تحلیل رفتاری (Heuristics)", "type": "boolean", "default": True},
            {"key": "advanced_heuristics", "advanced": True, "label": "Advanced heuristics", "label_fa": "تحلیل رفتاری پیشرفته", "type": "boolean", "default": True},
            {"key": "detect_unwanted", "label": "Detect potentially unwanted applications (PUA)", "label_fa": "شناسایی برنامه‌های احتمالاً ناخواسته (PUA)",
             "type": "boolean", "default": False},
            {"key": "detect_unsafe", "label": "Detect potentially unsafe applications (remote-control and hacking tools)", "label_fa": "شناسایی برنامه‌های احتمالاً ناامن (ابزارهای کنترل از راه دور و نفوذ)",
             "type": "boolean", "default": False},
            {"key": "detect_suspicious", "advanced": True, "label": "Detect suspicious applications", "label_fa": "شناسایی برنامه‌های مشکوک", "type": "boolean", "default": True},
            {"key": "unscanned_action", "label": "When ESET cannot scan a file (password-protected archive, too big…)", "label_fa": "وقتی ESET نتوانست فایلی را بررسی کند (فایل فشرده رمزدار، بیش از حد بزرگ و…)",
             "type": "select", "options": ["error", "infected"], "default": "error",
             "option_labels": {"error": ["خطای بررسی: فایل منتقل نمی‌شود", "Scan error: the file is not transferred"],
                               "infected": ["مثل فایل آلوده: فایل قرنطینه می‌شود", "Treat as infected: the file is quarantined"]}},
            {"key": "require_rtp_exclusions", "label": "Require the kiosk work area to be excluded from ESET real-time protection",
             "label_fa": "الزام مستثنا بودن محل کار کیوسک از محافظت بلادرنگ ESET", "type": "boolean", "default": True,
             "hint": "Otherwise ESET deletes files before Kiosk-MAV can scan, quarantine and report them.",
             "hint_fa": "وگرنه ESET فایل‌ها را پیش از آنکه Kiosk-MAV بررسی، قرنطینه و گزارش کند پاک می‌کند."},
        ],
    },
    "sophos": {
        "engine_type": "sophos",
        "label": "Sophos Protection for Linux (avscanner)",
        "label_fa": "سوفوس لینوکس (Sophos)",
        "category": "preset_cli",
        "description": "Sophos Linux on-demand CLI scanner.",
        "defaults": {
            "max_file_size_mb": 0,
            "oversize_policy": "skip_with_log",
            "timeout_seconds": 300,
            "max_db_age_hours": 72,
            "required": False,
            "config": {
                "binary_path": "/usr/local/bin/avscanner",
                "args": ["{file_path}"],
                "clean_exit_codes": [0],
                "infected_exit_codes": [3],
                "threat_regex": r"Detected\s+'([^']+)'",
                "health_args": ["--version"],
            },
        },
        "fields": [
            {"key": "binary_path", "label": "avscanner path", "label_fa": "مسیر برنامه avscanner", "type": "text",
             "default": "/usr/local/bin/avscanner", "advanced": True},
        ],
    },
    "bitdefender": {
        "engine_type": "bitdefender",
        "label": "Bitdefender GravityZone / bdscan",
        "label_fa": "بیت‌دیفندر لینوکس (Bitdefender)",
        "category": "preset_cli",
        "description": "Bitdefender Linux CLI scanner.",
        "defaults": {
            "max_file_size_mb": 0,
            "oversize_policy": "skip_with_log",
            "timeout_seconds": 300,
            "max_db_age_hours": 72,
            "required": False,
            "config": {
                "binary_path": "/opt/bitdefender-security-tools/bin/bduitool",
                "args": ["scan", "{file_path}"],
                "clean_exit_codes": [0],
                "infected_exit_codes": [1],
                "threat_regex": r"infected:\s*(.+)",
                "health_args": ["--version"],
            },
        },
        "fields": [
            {"key": "binary_path", "label": "Bitdefender program path", "label_fa": "مسیر برنامه بیت‌دیفندر", "type": "text",
             "default": "/opt/bitdefender-security-tools/bin/bduitool", "advanced": True},
        ],
    },
    "custom_cli": {
        "engine_type": "custom_cli",
        "label": "Custom Linux CLI Antivirus (No-Code Builder)",
        "label_fa": "آنتی‌ویروس سفارشی لینوکس (بدون کدنویسی)",
        "category": "custom",
        "description": "Integrate ANY Linux CLI antivirus safely via parameterized binary path, arguments, exit codes, and threat regex (shell=False).",
        "defaults": {
            "max_file_size_mb": 0,
            "oversize_policy": "skip_with_log",
            "timeout_seconds": 300,
            "max_db_age_hours": 0,
            "required": False,
            "config": {
                "binary_path": "/usr/bin/my-av-scanner",
                "args": ["--scan", "{file_path}"],
                "clean_exit_codes": [0],
                "infected_exit_codes": [1],
                "threat_regex": r"(?:FOUND|INFECTED|Threat)[:\s]+(.+)",
                "health_args": ["--version"],
            },
        },
        "fields": [
            {"key": "binary_path", "label": "Full program path (e.g. /usr/bin/… or /opt/…)", "label_fa": "مسیر کامل برنامه (مثلاً ‎/usr/bin/…‎ یا ‎/opt/…‎)",
             "type": "text", "default": "/usr/bin/my-av-scanner"},
            {"key": "args", "label": "Arguments (comma-separated, must include {file_path})", "label_fa": "آرگومان‌ها (با ویرگول جدا شوند و باید {file_path} داشته باشند)",
             "type": "list", "default": ["--scan", "{file_path}"]},
            {"key": "clean_exit_codes", "label": "Exit codes for a clean file (e.g. 0)", "label_fa": "کدهای خروج برای فایل سالم (مثلاً 0)",
             "type": "int_list", "default": [0]},
            {"key": "infected_exit_codes", "label": "Exit codes for an infected file (e.g. 1)", "label_fa": "کدهای خروج برای فایل آلوده (مثلاً 1)",
             "type": "int_list", "default": [1]},
            {"key": "threat_regex", "label": "Pattern that finds the threat name (optional)", "label_fa": "الگوی پیدا کردن نام تهدید (اختیاری)",
             "type": "text", "default": r"(?:FOUND|INFECTED|Threat)[:\s]+(.+)", "advanced": True},
            {"key": "health_args", "label": "Arguments for the health check (optional)", "label_fa": "آرگومان‌های بررسی سلامت (اختیاری)",
             "type": "list", "default": ["--version"], "advanced": True},
        ],
    },
}


ENGINE_PRESETS["pack"] = {
    "engine_type": "pack",
    "label": "Engine Pack (signed engine + database, host or container)",
    "label_fa": "بسته آنتی‌ویروس (آنتی‌ویروس و بانک ویروس امضاشده، روی همین دستگاه یا در کانتینر)",
    "category": "pack",
    "description": "An antivirus engine delivered as a signed Engine Pack (2.6). It runs separated from the kiosk "
                   "application and is reached only through its socket; a crashed or unsigned pack is an error.",
    "defaults": {
        "max_file_size_mb": 0,
        "oversize_policy": "skip_with_log",
        "timeout_seconds": 300,
        "max_db_age_hours": 72,
        "required": True,
        "config": {"pack_id": "", "runtime": "container"},
    },
    "fields": [
        {"key": "pack_id", "label": "Engine Pack", "label_fa": "بسته آنتی‌ویروس", "type": "select", "options": [], "default": ""},
        {"key": "runtime", "label": "Where it runs", "label_fa": "محل اجرا", "type": "select", "options": ["container", "host"],
         "default": "container", "option_labels": {"container": ["کانتینر جدا (پیشنهادی)", "Separate container (recommended)"],
                                                   "host": ["روی همین دستگاه", "On this device"]}},
    ],
}


def check_standard(preset: dict[str, Any]) -> list[str]:
    """The engine settings standard (module docstring, docs/ENGINE-SETTINGS.md): problems of one preset, [] if none."""
    out = []
    keys = set()
    for f in preset.get("fields", []):
        k = f.get("key", "")
        if k in keys:
            out.append(f"{k}: defined twice")
        keys.add(k)
        if k in BASE_SETTINGS or k in ("timeout", "max_size_mb", "required", "enabled"):
            out.append(f"{k}: is a base setting; it must not be an engine field")
        if not f.get("label") or not f.get("label_fa"):
            out.append(f"{k}: needs label and label_fa")
        if bool(f.get("hint")) != bool(f.get("hint_fa")):
            out.append(f"{k}: hint and hint_fa go together")
        if f.get("type") not in FIELD_TYPES:
            out.append(f"{k}: unknown type {f.get('type')}")
        if f.get("type") == "select" and f.get("option_labels"):
            missing = [o for o in f.get("options", []) if o not in f["option_labels"]]
            if missing:
                out.append(f"{k}: option_labels missing for {missing}")
    for f in preset.get("fields", []):
        for dep in (f.get("show_if") or {}):
            if dep not in keys:
                out.append(f"{f['key']}: show_if refers to unknown field {dep}")
    if preset.get("fields") and all(f.get("advanced") for f in preset["fields"]) and preset["engine_type"] not in (
            "kesl", "mdatp", "sophos", "bitdefender"):
        out.append("every field is advanced: keep at least the ones an administrator sets up front")
    if not preset.get("label_fa") or not (preset.get("description") or "").strip():
        out.append("preset needs label_fa and a description")
    return out


def list_presets() -> list[dict[str, Any]]:
    """2.6: the Engine Pack choice is offered only when a signed pack is installed on this kiosk, with the
    installed packs as its options (a pack cannot be typed in by hand)."""
    from backend.app.enginepack.contract import list_installed

    out = []
    for p in ENGINE_PRESETS.values():
        if p["engine_type"] == "pack":
            try:
                ids = [x.pack_id for x in list_installed() if x.verified]
            except Exception:
                ids = []
            if not ids:
                continue
            p = {**p, "fields": [{**f, "options": ids, "default": ids[0]} if f["key"] == "pack_id" else f for f in p["fields"]]}
        out.append(p)
    return out
