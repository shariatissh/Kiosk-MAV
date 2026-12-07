"""2.7: how the admin panel shows the format list (display only; the validators decide what is accepted).

* ``GROUPS``   – the use-case families, in display order, with their formats.
* ``RISK``     – low / medium / high per format. High = a genuine file of this kind can still carry code or
                 secrets (macro documents, Access databases, PKCS#12 key bundles). Shown as a warning; the
                 admin confirms before a role gets such a format, and the change is audited.
* ``NAMES``    – what people call a format and the program that makes it, in English and Persian, so the
                 format search finds "AutoCAD", "اتوکد", "Excel" or "اکسل".
* ``PRESETS``  – role templates per kind of work. A template only ticks formats; the admin can still change
                 every tick. Templates never contain a high-risk format.
"""

from __future__ import annotations

GROUPS: dict[str, tuple[str, ...]] = {
    "photo": ("jpg", "jpeg", "png", "tif", "tiff", "heic", "heif", "avif", "webp", "bmp", "gif", "jp2", "j2k", "jxl",
              "ico", "exr"),
    "raw": ("dng", "cr2", "cr3", "nef", "nrw", "arw", "srf", "sr2", "raf", "orf", "rw2", "pef", "iiq"),
    "video": ("mp4", "mov", "m4v", "3gp", "mxf", "mkv", "avi", "mts", "m2ts", "ts", "webm", "wmv", "mpg", "mpeg",
              "vob", "dv"),
    "cinema": ("r3d", "braw", "ari", "crm", "cine", "prores", "icpf", "dpx"),
    "audio": ("wav", "aif", "aiff", "mp3", "flac", "aac", "m4a", "ogg"),
    "sidecar": ("srt", "ass", "ssa", "vtt", "sub", "xmp", "xml", "edl", "fcpxml", "cdl", "ale", "cube", "3dl", "lut",
                "drp"),
    "camera": ("bdm", "mpl", "cpi", "lrv"),
    "document": ("pdf", "rtf", "epub"),
    "office": ("docx", "dotx", "xlsx", "xltx", "xlsb", "pptx", "potx", "ppsx", "vsdx", "doc", "dot", "xls", "xlt",
               "ppt", "pot", "pps", "vsd", "odt", "ott", "ods", "ots", "odp", "otp", "odg", "docm", "xlsm", "pptm"),
    "email": ("eml", "msg", "mbox", "ics", "vcf"),
    "text": ("txt", "log", "md", "rst", "ini", "cfg", "conf", "toml", "properties", "yaml", "yml", "tex", "nfo"),
    "data": ("csv", "tsv", "json", "jsonl", "ndjson", "parquet", "avro"),
    "design": ("psd", "psb", "ai", "indd", "ttf", "otf", "woff", "woff2"),
    "cad": ("dwg", "dxf", "dwf", "step", "stp", "p21", "iges", "igs", "ifc", "stl", "obj", "3mf", "ply", "fbx", "glb",
            "gltf", "gbr", "ger", "drl", "xln"),
    "gis": ("shp", "shx", "dbf", "prj", "cpg", "kml", "kmz", "gpx", "geojson", "gpkg", "mbtiles"),
    "science": ("h5", "hdf5", "he5", "nc", "fits", "fit", "fts", "mat", "npy"),
    "medical": ("dcm", "dicom"),
    "certs": ("pem", "crt", "cer", "der", "csr", "crl", "p7b", "p7c", "p12", "pfx"),
    "it": ("pcap", "pcapng", "evtx", "sql"),
    "database": ("sqlite", "sqlite3", "mdb", "accdb"),
    # 2.7: high-risk software (only for a role with "software: approved files only"; see scanners/software.py)
    "software": ("exe", "dll", "sys", "ocx", "efi", "msi", "msp", "msix", "appx", "cab", "ps1", "psm1", "bat", "cmd",
                 "vbs", "sh", "py", "deb", "rpm", "appimage", "jar", "apk", "iso", "img", "vhd", "vhdx", "vmdk",
                 "qcow2", "ova", "bin", "hex", "fw", "rom", "cap"),
}

SOFTWARE = set(GROUPS["software"])
HIGH_RISK = {"docm", "xlsm", "pptm", "mdb", "accdb", "p12", "pfx"} | SOFTWARE
MEDIUM_RISK = (
    set(GROUPS["document"]) | set(GROUPS["office"]) | set(GROUPS["email"]) | {"sql", "sqlite", "sqlite3", "gpkg",
                                                                                "mbtiles", "npy", "psd", "psb", "ai",
                                                                                "indd", "ttf", "otf", "woff", "woff2",
                                                                                "drp", "fbx", "mat"}
) - HIGH_RISK


def risk_of(ext: str, custom: bool = False) -> str:
    if ext in HIGH_RISK:
        return "high"
    if custom or ext in MEDIUM_RISK:
        return "medium"
    return "low"


# ext -> (English name, Persian name/keywords)
NAMES: dict[str, tuple[str, str]] = {
    "jpg": ("JPEG photo", "عکس"), "png": ("PNG image", "تصویر"), "heic": ("Apple HEIC photo", "عکس آیفون"),
    "avif": ("AVIF image", "تصویر"), "jp2": ("JPEG 2000 (maps, scans)", "تصویر نقشه اسکن"),
    "exr": ("OpenEXR (VFX)", "جلوه‌های ویژه"), "dpx": ("DPX film scan", "اسکن فیلم"), "ico": ("Windows icon", "آیکون"),
    "psd": ("Adobe Photoshop", "فتوشاپ"), "psb": ("Photoshop large document", "فتوشاپ"),
    "ai": ("Adobe Illustrator", "ایلاستریتور"), "indd": ("Adobe InDesign", "ایندیزاین صفحه‌آرایی"),
    "ttf": ("TrueType font", "قلم فونت"), "otf": ("OpenType font", "قلم فونت"), "woff": ("Web font", "قلم فونت"),
    "woff2": ("Web font 2", "قلم فونت"),
    "pdf": ("PDF document", "سند پی‌دی‌اف"), "rtf": ("Rich text", "متن قالب‌دار"), "epub": ("E-book", "کتاب الکترونیکی"),
    "docx": ("Microsoft Word", "ورد"), "doc": ("Word 97-2003", "ورد قدیمی"), "dotx": ("Word template", "قالب ورد"),
    "dot": ("Word 97-2003 template", "قالب ورد"), "xlsx": ("Microsoft Excel", "اکسل"), "xls": ("Excel 97-2003", "اکسل قدیمی"),
    "xlsb": ("Excel binary workbook", "اکسل"), "xltx": ("Excel template", "قالب اکسل"), "xlt": ("Excel 97-2003 template", "قالب اکسل"),
    "pptx": ("Microsoft PowerPoint", "پاورپوینت ارائه"), "ppt": ("PowerPoint 97-2003", "پاورپوینت"),
    "potx": ("PowerPoint template", "قالب پاورپوینت"), "pot": ("PowerPoint 97-2003 template", "قالب پاورپوینت"),
    "ppsx": ("PowerPoint show", "نمایش پاورپوینت"), "pps": ("PowerPoint 97-2003 show", "نمایش پاورپوینت"),
    "vsdx": ("Microsoft Visio", "ویزیو نمودار"), "vsd": ("Visio 2003", "ویزیو"),
    "odt": ("OpenDocument text (LibreOffice)", "لیبره‌آفیس"), "ods": ("OpenDocument spreadsheet", "لیبره‌آفیس صفحه گسترده"),
    "odp": ("OpenDocument presentation", "لیبره‌آفیس ارائه"), "odg": ("OpenDocument drawing", "لیبره‌آفیس"),
    "ott": ("OpenDocument text template", "قالب"), "ots": ("OpenDocument spreadsheet template", "قالب"),
    "otp": ("OpenDocument presentation template", "قالب"),
    "docm": ("Word with macros", "ورد ماکرو"), "xlsm": ("Excel with macros", "اکسل ماکرو"),
    "pptm": ("PowerPoint with macros", "پاورپوینت ماکرو"),
    "eml": ("E-mail message", "ایمیل نامه"), "msg": ("Outlook message", "اوت‌لوک ایمیل"), "mbox": ("Mailbox", "صندوق ایمیل"),
    "ics": ("Calendar (iCalendar)", "تقویم جلسه"), "vcf": ("Contact card (vCard)", "مخاطب"),
    "md": ("Markdown", "متن"), "rst": ("reStructuredText", "متن مستندات"), "toml": ("TOML settings", "تنظیمات"),
    "properties": ("Java properties", "تنظیمات"), "log": ("Log file", "گزارش لاگ"),
    "csv": ("CSV table", "جدول"), "json": ("JSON data", "داده"), "jsonl": ("JSON lines", "داده لاگ"),
    "ndjson": ("Newline-delimited JSON", "داده"), "parquet": ("Apache Parquet", "داده تحلیلی"),
    "avro": ("Apache Avro", "داده"),
    "dwg": ("AutoCAD drawing", "اتوکد نقشه"), "dxf": ("AutoCAD DXF exchange", "اتوکد نقشه"),
    "dwf": ("Autodesk DWF", "نقشه اتودسک"), "step": ("STEP 3D model (SolidWorks, CATIA, Inventor)", "مدل سه‌بعدی سالیدورکس"),
    "stp": ("STEP 3D model", "مدل سه‌بعدی"), "p21": ("STEP Part 21", "مدل سه‌بعدی"),
    "iges": ("IGES 3D model", "مدل سه‌بعدی"), "igs": ("IGES 3D model", "مدل سه‌بعدی"),
    "ifc": ("IFC building model (BIM, Revit)", "مدل ساختمان رویت"), "stl": ("STL 3D print", "چاپ سه‌بعدی"),
    "obj": ("Wavefront OBJ 3D", "مدل سه‌بعدی"), "3mf": ("3MF 3D print", "چاپ سه‌بعدی"), "ply": ("PLY 3D scan", "اسکن سه‌بعدی"),
    "fbx": ("Autodesk FBX 3D", "مدل سه‌بعدی"), "glb": ("glTF binary 3D", "مدل سه‌بعدی"), "gltf": ("glTF 3D", "مدل سه‌بعدی"),
    "gbr": ("Gerber PCB layer", "برد مدار چاپی"), "ger": ("Gerber PCB layer", "برد مدار چاپی"),
    "drl": ("Excellon PCB drill", "سوراخ برد"), "xln": ("Excellon PCB drill", "سوراخ برد"),
    "shp": ("Shapefile geometry (ArcGIS, QGIS)", "نقشه جی‌آی‌اس"), "shx": ("Shapefile index", "نقشه"),
    "dbf": ("Shapefile attributes (dBASE)", "جدول نقشه"), "prj": ("Shapefile projection", "تصویر نقشه"),
    "cpg": ("Shapefile code page", "نقشه"), "kml": ("Google Earth KML", "گوگل ارث نقشه"),
    "kmz": ("Google Earth KMZ", "گوگل ارث نقشه"), "gpx": ("GPS track", "مسیر جی‌پی‌اس"),
    "geojson": ("GeoJSON", "نقشه"), "gpkg": ("GeoPackage", "نقشه"), "mbtiles": ("Map tiles", "کاشی نقشه"),
    "h5": ("HDF5 data", "داده علمی"), "hdf5": ("HDF5 data", "داده علمی"), "he5": ("HDF-EOS5 satellite data", "داده ماهواره"),
    "nc": ("NetCDF climate data", "داده هواشناسی"), "fits": ("FITS astronomy image", "نجوم"),
    "fit": ("FITS astronomy image", "نجوم"), "fts": ("FITS astronomy image", "نجوم"),
    "mat": ("MATLAB data", "متلب"), "npy": ("NumPy array", "پایتون داده"),
    "dcm": ("DICOM medical image", "تصویر پزشکی رادیولوژی"), "dicom": ("DICOM medical image", "تصویر پزشکی"),
    "pem": ("PEM certificate or key", "گواهی دیجیتال"), "crt": ("Certificate", "گواهی دیجیتال"),
    "cer": ("Certificate", "گواهی دیجیتال"), "der": ("DER certificate", "گواهی دیجیتال"),
    "csr": ("Certificate request", "درخواست گواهی"), "crl": ("Revocation list", "فهرست ابطال گواهی"),
    "p7b": ("Certificate chain (PKCS#7)", "زنجیره گواهی"), "p7c": ("Certificate chain (PKCS#7)", "زنجیره گواهی"),
    "p12": ("PKCS#12 key bundle", "کلید خصوصی گواهی"), "pfx": ("PFX key bundle", "کلید خصوصی گواهی"),
    "pcap": ("Network capture (Wireshark)", "ترافیک شبکه وایرشارک"), "pcapng": ("Network capture (Wireshark)", "ترافیک شبکه"),
    "evtx": ("Windows event log", "رویداد ویندوز لاگ"), "sql": ("SQL script / dump", "پایگاه داده"),
    "sqlite": ("SQLite database", "پایگاه داده"), "sqlite3": ("SQLite database", "پایگاه داده"),
    "mdb": ("Microsoft Access", "اکسس پایگاه داده"), "accdb": ("Microsoft Access", "اکسس پایگاه داده"),
    "exe": ("Windows program / installer", "برنامه نصب ویندوز"), "dll": ("Windows library", "کتابخانه ویندوز"),
    "sys": ("Windows driver", "درایور ویندوز"), "ocx": ("ActiveX control", "کنترل ویندوز"),
    "efi": ("UEFI program", "یو‌ای‌اف‌آی"), "msi": ("Windows Installer", "نصب ویندوز"),
    "msp": ("Windows Installer patch", "وصله ویندوز"), "msix": ("Windows app package", "بسته نرم‌افزار ویندوز"),
    "appx": ("Windows app package", "بسته نرم‌افزار ویندوز"), "cab": ("Windows cabinet / update", "به‌روزرسانی ویندوز"),
    "ps1": ("PowerShell script", "پاورشل اسکریپت"), "psm1": ("PowerShell module", "پاورشل"),
    "bat": ("Batch script", "اسکریپت ویندوز"), "cmd": ("Batch script", "اسکریپت ویندوز"),
    "vbs": ("VBScript", "اسکریپت"), "sh": ("Shell script", "اسکریپت لینوکس"), "py": ("Python script", "پایتون اسکریپت"),
    "deb": ("Debian/Ubuntu package", "بسته لینوکس اوبونتو"), "rpm": ("Red Hat package", "بسته لینوکس"),
    "appimage": ("Linux AppImage", "برنامه لینوکس"), "jar": ("Java program", "جاوا برنامه"),
    "apk": ("Android app", "برنامه اندروید"), "iso": ("Disc image", "ایمیج دیسک"),
    "img": ("Raw disk image", "ایمیج دیسک"), "vhd": ("Virtual disk (Hyper-V)", "دیسک مجازی"),
    "vhdx": ("Virtual disk (Hyper-V)", "دیسک مجازی"), "vmdk": ("Virtual disk (VMware)", "دیسک مجازی وی‌ام‌ور"),
    "qcow2": ("Virtual disk (QEMU/KVM)", "دیسک مجازی"), "ova": ("Virtual appliance", "ماشین مجازی"),
    "bin": ("Firmware / binary image", "فرم‌ور سفت‌افزار"), "hex": ("Firmware (Intel HEX)", "فرم‌ور"),
    "fw": ("Firmware", "فرم‌ور سفت‌افزار"), "rom": ("Firmware ROM", "فرم‌ور"), "cap": ("UEFI capsule update", "به‌روزرسانی بایوس"),
}

_BASIC_IMAGES = ("jpg", "jpeg", "png", "gif", "bmp", "webp", "heic", "heif", "tif", "tiff")
_OFFICE_SAFE = tuple(e for e in GROUPS["office"] if e not in HIGH_RISK)

# id -> (Persian name, English name, formats)
PRESETS: dict[str, tuple[str, str, tuple[str, ...]]] = {
    "media": ("رسانه (عکس، فیلم، صدا)", "Media (photo, video, audio)",
              GROUPS["photo"] + GROUPS["raw"] + GROUPS["video"] + GROUPS["cinema"] + GROUPS["audio"]
              + GROUPS["sidecar"] + GROUPS["camera"]),
    "office": ("کارهای اداری", "Office work",
               GROUPS["document"] + _OFFICE_SAFE + ("eml", "msg", "ics", "vcf") + GROUPS["text"] + ("csv", "tsv", "json")
               + _BASIC_IMAGES),
    "engineering": ("مهندسی و نقشه‌کشی", "Engineering and CAD",
                    GROUPS["cad"] + ("pdf",) + _OFFICE_SAFE + GROUPS["text"] + ("csv", "tsv", "json", "xml")
                    + _BASIC_IMAGES),
    "gis": ("نقشه و جی‌آی‌اس", "Maps and GIS",
            GROUPS["gis"] + ("tif", "tiff", "jp2", "jpg", "jpeg", "png", "pdf", "csv", "json", "xml", "txt")
            + ("xlsx", "xls", "docx")),
    "it": ("فناوری اطلاعات و پشتیبانی", "IT and operations",
           GROUPS["it"] + GROUPS["text"] + GROUPS["data"] + ("xml", "pdf", "docx", "xlsx", "png", "jpg", "jpeg")
           + tuple(e for e in GROUPS["certs"] if e not in HIGH_RISK) + ("sqlite", "sqlite3")),
    "research": ("پژوهش و داده‌های علمی", "Research and science",
                 GROUPS["science"] + GROUPS["data"] + GROUPS["text"] + ("pdf", "docx", "xlsx", "pptx", "odt", "ods")
                 + _BASIC_IMAGES),
    "medical": ("پزشکی", "Medical",
                GROUPS["medical"] + ("jpg", "jpeg", "png", "tif", "tiff", "jp2", "j2k", "pdf", "docx", "xlsx", "csv",
                                     "txt", "mp4", "avi")),
}
