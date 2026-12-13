# -*- coding: utf-8 -*-
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from content import SECTIONS, GLOSSARY, VERSION
from mermaid_defs import M
out = [f'''# معماری Kiosk-MAV — شمای کامل (نسخه {VERSION})

این سند اجزای کیوسک، کنسول مرکزی، ارتباط بین آن‌ها، جریان داده، شبکه، آنتی‌ویروس‌های کانتینری و بروزرسانی آفلاین را نشان می‌دهد. همه چیز از کد و مستندات همین نسخه استخراج شده است. نسخه‌ی تصویری و رنگی (روشن و تاریک، آفلاین، تک‌فایلی): [architecture-overview.html](architecture-overview.html).

> **نکته‌ی مهم:** مدیریت کانتینر در این نسخه با **Incus** است. Podman، Quadlet، رجیستری ایمیج (Zot/Harbor) و Ansible که در طرح‌های قدیمی آمده بود وجود ندارد؛ بخش ۹ و ۱۳ را ببینید.

> نمودارها با Mermaid کشیده شده‌اند و در GitHub نمایش داده می‌شوند. برای متن راست‌به‌چپ و نمودار دقیق‌تر، فایل HTML را باز کنید.

## فهرست

''']
import re, sys, os, pathlib
for s in SECTIONS:
    out.append(f'- [{s["title"]}](#{s["id"]})')
out.append('- [واژه‌نامه](#glossary)\n')
def cell(c): return c.replace('|', '\\|')
for s in SECTIONS:
    out.append(f'<a id="{s["id"]}"></a>\n\n## {s["title"]}\n')
    for p in s['intro']: out.append(p + '\n')
    if s.get('diagram'): out.append('```mermaid\n' + M[s['diagram']] + '\n```\n')
    for t in s.get('tables', []):
        if t.get('title'): out.append(f'### {t["title"]}\n')
        out.append('| ' + ' | '.join(t['head']) + ' |')
        out.append('| ' + ' | '.join(['---'] * len(t['head'])) + ' |')
        for r in t['rows']: out.append('| ' + ' | '.join(cell(c) for c in r) + ' |')
        out.append('')
    for n in s.get('notes', []): out.append(f'- {n}')
    out.append(f'\n*منبع در مخزن:* `{s["src"]}`\n')
out.append('<a id="glossary"></a>\n\n## واژه‌نامه\n')
out.append('| واژه | معنی |\n| --- | --- |')
for a, b in GLOSSARY: out.append(f'| **{a}** | {cell(b)} |')
out.append(f'\n---\n\nاین سند همراه نسخه‌ی {VERSION} نوشته شده است. هر تغییر معماری باید در همان درخواست ادغام، این فایل و `architecture-overview.html` را به‌روز کند (قانون `docs/GUIDE.md` بند ۶). هر دو فایل با `python3 scripts/architecture-overview/build.py` از یک منبع (`content.py`) ساخته می‌شوند؛ فایل‌های خروجی را دستی ویرایش نکنید.\n')
pathlib.Path(__file__).resolve().parents[2].joinpath('docs', 'ARCHITECTURE-OVERVIEW.md').write_text('\n'.join(out), encoding='utf-8')
print('docs/ARCHITECTURE-OVERVIEW.md')
