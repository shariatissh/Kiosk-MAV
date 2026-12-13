# -*- coding: utf-8 -*-
import re, html, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from content import SECTIONS, GLOSSARY, VERSION
import diagrams
D = dict((k, f()) for k, f in diagrams.ALL)
import base64, pathlib
ROOT = pathlib.Path(__file__).resolve().parents[2]
def _face(w, name):
    b = base64.b64encode((ROOT / 'frontend/vendor/fonts' / name).read_bytes()).decode()
    return '@font-face{font-family:Vazirmatn;font-weight:%d;font-display:swap;src:url(data:font/woff2;base64,%s) format("woff2")}' % (w, b)
fonts = '\n'.join(_face(w, n) for w, n in ((400, 'Vazirmatn-Regular.woff2'), (500, 'Vazirmatn-Medium.woff2'), (700, 'Vazirmatn-Bold.woff2')))

def inline(t):
    t = html.escape(t, quote=False)
    t = re.sub(r'\*\*(.+?)\*\*', r'<b>\1</b>', t)
    t = re.sub(r'`([^`]+)`', r'<code>\1</code>', t)
    return t

def table(t):
    h = ''
    if t.get('title'): h += f'<h3>{inline(t["title"])}</h3>'
    h += '<div class="tw"><table><thead><tr>' + ''.join(f'<th>{inline(c)}</th>' for c in t['head']) + '</tr></thead><tbody>'
    for r in t['rows']:
        h += '<tr>' + ''.join(f'<td>{inline(c)}</td>' for c in r) + '</tr>'
    return h + '</tbody></table></div>'

body = ''
nav = ''
for s in SECTIONS:
    nav += f'<a href="#{s["id"]}">{html.escape(s["title"].split(". ",1)[1])}</a>'
    body += f'<section id="{s["id"]}"><h2>{html.escape(s["title"])}</h2>'
    for p in s['intro']: body += f'<p>{inline(p)}</p>'
    if s.get('diagram'): body += f'<figure>{D[s["diagram"]]}</figure>'
    for t in s.get('tables', []): body += table(t)
    if s.get('notes'):
        body += '<ul class="notes">' + ''.join(f'<li>{inline(n)}</li>' for n in s['notes']) + '</ul>'
    body += f'<p class="src">منبع در مخزن: <span class="ltr">{html.escape(s["src"])}</span></p></section>'
gl = '<div class="tw"><table><tbody>' + ''.join(f'<tr><td><b>{inline(a)}</b></td><td>{inline(b)}</td></tr>' for a, b in GLOSSARY) + '</tbody></table></div>'

css = r'''
:root{--bg:#f5f7fb;--surface:#fff;--surface2:#eef2f9;--line:#dfe5ef;--text:#0f1b2d;--muted:#56637a;--accent:#2563eb;--accent-soft:#e3ecfe;
 --blue:#2563eb;--blue-s:#e3ecfe;--green:#15803d;--green-s:#dcf5e5;--amber:#b45309;--amber-s:#fdf0d9;--violet:#6d28d9;--violet-s:#ede5fd;--teal:#0f766e;--teal-s:#d8f3ef;--red:#be123c;--red-s:#fde4ea;--gray:#64748b;--gray-s:#f1f4f9;
 --shadow:0 1px 2px rgba(15,27,45,.06),0 8px 24px rgba(15,27,45,.06)}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#0b1220;--surface:#121c31;--surface2:#18233b;--line:#24314d;--text:#e7edf7;--muted:#a3b0c6;--accent:#5b8cff;--accent-soft:#1a2a4f;
 --blue:#7aa2ff;--blue-s:#1a2a4f;--green:#4ade80;--green-s:#123323;--amber:#fbbf24;--amber-s:#3a2a0d;--violet:#a78bfa;--violet-s:#251a45;--teal:#2dd4bf;--teal-s:#0e2f2c;--red:#fb7185;--red-s:#3d1420;--gray:#94a3b8;--gray-s:#1a2438;--shadow:0 1px 2px rgba(0,0,0,.3),0 8px 24px rgba(0,0,0,.25)}}
:root[data-theme=dark]{--bg:#0b1220;--surface:#121c31;--surface2:#18233b;--line:#24314d;--text:#e7edf7;--muted:#a3b0c6;--accent:#5b8cff;--accent-soft:#1a2a4f;
 --blue:#7aa2ff;--blue-s:#1a2a4f;--green:#4ade80;--green-s:#123323;--amber:#fbbf24;--amber-s:#3a2a0d;--violet:#a78bfa;--violet-s:#251a45;--teal:#2dd4bf;--teal-s:#0e2f2c;--red:#fb7185;--red-s:#3d1420;--gray:#94a3b8;--gray-s:#1a2438;--shadow:0 1px 2px rgba(0,0,0,.3),0 8px 24px rgba(0,0,0,.25)}
*{box-sizing:border-box}html{scroll-behavior:smooth;scroll-padding-top:76px}
body{margin:0;background:var(--bg);color:var(--text);font:400 16px/1.95 Vazirmatn,Tahoma,sans-serif}
.wrap{max-width:1180px;margin:0 auto;padding:0 16px}@media(min-width:720px){.wrap{padding:0 28px}}
code{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.84em;background:var(--surface2);border:1px solid var(--line);padding:.05em .4em;border-radius:6px;direction:ltr;unicode-bidi:isolate;white-space:nowrap}
.ltr{direction:ltr;unicode-bidi:isolate;display:inline-block}
.nav{position:sticky;top:0;z-index:50;background:color-mix(in srgb,var(--bg) 84%,transparent);backdrop-filter:blur(14px);border-bottom:1px solid var(--line)}
.nav .wrap{display:flex;align-items:center;gap:12px;height:58px}
.nav b{white-space:nowrap}.links{display:flex;gap:2px;overflow-x:auto;margin-inline-start:auto;scrollbar-width:none}.links::-webkit-scrollbar{display:none}
.links a{color:var(--muted);font-size:13px;padding:5px 10px;border-radius:9px;white-space:nowrap;text-decoration:none}.links a:hover{color:var(--accent);background:var(--accent-soft)}
.tbtn{flex:none;width:38px;height:38px;border-radius:11px;border:1px solid var(--line);background:var(--surface);color:var(--text);cursor:pointer;font-size:17px}
.hero{padding:44px 0 26px;background:radial-gradient(1000px 420px at 85% -10%,var(--accent-soft),transparent 60%)}
.hero h1{font-size:clamp(26px,4.4vw,42px);line-height:1.5;margin:0 0 8px}.hero p{color:var(--muted);max-width:820px;margin:.3em 0}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px}.chip{border:1px solid var(--line);background:var(--surface);border-radius:99px;padding:2px 12px;font-size:13px;color:var(--muted)}
section{margin:34px 0;padding:22px 20px;background:var(--surface);border:1px solid var(--line);border-radius:18px;box-shadow:var(--shadow)}
h2{margin:0 0 8px;font-size:24px;line-height:1.6}h3{margin:20px 0 6px;font-size:17px}
p{margin:.55em 0}.src{font-size:12.5px;color:var(--muted);margin-top:14px}
figure{margin:16px 0;padding:10px;background:var(--bg);border:1px solid var(--line);border-radius:14px;overflow-x:auto}
.dg{width:100%;min-width:760px;height:auto;display:block;font-family:Vazirmatn,Tahoma,sans-serif}
.tw{overflow-x:auto;margin:12px 0}table{border-collapse:collapse;width:100%;font-size:14.5px;line-height:1.8}
th,td{padding:8px 12px;border-bottom:1px solid var(--line);text-align:start;vertical-align:top}th{background:var(--surface2);font-weight:700;white-space:nowrap}
tbody tr:hover{background:var(--surface2)}
.notes{margin:12px 0 0;padding:0;list-style:none;display:grid;gap:8px}.notes li{background:var(--surface2);border-inline-start:4px solid var(--accent);border-radius:10px;padding:8px 14px;font-size:14.5px}
.note-key{background:var(--amber-s);border:1px solid var(--amber);border-radius:12px;padding:10px 16px;margin:14px 0;font-size:15px}
footer{padding:30px 0 60px;color:var(--muted);font-size:13px}
/* diagram theme */
.bx{stroke-width:1.6}.t1{font-weight:700;font-size:14.5px;fill:var(--text)}.t2{font-size:12.5px;fill:var(--muted)}.t3{font-size:11.5px;fill:var(--muted)}
.tl{font-size:12px;fill:var(--text);font-weight:500;paint-order:stroke;stroke:var(--bg);stroke-width:4px;stroke-linejoin:round}
.tg{font-size:13px;font-weight:700}.tp{font-size:12.5px;font-weight:700;fill:var(--accent)}.ph{fill:var(--accent-soft)}
.lf{stroke:var(--line);stroke-width:2;stroke-dasharray:4 4}
.grp{fill:none;stroke-width:1.4;stroke-dasharray:3 5}
.c-blue{fill:var(--blue-s);stroke:var(--blue)}.c-green{fill:var(--green-s);stroke:var(--green)}.c-amber{fill:var(--amber-s);stroke:var(--amber)}.c-violet{fill:var(--violet-s);stroke:var(--violet)}.c-teal{fill:var(--teal-s);stroke:var(--teal)}.c-red{fill:var(--red-s);stroke:var(--red)}.c-gray{fill:var(--gray-s);stroke:var(--gray)}
.g-blue{stroke:var(--blue)}.g-green{stroke:var(--green)}.g-amber{stroke:var(--amber)}.g-red{stroke:var(--red)}.g-gray{stroke:var(--gray)}
.g-bluet{fill:var(--blue)}.g-greent{fill:var(--green)}.g-ambert{fill:var(--amber)}.g-redt{fill:var(--red)}.g-grayt{fill:var(--gray)}
.tg{stroke:none}
.ar{stroke-width:2}.a-gray{stroke:var(--gray)}.a-blue{stroke:var(--blue)}.a-green{stroke:var(--green)}.a-amber{stroke:var(--amber)}.a-violet{stroke:var(--violet)}.a-teal{stroke:var(--teal)}.a-red{stroke:var(--red)}
.m-gray{fill:var(--gray)}.m-blue{fill:var(--blue)}.m-green{fill:var(--green)}.m-amber{fill:var(--amber)}.m-violet{fill:var(--violet)}.m-teal{fill:var(--teal)}.m-red{fill:var(--red)}
.legend{display:flex;flex-wrap:wrap;gap:12px;font-size:13px;color:var(--muted);margin:8px 0}.legend i{display:inline-block;width:12px;height:12px;border-radius:4px;margin-inline-end:6px;vertical-align:-1px;border:1.5px solid}
@media print{.nav{display:none}section{break-inside:avoid-page;box-shadow:none}}
'''
js = '''(function(){var r=document.documentElement,k="kmav-arch-theme";try{var t=localStorage.getItem(k);if(t)r.setAttribute("data-theme",t)}catch(e){}
document.getElementById("tg").addEventListener("click",function(){var d=r.getAttribute("data-theme")||(matchMedia("(prefers-color-scheme:dark)").matches?"dark":"light");var n=d==="dark"?"light":"dark";r.setAttribute("data-theme",n);try{localStorage.setItem(k,n)}catch(e){}})})();'''

legend = ('<div class="legend"><span><i style="background:var(--blue-s);border-color:var(--blue)"></i>کیوسک / وب</span><span><i style="background:var(--green-s);border-color:var(--green)"></i>کنسول</span>'
 '<span><i style="background:var(--amber-s);border-color:var(--amber)"></i>لایه‌ی root</span><span><i style="background:var(--red-s);border-color:var(--red)"></i>آنتی‌ویروس</span>'
 '<span><i style="background:var(--violet-s);border-color:var(--violet)"></i>ارتباط با کنسول / mav</span><span><i style="background:var(--teal-s);border-color:var(--teal)"></i>مقصد</span>'
 '<span>خط‌چین = اختیاری یا فقط هنگام نیاز</span></div>')

doc = f'''<!DOCTYPE html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>معماری Kiosk-MAV نسخه {VERSION}</title><style>{fonts}{css}</style></head><body>
<header class="nav"><div class="wrap"><b>معماری Kiosk-MAV</b><nav class="links">{nav}<a href="#glossary">واژه‌نامه</a></nav><button class="tbtn" id="tg" type="button" aria-label="تغییر پوسته">◐</button></div></header>
<div class="hero"><div class="wrap"><h1>شمای کامل معماری Kiosk-MAV</h1>
<p>اجزای کیوسک، کنسول مرکزی، ارتباط بین آن‌ها، جریان داده، شبکه، آنتی‌ویروس‌های کانتینری و بروزرسانی آفلاین؛ همه از کد و مستندات واقعی مخزن همین نسخه استخراج شده است.</p>
<div class="chips"><span class="chip">نسخه‌ی پوشش‌داده‌شده: <span class="ltr">{VERSION}</span></span><span class="chip">مستقل و آفلاین</span><span class="chip">روشن و تاریک</span></div>
<div class="note-key"><b>یک نکته‌ی مهم:</b> مدیریت کانتینر در این نسخه با <b>Incus</b> است. Podman، رجیستری ایمیج و Ansible که در طرح‌های قدیمی آمده بود وجود ندارد (بخش ۹ و ۱۳).</div>
{legend}</div></div>
<main class="wrap">{body}
<section id="glossary"><h2>واژه‌نامه</h2>{gl}</section></main>
<footer><div class="wrap">این سند همراه نسخه‌ی <span class="ltr">{VERSION}</span> نوشته شده است. با هر تغییر معماری باید در همان درخواست ادغام به‌روز شود (<span class="ltr">python3 scripts/architecture-overview/build.py</span>).</div></footer>
<script>{js}</script></body></html>'''
(ROOT / 'docs' / 'architecture-overview.html').write_text(doc, encoding='utf-8')
print('docs/architecture-overview.html', len(doc))
