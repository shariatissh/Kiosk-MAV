/* Kiosk-MAV documents to print or keep as PDF (2.17), loaded after app.js and lists.js: the receipt of one transfer and
 * the report of a period. The browser makes the PDF ("Save as PDF"), so Persian text comes out right and searchable.
 * Server side: period_report.py. The kiosk's own screen has no printer dialog, so the buttons are not shown there. */
"use strict";

/* Prints one document: it is the only thing on paper (styles.css, @media print) and goes away afterwards. */
function printDoc(title, html) {
  $("#print-root")?.remove();
  const el = document.createElement("div");
  el.id = "print-root"; el.className = "doc"; el.innerHTML = html;
  document.body.appendChild(el);
  const before = document.title; document.title = title;  // the suggested name of the PDF file
  document.documentElement.classList.add("printing");
  const done = () => { document.title = before; document.documentElement.classList.remove("printing"); el.remove(); removeEventListener("afterprint", done); };
  addEventListener("afterprint", done);
  const imgs = [...el.querySelectorAll("img")].map((i) => (i.complete ? null : new Promise((r) => { i.onload = i.onerror = r; })));
  Promise.all(imgs).then(() => window.print());
}
const docTable = (head, rows, cls = "") => `<table class="doc-t ${cls}"><thead><tr>${head.map((h) => `<th>${esc(h)}</th>`).join("")}</tr></thead><tbody>${rows.map((r) => `<tr>${r.map((c) => `<td>${c}</td>`).join("")}</tr>`).join("")}</tbody></table>`;
function docHead(title, sub) {
  return `<header class="doc-h"><div><div class="doc-org">${esc(S.siteName || "Kiosk-MAV")}</div><h1>${esc(title)}</h1><div class="doc-sub">${sub}</div></div></header>`;
}

/* ------------------------------------------------------------------------------------- receipt of one transfer */
function printReceipt(t) {
  const check = t.kind === "check";
  const [, label] = statusInfo(t.status, t);
  const files = t.files || [];
  const eng = [...new Set((t.engines_snapshot || []).map((e) => `${e.name}${e.db_version ? ` (${e.db_version})` : ""}`))].join(L("، ", ", "));
  const kv = (rows) => `<table class="doc-kv">${rows.filter(([, v]) => v).map(([k, v]) => `<tr><th>${esc(k)}</th><td>${v}</td></tr>`).join("")}</table>`;
  const title = check ? L("گزارش بررسی حافظه", "Drive check report") : L("رسید انتقال فایل", "File transfer receipt");
  printDoc(`${title} ${t.id}`, `${docHead(title, `<span class="ltr mono">${esc(t.id)}</span>`)}
    ${kv([[L("نتیجه", "Result"), `<b>${esc(label)}</b>${t.status_message ? ` · ${esc(said(t.status_message))}` : ""}`], [L("کاربر", "User"), esc(t.username)], [L("پروژه", "Project"), check ? "" : esc(t.project_name)],
      [L("مقصد", "Destination"), check ? "" : `${esc(t.destination_name)}${t.destination_path ? `<div class="ltr mono">${esc(t.destination_path)}</div>` : ""}`],
      [L("حافظه", "Drive"), esc([t.usb_vendor, t.usb_model, t.usb_serial].filter(Boolean).join(" "))], [L("شروع و پایان", "Start and end"), esc([when(t.started_at), when(t.finished_at)].filter(Boolean).join(" ← "))],
      [L("آنتی‌ویروس‌ها", "Antivirus"), esc(eng)],
      [L("شمار فایل‌ها", "Files"), esc([L(`${num(t.total_files)} فایل`, `${t.total_files} files`), L(`${num(t.clean_files)} سالم`, `${t.clean_files} clean`), t.blocked_policy_files ? L(`${num(t.blocked_policy_files)} غیرمجاز`, `${t.blocked_policy_files} not allowed`) : "", t.infected_files ? L(`${num(t.infected_files)} آلوده یا جعلی`, `${t.infected_files} infected or disguised`) : "", bytes(t.transferred_bytes || t.total_bytes)].filter(Boolean).join(" · "))]])}
    ${files.length ? docTable([L("فایل", "File"), L("اندازه", "Size"), L("نتیجه", "Result"), "SHA-256"], files.map((x) => [`<span class="ltr" style="overflow-wrap:anywhere">${esc(x.relative_path)}</span>`, bytes(x.size_bytes), `${esc(fileStatus(x.status)[1])}${x.reason && x.status !== "clean" ? `<div class="doc-n">${esc(said(x.reason))}</div>` : ""}`, `<span class="mono ltr">${esc((x.sha256 || "").slice(0, 16))}</span>`]), "files") : ""}
    ${t.files_total > files.length ? `<p class="doc-n">${L(`${num(t.files_total - files.length)} فایل دیگر در این فهرست نیامده است.`, `${t.files_total - files.length} more files are not in this list.`)}</p>` : ""}
    ${files.length ? `<p class="doc-n">${L("از کد SHA-256 هر فایل ۱۶ نویسه اول آمده است. رسید امضاشده کامل را مدیر سیستم می‌تواند از همین انتقال دریافت کند.", "Only the first 16 characters of each SHA-256 are shown. An administrator can download the full signed receipt of this transfer.")}</p>` : ""}
    <div class="doc-sign"><div>${L("تحویل‌دهنده", "Handed over by")}</div><div>${L("تحویل‌گیرنده", "Received by")}</div></div>`);
}

/* ------------------------------------------------------------------------------------- report of a period */
function reportPeriods() {
  const [y, m] = ymd(new Date()); const out = [];
  for (let i = 0; i < 13; i++) {
    const mm = ((m - 1 - i) % 12 + 12) % 12 + 1; const yy = y + Math.floor((m - 1 - i) / 12);
    const next = mm === 12 ? fromYmd(yy + 1, 1, 1) : fromYmd(yy, mm + 1, 1);
    out.push({ since: fromYmd(yy, mm, 1), until: next, label: `${MONTHS()[mm - 1]} ${num(yy, { useGrouping: false })}${i ? "" : ` (${L("تا امروز", "so far")})`}` });
  }
  return out;
}
PAGES.report = async (box) => {
  const list = reportPeriods(); const r = S.cache.report = { i: "1", ...(S.cache.report || {}) };
  const today = new Date(); today.setHours(0, 0, 0, 0);
  box.innerHTML = `${pageHead(L("گزارش ماهانه", "Monthly report"), L("خلاصه یک ماه یا هر بازه دیگر برای مدیران و بازرسی: چه تعداد فایل آمد، چه چیزی جلویش گرفته شد و وضعیت حفاظت چطور بود.", "A month, or any other period, on one page for managers and auditors: what came in, what was stopped and the state of the protection."),
    OWN_SCREEN ? "" : `<button type="button" class="btn btn-primary" id="rp-print" disabled>${ic("download")}<span>${L("چاپ یا ذخیره PDF", "Print or save as PDF")}</span></button>`)}
    <div class="toolbar"><select class="select" id="rp-per" aria-label="${L("بازه", "Period")}">${list.map((p, i) => `<option value="${i}" ${r.i === String(i) ? "selected" : ""}>${esc(p.label)}</option>`).join("")}<option value="x" ${r.i === "x" ? "selected" : ""}>${L("از تاریخ تا تاریخ…", "Choose dates…")}</option></select></div>
    <div class="toolbar" id="rp-dates" ${r.i === "x" ? "" : "hidden"}>${dateField("rp-from", L("از", "From"), new Date(r.from || today.getTime() - 29 * 86400000))}${dateField("rp-to", L("تا پایان", "Through"), new Date(r.to || today))}<button type="button" class="btn btn-secondary" id="rp-go">${L("نشان بده", "Show")}</button></div>
    ${OWN_SCREEN ? `<div class="hint" style="margin-bottom:12px">${L("برای چاپ یا ذخیره PDF، همین صفحه را از رایانه خودتان باز کنید.", "To print or save as PDF, open this page from your own computer.")}</div>` : ""}<div id="rp-out"></div>`;
  let turn = 0;
  const load = async () => {
    const out = $("#rp-out", box), btn = $("#rp-print", box), mine = ++turn;
    let a, b, label;
    if (r.i === "x") {
      a = readDate("rp-from"); const last = readDate("rp-to"); b = new Date(last); b.setDate(b.getDate() + 1); r.from = +a; r.to = +last;
      const day = (d) => d.toLocaleDateString(locale(), { dateStyle: "long" });
      label = L(`${day(a)} تا ${day(last)}`, `${day(a)} to ${day(last)}`);
      if (b <= a) { out.innerHTML = `<div class="missing-line" role="alert">${L("روز پایان باید بعد از روز شروع باشد.", "The last day must not be before the first.")}</div>`; return; }
    } else { const p = list[Number(r.i)]; [a, b, label] = [p.since, p.until, p.label]; }
    out.innerHTML = loadingBlock("breathing", L("در حال آماده کردن گزارش…", "Preparing the report…")); if (btn) btn.disabled = true;
    try {
      const d = await api(`/api/admin/reports/period?since=${encodeURIComponent(a.toISOString())}&until=${encodeURIComponent(b.toISOString())}`);
      if (mine !== turn) return;
      const html = reportHtml(d, label);
      out.innerHTML = `<div class="card doc">${html}</div>`;
      if (btn) { btn.disabled = false; btn.onclick = () => printDoc(`${L("گزارش", "Report")} ${S.siteName || "Kiosk-MAV"} ${label}`, html); }
    } catch (ex) { if (mine === turn) { out.innerHTML = errorBlock(ex, "rp-again"); $("#rp-again", out)?.addEventListener("click", load); } }
  };
  $("#rp-per", box).addEventListener("change", (e) => { r.i = e.target.value; $("#rp-dates", box).hidden = r.i !== "x"; if (r.i !== "x") load(); });
  $("#rp-go", box).addEventListener("click", load);
  await load();
};
function reportHtml(d, label) {
  const mav = d.role === "mav", central = d.role === "central";
  const main = mav ? d.scans : d.transfers;
  const delta = (now, was) => (was ? `<div class="doc-n">${L(`دوره قبل: ${num(was)}`, `period before: ${num(was)}`)}</div>` : "");
  const kpi = (v, l, was = 0, bad = false) => `<div class="doc-k ${bad && v !== "۰" && v !== "0" ? "bad" : ""}"><b>${v}</b><span>${esc(l)}</span>${delta(0, was)}</div>`;
  const sec = (title, html) => (html ? `<section><h2>${esc(title)}</h2>${html}</section>` : "");
  const none = (t) => `<p class="doc-n">${esc(t)}</p>`;
  const cnt = (n, unit) => `${num(n)}${unit ? ` ${unit}` : ""}`;
  const people = (rows, head) => (rows?.length ? docTable([head, mav ? L("بررسی", "Scans") : L("انتقال", "Transfers"), L("فایل", "Files"), L("حجم", "Size"), L("با فایل خطرناک", "With a threat")], rows.map((x) => [esc(x.name || "—"), num(x.count), num(x.files), bytes(x.bytes), num(x.threats)])) : "");
  const S_TEXT = { completed: L("کامل شد", "Completed"), threat: L("با فایل خطرناک", "With a threat"), refused: L("توقف طبق قوانین", "Stopped by policy"), cancelled: L("لغو کاربر", "Cancelled by the user"), failed: L("ناموفق", "Failed") };
  const EV = { sign_in: L("ورود", "Sign-in"), software: L("نرم‌افزار", "Software"), quarantine: L("قرنطینه", "Quarantine"), changes: L("تغییر تنظیمات", "Changed settings") };
  const events = Object.entries(d.events || {}).flatMap(([g, acts]) => Object.entries(acts).map(([a, n]) => [esc(EV[g] || g), esc(actionName(a)), num(n)]));
  const notes = [d.partial ? L("این دوره هنوز تمام نشده است؛ عددها تا زمان تهیه گزارش‌اند.", "This period is not over; the numbers are up to the time of the report.") : "",
    d.before_retention ? L(`سوابق قدیمی‌تر از ${num(d.retention_days)} روز پاک می‌شوند، پس این گزارش بخشی از دوره را ندارد.`, `Records older than ${d.retention_days} days are deleted, so part of this period is missing.`) : ""].filter(Boolean);
  return `${docHead(L("گزارش انتقال امن فایل", "Secure file transfer report"), esc(label))}
    ${notes.map((n) => `<p class="doc-warn">${esc(n)}</p>`).join("")}
    <div class="doc-ks">${mav ? kpi(num(main.count), L("فایل بررسی‌شده", "files checked"), d.before.count) + kpi(num(main.clean), L("سالم", "clean")) + kpi(num(main.threat), L("آلوده", "infected"), d.before.threat, true) + kpi(bytes(main.bytes), L("حجم کل", "total size"))
      : kpi(num(main.count), L("انتقال", "transfers"), d.before.count) + kpi(num(main.files), L("فایل سالم رسید", "clean files delivered"), d.before.files) + kpi(bytes(main.bytes), L("حجم رسیده", "delivered")) + kpi(num(main.dangerous), L("فایل خطرناک متوقف شد", "dangerous files stopped"), d.before.dangerous, true)}</div>
    ${mav ? "" : sec(L("نتیجه انتقال‌ها", "Results of the transfers"), docTable([L("نتیجه", "Result"), L("تعداد", "Count")], [...Object.entries(S_TEXT).map(([k, l]) => [esc(l), num(main[k])]), ...(d.checks?.count ? [[esc(L("فقط بررسی، بدون انتقال", "Check only, no transfer")), cnt(d.checks.count, d.checks.infected ? `(${L(`${num(d.checks.infected)} با فایل خطرناک`, `${d.checks.infected} with a threat`)})` : "")]] : [])]))}
    ${central ? sec(L("دستگاه‌ها", "Devices"), docTable([L("دستگاه", "Device"), L("نسخه", "Version"), L("انتقال", "Transfers"), L("فایل خطرناک", "Threats"), L("قطع ارتباط", "Outages"), L("خاموشی ناگهانی و از کار افتادن", "Sudden stops and crashes")], d.devices.map((x) => [esc(x.name), `<span class="ltr">${esc(x.version)}</span>`, num(x.transfers.count), num(x.transfers.dangerous), num(x.outages), num(x.unexpected + x.crashes)]))) : ""}
    ${sec(L("فایل‌های خطرناک", "Dangerous files"), d.incidents.length ? docTable([L("زمان", "Time"), central ? L("دستگاه", "Device") : L("کاربر", "User"), mav ? L("فایل", "File") : L("پروژه", "Project"), L("حافظه", "Drive"), L("تعداد", "Files")], d.incidents.map((x) => [esc(when(x.at)), esc(central ? `${x.device}${x.user ? ` · ${x.user}` : ""}` : x.user), esc(x.kind === "check" ? L("فقط بررسی", "check only") : x.project), `<span class="ltr">${esc([x.usb, x.usb_serial].filter(Boolean).join(" "))}</span>`, num(x.files)])) : none(L("در این دوره فایل خطرناکی پیدا نشد.", "No dangerous file was found in this period.")))}
    ${sec(L("بدافزارهای پیداشده", "Malware found"), d.threats?.length ? docTable([L("نام", "Name"), L("فایل", "Files")], d.threats.map((x) => [`<span class="ltr">${esc(x.name === "?" ? L("بدون نام", "unnamed") : x.name)}</span>`, num(x.files)])) : "")}
    ${sec(L("کاربران پرکار", "Busiest users"), people(d.by_user, L("کاربر", "User")))}
    ${sec(L("مقصدها", "Destinations"), people(d.by_destination, L("مقصد", "Destination")))}
    ${sec(L("فایل‌هایی که طبق قوانین منتقل نشدند", "Files left out by policy"), d.left_out?.length ? docTable([L("نوع", "Type"), L("فایل", "Files")], d.left_out.map((x) => [x.name === "disguised" ? esc(L("جعلی", "disguised")) : `<span class="ltr">${esc(x.name)}</span>`, num(x.files)])) : "")}
    ${central ? sec(L("هشدارها", "Alerts"), d.alerts.length ? docTable([L("هشدار", "Alert"), L("تعداد", "Count")], d.alerts.map((x) => [esc(alertText({ kind: x.kind })[0]), num(x.count)])) : none(L("در این دوره هشداری نبود.", "There were no alerts in this period."))) : ""}
    ${d.quarantine ? sec(L("قرنطینه", "Quarantine"), `<p>${L(`${num(d.quarantine.added)} فایل در این دوره به قرنطینه رفت؛ الان ${num(d.quarantine.now)} فایل در قرنطینه است.`, `${d.quarantine.added} files went to quarantine in this period; ${d.quarantine.now} are there now.`)}</p>`) : ""}
    ${sec(L("آنتی‌ویروس‌ها (وضعیت امروز)", "Antivirus engines (as of today)"), d.engines?.length ? docTable([L("آنتی‌ویروس", "Engine"), L("وضعیت", "State"), L("نسخه بانک ویروس", "Database version")], d.engines.map((e) => [esc(e.name), esc(!e.enabled ? L("خاموش", "Off") : e.health === "healthy" ? L("آماده", "Ready") : L("آماده نیست", "Not ready")), `<span class="ltr">${esc(e.db_version || "—")}</span>`])) : "")}
    ${sec(L("کارهای مدیریتی و رویدادهای مهم", "Administration and important events"), events.length ? docTable([L("بخش", "Area"), L("رویداد", "Event"), L("تعداد", "Count")], events) : "")}
    <footer class="doc-n">${esc(L(`تهیه: ${when(d.made_at)}، ${d.made_by}، Kiosk-MAV ${d.version}`, `Made ${when(d.made_at)} by ${d.made_by}, Kiosk-MAV ${d.version}`))}</footer>`;
}
