/* Kiosk-MAV report lists (2.17), loaded after app.js.
 *
 * Every report (transfers, file checks, events, quarantine, alerts, device events) is the same kind of screen: search,
 * one filter, a period, pages of 100 rows and a CSV file with all matching rows. ``listBlock`` is that screen once;
 * the pages below say only what is different. The server side is backend/app/listing.py. */
"use strict";

/* ------------------------------------------------------------------------------------- dates */
const PERSIAN_DATE = new Intl.DateTimeFormat("en-US-u-ca-persian-nu-latn", { year: "numeric", month: "numeric", day: "numeric", timeZone: "UTC" });
function jalali(d) {
  const p = Object.fromEntries(PERSIAN_DATE.formatToParts(new Date(Date.UTC(d.getFullYear(), d.getMonth(), d.getDate()))).map((x) => [x.type, x.value]));
  return [Number(p.year), Number(p.month), Number(p.day)];
}
/* The local midnight a Persian date starts at, or null for a day the month does not have. */
function fromJalali(y, m, day) {
  const guess = new Date(y + 621, 2, 21 + (m <= 7 ? (m - 1) * 31 : 186 + (m - 7) * 30) + day - 1);
  for (const shift of [0, -1, 1, -2, 2]) {
    const d = new Date(guess.getFullYear(), guess.getMonth(), guess.getDate() + shift);
    const [yy, mm, dd] = jalali(d);
    if (yy === y && mm === m && dd === day) return d;
  }
  return null;
}
const MONTHS = () => (S.lang === "fa" ? ["فروردین", "اردیبهشت", "خرداد", "تیر", "مرداد", "شهریور", "مهر", "آبان", "آذر", "دی", "بهمن", "اسفند"]
  : ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"]);
const ymd = (d) => (S.lang === "fa" ? jalali(d) : [d.getFullYear(), d.getMonth() + 1, d.getDate()]);
const fromYmd = (y, m, d) => (S.lang === "fa" ? fromJalali(y, m, d) : (() => { const x = new Date(y, m - 1, d); return x.getMonth() === m - 1 ? x : null; })());
/* Day, month and year in the calendar of the page's language: no typing, so it works on the kiosk's touch screen too. */
function dateField(id, label, d) {
  const [y, m, day] = ymd(d); const now = ymd(new Date())[0];
  const opt = (v, t, on) => `<option value="${v}" ${on ? "selected" : ""}>${t}</option>`;
  const plain = (n) => num(n, { useGrouping: false });
  return `<span class="date-field" id="${id}" role="group" aria-label="${esc(label)}"><span class="small muted">${esc(label)}</span>
    <select class="select" data-d aria-label="${esc(label)}: ${L("روز", "day")}">${Array.from({ length: 31 }, (_, i) => opt(i + 1, plain(i + 1), i + 1 === day)).join("")}</select>
    <select class="select" data-m aria-label="${esc(label)}: ${L("ماه", "month")}">${MONTHS().map((t, i) => opt(i + 1, t, i + 1 === m)).join("")}</select>
    <select class="select" data-y aria-label="${esc(label)}: ${L("سال", "year")}">${Array.from({ length: 11 }, (_, i) => opt(now - i, plain(now - i), now - i === y)).join("")}</select></span>`;
}
/* The chosen day; a day the month does not have (31 in a 30-day month) becomes the month's last day. */
function readDate(id) {
  const g = (k) => Number($(`#${id} [data-${k}]`).value);
  for (let day = g("d"); day > 0; day--) { const d = fromYmd(g("y"), g("m"), day); if (d) return d; }
  return new Date();
}

/* ------------------------------------------------------------------------------------- the list screen */
const PERIODS = () => [[1, L("۲۴ ساعت گذشته", "Last 24 hours")], [7, L("۷ روز گذشته", "Last 7 days")], [30, L("۳۰ روز گذشته", "Last 30 days")], [90, L("۹۰ روز گذشته", "Last 90 days")], [365, L("یک سال گذشته", "Last year")], [0, L("همه زمان‌ها", "Any time")], [-1, L("از تاریخ تا تاریخ…", "Choose dates…")]];
const PAGE_ROWS = 100;
/* o = { key: where the filters are kept, url, search: placeholder or "", filters: [[value, label]…], days: first period,
 *       params(f) → the query of this list, count(n) → "n transfers", draw(rows) → html, bind(host, rows), csv: file name } */
function listBlock(o) {
  const f = S.cache[o.key] = { q: "", st: "", days: o.days ?? 30, from: null, to: null, page: 0, ...(S.cache[o.key] || {}) };
  const today = new Date(); today.setHours(0, 0, 0, 0);
  const query = () => {
    const p = { ...o.params(f) };
    if (f.days > 0) p.since = new Date(Date.now() - f.days * 86400000).toISOString();
    if (f.days < 0) { p.since = new Date(f.from).toISOString(); const end = new Date(f.to); end.setDate(end.getDate() + 1); p.until = end.toISOString(); }
    return p;
  };
  const html = `<div class="toolbar">
      ${o.search ? `<input class="input search" type="search" id="ls-q" aria-label="${L("جستجو", "Search")}" placeholder="${esc(o.search)}" value="${esc(f.q)}" />` : ""}
      ${o.filters ? `<select class="select" id="ls-st" aria-label="${L("نتیجه", "Filter")}">${o.filters.map(([v, l]) => `<option value="${v}" ${f.st === v ? "selected" : ""}>${esc(l)}</option>`).join("")}</select>` : ""}
      <select class="select" id="ls-days" aria-label="${L("بازه زمانی", "Period")}">${PERIODS().map(([v, l]) => `<option value="${v}" ${f.days === v ? "selected" : ""}>${l}</option>`).join("")}</select>
      ${o.csv ? `<button type="button" class="btn btn-secondary" id="ls-csv">${ic("download", "ic-sm")}<span>${L("خروجی CSV", "Export CSV")}</span></button>` : ""}
      <span class="count" id="ls-count" role="status"></span></div>
    <div class="toolbar" id="ls-dates" ${f.days < 0 ? "" : "hidden"}>${dateField("ls-from", L("از", "From"), new Date(f.from || today.getTime() - 6 * 86400000))}${dateField("ls-to", L("تا پایان", "Through"), new Date(f.to || today))}</div>
    <div id="ls-host">${loadingBlock("breathing", L("در حال بارگذاری…", "Loading…"))}</div>`;
  const bind = (box) => {
    const host = $("#ls-host", box);
    let turn = 0;
    const load = async () => {
      const mine = ++turn; // an answer that comes after a newer question is dropped
      host.setAttribute("aria-busy", "true");
      try {
        const r = await api(`${o.url}${o.url.includes("?") ? "&" : "?"}${qs({ ...query(), limit: PAGE_ROWS, offset: f.page * PAGE_ROWS })}`, { paged: true });
        if (mine !== turn || !host.isConnected) return;
        if (!r.rows.length && f.page && r.total) { f.page = 0; load(); return; }
        const pages = Math.ceil(r.total / PAGE_ROWS);
        $("#ls-count", box).textContent = o.count(r.total);
        host.innerHTML = (r.rows.length ? o.draw(r.rows, r.data) : `<div class="card">${o.empty && !f.q && !f.st ? o.empty(r.data) : emptyState("search", L("چیزی پیدا نشد", "Nothing found"), L("بازه زمانی را بزرگ‌تر کنید یا جستجو و فیلتر را بردارید.", "Choose a longer period, or clear the search and the filter."))}</div>`)
          + (pages > 1 ? `<nav class="pager" aria-label="${L("صفحه‌ها", "Pages")}"><button type="button" class="btn btn-secondary btn-sm" data-pg="-1" ${f.page ? "" : "disabled"}>${ic("chev-right", "ic-sm flip")}<span>${L("قبلی", "Previous")}</span></button>
            <span class="small">${L(`صفحه ${num(f.page + 1)} از ${num(pages)}`, `Page ${f.page + 1} of ${num(pages)}`)}</span>
            <button type="button" class="btn btn-secondary btn-sm" data-pg="1" ${f.page + 1 < pages ? "" : "disabled"}><span>${L("بعدی", "Next")}</span>${ic("chev-left", "ic-sm flip")}</button></nav>` : "");
        startOrbs(host);
        $$("[data-pg]", host).forEach((b) => b.addEventListener("click", () => { f.page += Number(b.dataset.pg); load().then(() => box.scrollIntoView({ block: "start" })); }));
        if (o.bind) o.bind(host, r.rows, load);
      } catch (err) {
        if (mine !== turn || !host.isConnected) return;
        host.innerHTML = errorBlock(err, "ls-retry");
        $("#ls-retry", host).addEventListener("click", load);
      } finally { host.removeAttribute("aria-busy"); }
    };
    const again = () => { f.page = 0; return load(); };
    let timer;
    $("#ls-q", box)?.addEventListener("input", (e) => { clearTimeout(timer); timer = setTimeout(() => { f.q = e.target.value.trim(); again(); }, 350); });
    $("#ls-st", box)?.addEventListener("change", (e) => { f.st = e.target.value; again(); });
    const dates = () => { f.from = readDate("ls-from").getTime(); f.to = readDate("ls-to").getTime(); if (f.to < f.from) [f.from, f.to] = [f.to, f.from]; };
    $("#ls-days", box).addEventListener("change", (e) => { f.days = Number(e.target.value); $("#ls-dates", box).hidden = f.days >= 0; if (f.days < 0) dates(); again(); });
    $("#ls-dates", box).addEventListener("change", () => { dates(); again(); });
    $("#ls-csv", box)?.addEventListener("click", (e) => busy(e.currentTarget, L("در حال آماده‌سازی…", "Preparing…"), async () => {
      try { await downloadCsv(`${o.url}${o.url.includes("?") ? "&" : "?"}${qs({ ...query(), format: "csv" })}`, o.csv); } catch (err) { toast(err.message, "err"); }
    }));
    startOrbs(host);
    return load();
  };
  return { html, bind };
}
async function listPage(box, head, o) {
  const b = listBlock(o);
  box.innerHTML = head + b.html;
  await b.bind(box);
}

/* ------------------------------------------------------------------------------------- transfers */
const TX_FILTERS = () => [["", L("همه نتیجه‌ها", "All results")], ["completed", L("انجام‌شده", "Completed")], ["threat", L("با فایل خطرناک", "With a threat")], ["aborted_policy", L("توقف طبق قوانین", "Stopped by policy")], ["failed", L("ناموفق", "Failed")], ["aborted_user", L("لغو شده", "Cancelled")], ["check", L("فقط بررسی، بدون انتقال", "Check only, no transfer")]];
const transferList = (mine) => ({
  key: mine ? "myTxF" : "txF", url: "/api/transfers", days: mine ? 90 : 30, filters: TX_FILTERS(), csv: "kiosk-mav-transfers.csv",
  search: mine ? L("پروژه، مقصد یا کد پیگیری…", "Project, destination or ID…") : L("پروژه، کاربر، مقصد، حافظه یا کد…", "Project, user, destination, drive or ID…"),
  params: (f) => ({ mine: mine || "", search: f.q, status: f.st }),
  count: (n) => L(`${num(n)} مورد`, `${num(n)} item(s)`),
  draw: (rows) => transferRows(rows, mine), bind: (host) => bindTransferRows(host),
  empty: () => emptyState("history", L("در این بازه انتقالی نیست", "No transfers in this period")),
});
PAGES.transfers = (box) => listPage(box, pageHead(L("انتقال‌ها", "Transfers"), L("همه انتقال‌ها و بررسی‌ها، با رسید و نتیجه تک‌تک فایل‌ها.", "Every transfer and check, with its receipt and the result for each file.")), transferList(false));

/* ------------------------------------------------------------------------------------- file checks */
function scanResultRows(list) {
  return `<div class="group">${(list || []).map((x) => `<div class="item"><span class="item-icon ${x.verdict === "clean" ? "ok" : x.verdict === "infected" ? "err" : "warn"}">${ic(x.verdict === "clean" ? "check" : "alert", "ic-sm")}</span>
    <div class="grow"><div class="item-title">${esc(x.engine_name)}</div><div class="item-sub">${esc([ftEngLabel(x.verdict), x.threat_name, x.duration_ms != null ? ftSecs(x.duration_ms) : ""].filter(Boolean).join(" · "))}</div>
      ${x.details && x.verdict !== "clean" ? `<details class="small"><summary class="muted" style="cursor:pointer">${L("جزئیات فنی", "Technical details")}</summary><div dir="auto" style="overflow-wrap:anywhere">${esc(said(x.details).slice(0, 600))}</div></details>` : ""}</div></div>`).join("")
    || `<div class="item no-icon"><div class="grow muted">${L("هیچ آنتی‌ویروسی این فایل را بررسی نکرده.", "No engine checked this file.")}</div></div>`}</div>`;
}
PAGES.scanlogs = (box) => listPage(box, pageHead(L("بررسی فایل‌ها", "File checks"), L("همه فایل‌های بررسی‌شده، با نظر تک‌تک آنتی‌ویروس‌ها درباره هر کدام.", "Every file with each engine's verdict.")), {
  key: "scanF", url: "/api/admin/scan-logs", csv: "kiosk-mav-file-checks.csv",
  search: L("نام فایل، کاربر، پروژه، ویروس یا SHA-256…", "File name, user, project, threat or SHA-256…"),
  filters: [["", L("همه نتیجه‌ها", "All results")], ...["clean", "infected", "spoofed", "blocked_policy", "held_approval", "scan_error", "error"].map((s) => [s, fileStatus(s)[1]])],
  params: (f) => ({ search: f.q, status: f.st }), count: (n) => L(`${num(n)} فایل`, `${num(n)} files`),
  empty: () => emptyState("scan", L("در این بازه فایلی بررسی نشده است", "No files were checked in this period")),
  draw: (rows) => `<div class="table-card"><div class="table-scroll"><table class="table">
      <thead><tr><th>${L("زمان", "Time")}</th><th>${L("فایل", "File")}</th><th>${L("کاربر", "User")}</th><th>${L("نتیجه", "Result")}</th><th>${L("آنتی‌ویروس‌ها", "Engines")}</th></tr></thead>
      <tbody>${rows.map((r, i) => { const [k, l] = fileStatus(r.status); return `<tr class="clickable" tabindex="0" data-row="${i}"><td class="small nowrap">${esc(when(r.processed_at))}</td>
        <td class="mono small cell-main" dir="auto">${esc(r.relative_path)}</td><td class="small">${esc(r.username)}</td><td>${stateChip(k, l)}</td>
        <td class="small muted">${num((r.scan_results || []).length)}</td></tr>`; }).join("")}</tbody></table></div></div>`,
  bind: (host, rows) => $$("[data-row]", host).forEach((tr) => tr.addEventListener("click", () => {
    const r = rows[Number(tr.dataset.row)]; const [k, l] = fileStatus(r.status);
    const s = sheet({ title: r.relative_path.split("/").pop(), sub: stateChip(k, l), wide: true, body: `
      <dl class="kv"><dt>${L("مسیر", "Path")}</dt><dd class="mono small" dir="auto">${esc(r.relative_path)}</dd><dt>${L("اندازه", "Size")}</dt><dd>${esc(bytes(r.size_bytes))}</dd>
        <dt>${L("نوع واقعی", "Real type")}</dt><dd class="mono">${esc(r.detected_mime || "—")}</dd><dt>SHA-256</dt><dd class="mono small" style="overflow-wrap:anywhere;user-select:all">${esc(r.sha256 || "—")}</dd>
        <dt>${L("دلیل", "Reason")}</dt><dd>${esc(said(r.reason) || "—")}</dd><dt>${r.session_kind === "check" ? L("بررسی", "Check") : L("انتقال", "Transfer")}</dt><dd>${esc([r.project_name, r.username, r.destination_name].filter(Boolean).join(" · "))}</dd></dl>
      ${scanResultRows(r.scan_results)}`,
      foot: `<button type="button" class="btn btn-secondary" id="open-tx">${r.session_kind === "check" ? L("نتیجه کامل این بررسی", "The whole check") : L("رسید انتقال", "Transfer receipt")}</button>` });
    $("#open-tx", s.el).addEventListener("click", () => showTransfer(r.session_id));
  })),
});

/* ------------------------------------------------------------------------------------- events */
const SEVERITY = () => ({ INFO: ["", L("اطلاع", "Info")], WARNING: ["warn", L("مهم", "Warning")], ERROR: ["err", L("خطا", "Error")], CRITICAL: ["err", L("بحرانی", "Critical")] });
const actionName = (code) => window.KMMessages.action(code, S.lang);
/* The actions whose name on the page has the typed words, so a Persian word finds them too. */
function actionsNamed(text) {
  const w = fold(text);
  return w ? window.KMMessages.ACTIONS.filter((r) => fold(r[1]).includes(w) || fold(r[2]).includes(w)).map((r) => r[0]) : [];
}
PAGES.audit = async (box) => {
  const chip = (s) => stateChip(...(SEVERITY()[s] || ["", s]));
  const subject = (r) => [r.resource_type, r.resource_id].filter(Boolean).join(" · ");
  const head = pageHead(L("رویدادهای سیستم", "System events"), L("گزارش همه کارهای مهم (ورود، تغییر تنظیمات، انتقال، قرنطینه)، طوری که کسی نتواند پنهانی آن را تغییر دهد یا پاک کند.", "A chained, tamper-evident record of every important action: sign-ins, setting changes, transfers, quarantine."),
    `<button type="button" class="btn btn-secondary" id="au-verify">${ic("link")}<span>${L("بررسی دست‌نخوردگی سوابق", "Verify chain")}</span></button>`);
  const done = listPage(box, head, {
    key: "auditF", url: "/api/admin/audit-logs", csv: "kiosk-mav-events.csv", search: L("کاربر، کار یا نشانی…", "User, action or address…"),
    filters: [["", L("همه سطح‌ها", "All levels")], ...Object.entries(SEVERITY()).map(([k, [, l]]) => [k, l])],
    params: (f) => ({ search: f.q, severity: f.st, actions: actionsNamed(f.q).slice(0, 80).join(",") }), count: (n) => L(`${num(n)} رویداد`, `${num(n)} events`),
    draw: (rows) => `<div class="table-card"><div class="table-scroll"><table class="table">
      <thead><tr><th>${L("زمان", "Time")}</th><th>${L("کار", "Action")}</th><th>${L("کاربر", "User")}</th><th>${L("سطح", "Level")}</th><th>${L("موضوع", "Subject")}</th></tr></thead>
      <tbody>${rows.map((r, i) => `<tr class="clickable" tabindex="0" data-row="${i}"><td class="small nowrap">${esc(when(r.timestamp))}</td><td class="cell-main">${esc(actionName(r.action))}</td>
        <td class="small">${esc(r.actor)}</td><td>${chip(r.severity)}</td><td class="small muted" dir="auto" style="overflow-wrap:anywhere">${esc(r.resource_id || "")}</td></tr>`).join("")}</tbody></table></div></div>`,
    bind: (host, rows) => $$("[data-row]", host).forEach((tr) => tr.addEventListener("click", () => {
      const r = rows[Number(tr.dataset.row)];
      sheet({ title: actionName(r.action), sub: `${chip(r.severity)} <span class="muted">${esc(when(r.timestamp))}</span>`, wide: true,
        body: `<dl class="kv"><dt>${L("کاربر", "User")}</dt><dd>${esc(r.actor)}</dd><dt>${L("نشانی", "Address")}</dt><dd class="mono">${esc(r.source_ip || "—")}</dd>
          <dt>${L("موضوع", "Subject")}</dt><dd dir="auto">${esc(subject(r) || "—")}</dd><dt>${L("شماره", "Record")}</dt><dd class="mono">${num(r.id, { useGrouping: false })}</dd><dt>${L("نام فنی", "Technical name")}</dt><dd class="mono ltr">${esc(r.action)}</dd></dl>
          <details><summary class="muted small" style="cursor:pointer">${L("جزئیات فنی", "Technical details")}</summary><pre class="pre ltr">${esc(JSON.stringify(r.details || {}, null, 2))}</pre></details>` });
    })),
  });
  $("#au-verify", box).addEventListener("click", async () => {
    try { showAuditCheck(await withPending(L("در حال بررسی سوابق…", "Verifying…"), () => api("/api/admin/audit-verify"))); } catch (err) { toast(err.message, "err"); }
  });
  await done;
};
/* The answer of the chain check, with what it means and what to do (also on the overview). */
function showAuditCheck(r) {
  const broken = !r.ok;
  const lines = broken ? [
    r.broken_at_id ? L(`سوابق از مورد شماره ${num(r.broken_at_id)} درست نیستند: ${said(r.reason)}`, `The records are wrong from number ${r.broken_at_id}: ${said(r.reason)}`) : said(r.reason),
    L("همین حالا یک گزارش عیب‌یابی و یک نسخه پشتیبان نگه دارید، رمز مدیرها را عوض کنید و این سوابق را با چیزی که به SIEM رفته مقایسه کنید.", "Keep a diagnostic report and a backup now, change the administrators' passwords, and compare with the records that went to your SIEM."),
  ] : [
    L(`${num(r.checked)} رویداد بررسی شد؛ هیچ‌کدام عوض یا پاک نشده است.`, `${num(r.checked)} records were checked; none was changed or deleted.`),
    r.checkpoint === "missing" ? L("نشانه امضاشده پایان سوابق هنوز نبود و همین حالا ساخته شد. این بعد از ارتقا طبیعی است؛ در غیر این صورت یعنی کسی فایلش را پاک کرده است.", "The signed mark of the last record did not exist and was made just now. That is normal after an upgrade; otherwise somebody deleted its file.") : "",
  ].filter(Boolean);
  sheet({ title: broken ? L("سوابق دست‌خورده‌اند", "The records were changed") : L("سوابق دست‌نخورده‌اند", "The records are intact"),
    body: `<div class="banner ${broken ? "err" : r.checkpoint === "missing" ? "warn" : "ok"}">${ic(broken ? "octagon" : "check-circle")}<div class="b-body">${lines.map((x) => `<div class="b-text">${esc(x)}</div>`).join("")}</div></div>` });
}

/* ------------------------------------------------------------------------------------- quarantine */
const QUARANTINE_KIND = () => ({ malware: L("ویروس", "Virus"), spoof: L("فایل جعلی", "Disguised file"), policy: L("خلاف قوانین", "Against policy") });
function releaseState(r) {
  const rel = r.release || {};
  if (r.status === "released") return `<div class="item-sub" style="color:var(--ok)">${L("به مقصد فرستاده شد", "Sent to the destination")}${rel.path ? `: <span class="mono small" dir="ltr">${esc(rel.path)}</span>` : ""}</div>`;
  if (rel.running) return `<div class="item-sub">${orb("working", 20, "")} ${L("همه آنتی‌ویروس‌ها دوباره بررسی‌اش می‌کنند…", "Every antivirus is checking it again…")}</div>`;
  if (!(rel.approvals || []).length) return "";
  const who = rel.approvals.map((a) => a.by).join("، ");
  if (rel.result && rel.result !== "released") return `<div class="item-sub" style="color:var(--warn)">${L("بیرون نیامد", "Not released")}: ${esc(said(rel.message))}</div>`;
  return `<div class="item-sub" style="color:var(--warn)">${L(`${num(rel.approvals.length)} تأیید از ${num(rel.needed)}: ${who}. یک مدیر دیگر هم باید تأیید کند.`, `${rel.approvals.length} of ${rel.needed} approvals: ${who}. One more administrator has to agree.`)}</div>`;
}
function releaseSheet(r, reload) {
  const rel = r.release || {}; const given = rel.approvals || [];
  const mine = given.some((a) => a.by === S.user.username && (a.provider || "local") === S.user.provider);
  const enough = given.length >= (rel.needed || 2);
  const s = sheet({ title: L("برگرداندن فایل از قرنطینه", "Release from quarantine"), sub: esc(r.original_path.split("/").pop()), wide: true,
    body: `<p class="muted">${L("فقط وقتی از این استفاده کنید که مطمئن‌اید آنتی‌ویروس اشتباه کرده است. دو مدیر مختلف باید تأیید کنند و هیچ‌کدام نباید کسی باشد که فایل را آورده. بعد همه آنتی‌ویروس‌ها با بانک ویروس امروز دوباره بررسی‌اش می‌کنند و فقط اگر همه آن را سالم بدانند، به مقصد همان انتقال می‌رود.", "Use this only when you are sure the antivirus is wrong. Two different administrators have to agree, and neither may be the person who brought the file. Then every antivirus checks it again with today's database; only if all of them call it clean does it go to the destination of its transfer.")}</p>
      <dl class="kv"><dt>${L("تشخیص", "Finding")}</dt><dd>${esc(r.threat_name || QUARANTINE_KIND()[r.threat_type] || r.threat_type)} · ${esc(r.detected_by || "—")}</dd><dt>${L("آورنده", "Brought by")}</dt><dd>${esc(r.username)} · ${esc(when(r.created_at))}</dd>
        <dt>SHA-256</dt><dd class="mono small" style="overflow-wrap:anywhere;user-select:all">${esc(r.sha256)}</dd>
        ${given.map((a) => `<dt>${L("تأیید", "Approved by")}</dt><dd>${esc(a.by)} · ${esc(when(a.at))}${a.note ? `<div class="small muted">«${esc(a.note)}»</div>` : ""}</dd>`).join("")}</dl>
      ${rel.result && rel.result !== "released" ? `<div class="banner warn">${ic("alert")}<div class="b-body"><div class="b-title">${L("آخرین بررسی اجازه نداد", "The last check did not allow it")}</div><div class="b-text">${esc(said(rel.message))}</div></div></div>` : ""}
      ${enough || mine ? "" : field(given.length ? L("توضیح (اختیاری)", "Note (optional)") : L("چرا این تشخیص اشتباه است؟", "Why is this finding wrong?"), `<textarea class="input" id="qr-why" rows="3" maxlength="500"></textarea>`)}
      ${mine && !enough ? `<div class="banner info">${ic("info")}<div class="b-body"><div class="b-text">${L("شما تأیید کرده‌اید. یک مدیر دیگر باید با حساب خودش وارد شود و همین صفحه را تأیید کند.", "You have approved it. Another administrator has to sign in and approve it here.")}</div></div></div>` : ""}
      <div class="missing-line hidden" id="qr-err" role="alert"></div>`,
    foot: `${given.length ? `<button type="button" class="btn btn-danger-text" data-qr="withdraw">${L("پس گرفتن تأیید", "Withdraw")}</button>` : ""}<button type="button" class="btn btn-quiet" data-close>${L("بستن", "Close")}</button>
      ${enough ? `<button type="button" class="btn btn-primary" data-qr="again">${ic("refresh")}<span>${L("دوباره بررسی شود", "Check again")}</span></button>` : mine ? "" : `<button type="button" class="btn btn-primary" data-qr="approve">${ic("check")}<span>${given.length ? L("تأیید و بررسی دوباره", "Approve and check again") : L("تأیید می‌کنم", "Approve")}</span></button>`}` });
  $$("[data-qr]", s.el).forEach((b) => b.addEventListener("click", () => busy(b, L("در حال ثبت…", "Saving…"), async () => {
    try {
      const out = await api(`/api/admin/quarantine/${r.id}/release`, { method: "POST", json: { action: b.dataset.qr, reason: val("qr-why").trim() } });
      s.close(); reload();
      toast(b.dataset.qr === "withdraw" ? L("تأیید پس گرفته شد؛ فایل در قرنطینه می‌ماند.", "Withdrawn; the file stays in quarantine.") : (out.approvals || []).length < (out.needed || 2) ? L("ثبت شد. حالا یک مدیر دیگر باید تأیید کند.", "Saved. Now another administrator has to approve it.") : L("بررسی دوباره شروع شد.", "The new check has started."), "ok");
    } catch (ex) { const el = $("#qr-err", s.el); el.textContent = ex.message; el.classList.remove("hidden"); }
  })));
}
PAGES.quarantine = (box) => listPage(box, pageHead(L("قرنطینه", "Quarantine"), L("فایل‌های آلوده یا جعلی، رمزگذاری‌شده و جدا از همه‌چیز نگه داشته می‌شوند و بعد از مدتی که تعیین کرده‌اید خودکار پاک می‌شوند. اگر آنتی‌ویروس اشتباه کرده باشد، دو مدیر می‌توانند فایل را برگردانند.", "Infected or disguised files are kept encrypted and isolated, and deleted automatically after the set time. After a false alarm, two administrators can release a file.")), {
  key: "quarF", url: "/api/admin/quarantine", days: 0, csv: "kiosk-mav-quarantine.csv", search: L("نام فایل، کاربر، ویروس یا SHA-256…", "File name, user, threat or SHA-256…"),
  filters: [["", L("همه", "All")], ["quarantined", L("در قرنطینه", "In quarantine")], ["released", L("برگشته به مقصد", "Released")], ["purged", L("پاک شده", "Deleted")]],
  params: (f) => ({ search: f.q, status: f.st }), count: (n) => L(`${num(n)} فایل`, `${num(n)} files`),
  empty: () => emptyState("check-circle", L("قرنطینه خالی است", "Quarantine is empty"), L("هیچ فایل آلوده یا جعلی‌ای پیدا نشده است.", "No infected or disguised file has been found.")),
  draw: (rows) => `<div class="group">${rows.map((r) => { const kept = r.status === "quarantined"; return `<div class="item">
      <span class="item-icon ${kept ? "err" : r.status === "released" ? "ok" : "neutral"}">${ic(r.status === "released" ? "check" : r.threat_type === "spoof" ? "octagon" : "bug", "ic-sm")}</span>
      <div class="grow" style="min-width:0">
        <div class="row wrap"><span class="item-title truncate" dir="auto">${esc(r.original_path.split("/").pop())}</span>${kept ? stateChip("err", r.threat_name || QUARANTINE_KIND()[r.threat_type] || r.threat_type) : r.status === "released" ? stateChip("ok", L("برگشته به مقصد", "Released")) : stateChip("", L("پاک شده", "Deleted"))}</div>
        <div class="item-sub">${esc([r.username, when(r.created_at), L(`یافته ${r.detected_by || "—"}`, `found by ${r.detected_by || "—"}`), bytes(r.size_bytes)].join(" · "))}</div>
        <div class="item-sub mono small" style="overflow-wrap:anywhere">${esc(r.sha256)}</div>
        ${kept && r.purge_after ? `<div class="item-sub">${L("پاک شدن خودکار", "Deleted automatically")} ${esc(when(r.purge_after))}</div>` : ""}${releaseState(r)}
      </div>
      <span class="item-end">${kept ? manageBtn(`data-q="${r.id}"`) : ""}</span></div>`; }).join("")}</div>`,
  bind: (host, rows, reload) => {
    $$("[data-q]", host).forEach((b) => b.addEventListener("click", () => {
      const r = rows.find((x) => x.id === Number(b.dataset.q));
      menu(b, [
        r.encrypted && !r.release?.running ? { label: (r.release?.approvals || []).length ? L("تأیید یا ادامه برگرداندن", "Continue the release") : L("تشخیص اشتباه است؛ برگرداندن…", "False alarm; release…"), icon: "undo", run: () => releaseSheet(r, reload) } : null,
        { label: L("انتقال این فایل", "Its transfer"), icon: "history", run: () => showTransfer(r.session_id) },
        "-",
        { label: L("پاک کردن", "Delete"), icon: "trash", danger: true, run: async () => {
          if (!(await confirmSheet({ title: L("این فایل برای همیشه پاک شود؟", "Delete this file for good?"), text: L("کلید رمز این فایل هم از بین می‌رود، پس حتی اگر نسخه پشتیبانی از آن باشد، دیگر باز نمی‌شود.", "Its encryption key is destroyed too, so even a backup copy can no longer be opened."), details: esc(r.original_path), confirm: L("پاک کردن", "Delete"), danger: true }))) return;
          try { await api(`/api/admin/quarantine/${r.id}`, { method: "DELETE" }); toast(L("فایل پاک شد.", "File deleted."), "ok"); reload(); } catch (err) { toast(err.message, "err"); }
        } },
      ]);
    }));
    if (rows.some((r) => r.release?.running)) setTimeout(() => { if (host.isConnected) reload(); }, 3000);
  },
});

/* ------------------------------------------------------------------------------------- checks of the file check server */
PAGES.mavscans = (box) => listPage(box, pageHead(L("فایل‌های بررسی‌شده", "Checked files"), L("همه فایل‌هایی که کاربران فرستاده‌اند، با نظر هر آنتی‌ویروس درباره آن‌ها. خود فایل‌ها نگه داشته نمی‌شوند.", "Every file users sent, with each engine's verdict. The files themselves are not kept.")), {
  key: "mavF", url: "/api/mav/scans?all_users=true", csv: "kiosk-mav-checks.csv", search: L("نام فایل، کاربر یا SHA-256…", "File name, user or SHA-256…"),
  filters: [["", L("همه نتیجه‌ها", "All results")], ["clean", L("پاک", "Clean")], ["infected", L("آلوده", "Infected")], ["error", L("نامشخص", "Undecided")], ["insufficient", L("ناکافی", "Not enough")], ["scanning", L("در حال بررسی", "Checking")]],
  params: (f) => ({ q: f.q, verdict: f.st }), count: (n) => L(`${num(n)} فایل`, `${num(n)} files`),
  draw: (rows) => `<div class="table-card"><div class="table-scroll"><table class="table"><thead><tr><th>${L("زمان", "Time")}</th><th>${L("فایل", "File")}</th><th>${L("کاربر", "User")}</th><th>${L("نتیجه", "Result")}</th><th>${L("اندازه", "Size")}</th></tr></thead>
      <tbody>${rows.map((r, i) => { const [k, , l] = mavVerdict(r); return `<tr class="clickable" tabindex="0" data-row="${i}"><td class="small nowrap">${esc(when(r.created_at))}</td><td class="small cell-main" dir="auto">${esc(r.filename)}</td><td class="small">${esc(r.username)}</td><td>${stateChip(k, l)}</td><td class="small nowrap">${esc(bytes(r.size_bytes))}</td></tr>`; }).join("")}</tbody></table></div></div>`,
  bind: (host, rows) => $$("[data-row]", host).forEach((tr) => tr.addEventListener("click", () => mavScanSheet(rows[Number(tr.dataset.row)]))),
});

/* ------------------------------------------------------------------------------------- the console: alerts, transfers, device events */
PAGES.alerts = (box) => {
  if (!S.cache.alertF) S.cache.alertF = { st: "active", days: 0 };
  return listPage(box, pageHead(L("هشدارها", "Alerts"), L("هر هشدار به سامانه رویدادها (SIEM) و راه‌های ارسال هشدار هم فرستاده می‌شود. هشدارهایی که درباره وضعیت دستگاه‌اند، وقتی مشکل برطرف شود خودشان بسته می‌شوند؛ هشدارهای مربوط به یک اتفاق را با «دیدم» ببندید.", "Every alert is also sent to the event system (SIEM) and the notification channels. A state alert closes itself when the problem is gone; events close with “Seen”."),
    `<button type="button" class="btn btn-secondary" data-open-page="notify">${ic("bell")}<span>${L("ارسال هشدار با ایمیل و پیام", "Email and message alerts")}</span></button>`), {
    key: "alertF", url: "/api/central/alerts", days: 0, filters: [["active", L("باز", "Open")], ["resolved", L("برطرف‌شده", "Resolved")], ["all", L("همه", "All")]],
    params: (f) => ({ status: f.st || "active" }), count: (n) => L(`${num(n)} هشدار`, `${num(n)} alerts`),
    draw: (rows) => `<div class="table-card"><div class="table-scroll"><table class="table"><thead><tr><th>${L("زمان", "Time")}</th><th>${L("هشدار", "Alert")}</th><th>${L("دستگاه", "Device")}</th><th>${L("سطح", "Level")}</th><th></th></tr></thead>
      <tbody>${rows.map((a) => { const [t, sub] = alertText(a); const [k, l] = SEV()[a.severity] || ["", a.severity]; return `<tr><td class="small nowrap">${esc(when(a.opened_at))}</td>
        <td class="cell-main"><div class="item-title">${esc(t)}</div><div class="small muted">${esc(sub)}${a.acknowledged_by ? ` · ${L("دید", "seen by")} ${esc(a.acknowledged_by)}` : ""}</div></td>
        <td class="small">${a.device_id ? `<button type="button" class="btn btn-plain btn-sm" data-dev="${a.device_id}">${esc(a.device)}</button>` : "—"}</td><td>${stateChip(a.status === "resolved" ? "off" : k, l)}</td>
        <td>${a.status === "open" ? `<button type="button" class="btn btn-secondary btn-sm" data-ack="${a.id}">${L("دیدم", "Seen")}</button>` : ""}</td></tr>`; }).join("")}</tbody></table></div></div>`,
    bind: (host, rows, reload) => {
      $$("[data-dev]", host).forEach((b) => b.addEventListener("click", () => deviceSheet(Number(b.dataset.dev))));
      $$("[data-ack]", host).forEach((b) => b.addEventListener("click", () => busy(b, "…", async () => {
        try { await api(`/api/central/alerts/${b.dataset.ack}/ack`, { method: "POST" }); reload(); } catch (err) { toast(err.message, "err"); }
      })));
    },
  }).then(() => $$("[data-open-page]", box).forEach((b) => b.addEventListener("click", () => openPage(b.dataset.openPage))));
};
/* the transfers list with its filters: the Monitoring tab, and the device page (dev = its id) */
const transfersBlock = (dev) => listBlock({
  key: "trF", url: "/api/central/transfers", csv: "kiosk-mav-transfers.csv", search: L("کاربر، پروژه، مقصد، حافظه یا نام ویروس…", "User, project, destination, drive or threat…"),
  filters: [["", L("همه نتیجه‌ها", "All results")], ["threats", L("فقط با فایل خطرناک", "With threats only")], ["completed", L("انجام‌شده بدون مشکل", "Completed clean")], ["failed", L("خطا یا لغو", "Failed or cancelled")]],
  params: (f) => ({ status: f.st, q: f.q, device: dev || "" }), count: (n) => L(`${num(n)} انتقال`, `${num(n)} transfers`),
  empty: (r) => emptyState("file-text", L("گزارش انتقالی نیست", "No transfer reports"), r.transfer_reports === "off" ? L("گزارش انتقال‌ها در تنظیمات کنسول خاموش است.", "Transfer reports are off in the console settings.") : L("کیوسک‌ها بعد از هر ارتباط با کنسول، انتقال‌های تمام‌شده را گزارش می‌کنند.", "Kiosks report finished transfers after each check-in.")),
  draw: (rows) => transfersTable({ rows }, !dev),
  bind: (host) => {
    $$("[data-tr]", host).forEach((b) => b.addEventListener("click", () => transferSheet(Number(b.dataset.tr))));
    $$("[data-dev]", host).forEach((b) => b.addEventListener("click", (e) => { e.stopPropagation(); deviceSheet(Number(b.dataset.dev)); }));
  },
});
const eventsBlock = (dev) => listBlock({
  key: "evF", url: "/api/central/events", days: 7, csv: "kiosk-mav-device-events.csv", filters: EVENT_KIND_FILTER(),
  params: (f) => ({ kind: f.st, device: dev || "" }), count: (n) => L(`${num(n)} رویداد`, `${num(n)} events`),
  empty: () => emptyState("activity", L("رویدادی در این بازه نیست", "No events in this period")),
  draw: (rows) => eventsTable(rows, !dev), bind: (host) => $$("[data-dev]", host).forEach((b) => b.addEventListener("click", () => deviceSheet(Number(b.dataset.dev)))),
});
