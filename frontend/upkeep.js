/* Kiosk-MAV upkeep of the computer itself (2.17), loaded after app.js: "System & network" tabs "Name, clock and HTTPS"
 * and "Backups", IPv6 and Wi-Fi in the network settings. Server side: system_router.py, backups.py. */
"use strict";

const errLine = (id) => `<div class="missing-line hidden" id="${id}" role="alert"></div>`;
function showErr(id, root, text) { const e = $(`#${id}`, root); e.textContent = text; e.classList.toggle("hidden", !text); }

/* ------------------------------------------------------------------------------------- name, clock, certificate */
const listNames = (text) => text.split(/[\s,،]+/).map((x) => x.trim()).filter(Boolean);
/* The name behind "CN=…,O=…" of a certificate */
const certName = (dn) => (String(dn || "").match(/(?:^|,)CN=([^,]+)/) || [])[1] || String(dn || "");
function helperMissing() {
  return `<div class="banner warn">${ic("alert")}<div class="b-body"><div class="b-title">${L("برنامه کمکی سیستم در دسترس نیست", "The system helper is not available")}</div><div class="b-text">${LM("این بخش بدون آن کار نمی‌کند. روی خود کیوسک این دستور را اجرا کنید: sudo systemctl restart kiosk-mav-helperd", "This page needs it. On the kiosk itself run: sudo systemctl restart kiosk-mav-helperd")}</div></div></div>`;
}
async function sysHost(box, top) {
  let h;
  try { h = await api("/api/admin/system/host"); } catch (err) {
    if (err.status !== 424) throw err;
    box.innerHTML = `${top}${helperMissing()}`; return;
  }
  const t = h.tls || {}; const ntp = h.ntp || {};
  const kind = !t.present ? "err" : t.days_left < 0 ? "err" : t.days_left < 30 && !t.self_signed ? "warn" : "ok";
  const timeState = ntp.on === false ? stateChip("warn", L("خاموش", "Off")) : ntp.synced ? stateChip("ok", L("همگام است", "In sync")) : stateChip("warn", L("هنوز همگام نشده", "Not in sync yet"));
  box.innerHTML = `${top}<div class="stack">
    <div><div class="section-title">${L("نام و ساعت", "Name and clock")}</div>
      <div class="group">
        <div class="item"><span class="item-icon">${ic("monitor", "ic-sm")}</span><div class="grow"><div class="item-title">${L("نام دستگاه در شبکه", "Name on the network")}</div><div class="item-sub mono">${esc(h.hostname)}</div></div><span class="item-end"><button type="button" class="btn btn-secondary btn-sm" id="ho-name">${L("تغییر…", "Change…")}</button></span></div>
        <div class="item"><span class="item-icon">${ic("history", "ic-sm")}</span><div class="grow"><div class="row wrap"><span class="item-title">${L("ساعت", "Clock")}</span>${timeState}</div><div class="item-sub">${esc(when(h.now))} · <span class="mono">${esc(h.timezone)}</span>${(ntp.servers || []).length ? ` · ${L("سرور زمان", "time server")} <span class="mono">${esc(ntp.servers.join(", "))}</span>` : ""}</div></div><span class="item-end"><button type="button" class="btn btn-secondary btn-sm" id="ho-clock">${L("تغییر…", "Change…")}</button></span></div>
      </div>
      <p class="small muted" style="margin:8px 16px 0">${L("ساعت درست برای کد ورود دومرحله‌ای، گواهی‌ها، به‌روزرسانی آنتی‌ویروس و تاریخ گزارش‌ها لازم است.", "Two-step codes, certificates, antivirus updates and the dates in reports need the right time.")}</p></div>
    <div><div class="section-title">${L("گواهی HTTPS پنل", "HTTPS certificate of the panel")}</div>
      <div class="banner ${kind}">${ic(kind === "ok" ? "lock" : "alert")}<div class="b-body">
        <div class="b-title">${!t.present ? L("گواهی پیدا نشد", "No certificate found") : t.days_left < 0 ? L("گواهی تمام شده است", "The certificate has ended") : t.self_signed ? L("گواهی را خود دستگاه ساخته است", "This computer made its own certificate") : L(`گواهی صادرشده از «${certName(t.issuer)}»`, `Certificate from “${certName(t.issuer)}”`)}</div>
        <div class="b-text">${t.present ? `${L(`تا ${when(t.not_after)} اعتبار دارد (${num(Math.max(0, t.days_left))} روز دیگر).`, `Valid until ${when(t.not_after)} (${Math.max(0, t.days_left)} more days).`)} ${t.self_signed ? L("مرورگر رایانه‌های دیگر برایش هشدار می‌دهد، چون آن را نمی‌شناسد. اتصال رمزگذاری شده است و نزدیک پایان اعتبار، خودش تمدید می‌شود. برای برداشتن هشدار، گواهی سازمان را نصب کنید.", "Browsers on other computers warn about it because they do not know it. The connection is encrypted, and it is renewed by itself in time. To remove the warning, install a certificate of your organisation.") : L("این گواهی خودکار تمدید نمی‌شود؛ پیش از پایان اعتبار، گواهی تازه را همین‌جا نصب کنید.", "It is not renewed by itself; install the next one here before it ends.")}` : ""}</div></div></div>
      ${t.present ? `<div class="card" style="margin-top:12px"><dl class="kv">
        <dt>${L("نام‌ها و نشانی‌های داخل گواهی", "Names and addresses in it")}</dt><dd class="mono">${esc(t.names.join(", "))}</dd>
        <dt>${L("اثر انگشت (SHA-256)", "Fingerprint (SHA-256)")}</dt><dd class="mono small" style="overflow-wrap:anywhere;user-select:text">${esc(t.sha256)}</dd></dl>
        ${(t.missing_addresses || []).length ? `<div class="hint" style="color:var(--warn)">${ic("alert", "ic-sm")} ${L("این نشانی دستگاه در گواهی نیست، پس مرورگر هنگام باز کردنش هشدار می‌دهد:", "This address is not in the certificate, so opening it shows a warning:")} <span class="mono">${esc(t.missing_addresses.join(", "))}</span></div>` : ""}</div>` : ""}
      ${t.request_waiting ? `<div class="banner info" style="margin-top:12px">${ic("info")}<div class="b-body"><div class="b-text">${L("یک درخواست گواهی ساخته‌اید و منتظر پاسخ است. وقتی واحد گواهی فایل را داد، «نصب گواهی» را بزنید؛ کلید خصوصی‌اش روی همین دستگاه است.", "A certificate request is waiting for its answer. When you get the file, choose “Install a certificate”; the private key is already on this computer.")}</div></div></div>` : ""}
      <div class="row wrap" style="margin-top:12px"><button type="button" class="btn btn-secondary" id="ho-csr">${ic("file-text")}<span>${L("ساختن درخواست گواهی (CSR)", "Make a certificate request (CSR)")}</span></button>
        <button type="button" class="btn btn-secondary" id="ho-inst">${ic("arrow-up")}<span>${L("نصب گواهی…", "Install a certificate…")}</span></button>
        <button type="button" class="btn btn-quiet" id="ho-self">${ic("refresh")}<span>${L("گواهی تازه خود دستگاه", "New self-made certificate")}</span></button></div></div>
  </div>`;
  $("#ho-name", box).addEventListener("click", () => hostNameSheet(h));
  $("#ho-clock", box).addEventListener("click", () => clockSheet(h));
  $("#ho-csr", box).addEventListener("click", () => csrSheet(h));
  $("#ho-inst", box).addEventListener("click", () => certSheet(h));
  $("#ho-self", box).addEventListener("click", () => selfCertSheet(h));
}
async function saveHost(s, errId, json, done) {
  try { await api("/api/admin/system/host", { method: "PUT", json }); s.close(); toast(done, "ok"); drawPage(); } catch (ex) { showErr(errId, s.el, ex.message); }
}
function hostNameSheet(h) {
  const s = sheet({ title: L("نام دستگاه در شبکه", "Name on the network"),
    body: `${field(L("نام", "Name"), `<input class="input ltr" id="hn" maxlength="63" value="${esc(h.hostname)}" autocapitalize="none" spellcheck="false" />`, L("فقط حرف انگلیسی، عدد و خط تیره؛ مثلاً kiosk-lobby. این با نامی که کاربران روی صفحه می‌بینند فرق دارد (آن را در «تنظیمات» عوض کنید).", "Letters, digits and hyphens, such as kiosk-lobby. This is not the name people see on the screen (change that one under “Settings”)."))}${errLine("hn-err")}`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button><button type="button" class="btn btn-primary" id="hn-ok">${L("ذخیره", "Save")}</button>` });
  $("#hn-ok", s.el).addEventListener("click", (e) => busy(e.currentTarget, L("در حال ذخیره…", "Saving…"), () => saveHost(s, "hn-err", { hostname: val("hn").trim() }, L("نام دستگاه عوض شد.", "The name was changed."))));
}
function clockSheet(h) {
  const ntp = h.ntp || {};
  let mode = ntp.on === false ? "off" : (ntp.servers || []).length ? "own" : "auto";
  const now = new Date(h.now);
  const s = sheet({ title: L("ساعت دستگاه", "Clock of the computer"),
    body: `${field(L("منطقه زمانی", "Time zone"), `<select class="select ltr" id="cl-zone">${h.zones.map((z) => `<option ${z === h.timezone ? "selected" : ""}>${esc(z)}</option>`).join("")}${h.zones.includes(h.timezone) ? "" : `<option selected>${esc(h.timezone)}</option>`}</select>`)}
      ${field(L("ساعت از کجا تنظیم شود", "Where the time comes from"), `<div class="seg" role="radiogroup" id="cl-mode">${[["auto", L("خودکار", "Automatic")], ["own", L("سرور زمان سازمان", "Our time server")], ["off", L("دستی", "By hand")]].map(([v, l]) => `<button type="button" role="radio" data-m="${v}" aria-checked="${mode === v}">${l}</button>`).join("")}</div>`)}
      <div data-for="auto" class="hint">${L("از سرورهای زمان خود سیستم‌عامل یا شبکه گرفته می‌شود. بدون اینترنت، «سرور زمان سازمان» را انتخاب کنید.", "From the operating system's time servers or the network. Without internet, choose “Our time server”.")}</div>
      <div data-for="own">${field(L("نشانی سرورهای زمان", "Time server addresses"), `<input class="input ltr" id="cl-srv" value="${esc((ntp.servers || []).join(", "))}" placeholder="dc1.example.local, 10.0.0.5" />`, L("حداکثر چهار نشانی. سرور Active Directory معمولاً سرور زمان هم هست.", "Up to four. An Active Directory server is usually a time server too."))}</div>
      <div data-for="off" class="stack-sm"><div class="hint">${L("فقط وقتی هیچ سرور زمانی در دسترس نیست. ساعت دستگاه کم‌کم جلو یا عقب می‌رود؛ هر چند هفته یک بار بررسی‌اش کنید.", "Only when no time server can be reached. The clock drifts; check it every few weeks.")}</div>
        <div class="group">${toggleRow("cl-set", L("همین حالا ساعت را هم تنظیم کن", "Set the clock now too"), "", false)}</div>
        <div class="row wrap" id="cl-when" hidden>${dateField("cl-date", L("تاریخ", "Date"), now)}<label class="date-field"><span class="small muted">${L("ساعت", "Time")}</span><input class="input ltr" id="cl-time" style="width:110px" inputmode="numeric" maxlength="5" value="${String(now.getHours()).padStart(2, "0")}:${String(now.getMinutes()).padStart(2, "0")}" /></label></div></div>
      ${errLine("cl-err")}`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button><button type="button" class="btn btn-primary" id="cl-ok">${L("ذخیره", "Save")}</button>` });
  const paint = () => { $$("[data-for]", s.el).forEach((x) => { x.hidden = x.dataset.for !== mode; }); $$("#cl-mode [data-m]", s.el).forEach((x) => x.setAttribute("aria-checked", String(x.dataset.m === mode))); $("#cl-when", s.el).hidden = !checked("cl-set"); };
  $$("#cl-mode [data-m]", s.el).forEach((b) => b.addEventListener("click", () => { mode = b.dataset.m; paint(); }));
  $("#cl-set", s.el).addEventListener("change", paint);
  paint();
  $("#cl-ok", s.el).addEventListener("click", (e) => busy(e.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
    const body = {};
    if (val("cl-zone") !== h.timezone) body.timezone = val("cl-zone");
    if (mode === "own") {
      const srv = listNames(val("cl-srv"));
      if (!srv.length) { showErr("cl-err", s.el, L("نشانی سرور زمان را بنویسید.", "Type the address of the time server.")); return; }
      body.ntp = srv.join(",");
    } else body.ntp = mode;
    if (mode === "off" && checked("cl-set")) {
      const time = fold(val("cl-time")).match(/^(\d{1,2}):(\d{2})$/);
      if (!time || Number(time[1]) > 23 || Number(time[2]) > 59) { showErr("cl-err", s.el, L("ساعت را به شکل ۱۴:۳۰ بنویسید.", "Type the time like 14:30.")); return; }
      const d = readDate("cl-date"); const p = (n) => String(n).padStart(2, "0");
      body.clock = `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(time[1])}:${time[2]}:00`;
    }
    await saveHost(s, "cl-err", body, L("تنظیم ساعت ذخیره شد.", "The clock settings are saved."));
  }));
}
const namesField = (h) => field(L("نام‌ها و نشانی‌هایی که پنل با آن‌ها باز می‌شود", "Names and addresses the panel is opened with"), `<textarea class="textarea ltr mono" id="ce-names" rows="3">${esc([...new Set([h.hostname, ...((h.tls || {}).names || []), ...(h.addresses || [])])].filter((x) => x && x !== "localhost" && !/^127\.|^::1$/.test(x)).join("\n"))}</textarea>`, L("هر کدام در یک خط؛ مثلاً kiosk.example.local یا 192.168.10.25.", "One per line, such as kiosk.example.local or 192.168.10.25."));
function csrSheet(h) {
  const s = sheet({ title: L("درخواست گواهی (CSR)", "Certificate request (CSR)"),
    body: `<p class="muted">${L("کلید خصوصی روی همین دستگاه ساخته می‌شود و از آن بیرون نمی‌رود. متن درخواست را به واحد گواهی سازمان بدهید و گواهی‌ای را که پس می‌دهند با «نصب گواهی» همین‌جا بگذارید. گواهی فعلی تا آن موقع کار می‌کند.", "The private key is made on this computer and never leaves it. Give the text to your certificate authority and put what they return in with “Install a certificate”. The present certificate works until then.")}</p>${namesField(h)}${errLine("ce-err")}<div id="ce-out"></div>`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("بستن", "Close")}</button><button type="button" class="btn btn-primary" id="ce-ok">${L("ساختن درخواست", "Make the request")}</button>` });
  $("#ce-ok", s.el).addEventListener("click", (e) => busy(e.currentTarget, L("در حال ساختن…", "Making…"), async () => {
    showErr("ce-err", s.el, "");
    try {
      const r = await api("/api/admin/system/tls/csr", { method: "POST", json: { names: listNames(val("ce-names")) } });
      $("#ce-out", s.el).innerHTML = `<pre class="pre ltr" style="user-select:all;max-height:220px;overflow:auto">${esc(r.csr)}</pre><div class="row wrap"><button type="button" class="btn btn-secondary btn-sm" id="ce-copy">${ic("copy", "ic-sm")}<span>${L("کپی", "Copy")}</span></button><button type="button" class="btn btn-secondary btn-sm" id="ce-save">${ic("download", "ic-sm")}<span>${L("ذخیره در فایل", "Save to a file")}</span></button></div>`;
      $("#ce-copy", s.el).addEventListener("click", async () => { try { await navigator.clipboard.writeText(r.csr); toast(L("کپی شد.", "Copied."), "ok"); } catch { toast(L("کپی نشد؛ متن را خودتان انتخاب و کپی کنید.", "Copy failed; select the text."), "warn"); } });
      $("#ce-save", s.el).addEventListener("click", () => (OWN_SCREEN ? toast(ownScreenText(), "warn") : saveBlob(new Blob([r.csr], { type: "application/pkcs10" }), `${h.hostname}.csr`)));
    } catch (ex) { showErr("ce-err", s.el, ex.message); }
  }));
}
function certSheet(h) {
  const s = sheet({ title: L("نصب گواهی", "Install a certificate"), wide: true,
    body: `<p class="muted">${L("فایل گواهی (PEM، با پسوند .pem یا .crt) را انتخاب کنید. اگر صادرکننده گواهی‌های میانی هم داده، همه را با هم انتخاب کنید. کلید خصوصی فقط وقتی لازم است که درخواست را روی همین دستگاه نساخته باشید.", "Choose the certificate (PEM, .pem or .crt). If the authority also gave intermediate certificates, choose them all. The private key is needed only when the request was not made on this computer.")}</p>
      <div class="field"><label for="ci-files">${L("فایل‌ها", "Files")}</label><input type="file" id="ci-files" multiple accept=".pem,.crt,.cer,.key,.txt" /></div>
      <details class="small"><summary class="muted">${L("یا متن گواهی را بچسبانید", "Or paste the text")}</summary>${field("PEM", `<textarea class="textarea mono ltr" id="ci-text" rows="7" placeholder="-----BEGIN CERTIFICATE-----"></textarea>`)}</details>
      <div class="hint">${LM("پیش از نصب بررسی می‌شود که کلید و گواهی به هم بخورند و تاریخش درست باشد؛ اگر وب‌سرور قبولش نکند، گواهی قبلی سر جایش می‌ماند. شاید لازم باشد صفحه را دوباره باز کنید.", "Checked first: the key must fit and the dates must be right; if the web server refuses it, the present one stays. You may have to open the page again.")}</div>${errLine("ci-err")}`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button><button type="button" class="btn btn-primary" id="ci-ok">${L("بررسی و نصب", "Check and install")}</button>` });
  $("#ci-ok", s.el).addEventListener("click", (e) => busy(e.currentTarget, L("در حال بررسی…", "Checking…"), async () => {
    const parts = await Promise.all([...$("#ci-files", s.el).files].map((f) => f.text()));
    const pem = [...parts, val("ci-text")].join("\n").trim();
    if (!/-----BEGIN /.test(pem)) { showErr("ci-err", s.el, pem ? L("این فایل متن PEM نیست (باید با ‎-----BEGIN CERTIFICATE-----‎ شروع شود). اگر گواهی DER یا PFX دارید، از صادرکننده نسخه PEM بخواهید.", "This is not PEM text (it starts with -----BEGIN CERTIFICATE-----). For a DER or PFX file, ask the authority for PEM.") : L("فایل گواهی را انتخاب کنید.", "Choose the certificate file.")); return; }
    try { await api("/api/admin/system/tls/install", { method: "POST", json: { pem } }); s.close(); toast(L("گواهی نصب شد.", "The certificate is installed."), "ok"); drawPage(); } catch (ex) { showErr("ci-err", s.el, ex.message); }
  }));
}
function selfCertSheet(h) {
  const s = sheet({ title: L("گواهی تازه خود دستگاه", "New self-made certificate"),
    body: `<p class="muted">${L("گواهی فعلی کنار گذاشته می‌شود و دستگاه برای این نام‌ها گواهی تازه‌ای می‌سازد. مرورگرها دوباره یک بار هشدار می‌دهند.", "The present certificate is replaced by a new one for these names. Browsers warn once more.")}</p>${namesField(h)}${errLine("se-err")}`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button><button type="button" class="btn btn-primary" id="se-ok">${L("ساختن و نصب", "Make and install")}</button>` });
  $("#se-ok", s.el).addEventListener("click", (e) => busy(e.currentTarget, L("در حال ساختن…", "Making…"), async () => {
    try { await api("/api/admin/system/tls/self-signed", { method: "POST", json: { names: listNames(val("ce-names")) } }); s.close(); toast(L("گواهی تازه نصب شد.", "The new certificate is installed."), "ok"); drawPage(); } catch (ex) { showErr("se-err", s.el, ex.message); }
  }));
}

/* ------------------------------------------------------------------------------------- Wi-Fi */
async function wifiSheet(i) {
  let nets = []; let note = "";
  try { nets = (await withPending(L("در حال جستجوی شبکه‌ها…", "Looking for networks…"), () => api(`/api/admin/system/network/wifi?iface=${encodeURIComponent(i.name)}`))).networks; } catch (err) { note = err.message; }
  const now = i.configured?.ssid || "";
  const strength = (dbm) => (dbm >= -60 ? L("قوی", "strong") : dbm >= -75 ? L("متوسط", "fair") : L("ضعیف", "weak"));
  const s = sheet({ title: L(`شبکه Wi-Fi برای ${i.name}`, `Wi-Fi network for ${i.name}`),
    body: `${note ? `<div class="banner warn">${ic("alert")}<div class="b-body"><div class="b-text">${esc(note)}</div></div></div>` : ""}
      ${nets.length ? `<div class="choices" role="radiogroup" id="wf-list" style="max-height:280px;overflow:auto">${nets.map((n) => `<button type="button" class="choice" role="radio" style="min-height:56px;padding:10px 14px" data-ssid="${esc(n.ssid)}" data-sec="${n.secure ? 1 : 0}" aria-checked="${n.ssid === now}"><span class="c-icon" style="width:32px;height:32px">${ic(n.secure ? "lock" : "globe", "ic-sm")}</span><span><span class="c-title" style="font-size:15px" dir="auto">${esc(n.ssid)}</span><span class="c-text" style="display:block">${strength(n.signal)}${n.secure ? "" : ` · ${L("بدون رمز", "open")}`}${n.ssid === now ? ` · ${L("وصل است", "connected")}` : ""}</span></span></button>`).join("")}</div>` : note ? "" : `<p class="muted">${L("شبکه‌ای پیدا نشد. نام شبکه را بنویسید (مثلاً اگر پنهان است).", "No network found. Type its name (for example when it is hidden).")}</p>`}
      ${field(L("نام شبکه (SSID)", "Network name (SSID)"), `<input class="input" dir="auto" id="wf-ssid" maxlength="32" value="${esc(now)}" autocapitalize="none" spellcheck="false" />`)}
      ${field(L("رمز شبکه", "Network password"), `<input class="input ltr" type="password" id="wf-pw" maxlength="63" autocomplete="off" />`, L("برای شبکه بدون رمز خالی بگذارید. شبکه‌های سازمانی که نام کاربری می‌خواهند (802.1X) از اینجا تنظیم نمی‌شوند.", "Leave it empty for an open network. Networks that ask for a user name (802.1X) cannot be set up here."))}
      <div class="hint">${ic("undo", "ic-sm")} ${L("مثل بقیه تغییرهای شبکه، اگر «نگه‌داشتن» را نزنید خودکار برمی‌گردد.", "Like every network change it is undone by itself unless you tap “Keep”.")}</div>${errLine("wf-err")}`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button><button type="button" class="btn btn-primary" id="wf-ok">${L("وصل شو", "Connect")}</button>` });
  $$("[data-ssid]", s.el).forEach((b) => b.addEventListener("click", () => {
    $$("[data-ssid]", s.el).forEach((x) => x.setAttribute("aria-checked", String(x === b)));
    $("#wf-ssid", s.el).value = b.dataset.ssid;
    if (b.dataset.sec === "1") $("#wf-pw", s.el).focus();
  }));
  $("#wf-ok", s.el).addEventListener("click", (e) => busy(e.currentTarget, L("در حال اتصال…", "Connecting…"), async () => {
    const ssid = $("#wf-ssid", s.el).value;
    if (!ssid) { showErr("wf-err", s.el, L("یک شبکه انتخاب کنید یا نامش را بنویسید.", "Choose a network or type its name.")); return; }
    try {
      const r = await api("/api/admin/system/network/wifi", { method: "POST", json: { iface: i.name, ssid, password: val("wf-pw") } });
      sysPending = { deadline: r.deadline || Date.now() / 1000 + r.seconds };
      s.close(); toast(L("وصل شد. اگر شبکه کار می‌کند «نگه‌داشتن» را بزنید.", "Connected. If the network works, tap “Keep”."), "ok"); drawPage();
    } catch (ex) { showErr("wf-err", s.el, ex.message); }
  }));
}
/* ---- the IPv6 part of the network sheet ---- */
function v6Fields(i) {
  const c = i.configured?.v6 || {}; const mode = "keep";
  const [a, p] = String((c.addresses || [])[0] || "").split("/");
  return `<details class="small" id="nw-v6"><summary class="muted">IPv6</summary><div class="stack-sm" style="margin-top:10px">
    ${field(L("نشانی IPv6", "IPv6 address"), `<select class="select" id="nw-m6"><option value="keep" ${mode === "keep" ? "selected" : ""}>${L("همان که هست بماند", "Leave it as it is")}</option><option value="auto">${L("خودکار", "Automatic")}</option><option value="static">${L("دستی", "Manual")}</option><option value="off">${L("خاموش", "Off")}</option></select>`, i.ipv6.length ? `${L("نشانی فعلی:", "Current address:")} <bdi class="mono">${esc(i.ipv6.join(", "))}</bdi>` : L("این کارت الان نشانی IPv6 ندارد.", "This card has no IPv6 address now."))}
    <div class="form-grid" id="nw-s6" hidden>${field(L("نشانی", "Address"), `<input class="input ltr" id="nw-a6" value="${esc(a || "")}" placeholder="2001:db8::25" />`)}${field(L("طول پیشوند", "Prefix length"), `<input class="input ltr" type="number" min="16" max="128" id="nw-p6" value="${esc(p || "64")}" />`)}
      <div class="span-2">${field(L("دروازه (اختیاری)", "Gateway (optional)"), `<input class="input ltr" id="nw-g6" value="${esc(c.gateway || "")}" placeholder="fe80::1" />`)}</div></div></div></details>`;
}
function bindV6(root) { $("#nw-m6", root).addEventListener("change", (e) => { $("#nw-s6", root).hidden = e.target.value !== "static"; }); }
function readV6() {
  const m = val("nw-m6") || "keep"; const st = m === "static";
  return { mode6: m, address6: st ? val("nw-a6").trim() : "", prefix6: st ? intVal("nw-p6") : null, gateway6: st ? val("nw-g6").trim() : "" };
}

/* ------------------------------------------------------------------------------------- backups */
const WEEKDAYS = () => [L("دوشنبه", "Monday"), L("سه‌شنبه", "Tuesday"), L("چهارشنبه", "Wednesday"), L("پنجشنبه", "Thursday"), L("جمعه", "Friday"), L("شنبه", "Saturday"), L("یکشنبه", "Sunday")];
const RESTORE_STEPS = () => ({
  check: L("بررسی فایل پشتیبان", "Checking the backup"), save: L("گرفتن پشتیبان از وضع فعلی", "Saving the present state"), files: L("برگرداندن فایل‌ها", "Putting the files back"),
  start: L("راه‌اندازی دوباره برنامه", "Starting the service"), undo: L("برگشت به وضع قبلی", "Going back"),
});
function restoreBanner(r) {
  if (!r || !r.state || (r.state !== "running" && Date.now() / 1000 - (r.at || 0) > 7 * 86400)) return "";
  if (r.state === "running") return `<div class="banner info" id="bk-running">${ic("refresh")}<div class="b-body"><div class="b-title">${L("بازیابی در حال انجام است", "A restore is running")}</div><div class="b-text">${esc(RESTORE_STEPS()[r.step] || "")}${L("؛ برنامه چند دقیقه در دسترس نیست و بعد خودش برمی‌گردد. دستگاه را خاموش نکنید.", "; the service is away for a few minutes and comes back by itself. Do not switch the computer off.")}</div></div></div>`;
  const ok = r.state === "done";
  return `<div class="banner ${ok ? "ok" : "err"}">${ic(ok ? "check-circle" : "octagon")}<div class="b-body"><div class="b-title">${ok ? L("آخرین بازیابی انجام شد", "The last restore is done") : L("آخرین بازیابی انجام نشد", "The last restore did not work")}</div>
    <div class="b-text"><span class="mono">${esc(r.source || "")}</span>${ok ? "" : ` · ${esc(codeText(r.message))} ${r.step === "undone" || r.step === "refused" ? L("چیزی عوض نشد و وضع قبلی سر جایش است.", "Nothing changed; everything is as it was.") : L("برگشت به وضع قبلی هم کامل نشد؛ روی خود دستگاه sudo kiosk-mav-ctl status را ببینید و با پشتیبانی تماس بگیرید.", "Going back was not complete either; run sudo kiosk-mav-ctl status on the computer and contact support.")}`}</div></div></div>`;
}
async function sysBackups(box, top) {
  const d = await api("/api/admin/backups");
  const c = d.settings; const last = d.last;
  const dest = (id) => (d.destinations.find((x) => x.id === id) || {}).name || "";
  const nextText = c.every === "week" ? L(`هر ${WEEKDAYS()[c.weekday]}، ساعت`, `Every ${WEEKDAYS()[c.weekday]} at`) : L("هر روز، ساعت", "Every day at");
  const clock = `${num(c.hour, { minimumIntegerDigits: 2 })}:${num(c.minute, { minimumIntegerDigits: 2 })}`;
  box.innerHTML = `${top}<div class="stack">
    ${d.helper ? "" : helperMissing()}
    ${restoreBanner(d.restore)}
    ${last && !last.ok ? `<div class="banner err" id="bk-lasterr">${ic("alert")}<div class="b-body"><div class="b-title">${last.name ? L("پشتیبان گرفته شد، ولی کپی آن به مقصد نرسید", "The backup was made, but its copy did not reach the destination") : L("آخرین پشتیبان‌گیری انجام نشد", "The last backup failed")}</div><div class="b-text">${esc(when(last.at))} · ${esc(codeText(last.error, last.code))}</div></div></div>` : ""}
    <div class="card"><div class="row wrap" style="justify-content:space-between;align-items:flex-start;gap:16px">
      <div class="grow" style="min-width:240px"><div class="item-title">${L("پشتیبان خودکار", "Automatic backup")}</div>
        <div class="item-sub">${c.enabled ? `${nextText} <b>${clock}</b> · ${L(`${num(c.keep)} پشتیبان آخر نگه داشته می‌شود`, `the last ${c.keep} are kept`)}` : L("خاموش است؛ فقط وقتی پشتیبان گرفته می‌شود که خودتان بزنید.", "Off; a backup is made only when you ask for it.")}</div>
        <div class="item-sub">${c.destination_id ? L(`کپی رمزگذاری‌شده روی مقصد «${dest(c.destination_id)}» هم گذاشته می‌شود.`, `An encrypted copy also goes to “${dest(c.destination_id)}”.`) : `<span style="color:var(--warn)">${ic("alert", "ic-sm")} ${L("فقط روی دیسک همین دستگاه می‌ماند. اگر دیسک خراب شود پشتیبان هم از دست می‌رود؛ یک مقصد برای کپی انتخاب کنید.", "Kept only on this computer's disk. If the disk fails, the backup is gone too; choose a destination for a copy.")}</span>`}</div>
        ${last && last.ok ? `<div class="item-sub">${ic("check", "ic-sm")} ${L("آخرین پشتیبان:", "Last backup:")} ${esc(when(last.at))} · ${bytes(last.size)}</div>` : ""}</div>
      <div class="row wrap"><button type="button" class="btn btn-secondary" id="bk-set">${ic("sliders")}<span>${L("تنظیم…", "Settings…")}</span></button>
        <button type="button" class="btn btn-primary" id="bk-now" ${d.helper && !d.running ? "" : "disabled"}>${ic("plus")}<span>${d.running ? L("در حال گرفتن…", "Working…") : L("همین حالا پشتیبان بگیر", "Back up now")}</span></button></div></div>
      <p class="small muted" style="margin-top:10px">${L("پشتیبان شامل پایگاه داده (کاربران، گزارش‌ها، تنظیمات)، فایل تنظیمات، رمزها و کلیدهای دستگاه است. فایل‌های قرنطینه و بانک ویروس داخلش نیست.", "A backup holds the database (users, reports, settings), the settings files, the passwords and this computer's keys; not the quarantined files or virus databases.")}</p></div>
    <div><div class="section-title">${L("پشتیبان‌های این دستگاه", "Backups on this computer")}</div>
      ${d.backups.length ? `<div class="group">${d.backups.map((b) => `<div class="item"><span class="item-icon ok">${ic("package", "ic-sm")}</span><div class="grow" style="min-width:0"><div class="item-title">${esc(when(new Date(b.created_at * 1000).toISOString()))}</div><div class="item-sub"><span class="mono" style="overflow-wrap:anywhere">${esc(b.name)}</span> · ${bytes(b.size)}</div></div><span class="item-end">${manageBtn(`data-bk="${esc(b.name)}"`)}</span></div>`).join("")}</div>` : `<div class="card">${emptyState("package", L("هنوز پشتیبانی گرفته نشده", "No backup yet"))}</div>`}</div>
    <div class="card"><div class="row wrap" style="justify-content:space-between"><div class="grow" style="min-width:240px"><div class="item-title">${L("بازیابی از فایل", "Restore from a file")}</div><div class="item-sub">${L("فایلی که قبلاً از همین صفحه دانلود کرده‌اید یا روی مقصد کپی شده است (.kmavbak)؛ حتی روی دستگاهی که تازه نصب شده.", "A file downloaded here earlier or copied to a destination (.kmavbak); also on a newly installed computer.")}</div></div>
      <button type="button" class="btn btn-secondary" id="bk-file">${ic("arrow-up")}<span>${L("انتخاب فایل…", "Choose a file…")}</span></button></div></div>
  </div>`;
  $("#bk-set", box).addEventListener("click", () => backupSettingsSheet(d));
  $("#bk-now", box).addEventListener("click", (e) => busy(e.currentTarget, L("در حال گرفتن پشتیبان…", "Backing up…"), async () => {
    try { const r = await api("/api/admin/backups", { method: "POST" }); toast(r.ok ? L("پشتیبان گرفته شد.", "The backup is made.") : codeText(r.error, r.code), r.ok ? "ok" : "err"); } catch (err) { toast(err.message, "err"); }
    drawPage();
  }));
  $$("[data-bk]", box).forEach((b) => b.addEventListener("click", () => menu(b, [
    { label: L("دانلود کپی رمزگذاری‌شده…", "Download an encrypted copy…"), icon: "download", run: () => (OWN_SCREEN ? toast(ownScreenText(), "warn") : backupDownloadSheet(b.dataset.bk)) },
    { label: L("بازیابی از این پشتیبان…", "Restore this backup…"), icon: "undo", run: () => restoreSheet({ source: b.dataset.bk }) },
    "-",
    { label: L("حذف", "Delete"), icon: "trash", danger: true, run: async () => {
      if (!(await confirmSheet({ title: L("این پشتیبان حذف شود؟", "Delete this backup?"), text: L("کپی‌هایی که دانلود شده یا روی مقصد است پاک نمی‌شود.", "Copies you downloaded or that are on a destination stay."), confirm: L("حذف", "Delete"), danger: true }))) return;
      try { await api(`/api/admin/backups/${encodeURIComponent(b.dataset.bk)}`, { method: "DELETE" }); toast(L("حذف شد.", "Deleted."), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
    } },
  ])));
  $("#bk-file", box).addEventListener("click", () => restoreSheet({}));
  if (d.restore?.state === "running") S.timers.restore = setTimeout(() => { if (S.view === "admin" && S.admin === "system" && S.adminTab.system === "backup") drawPage(); }, 4000);
}
function backupSettingsSheet(d) {
  const c = d.settings; let every = c.every;
  const times = Array.from({ length: 24 }, (_, i) => `<option value="${i}" ${i === c.hour ? "selected" : ""}>${num(i, { minimumIntegerDigits: 2 })}</option>`).join("");
  const mins = [...new Set([0, 15, 30, 45, c.minute])].sort((a, b) => a - b).map((i) => `<option value="${i}" ${i === c.minute ? "selected" : ""}>${num(i, { minimumIntegerDigits: 2 })}</option>`).join("");
  const s = sheet({ title: L("پشتیبان خودکار", "Automatic backup"), wide: true,
    body: `<div class="group">${toggleRow("bs-on", L("خودکار پشتیبان گرفته شود", "Back up automatically"), L("اگر دستگاه در آن ساعت خاموش باشد، بعد از روشن شدن گرفته می‌شود. وسط انتقال شروع نمی‌شود.", "If the computer is off at that hour, it catches up later. It never starts during a transfer."), c.enabled)}</div>
      <div class="form-grid" style="margin-top:12px">
        ${field(L("هر چند وقت", "How often"), `<div class="seg" role="radiogroup" id="bs-every">${[["day", L("هر روز", "Every day")], ["week", L("هر هفته", "Every week")]].map(([v, l]) => `<button type="button" role="radio" data-v="${v}" aria-checked="${every === v}">${l}</button>`).join("")}</div>`)}
        <div id="bs-wd">${field(L("روز", "Day"), `<select class="select" id="bs-day">${[5, 6, 0, 1, 2, 3, 4].map((i) => `<option value="${i}" ${i === c.weekday ? "selected" : ""}>${WEEKDAYS()[i]}</option>`).join("")}</select>`)}</div>
        <div class="field"><label for="bs-h">${L("ساعت", "Time")}</label><div class="row ltr" style="gap:6px;justify-content:flex-end"><select class="select" id="bs-h" aria-label="${L("ساعت", "Hour")}">${times}</select>:<select class="select" id="bs-m" aria-label="${L("دقیقه", "Minute")}">${mins}</select></div></div>
        ${field(L("چند پشتیبان آخر نگه داشته شود", "How many to keep"), `<input class="input ltr" type="number" min="1" max="100" id="bs-keep" value="${c.keep}" />`)}
      </div>
      <div class="section-title">${L("کپی جای دیگر", "A copy elsewhere")}</div>
      ${field(L("مقصد کپی", "Destination of the copy"), `<select class="select" id="bs-dest"><option value="0">${L("بدون کپی", "No copy")}</option>${d.destinations.map((x) => `<option value="${x.id}" ${x.id === c.destination_id ? "selected" : ""}>${esc(x.name)}</option>`).join("")}</select>`, d.destinations.length ? L("در پوشه kiosk-mav-backups روی آن مقصد. کپی‌های قدیمی آنجا خودکار پاک نمی‌شوند.", "In the folder kiosk-mav-backups there. Old copies there are not deleted automatically.") : L("هنوز مقصدی تعریف نشده است.", "No destination is defined yet."))}
      ${secretField("bs-pw", L("عبارت رمز کپی‌ها", "Passphrase of the copies"), d.has_passphrase, L("کپی‌ها با این عبارت رمزگذاری می‌شوند (دست‌کم ۸ نویسه). آن را جای امنی خارج از این دستگاه نگه دارید: بدون آن هیچ‌کس، حتی سازنده، نمی‌تواند کپی را باز کند.", "Copies are encrypted with it (at least 8 characters). Keep it somewhere outside this computer: without it nobody can open a copy."))}${errLine("bs-err")}`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button><button type="button" class="btn btn-primary" id="bs-ok">${L("ذخیره", "Save")}</button>` });
  const paint = () => { $("#bs-wd", s.el).hidden = every !== "week"; $$("#bs-every [data-v]", s.el).forEach((x) => x.setAttribute("aria-checked", String(x.dataset.v === every))); };
  $$("#bs-every [data-v]", s.el).forEach((b) => b.addEventListener("click", () => { every = b.dataset.v; paint(); }));
  paint();
  $("#bs-ok", s.el).addEventListener("click", (e) => busy(e.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
    try {
      await api("/api/admin/backups/settings", { method: "PUT", json: { enabled: checked("bs-on"), every, weekday: intVal("bs-day"), hour: intVal("bs-h"), minute: intVal("bs-m"), keep: intVal("bs-keep"), destination_id: intVal("bs-dest"), passphrase: readSecret("bs-pw") } });
      s.close(); toast(L("تنظیم پشتیبان ذخیره شد.", "The backup settings are saved."), "ok"); drawPage();
    } catch (ex) { showErr("bs-err", s.el, ex.message); }
  }));
}
function backupDownloadSheet(name) {
  const s = sheet({ title: L("دانلود کپی رمزگذاری‌شده", "Download an encrypted copy"),
    body: `<p class="muted">${L("پشتیبان همه رمزها و کلیدهای دستگاه را دارد، پس فقط رمزگذاری‌شده از دستگاه بیرون می‌رود. یک عبارت رمز بسازید و جای امنی نگه دارید؛ هنگام بازیابی لازم است.", "A backup holds every password and key of this computer, so it leaves only encrypted. Choose a passphrase and keep it safe; restoring needs it.")}</p>
      ${field(L("عبارت رمز", "Passphrase"), `<input class="input ltr" type="password" id="bd-pw" maxlength="200" autocomplete="new-password" />`, L("دست‌کم ۸ نویسه.", "At least 8 characters."))}${field(L("تکرار عبارت رمز", "Repeat it"), `<input class="input ltr" type="password" id="bd-pw2" maxlength="200" autocomplete="new-password" />`)}${errLine("bd-err")}`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button><button type="button" class="btn btn-primary" id="bd-ok">${ic("download")}<span>${L("دانلود", "Download")}</span></button>` });
  $("#bd-ok", s.el).addEventListener("click", (e) => busy(e.currentTarget, L("در حال رمزگذاری…", "Encrypting…"), async () => {
    const passphrase = val("bd-pw");
    if (passphrase !== val("bd-pw2")) { showErr("bd-err", s.el, L("دو عبارت رمز یکی نیستند.", "The two passphrases differ.")); return; }
    try {
      const res = await fetch(`/api/admin/backups/${encodeURIComponent(name)}/download`, { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRF-Token": getCookie("kiosk_mav_csrf") }, body: JSON.stringify({ passphrase }) });
      if (!res.ok) throw apiError(res.status, await res.text());
      saveBlob(await res.blob(), (res.headers.get("Content-Disposition") || "").match(/filename="([^"]+)"/)?.[1] || name.replace(/\.tar\.gz$/, ".kmavbak"));
      s.close(); toast(L("دانلود شد. عبارت رمز را گم نکنید.", "Downloaded. Keep the passphrase."), "ok");
    } catch (ex) { showErr("bd-err", s.el, ex.message); }
  }));
}
function restoreSheet({ source }) {
  let up = null;
  const s = sheet({ title: L("بازیابی از پشتیبان", "Restore from a backup"), wide: true,
    body: `<div class="banner warn">${ic("alert")}<div class="b-body"><div class="b-title">${L("وضع فعلی دستگاه با پشتیبان جایگزین می‌شود", "The present state is replaced by the backup")}</div><div class="b-text">${LM("کاربران، تنظیمات، رمزها و گزارش‌ها به همان روز برمی‌گردند و هر چه بعد از آن ثبت شده از گزارش‌ها می‌رود. کیوسک چند دقیقه در دسترس نیست. پیش از شروع، خودش از وضع فعلی پشتیبان می‌گیرد و اگر برنامه بعد از بازیابی بالا نیاید، خودکار به آن برمی‌گردد.", "Users, settings, passwords and reports go back to that day; anything recorded since is gone from the reports. The kiosk is away for a few minutes. It saves the present state first and goes back to it by itself if the service does not start.")}</div></div></div>
      ${source ? `<dl class="kv"><dt>${L("پشتیبان", "Backup")}</dt><dd class="mono">${esc(source)}</dd></dl>` : `<div class="field"><label for="rs-file">${L("فایل پشتیبان", "Backup file")}</label><input type="file" id="rs-file" accept=".kmavbak,.gz" /></div>`}
      <div id="rs-pp" ${source ? "hidden" : ""}>${field(L("عبارت رمز فایل", "Passphrase of the file"), `<input class="input ltr" type="password" id="rs-pw" maxlength="200" autocomplete="off" />`, L("همان که هنگام دانلود یا در تنظیم کپی‌ها گذاشتید. برای فایل رمزنشده خالی بگذارید.", "The one chosen when downloading or in the copy settings. Leave it empty for an unencrypted file."))}</div>
      <div class="section-title">${L("تأیید با حساب شما", "Confirm with your account")}</div>
      <div class="form-grid">${field(L("رمز ورود شما", "Your password"), `<input class="input ltr" type="password" id="rs-me" autocomplete="current-password" />`)}
        ${S.user.totp_enabled ? field(L("کد دومرحله‌ای", "Two-step code"), `<input class="input ltr" id="rs-otp" maxlength="20" autocomplete="one-time-code" />`) : ""}</div>${errLine("rs-err")}`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button><button type="button" class="btn btn-danger" id="rs-ok">${L("بازیابی", "Restore")}</button>` });
  $("#rs-ok", s.el).addEventListener("click", (e) => busy(e.currentTarget, L("در حال بررسی…", "Checking…"), async () => {
    showErr("rs-err", s.el, "");
    try {
      let src = source;
      if (!src) {
        const f = $("#rs-file", s.el).files[0];
        if (!f) { showErr("rs-err", s.el, L("فایل پشتیبان را انتخاب کنید.", "Choose the backup file.")); return; }
        if (!val("rs-me")) { showErr("rs-err", s.el, L("رمز ورودتان را بنویسید.", "Type your password.")); return; }
        if (!up || up.file !== f) up = { file: f, ...(await sendFile("/api/admin/backups/upload", f)) };
        if (up.encrypted && !val("rs-pw")) { showErr("rs-err", s.el, L("این فایل رمزگذاری شده است؛ عبارت رمزش را بنویسید.", "This file is encrypted; type its passphrase.")); return; }
        src = up.id;
      }
      await api("/api/admin/backups/restore", { method: "POST", json: { source: src, passphrase: val("rs-pw"), password: val("rs-me"), otp: val("rs-otp").trim() || null } });
      s.close(); toast(L("بازیابی شروع شد.", "The restore has started."), "ok"); drawPage();
    } catch (ex) { showErr("rs-err", s.el, ex.message); }
  }));
}
