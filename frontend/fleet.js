/* Kiosk-MAV console pages for the whole fleet (2.17), loaded after app.js: upgrading the devices, messages about alerts,
 * and the shared setup of a group. Server side: central/rollouts.py, central/notify.py, central/shared.py. */
"use strict";

const ltr = (t) => `<span class="ltr mono" style="unicode-bidi:isolate">${esc(t)}</span>`;
const deviceCount = (n) => L(`${num(n)} دستگاه`, `${n} device${n === 1 ? "" : "s"}`);

/* ------------------------------------------------------------------------------------- names of what a group manages */
const SETUP_PARTS = () => ({
  formats: [L("فرمت‌های سفارشی", "Custom formats"), "file-text"], destinations: [L("مقصدها", "Destinations"), "server"],
  roles: [L("نقش‌ها", "Roles"), "key"], engines: [L("انتخاب آنتی‌ویروس‌ها", "Antivirus choices"), "bug"],
});
const SETUP_ONE = () => ({ formats: L("فرمت", "Format"), destinations: L("مقصد", "Destination"), roles: L("نقش", "Role"), engines: L("آنتی‌ویروس", "Antivirus") });
const SETUP_FIELDS = () => ({
  display_name: L("نام نمایشی", "display name"), description: L("توضیح", "description"), max_file_size_mb: L("بیشترین حجم هر فایل (MB)", "largest file (MB)"),
  max_session_size_mb: L("بیشترین حجم هر انتقال (MB)", "largest transfer (MB)"), max_files_per_session: L("بیشترین تعداد فایل", "most files"),
  allowed_extensions: L("فرمت‌های مجاز", "allowed formats"), destinations: L("مقصدها", "destinations"), active_content_action: L("ماکرو و محتوای فعال", "macros and active content"),
  archive_action: L("فایل فشرده", "archives"), software_action: L("نرم‌افزار", "software"), software_approvals: L("تعداد تأیید نرم‌افزار", "software approvals"),
  driver: L("نوع", "type"), enabled: L("روشن بودن", "enabled"), is_default: L("پیش‌فرض بودن", "default"), path_template: L("پوشه‌بندی", "folder pattern"), config: L("نشانی و مشخصات", "address and details"),
  password: L("رمز", "password"), required: L("الزامی بودن", "required"), priority: L("اولویت", "order"), oversize_policy: L("فایل بزرگ‌تر از حد", "oversized files"), timeout_seconds: L("مهلت بررسی", "time limit"),
  max_db_age_hours: L("عمر مجاز بانک ویروس", "allowed database age"), signatures: L("امضاها", "signatures"), label: L("نام", "name"), kind: L("نوع", "kind"),
});
/* "shared.<part>.<name>[.<field>]" in words; a name may itself contain dots, so only a known last part is a field */
function managedName(key, labels = {}) {
  const m = String(key).match(/^shared\.(formats|destinations|roles|engines)\.(.+)$/);
  if (!m) return labels[key] || key;
  const cut = m[2].lastIndexOf(".");
  const what = cut > 0 ? SETUP_FIELDS()[m[2].slice(cut + 1)] : "";
  const name = what ? m[2].slice(0, cut) : m[2];
  const shown = m[1] === "engines" ? AV_NAMES[name.split(":")[1] || name.split(":")[0]] || name.replace(/:$/, "") : name;
  return `${SETUP_ONE()[m[1]]} «${shown}»${what ? `: ${what}` : ""}`;
}
function plainValue(v) {
  if (v === true) return L("روشن", "on");
  if (v === false) return L("خاموش", "off");
  if (v === null || v === undefined || v === "" || (Array.isArray(v) && !v.length)) return L("خالی", "empty");
  if (Array.isArray(v)) return v.map(plainValue).join(L("، ", ", "));
  if (typeof v === "object") return Object.entries(v).map(([k, x]) => `${k}: ${plainValue(x)}`).join(L("، ", ", "));
  return typeof v === "number" ? num(v) : said(String(v));
}

/* ------------------------------------------------------------------------------------- upgrade the devices */
const RO_STATE = () => ({
  pending: ["off", L("در نوبت", "In line")], offered: ["tint", L("منتظر دستگاه", "Waiting for the device")], waiting: ["tint", L("منتظر زمان مناسب", "Waiting for the right time")],
  downloading: ["tint", L("در حال دانلود", "Downloading")], installing: ["tint", L("در حال نصب", "Installing")], done: ["ok", L("ارتقا یافت", "Upgraded")],
  failed: ["err", L("ناموفق", "Failed")], skipped: ["off", L("رد شد", "Skipped")],
});
/* What went wrong on one device. NO_KEY is also a certificate message, so it has its own text here. */
function rolloutError(d) {
  if (!d.error) return "";
  if (d.error === "NO_KEY") return L("این دستگاه کلید انتشار را ندارد؛ یک بار نسخه امضاشده را دستی روی آن نصب کنید.", "This device has no release key; install one signed release on it by hand.");
  if (d.error.startsWith("NOT_READY:")) return `${codeText("", "NOT_READY")} ${d.error.slice(10).split(",").map((k) => (HEALTH()[k.trim()] || [k.trim()])[0]).join(L("، ", ", "))}`;
  return codeText(d.error);
}
const WHY_NOT = (c) => ({ current: L("همین نسخه یا تازه‌تر را دارد", "Already has this version or a newer one"), too_old: L("نسخه‌اش قدیمی‌تر از ۲.۱۷ است؛ یک بار دستی ارتقا دهید", "Older than 2.17; upgrade it once by hand"), no_key: L("کلید انتشار را ندارد؛ یک بار نسخه امضاشده را دستی نصب کنید", "Has no release key; install one signed release by hand") })[c.why_not] || "";
const hoursText = (h) => (h ? L(`ساعت ${num(h[0])} تا ${num(h[1])} به وقت هر دستگاه`, `${h[0]}:00 to ${h[1]}:00, each device's own time`) : L("هر ساعتی", "any time"));

PAGES.rollout = async (box) => {
  const d = await api("/api/central/rollout");
  const able = d.candidates.filter((c) => !c.why_not);
  const live = d.rollout && ["running", "stopped"].includes(d.rollout.state);
  box.innerHTML = `${pageHead(L("ارتقای دستگاه‌ها", "Upgrade devices"), L("نسخه تازه برنامه را یک بار اینجا بدهید. کنسول آن را اول به چند دستگاه آزمایشی و بعد گروه‌گروه به بقیه می‌رساند و با اولین خطا می‌ایستد.", "Hand over a new version once. The console gives it to a few trial devices first, then to the others in groups, and stops at the first failure."))}
    <div class="stack">
      <div class="card stack-sm" id="ro-rel">
        <div class="row" style="justify-content:space-between;gap:12px;flex-wrap:wrap"><div>
          <div class="item-title">${d.release ? L(`نسخه ${d.release.version} آماده است`, `Version ${d.release.version} is ready`) : L("هنوز بسته‌ای داده نشده", "No package yet")}</div>
          <div class="small muted">${d.release ? `${L("امضایش بررسی شده و درست است", "Its signature was checked and is valid")} · ${bytes(d.release.size)} · ${esc(when(d.release.uploaded_at))} · ${esc(d.release.uploaded_by)}` : L("فایل kiosk-mav-X.Y.Z.tar.gz را از صفحه انتشارها بگیرید. فقط بسته‌ای پذیرفته می‌شود که با کلید انتشار امضا شده باشد.", "Take kiosk-mav-X.Y.Z.tar.gz from the releases page. Only a package signed with the release key is accepted.")}</div></div>
          <div class="row wrap">${live ? "" : `<input type="file" class="sr-only" id="ro-file" accept=".gz,.tgz" /><label class="btn file-btn ${d.release ? "btn-secondary" : "btn-primary"}" for="ro-file">${ic("arrow-up")}<span>${d.release ? L("بسته دیگر…", "Another package…") : L("انتخاب بسته…", "Choose the package…")}</span></label>`}
            ${d.release && !live ? `<button type="button" class="btn btn-primary" id="ro-new" ${able.length ? "" : "disabled"}>${ic("play")}<span>${L("شروع ارتقا…", "Start upgrading…")}</span></button>` : ""}</div></div>
        ${d.release && !live && !able.length ? `<div class="small muted">${L("دستگاهی نیست که به این نسخه نیاز داشته باشد و بشود از اینجا ارتقایش داد.", "No device needs this version and can be upgraded from here.")}</div>` : ""}
        ${errLine("ro-err")}</div>
      <div id="ro-run">${rolloutHtml(d)}</div>
      ${rolloutCandidates(d)}
    </div>`;
  $("#ro-file", box)?.addEventListener("change", async (e) => {
    const f = e.target.files[0]; e.target.value = "";
    if (!f) return;
    showErr("ro-err", box, "");
    try { const r = await sendFile("/api/central/rollout/release", f, { checking: L("فایل رسید؛ در حال بررسی امضا…", "The file arrived; checking its signature…") }); toast(L(`نسخه ${r.version} آماده ارتقاست.`, `Version ${r.version} is ready.`), "ok"); drawPage(); } catch (ex) { showErr("ro-err", box, ex.message); }
  });
  $("#ro-new", box)?.addEventListener("click", () => rolloutSheet(d, able));
  bindRollout(box, d);
  clearInterval(S.timers.rollout);
  if (live) S.timers.rollout = setInterval(async () => {
    const host = $("#ro-run");
    if (!host) { clearInterval(S.timers.rollout); return; }
    try {
      const n = await api("/api/central/rollout");
      if (!n.rollout || !["running", "stopped"].includes(n.rollout.state)) { drawPage(); return; }
      if (sheetStack.length || host.contains(document.activeElement)) return;  // never redraw under a finger or a question
      host.innerHTML = rolloutHtml(n); bindRollout(box, n);
    } catch { /* the next round tries again */ }
  }, 5000);
};
function rolloutCandidates(d) {
  const no = d.candidates.filter((c) => ["too_old", "no_key"].includes(c.why_not));
  if (!no.length) return "";
  return `<details class="card"><summary><strong>${L(`${deviceCount(no.length)} را نمی‌شود از اینجا ارتقا داد`, `${deviceCount(no.length)} cannot be upgraded from here`)}</strong></summary>
    <div class="group" style="margin-top:12px">${no.map((c) => `<div class="item"><span class="item-icon neutral">${ic("monitor", "ic-sm")}</span><div class="grow"><div class="item-title">${esc(c.name)} <span class="small muted">${ltr(c.version || "?")}</span></div><div class="item-sub">${esc(WHY_NOT(c))}</div></div></div>`).join("")}</div></details>`;
}
function rolloutHtml(d) {
  const r = d.rollout;
  if (!r) return `<div class="card">${emptyState("package", L("هنوز ارتقایی انجام نشده", "No upgrade yet"), L("پیشرفت هر دستگاه اینجا دیده می‌شود.", "The progress of each device appears here."))}</div>`;
  const n = (...s) => r.devices.filter((x) => s.includes(x.state)).length;
  const done = n("done"), failed = n("failed"), skipped = n("skipped"), total = r.devices.length;
  const busyNow = n("offered", "waiting", "downloading", "installing");
  const kind = { running: "info", stopped: "warn", done: failed || skipped ? "warn" : "ok", cancelled: "warn" }[r.state];
  const title = { running: L(`در حال ارتقا به نسخه ${r.version}`, `Upgrading to version ${r.version}`), stopped: failed ? L("ارتقا به‌خاطر خطا متوقف شد", "The upgrade stopped because of a failure") : L("ارتقا موقتاً متوقف است", "The upgrade is paused"),
    done: L(`ارتقا به نسخه ${r.version} تمام شد`, `The upgrade to version ${r.version} is finished`), cancelled: L(`ارتقا به نسخه ${r.version} لغو شد`, `The upgrade to version ${r.version} was cancelled`) }[r.state];
  const soaking = r.state === "running" && !busyNow && done && n("pending");
  const text = r.state === "stopped" && failed ? L("به دستگاه تازه‌ای چیزی داده نمی‌شود. دستگاه ناموفق خودش به نسخه قبلی برگشته است، مگر اینکه خطایش «برنگشت» باشد. مشکل را ببینید و بعد تصمیم بگیرید.", "Nothing more is handed out. A failed device went back to its old version by itself, unless it did not come back at all. Look at the problem, then decide.")
    : r.state === "stopped" ? L("دستگاه‌هایی که شروع کرده‌اند کارشان را تمام می‌کنند؛ بقیه منتظر می‌مانند.", "Devices that have started finish; the others wait.")
    : soaking ? L(`دستگاه‌های قبلی درست کار می‌کنند؛ گروه بعدی ${num(r.soak_minutes)} دقیقه بعد از آخرین ارتقا شروع می‌شود.`, `The devices before work; the next group starts ${r.soak_minutes} minutes after the last upgrade.`)
    : r.state === "running" && !busyNow && n("pending") ? L("دستگاه‌های باقی‌مانده وصل نیستند؛ با اولین اتصال شروع می‌شود.", "The devices left are not connected; it starts as soon as one is.")
    : r.state === "running" ? L("هر دستگاه منتظر پایان انتقال جاری می‌ماند، پشتیبان می‌گیرد و اگر نسخه تازه بالا نیاید به نسخه قبلی برمی‌گردد.", "Each device waits for a running transfer, makes a backup and goes back if the new version does not start.") : "";
  const act = r.state === "running" ? `<button type="button" class="btn btn-secondary" data-ro="pause">${ic("stop", "ic-sm")}<span>${L("توقف موقت", "Pause")}</span></button>`
    : r.state !== "stopped" ? "" : failed ? `<button type="button" class="btn btn-primary" data-ro="retry">${ic("refresh", "ic-sm")}<span>${L("دوباره روی دستگاه ناموفق", "Try the failed device again")}</span></button><button type="button" class="btn btn-secondary" data-ro="skip">${L("رد کردنش و ادامه با بقیه", "Skip it and go on")}</button>`
      : `<button type="button" class="btn btn-primary" data-ro="continue">${ic("play", "ic-sm")}<span>${L("ادامه", "Continue")}</span></button>`;
  const order = { failed: 0, installing: 1, downloading: 1, waiting: 1, offered: 1, pending: 2, done: 3, skipped: 4 };
  const rows = [...r.devices].sort((a, b) => order[a.state] - order[b.state]);
  return `<div class="card stack-sm">
    <div class="banner ${kind}">${ic(kind === "ok" ? "check-circle" : kind === "info" ? "refresh" : "alert")}<div class="b-body"><div class="b-title">${esc(title)}</div>${text ? `<div class="b-text">${text}</div>` : ""}</div></div>
    <div class="progress ${kind === "ok" ? "ok" : ""}" role="progressbar" aria-valuemin="0" aria-valuemax="${total}" aria-valuenow="${done}" aria-label="${L("پیشرفت ارتقا", "Upgrade progress")}"><span style="width:${Math.round(100 * (done + skipped) / total)}%"></span></div>
    <div class="small muted">${[L(`${num(done)} از ${num(total)} دستگاه ارتقا یافت`, `${done} of ${deviceCount(total)} upgraded`), failed ? L(`${num(failed)} ناموفق`, `${failed} failed`) : "", skipped ? L(`${num(skipped)} رد شد`, `${skipped} skipped`) : "", L(`شروع ${when(r.started_at)} (${r.started_by})`, `started ${when(r.started_at)} (${r.started_by})`), hoursText(r.hours)].filter(Boolean).map(esc).join(" · ")}</div>
    ${act ? `<div class="row wrap">${act}<span class="grow"></span><button type="button" class="btn btn-quiet" data-ro="cancel">${ic("x", "ic-sm")}<span>${L("لغو ارتقا", "Cancel the upgrade")}</span></button></div>` : ""}
    <div class="group">${rows.map((x) => { const [k, l] = RO_STATE()[x.state] || ["", x.state]; const err = rolloutError(x); return `<div class="item"><span class="item-icon ${x.state === "failed" ? "err" : x.state === "done" ? "ok" : "neutral"}">${ic(x.state === "failed" ? "alert" : x.state === "done" ? "check" : "monitor", "ic-sm")}</span>
      <div class="grow"><div class="item-title">${esc(x.name)} <span class="small muted">${ltr(x.version || x.from || "")}</span></div><div class="item-sub">${[err, x.state === "waiting" && x.why ? (x.why === "busy" ? L("منتظر پایان انتقال", "waiting for a transfer to end") : L("منتظر ساعت مجاز", "waiting for the allowed hours")) : "", !x.online && !["done", "skipped"].includes(x.state) ? L("الان وصل نیست", "not connected now") : "", when(x.at)].filter(Boolean).map(esc).join(" · ")}</div></div>
      <span class="item-end">${stateChip(k, l)}</span></div>`; }).join("")}</div></div>`;
}
function bindRollout(box, d) {
  $$("[data-ro]", box).forEach((b) => b.addEventListener("click", async () => {
    const action = b.dataset.ro;
    if (action === "cancel" && !(await confirmSheet({ title: L("ارتقا لغو شود؟", "Cancel the upgrade?"), confirm: L("لغو ارتقا", "Cancel the upgrade"), danger: true, text: L("دستگاه‌هایی که ارتقا یافته‌اند همان‌طور می‌مانند و دستگاهی که در حال نصب است کارش را تمام می‌کند. بقیه با نسخه فعلی می‌مانند.", "Upgraded devices stay as they are and a device that is installing finishes. The others keep their version.") }))) return;
    busy(b, "…", async () => { try { await api("/api/central/rollout/action", { method: "POST", json: { action } }); drawPage(); } catch (ex) { toast(ex.message, "err"); drawPage(); } });
  }));
}
async function rolloutSheet(d, able) {
  let groups = [];
  try { groups = await api("/api/central/groups"); } catch { /* names of groups are only a help */ }
  const gname = (id) => (groups.find((g) => g.id === id) || {}).name || L("بدون گروه", "No group");
  const order = [...able].sort((a, b) => (b.state === "online") - (a.state === "online") || a.name.localeCompare(b.name, S.lang));
  const trial = (order.find((c) => c.state === "online") || {}).id;
  const hourList = (sel, end) => Array.from({ length: 24 }, (_, i) => i + (end ? 1 : 0)).map((i) => `<option value="${i}" ${i === sel ? "selected" : ""}>${num(i, { minimumIntegerDigits: 2 })}</option>`).join("");
  const s = sheet({ title: L(`ارتقا به نسخه ${d.release.version}`, `Upgrade to version ${d.release.version}`), wide: true,
    body: `<div class="section-title" style="margin-top:0">${L("کدام دستگاه‌ها", "Which devices")}</div>
      <label class="check-line"><input type="checkbox" id="rs-all" checked /><span>${L("همه", "All")} <span class="muted small" id="rs-n"></span></span></label>
      <div class="group" style="max-height:320px;overflow:auto">${order.map((c) => `<div class="item no-icon"><label class="tick-label grow"><input type="checkbox" data-dev="${c.id}" checked /><span><span class="item-title">${esc(c.name)}</span> <span class="small muted">${ltr(c.version)} · ${esc(gname(c.group_id))}${c.state === "online" ? "" : ` · ${esc((DEVICE_STATE()[c.state] || ["", c.state])[1])}`}</span></span></label>
        <label class="tick-label"><input type="checkbox" data-trial="${c.id}" ${c.id === trial ? "checked" : ""} /><span class="small">${L("آزمایشی", "Trial")}</span></label></div>`).join("")}</div>
      <p class="small muted">${L("دستگاه‌های آزمایشی اول ارتقا می‌یابند و بقیه منتظر نتیجه‌شان می‌مانند. دستگاهی را انتخاب کنید که در دسترس شماست.", "Trial devices go first and the others wait for them. Choose one you can get to.")}</p>
      <div class="form-grid">
        ${field(L("هر بار چند دستگاه", "How many at a time"), `<input class="input ltr" type="number" id="rs-batch" min="1" max="100" value="5" />`)}
        ${field(L("فاصله بین گروه‌ها (دقیقه)", "Wait between groups (minutes)"), `<input class="input ltr" type="number" id="rs-soak" min="0" max="10080" value="30" />`, L("در این مدت معلوم می‌شود دستگاه‌های قبلی درست کار می‌کنند.", "Time to see that the devices before work."))}
      </div>
      <div class="group">${toggleRow("rs-hours", L("فقط در ساعت‌های مشخص", "Only at certain hours"), L("به وقت خود هر دستگاه، مثلاً شب‌ها. هر دستگاه هنگام ارتقا چند دقیقه در دسترس نیست.", "By each device's own clock, such as at night. A device is unavailable for a few minutes while upgrading."), false)}</div>
      <div class="row wrap" id="rs-hrow" hidden style="margin-top:12px"><span>${L("از ساعت", "From")}</span><select class="select" id="rs-from" aria-label="${L("از ساعت", "From hour")}" style="width:auto">${hourList(20, false)}</select><span>${L("تا", "to")}</span><select class="select" id="rs-to" aria-label="${L("تا ساعت", "To hour")}" style="width:auto">${hourList(6, true)}</select></div>
      ${errLine("rs-err")}`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button><button type="button" class="btn btn-primary" id="rs-ok">${ic("play")}<span>${L("شروع ارتقا", "Start upgrading")}</span></button>` });
  const devs = () => $$("[data-dev]:checked", s.el).map((x) => Number(x.dataset.dev));
  const paint = () => {
    const on = devs();
    $("#rs-n", s.el).textContent = L(`(${num(on.length)} از ${num(able.length)})`, `(${on.length} of ${able.length})`);
    $("#rs-all", s.el).checked = on.length === able.length; $("#rs-all", s.el).indeterminate = on.length > 0 && on.length < able.length;
    $$("[data-trial]", s.el).forEach((t) => { t.disabled = !on.includes(Number(t.dataset.trial)); if (t.disabled) t.checked = false; });
    $("#rs-ok", s.el).disabled = !on.length;
  };
  $("#rs-all", s.el).addEventListener("change", (e) => { $$("[data-dev]", s.el).forEach((x) => { x.checked = e.target.checked; }); paint(); });
  $$("[data-dev]", s.el).forEach((x) => x.addEventListener("change", paint));
  $("#rs-hours", s.el).addEventListener("change", (e) => { $("#rs-hrow", s.el).hidden = !e.target.checked; });
  paint();
  $("#rs-ok", s.el).addEventListener("click", (e) => busy(e.currentTarget, L("در حال شروع…", "Starting…"), async () => {
    try {
      await api("/api/central/rollout/start", { method: "POST", json: { devices: devs(), canary: $$("[data-trial]:checked", s.el).map((x) => Number(x.dataset.trial)), batch: intVal("rs-batch"), soak_minutes: intVal("rs-soak"), hours: checked("rs-hours") ? [intVal("rs-from"), intVal("rs-to")] : null } });
      s.close(); toast(L("ارتقا شروع شد. می‌توانید این صفحه را ببندید؛ کار ادامه دارد.", "The upgrade started. You can leave this page; it goes on."), "ok"); drawPage();
    } catch (ex) { showErr("rs-err", s.el, ex.message); }
  }));
}

/* ------------------------------------------------------------------------------------- messages about alerts */
const TEST_RESULT = () => ({
  not_set: L("هنوز همه خانه‌های لازم پر نشده است.", "Some needed fields are still empty."), dns: L("این نام سرور پیدا نشد؛ نشانی و DNS کنسول را بررسی کنید.", "The server name was not found; check the address and the console's DNS."),
  refused: L("سرور اتصال را نپذیرفت؛ پورت یا فایروال را بررسی کنید.", "The server refused the connection; check the port or the firewall."), timeout: L("سرور جواب نداد؛ شبکه و فایروال را بررسی کنید.", "The server did not answer; check the network and the firewall."),
  tls: L("اتصال امن برقرار نشد؛ گواهی سرور یا نوع امنیت (TLS / STARTTLS) را بررسی کنید.", "No secure connection; check the server's certificate or the security type (TLS / STARTTLS)."), auth: L("نام کاربری، رمز یا توکن پذیرفته نشد.", "The user name, password or token was refused."),
  rejected: L("سرور پیام را نپذیرفت؛ فرستنده، گیرنده یا قالب درخواست را بررسی کنید.", "The server refused the message; check the sender, the recipient or the request format."), other: L("فرستادن انجام نشد.", "Sending failed."),
});
const CHANNEL = () => ({ email: [L("ایمیل", "E-mail"), "mail"], sms: [L("پیامک", "SMS"), "phone"], webhook: [L("وب‌هوک", "Webhook"), "globe"] });
const NOTIFY_FIELDS = () => ({ smtp_host: L("سرور ایمیل", "Mail server"), email_from: L("نشانی فرستنده", "Sender address"), email_to: L("گیرنده‌ها", "Recipients"), sms_url: L("نشانی سرویس پیامک", "SMS service address"), sms_to: L("شماره‌ها", "Numbers"), webhook_url: L("نشانی وب‌هوک", "Webhook address"), ca_file: L("فایل CA", "CA file") });
const splitList = (id) => val(id).split(/[\s,،;؛]+/).map((x) => x.trim()).filter(Boolean);
/* Phone numbers typed with Persian digits */
const latinDigits = (t) => String(t).replace(/[۰-۹]/g, (c) => "۰۱۲۳۴۵۶۷۸۹".indexOf(c)).replace(/[٠-٩]/g, (c) => "٠١٢٣٤٥٦٧٨٩".indexOf(c));

PAGES.notify = async (box) => {
  const c = await api("/api/central/notify");
  let sec = c.smtp_security, method = c.sms_method, lang = c.language;
  const seg = (id, cur, list) => `<div class="seg" role="radiogroup" id="${id}">${list.map(([v, l]) => `<button type="button" role="radio" data-v="${v}" aria-checked="${cur === v}">${esc(l)}</button>`).join("")}</div>`;
  const status = (ch) => !c[`${ch}_enabled`] ? stateChip("off", L("خاموش", "Off")) : c.missing[ch].length ? stateChip("warn", L("ناقص", "Incomplete")) : stateChip("ok", L("روشن", "On"));
  const card = (ch, sub, inner) => `<details class="card nt-ch" ${c[`${ch}_enabled`] ? "open" : ""} data-ch="${ch}"><summary class="row" style="gap:12px"><span class="item-icon">${ic(CHANNEL()[ch][1], "ic-sm")}</span><strong class="grow">${CHANNEL()[ch][0]}</strong>${status(ch)}</summary>
    <div class="stack-sm" style="margin-top:12px"><div class="group">${toggleRow(`nt-${ch}-on`, L("از این راه فرستاده شود", "Send this way"), sub, c[`${ch}_enabled`])}</div>
      ${c[`${ch}_enabled`] && c.missing[ch].length ? `<div class="hint" style="color:var(--warn)">${ic("alert", "ic-sm")} ${L("هنوز پر نشده:", "Still empty:")} ${esc(c.missing[ch].map((f) => NOTIFY_FIELDS()[f]).join(L("، ", ", ")))}</div>` : ""}
      ${inner}<div class="row wrap"><button type="button" class="btn btn-secondary" data-test="${ch}">${ic("check-circle", "ic-sm")}<span>${L("ذخیره و فرستادن پیام آزمایشی", "Save and send a test")}</span></button></div><div role="status" data-res="${ch}"></div></div></details>`;
  box.innerHTML = `${pageHead(L("اطلاع‌رسانی", "Messages"), L("وقتی کنسول هشداری می‌دهد، بیرون از کنسول هم خبر بدهد: با ایمیل، پیامک یا وب‌هوک.", "Tell people about the console's alerts outside the console: by e-mail, SMS or webhook."))}
    ${c.active.length ? "" : `<div class="banner info">${ic("bell")}<div class="b-body"><div class="b-title">${L("هنوز پیامی فرستاده نمی‌شود", "No messages are sent yet")}</div><div class="b-text">${L("دست‌کم یکی از راه‌ها را روشن و کامل کنید.", "Turn on and complete at least one way.")}</div></div></div>`}
    <div class="stack" style="margin-top:12px">
      <div><div class="section-title" style="margin-top:0">${L("چه چیزی فرستاده شود", "What is sent")}</div>
        <div class="card stack-sm"><div class="form-grid">
          ${field(L("کدام هشدارها", "Which alerts"), `<select class="select" id="nt-sev"><option value="critical" ${c.min_severity === "critical" ? "selected" : ""}>${L("فقط بحرانی", "Critical only")}</option><option value="warning" ${c.min_severity === "warning" ? "selected" : ""}>${L("هشدار و بحرانی", "Warnings and critical")}</option><option value="info" ${c.min_severity === "info" ? "selected" : ""}>${L("همه", "All")}</option></select>`)}
          ${field(L("زبان پیام‌ها", "Language of the messages"), seg("nt-lang", lang, [["fa", "فارسی"], ["en", "English"]]))}</div>
          <div class="group">${toggleRow("nt-res", L("برطرف شدن هم خبر داده شود", "Also say when it is solved"), L("وقتی هشداری که خبرش فرستاده شده برطرف شود.", "When an alert that was reported ends."), c.send_resolved)}</div>
          <details><summary>${L("هشدارهایی که هیچ‌وقت فرستاده نشوند", "Alerts that are never sent")} <span class="muted small" id="nt-mn"></span></summary><div class="group" style="margin-top:8px;max-height:320px;overflow:auto">${c.kinds.map((k) => `<div class="item no-icon"><label class="tick-label grow"><input type="checkbox" data-mute="${k}" ${c.muted_kinds.includes(k) ? "checked" : ""} /><span>${esc(alertText({ kind: k })[0])}</span></label></div>`).join("")}</div></details></div></div>
      <div><div class="section-title">${L("راه‌های فرستادن", "Ways to send")}</div><div class="stack-sm">
        ${card("email", L("با سرور ایمیل سازمان (SMTP).", "Through the organisation's mail server (SMTP)."), `<div class="form-grid">
          ${field(L("سرور ایمیل", "Mail server"), `<input class="input ltr" id="nt-smtp_host" maxlength="253" value="${esc(c.smtp_host)}" placeholder="mail.example.local" autocapitalize="none" spellcheck="false" />`)}
          ${field(L("پورت", "Port"), `<input class="input ltr" type="number" id="nt-smtp_port" min="1" max="65535" value="${c.smtp_port}" />`)}
          ${field(L("امنیت اتصال", "Connection security"), seg("nt-sec", sec, [["starttls", "STARTTLS"], ["tls", "TLS"], ["none", L("بدون رمزگذاری", "None")]]), L("بدون رمزگذاری، رمز و متن پیام روی شبکه قابل خواندن است.", "Without encryption the password and the message can be read on the network."))}
          ${field(L("نام کاربری (اگر لازم است)", "User name (if needed)"), `<input class="input ltr" id="nt-smtp_user" maxlength="255" value="${esc(c.smtp_user)}" autocomplete="off" />`)}
          <div>${secretField("nt-smtp_password", L("رمز ایمیل", "Mail password"), c.has_secret.smtp_password)}</div>
          ${field(L("نشانی فرستنده", "Sender address"), `<input class="input ltr" id="nt-email_from" maxlength="255" value="${esc(c.email_from)}" placeholder="kiosk@example.local" />`)}
          <div class="span-2">${field(L("گیرنده‌ها", "Recipients"), `<input class="input ltr" id="nt-email_to" value="${esc(c.email_to.join(", "))}" />`, L("چند نشانی را با ویرگول جدا کنید (تا ۲۰ نشانی).", "Separate several with commas (up to 20)."))}</div></div>`)}
        ${card("sms", L("با سرویس پیامک سازمان، از راه نشانی HTTP آن.", "Through your SMS provider's HTTP address."), `
          <p class="small muted">${L("هر سرویس پیامک نشانی و قالب خودش را دارد؛ از راهنمای همان سرویس بردارید. به‌جای شماره {to}، به‌جای متن {text} و به‌جای توکن یا رمز {token} بنویسید.", "Every provider has its own address and format; take them from its manual. Write {to} for the number, {text} for the message and {token} for the token or password.")}</p>
          <div class="form-grid"><div class="span-2">${field(L("نشانی سرویس پیامک", "SMS service address"), `<input class="input ltr mono" id="nt-sms_url" maxlength="1000" value="${esc(c.sms_url)}" placeholder="https://sms.example.com/send?to={to}&text={text}&key={token}" />`)}</div>
          ${field(L("روش", "Method"), seg("nt-method", method, [["POST", "POST"], ["GET", "GET"]]))}
          <div>${secretField("nt-sms_token", L("توکن یا رمز سرویس", "Token or password"), c.has_secret.sms_token)}</div>
          <div class="span-2">${field(L("متن درخواست (برای POST)", "Request body (for POST)"), `<textarea class="textarea ltr mono" id="nt-sms_body" rows="3" maxlength="2000" placeholder='{"to": "{to}", "message": "{text}"}'>${esc(c.sms_body)}</textarea>`, L("اگر سرویس همه چیز را در نشانی می‌گیرد، خالی بگذارید.", "Leave it empty if everything is in the address."))}</div>
          <div class="span-2">${field(L("شماره‌ها", "Numbers"), `<input class="input ltr" id="nt-sms_to" value="${esc(c.sms_to.join(", "))}" placeholder="09120000000" />`, L("چند شماره را با ویرگول جدا کنید (تا ۲۰ شماره).", "Separate several with commas (up to 20)."))}</div></div>`)}
        ${card("webhook", L("یک درخواست JSON به نشانی دلخواه، برای سامانه پایش یا پیام‌رسان سازمان.", "A JSON request to any address, for your monitoring system or messenger."), `<div class="form-grid"><div class="span-2">${field(L("نشانی وب‌هوک", "Webhook address"), `<input class="input ltr mono" id="nt-webhook_url" maxlength="1000" value="${esc(c.webhook_url)}" placeholder="https://" />`)}</div>
          <div class="span-2">${secretField("nt-webhook_secret", L("کلید امضا (اختیاری)", "Signing key (optional)"), c.has_secret.webhook_secret, L("هر درخواست با این کلید امضا می‌شود تا گیرنده مطمئن شود از همین کنسول است.", "Every request is signed with it, so the receiver knows it is from this console."))}</div></div>`)}
        <details class="card"><summary>${L("گواهی اختصاصی سازمان", "Your own certificate authority")}</summary><div style="margin-top:12px">${field(L("مسیر فایل CA روی کنسول", "CA file on the console"), `<input class="input ltr mono" id="nt-ca_file" maxlength="500" value="${esc(c.ca_file)}" placeholder="/etc/kiosk-mav/ca.pem" />`, L("فقط وقتی سرورهای بالا گواهی داخلی سازمان را دارند. خالی یعنی گواهی‌های معتبر عمومی.", "Only when the servers above use an internal certificate. Empty means the public authorities."))}</div></details></div></div>
      ${errLine("nt-err")}
      <div><div class="section-title">${L("پیام‌های اخیر", "Recent messages")}</div>${notifyRecent(c.recent)}</div>
    </div>
    <div class="actionbar"><div class="actionbar-inner"><div class="ab-info"></div><button type="button" class="btn btn-primary btn-lg" id="nt-save">${L("ذخیره", "Save")}</button></div></div>`;
  const segOn = (id, fn) => $$(`#${id} [data-v]`, box).forEach((b) => b.addEventListener("click", () => { fn(b.dataset.v); $$(`#${id} [data-v]`, box).forEach((x) => x.setAttribute("aria-checked", String(x === b))); }));
  segOn("nt-lang", (v) => { lang = v; });
  segOn("nt-method", (v) => { method = v; });
  segOn("nt-sec", (v) => { const p = $("#nt-smtp_port", box); const std = { starttls: "587", tls: "465", none: "25" }; if (p.value === std[sec]) p.value = std[v]; sec = v; });
  const muted = () => $$("[data-mute]:checked", box).map((x) => x.dataset.mute);
  const count = () => { const n = muted().length; $("#nt-mn", box).textContent = n ? L(`(${num(n)} مورد)`, `(${n})`) : ""; };
  $$("[data-mute]", box).forEach((x) => x.addEventListener("change", count)); count();
  const save = async () => {
    showErr("nt-err", box, "");
    const t = (k) => val(`nt-${k}`).trim();
    try {
      await api("/api/central/notify", { method: "PUT", json: { language: lang, min_severity: val("nt-sev"), send_resolved: checked("nt-res"), muted_kinds: muted(), ca_file: t("ca_file"),
        email_enabled: checked("nt-email-on"), smtp_host: t("smtp_host"), smtp_port: intVal("nt-smtp_port"), smtp_security: sec, smtp_user: t("smtp_user"), smtp_password: readSecret("nt-smtp_password"), email_from: t("email_from"), email_to: splitList("nt-email_to"),
        sms_enabled: checked("nt-sms-on"), sms_url: t("sms_url"), sms_method: method, sms_body: val("nt-sms_body"), sms_to: splitList("nt-sms_to").map(latinDigits), sms_token: readSecret("nt-sms_token"),
        webhook_enabled: checked("nt-webhook-on"), webhook_url: t("webhook_url"), webhook_secret: readSecret("nt-webhook_secret") } });
      return true;
    } catch (ex) {
      const f = ex.payload?.field; const el = f && $(`#nt-${f}`, box);
      showErr("nt-err", box, `${f && NOTIFY_FIELDS()[f] ? `${NOTIFY_FIELDS()[f]}: ` : ""}${ex.message}`);
      if (el) { const det = el.closest("details"); if (det) det.open = true; el.focus(); } else $("#nt-err", box).scrollIntoView({ block: "center" });
      return false;
    }
  };
  $("#nt-save", box).addEventListener("click", (e) => busy(e.currentTarget, L("در حال ذخیره…", "Saving…"), async () => { if (await save()) { toast(L("تنظیمات اطلاع‌رسانی ذخیره شد.", "The message settings are saved."), "ok"); drawPage(); } }));
  $$("[data-test]", box).forEach((b) => b.addEventListener("click", () => busy(b, L("در حال فرستادن…", "Sending…"), async () => {
    const out = $(`[data-res="${b.dataset.test}"]`, box);
    out.innerHTML = "";
    if (!(await save())) return;
    formClean();
    let r;
    try { r = await api("/api/central/notify/test", { method: "POST", json: { channel: b.dataset.test } }); } catch (ex) { r = { ok: false, kind: "other", error: ex.message }; }
    out.innerHTML = `<div class="banner ${r.ok ? "ok" : "err"}">${ic(r.ok ? "check-circle" : "alert")}<div class="b-body"><div class="b-title">${r.ok ? L("پیام آزمایشی فرستاده شد؛ ببینید رسیده است یا نه.", "The test was sent; check that it arrived.") : esc(TEST_RESULT()[r.kind] || TEST_RESULT().other)}</div>${r.error ? `<div class="b-text ltr mono small">${esc(r.error)}</div>` : ""}</div></div>`;
  })));
};
const NT_STATUS = () => ({ sent: ["ok", L("فرستاده شد", "Sent")], queued: ["tint", L("در صف", "Waiting")], failed: ["err", L("ناموفق", "Failed")] });
function notifyRecent(rows) {
  if (!rows.length) return `<div class="card">${emptyState("bell", L("هنوز پیامی نبوده", "No messages yet"))}</div>`;
  return `<div class="group">${rows.map((r) => { const [k, l] = NT_STATUS()[r.status] || ["", r.status]; const [ch, icon] = CHANNEL()[r.channel] || [r.channel, "bell"]; return `<div class="item"><span class="item-icon ${r.status === "failed" ? "err" : "neutral"}">${ic(icon, "ic-sm")}</span>
    <div class="grow"><div class="item-title">${esc(alertText({ kind: r.kind })[0])}${r.event === "resolved" ? ` <span class="chip ok">${L("برطرف شد", "Solved")}</span>` : ""}</div>
      <div class="item-sub">${[ch, r.device, when(r.sent_at || r.created_at), r.tries > 1 ? L(`${num(r.tries)} بار تلاش`, `${r.tries} tries`) : "", r.next_try_at && r.tries ? L(`تلاش بعدی ${when(r.next_try_at)}`, `next try ${when(r.next_try_at)}`) : ""].filter(Boolean).map(esc).join(" · ")}</div>
      ${r.error && r.status !== "sent" ? `<div class="small ltr mono" style="overflow-wrap:anywhere">${esc(r.error)}</div>` : ""}</div>
    <span class="item-end">${stateChip(k, l)}</span></div>`; }).join("")}</div>`;
}

/* ------------------------------------------------------------------------------------- shared setup of a group */
function setupItem(part, x) {
  const size = x.max_file_size_mb ? L(`تا ${num(x.max_file_size_mb)} MB`, `up to ${x.max_file_size_mb} MB`) : "";
  if (part === "formats") return [`\u200e.${x.ext}\u200e`, x.label || ""];
  if (part === "destinations") return [x.name, [x.driver.toUpperCase(), x.config?.host || x.config?.server || x.config?.base_path || "", x.is_default ? L("پیش‌فرض", "default") : "", x.has_password ? L("با رمز ذخیره‌شده", "with its password") : "", x.enabled ? "" : L("خاموش", "off")].filter(Boolean).join(" · ")];
  if (part === "roles") return [x.display_name || x.name, [L(`${num(x.allowed_extensions.length)} فرمت`, `${x.allowed_extensions.length} formats`), size, x.destinations === null ? L("مقصدها: انتخاب خود هر دستگاه", "destinations: each device's own") : x.destinations.length ? x.destinations.join(L("، ", ", ")) : L("همه مقصدها", "every destination")].filter(Boolean).join(" · ")];
  return [x.name || AV_NAMES[x.pack_id || x.engine_type] || x.engine_type, [x.enabled ? L("روشن", "on") : L("خاموش", "off"), x.required ? L("الزامی", "required") : L("اختیاری", "optional"), size].filter(Boolean).join(" · ")];
}
const setupTotal = (doc) => Object.keys(SETUP_PARTS()).reduce((n, p) => n + (doc?.[p] || []).length, 0);
/* The block inside the group's sheet */
function groupSetupHtml(g) {
  const doc = g.shared || {};
  return `<div><div class="section-title">${L("نقش‌ها، مقصدها و آنتی‌ویروس‌های مشترک", "Shared roles, destinations and antivirus choices")}</div>
    <p class="muted small">${L("یک دستگاه را همان‌طور که می‌خواهید تنظیم کنید، بعد تنظیمش را از اینجا بردارید تا همه دستگاه‌های این گروه همان را داشته باشند.", "Set up one device the way you want it, then take its setup over here so that every device of this group gets the same.")}</p>
    ${setupTotal(doc) ? `<div class="group">${Object.entries(SETUP_PARTS()).filter(([p]) => (doc[p] || []).length).map(([p, [l, icon]]) => `<div class="item"><span class="item-icon">${ic(icon, "ic-sm")}</span><div class="grow"><div class="item-title">${l} (${num(doc[p].length)})</div><div class="item-sub">${esc(doc[p].map((x) => setupItem(p, x)[0]).join(L("، ", ", ")))}</div></div></div>`).join("")}</div>` : `<div class="hint">${L("این گروه هنوز تنظیم مشترکی ندارد؛ هر دستگاه مال خودش را دارد.", "This group shares nothing yet; every device has its own.")}</div>`}
    <div class="row wrap" style="margin-top:12px">${setupTotal(g.shared_draft) ? `<button type="button" class="btn btn-primary" id="gp-draft">${ic("check")}<span>${L("دیدن و تأیید تنظیم گرفته‌شده…", "Review the setup that was taken…")}</span></button>` : ""}
      <button type="button" class="btn btn-secondary" id="gp-take">${ic("download")}<span>${L("گرفتن از یک دستگاه…", "Take from a device…")}</span></button>
      ${setupTotal(doc) ? `<button type="button" class="btn btn-quiet" id="gp-shared">${ic("edit", "ic-sm")}<span>${L("کم کردن یا برداشتن…", "Remove some or all…")}</span></button>` : ""}</div></div>`;
}
function bindGroupSetup(root, g, reopen) {
  $("#gp-take", root).addEventListener("click", () => takeSetupSheet(g, reopen));
  $("#gp-draft", root)?.addEventListener("click", () => keepSetupSheet(g, g.shared_draft, true, reopen));
  $("#gp-shared", root)?.addEventListener("click", () => keepSetupSheet(g, g.shared, false, reopen));
}
async function takeSetupSheet(g, reopen) {
  let devs;
  try { devs = (await api("/api/central/devices")).filter((d) => d.status === "active"); } catch (ex) { toast(ex.message, "err"); return; }
  devs.sort((a, b) => (b.group_id === g.id) - (a.group_id === g.id) || a.name.localeCompare(b.name, S.lang));
  const online = devs.filter((d) => d.state === "online");
  const s = sheet({ title: L("گرفتن تنظیم از یک دستگاه", "Take the setup of a device"),
    body: online.length ? `${field(L("دستگاه", "Device"), `<select class="select" id="ts-dev">${online.map((d) => `<option value="${d.id}">${esc(d.name)}${d.group_id === g.id ? ` (${L("همین گروه", "this group")})` : ""}</option>`).join("")}</select>`, L("فقط دستگاه‌های وصل دیده می‌شوند.", "Only connected devices are listed."))}
      <div class="section-title">${L("چه چیزهایی", "What to take")}</div>
      <div class="group">${Object.entries(SETUP_PARTS()).map(([p, [l]]) => toggleRow(`ts-${p}`, l, { formats: L("فرمت‌هایی که خودتان اضافه کرده‌اید؛ نقش‌ها به آن‌ها نیاز دارند.", "Formats you added yourself; roles need them."), destinations: L("نشانی پوشه‌ها و سرورها.", "Addresses of folders and servers."), roles: L("فرمت و حجم مجاز هر نقش. کاربران همراهش نمی‌آیند.", "Formats and limits of each role. Users are not included."), engines: L("کدام آنتی‌ویروس روشن و الزامی است. فقط روی دستگاهی اثر دارد که آن آنتی‌ویروس را دارد.", "Which engines are on and required. Only devices that have the engine are affected.") }[p], true)).join("")}</div>
      <div class="group" style="margin-top:12px">${toggleRow("ts-pw", L("رمز مقصدها هم گرفته شود", "Take the destinations' passwords too"), L("رمزها فقط رمزگذاری‌شده جابه‌جا و نگه‌داری می‌شوند و هیچ‌جا نشان داده نمی‌شوند. بدون آن، رمز را باید روی هر دستگاه جدا بنویسید.", "They travel and are stored only encrypted and are never shown. Without them you type the password on each device."), false)}</div>
      ${errLine("ts-err")}` : emptyState("monitor", L("هیچ دستگاهی وصل نیست", "No device is connected"), L("وقتی دستگاه به کنسول وصل شد دوباره امتحان کنید.", "Try again when a device is connected.")),
    foot: `<button type="button" class="btn btn-quiet" data-close>${online.length ? L("انصراف", "Cancel") : L("بستن", "Close")}</button>${online.length ? `<button type="button" class="btn btn-primary" id="ts-ok">${L("گرفتن", "Take")}</button>` : ""}` });
  $("#ts-ok", s.el)?.addEventListener("click", (e) => busy(e.currentTarget, L("در حال گرفتن از دستگاه…", "Taking it from the device…"), async () => {
    const parts = Object.keys(SETUP_PARTS()).filter((p) => checked(`ts-${p}`));
    if (!parts.length) { showErr("ts-err", s.el, L("دست‌کم یک مورد را انتخاب کنید.", "Choose at least one.")); return; }
    showErr("ts-err", s.el, "");
    try {
      const c = await api(`/api/central/groups/${g.id}/setup/take`, { method: "POST", json: { device: intVal("ts-dev"), parts, passwords: checked("ts-pw") } });
      await commandResult(c.id);
      const fresh = (await api("/api/central/groups")).find((x) => x.id === g.id);
      s.close();
      if (!setupTotal(fresh?.shared_draft)) { toast(L("این دستگاه در موردهای انتخاب‌شده چیزی ندارد.", "This device has nothing in the parts you chose."), "warn"); return; }
      keepSetupSheet(fresh, fresh.shared_draft, true, reopen);
    } catch (ex) { showErr("ts-err", s.el, ex.message); }
  }));
}
/* What stays ticked becomes the group's setup */
function keepSetupSheet(g, doc, draft, reopen) {
  const s = sheet({ title: draft ? L(`تنظیم مشترک گروه «${g.name}»`, `Shared setup of “${g.name}”`) : L("موردهای مشترک این گروه", "What this group shares"), wide: true,
    sub: draft ? L("هر چه تیک دارد روی همه دستگاه‌های گروه ساخته یا مثل همین می‌شود.", "Everything ticked is created on every device of the group, or made the same.") : L("هر چه تیکش را بردارید دیگر از کنسول نمی‌آید؛ روی دستگاه‌ها پاک نمی‌شود و همان‌طور می‌ماند.", "What you untick no longer comes from the console; it is not deleted from the devices."),
    body: `${Object.entries(SETUP_PARTS()).filter(([p]) => (doc[p] || []).length).map(([p, [l]]) => `<div class="section-title">${l}</div><div class="group">${doc[p].map((x, i) => { const [t, sub] = setupItem(p, x); return `<div class="item no-icon"><label class="tick-label grow"><input type="checkbox" data-keep="${p}.${i}" checked /><span><span class="item-title" dir="auto">${esc(t)}</span>${sub ? `<br><span class="small muted">${esc(sub)}</span>` : ""}</span></label></div>`; }).join("")}</div>`).join("")}
      ${draft ? `<div class="banner info" style="margin-top:12px">${ic("info")}<div class="b-body"><div class="b-text">${L("نقش یا مقصد هم‌نام روی دستگاه‌ها با این یکی می‌شود. بقیه نقش‌ها و مقصدهای خود دستگاه‌ها دست نمی‌خورند.", "A role or destination with the same name on a device is made like this one. The device's other roles and destinations are left alone.")}${setupTotal(g.shared) ? ` ${L("این فهرست جای تنظیم مشترک قبلی گروه را می‌گیرد.", "This list replaces the group's earlier shared setup.")}` : ""}</div></div></div>` : ""}${errLine("ks-err")}`,
    foot: `${draft ? `<button type="button" class="btn btn-quiet" id="ks-drop">${ic("trash")}<span>${L("دور انداختن", "Discard")}</span></button>` : ""}<span class="grow"></span><button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button><button type="button" class="btn btn-primary" id="ks-ok">${L("ذخیره و اعمال", "Save and apply")}</button>` });
  const end = async (msg) => { s.close(); toast(msg, "ok"); await reopen(); };
  $("#ks-ok", s.el).addEventListener("click", (e) => busy(e.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
    const setup = {};
    for (const p of Object.keys(SETUP_PARTS())) { const keep = (doc[p] || []).filter((_, i) => $(`[data-keep="${p}.${i}"]`, s.el).checked); if (keep.length) setup[p] = keep; }
    try { await api(`/api/central/groups/${g.id}/setup`, { method: "PUT", json: { setup } }); await end(g.devices ? L(`ذخیره شد؛ ${num(g.devices)} دستگاه دفعه بعد که به کنسول وصل شوند آن را می‌گیرند.`, `Saved; ${deviceCount(g.devices)} get it at the next check-in.`) : L("ذخیره شد.", "Saved.")); } catch (ex) { showErr("ks-err", s.el, ex.message); }
  }));
  $("#ks-drop", s.el)?.addEventListener("click", async () => { try { await api(`/api/central/groups/${g.id}/setup/draft`, { method: "DELETE" }); await end(L("دور انداخته شد؛ تنظیم گروه عوض نشد.", "Discarded; the group's setup did not change.")); } catch (ex) { showErr("ks-err", s.el, ex.message); } });
}

/* On the device: the objects its group brings (Settings > Central console) */
function managedObjectsHtml(a) {
  const all = Object.entries(a.managed_objects || {}).flatMap(([p, keys]) => keys.map((k) => `shared.${p}.${k}`));
  if (!all.length) return "";
  return `<div><div class="section-title">${L("نقش‌ها، مقصدها و آنتی‌ویروس‌هایی که از کنسول می‌آیند", "Roles, destinations and antivirus choices from the console")}</div>
    <div class="group">${all.map((k) => { const diff = (a.compliance || []).filter((c) => c.key === k || c.key.startsWith(`${k}.`)); return `<div class="item"><span class="item-icon ${diff.length ? "warn" : "ok"}">${ic(diff.length ? "alert" : "check", "ic-sm")}</span><div class="grow"><div class="item-title">${esc(managedName(k))}</div>
      <div class="item-sub">${diff.length ? diff.map((c) => esc(c.key === k ? L("هنوز روی این دستگاه ساخته نشده", "not on this device yet") : `${managedName(c.key).split("»: ")[1] || ""}: ${L("اینجا", "here")} «${plainValue(c.device)}»${L("، در گروه", ", in the group")} «${plainValue(c.profile)}»`)).join("<br>") : L("مثل تنظیم گروه", "As in the group")}</div></div></div>`; }).join("")}</div></div>`;
}
