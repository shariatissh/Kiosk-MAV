/* Kiosk-MAV web UI (vanilla JS, offline, Persian RTL + English).
 * Design rules: docs/DESIGN-LANGUAGE.md (adapted from the 360 home panel). One primary action per view,
 * one question per screen for operators, orbs for every wait, sheets instead of browser dialogs.
 *
 * Security notes kept from 2.0: the session is an HttpOnly cookie the script cannot read; state-changing
 * requests carry the double-submit CSRF token from the readable kiosk_mav_csrf cookie; nothing about the
 * session is kept in web storage; everything the previous operator left on screen is wiped on sign-out. */
"use strict";

/* ====================================================================================== core state */
const S = {
  lang: "fa",
  siteName: "Kiosk-MAV",
  providers: null,
  user: null,
  idleMin: 10,
  view: "login", // login | setup | kiosk | history | admin | guide
  setup: null, // 2.4: GET /api/setup/status ({ open, stage, ... }); open = first-run setup not finished
  setupStep: null,
  setupCode: null, // the one-time setup code, kept in memory only until the first administrator exists
  setupProgress: null,
  guide: null, // { id: section / chapter id or null for the index, q: search text }
  guideBack: null, // section id while "Back to the guide" is shown
  guideFrom: null,
  admin: "overview",
  adminTab: {},
  flow: null,
  timers: {},
  cache: {},
};

const L = (fa, en) => (S.lang === "en" ? en : fa);
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (m) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[m]));
const ic = (name, cls = "") => `<svg class="ic ${cls}" aria-hidden="true"><use href="#i-${name}"/></svg>`;
const orb = (state, size, label = "", onTint = false) => window.KMOrb ? window.KMOrb.html(state, size, label, onTint) : "";
const startOrbs = (root) => { if (window.KMOrb) window.KMOrb.scan(root || document); };

function locale() { return S.lang === "fa" ? "fa-IR" : "en-US"; }
function num(n, opts) { return Number(n || 0).toLocaleString(locale(), opts); }
function bytes(b) {
  const v0 = Number(b) || 0;
  if (!v0) return L("۰ بایت", "0 B");
  const units = S.lang === "fa" ? ["بایت", "KB", "MB", "GB", "TB"] : ["B", "KB", "MB", "GB", "TB"];
  let v = v0; let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return `${num(v, { maximumFractionDigits: i === 0 ? 0 : v < 10 ? 1 : 0 })} ${units[i]}`;
}
function when(v) {
  if (!v) return "";
  const d = new Date(v);
  if (Number.isNaN(d.getTime())) return String(v);
  return d.toLocaleString(locale(), { dateStyle: "medium", timeStyle: "short" });
}
function duration(sec) {
  const s = Math.max(0, Math.round(Number(sec) || 0));
  if (s < 60) return L(`${num(s)} ثانیه`, `${s} s`);
  const m = Math.round(s / 60);
  if (m < 60) return L(`${num(m)} دقیقه`, `${m} min`);
  const h = Math.floor(m / 60);
  if (h >= 48) return L(`${num(Math.floor(h / 24))} روز${h % 24 ? ` و ${num(h % 24)} ساعت` : ""}`, `${Math.floor(h / 24)} days${h % 24 ? ` ${h % 24} h` : ""}`);
  return L(`${num(Math.floor(m / 60))} ساعت و ${num(m % 60)} دقیقه`, `${Math.floor(m / 60)} h ${m % 60} min`);
}
function initials(name) {
  const parts = String(name || "?").trim().split(/\s+/);
  return esc((parts[0]?.[0] || "?") + (parts[1]?.[0] || "")).toUpperCase();
}
function parseExts(text) {
  return Array.from(new Set(String(text || "").split(/[\s,،]+/).map((x) => x.trim().toLowerCase().replace(/^\./, "")).filter(Boolean)));
}

/* ------------------------------------------------------------------------------------- api */
function getCookie(name) {
  const m = document.cookie.split("; ").find((c) => c.startsWith(name + "="));
  return m ? decodeURIComponent(m.slice(name.length + 1)) : "";
}
/* 2.17: every sentence the server writes is shown in the language of the page (messages.js). */
const said = (text) => window.KMMessages ? window.KMMessages.translate(text, S.lang).text : String(text || "");
const STATUS_TEXT = (status) => ({
  400: L("درخواست درست نبود.", "The request was not valid."), 401: L("نشست شما تمام شده است؛ دوباره وارد شوید.", "Your session ended; sign in again."),
  403: L("اجازه این کار را ندارید.", "You are not allowed to do this."), 404: L("پیدا نشد؛ شاید پاک شده باشد. صفحه را تازه کنید.", "Not found; it may have been deleted. Refresh the page."),
  409: L("همین حالا ممکن نیست، چون کار دیگری در جریان است یا وضعیت عوض شده است.", "Not possible right now: something else is running, or the state has changed."),
  413: L("حجم فایل بیش از حد مجاز است.", "The file is larger than allowed."), 422: L("یکی از مقدارها درست نیست.", "One of the values is not right."),
  429: L("درخواست‌ها پشت سر هم زیاد بود؛ چند دقیقه صبر کنید.", "Too many requests; wait a few minutes."),
  502: L("برنامه جواب نداد؛ شاید در حال راه‌اندازی دوباره است. کمی بعد امتحان کنید.", "The application did not answer; it may be restarting. Try again shortly."),
  507: L("فضای خالی دیسک کافی نیست.", "There is not enough free disk space."),
}[status === 503 || status === 504 ? 502 : status] || L("خطایی در برنامه رخ داد و کار انجام نشد. اگر تکرار شد، بسته گزارش عیب‌یابی را برای پشتیبانی بفرستید.", "Something went wrong and nothing was done. If it happens again, send the diagnostic report to support."));
/* The fields the server refused, from its validation list: [{loc, msg, type, ctx}]. */
function fieldErrors(list) {
  return list.map((x) => {
    const name = String((x.loc || []).filter((p) => p !== "body" && p !== "query").pop() ?? "");
    const c = x.ctx || {};
    const what = { missing: L("خالی است", "is missing"), string_too_long: L(`بیشتر از ${num(c.max_length)} نویسه است`, `is longer than ${c.max_length} characters`), string_too_short: L(c.min_length > 1 ? `کمتر از ${num(c.min_length)} نویسه است` : "خالی است", c.min_length > 1 ? `is shorter than ${c.min_length} characters` : "is empty"),
      greater_than_equal: L(`باید ${num(c.ge)} یا بیشتر باشد`, `must be ${c.ge} or more`), less_than_equal: L(`باید ${num(c.le)} یا کمتر باشد`, `must be ${c.le} or less`), greater_than: L(`باید بیشتر از ${num(c.gt)} باشد`, `must be more than ${c.gt}`), less_than: L(`باید کمتر از ${num(c.lt)} باشد`, `must be less than ${c.lt}`),
      int_parsing: L("باید عدد باشد", "must be a number"), int_type: L("باید عدد باشد", "must be a number"), int_from_float: L("باید عدد صحیح باشد", "must be a whole number"), float_parsing: L("باید عدد باشد", "must be a number") }[x.type];
    if (!what) return x.type === "value_error" ? said(String(x.msg || "").replace(/^Value error, /, "")) : L(`مقدار «${name}» درست نیست`, `“${name}” is not valid`);
    return L(`«${name}» ${what}`, `“${name}” ${what}`);
  }).join(" · ");
}
/* A result kept as "CODE: technical text", or a code beside the text */
function codeText(message, code = "") {
  const m = String(message || "").match(/^([A-Z][A-Z_]{2,30})(?:: ([\s\S]*))?$/);
  return window.KMMessages?.code(code || (m ? m[1] : ""), S.lang) || said(m ? m[2] || m[1] : message) || code;
}
/* One error object for every refused request, in the page's language. An unknown technical text stays visible after a plain sentence. */
function apiError(status, body) {
  let data = body;
  if (typeof body === "string") { try { data = body ? JSON.parse(body) : {}; } catch { data = {}; } }
  const d = data?.detail;
  let msg = "";
  if (Array.isArray(d)) msg = fieldErrors(d);
  else if (Array.isArray(d?.errors)) msg = d.errors.map(said).join(" ");
  else {
    const raw = typeof d === "string" ? d : d?.message || "";
    if (/CENTRALLY_MANAGED/.test(raw) || d?.code === "CENTRALLY_MANAGED") msg = L("این تنظیم از کنسول مرکزی کنترل می‌شود و قفل مدیریت مرکزی این دستگاه روشن است؛ برای تغییرش، تنظیمات گروه این دستگاه را در کنسول مرکزی عوض کنید.", "The central console manages this setting and the device is in lockdown; change it in this device's group profile on the central console.");
    else if (raw) { const t = window.KMMessages ? window.KMMessages.translate(raw, S.lang) : { text: raw, known: true }; msg = t.known ? t.text : window.KMMessages?.code(d?.code, S.lang) || `${STATUS_TEXT(status)} (${raw.slice(0, 300)})`; }
  }
  const err = new Error(msg || STATUS_TEXT(status));
  err.payload = d; err.status = status; err.code = d?.code || "";
  return err;
}
const offlineError = () => Object.assign(new Error(L("ارتباط با برنامه برقرار نشد. شبکه را بررسی کنید و دوباره امتحان کنید.", "The application could not be reached. Check the network and try again.")), { offline: true });
/* 2.17: sends a file with its progress, speed and a Cancel button; resolves to the answer. ``body`` is a File or a FormData. */
function sendFile(url, body, { name = "", headers = {}, checking = "" } = {}) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    const files = body instanceof FormData ? [...body.values()].filter((v) => v instanceof File) : [body];
    const title = name || files.map((f) => f.name).filter(Boolean).join("، ");
    const el = document.createElement("div");
    el.className = "upload-card";
    el.innerHTML = `<div class="row" style="justify-content:space-between;gap:12px"><b class="truncate" dir="auto">${esc(title)}</b><button type="button" class="btn btn-quiet btn-sm" data-stop>${ic("x", "ic-sm")}<span>${L("لغو", "Cancel")}</span></button></div>
      <div class="progress"><span style="width:0%"></span></div><div class="small muted" role="status">${L("در حال شروع بارگذاری…", "Starting the upload…")}</div>`;
    const bar = $(".progress", el), line = $("[role=status]", el);
    const started = Date.now();
    if (files.length) document.body.appendChild(el);
    $("[data-stop]", el).addEventListener("click", () => xhr.abort());
    const leaving = (e) => { e.preventDefault(); e.returnValue = ""; };
    addEventListener("beforeunload", leaving);
    const end = () => { el.remove(); removeEventListener("beforeunload", leaving); };
    xhr.open("POST", url);
    xhr.withCredentials = true;
    if (!(body instanceof FormData)) { xhr.setRequestHeader("Content-Type", "application/octet-stream"); if (body.name) xhr.setRequestHeader("X-File-Name", encodeURIComponent(body.name)); }
    for (const [k, v] of Object.entries(headers)) xhr.setRequestHeader(k, v);
    xhr.setRequestHeader("X-CSRF-Token", getCookie("kiosk_mav_csrf"));
    xhr.upload.onprogress = (ev) => {
      if (!ev.lengthComputable) return;
      const pct = Math.round((100 * ev.loaded) / ev.total), speed = ev.loaded / Math.max((Date.now() - started) / 1000, 0.1);
      bar.firstElementChild.style.width = pct + "%";
      line.textContent = [L(`${bytes(ev.loaded)} از ${bytes(ev.total)} (${num(pct)}٪)`, `${bytes(ev.loaded)} of ${bytes(ev.total)} (${pct}%)`), rateText(speed), etaText((ev.total - ev.loaded) / speed)].filter(Boolean).join(" · ");
    };
    xhr.upload.onload = () => { bar.classList.add("indet"); bar.firstElementChild.style.width = "30%"; line.textContent = checking || L("فایل رسید؛ در حال بررسی…", "The file arrived; checking it…"); $("[data-stop]", el).remove(); };
    xhr.onerror = () => { end(); reject(offlineError()); };
    xhr.onabort = () => { end(); reject(Object.assign(new Error(L("بارگذاری لغو شد؛ چیزی تغییر نکرد.", "The upload was cancelled; nothing changed.")), { name: "AbortError" })); };
    xhr.onload = () => {
      end();
      if (xhr.status === 401) { signedOut(STATUS_TEXT(401)); reject(new Error(STATUS_TEXT(401))); return; }
      if (xhr.status >= 400) { reject(apiError(xhr.status, xhr.responseText)); return; }
      try { resolve(JSON.parse(xhr.responseText || "{}")); } catch { resolve({}); }
    };
    xhr.send(body);
  });
}
const UNSAFE = new Set(["POST", "PUT", "PATCH", "DELETE"]);
async function api(url, opts = {}) {
  const headers = Object.assign({ "Content-Type": "application/json" }, opts.headers || {});
  const method = (opts.method || "GET").toUpperCase();
  if (UNSAFE.has(method)) headers["X-CSRF-Token"] = getCookie("kiosk_mav_csrf");
  const body = opts.json !== undefined ? JSON.stringify(opts.json) : opts.body;
  let res;
  try { res = await fetch(url, { method, headers, body, credentials: "same-origin" }); } catch (err) { throw err.name === "AbortError" ? err : offlineError(); }
  if (res.status === 401 && !opts.allow401) {
    signedOut(L("نشست شما تمام شد؛ دوباره وارد شوید.", "Your session ended. Please sign in again."));
    throw new Error(L("نشست شما تمام شد.", "Session ended."));
  }
  const text = await res.text();
  if (!res.ok) throw apiError(res.status, text);
  let data;
  try { data = text ? JSON.parse(text) : {}; } catch { data = { detail: text }; }
  // a report list: the rows of one page, and how many there are in all (backend/app/listing.py)
  return opts.paged ? { data, rows: Array.isArray(data) ? data : data.rows || [], total: Number(res.headers.get("X-Total-Count")) || 0 } : data;
}

/* ------------------------------------------------------------------------------------- toasts */
function toast(msg, kind = "info") {
  if (kind === "err" || kind === "warn") S.lastError = String(msg || "").slice(0, 300);
  const box = $("#toasts");
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.setAttribute("role", kind === "err" ? "alert" : "status");
  const icon = { ok: "check", err: "octagon", warn: "alert", info: "info" }[kind] || "info";
  el.innerHTML = `<span class="t-icon">${ic(icon)}</span><span>${esc(msg)}</span>`;
  box.appendChild(el);
  while (box.children.length > 3) box.firstChild.remove();
  setTimeout(() => el.remove(), kind === "err" ? 7000 : 4200);
}

/* A capsule with an orb that shows only when a wait lasts (an instant save shows nothing). */
let pendingTimer = null;
function pending(on, label) {
  clearTimeout(pendingTimer);
  const old = $("#pending-capsule");
  if (old) old.remove();
  if (!on) return;
  pendingTimer = setTimeout(() => {
    const el = document.createElement("div");
    el.id = "pending-capsule";
    el.className = "pending-capsule";
    el.innerHTML = `<div role="status">${orb("working", 32, label)}<span>${esc(label || L("در حال انجام…", "Working…"))}</span></div>`;
    document.body.appendChild(el);
    startOrbs(el);
  }, 450);
}
async function withPending(label, fn) {
  pending(true, label);
  try { return await fn(); } finally { pending(false); }
}

/* A button that shows an orb while its action runs. */
async function busy(btn, label, fn) {
  if (!btn) return fn();
  const html = btn.innerHTML;
  const onTint = btn.classList.contains("btn-primary") || btn.classList.contains("btn-danger");
  btn.disabled = true;
  btn.innerHTML = `${orb("working", 20, label, onTint)}<span>${esc(label)}</span>`;
  startOrbs(btn);
  try { return await fn(); } finally { if (btn.isConnected) { btn.disabled = false; btn.innerHTML = html; } }
}

/* ------------------------------------------------------------------------------------- sheets */
let sheetStack = [];
function sheet({ title, sub = "", body = "", foot = "", wide = false, closable = true, onClose = null }) {
  const scrim = document.createElement("div");
  scrim.className = "scrim";
  scrim.innerHTML = `
    <div class="sheet ${wide ? "wide" : ""}" role="dialog" aria-modal="true" aria-labelledby="sheet-t-${sheetStack.length}">
      <div class="sheet-head">
        <div class="grow"><h2 id="sheet-t-${sheetStack.length}">${esc(title)}</h2>${sub ? `<div class="sh-sub">${sub}</div>` : ""}</div>
        ${closable ? `<button type="button" class="icon-btn" data-close aria-label="${L("بستن", "Close")}">${ic("x")}</button>` : ""}
      </div>
      <div class="sheet-body">${body}</div>
      ${foot ? `<div class="sheet-foot">${foot}</div>` : ""}
    </div>`;
  document.body.appendChild(scrim);
  document.body.style.overflow = "hidden";
  const api_ = {
    el: scrim.querySelector(".sheet"),
    close() {
      scrim.remove();
      sheetStack = sheetStack.filter((x) => x !== api_);
      if (!sheetStack.length) document.body.style.overflow = "";
      if (onClose) onClose();
    },
    closable,
  };
  sheetStack.push(api_);
  scrim.addEventListener("click", (e) => {
    if (closable && (e.target === scrim || e.target.closest("[data-close]"))) api_.close();
  });
  startOrbs(scrim);
  setTimeout(() => {
    const f = api_.el.querySelector("[autofocus], input:not([type=hidden]):not([disabled]), select, textarea");
    if (f && !document.documentElement.classList.contains("kiosk-display")) f.focus();
  }, 60);
  return api_;
}
document.addEventListener("keydown", (e) => {
  if (e.key !== "Escape") return;
  const m = $(".menu");
  if (m) { m.remove(); return; }
  const top = sheetStack[sheetStack.length - 1];
  if (top && top.closable) top.close();
});

function confirmSheet({ title, text, confirm, danger = false, details = "" }) {
  return new Promise((resolve) => {
    let done = false;
    const s = sheet({
      title,
      body: `<p class="muted">${esc(text)}</p>${details}`,
      foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button>
             <button type="button" class="btn ${danger ? "btn-danger" : "btn-primary"}" data-ok>${esc(confirm)}</button>`,
      onClose: () => { if (!done) resolve(false); },
    });
    s.el.querySelector("[data-ok]").addEventListener("click", () => { done = true; s.close(); resolve(true); });
  });
}

/* 2.15: like confirmSheet, with one optional text line; resolves to the text ("" allowed) or null when cancelled */
function promptSheet({ title, text, label, confirm, danger = false, details = "" }) {
  return new Promise((resolve) => {
    let done = false;
    const s = sheet({
      title,
      body: `<p class="muted">${esc(text)}</p>${details ? `<p class="small">${details}</p>` : ""}${field(label, `<input class="input" id="prompt-text" maxlength="500" />`)}`,
      foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button>
             <button type="button" class="btn ${danger ? "btn-danger" : "btn-primary"}" data-ok>${esc(confirm)}</button>`,
      onClose: () => { if (!done) resolve(null); },
    });
    s.el.querySelector("[data-ok]").addEventListener("click", () => { done = true; const v = (s.el.querySelector("#prompt-text")?.value || "").trim(); s.close(); resolve(v); });
  });
}

/* Row actions: one "Manage" button opens a small glass menu with one labelled line per action. */
function menu(anchor, items) {
  $$(".menu").forEach((m) => m.remove());
  const m = document.createElement("div");
  m.className = "menu";
  m.setAttribute("role", "menu");
  m.innerHTML = items.filter(Boolean).map((it, i) => it === "-" ? "<hr>" :
    `<button type="button" role="menuitem" data-i="${i}" class="${it.danger ? "danger" : ""} ${it.cls || ""}">${ic(it.icon || "chev-left", "ic-sm")}<span>${esc(it.label)}</span></button>`).join("");
  document.body.appendChild(m);
  const r = anchor.getBoundingClientRect();
  const w = m.offsetWidth; const h = m.offsetHeight;
  let left = document.dir === "rtl" ? r.left : r.right - w;
  left = Math.max(8, Math.min(left, innerWidth - w - 8));
  let top = r.bottom + 6;
  if (top + h > innerHeight - 8) top = Math.max(8, r.top - h - 6);
  m.style.left = left + "px"; m.style.top = top + "px";
  const list = items.filter(Boolean);
  m.addEventListener("click", (e) => {
    const b = e.target.closest("button[data-i]");
    if (!b) return;
    m.remove();
    const it = list[Number(b.dataset.i)];
    if (it && it.run) it.run();
  });
  setTimeout(() => document.addEventListener("pointerdown", function off(ev) {
    if (!m.contains(ev.target)) { m.remove(); document.removeEventListener("pointerdown", off); }
  }), 0);
  const first = m.querySelector("button");
  if (first) first.focus();
}

/* The same screens run on a kiosk, on the central console and on the file check server: LM() is L() for a sentence about
 * the machine itself, with its word for that role. Account pages: account.js uses HERE(). */
function LM(fa, en) {
  if (appRole() === "kiosk") return L(fa, en);
  const w = isCentral() ? ["کنسول", "console"] : ["سرور", "server"];
  return L(fa.replaceAll("کیوسک", w[0]), en.replace(/\b([Kk])iosks?\b(?!-)/g, (m, k) => (k === "K" ? w[1][0].toUpperCase() + w[1].slice(1) : w[1])));
}
const SCREEN_FLAGS = ["kiosk", "osk", "sso"].filter((k) => new URLSearchParams(location.search).get(k) === "1");
const OWN_SCREEN = SCREEN_FLAGS.includes("kiosk");
/* 2.17: the kiosk's own browser opens only this program; the SSO server's page only after `enable-monitor --sso-site` */
const ssoHere = () => !OWN_SCREEN || SCREEN_FLAGS.includes("sso");
/* Small form helpers */
/* A label belongs to its input, and every password field gets the "show" button (2.17). */
const field = (label, input, hint = "") => {
  const id = (input.match(/<(?:input|select|textarea)\b[^>]*\sid="([^"]+)"/) || [])[1];
  if (input.includes('type="password"')) input = input.replace(/<input\b[^>]*type="password"[^>]*>/, (m) => `<span class="pw-box">${m.replace("<input", "<input data-secret")}<button type="button" class="icon-btn pw-eye" data-pw-eye aria-pressed="false" aria-label="${L("نمایش رمز", "Show the password")}" title="${L("نمایش رمز", "Show the password")}">${ic("eye")}</button></span>`);
  return `<div class="field"><label${id ? ` for="${id}"` : ""}>${label}</label>${input}${hint ? `<div class="hint">${hint}</div>` : ""}</div>`;
};
/* 2.17: a stored password never comes back to the page. Empty keeps it; the tick box is the only way to delete it. */
function secretField(id, label, has, hint = "") {
  return field(label, `<input class="input ltr" id="${id}" type="password" autocomplete="new-password" placeholder="${has ? L("ذخیره شده؛ برای عوض کردن، رمز تازه را بنویسید", "Saved; type a new one to change it") : ""}" />`, hint)
    + (has ? `<label class="check-line"><input type="checkbox" id="${id}-del" /><span>${L("رمز ذخیره‌شده پاک شود", "Delete the saved password")}</span></label>` : "");
}
function readSecret(id) { return val(id) || (checked(`${id}-del`) ? "" : null); }
function pwShown(box, on) {
  const input = box.querySelector("input"), b = box.querySelector("[data-pw-eye]");
  if (!input || !b || (input.type === "text") === on) return;
  const at = [input.selectionStart, input.selectionEnd];
  input.type = on ? "text" : "password";
  if (document.activeElement === input) input.setSelectionRange(...at);
  b.setAttribute("aria-pressed", String(on));
  b.innerHTML = ic(on ? "eye-off" : "eye");
  b.title = on ? L("پنهان کردن رمز", "Hide the password") : L("نمایش رمز", "Show the password");
  b.setAttribute("aria-label", b.title);
}
document.addEventListener("pointerdown", (e) => { if (e.target.closest("[data-pw-eye]")) e.preventDefault(); });  // the field keeps the focus
document.addEventListener("mousedown", (e) => { if (e.target.closest("[data-pw-eye]")) e.preventDefault(); });
document.addEventListener("click", (e) => { const b = e.target.closest("[data-pw-eye]"); if (b) pwShown(b.closest(".pw-box"), b.getAttribute("aria-pressed") !== "true"); });
// a shown password is hidden again when the field is left or its form is sent
document.addEventListener("focusout", (e) => { const box = e.target.closest?.(".pw-box"); if (box && !box.contains(e.relatedTarget)) pwShown(box, false); });
document.addEventListener("submit", (e) => { $$(".pw-box", e.target).forEach((box) => pwShown(box, false)); }, true);
const toggleRow = (id, title, sub, checked, opts = {}) => `
  <label class="item ${opts.noIcon === false ? "" : "no-icon"}" for="${id}">
    <div class="grow"><div class="item-title">${title}</div>${sub ? `<div class="item-sub">${sub}</div>` : ""}</div>
    <span class="switch"><input type="checkbox" id="${id}" ${checked ? "checked" : ""} ${opts.disabled ? "disabled" : ""}/><span class="track"><span class="knob"></span></span></span>
  </label>`;
function val(id) { const el = document.getElementById(id); return el ? el.value : ""; }
function checked(id) { const el = document.getElementById(id); return Boolean(el && el.checked); }
function intVal(id) { const v = Number(val(id)); return Number.isFinite(v) ? Math.round(v) : 0; }
function emptyState(icon, title, text = "", action = "") {
  return `<div class="empty"><div class="item-icon neutral" style="width:56px;height:56px;border-radius:16px">${ic(icon, "ic-lg")}</div>
    <div class="e-title">${title}</div>${text ? `<div>${text}</div>` : ""}${action}</div>`;
}
/* Search field: magnifier at the start, clear button at the end (format picker, global search, guide). */
function searchField(id, placeholder, value = "", extra = "") {
  return `<div class="search-field">${ic("search", "sf-ic")}<input class="input" type="search" id="${id}" placeholder="${esc(placeholder)}" value="${esc(value)}" autocomplete="off" spellcheck="false" ${extra}/>
    <button type="button" class="sf-clear" data-clear="${id}" aria-label="${L("پاک کردن", "Clear")}" ${value ? "" : "hidden"}>${ic("x", "ic-sm")}</button></div>`;
}
function bindSearchField(root, id, onInput) {
  const inp = $("#" + id, root); const clr = $(`[data-clear="${id}"]`, root);
  const fire = () => { clr.hidden = !inp.value; onInput(inp.value); };
  inp.addEventListener("input", fire);
  clr.addEventListener("click", () => { inp.value = ""; fire(); inp.focus(); });
  return inp;
}
/* Lower case, no leading dot, Arabic letter variants folded, Persian digits to Latin: for matching typed text. */
function fold(t) {
  return String(t || "").toLowerCase().replace(/[\u06F0-\u06F9]/g, (d) => String(d.charCodeAt(0) - 0x06F0))
    .replace(/[\u0660-\u0669]/g, (d) => String(d.charCodeAt(0) - 0x0660)).replace(/ي/g, "ی").replace(/ك/g, "ک")
    .replace(/[\u064B-\u0652\u200c]/g, "").replace(/^\./, "").trim();
}
function stateChip(kind, text) { return `<span class="chip ${kind}">${esc(text)}</span>`; }
// 2.12: a transferred file whose content differs from its name in a harmless way carries a note
function contentNote(n) {
  if (!n) return "";
  const real = L(n.real_fa || n.real || "", n.real || n.real_fa || "");
  const T = {
    renamed: L(`در واقع ${real} است؛ محتوای واقعی بررسی شد و بی‌خطر است.`, `Really a ${real}; checked as what it is, and safe.`),
    extra_known: L("بعد از عکس، داده‌های دوربین هست (مثل ویدیوی کوتاه «عکس زنده»)؛ بی‌خطر است.", "Camera data follows the picture (such as a motion-photo clip); safe."),
    extra_data: L("چند بایت دادهٔ اضافه در انتهای فایل هست که برنامه، فایل فشرده یا اسکریپت نیست؛ بی‌خطر است.", "A few extra bytes at the end that are not a program, archive or script; safe."),
    text_variant: L("متن است ولی دقیقاً در قالب این پسوند نوشته نشده؛ بی‌خطر است.", "Text, but not exactly in this format's layout; safe."),
    header_size: L("دستگاه ضبط، اندازهٔ فایل را در سرآیند ننوشته است؛ محتوا کامل بررسی شد.", "The recorder did not write the file size; the content was checked."),
    leading_data: L("پیش از شروع PDF چند خط خالی هست؛ بی‌خطر است.", "A few blank lines come before the PDF starts; safe."),
    image_end: L("علامت پایان تصویر نیست یا بین بخش‌هایش چند بایت اضافه هست (کار برخی برنامه‌ها و پیام‌رسان‌ها مثل تلگرام)؛ بی‌خطر است.", "The picture has no end marker or a few stray bytes between its parts (some apps and messengers such as Telegram do this); safe."),
  };
  return T[n.code] || n.text || "";
}
function loadingBlock(state, text) {
  return `<div class="wait-block">${orb(state, 64, text)}<div>${esc(text)}</div></div>`;
}
function errorBlock(err, retryId) {
  return `<div class="banner err">${ic("octagon")}<div class="b-body"><div class="b-title">${L("بارگذاری نشد", "Could not load")}</div>
    <div class="b-text">${esc(err.message || err)}</div></div>${retryId ? `<button class="btn btn-secondary btn-sm" id="${retryId}">${L("دوباره", "Retry")}</button>` : ""}</div>`;
}

/* ==================================================================================== language */
function setLang(lang) {
  if (formDirty()) { leaveForm(() => setLang(lang)); return; }
  S.lang = lang === "en" ? "en" : "fa";
  document.documentElement.lang = S.lang;
  document.documentElement.dir = S.lang === "fa" ? "rtl" : "ltr";
  render();
}
function setTheme(next) {
  // per-session only: the kiosk keeps nothing in web storage
  if (next) document.documentElement.dataset.theme = next; else delete document.documentElement.dataset.theme;
  renderTop();
  startOrbs();
}
function currentDark() {
  const t = document.documentElement.dataset.theme;
  return t ? t === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
}

/* ==================================================================================== top bar */
/* Touch mode = bigger targets + on-screen keyboard on the same screens (kiosk.js). The choice lasts for this page
 * session only (shared terminal: nothing in web storage); Settings › General can make it the start state. */
function touchMode() { return Boolean(window.KMTouch && window.KMTouch.on); }
function setTouch(on, tell = false) {
  if (!window.KMTouch) return;
  window.KMTouch.set(on);
  if (tell) toast(on ? L("حالت لمسی روشن شد: دکمه‌های بزرگ‌تر و صفحه‌کلید روی صفحه.", "Touch mode on: bigger buttons and an on-screen keyboard.")
    : L("حالت لمسی خاموش شد.", "Touch mode off."), "info");
}
document.addEventListener("km-touch", () => { if ($("#topbar")) renderTop(); });

function brandLogo(cls) {
  const b = S.brand || {};
  const light = b.logo || b.logo_dark;
  return `<span class="${b.logo && b.logo_dark ? "has-dark" : ""}" style="display:contents"><img class="${cls} logo-light" src="${esc(light)}" alt="${esc(S.siteName)}" />${b.logo && b.logo_dark ? `<img class="${cls} logo-dark" src="${esc(b.logo_dark)}" alt="${esc(S.siteName)}" />` : ""}</span>`;
}
function applyBrand(p) {
  S.brand = p.brand || {};
  S.siteName = p.site_name || "Kiosk-MAV";
  const link = $("#brand-theme");
  if (link) link.href = `/branding/theme.css?v=${S.brand.version || 0}`;
}
async function refreshBrand() {
  try { applyBrand(await api("/api/auth/providers", { allow401: true })); } catch { /* keep the current look */ }
}
function isAdmin() { return Boolean(S.user && (S.user.is_admin || S.user.role === "admin")); }
function roleName() { return S.user?.role_policy?.display_name || S.user?.role || ""; }

function renderTop() {
  const t = $("#topbar");
  const u = S.user;
  const langSeg = `<div class="seg${u ? " hide-sm" : ""}" role="group" aria-label="${L("زبان", "Language")}">
      <button type="button" data-lang="fa" aria-pressed="${S.lang === "fa"}">فا</button>
      <button type="button" data-lang="en" aria-pressed="${S.lang === "en"}">EN</button></div>`;
  const sm = u ? " hide-sm" : ""; // on phones language and theme move into the account menu
  // 2.5.1: an administrator always finds language and look in the account menu, so the top bar stays short and the
  // Transfer/Admin switch can sit in the exact centre in every view
  const inMenu = Boolean(u) && isAdmin();
  const themeBtn = `<button type="button" class="icon-btn${sm}" id="theme-btn" aria-label="${L("روشن یا تیره", "Light or dark")}" title="${L("روشن یا تیره", "Light or dark")}">${ic(currentDark() ? "sun" : "moon")}</button>`;
  const inMenuSm = inMenu ? " hide-sm" : ""; // 2.17: on a phone the administrator's bar keeps the switch, the search and the account; the rest is in the menu
  const touchOn = touchMode();
  const touchBtn = `<button type="button" class="icon-btn${inMenuSm}" id="touch-btn" aria-pressed="${touchOn}" aria-label="${L("حالت لمسی", "Touch mode")}" title="${touchOn ? L("حالت لمسی روشن است", "Touch mode is on") : L("حالت لمسی", "Touch mode")}">${ic("pointer")}</button>`;
  const helpBtn = `<button type="button" class="icon-btn${inMenuSm}" id="help-btn" aria-label="${L("راهنما", "Guide")}" title="${L("راهنمای این صفحه", "Guide for this page")}">${ic("help")}</button>`;
  const inSetup = S.view === "setup" || (setupOpen() && Boolean(u) && isAdmin()); // also in the guide while setup is open
  const supportBtn = S.view !== "admin" && !inSetup && appRole() === "kiosk" ? `<button type="button" class="btn btn-plain btn-sm${inMenuSm}" id="support-btn" title="${L("درخواست پشتیبانی از مدیر سیستم", "Ask the administrator for help")}">${ic("lifebuoy", "ic-sm")}<span class="hide-sm${isAdmin() ? " lbl-wide" : ""}">${L("درخواست پشتیبانی", "Request support")}</span></button>` : "";
  const searchBtn = u && isAdmin() ? `<button type="button" class="icon-btn" id="search-btn" aria-label="${L("جستجو", "Search")}" title="${L("جستجو در همه‌چیز (/)", "Search everything (/)")}">${ic("search")}</button>` : "";
  let switcher = "";
  if (u && isAdmin() && !inSetup && !isCentral()) {
    switcher = `<div class="seg" role="group" aria-label="${L("بخش", "Section")}">
      <button type="button" data-go="kiosk" aria-pressed="${S.view === "kiosk" || S.view === "history"}">${isMav() ? L("اسکن فایل", "Scan files") : L("انتقال", "Transfer")}</button>
      <button type="button" data-go="admin" aria-pressed="${S.view === "admin"}">${L("مدیریت", "Admin")}</button></div>`;
  }
  const adminView = S.view === "admin" || inSetup || isCentral();
  const b = S.brand || {};
  const mark = !adminView && (b.logo || b.logo_dark) ? brandLogo("brand-logo") : `<div class="brand-mark">${ic("shield")}</div>`;
  t.innerHTML = `
    <div class="brand">
      ${mark}
      <div class="truncate"><div class="brand-name truncate">${esc(adminView ? "Kiosk-MAV" : S.siteName)}</div>
        <div class="brand-sub">${inSetup ? L("راه‌اندازی اولیه", "First-run setup") : isCentral() ? L("کنسول مدیریت مرکزی", "Central management console") : adminView ? L("پنل مدیریت", "Admin panel") : esc(b.tagline || (isMav() ? L("بررسی فایل با چند آنتی‌ویروس", "File check with several antivirus engines") : L("انتقال امن فایل از حافظه‌های بیرونی", "Secure file transfer from external drives")))}</div></div>
    </div>
    <div class="top-switch">${switcher}</div>
    <div class="top-actions">
      ${u && S.view !== "admin" && !inSetup && appRole() === "kiosk" ? `<button type="button" class="btn btn-plain btn-sm${inMenuSm}" data-go="${S.view === "history" ? "kiosk" : "history"}">${ic(S.view === "history" ? "usb" : "history", "ic-sm")}<span class="${isAdmin() ? "lbl-wide" : ""}">${S.view === "history" ? L("انتقال جدید", "New transfer") : L("انتقال‌های من", "My transfers")}</span></button>` : ""}
      ${supportBtn}
      ${searchBtn}
      ${helpBtn}
      ${touchBtn}
      ${inMenu ? "" : langSeg}
      ${inMenu ? "" : themeBtn}
      ${u ? `<button type="button" class="user-chip" id="user-chip" style="border:0;cursor:pointer;color:inherit" aria-label="${L("حساب کاربری", "Account")}">
          <span class="u-text" style="text-align:start"><div class="user-name">${esc(u.display_name || u.username)}</div><div class="user-role">${esc(roleName())}</div></span>
          <span class="avatar">${initials(u.display_name || u.username)}</span></button>` : ""}
    </div>`;
  $$("[data-lang]", t).forEach((b) => b.addEventListener("click", () => setLang(b.dataset.lang)));
  if ($("#theme-btn", t)) $("#theme-btn", t).addEventListener("click", () => setTheme(currentDark() ? "light" : "dark"));
  $("#touch-btn", t).addEventListener("click", () => setTouch(!touchMode(), true));
  $("#help-btn", t).addEventListener("click", () => openGuide(guideContext()));
  if ($("#support-btn", t)) $("#support-btn", t).addEventListener("click", () => supportSheet());
  if ($("#search-btn", t)) $("#search-btn", t).addEventListener("click", () => openSearch());
  $$("[data-go]", t).forEach((b) => b.addEventListener("click", () => go(b.dataset.go)));
  const chip = $("#user-chip", t);
  if (chip) chip.addEventListener("click", () => menu(chip, [
    u.provider === "local" ? { label: L("تغییر رمز عبور", "Change password"), icon: "key", run: () => openPasswordChange(false) } : null,
    u.provider !== "local" && u.provider !== "ldap" ? null : u.totp_enabled ? { label: L("ورود دومرحله‌ای و کدهای بازیابی", "Two-step sign-in and recovery codes"), icon: "fingerprint", run: twoStepSheet }
      : { label: L("فعال‌سازی ورود دومرحله‌ای", "Turn on two-step sign-in"), icon: "fingerprint", run: openTotpSetup },
    inMenu && appRole() === "kiosk" && !inSetup && S.view !== "admin" ? { label: S.view === "history" ? L("انتقال جدید", "New transfer") : L("انتقال‌های من", "My transfers"), icon: S.view === "history" ? "usb" : "history", run: () => go(S.view === "history" ? "kiosk" : "history"), cls: "show-sm" } : null,
    supportBtn && inMenu ? { label: L("درخواست پشتیبانی", "Request support"), icon: "lifebuoy", run: () => supportSheet(), cls: "show-sm" } : null,
    { label: L("راهنما", "Guide"), icon: "book", run: () => openGuide(null) },
    inMenu ? { label: touchOn ? L("خاموش کردن حالت لمسی", "Turn touch mode off") : L("حالت لمسی", "Touch mode"), icon: "pointer", run: () => setTouch(!touchMode(), true), cls: "show-sm" } : null,
    { label: S.lang === "fa" ? "English" : "فارسی", icon: "globe", run: () => setLang(S.lang === "fa" ? "en" : "fa"), cls: inMenu ? "" : "show-sm" },
    { label: currentDark() ? L("ظاهر روشن", "Light look") : L("ظاهر تیره", "Dark look"), icon: currentDark() ? "sun" : "moon", run: () => setTheme(currentDark() ? "light" : "dark"), cls: inMenu ? "" : "show-sm" },
    "-",
    { label: L("خروج", "Sign out"), icon: "logout", danger: true, run: signOut },
  ]));
}

/* ==================================================================================== support (2.2) */
function supportContext() {
  const f = S.flow;
  const steps = [null, L("حافظه", "Drive"), L("فایل‌ها", "Files"), L("مقصد", "Destination"), L("بررسی", "Review"), L("اسکن و انتقال", "Scan and transfer")];
  return {
    view: !S.user ? "login" : S.view, lang: S.lang,
    step: S.view === "kiosk" && f ? f.step : "", step_name: S.view === "kiosk" && f ? steps[f.step] || "" : "",
    page: S.view === "admin" ? S.admin : "", device: f?.deviceId || "", error: S.lastError || "",
  };
}
async function supportSheet() {
  let mine = null;
  try { mine = await api("/api/support/mine", { allow401: true }); } catch { mine = null; }
  if (mine && mine.id) {
    const s = sheet({
      title: L("درخواست پشتیبانی فرستاده شده", "Support request sent"),
      body: `<div class="banner info">${ic("lifebuoy")}<div class="b-body"><div class="b-title">${L(`ساعت ${when(mine.created_at)} به مدیر سیستم خبر داده شد.`, `The administrator was told at ${when(mine.created_at)}.`)}</div>
        <div class="b-text">${L("کسی به زودی به شما سر می‌زند یا از راه دور صفحه کیوسک را می‌بیند. تا آن موقع می‌توانید همین‌جا بمانید یا کار دیگری بکنید.", "Someone will come over soon or look at the kiosk screen remotely. Until then you can wait here or carry on.")}</div></div></div>
        ${mine.message ? `<p class="muted" style="margin-top:12px">${L("پیام شما", "Your message")}: ${esc(mine.message)}</p>` : ""}`,
      foot: `<button type="button" class="btn btn-quiet" id="sup-cancel">${L("لغو درخواست", "Cancel request")}</button><button type="button" class="btn btn-primary" data-close>${L("باشه", "OK")}</button>`,
    });
    $("#sup-cancel", s.el).addEventListener("click", (ev) => busy(ev.currentTarget, L("در حال لغو…", "Cancelling…"), async () => {
      try { await api(`/api/support/${mine.id}/cancel`, { method: "POST" }); s.close(); toast(L("درخواست لغو شد.", "Request cancelled."), "ok"); } catch (err) { toast(err.message, "err"); }
    }));
    return;
  }
  const ctx = supportContext();
  const s = sheet({
    title: L("درخواست پشتیبانی", "Request support"),
    body: `<p class="muted">${L("با فرستادن این درخواست، مدیر سیستم باخبر می‌شود. این اطلاعات هم همراه درخواست فرستاده می‌شود:", "This tells the administrator in the admin panel and the event system. These go with the request:")}</p>
      <ul class="plain-list" style="margin:8px 0 14px">
        <li>${ic("monitor", "ic-sm")} ${L("نام و نشانی این کیوسک", "This kiosk's name and address")}</li>
        <li>${ic("user", "ic-sm")} ${S.user ? L(`نام شما (${esc(S.user.display_name || S.user.username)})`, `Your name (${esc(S.user.display_name || S.user.username)})`) : L("بدون نام (هنوز وارد نشده‌اید)", "No name (you have not signed in)")}</li>
        <li>${ic("history", "ic-sm")} ${L("زمان درخواست", "The time")}</li>
        <li>${ic("dashboard", "ic-sm")} ${L("صفحه‌ای که الان در آن هستید", "The screen you are on now")}${ctx.step_name ? ` (${esc(ctx.step_name)})` : ""}${ctx.error ? L(" و آخرین پیام خطا", " and the last error message") : ""}</li>
      </ul>
      ${field(L("پیام (اختیاری)", "Message (optional)"), `<textarea class="input" id="sup-msg" rows="3" maxlength="500" placeholder="${L("مثلاً: فلش من پیدا نمی‌شود", "e.g. My USB stick doesn't appear")}"></textarea>`)}
      <div class="missing-line hidden" id="sup-err" role="alert"></div>`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button><button type="button" class="btn btn-primary" id="sup-send">${ic("send")}<span>${L("فرستادن درخواست", "Send request")}</span></button>`,
  });
  $("#sup-send", s.el).addEventListener("click", (ev) => busy(ev.currentTarget, L("در حال فرستادن…", "Sending…"), async () => {
    try {
      const r = await api("/api/support/request", { method: "POST", json: { message: val("sup-msg").trim(), context: ctx } });
      s.close();
      toast(r.already ? L("درخواست شما قبلاً فرستاده شده و مدیر باخبر است.", "Your request was already sent; the administrator knows.") : L("درخواست فرستاده شد؛ مدیر سیستم باخبر شد.", "Request sent; the administrator has been told."), "ok");
    } catch (err) { const el = $("#sup-err", s.el); el.textContent = err.message; el.classList.remove("hidden"); }
  }));
}
async function pollRemote() {
  const box = $("#remote-banner");
  if (!box) return;
  let st = null;
  try { st = await api("/api/support/remote-status", { allow401: true }); } catch { st = null; }
  if (!st || !st.active) { box.classList.add("hidden"); box.innerHTML = ""; S.remoteActive = false; return; }
  const until = new Date(st.expires_at).toLocaleTimeString(S.lang === "fa" ? "fa-IR" : "en-GB", { hour: "2-digit", minute: "2-digit" });
  const key = JSON.stringify([st.admin, st.view_only, st.expires_at, S.lang]);
  if (box.dataset.key === key && !box.classList.contains("hidden")) return;
  box.dataset.key = key;
  box.innerHTML = `<span class="rb-text">${ic("lifebuoy")}<span>${st.view_only
      ? L(`پشتیبانی از راه دور: ${esc(st.admin)} صفحه این کیوسک را می‌بیند (فقط مشاهده) تا ساعت ${until}.`, `Remote support: ${esc(st.admin)} can see this kiosk's screen (view only) until ${until}.`)
      : L(`پشتیبانی از راه دور: ${esc(st.admin)} صفحه این کیوسک را می‌بیند و می‌تواند با آن کار کند تا ساعت ${until}.`, `Remote support: ${esc(st.admin)} can see and use this kiosk's screen until ${until}.`)}</span></span>
    <button type="button" class="btn btn-secondary btn-sm" id="rb-stop">${ic("x", "ic-sm")}<span>${L("پایان دادن", "End it")}</span></button>`;
  box.classList.remove("hidden");
  if (!S.remoteActive) toast(L("پشتیبانی از راه دور شروع شد؛ نوار بالای صفحه را ببینید.", "Remote support has started; see the bar at the top."), "warn");
  S.remoteActive = true;
  $("#rb-stop", box).addEventListener("click", (ev) => busy(ev.currentTarget, L("در حال پایان دادن…", "Ending…"), async () => {
    try { await api("/api/support/remote/stop", { method: "POST" }); toast(L("پشتیبانی از راه دور تمام شد.", "Remote support ended."), "ok"); pollRemote(); } catch (err) { toast(err.message, "err"); }
  }));
}

/* ==================================================================================== routing */
function stopTimers() { Object.values(S.timers).forEach((t) => clearInterval(t)); S.timers = {}; }
function setupOpen() { return Boolean(S.setup && S.setup.open); }
function go(view) {
  if (formDirty()) { leaveForm(() => go(view)); return; }
  if (view === "admin" && !isAdmin()) view = "kiosk";
  if (isCentral() && isAdmin() && (view === "kiosk" || view === "history")) view = "admin"; // a console has no transfer screen
  if (isMav() && view === "history") view = "kiosk"; // the MAV scan page lists its own history
  if (setupOpen() && isAdmin() && (view === "admin" || view === "kiosk" || view === "history")) {
    view = "setup"; // 2.4: nothing else until first-run setup is finished
    const st = SETUP_STEPS().find((x) => x.page && x.page === S.admin);
    if (st && S.user && !setupNeedsTotp()) S.setupStep = st.id;
  }
  if (S.view === "kiosk" && view !== "kiosk") stopTimers();
  if (view !== "guide") S.guideBack = null;
  S.view = view;
  render();
}
function render() {
  $$(".menu").forEach((m) => m.remove());
  document.title = isCentral() && S.user ? `Kiosk-MAV · ${L("کنسول مرکزی", "Central console")}` : S.view === "admin" ? `Kiosk-MAV · ${L("مدیریت", "Admin")}` : S.view === "setup" ? `Kiosk-MAV · ${L("راه‌اندازی اولیه", "First-run setup")}` : S.siteName;
  renderTop();
  const old = $("#main");
  const main = old.cloneNode(false); // drop listeners a previous view added to the container
  old.replaceWith(main);
  if (S.view === "guide") { if (!S.user) stopTimers(); renderGuide(main); }
  else if (S.view === "setup" && (S.user ? isAdmin() : S.setup?.stage === "claim")) { stopTimers(); renderSetup(main); }
  else if (!S.user || S.view === "login" || S.view === "setup") { stopTimers(); renderLogin(main); }
  else if (S.view === "kiosk" || S.view === "history") {
    if (isCentral()) renderNoConsoleAccess(main);
    else if (isMav()) renderMav(main);
    else if (S.view === "kiosk") renderKiosk(main);
    else renderHistory(main);
  }
  else if (S.view === "admin") renderAdmin(main);
  renderGuideBack();
  startOrbs(main);
}

/* ==================================================================================== sign-in */
function renderLogin(main) {
  const p = S.providers || {};
  const b = S.brand || {};
  main.innerHTML = `
    <div class="login-wrap${b.background ? " has-bg" : ""}" ${b.background ? `style="background-image:url('${esc(b.background)}')"` : ""}>
      <form class="login-card" id="login-form" autocomplete="on" novalidate>
        ${b.logo || b.logo_dark ? brandLogo("l-logo") : `<div class="l-mark">${ic("shield")}</div>`}
        <div><h1>${isCentral() ? L("ورود به کنسول مرکزی", "Sign in to the central console") : isMav() ? L("ورود به سامانه بررسی فایل", "Sign in to the file check service") : L("ورود به کیوسک", "Sign in to the kiosk")}</h1>
          <p class="muted" style="margin-top:6px">${isCentral() ? L("مدیریت یک‌جای کیوسک‌ها و سرورهای بررسی فایل سازمان. فقط مدیران.", "One place to manage the organisation's kiosks and file check servers. Administrators only.") : isMav() ? L("فایل را بفرستید تا چند آنتی‌ویروس هم‌زمان بررسی‌اش کنند.", "Send a file and several antivirus engines check it at once.") : L("پیش از انتقال، همه فایل‌ها با چند آنتی‌ویروس بررسی می‌شوند.", "Every file is checked by several antivirus engines before it is transferred.")}</p></div>
        ${setupOpen() ? `<div class="banner info" id="login-setup-note">${ic("info")}<div class="b-body"><div class="b-title">${LM("راه‌اندازی کیوسک هنوز تمام نشده", "The kiosk is still being set up")}</div>
          <div class="b-text">${L("فقط مدیر می‌تواند وارد شود تا راه‌اندازی را ادامه دهد. کاربران پس از پایان راه‌اندازی وارد می‌شوند.", "Only the administrator can sign in, to continue the setup. Users can sign in once setup is finished.")}</div></div></div>` : ""}
        ${field(L("نام کاربری", "User name"), `<input class="input input-lg ltr" id="login-username" autocomplete="username" autocapitalize="none" spellcheck="false" required />`)}
        ${field(L("رمز عبور", "Password"), `<input class="input input-lg ltr" type="password" id="login-password" autocomplete="current-password" required />`)}
        <div class="field hidden" id="otp-field">
          <label for="login-otp" id="otp-label">${L("کد تأیید دومرحله‌ای", "Two-step code")}</label>
          <input class="input input-lg ltr" id="login-otp" inputmode="numeric" maxlength="20" autocomplete="one-time-code" autocapitalize="none" spellcheck="false" />
          <div class="hint" id="otp-hint">${L("کد ۶ رقمی برنامه تأیید هویت گوشی‌تان", "The 6-digit code from your authenticator app")}</div>
          <button type="button" class="btn btn-plain btn-sm" id="otp-other" style="align-self:flex-start">${L("گوشی همراهم نیست؛ کد بازیابی دارم", "No phone? Use a recovery code")}</button>
        </div>
        ${p.ldap_enabled && p.local_enabled !== false ? `<details class="small"><summary class="muted" style="cursor:pointer">${L("روش ورود", "Sign-in method")}</summary>
          <div class="seg" style="margin-top:8px" role="group" id="provider-seg">
            <button type="button" data-p="auto" aria-pressed="true">${L("خودکار", "Automatic")}</button>
            <button type="button" data-p="local" aria-pressed="false">${L("حساب محلی", "Local")}</button>
            <button type="button" data-p="ldap" aria-pressed="false">Active Directory</button></div></details>` : ""}
        ${p.breakglass ? `<div class="small muted" id="login-breakglass">${ic("key", "ic-sm")} ${L("ورود با حساب‌های محلی اینجا بسته است، ولی مدیرِ محلی می‌تواند از روی صفحه خود کیوسک وارد شود (مثلاً وقتی شبکه قطع است).", "Local accounts are off here, but a local admin can sign in at this kiosk screen (for example when the network is down).")}</div>` : ""}
        <div class="missing-line hidden" id="login-error" role="alert"></div>
        <button type="submit" class="btn btn-primary btn-lg btn-block" id="login-btn">${ic("login")}<span>${L("ورود", "Sign in")}</span></button>
        ${p.oidc_enabled && ssoHere() ? `<div class="divider">${L("یا", "or")}</div>
          <a class="btn btn-secondary btn-lg btn-block" href="/api/auth/oidc/start${SCREEN_FLAGS.length ? `?ui=${SCREEN_FLAGS.join(".")}` : ""}">${ic("key")}<span>${esc(p.oidc_provider_name || L("ورود سازمانی (SSO)", "Company sign-in (SSO)"))}</span></a>` : ""}
      </form>
    </div>`;
  let provider = "auto";
  $$("#provider-seg button").forEach((b) => b.addEventListener("click", () => {
    provider = b.dataset.p;
    $$("#provider-seg button").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
  }));
  const form = $("#login-form");
  const errLine = $("#login-error");
  if (S.ssoError) { errLine.textContent = ssoError(S.ssoError); errLine.classList.remove("hidden"); S.ssoError = ""; }
  $("#otp-other").addEventListener("click", (e) => {
    const rec = e.currentTarget.dataset.on !== "1"; const inp = $("#login-otp");
    e.currentTarget.dataset.on = rec ? "1" : "";
    e.currentTarget.textContent = rec ? L("کد ۶ رقمی گوشی را می‌نویسم", "Use the 6-digit code instead") : L("گوشی همراهم نیست؛ کد بازیابی دارم", "No phone? Use a recovery code");
    $("#otp-label").textContent = rec ? L("کد بازیابی", "Recovery code") : L("کد تأیید دومرحله‌ای", "Two-step code");
    $("#otp-hint").textContent = rec ? L("یکی از کدهایی که هنگام روشن کردن ورود دومرحله‌ای گرفتید؛ هر کد فقط یک بار کار می‌کند.", "One of the codes you got when you turned two-step sign-in on; each works once.") : L("کد ۶ رقمی برنامه تأیید هویت گوشی‌تان", "The 6-digit code from your authenticator app");
    inp.value = ""; inp.blur(); inp.setAttribute("inputmode", rec ? "text" : "numeric"); inp.focus();
  });
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const username = val("login-username").trim();
    const password = val("login-password");
    const missing = [];
    if (!username) missing.push(L("نام کاربری", "user name"));
    if (!password) missing.push(L("رمز عبور", "password"));
    if (missing.length) { errLine.textContent = L(`برای ورود لازم است: ${missing.join("، ")}`, `To sign in, enter: ${missing.join(", ")}`); errLine.classList.remove("hidden"); return; }
    errLine.classList.add("hidden");
    await busy($("#login-btn"), L("در حال ورود…", "Signing in…"), async () => {
      try {
        const otp = val("login-otp").trim();
        const res = await fetch("/api/auth/login", {
          method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username, password, provider, otp: otp || null }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          const code = data.detail?.code;
          if (code === "TOTP_REQUIRED" || code === "TOTP_INVALID") {
            $("#otp-field").classList.remove("hidden");
            $("#login-otp").value = "";
            $("#login-otp").focus();
            if (code === "TOTP_REQUIRED") return;
          }
          if (res.status === 429) throw new Error(L("به‌خاطر چند تلاش ناموفق، ورود چند دقیقه قفل است.", "Too many failed attempts. Try again in a few minutes."));
          throw data.detail ? apiError(res.status, data) : new Error(res.status === 401 ? L("نام کاربری یا رمز عبور درست نیست.", "Wrong user name or password.") : STATUS_TEXT(res.status));
        }
        $("#login-password").value = "";
        const me = await api("/api/auth/me");
        signedIn(me);
        if (data.recovery_codes_left !== undefined && data.recovery_codes_left !== null) toast(data.recovery_codes_left ? L(`با کد بازیابی وارد شدید. ${num(data.recovery_codes_left)} کد دیگر دارید.`, `Signed in with a recovery code. ${data.recovery_codes_left} left.`) : L("آخرین کد بازیابی‌تان بود؛ از منوی زیر نامتان کد تازه بسازید.", "That was your last recovery code; make new ones in the menu under your name."), "warn");
      } catch (err) {
        errLine.textContent = err.message;
        errLine.classList.remove("hidden");
      }
    });
  });
  // only while nothing has the focus: a quick visitor who is already typing the password must not land in the name field
  setTimeout(() => { const u = $("#login-username"); if (u && (document.activeElement || document.body) === document.body && !document.documentElement.classList.contains("kiosk-display")) u.focus(); }, 50);
}

function signedIn(me) {
  S.user = me;
  S.idleMin = Number(me.idle_timeout_minutes) || 10;
  startIdleWatch();
  loadAdminGuide();
  S.view = setupOpen() && isAdmin() ? "setup" : isCentral() && isAdmin() ? "admin" : "kiosk";
  // 2.8.9: the central console opens a device's panel at …/#support
  if (location.hash === "#support" && isAdmin() && !isCentral() && S.view !== "setup") { S.view = "admin"; S.admin = "support"; history.replaceState(null, "", location.pathname + location.search); }
  S.flow = null;
  render();
  if (me.must_change_password) setTimeout(() => openPasswordChange(true), 150);
}

/* Wipes everything the previous operator left on screen (shared kiosk terminal). */
function resetSession() {
  stopTimers();
  if (S.flow?.ws) { try { S.flow.ws.close(); } catch { /* closed */ } }
  sheetStack.slice().forEach((s) => { s.closable = true; s.close(); });
  $$(".menu").forEach((m) => m.remove());
  pending(false);
  Object.assign(S, { user: null, view: "login", flow: null, cache: {}, admin: "overview", adminTab: {}, guide: null, guideBack: null, guideFrom: null, setupStep: null, setupCode: null, setupProgress: null });
  $$("#guide-back").forEach((x) => x.remove());
  dropAdminGuide(); // the next person on a shared kiosk must not get the administrators' guide
  stopIdleWatch();
}
function signedOut(msg) {
  resetSession();
  render();
  if (msg) toast(msg, "info");
}
async function signOut() {
  if (formDirty()) { leaveForm(signOut); return; }
  try { await api("/api/auth/logout", { method: "POST", allow401: true }); } catch { /* already gone */ }
  signedOut();
}

/* Idle auto-logout (mirrors the server-side idle timeout); never under a running transfer. */
let idleTimer = null; let idleWarn = null;
function transferRunning() { return Boolean(S.flow && S.flow.txId && !S.flow.finished); }
function bumpIdle() {
  if (!S.user) return;
  clearTimeout(idleTimer); clearTimeout(idleWarn);
  const ms = Math.max(1, S.idleMin) * 60000;
  idleWarn = setTimeout(() => { if (!transferRunning()) toast(L("چون مدتی کاری انجام نشده، تا ۳۰ ثانیه دیگر از حساب خارج می‌شوید. برای ماندن، جایی از صفحه را بزنید.", "Signing out in 30 seconds because of inactivity."), "warn"); }, Math.max(0, ms - 30000));
  idleTimer = setTimeout(async () => {
    if (transferRunning()) { bumpIdle(); return; }
    try { await api("/api/auth/logout", { method: "POST", allow401: true }); } catch { /* gone */ }
    signedOut(L("چون مدتی کاری انجام نشد، از حساب خارج شدید.", "Signed out because of inactivity."));
  }, ms);
}
let idleBound = false;
function startIdleWatch() {
  if (!idleBound) {
    ["pointerdown", "keydown", "touchstart", "wheel"].forEach((ev) => document.addEventListener(ev, bumpIdle, { passive: true }));
    idleBound = true;
  }
  bumpIdle();
}
function stopIdleWatch() { clearTimeout(idleTimer); clearTimeout(idleWarn); }

/* Password change (forced on first sign-in / expiry) */
function openPasswordChange(forced) {
  const s = sheet({
    title: L("تغییر رمز عبور", "Change password"),
    sub: forced ? L("پیش از ادامه، یک رمز تازه برای خودتان انتخاب کنید.", "Choose a new password before you continue.") : "",
    closable: !forced,
    body: `
      ${field(L("رمز فعلی", "Current password"), `<input class="input ltr" type="password" id="pw-cur" autocomplete="current-password" />`)}
      ${field(L("رمز تازه", "New password"), `<input class="input ltr" type="password" id="pw-new" autocomplete="new-password" />`, L("دست‌کم ۱۲ حرف، ترکیبی از حرف و عدد.", "At least 12 characters, letters and numbers."))}
      ${field(L("تکرار رمز تازه", "Repeat new password"), `<input class="input ltr" type="password" id="pw-new2" autocomplete="new-password" />`)}
      <div class="missing-line hidden" id="pw-err" role="alert"></div>`,
    foot: `${forced ? `<button type="button" class="btn btn-quiet" id="pw-out">${L("خروج", "Sign out")}</button>` : `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button>`}
      <button type="button" class="btn btn-primary" id="pw-save">${L("ذخیره رمز", "Save password")}</button>`,
  });
  const err = $("#pw-err", s.el);
  if (forced) $("#pw-out", s.el).addEventListener("click", () => { s.closable = true; s.close(); signOut(); });
  $("#pw-save", s.el).addEventListener("click", (e) => busy(e.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
    const nw = val("pw-new");
    if (!val("pw-cur") || !nw) { err.textContent = L("هر سه خانه را پر کنید.", "Fill in all three fields."); err.classList.remove("hidden"); return; }
    if (nw !== val("pw-new2")) { err.textContent = L("تکرار رمز با رمز تازه یکی نیست.", "The two new passwords are different."); err.classList.remove("hidden"); return; }
    try {
      await api("/api/auth/password", { method: "POST", json: { current_password: val("pw-cur"), new_password: nw } });
      if (S.user) S.user.must_change_password = false;
      s.closable = true; s.close();
      toast(L("رمز عبور عوض شد.", "Password changed."), "ok");
    } catch (ex) { err.textContent = ex.message; err.classList.remove("hidden"); }
  }));
}

/* 2.4: two-step sign-in is set up by scanning a QR code; the text key is only a fallback (apps without a camera). */
function totpEnrollHtml(r, idp = "totp") {
  return `<div class="totp-enroll">
      <ol class="totp-steps">
        <li>${L("برنامه تأیید هویت (Google Authenticator، Microsoft Authenticator یا هر برنامه TOTP دیگر) را روی گوشی باز کنید و «افزودن حساب» را بزنید.", "Open an authenticator app on your phone (Google Authenticator, Microsoft Authenticator or any TOTP app) and choose “Add account”.")}</li>
        <li>${L("گزینه اسکن کد QR را بزنید و دوربین گوشی را روی این کد بگیرید:", "Choose to scan a QR code and point the phone's camera at this code:")}</li>
      </ol>
      <div class="totp-qr" id="${idp}-qr">${r.qr_svg || ""}</div>
      <details class="small totp-key"><summary class="muted">${L("دوربین ندارید؟ کلید را دستی وارد کنید", "No camera? Type the key instead")}</summary>
        <div class="path-box" style="font-size:15px;letter-spacing:2px;user-select:all;margin-top:8px">${esc(r.secret)}</div></details>
      <ol class="totp-steps" start="3"><li>${L("کد ۶ رقمی‌ای را که برنامه نشان می‌دهد اینجا بنویسید:", "Type the 6-digit code the app shows:")}</li></ol>
      <input class="input input-lg ltr" id="${idp}-code" inputmode="numeric" pattern="[0-9]*" maxlength="8" autocomplete="one-time-code" />
      <div class="missing-line hidden" id="${idp}-err" role="alert"></div></div>`;
}

async function openTotpSetup() {
  try {
    const r = await withPending(L("در حال آماده‌سازی…", "Preparing…"), () => api("/api/auth/totp/setup", { method: "POST" }));
    const s = sheet({
      title: L("ورود دومرحله‌ای", "Two-step sign-in"),
      sub: L("از این به بعد، هنگام ورود علاوه بر رمز، کد ۶ رقمی گوشی‌تان هم پرسیده می‌شود.", "From now on, signing in also asks for the 6-digit code from your phone."),
      body: totpEnrollHtml(r),
      foot: `<button type="button" class="btn btn-quiet" data-close>${L("بعداً", "Later")}</button>
        <button type="button" class="btn btn-primary" id="totp-ok">${L("فعال کن", "Turn on")}</button>`,
    });
    $("#totp-ok", s.el).addEventListener("click", (e) => busy(e.currentTarget, L("در حال بررسی…", "Checking…"), async () => {
      try {
        const r2 = await api("/api/auth/totp/enable", { method: "POST", json: { code: val("totp-code").trim() } });
        s.close();
        S.user.totp_enabled = true; S.user.recovery_codes_left = r2.recovery_codes.length;
        showRecoveryCodes(r2.recovery_codes);
        toast(L("ورود دومرحله‌ای فعال شد.", "Two-step sign-in is on."), "ok");
      } catch (ex) { const el = $("#totp-err", s.el); el.textContent = ex.message; el.classList.remove("hidden"); }
    }));
  } catch (err) { toast(err.message, "err"); }
}

/* ==================================================================================== operator flow
 * One question per screen: 1 drive · 2 files · 3 destination · 4 review · 5 scan & transfer (result). */
const TERMINAL = ["completed", "aborted_malware", "aborted_spoof", "aborted_policy", "aborted_user", "failed"];
const STEP_NAMES = () => [L("حافظه", "Drive"), L("فایل‌ها", "Files"), L("مقصد", "Destination"), L("بررسی", "Review"), L("اسکن و انتقال", "Scan & transfer")];

function newFlow() {
  return {
    step: 1, gate: null, devices: null, deviceId: null, mode: null, path: "", entries: null, picked: new Set(),
    dests: null, destId: null, project: "", review: null, keep: new Set(), reviewError: null,
    txId: null, ws: null, live: null, log: [], finished: false, ejected: false, missing: "",
  };
}

function renderKiosk(main) {
  if (!S.flow) { S.flow = newFlow(); loadGate(); loadDevices(); loadDests(); }
  const f = S.flow;
  stopTimers();
  if (f.step <= 4) {
    S.timers.usb = setInterval(() => loadDevices(true), f.step === 1 ? 3000 : 5000);
    S.timers.gate = setInterval(() => loadGate(true), 30000);
  }
  if (f.gate && !f.gate.ok && f.step <= 4) { main.innerHTML = gateBlocked(f.gate); bindGateBlocked(); return; }
  const body = [null, stepDrive, stepFiles, stepDestination, stepReview, stepRun][f.step]();
  main.innerHTML = `<div class="flow">${stepsBar(f.step)}${body.html}</div>${body.bar ? actionBar(body.bar) : ""}`;
  if (body.bind) body.bind(main);
  startOrbs(main);
}
/* A drive that is plugged in or an engine that recovers redraws the step; what somebody is typing stays, with the caret. */
function rerenderFlow() {
  if (S.view !== "kiosk" || !S.user) return;
  const el = document.activeElement; const m = $("#main");
  const keep = el && el.id && m.contains(el) && /^(INPUT|TEXTAREA)$/.test(el.tagName) ? { id: el.id, value: el.value, at: [el.selectionStart, el.selectionEnd] } : null;
  renderKiosk(m);
  const now = keep && document.getElementById(keep.id);
  if (!now || now === el || !/^(text|search|password|)$/.test(now.type || "")) return;
  now.value = keep.value;
  now.focus({ preventScroll: true });
  try { now.setSelectionRange(...keep.at); } catch { /* not a text field */ }
}

function stepsBar(step) {
  const names = S.flow?.check ? [STEP_NAMES()[0], STEP_NAMES()[1], L("فقط بررسی", "Check only")] : STEP_NAMES();
  if (S.flow?.check) step = Math.min(step, 3);
  return `<div class="steps" aria-label="${L(`مرحله ${num(step)} از ${num(names.length)}`, `Step ${step} of ${names.length}`)}">${names.map((n, i) =>
    `<div class="s ${i + 1 < step ? "done" : i + 1 === step ? "now" : ""}" ${i + 1 === step ? 'aria-current="step"' : ""}><div class="bar"></div><div class="lbl">${esc(n)}</div></div>`).join("")}</div>`;
}
function actionBar({ back, info = "", primary, primaryId = "next-btn", primaryDisabled = false, extra = "" }) {
  return `<div class="actionbar"><div class="actionbar-inner">
    ${back ? `<button type="button" class="btn btn-quiet" id="back-btn" aria-label="${esc(back)}">${ic("chev-right", "flip")}<span>${esc(back)}</span></button>` : ""}
    <div class="ab-info">${info}</div>${extra}
    ${primary ? `<button type="button" class="btn btn-primary btn-lg" id="${primaryId}" ${primaryDisabled ? "disabled" : ""}>${primary}</button>` : ""}
  </div></div>`;
}
function stepHead(title, sub) { return `<div class="step-head"><h1 class="step-title">${title}</h1>${sub ? `<p class="step-sub">${sub}</p>` : ""}</div>`; }
function missingLine(f) { return f.missing ? `<div class="missing-line" role="alert" style="margin-top:12px">${esc(f.missing)}</div>` : ""; }

/* ---- data loaders ---- */
async function loadGate(quiet) {
  const f = S.flow; if (!f) return;
  try {
    const g = await api("/api/scanners/gate-status");
    const changed = !f.gate || f.gate.ok !== g.ok;
    f.gate = g;
    if (changed && !quiet) rerenderFlow();
    else if (changed) rerenderFlow();
  } catch (err) { if (!quiet) { f.gate = { ok: false, message: err.message, engines: [] }; rerenderFlow(); } }
}
async function loadDevices(quiet) {
  const f = S.flow; if (!f || f.step > 4) return;
  try {
    const devs = await api("/api/usb/devices");
    const before = JSON.stringify((f.devices || []).map((d) => d.id));
    f.devices = devs;
    if (f.deviceId && !devs.some((d) => d.id === f.deviceId)) {
      const wasStep = f.step;
      Object.assign(f, { deviceId: null, step: 1, entries: null, picked: new Set(), review: null, path: "" });
      if (wasStep > 1) toast(L("حافظه جدا شد. دوباره وصلش کنید تا ادامه دهیم.", "The drive was removed. Plug it in again to continue."), "warn");
      rerenderFlow();
      return;
    }
    if (!quiet || (f.step === 1 && before !== JSON.stringify(devs.map((d) => d.id)))) rerenderFlow();
    // plugging the org drive in or out changes whether "secure org storage" can be chosen in step 3
    if (f.step === 3 && before !== JSON.stringify(devs.map((d) => d.id)) && (f.dests || []).some((d) => d.secure)) loadDests();
  } catch (err) { if (!quiet) toast(err.message, "err"); }
}
async function loadDests() {
  const f = S.flow; if (!f) return;
  try {
    const all = await api("/api/destinations");
    f.dests = all.filter((d) => d.enabled !== false);
    const usableDest = (d) => !d.secure || d.secure.available;
    if (f.destId && !f.dests.some((d) => d.id === f.destId && usableDest(d))) f.destId = null;
    if (!f.destId && f.dests.length) f.destId = (f.dests.find((d) => d.is_default && usableDest(d)) || f.dests.find(usableDest) || {}).id || null;
    if (f.step === 3) rerenderFlow();
  } catch (err) { f.dests = []; toast(err.message, "err"); }
}

/* ---- gate: transfers are blocked until the antivirus engines are healthy ---- */
function gateBlocked(g) {
  if (g.upgrading) return `<div class="flow"><div class="result warn" style="margin-top:24px"><div class="r-icon">${ic("refresh")}</div>
      <div class="r-title">${L("کیوسک در حال ارتقاست", "The kiosk is being upgraded")}</div>
      <div class="r-text">${L("چند دقیقه صبر کنید؛ خودش دوباره آماده می‌شود و لازم نیست کاری بکنید. کیوسک را خاموش نکنید.", "Wait a few minutes; it comes back by itself. Do not turn the kiosk off.")}</div>
      <div class="r-actions"><button type="button" class="btn btn-secondary" id="gate-retry">${ic("refresh")}<span>${L("بررسی دوباره", "Check again")}</span></button></div></div></div>`;
  const sick = (g.engines || []).filter((e) => !e.healthy);
  return `<div class="flow"><div class="result warn" style="margin-top:24px">
      <div class="r-icon">${ic("shield-alert")}</div>
      <div class="r-title">${L("انتقال فعلاً ممکن نیست", "Transfers are paused")}</div>
      <div class="r-text">${L("آنتی‌ویروس‌های کیوسک آماده نیستند و تا وقتی آماده نشوند هیچ فایلی منتقل نمی‌شود. لطفاً به مدیر سیستم خبر دهید.", "The kiosk's antivirus engines are not ready, so no file can be transferred until they are. Please tell your system administrator.")}</div>
      <div class="wait-line">${orb("solving", 20, L("بررسی دوباره", "Checking again"))}<span>${L("هر ۳۰ ثانیه دوباره بررسی می‌شود", "Checking again every 30 seconds")}</span></div>
      <details class="small" style="max-width:560px;text-align:start"><summary class="muted" style="cursor:pointer">${L("جزئیات برای مدیر سیستم", "Details for the administrator")}</summary>
        <p style="margin-top:8px">${esc(said(g.message))}</p>
        ${sick.length ? `<div class="row wrap" style="margin-top:8px">${sick.map((e) => stateChip("err", `${e.name}: ${e.status}`)).join("")}</div>` : ""}</details>
      <div class="r-actions"><button type="button" class="btn btn-secondary" id="gate-retry">${ic("refresh")}<span>${L("بررسی دوباره", "Check again")}</span></button></div>
    </div></div>`;
}
function bindGateBlocked() {
  const b = $("#gate-retry");
  if (b) b.addEventListener("click", (e) => busy(e.currentTarget, L("در حال بررسی…", "Checking…"), () => loadGate()));
  S.timers.gate = setInterval(() => loadGate(true), 30000);
  startOrbs();
}

const MEDIA_CAPS = () => ({
  fat_exfat: [L("FAT32 و exFAT", "FAT32 and exFAT"), L("بیشتر فلش‌ها و کارت‌های حافظه دوربین", "Most USB sticks and camera cards")],
  ntfs: ["NTFS", L("هاردها و فلش‌های ویندوزی", "Windows disks and sticks")],
  hfsplus: ["HFS+ (Mac OS Extended)", L("هاردها و فلش‌های قدیمی مک", "Older Mac disks and sticks")],
  apfs: ["APFS", L("هاردها و SSDهای مک امروزی، با FileVault", "Today's Mac disks and SSDs, with FileVault")],
  bitlocker: ["BitLocker", L("حافظه‌های رمزگذاری‌شده ویندوز (رمز یا کلید بازیابی)", "Encrypted Windows drives (password or recovery key)")],
  luks: ["LUKS", L("حافظه‌های رمزگذاری‌شده لینوکس", "Encrypted Linux drives")],
  ext_xfs_btrfs: ["ext4, XFS, Btrfs", L("حافظه‌های لینوکسی", "Linux drives")],
  optical: ["CD / DVD / Blu-ray", L("دیسک‌های داده (ISO9660 و UDF)", "Data discs (ISO9660 and UDF)")],
  phones: [L("گوشی و دوربین با کابل", "Phones and cameras by cable"), L("به طور پیش‌فرض خاموش است. روی خود دستگاه روشن می‌شود:", "Off by default. Turned on at the device itself:")],
  external_nvme: [L("NVMe تاندربولت / USB4", "Thunderbolt / USB4 NVMe"), L("برای امنیت، به طور پیش‌فرض کار نمی‌کند، چون این نوع اتصال می‌تواند مستقیم به حافظه داخلی کیوسک دسترسی پیدا کند. NVMe در قاب USB همیشه کار می‌کند.", "Off by default for security (these devices get direct memory access). NVMe in a USB enclosure always works.")],
});
/* ---- step 1: drive ---- */
const DEVICE_KINDS = () => ({
  flash: { icon: "usb", name: L("فلش USB", "USB flash drive") },
  ssd: { icon: "ssd", name: L("SSD بیرونی", "External SSD") },
  nvme: { icon: "ssd", name: L("NVMe بیرونی", "External NVMe") },
  hdd: { icon: "drive", name: L("هارد بیرونی", "External hard disk") },
  card: { icon: "card", name: L("کارت حافظه", "Memory card") },
  optical: { icon: "disc", name: L("دیسک نوری", "Optical disc") },
  phone: { icon: "phone", name: L("گوشی", "Phone") },
  camera: { icon: "camera", name: L("دوربین", "Camera") },
  mock: { icon: "usb", name: L("حافظه آزمایشی", "Test drive") },
});
function deviceRow(d, f) {
  const kind = DEVICE_KINDS()[d.kind] || DEVICE_KINDS().flash;
  const locked = d.status === "locked";
  const org = d.org_drive;
  const unsupported = d.status === "unsupported" || !!org;
  const meta = [kind.name, d.filesystem_label, d.size_bytes ? bytes(d.size_bytes) : "", [d.vendor, d.model].filter(Boolean).join(" ")].filter(Boolean).map(esc).join(" · ");
  const lockText = d.encryption === "bitlocker" ? L("رمزگذاری‌شده با BitLocker؛ برای باز کردن بزنید", "Encrypted with BitLocker. Tap to unlock")
    : L("رمزگذاری‌شده؛ برای باز کردن بزنید", "Encrypted. Tap to unlock");
  const status = org ? `<div class="d-state off">${ic("shield", "ic-sm")}<span>${org.mine
      ? L("حافظه امن سازمانی شما؛ فقط مقصد است. در قدم «مقصد» آن را انتخاب کنید.", "Your secure org storage. It is a destination only: choose it in the Destination step.")
      : L("حافظه امن سازمانی ثبت‌شده؛ فقط مقصد است، نه مبدأ.", "A registered secure org drive. It is a destination only, not a source.")}</span></div>`
    : locked ? `<div class="d-state">${ic("lock", "ic-sm")}<span>${lockText}</span></div>`
    : unsupported ? `<div class="d-state off">${ic("info", "ic-sm")}<span>${esc(said(d.reason) || L("این بخش قابل خواندن نیست.", "This part cannot be read."))}</span></div>` : "";
  return `
        <div class="device ${unsupported ? "off" : ""}" ${unsupported ? 'aria-disabled="true"' : 'role="button" tabindex="0"'} data-dev="${esc(d.id)}" aria-pressed="${f.deviceId === d.id}">
          <div class="d-icon">${ic(org ? "shield" : locked ? "lock" : kind.icon, "ic-lg")}</div>
          <div class="grow"><div class="d-name truncate">${esc(org ? org.label : d.label || d.name)}</div>
            <div class="d-meta">${meta}</div>${status}</div>
          <button type="button" class="btn btn-quiet btn-sm" data-eject="${esc(d.id)}">${ic("eject", "ic-sm")}<span>${L("جدا کردن", "Eject")}</span></button>
          ${unsupported ? "" : ic("chev-left", "flip")}
        </div>`;
}
function stepDrive() {
  const f = S.flow;
  if (f.devices === null) return { html: loadingBlock("searching", L("در حال جستجوی حافظه…", "Looking for drives…")) };
  if (!f.devices.length) {
    return {
      html: `<div class="hero-wait">
        <div class="usb-art">${ic("usb")}</div>
        <div class="hw-title">${L("حافظه را به کیوسک وصل کنید", "Plug in your drive")}</div>
        <div class="hw-text">${L("فلش، هارد یا SSD بیرونی، یا کارت حافظه دوربین (با کارت‌خوان) را به کیوسک وصل کنید. کیوسک خودش آن را پیدا می‌کند.", "Connect a USB stick, an external hard disk or SSD, or a camera card (in a card reader). It will appear here by itself.")}</div>
        <div class="wait-line">${orb("searching", 20, L("در انتظار حافظه", "Waiting for a drive"))}<span>${L("در انتظار اتصال…", "Waiting for a drive…")}</span></div>
      </div>`,
    };
  }
  // partitions of one physical disk are shown together under the disk's name
  const groups = [];
  for (const d of f.devices) {
    const key = d.disk_id || d.id;
    let g = groups.find((x) => x.key === key);
    if (!g) { g = { key, items: [] }; groups.push(g); }
    g.items.push(d);
  }
  const usable = f.devices.filter((d) => d.status !== "unsupported" && !d.org_drive);
  const one = usable.length === 1;
  const list = groups.map((g) => {
    const rows = g.items.map((d) => deviceRow(d, f)).join("");
    if (g.items.length < 2) return rows;
    const d0 = g.items[0];
    const title = [d0.vendor, d0.model].filter(Boolean).join(" ") || (DEVICE_KINDS()[d0.kind] || DEVICE_KINDS().flash).name;
    return `<div class="disk-group"><div class="dg-head">${esc(title)}${d0.disk_size_bytes ? ` · ${bytes(d0.disk_size_bytes)}` : ""} · ${L(`${num(g.items.length)} بخش`, `${g.items.length} parts`)}</div>${rows}</div>`;
  }).join("");
  return {
    html: `${stepHead(one ? L("حافظه شما پیدا شد", "Your drive is here") : L("کدام حافظه؟", "Which drive?"), L("روی حافظه بزنید تا فایل‌هایش را انتخاب کنید. حافظه شما فقط خوانده می‌شود و چیزی روی آن نوشته نمی‌شود.", "Tap the drive to choose its files. Your drive is only read; nothing is written to it."))}
      <div class="device-list">${list}</div>`,
    bind(root) {
      $$("[data-dev]", root).forEach((el) => {
        if (el.getAttribute("aria-disabled") === "true") return;
        const pick = (e) => { if (e.target.closest("[data-eject]")) return; chooseDevice(el.dataset.dev); };
        el.addEventListener("click", pick);
        el.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(e); } });
      });
      $$("[data-eject]", root).forEach((b) => b.addEventListener("click", (e) => { e.stopPropagation(); ejectDevice(b.dataset.eject, b); }));
    },
  };
}
function chooseDevice(id) {
  const f = S.flow;
  const d = (f.devices || []).find((x) => x.id === id);
  if (d && d.status === "unsupported") { toast(said(d.reason) || L("این بخش قابل خواندن نیست.", "This part cannot be read."), "warn"); return; }
  if (d && d.status === "locked") { unlockSheet(d); return; }
  if (f.deviceId !== id) Object.assign(f, { deviceId: id, mode: null, path: "", entries: null, picked: new Set(), review: null });
  f.step = 2; f.missing = "";
  rerenderFlow();
}
/* A drive that turns out to be locked while browsing or checking (423): back to step 1 and ask for the key. */
function handleLocked(err) {
  if (err?.status !== 423 || !S.flow || err.payload?.code === "ARCHIVE_PASSWORD") return false;
  const f = S.flow;
  const d = (f.devices || []).find((x) => x.id === f.deviceId);
  Object.assign(f, { step: 1, entries: null, review: null, reviewError: null });
  rerenderFlow();
  if (d) unlockSheet(Object.assign({}, d, { status: "locked" }));
  return true;
}
function unlockSheet(d) {
  const bl = d.encryption === "bitlocker";
  const s = sheet({
    title: L("باز کردن قفل حافظه", "Unlock the drive"),
    sub: esc(d.label || d.name),
    body: `<p class="muted">${bl
      ? L("این حافظه با BitLocker ویندوز رمزگذاری شده است. رمز آن، یا کلید بازیابی ۴۸ رقمی را وارد کنید.", "This drive is encrypted with Windows BitLocker. Enter its password, or the 48-digit recovery key.")
      : L("این حافظه رمزگذاری شده است (BitLocker، FileVault مک یا LUKS لینوکس). رمز آن را وارد کنید.", "This drive is encrypted (BitLocker, Mac FileVault or Linux LUKS). Enter its password.")}</p>
      ${field(bl ? L("رمز یا کلید بازیابی", "Password or recovery key") : L("رمز حافظه", "Drive password"),
        `<input class="input input-lg ltr" type="password" id="ul-secret" autocomplete="off" maxlength="1024" />`,
        L("کیوسک فقط فایل‌های حافظه را می‌خواند و چیزی روی آن نمی‌نویسد. رمز جایی ذخیره نمی‌شود و در هیچ گزارشی نمی‌آید. اگر رمز ۵ بار اشتباه وارد شود، تا ۱۵ دقیقه نمی‌شود دوباره امتحان کرد.", "The drive opens read-only. The password is never stored or logged. After 5 wrong tries the drive stays locked for 15 minutes."))}
      ${bl ? `<details class="small"><summary class="muted" style="cursor:pointer">${L("کلید بازیابی کجاست؟", "Where is the recovery key?")}</summary><p class="muted" style="margin-top:6px">${L("کلید بازیابی ۸ گروه ۶ رقمی است. معمولاً در حساب مایکروسافت صاحب حافظه (account.microsoft.com/devicerecoverykey)، در فایل یا کاغذی که هنگام فعال کردن BitLocker ذخیره یا چاپ شد، یا نزد واحد فناوری اطلاعات سازمان است.", "The recovery key is 8 groups of 6 digits. It is usually in the owner's Microsoft account (account.microsoft.com/devicerecoverykey), in the file or printout saved when BitLocker was turned on, or with your IT department.")}</p></details>` : ""}
      <div class="missing-line hidden" id="ul-err" role="alert"></div>`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button>
           <button type="button" class="btn btn-primary" id="ul-ok">${ic("unlock")}<span>${L("باز کردن", "Unlock")}</span></button>`,
  });
  const inp = $("#ul-secret", s.el);
  const go = (btn) => busy(btn, L("در حال باز کردن…", "Unlocking…"), async () => {
    const errEl = $("#ul-err", s.el);
    if (!inp.value) { errEl.textContent = L("رمز را وارد کنید.", "Enter the password."); errEl.classList.remove("hidden"); return; }
    try {
      await api(`/api/usb/devices/${encodeURIComponent(d.id)}/unlock`, { method: "POST", json: { secret: inp.value } });
      inp.value = "";
      s.close();
      toast(L("قفل حافظه باز شد. کیوسک فقط فایل‌ها را می‌خواند و چیزی روی حافظه نمی‌نویسد.", "The drive is unlocked (read-only)."), "ok");
      await loadDevices(true);
      const f = S.flow;
      if (f) {
        if (f.deviceId !== d.id) Object.assign(f, { deviceId: d.id, mode: null, path: "", entries: null, picked: new Set(), review: null });
        f.step = 2; f.missing = ""; rerenderFlow();
      }
    } catch (err) {
      inp.value = "";
      errEl.textContent = err.message; errEl.classList.remove("hidden");
      if (err.status === 429) setTimeout(() => { const b = $("#ul-ok", s.el); if (b) b.disabled = true; }, 0);
    }
  });
  $("#ul-ok", s.el).addEventListener("click", (e) => go(e.currentTarget));
  inp.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); go($("#ul-ok", s.el)); } });
}
async function ejectDevice(id, btn) {
  await busy(btn, L("در حال جدا کردن…", "Ejecting…"), async () => {
    try {
      const r = await api(`/api/usb/devices/${encodeURIComponent(id)}/eject`, { method: "POST" });
      if (r.ok === false) throw new Error(said(r.message));
      toast(L("حافظه آماده برداشتن است.", "You can remove the drive now."), "ok");
      if (S.flow) { S.flow.ejected = true; if (S.flow.deviceId === id && S.flow.step <= 4) Object.assign(S.flow, { deviceId: null, step: 1 }); }
      await loadDevices();
    } catch (err) { toast(err.message, "err"); }
  });
}

function archivePasswordSheet(path) {
  const name = path.replace(/::$/, "").split("/").pop();
  const s = sheet({
    title: L("رمز فایل فشرده", "Archive password"),
    sub: esc(name),
    body: `<p class="muted">${L("این فایل فشرده رمز دارد. رمز را وارد کنید تا کیوسک آن را در فضای امن خودش باز کند.", "This archive has a password. Enter it so the kiosk can open it in its safe area.")}</p>
      ${field(L("رمز فایل فشرده", "Archive password"), `<input class="input input-lg ltr" type="password" id="ap-secret" autocomplete="off" maxlength="1024" />`,
        L("رمز فقط همین یک بار به کار می‌رود و ذخیره نمی‌شود. حافظه شما تغییر نمی‌کند.", "The password is used only this once and is not stored. Your drive is not changed."))}
      <div class="missing-line hidden" id="ap-err" role="alert"></div>`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button>
           <button type="button" class="btn btn-primary" id="ap-ok">${ic("unlock")}<span>${L("باز کردن", "Open")}</span></button>`,
  });
  const inp = $("#ap-secret", s.el);
  const go = (btn) => busy(btn, L("در حال باز کردن…", "Opening…"), async () => {
    const errEl = $("#ap-err", s.el);
    if (!inp.value) { errEl.textContent = L("رمز را وارد کنید.", "Enter the password."); errEl.classList.remove("hidden"); return; }
    try {
      await api(`/api/usb/devices/${encodeURIComponent(S.flow.deviceId)}/archive-unlock`, { method: "POST", json: { path, password: inp.value } });
      inp.value = "";
      s.close();
      browse(path);
    } catch (err) {
      inp.value = "";
      errEl.textContent = err.message; errEl.classList.remove("hidden");
    }
  });
  $("#ap-ok", s.el).addEventListener("click", (e) => go(e.currentTarget));
  inp.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); go($("#ap-ok", s.el)); } });
}

/* ---- step 2: files ---- */
function roleFormats() { return S.user?.role_policy?.allowed_extensions || []; }
function stepFiles() {
  const f = S.flow;
  const dev = (f.devices || []).find((d) => d.id === f.deviceId);
  const exts = roleFormats();
  const pickedN = f.picked.size;
  const formatsLine = exts.length
    ? `<details class="small" style="margin-top:16px"><summary class="muted" style="cursor:pointer">${L(`فرمت‌هایی که نقش «${esc(roleName())}» می‌تواند منتقل کند (${num(exts.length)})`, `Formats your role “${esc(roleName())}” can transfer (${exts.length})`)}</summary>
        ${exts.length > 12 ? `<div style="margin-top:8px;max-width:360px">${searchField("op-fmt-q", L("آیا فرمت من مجاز است؟ مثلاً mov", "Is my format allowed? e.g. mov"))}</div>` : ""}
        <div class="ext-cloud" id="op-fmt" style="margin-top:8px">${exts.map((e) => `<span class="chip" data-x="${esc(fold(e))}">${esc(e)}</span>`).join("")}</div>
        <div class="muted small hidden" id="op-fmt-none" style="margin-top:6px">${L("این فرمت برای نقش شما مجاز نیست. اگر لازم دارید، به مدیر سیستم بگویید.", "Your role does not allow this format. Ask your administrator if you need it.")}</div></details>`
    : `<div class="banner warn" style="margin-top:16px">${ic("alert")}<div class="b-body"><div class="b-title">${L("هیچ فرمتی برای نقش شما مجاز نیست", "Your role allows no file formats")}</div><div class="b-text">${L("هنوز هیچ نوع فایلی برای شما مجاز نشده است؛ به مدیر سیستم بگویید.", "Ask your administrator to set the formats for your role.")}</div></div></div>`;
  let html = `${stepHead(L("چه چیزی منتقل شود؟", "What should be transferred?"), dev ? esc(dev.label || dev.name) : "")}
    <div class="choices" role="radiogroup">
      <button type="button" class="choice" role="radio" data-mode="all" aria-checked="${f.mode === "all"}">
        <span class="c-icon">${ic("drive")}</span><span><span class="c-title">${L("همه فایل‌های مجاز", "All allowed files")}</span>
        <span class="c-text" style="display:block">${L("هر فایلی که شما اجازه انتقالش را دارید. ساده‌ترین راه.", "Every file your role may transfer. The simplest way.")}</span></span></button>
      <button type="button" class="choice" role="radio" data-mode="pick" aria-checked="${f.mode === "pick"}">
        <span class="c-icon">${ic("folder")}</span><span><span class="c-title">${L("خودم انتخاب می‌کنم", "Let me choose")}</span>
        <span class="c-text" style="display:block">${L("پوشه‌ها یا فایل‌های مشخص را از هر جای حافظه انتخاب کنید.", "Pick folders or files from anywhere on the drive.")}</span></span></button>
    </div>`;
  if (f.mode === "pick") html += `<div style="margin-top:16px">${browserHtml()}</div>`;
  if (f.gate?.check_only) html += `<div class="group" style="margin-top:16px"><button type="button" class="item" id="only-check"><span class="item-icon">${ic("scan", "ic-sm")}</span><span class="grow"><span class="item-title" style="display:block">${f.mode === "pick" && pickedN ? L("فقط بررسی انتخاب‌شده‌ها، بدون انتقال", "Only check what I picked, no transfer") : L("فقط بررسی کل حافظه، بدون انتقال", "Only check the whole drive, no transfer")}</span>
      <span class="item-sub">${L("ببینید چیز خطرناکی روی این حافظه هست یا نه. چیزی جایی فرستاده نمی‌شود و حافظه تغییر نمی‌کند.", "See whether something dangerous is on this drive. Nothing is sent anywhere and the drive is not changed.")}</span></span>${ic("chev-left", "flip faint")}</button></div>`;
  html += formatsLine + missingLine(f);
  const info = f.mode === "pick"
    ? (pickedN ? L(`<strong>${num(pickedN)}</strong> مورد انتخاب شد`, `<strong>${pickedN}</strong> selected`) : L("هنوز چیزی انتخاب نشده", "Nothing selected yet"))
    : f.mode === "all" ? L("همه فایل‌های مجاز حافظه", "All allowed files on the drive") : "";
  return {
    html,
    bar: { back: L("حافظه", "Drive"), info, primary: `<span>${L("ادامه", "Continue")}</span>${ic("chev-left", "flip")}` },
    bind(root) {
      $$("[data-mode]", root).forEach((b) => b.addEventListener("click", () => {
        f.mode = b.dataset.mode; f.missing = "";
        if (f.mode === "pick" && !f.entries) browse(f.path || "");
        rerenderFlow();
      }));
      bindBrowser(root);
      $("#only-check", root)?.addEventListener("click", (e) => startCheck(e.currentTarget));
      if ($("#op-fmt-q", root)) bindSearchField(root, "op-fmt-q", (v) => {
        const q = fold(v); let n = 0;
        $$("#op-fmt [data-x]", root).forEach((c) => { const ok = !q || c.dataset.x.includes(q); c.classList.toggle("hidden", !ok); if (ok) n++; });
        $("#op-fmt-none", root).classList.toggle("hidden", n > 0);
      });
      $("#back-btn").addEventListener("click", () => { f.step = 1; f.missing = ""; rerenderFlow(); });
      $("#next-btn").addEventListener("click", () => {
        if (!f.mode) { f.missing = L("یکی از دو گزینه را انتخاب کنید.", "Choose one of the two options."); rerenderFlow(); return; }
        if (f.mode === "pick" && !f.picked.size) { f.missing = L("برای ادامه دست‌کم یک پوشه یا فایل را علامت بزنید، یا «همه فایل‌های مجاز» را انتخاب کنید.", "Tick at least one folder or file, or choose “All allowed files”."); rerenderFlow(); return; }
        f.missing = ""; f.step = 3; f.review = null; rerenderFlow();
      });
    },
  };
}

function browserHtml() {
  const f = S.flow;
  if (f.entries === null) return `<div class="browser">${loadingBlock("searching", L("در حال خواندن پوشه…", "Reading the folder…"))}</div>`;
  const parts = f.crumbs || f.path.split("/").filter(Boolean).map((p, i, a) => ({ name: p, path: a.slice(0, i + 1).join("/") }));
  const crumbs = [`<button type="button" data-cd="">${ic("drive", "ic-sm")} ${L("حافظه", "Drive")}</button>`]
    .concat(parts.map((c) => `<span class="sep">›</span><button type="button" data-cd="${esc(c.path)}">${c.archive ? ic("package", "ic-sm") + " " : ""}${esc(c.name)}</button>`)).join("");
  const selectable = f.entries.filter((e) => !e.is_junk && (e.is_dir || e.allowed));
  const allHere = selectable.length && selectable.every((e) => f.picked.has(e.relative_path));
  const rows = f.entries.filter((e) => !e.is_junk).map((e) => {
    const off = !e.is_dir && e.allowed === false;
    const icon = e.is_archive ? "package" : e.is_dir ? "folder" : /^(jpe?g|png|heic|heif|tiff?|webp|gif|bmp|dng|cr2|cr3|nef|nrw|arw|raf|orf|rw2|pef|srf|sr2|iiq|psd|psb)$/.test(e.extension) ? "image"
      : /^(mp4|mov|mxf|mkv|avi|mts|m2ts|ts|webm|wmv|mpg|mpeg|r3d|braw|ari|crm|cine|dv|vob|m4v|3gp)$/.test(e.extension) ? "video"
      : /^(wav|aif|aiff|mp3|flac|aac|m4a|ogg)$/.test(e.extension) ? "music"
      : /^(pdf|rtf|docx?|docm|dotx|xlsx?|xlsm|xltx|pptx?|pptm|ppsx|odt|ods|odp|odg|txt|log|md|csv|tsv|json|xml|srt|vtt)$/.test(e.extension) ? "file-text" : "file";
    return `<div class="entry ${off ? "off" : ""}">
      <input type="checkbox" class="tick" data-pick="${esc(e.relative_path)}" ${f.picked.has(e.relative_path) ? "checked" : ""} ${off ? "disabled" : ""} aria-label="${esc(e.name)}" />
      ${e.is_dir ? `<button type="button" class="e-open" data-cd="${esc(e.relative_path)}">` : `<div class="e-open" style="cursor:default">`}
        <span class="e-icon ${e.is_dir ? "dir" : ""}">${ic(icon)}</span>
        <span class="grow"><span class="e-name" style="display:block">${esc(e.name)}</span>${off && e.deny_reason ? `<span class="e-why">${esc(e.deny_reason)}</span>` : ""}${e.is_archive ? `<span class="e-why">${esc(L(`محتوای فایل فشرده «${e.archive_name}»؛ چیزی روی حافظه شما نوشته نمی‌شود`, `New folder from the archive “${e.archive_name}”; your drive is not changed`))}</span>` : ""}</span>
        ${e.is_dir ? ic("chev-left", "flip faint") : `<span class="e-size">${bytes(e.size_bytes)}</span>`}
      ${e.is_dir ? "</button>" : "</div>"}
    </div>`;
  }).join("");
  return `<div class="browser">
    <div class="crumbs">${crumbs}<span class="spacer"></span>
      ${selectable.length ? `<button type="button" id="pick-all-here">${allHere ? L("برداشتن همه", "Clear all") : L("انتخاب همه موارد این پوشه", "Select all here")}</button>` : ""}
      ${f.picked.size ? `<button type="button" id="pick-clear" style="color:var(--err)">${L(`پاک کردن انتخاب‌ها (${num(f.picked.size)})`, `Clear selection (${f.picked.size})`)}</button>` : ""}
    </div>
    ${rows || emptyState("folder", L("این پوشه خالی است", "This folder is empty"))}
  </div>`;
}
function bindBrowser(root) {
  const f = S.flow;
  $$("[data-cd]", root).forEach((b) => b.addEventListener("click", () => browse(b.dataset.cd)));
  $$("[data-pick]", root).forEach((cb) => cb.addEventListener("change", () => {
    if (cb.checked) f.picked.add(cb.dataset.pick); else f.picked.delete(cb.dataset.pick);
    f.missing = "";
    rerenderFlow();
  }));
  const all = $("#pick-all-here", root);
  if (all) all.addEventListener("click", () => {
    const selectable = f.entries.filter((e) => !e.is_junk && (e.is_dir || e.allowed));
    const allHere = selectable.every((e) => f.picked.has(e.relative_path));
    selectable.forEach((e) => (allHere ? f.picked.delete(e.relative_path) : f.picked.add(e.relative_path)));
    rerenderFlow();
  });
  const clr = $("#pick-clear", root);
  if (clr) clr.addEventListener("click", () => { f.picked.clear(); rerenderFlow(); });
}
async function browse(path) {
  const f = S.flow;
  const before = { entries: f.entries, crumbs: f.crumbs };
  const opening = /::$/.test(path) && !(f.entries || []).find((e) => e.relative_path === path)?.extracted;
  f.entries = null; rerenderFlow();
  try {
    const d = await (opening
      ? withPending(L("در حال باز کردن فایل فشرده…", "Opening the archive…"), () => api(`/api/usb/devices/${encodeURIComponent(f.deviceId)}/browse?path=${encodeURIComponent(path)}`))
      : api(`/api/usb/devices/${encodeURIComponent(f.deviceId)}/browse?path=${encodeURIComponent(path)}`));
    f.path = d.current_path || ""; f.entries = d.entries || []; f.crumbs = d.crumbs || null;
  } catch (err) {
    if (handleLocked(err)) return;
    const code = err.payload?.code;
    if (code === "ARCHIVE_PASSWORD") { Object.assign(f, before); rerenderFlow(); archivePasswordSheet(path); return; }
    if (before.entries) { Object.assign(f, before); } else f.entries = [];
    toast(code === "ARCHIVE_REJECTED" ? L(`این فایل فشرده باز نشد: ${err.message}`, `This archive was not opened: ${err.message}`) : err.message, "err");
  }
  rerenderFlow();
}

/* ---- step 3: destination ---- */
function quotaText(rp) {
  if (!rp) return "";
  const parts = [];
  if (rp.max_file_size_mb > 0) parts.push(L(`هر فایل تا ${bytes(rp.max_file_size_mb * 1048576)}`, `each file up to ${bytes(rp.max_file_size_mb * 1048576)}`));
  if (rp.max_session_size_mb > 0) parts.push(L(`هر انتقال تا ${bytes(rp.max_session_size_mb * 1048576)}`, `each transfer up to ${bytes(rp.max_session_size_mb * 1048576)}`));
  if (rp.max_files_per_session > 0) parts.push(L(`حداکثر ${num(rp.max_files_per_session)} فایل`, `at most ${rp.max_files_per_session} files`));
  return parts.join(L("، ", ", "));
}
function secureChoice(d, f) {
  const v = d.secure;
  const sub = v.available
    ? (v.kind === "drive" ? L(`روی حافظه سازمانی «${v.label}»`, `On the org drive “${v.label}”`) : L(`در پوشه شخصی شما: ${v.label}`, `In your personal folder: ${v.label}`))
    : said(v.reason);
  return `
      <button type="button" class="choice" role="radio" data-dest="${d.id}" aria-checked="${f.destId === d.id}" ${v.available ? "" : 'aria-disabled="true"'}>
        <span class="c-icon">${ic("shield")}</span><span><span class="c-title">${L("حافظه امن سازمانی من", "My secure org storage")}</span>
        <span class="c-text" style="display:block${v.available ? "" : ";color:var(--warn)"}">${esc(sub)}</span></span></button>`;
}
function stepDestination() {
  const f = S.flow;
  const q = quotaText(S.user?.role_policy);
  let destHtml;
  if (f.dests === null) destHtml = `<div class="wait-line">${orb("connecting", 20)}<span>${L("در حال خواندن مقصدها…", "Loading destinations…")}</span></div>`;
  else if (!f.dests.length) destHtml = `<div class="banner err">${ic("octagon")}<div class="b-body"><div class="b-title">${L("مقصدی برای نقش شما تعریف نشده", "No destination for your role")}</div><div class="b-text">${L("تا مقصدی برای شما تعیین نشود، نمی‌توانید فایلی منتقل کنید. به مدیر سیستم خبر دهید.", "Files cannot be transferred without a destination. Tell your administrator.")}</div></div></div>`;
  else if (f.dests.length === 1 && !f.dests[0].secure) destHtml = `<div class="group"><div class="item"><span class="item-icon">${ic("server")}</span><div class="grow"><div class="item-title">${esc(f.dests[0].name)}</div><div class="item-sub">${L("فایل‌ها به این مقصد فرستاده می‌شوند", "Files go to this destination")}</div></div></div></div>`;
  else destHtml = `<div class="choices" role="radiogroup">${f.dests.map((d) => d.secure ? secureChoice(d, f) : `
      <button type="button" class="choice" role="radio" data-dest="${d.id}" aria-checked="${f.destId === d.id}">
        <span class="c-icon">${ic("server")}</span><span><span class="c-title">${esc(d.name)}</span>${d.is_default ? `<span class="c-text" style="display:block">${L("پیش‌فرض", "Default")}</span>` : ""}</span></button>`).join("")}</div>`;
  return {
    html: `${stepHead(L("به کجا برود؟", "Where should it go?"), L("یک نام برای این انتقال بنویسید تا بعداً در آرشیو راحت پیدایش کنید.", "Give this transfer a name so it is easy to find in the archive."))}
      <div class="stack">
        ${field(L("نام پروژه یا رویداد", "Project or event name"), `<input class="input input-lg" id="tx-project" maxlength="120" value="${esc(f.project)}" placeholder="${L("مثلاً: گزارش خبری امروز", "e.g. Today's news report")}" />`, L("فایل‌ها در آرشیو داخل پوشه‌ای با همین نام ذخیره می‌شوند.", "The archive folder your files are placed in."))}
        <div class="field"><label>${L("مقصد", "Destination")}</label>${destHtml}</div>
        ${q ? `<div class="banner info">${ic("info")}<div class="b-body"><div class="b-text">${L("محدودیت‌های نقش شما:", "Your role's limits:")} ${esc(q)}</div></div></div>` : ""}
      </div>${missingLine(f)}`,
    bar: { back: L("فایل‌ها", "Files"), primary: `${ic("scan")}<span>${L("بررسی فایل‌ها", "Check files")}</span>` },
    bind(root) {
      const inp = $("#tx-project", root);
      inp.addEventListener("input", () => { f.project = inp.value; });
      $$("[data-dest]", root).forEach((b) => b.addEventListener("click", () => {
        const d = f.dests.find((x) => x.id === Number(b.dataset.dest));
        if (d?.secure && !d.secure.available) { toast(said(d.secure.reason), "warn"); loadDests(); return; }
        f.destId = Number(b.dataset.dest); f.missing = ""; rerenderFlow();
      }));
      $("#back-btn").addEventListener("click", () => { f.step = 2; f.missing = ""; rerenderFlow(); });
      $("#next-btn").addEventListener("click", () => {
        f.project = inp.value.trim();
        const miss = [];
        if (!f.project) miss.push(L("نام پروژه", "a project name"));
        if (!f.dests || !f.dests.length || !f.destId) miss.push(L("مقصد", "a destination"));
        if (miss.length) { f.missing = L(`برای ادامه لازم است: ${miss.join("، ")}`, `To continue, add ${miss.join(" and ")}.`); rerenderFlow(); return; }
        f.missing = ""; f.step = 4; f.review = null; f.reviewError = null; rerenderFlow(); runPreflight();
      });
    },
  };
}

/* ---- live panel (2.8): what the kiosk is doing right now, for the review and for the scan & transfer ----
 * Built once per review / transfer and kept across re-renders (the step's bind() puts it back in its slot), so the
 * picture never restarts. Everything shown comes from the server: counters, the folder or file being read, the
 * measured speed, an estimate only once it can be honest, and the decisions with their reasons. */
const LIVE_FEED_MAX = 300;
function liveText(mode) {
  return mode === "review" ? {
    phases: [
      { id: "walk", icon: "folder", t: L("گشتن پوشه‌ها", "Walking folders") },
      { id: "filter", icon: "file-type", t: L("جدا کردن فرمت‌های مجاز", "Sorting out allowed formats") },
      { id: "check", icon: "scan", t: L("بررسی محتوای فایل‌ها", "Checking file contents") },
      { id: "done", icon: "check-circle", t: L("نتیجه", "Result") },
    ],
    bins: [L("مجاز", "Allowed"), L("منتقل نمی‌شود", "Won't transfer"), L("جعلی", "Disguised")],
    stats: [
      ["folders", L("پوشه", "folders"), ""], ["found", L("فایل پیدا شد", "files found"), ""],
      ["valid", L("مجاز", "allowed"), "tint"], ["blocked", L("منتقل نمی‌شود", "won't transfer"), "warn"],
      ["spoofed", L("جعلی", "disguised"), "err"],
    ],
  } : mode === "check" ? {
    phases: [
      { id: "list", icon: "folder", t: L("فهرست فایل‌ها", "Listing files") },
      { id: "precheck", icon: "file-type", t: L("بررسی محتوا", "Checking contents") },
      { id: "scan", icon: "shield", t: L("بررسی با آنتی‌ویروس‌ها", "Antivirus check") },
      { id: "done", icon: "check-circle", t: L("نتیجه", "Result") },
    ],
    bins: [L("سالم", "Clean"), L("سالم، برای شما غیرمجاز", "Clean, not allowed for you"), L("آلوده یا جعلی", "Infected or disguised")],
    stats: [
      ["clean", L("سالم", "clean"), "ok"], ["blocked", L("سالم ولی غیرمجاز", "clean, not allowed"), "warn"],
      ["threat", L("آلوده یا جعلی", "infected or disguised"), "err"], ["missed", L("بررسی نشد", "not checked"), "warn"],
    ],
  } : {
    phases: [
      { id: "list", icon: "folder", t: L("فهرست فایل‌ها", "Listing files") },
      { id: "precheck", icon: "file-type", t: L("بررسی سریع دوباره", "Quick re-check") },
      { id: "scan", icon: "shield", t: L("اسکن و انتقال", "Scan and transfer") },
      { id: "done", icon: "check-circle", t: L("ثبت نهایی", "Finishing") },
    ],
    bins: [L("سالم، منتقل شد", "Clean, sent"), L("منتقل نمی‌شود", "Won't transfer"), L("آلوده یا جعلی", "Infected or disguised")],
    stats: [
      ["clean", L("سالم و منتقل‌شده", "clean and sent"), "ok"], ["blocked", L("منتقل نمی‌شود", "won't transfer"), "warn"],
      ["threat", L("آلوده یا جعلی", "infected or disguised"), "err"], ["junk", L("فایل سیستمی", "system files"), ""],
    ],
  };
}
function liveKind(mode, k) {
  // [bin lane, label, chip kind]
  const map = mode === "review" ? {
    valid: ["ok", L("مجاز", "Allowed"), "tint"], blocked: ["warn", L("منتقل نمی‌شود", "Won't transfer"), "warn"],
    spoofed: ["err", L("جعلی", "Disguised"), "err"], archive: ["", L("فایل فشرده باز شد", "Archive opened"), ""],
  } : mode === "check" ? {
    clean: ["ok", L("سالم", "Clean"), "ok"], blocked_policy: ["warn", L("سالم، غیرمجاز", "Clean, not allowed"), "warn"], spoofed: ["err", L("جعلی", "Disguised"), "err"],
    infected: ["err", L("آلوده", "Infected"), "err"], skipped_junk: ["", L("فایل سیستمی", "System file"), ""], scan_error: ["warn", L("بررسی نشد", "Not checked"), "warn"],
  } : {
    clean: ["ok", L("سالم، منتقل شد", "Clean, sent"), "ok"], blocked_policy: ["warn", L("منتقل نمی‌شود", "Won't transfer"), "warn"],
    spoofed: ["err", L("جعلی", "Disguised"), "err"], infected: ["err", L("آلوده", "Infected"), "err"],
    skipped_junk: ["", L("فایل سیستمی", "System file"), ""],
    held_approval: ["warn", L("منتظر تأیید مدیر", "Waiting for approval"), "warn"],
  };
  return map[k] || ["", k, ""];
}
function newLive(mode) {
  return { mode, lang: S.lang, el: null, flow: null, seq: 0, feed: [], tab: "all", snap: {}, t0: performance.now(), running: true, clock: 0, drawAt: 0 };
}
function liveBuild(lv) {
  const T = liveText(lv.mode);
  const el = document.createElement("section");
  el.className = "lv";
  el.dataset.mode = lv.mode;
  el.setAttribute("aria-label", lv.mode === "review" ? L("پیشرفت زندهٔ بررسی", "Live check progress") : L("پیشرفت زندهٔ اسکن", "Live scan progress"));
  el.innerHTML = `
    <ol class="lv-phases">${T.phases.map((p) => `<li data-ph="${p.id}"><span class="lv-ph-ic">${ic(p.icon, "ic-sm")}</span><span class="lv-ph-txt"><span class="lv-ph-t">${esc(p.t)}</span><span class="lv-ph-n" data-phn="${p.id}"></span></span></li>`).join("")}</ol>
    <div class="lv-stage">
      <canvas class="lv-canvas" aria-hidden="true"></canvas>
      <div class="lv-ends"><span class="lv-end">${ic("usb", "ic-sm")}<span>${L("حافظه", "Drive")}</span></span>
        <span class="lv-end">${ic("scan", "ic-sm")}<span>${L("بررسی", "Check")}</span></span>
        <span class="lv-end lv-bins">${T.bins.map((b, i) => `<span class="lv-bin b${i}"><i></i>${esc(b)}</span>`).join("")}</span></div>
    </div>
    <div class="lv-now">${orb("searching", 28)}<div class="grow" style="min-width:0"><div class="lv-now-t" data-k="title"></div><div class="lv-now-p mono" data-k="path"></div></div>
      <div class="lv-clock" data-k="clock" title="${L("زمان سپری‌شده", "Elapsed time")}"></div></div>
    ${lv.mode === "transfer" ? `<ol class="lv-file-steps" data-k="fsteps">${[
      ["copy", "copy", L("کپی امن در کیوسک", "Safe copy to the kiosk")], ["content", "file-type", L("بررسی محتوا", "Content check")],
      ["antivirus", "bug", L("آنتی‌ویروس‌ها", "Antivirus")], ["save", "server", L("ذخیره و تطبیق در مقصد", "Save and verify")],
    ].map(([id, icon, t]) => `<li data-fs="${id}">${ic(icon, "ic-sm")}<span>${esc(t)}</span></li>`).join("")}</ol>` : ""}
    <div class="lv-meter"><div class="progress" data-k="bar"><span></span></div><div class="lv-meter-line" data-k="meter"></div></div>
    <div class="lv-stats">${T.stats.map(([k, t, kind]) => `<div class="lv-stat ${kind}" data-st="${k}"><span class="lv-stat-v" data-sv="${k}">${num(0)}</span><span class="lv-stat-l">${esc(t)}</span></div>`).join("")}</div>
    <div class="lv-feed">
      <div class="lv-feed-head"><span class="lv-feed-title">${L("نتیجهٔ هر فایل، همین لحظه", "Each file's result, as it happens")}</span>
        <div class="seg lv-tabs" role="tablist">
          <button type="button" role="tab" data-lt="all" aria-selected="true">${L("همه", "All")}</button>
          <button type="button" role="tab" data-lt="out" aria-selected="false">${lv.mode === "check" ? L("بقیه", "Others") : L("منتقل نمی‌شوند", "Left out")} <span data-ltn="out"></span></button>
          <button type="button" role="tab" data-lt="threat" aria-selected="false">${L("خطرناک", "Threats")} <span data-ltn="threat"></span></button>
        </div></div>
      <div class="lv-list" data-k="list"></div>
    </div>`;
  lv.el = el;
  lv.lang = S.lang;
  lv.flow = window.KMFlow ? window.KMFlow.create($(".lv-canvas", el), { okVar: lv.mode === "review" ? "--tint" : "--ok" }) : null;
  $$("[data-lt]", el).forEach((b) => b.addEventListener("click", () => {
    lv.tab = b.dataset.lt;
    $$("[data-lt]", el).forEach((x) => x.setAttribute("aria-selected", String(x === b)));
    liveDrawFeed(lv, true);
  }));
}
function liveMount(lv, slot) {
  if (!slot) return;
  if (!lv.el || lv.lang !== S.lang) liveBuild(lv);
  slot.replaceWith(lv.el);
  startOrbs(lv.el);
  liveRender(lv);
  liveDrawFeed(lv, true);
  if (lv.flow) lv.flow.wake();
  if (!lv.clock) {
    lv.clock = setInterval(() => {
      if (!lv.running || !S.flow || (S.flow.rv !== lv && S.flow.tv !== lv)) { clearInterval(lv.clock); lv.clock = 0; return; }
      const c = lv.el && $("[data-k=clock]", lv.el);
      if (c) c.textContent = clockText((performance.now() - lv.t0) / 1000);
    }, 1000);
  }
}
function clockText(sec) {
  const s = Math.max(0, Math.floor(sec));
  const t = `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
  return S.lang === "fa" ? t.replace(/\d/g, (d) => "۰۱۲۳۴۵۶۷۸۹"[d]) : t;
}
function liveAddEvents(lv, events) {
  for (const e of events || []) {
    if (!e || e.seq <= lv.seq) continue;
    lv.seq = e.seq;
    const kind = e.kind || e.status;
    lv.feed.push({ seq: e.seq, path: e.path, kind, reason: said(e.reason) || (e.note ? contentNote(e.note) : ""), size: e.size || e.size_bytes || 0 });
    const lane = liveKind(lv.mode, kind)[0];
    if (lane && lv.flow) lv.flow.push(lane);
  }
  if (lv.feed.length > LIVE_FEED_MAX) lv.feed.splice(0, lv.feed.length - LIVE_FEED_MAX);
}
function liveDrawFeed(lv, force) {
  if (!lv.el) return;
  const now = performance.now();
  if (!force && now - lv.drawAt < 300) return;
  lv.drawAt = now;
  const box = $("[data-k=list]", lv.el);
  const want = (k) => {
    const lane = liveKind(lv.mode, k)[0];
    return lv.tab === "all" || (lv.tab === "out" && lane === "warn") || (lv.tab === "threat" && lane === "err");
  };
  const rows = [];
  for (let i = lv.feed.length - 1; i >= 0 && rows.length < 60; i--) {
    const x = lv.feed[i];
    if (!want(x.kind)) continue;
    const [lane, label, chip] = liveKind(lv.mode, x.kind);
    rows.push(`<div class="lv-row ${lane ? "l-" + lane : ""}${x.seq > (lv.shownSeq || 0) ? " fresh" : ""}"><span class="lv-dot"></span><span class="lv-row-main"><span class="lv-row-p mono">${esc(x.path)}</span>${x.reason ? `<span class="lv-why">${esc(x.reason)}</span>` : ""}</span><span class="chip ${chip}">${esc(label)}</span></div>`);
  }
  const empty = lv.tab === "all" ? (lv.mode === "review" ? L("هنوز فایلی بررسی نشده است.", "No file checked yet.") : L("هنوز فایلی تمام نشده است.", "No file finished yet."))
    : lv.tab === "out" && lv.mode === "check" ? L("تا این لحظه همه فایل‌ها سالم و مجازند.", "So far every file is clean and allowed.")
    : lv.tab === "out" ? L("تا این لحظه همهٔ فایل‌ها قابل انتقال بوده‌اند.", "So far every file can be transferred.")
      : L("تا این لحظه فایل خطرناکی پیدا نشده است.", "No threat so far.");
  box.innerHTML = rows.join("") || `<div class="lv-empty">${esc(empty)}</div>`;
  lv.shownSeq = lv.seq; // only rows that arrived since the last drawing slide in
}
function setText(el, sel, text) { const n = $(sel, el); if (n && n.textContent !== text) n.textContent = text; }
function livePhases(lv, cur, notes) {
  const ids = $$("[data-ph]", lv.el).map((x) => x.dataset.ph);
  const ci = ids.indexOf(cur);
  $$("[data-ph]", lv.el).forEach((li, i) => {
    const now = Array.isArray(cur) ? cur.includes(li.dataset.ph) : i === ci;
    li.className = now ? "now" : (Array.isArray(cur) ? i < ids.indexOf(cur[0]) : i < ci) ? "done" : "";
    if (now) li.setAttribute("aria-current", "step"); else li.removeAttribute("aria-current");
  });
  Object.entries(notes).forEach(([k, v]) => setText(lv.el, `[data-phn="${k}"]`, v || ""));
}
function liveBar(lv, pct) {
  const bar = $("[data-k=bar]", lv.el);
  if (!bar) return;
  bar.classList.toggle("indet", pct === null);
  bar.firstElementChild.style.width = pct === null ? "" : `${Math.max(0, Math.min(100, pct))}%`;
}
function liveStats(lv, vals) {
  Object.entries(vals).forEach(([k, v]) => {
    setText(lv.el, `[data-sv="${k}"]`, num(v));
    const tile = $(`[data-st="${k}"]`, lv.el);
    if (tile) tile.classList.toggle("zero", !v);
  });
}
function liveRender(lv) {
  if (!lv.el) return;
  if (lv.mode === "review") liveRenderReview(lv); else liveRenderTransfer(lv);
  liveDrawFeed(lv);
}
function liveRenderReview(lv) {
  const s = lv.snap;
  const ph = s.phase || "starting";
  if (lv.flow) lv.flow.phase(ph === "done" ? "done" : ph === "check" ? "check" : "walk");
  livePhases(lv, ph === "check" ? "check" : ph === "done" ? "done" : ["walk", "filter"], {
    walk: s.folders ? L(`${num(s.folders)} پوشه`, `${s.folders} folders`) : "",
    filter: s.found ? L(`${num(s.to_read)} از ${num(s.found)} با فرمت مجاز`, `${s.to_read} of ${s.found} allowed`) : "",
    check: s.to_read ? L(`${num(s.read || 0)} از ${num(s.to_read)}`, `${s.read || 0} of ${s.to_read}`) : "",
    done: ph === "done" ? L(`${num(s.valid)} مجاز`, `${s.valid} allowed`) : "",
  });
  let title; let path = "";
  if (s.slow_file) { title = L("یک فایل بزرگ یا کند در حال خواندن است؛ کیوسک کار می‌کند", "Reading a big or slow file; the kiosk is working"); path = s.slow_file; }
  else if (ph === "walk" || ph === "starting") { title = L("در حال گشتن پوشه‌ها و پیدا کردن فایل‌ها", "Walking folders and finding files"); path = s.current_folder ? `/${s.current_folder}` : ""; }
  else if (ph === "check") { title = L("در حال بررسی محتوای فایل‌ها", "Checking what each file really is"); path = s.current_file || ""; }
  else if (ph === "done") title = L("بررسی تمام شد", "Check finished");
  else title = "";
  setText(lv.el, "[data-k=title]", title);
  setText(lv.el, "[data-k=path]", path);
  if (s.elapsed !== undefined) lv.t0 = performance.now() - s.elapsed * 1000;
  setText(lv.el, "[data-k=clock]", clockText(s.elapsed || 0));
  const parts = [];
  if (ph === "check" && s.to_read) {
    liveBar(lv, Math.round(((s.read || 0) / s.to_read) * 100));
    parts.push(L(`${num(s.read || 0)} از ${num(s.to_read)} فایل بررسی شد`, `${s.read || 0} of ${s.to_read} files checked`));
    if (s.rate) parts.push(L(`${num(s.rate, { maximumFractionDigits: 0 })} فایل در ثانیه`, `${Math.round(s.rate)} files/s`));
    parts.push(s.eta_seconds === null || s.eta_seconds === undefined ? L("در حال اندازه‌گیری سرعت…", "Measuring the speed…")
      : s.eta_seconds ? L(`حدود ${duration(s.eta_seconds)} مانده`, `about ${duration(s.eta_seconds)} left`) : L("رو به پایان", "almost done"));
  } else if (ph === "done") {
    liveBar(lv, 100);
    parts.push(L(`${num(s.found)} فایل در ${duration(s.elapsed)} بررسی شد`, `${s.found} files checked in ${duration(s.elapsed)}`));
  } else {
    liveBar(lv, ph === "check" ? 100 : null);
    parts.push(s.found ? L(`تا این لحظه ${num(s.found)} فایل در ${num(s.folders)} پوشه پیدا شد`, `${s.found} files in ${s.folders} folders so far`) : L("در حال شروع…", "Starting…"));
    if (s.rate && s.found > 20) parts.push(L(`${num(s.rate, { maximumFractionDigits: 0 })} فایل در ثانیه`, `${Math.round(s.rate)} files/s`));
    if (s.archives) parts.push(L(`${num(s.archives)} فایل فشرده باز شد`, `${s.archives} archives opened`));
    parts.push(L("تعداد کل هنوز معلوم نیست، پس زمان باقی‌مانده هم گفته نمی‌شود", "The total is not known yet, so no time estimate"));
  }
  setText(lv.el, "[data-k=meter]", parts.join(" · "));
  liveStats(lv, { folders: s.folders || 0, found: s.found || 0, valid: s.valid || 0, blocked: s.blocked || 0, spoofed: s.spoofed || 0 });
  setText(lv.el, '[data-ltn="out"]', s.blocked ? `(${num(s.blocked)})` : "");
  setText(lv.el, '[data-ltn="threat"]', s.spoofed ? `(${num(s.spoofed)})` : "");
}
function liveRenderTransfer(lv) {
  const p = lv.snap;
  const stage = p.stage || "prepare";
  const big = stage === "done" || p.status === "completed" ? "done" : stage === "precheck" ? "precheck" : ["copy", "content", "antivirus", "save"].includes(stage) ? "scan" : "list";
  if (lv.flow) lv.flow.phase(big === "scan" ? "check" : big === "done" ? "done" : "walk");
  const total = p.total_files || 0; const done = p.processed_files || 0;
  livePhases(lv, big, {
    list: p.found_files ? L(`${num(p.found_files)} فایل`, `${p.found_files} files`) : "",
    precheck: p.precheck_total ? L(`${num(p.precheck_done)} از ${num(p.precheck_total)}`, `${p.precheck_done} of ${p.precheck_total}`) : "",
    scan: total ? L(`${num(done)} از ${num(total)}`, `${done} of ${total}`) : "",
    done: "",
  });
  const queued = ["pending", "queued"].includes(p.status);
  const engines = (p.engines || []).join(L("، ", ", "));
  const stageTitle = {
    prepare: queued ? L("در صف شروع؛ کیوسک آنتی‌ویروس‌ها را آماده می‌کند", "Waiting to start; getting the antivirus engines ready") : L("آماده‌سازی", "Getting ready"),
    list: L("در حال فهرست کردن فایل‌های انتخاب‌شده", "Listing the chosen files"),
    precheck: L("بررسی سریع دوباره، درست پیش از کپی", "Quick re-check, right before copying"),
    copy: L("کپی امن فایل در فضای جدای کیوسک", "Copying the file to the kiosk's separate space"),
    content: L("بررسی محتوای واقعی فایل", "Checking what the file really is"),
    antivirus: engines ? L(`بررسی با آنتی‌ویروس‌ها: ${engines}`, `Antivirus check: ${engines}`) : L("بررسی با آنتی‌ویروس‌ها", "Antivirus check"),
    save: L("ذخیره در مقصد و تطبیق با فایل اصلی", "Saving to the destination and verifying it"),
    done: L("ثبت گزارش امضاشده", "Writing the signed report"),
  }[stage] || "";
  setText(lv.el, "[data-k=title]", stageTitle);
  setText(lv.el, "[data-k=path]", ["prepare", "done"].includes(stage) ? "" : p.current_file || "");
  if (p.elapsed !== undefined) lv.t0 = performance.now() - p.elapsed * 1000;
  const fs = $("[data-k=fsteps]", lv.el);
  if (fs) {
    fs.classList.toggle("hidden", big !== "scan");
    const order = ["copy", "content", "antivirus", "save"];
    $$("[data-fs]", fs).forEach((li) => { const i = order.indexOf(li.dataset.fs); const c = order.indexOf(stage); li.className = i === c ? "now" : i < c ? "done" : ""; });
  }
  const parts = [];
  if (big === "precheck" && p.precheck_total) {
    liveBar(lv, Math.round((p.precheck_done / p.precheck_total) * 100));
    parts.push(L(`${num(p.precheck_done)} از ${num(p.precheck_total)} فایل`, `${p.precheck_done} of ${p.precheck_total} files`));
  } else if (big === "scan" || big === "done") {
    const pct = p.status === "completed" ? 100 : total ? Math.round((done / total) * 100) : 0;
    liveBar(lv, pct);
    if (total) parts.push(L(`${num(done)} از ${num(total)} فایل`, `${done} of ${total} files`));
    if (p.speed_mbps) parts.push(L(`${num(p.speed_mbps, { maximumFractionDigits: 1 })} مگابایت بر ثانیه`, `${p.speed_mbps} MB/s`));
    if (p.eta_seconds) parts.push(L(`حدود ${duration(p.eta_seconds)} مانده`, `about ${duration(p.eta_seconds)} left`));
  } else {
    liveBar(lv, null);
    parts.push(p.found_files ? L(`${num(p.found_files)} فایل پیدا شد`, `${p.found_files} files found`) : L("در حال آماده‌سازی…", "Getting ready…"));
  }
  setText(lv.el, "[data-k=meter]", parts.join(" · "));
  const threat = (p.infected_files || 0);
  liveStats(lv, { clean: p.clean_files || 0, blocked: p.blocked_policy_files || 0, threat, junk: p.skipped_junk_files || 0, missed: p.unchecked_files || 0 });
  const others = (p.blocked_policy_files || 0) + (p.unchecked_files || 0);
  setText(lv.el, '[data-ltn="out"]', others ? `(${num(others)})` : "");
  setText(lv.el, '[data-ltn="threat"]', threat ? `(${num(threat)})` : "");
}

/* ---- step 4: review (header check of every file, grouped by folder) ----
 * 2.8: a live job on the server. The screen shows the live panel while folders are walked and files are read,
 * then the usual review. Going back cancels the job. */
function allReviewPaths(r) {
  const out = [];
  (r.directories || []).forEach((d) => (d.valid_files || []).forEach((x) => out.push(x)));
  return out.length || !(r.valid_files || []).length ? out : r.valid_files;
}
function stopReview(cancel) {
  const f = S.flow; if (!f) return;
  clearTimeout(f.rvTimer); f.rvTimer = 0;
  if (cancel && f.reviewId && !f.review) api(`/api/usb/reviews/${encodeURIComponent(f.reviewId)}/cancel`, { method: "POST" }).catch(() => {});
  if (f.rv) f.rv.running = false;
}
function reviewFailed(err) {
  const f = S.flow;
  stopReview(false);
  if (handleLocked(err)) return;
  f.reviewError = err.payload?.code === "ARCHIVE_PASSWORD"
    ? L("یکی از فایل‌های فشرده‌ای که انتخاب کردید رمز دارد. به قدم ۲ برگردید، پوشه آن را باز کنید و رمزش را وارد کنید.", "One of the archives you chose has a password. Go back to step 2, open its folder and enter the password.")
    : err.message;
  rerenderFlow();
}
async function runPreflight() {
  const f = S.flow;
  stopReview(true);
  Object.assign(f, { review: null, reviewError: null, reviewId: null, rv: newLive("review"), openDirs: new Set(), dirsInit: false, reviewStats: null });
  rerenderFlow();
  try {
    const r = await api(`/api/usb/devices/${encodeURIComponent(f.deviceId)}/review`, {
      method: "POST", json: { selected_paths: f.mode === "pick" ? Array.from(f.picked) : [] },
    });
    if (S.flow !== f || f.step !== 4) { api(`/api/usb/reviews/${encodeURIComponent(r.id)}/cancel`, { method: "POST" }).catch(() => {}); return; }
    f.reviewId = r.id;
    pollReview(r.id, 0);
  } catch (err) { reviewFailed(err); }
}
async function pollReview(id, fails) {
  const f = S.flow;
  if (!f || f.reviewId !== id || f.step !== 4 || f.review) return;
  let snap;
  try {
    snap = await api(`/api/usb/reviews/${encodeURIComponent(id)}?since=${f.rv.seq}`);
  } catch (err) {
    if (err.status === 404 || fails >= 8) { reviewFailed(err); return; }
    f.rvTimer = setTimeout(() => pollReview(id, fails + 1), 1000);
    return;
  }
  if (S.flow !== f || f.reviewId !== id) return;
  const lv = f.rv;
  if (lv.flow) {
    // folders and found files are drawn too (counts since the last answer; the newest few if many)
    const dFold = Math.min(4, (snap.folders || 0) - (lv.snap.folders || 0));
    const dFound = Math.min(30, (snap.found || 0) - (lv.snap.found || 0));
    for (let i = 0; i < dFold; i++) lv.flow.push("folder");
    if (snap.phase === "walk") for (let i = 0; i < dFound; i++) lv.flow.push("found");
  }
  liveAddEvents(lv, snap.events);
  lv.snap = snap;
  liveRender(lv);
  if (snap.phase === "done") {
    lv.running = false;
    const r = snap.result;
    f.reviewStats = { found: snap.found, folders: snap.folders, elapsed: snap.elapsed };
    f.keep = new Set(allReviewPaths(r).map((x) => x.path));
    // a short moment on the finished picture, then the review itself
    setTimeout(() => { if (S.flow === f && f.reviewId === id) { f.review = r; rerenderFlow(); } }, matchMedia("(prefers-reduced-motion: reduce)").matches ? 0 : 900);
    return;
  }
  if (snap.phase === "failed") {
    const d = snap.error?.detail;
    const err = d ? apiError(snap.error.status, snap.error) : new Error(L("بررسی انجام نشد.", "The check did not work."));
    reviewFailed(err);
    return;
  }
  if (snap.phase === "cancelled") return;
  f.rvTimer = setTimeout(() => pollReview(id, 0), 350);
}
function reviewNumbers() {
  const f = S.flow; const r = f.review;
  const kept = allReviewPaths(r).filter((x) => f.keep.has(x.path));
  const size = kept.reduce((a, x) => a + (x.size_bytes || 0), 0);
  const rp = r.role_policy || {};
  const over = [];
  if (rp.max_files_per_session > 0 && kept.length > rp.max_files_per_session) over.push(L(`شما در هر انتقال حداکثر ${num(rp.max_files_per_session)} فایل می‌توانید بفرستید؛ علامت ${num(kept.length - rp.max_files_per_session)} فایل را بردارید.`, `Your role allows ${rp.max_files_per_session} files per transfer; untick ${kept.length - rp.max_files_per_session}.`));
  if (rp.max_session_size_mb > 0 && size > rp.max_session_size_mb * 1048576) over.push(L(`حجم فایل‌های انتخاب‌شده (${bytes(size)}) از حد مجاز شما (${bytes(rp.max_session_size_mb * 1048576)}) بیشتر است.`, `The selection (${bytes(size)}) is over your role's limit (${bytes(rp.max_session_size_mb * 1048576)}).`));
  return { kept, size, over };
}
function stepReview() {
  const f = S.flow;
  if (f.reviewError) {
    return {
      html: `${stepHead(L("بررسی انجام نشد", "The check did not work"))}${errorBlock({ message: f.reviewError }, "review-retry")}`,
      bar: { back: L("مقصد", "Destination") },
      bind() {
        $("#review-retry").addEventListener("click", () => { f.reviewError = null; f.review = null; rerenderFlow(); runPreflight(); });
        $("#back-btn").addEventListener("click", () => { f.step = 3; rerenderFlow(); });
      },
    };
  }
  if (!f.review) {
    if (!f.rv) f.rv = newLive("review");
    return {
      html: `${stepHead(L("در حال بررسی فایل‌ها", "Checking your files"), L("کیوسک پوشه‌ها را می‌گردد، فایل‌هایی را که نقش شما اجازه می‌دهد جدا می‌کند و محتوای واقعی هر کدام را نگاه می‌کند. هر چه این‌جا می‌بینید همین لحظه در حال انجام است.", "The kiosk walks the folders, keeps the files your role allows and reads what each one really is. Everything here is happening right now."))}
        <div id="live-slot"></div>`,
      bar: { back: L("مقصد", "Destination"), extra: `<button type="button" class="btn btn-danger-text" id="review-stop">${ic("x")}<span>${L("توقف بررسی", "Stop the check")}</span></button>` },
      bind(root) {
        liveMount(f.rv, $("#live-slot", root));
        $("#back-btn").addEventListener("click", () => { stopReview(true); f.step = 3; f.rv = null; rerenderFlow(); });
        $("#review-stop").addEventListener("click", () => { stopReview(true); f.step = 3; f.rv = null; rerenderFlow(); toast(L("بررسی متوقف شد.", "The check was stopped."), "info"); });
      },
    };
  }
  const r = f.review;
  const { kept, size, over } = reviewNumbers();
  const spoofBlocks = r.spoofed_count > 0 && r.spoof_action !== "per_file_quarantine";
  const banners = [];
  if (r.spoofed_count > 0) {
    banners.push(`<div class="banner err">${ic("octagon")}<div class="b-body"><div class="b-title">${L(`${num(r.spoofed_count)} فایل جعلی پیدا شد`, `${r.spoofed_count} disguised file(s) found`)}</div>
      <div class="b-text">${spoofBlocks
        ? L("پسوند این فایل‌ها با محتوای واقعی‌شان جور نیست (مثلاً یک برنامه اجرایی که اسمش شبیه عکس یا سند است). طبق قوانین امنیتی سازمان، هیچ فایلی از این حافظه منتقل نمی‌شود. حافظه را به واحد فناوری اطلاعات تحویل دهید.", "These files' names do not match their real content (an executable named like a photo or document, for example). By security policy this drive cannot be transferred. Hand it to IT.")
        : L("پسوند این فایل‌ها با محتوای واقعی‌شان جور نیست، پس منتقل نمی‌شوند.", "These files' names do not match their real content. They will not be transferred.")}</div></div></div>`);
  }
  if (!r.valid_count && !r.spoofed_count) {
    banners.push(`<div class="banner warn">${ic("alert")}<div class="b-body"><div class="b-title">${L("فایل مجازی برای انتقال پیدا نشد", "No file can be transferred")}</div><div class="b-text">${L("فایل‌هایی که انتخاب کرده‌اید یا از نوعی هستند که برای شما مجاز نیست، یا از حد مجاز بزرگ‌ترند.", "The chosen files do not match your role's formats or limits.")}</div></div></div>`);
  }
  const facts = [];
  if (r.blocked_count) facts.push(`<div class="fact"><span class="f-v" style="color:var(--warn)">${num(r.blocked_count)}</span><span class="f-l">${L("منتقل نمی‌شود", "won't transfer")}</span></div>`);
  if (r.spoofed_count) facts.push(`<div class="fact"><span class="f-v" style="color:var(--err)">${num(r.spoofed_count)}</span><span class="f-l">${L("جعلی", "disguised")}</span></div>`);
  if (r.junk_count) facts.push(`<div class="fact"><span class="f-v">${num(r.junk_count)}</span><span class="f-l">${L("فایل سیستمی (کنار گذاشته شد)", "system files (ignored)")}</span></div>`);
  if (r.noted_count) facts.push(`<div class="fact"><span class="f-v">${num(r.noted_count)}</span><span class="f-l">${L("پسوند نادرست ولی بی‌خطر", "wrong name, but safe")}</span></div>`);
  const dirs = (r.directories || []).filter((d) => (d.valid_files || []).length);
  if (!f.openDirs) f.openDirs = new Set();
  if (dirs.length <= 2 && !f.dirsInit) { dirs.forEach((d) => f.openDirs.add(d.directory)); }
  f.dirsInit = true;
  const ROWS_MAX = 1000;
  const dirHtml = dirs.map((d, i) => {
    const inDir = d.valid_files.filter((x) => f.keep.has(x.path)).length;
    const open = f.openDirs.has(d.directory);
    // 2.8: a folder's rows are built only when it is open (thousands of rows made the screen slow)
    return `<details class="fold" data-dir="${i}" ${open ? "open" : ""}>
      <summary><span class="item-icon">${ic("folder", "ic-sm")}</span><span class="grow"><span class="item-title" style="display:block"><span class="mono">${esc(d.directory || "/")}</span></span>
        <span class="item-sub">${L(`${num(inDir)} از ${num(d.valid_files.length)} فایل`, `${inDir} of ${d.valid_files.length} files`)}</span></span>
        <button type="button" class="btn btn-plain btn-sm" data-dirall="${i}">${inDir === d.valid_files.length ? L("برداشتن همه", "Untick all") : L("انتخاب همه", "Tick all")}</button>${ic("chev-down", "chev")}</summary>
      <div class="fold-body">${open ? d.valid_files.slice(0, ROWS_MAX).map((x) => `
        <label class="file-row"><input type="checkbox" class="tick" data-keep="${esc(x.path)}" ${f.keep.has(x.path) ? "checked" : ""}/>
          <span class="grow" style="min-width:0"><span class="fr-name" style="display:block">${esc(x.name)}</span>${x.note ? `<span class="fr-why">${ic("info", "ic-sm")} ${esc(contentNote(x.note))}</span>` : ""}</span><span class="e-size">${bytes(x.size_bytes)}</span></label>`).join("")
        + (d.valid_files.length > ROWS_MAX ? `<div class="muted small" style="padding:10px 16px">${L(`${num(d.valid_files.length - ROWS_MAX)} فایل دیگر این پوشه این‌جا نشان داده نمی‌شوند، ولی طبق دکمهٔ «انتخاب همه / برداشتن همه» همین پوشه منتقل می‌شوند یا نمی‌شوند.`, `${d.valid_files.length - ROWS_MAX} more files of this folder are not listed; they follow the folder's Tick all / Untick all button.`)}</div>` : "") : ""}</div></details>`;
  }).join("");
  const problems = [...(r.spoofed_files || []).map((x) => ({ ...x, kind: "err", tag: L("جعلی", "disguised") })),
    ...(r.blocked_files || []).map((x) => ({ ...x, kind: "warn", tag: x.verdict === "damaged" ? L("خراب", "damaged") : x.verdict === "other" ? L("فرمت دیگر", "another format") : "" }))];
  const problemHtml = problems.length ? `<details class="fold"><summary><span class="item-icon warn">${ic("alert", "ic-sm")}</span><span class="grow item-title">${L(`فایل‌هایی که منتقل نمی‌شوند (${num(problems.length)})`, `Files that will not be transferred (${problems.length})`)}</span>${ic("chev-down", "chev")}</summary>
    <div class="fold-body">${problems.slice(0, 500).map((x) => `<div class="file-row"><span class="dot ${x.kind}"></span><span class="grow" style="min-width:0"><span class="fr-name mono" style="display:block">${esc(x.path)}</span><span class="fr-why">${x.tag ? `<strong>${esc(x.tag)}:</strong> ` : ""}${esc(said(x.reason))}</span></span></div>`).join("")}</div></details>` : "";
  const blockedReason = spoofBlocks ? L("به‌خاطر فایل جعلی، این انتقال مجاز نیست.", "This transfer is not allowed because of the disguised files.")
    : !kept.length ? L("دست‌کم یک فایل را علامت بزنید.", "Tick at least one file.") : over[0] || "";
  return {
    html: `${stepHead(L("بررسی پیش از انتقال", "Check before transfer"), L("فایل‌هایی را که نمی‌خواهید، علامتشان را بردارید.", "Untick anything you don't want to send."))}
      ${f.reviewStats ? `<div class="small muted review-took">${ic("check", "ic-sm")} ${L(`${num(f.reviewStats.found)} فایل در ${num(f.reviewStats.folders)} پوشه، در ${duration(f.reviewStats.elapsed)} بررسی شد.`, `${f.reviewStats.found} files in ${f.reviewStats.folders} folders checked in ${duration(f.reviewStats.elapsed)}.`)}</div>` : ""}
      <div class="stack">
        <div class="summary-hero">
          <div class="item-icon ok" style="width:64px;height:64px;border-radius:18px">${ic("check-circle", "ic-lg")}</div>
          <div class="grow"><div class="sh-value">${L(`${num(kept.length)} فایل`, `${kept.length} files`)}</div><div class="sh-label">${L(`${bytes(size)} آماده انتقال به «${esc(destName())}»`, `${bytes(size)} ready for “${esc(destName())}”`)}</div></div>
          ${facts.length ? `<div class="facts">${facts.join("")}</div>` : ""}
        </div>
        ${banners.join("")}
        ${over.map((o) => `<div class="missing-line">${esc(o)}</div>`).join("")}
        ${dirHtml}${problemHtml}
      </div>${missingLine(f)}`,
    bar: {
      back: L("مقصد", "Destination"),
      info: blockedReason ? `<span class="missing-line">${esc(blockedReason)}</span>` : L(`<strong>${num(kept.length)}</strong> فایل · ${bytes(size)}`, `<strong>${kept.length}</strong> files · ${bytes(size)}`),
      primary: `${ic("shield")}<span>${L("شروع اسکن و انتقال", "Scan and transfer")}</span>`,
      primaryDisabled: Boolean(blockedReason),
    },
    bind(root) {
      $$("[data-keep]", root).forEach((cb) => cb.addEventListener("change", () => { if (cb.checked) f.keep.add(cb.dataset.keep); else f.keep.delete(cb.dataset.keep); rerenderKeepOpen(); }));
      $$("details.fold[data-dir]", root).forEach((det) => det.addEventListener("toggle", () => {
        const d = dirs[Number(det.dataset.dir)];
        if (!d || det.open === f.openDirs.has(d.directory)) return;
        if (det.open) f.openDirs.add(d.directory); else f.openDirs.delete(d.directory);
        if (det.open) rerenderKeepOpen();
      }));
      $$("[data-dirall]", root).forEach((b) => b.addEventListener("click", (e) => {
        e.preventDefault(); e.stopPropagation();
        const d = dirs[Number(b.dataset.dirall)];
        const all = d.valid_files.every((x) => f.keep.has(x.path));
        d.valid_files.forEach((x) => (all ? f.keep.delete(x.path) : f.keep.add(x.path)));
        rerenderKeepOpen();
      }));
      $("#back-btn").addEventListener("click", () => { f.step = 3; f.rv = null; rerenderFlow(); });
      $("#next-btn").addEventListener("click", (e) => startTransfer(e.currentTarget));
    },
  };
}
/* re-render the review but keep folded sections open/closed as the user left them */
function rerenderKeepOpen() {
  const open = $$("details.fold").map((d) => d.open);
  const y = window.scrollY;
  rerenderFlow();
  $$("details.fold").forEach((d, i) => { if (open[i] !== undefined) d.open = open[i]; });
  window.scrollTo(0, y);
}
function destName() {
  const d = (S.flow.dests || []).find((x) => x.id === S.flow.destId);
  if (!d) return "";
  return d.secure ? `${L("حافظه امن سازمانی", "Secure org storage")} (${d.secure.label})` : d.name;
}

async function startTransfer(btn) {
  const f = S.flow;
  // 2.8: with the review's id the server takes "every file the review allowed, minus the unticked ones" and does
  // not read them all again before answering (the transfer itself still checks every file before copying)
  const body = { device_id: f.deviceId, destination_id: f.destId, project_name: f.project };
  if (f.reviewId) {
    body.review_id = f.reviewId;
    body.excluded = allReviewPaths(f.review).map((x) => x.path).filter((x) => !f.keep.has(x));
  } else body.selected_paths = Array.from(f.keep);
  await busy(btn, L("در حال شروع…", "Starting…"), async () => {
    try {
      const tx = await api("/api/transfers/start", { method: "POST", json: body });
      Object.assign(f, { txId: tx.id, step: 5, live: tx, log: [], finished: false, tv: newLive("transfer") });
      stopTimers();
      openLive(tx.id);
      rerenderFlow();
    } catch (err) {
      if (handleLocked(err)) return;
      const p = err.payload;
      if (p?.code === "REVIEW_EXPIRED") { toast(err.message, "info"); runPreflight(); return; }
      toast(err.message, "err");
    }
  });
}

/* 2.17: every antivirus looks at the drive and nothing is transferred (pipeline/check.py) */
async function startCheck(btn) {
  const f = S.flow;
  btn.disabled = true;
  try {
    const t = await withPending(L("در حال شروع…", "Starting…"), () => api("/api/transfers/check", { method: "POST", json: { device_id: f.deviceId, selected_paths: f.mode === "pick" ? Array.from(f.picked) : [] } }));
    Object.assign(f, { txId: t.id, step: 5, check: true, live: t, log: [], finished: false, missing: "", tv: newLive("check") });
    stopTimers();
    openLive(t.id);
    rerenderFlow();
  } catch (err) { btn.disabled = false; if (!handleLocked(err)) toast(err.message, "err"); }
}
function checkResult(p) {
  const f = S.flow; const st = p.status;
  const bad = p.infected_files || 0;
  const missed = p.unchecked_files ?? Math.max(0, (p.total_files || 0) - (p.clean_files || 0) - (p.blocked_policy_files || 0) - (p.skipped_junk_files || 0) - bad);
  let kind = "ok", icon = "check", title = L("فایل خطرناکی پیدا نشد", "Nothing dangerous was found"), text = L(`هر ${num(p.total_files)} فایل با آنتی‌ویروس‌ها بررسی شد.`, `All ${p.total_files} files were checked by the antivirus engines.`);
  if (st === "aborted_user") { kind = "warn"; icon = "x"; title = L("بررسی لغو شد", "Check cancelled"); text = L("همه فایل‌ها بررسی نشده‌اند.", "Not every file was checked."); }
  else if (st !== "completed") { kind = "err"; icon = "octagon"; title = L("بررسی انجام نشد", "The check failed"); text = esc(p.message || ""); }
  if (bad) { kind = "err"; icon = "bug"; title = L("این حافظه فایل خطرناک دارد", "This drive has dangerous files"); text = L(`${num(bad)} فایل آلوده یا جعلی است. حافظه را به رایانه دیگری وصل نکنید و آن را به واحد فناوری اطلاعات تحویل دهید. کیوسک چیزی از روی حافظه پاک نکرده است.`, `${bad} file(s) are infected or disguised. Do not plug the drive into another computer; hand it to IT. The kiosk deleted nothing from it.`); }
  else if (st === "completed" && missed) { kind = "warn"; icon = "alert"; title = L("بعضی فایل‌ها بررسی نشدند", "Some files were not checked"); text = L(`${num(missed)} فایل بررسی نشد (خوانده نشد یا برای کیوسک خیلی بزرگ بود)، پس نمی‌شود گفت همه حافظه سالم است. در بقیه چیز خطرناکی پیدا نشد.`, `${missed} file(s) could not be checked (unreadable, or too large for the kiosk), so the drive cannot be called clean. Nothing dangerous was found in the rest.`); }
  if (st === "completed" && !bad && p.blocked_policy_files) text += " " + L(`نقش شما اجازه انتقال ${num(p.blocked_policy_files)} فایل را ندارد.`, `Your role may not transfer ${p.blocked_policy_files} of them.`);
  const go = st === "completed" && !bad && p.clean_files > 0 && !f.ejected;
  if (go) text += " " + L("هنوز چیزی منتقل نشده است.", "Nothing has been transferred yet.");
  return {
    html: `<div class="result ${kind}"><div class="r-icon">${ic(icon)}</div><div class="r-title">${title}</div><div class="r-text">${text}</div>
        ${f.ejected ? `<div class="banner ok">${ic("check")}<div class="b-body"><div class="b-title">${L("حافظه را بردارید", "You can remove the drive")}</div></div></div>` : ""}
        <div class="r-actions">
          ${go ? `<button type="button" class="btn btn-primary btn-lg" id="chk-send">${ic("send")}<span>${L("انتقال فایل‌ها", "Transfer the files")}</span></button>` : ""}
          ${!f.ejected ? `<button type="button" class="btn ${go ? "btn-secondary" : "btn-primary"} btn-lg" id="res-eject">${ic("eject")}<span>${L("جدا کردن امن حافظه", "Eject the drive")}</span></button>` : ""}
          <button type="button" class="btn ${f.ejected ? "btn-primary" : "btn-quiet"} btn-lg" id="res-new">${L("بازگشت به شروع", "Back to the start")}</button>
          <button type="button" class="btn btn-quiet btn-lg" id="res-out">${ic("logout")}<span>${L("خروج", "Sign out")}</span></button></div></div>
      ${transferFilesLink(f.txId)}`,
    bind() {
      $("#chk-send")?.addEventListener("click", () => { Object.assign(f, { check: false, txId: null, live: null, tv: null, finished: false, step: 2, review: null }); rerenderFlow(); loadGate(true); });
      $("#res-eject")?.addEventListener("click", (e) => ejectDevice(f.deviceId, e.currentTarget).then(() => rerenderFlow()));
      $("#res-new").addEventListener("click", () => { S.flow = null; rerenderFlow(); });
      $("#res-out").addEventListener("click", signOut);
      $("#res-details")?.addEventListener("click", () => showTransfer(f.txId));
    },
  };
}

/* ---- step 5: live progress and result ---- */
function openLive(id) {
  const f = S.flow;
  if (f.ws) { try { f.ws.close(); } catch { /* closed */ } }
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  // the session cookie authenticates the socket; no token ever appears in a URL
  const ws = new WebSocket(`${proto}//${location.host}/api/transfers/ws/${encodeURIComponent(id)}`);
  f.ws = ws;
  ws.onmessage = (ev) => {
    const p = JSON.parse(ev.data);
    if (p.type === "heartbeat") return;
    p.message = said(p.message || (p.type === "snapshot" ? p.status_message : ""));
    onLive(p);
  };
  ws.onerror = () => { if (!f.finished) pollLive(id); };
  ws.onclose = (ev) => { if (!f.finished && ev.code !== 1000) pollLive(id); };
}
async function pollLive(id) {
  const f = S.flow; if (!f || f.txId !== id || f.finished) return;
  try {
    const t = await api(`/api/transfers/${encodeURIComponent(id)}`);
    onLive({ ...t, message: said(t.status_message) });
    if (!TERMINAL.includes(t.status)) setTimeout(() => pollLive(id), 1500);
  } catch { setTimeout(() => pollLive(id), 3000); }
}
function onLive(p) {
  const f = S.flow; if (!f) return;
  f.live = Object.assign({}, f.live || {}, p);
  if (!f.tv) f.tv = newLive(f.check ? "check" : "transfer");
  if (p.events) liveAddEvents(f.tv, p.events);
  else if (p.recent_event && !p.seq) liveAddEvents(f.tv, [Object.assign({ seq: f.tv.seq + 1 }, p.recent_event)]);
  f.tv.snap = f.live;
  if (p.recent_event) { f.log.unshift(p.recent_event); f.log = f.log.slice(0, 80); }
  if (TERMINAL.includes(p.status) && !f.finished) {
    f.finished = true;
    if (f.tv) f.tv.running = false;
    if (f.ws) { try { f.ws.close(1000); } catch { /* closed */ } }
    rerenderFlow();
    if (p.status === "completed" && !f.check) loadHeldSoftware(f);
    return;
  }
  if (S.view === "kiosk" && f.step === 5) updateLive();
}
function liveNumbers(p) {
  const total = p.total_files || 0; const done = p.processed_files || 0;
  const pct = p.status === "completed" ? 100 : total ? Math.min(100, Math.round((done / total) * 100)) : 0;
  return { total, done, pct };
}
function stepRun() {
  const f = S.flow; const p = f.live || {};
  if (f.finished) return f.check ? checkResult(p) : resultView(p);
  const { pct } = liveNumbers(p);
  if (!f.tv) f.tv = newLive(f.check ? "check" : "transfer");
  return {
    html: `${f.check ? stepHead(L("در حال بررسی حافظه", "Checking the drive"), L("همه آنتی‌ویروس‌ها تک‌تک فایل‌ها را بررسی می‌کنند. چیزی منتقل نمی‌شود. تا پایان کار حافظه را بیرون نکشید.", "Every antivirus checks each file. Nothing is transferred. Do not remove the drive until it is done.")) : stepHead(L("در حال اسکن و انتقال", "Scanning and transferring"), L("هر فایل جدا کپی، بررسی و با همهٔ آنتی‌ویروس‌ها اسکن می‌شود و فقط اگر سالم بود، بدون هیچ تغییری در مقصد ذخیره می‌شود. تا پایان کار حافظه را بیرون نکشید.", "Each file is copied, checked and scanned by every antivirus engine, and only a clean file is saved, bit for bit. Do not remove the drive."))}
      <div id="live-slot"></div>
      <details class="fold" style="margin-top:16px"><summary><span class="item-icon neutral">${ic("activity", "ic-sm")}</span><span class="grow item-title">${L("جزئیات فنی", "Technical details")}</span>${ic("chev-down", "chev")}</summary>
        <div class="fold-body" style="padding:12px 16px"><div class="small muted">${L("شماره انتقال", "Transfer ID")}: <span class="mono">${esc(f.txId)}</span></div>
          <div class="small muted" id="live-msg" style="margin-top:4px">${esc(p.message || "")}</div></div></details>`,
    bar: { info: `<span class="num">${L(`${num(pct)}٪`, `${pct}%`)}</span>`, extra: `<button type="button" class="btn btn-danger-text" id="cancel-btn">${ic("x")}<span>${f.check ? L("لغو بررسی", "Cancel the check") : L("لغو انتقال", "Cancel transfer")}</span></button>` },
    bind(root) {
      liveMount(f.tv, $("#live-slot", root));
      $("#cancel-btn").addEventListener("click", async (e) => {
        const ok = f.check || await confirmSheet({ title: L("انتقال لغو شود؟", "Cancel the transfer?"), text: L("فایل‌هایی هم که تا الان به مقصد رسیده‌اند پاک می‌شوند.", "Files already copied are removed from the destination too."), confirm: L("لغو انتقال", "Cancel transfer"), danger: true });
        if (!ok) return;
        await busy(e.currentTarget, L("در حال لغو…", "Cancelling…"), async () => {
          try { await api(`/api/transfers/${encodeURIComponent(f.txId)}/cancel`, { method: "POST" }); } catch (err) { toast(err.message, "err"); }
        });
      });
    },
  };
}
function updateLive() {
  const f = S.flow; const p = f.live || {};
  if (f.tv) liveRender(f.tv);
  const msg = $("#live-msg"); if (msg) msg.textContent = p.message || "";
  const { pct } = liveNumbers(p);
  const info = $(".ab-info .num"); if (info) info.textContent = L(`${num(pct)}٪`, `${pct}%`);
}

function resultView(p) {
  const f = S.flow;
  const st = p.status;
  let kind = "ok"; let icon = "check"; let title; let text;
  if (st === "completed" && !p.infected_files) {
    title = L("انتقال کامل شد", "Transfer complete");
    text = L(`${num(p.clean_files)} فایل سالم به «${esc(destName() || p.destination_name || "")}» رسید.`, `${p.clean_files} clean files reached “${esc(destName() || p.destination_name || "")}”.`);
  } else if (st === "completed") {
    kind = "warn"; icon = "alert";
    title = L("انتقال با استثنا انجام شد", "Transferred with exceptions");
    text = L(`${num(p.clean_files)} فایل سالم منتقل شد. ${num(p.infected_files)} فایل آلوده یا جعلی بود و به جای آرشیو در قرنطینه نگه داشته شد. حافظه را به واحد فناوری اطلاعات نشان دهید.`, `${p.clean_files} clean files were transferred. ${p.infected_files} infected or disguised files stayed in quarantine. Show the drive to IT.`);
  } else if (st === "aborted_malware" || st === "aborted_spoof") {
    kind = "err"; icon = st === "aborted_malware" ? "bug" : "octagon";
    title = st === "aborted_malware" ? L("بدافزار پیدا شد", "Malware found") : L("فایل جعلی پیدا شد", "A disguised file was found");
    text = L("برای امنیت، هیچ فایلی از این انتقال در آرشیو ذخیره نشد. حافظه را جدا کنید و به واحد فناوری اطلاعات تحویل دهید.", "For safety, no file from this transfer was kept in the archive. Remove the drive and hand it to IT.");
  } else if (st === "aborted_user") {
    kind = "warn"; icon = "x";
    title = L("انتقال لغو شد", "Transfer cancelled");
    text = L("فایل‌هایی که نیمه‌کاره منتقل شده بودند پاک شدند. هر وقت خواستید می‌توانید دوباره شروع کنید.", "Partly copied files were removed. You can start again any time.");
  } else if (st === "aborted_policy") {
    kind = "warn"; icon = "alert";
    title = L("انتقال طبق قوانین سازمان متوقف شد", "Stopped by policy");
    text = esc(p.message || L("بعضی فایل‌ها با قوانین امنیتی سازمان جور نبودند.", "Some files did not meet the security policy."));
  } else {
    kind = "err"; icon = "octagon";
    title = L("انتقال انجام نشد", "The transfer failed");
    text = esc(p.message || L("خطایی رخ داد. دوباره امتحان کنید یا به مدیر سیستم خبر دهید.", "Something went wrong. Try again or tell your administrator."));
  }
  const ok = st === "completed";
  const held = ok ? (f.swReqs || []) : [];
  if (held.length) {
    text += " " + L(`${num(held.length)} نرم‌افزار منتظر تأیید مدیر است (پایین را ببینید).`, `${held.length} software file(s) wait for an administrator (see below).`);
  }
  return {
    html: `<div class="result ${kind}">
        <div class="r-icon">${ic(icon)}</div>
        <div class="r-title">${title}</div>
        <div class="r-text">${text}</div>
        ${ok && p.destination_path ? `<div class="path-box">${esc(p.destination_path)}</div>` : ""}
        ${held.length ? heldSoftwareBlock(held) : ""}
        ${f.ejected ? `<div class="banner ok">${ic("check")}<div class="b-body"><div class="b-title">${L("حافظه را بردارید", "You can remove the drive")}</div></div></div>` : ""}
        <div class="r-actions">
          ${!f.ejected && f.deviceId ? `<button type="button" class="btn ${ok ? "btn-primary" : "btn-secondary"} btn-lg" id="res-eject">${ic("eject")}<span>${L("جدا کردن امن حافظه", "Eject the drive")}</span></button>` : ""}
          <button type="button" class="btn ${ok && !f.ejected && f.deviceId ? "btn-secondary" : "btn-primary"} btn-lg" id="res-new">${ic("plus")}<span>${L("انتقال جدید", "New transfer")}</span></button>
          <button type="button" class="btn btn-quiet btn-lg" id="res-out">${ic("logout")}<span>${L("خروج", "Sign out")}</span></button>
        </div>
      </div>
      ${transferFilesLink(f.txId)}`,
    bind() {
      const ej = $("#res-eject");
      if (ej) ej.addEventListener("click", () => ejectDevice(f.deviceId, ej).then(() => rerenderFlow()));
      $("#res-new").addEventListener("click", () => { S.flow = null; rerenderFlow(); });
      $("#res-out").addEventListener("click", signOut);
      const det = $("#res-details");
      if (det) det.addEventListener("click", () => showTransfer(f.txId));
      bindHeldSoftware(document);
    },
  };
}
/* 2.15: software files held for an administrator ("hold and release"). The user gets a tracking code and may say
   why the file is needed; after approval the kiosk writes it to the same destination, so nobody comes back. */
async function loadHeldSoftware(f) {
  try {
    const t = await api(`/api/transfers/${encodeURIComponent(f.txId)}`);
    f.swReqs = (t.software_requests || []).filter((r) => r.status === "waiting");
    if (f.swReqs.length && S.flow === f) rerenderFlow();
  } catch { /* the result screen works without it */ }
}
function heldSoftwareBlock(list) {
  return `<div class="banner warn sw-held" style="text-align:start;margin-top:14px">${ic("package")}<div class="b-body" style="width:100%">
    <div class="b-title">${L(`${num(list.length)} نرم‌افزار منتظر تأیید مدیر است`, `${list.length} software file(s) waiting for an administrator`)}</div>
    <div class="b-text">${L("آنتی‌ویروس‌ها این فایل‌ها را سالم دانستند و آن‌ها امن و رمزشده در کیوسک نگه داشته شدند. <b>لازم نیست دوباره بیایید:</b> بعد از تأیید مدیر، خودشان به همین مقصد می‌روند. نتیجه را در «انتقال‌های من» می‌بینید.", "Every antivirus called these files clean; they are kept on the kiosk, encrypted. <b>You do not need to come back:</b> once an administrator approves, they go to the same destination by themselves. See the result in “My transfers”.")}</div>
    ${list.map((r) => `<div class="sw-req" style="margin-top:10px">
      <div class="item" style="display:flex;align-items:center;gap:10px;padding:8px 10px;border-radius:12px;background:var(--fill-2)"><span class="item-icon neutral">${ic("package", "ic-sm")}</span>
        <span class="grow" style="min-width:0"><span class="item-title truncate" style="display:block">${esc(r.file_name)} · ${bytes(r.size_bytes)}</span>
        <span class="item-sub">${L("کد پیگیری", "Tracking code")}: <b class="ltr">${esc(r.code)}</b></span></span></div>
      <label class="small muted" style="display:block;margin-top:8px" for="sw-why-${esc(r.code)}">${L("برای چه لازم است؟ (مدیر این را می‌بیند و زودتر تصمیم می‌گیرد)", "Why is it needed? (the administrator sees this and can decide sooner)")}</label>
      <div style="display:flex;gap:8px;align-items:flex-start;margin-top:4px">
        <textarea class="input" id="sw-why-${esc(r.code)}" rows="2" maxlength="500" style="flex:1" placeholder="${L("مثلاً: نصب روی سیستم اتاق سرور، درخواست واحد پشتیبانی", "e.g. to install on the server-room PC, asked by IT support")}">${esc(r.reason || "")}</textarea>
        <button type="button" class="btn btn-secondary" data-sw-save="${esc(r.code)}">${L("ثبت دلیل", "Save reason")}</button></div></div>`).join("")}
  </div></div>`;
}
function bindHeldSoftware(root) {
  $$("[data-sw-save]", root).forEach((b) => b.addEventListener("click", (e) => {
    const code = b.dataset.swSave;
    const box = document.getElementById(`sw-why-${code}`);
    const reason = (box?.value || "").trim();
    if (!reason) { toast(L("دلیل را بنویسید.", "Write the reason."), "err"); return; }
    busy(e.currentTarget, L("در حال ثبت…", "Saving…"), async () => {
      try {
        await api(`/api/transfers/software-requests/${encodeURIComponent(code)}/reason`, { method: "POST", json: { reason } });
        const r = (S.flow?.swReqs || []).find((x) => x.code === code); if (r) r.reason = reason;
        toast(L("دلیل ثبت شد و مدیر آن را می‌بیند.", "Saved; the administrator sees it."), "ok");
      } catch (err) { toast(err.message, "err"); }
    });
  }));
}
function transferFilesLink(id) {
  return id ? `<div style="text-align:center;margin-top:12px"><button type="button" class="btn btn-plain" id="res-details">${ic("file-text", "ic-sm")}<span>${L("گزارش فایل به فایل", "File-by-file report")}</span></button></div>` : "";
}

/* ==================================================================================== transfers (history) */
function statusInfo(st, t = {}) {
  const map = {
    completed: t.kind === "check" ? (t.infected_files ? ["err", L("فایل خطرناک دارد", "Has threats"), "bug"] : ["ok", L("بررسی شد", "Checked"), "scan"])
      : t.infected_files ? ["warn", L("با استثنا", "With exceptions"), "alert"] : ["ok", L("کامل شد", "Complete"), "check"],
    running: ["tint", L("در حال انجام", "Running"), "activity"],
    queued: ["tint", L("در صف", "Queued"), "history"],
    pending: ["tint", L("در صف", "Queued"), "history"],
    aborted_malware: ["err", L("بدافزار", "Malware"), "bug"],
    aborted_spoof: ["err", L("فایل جعلی", "Disguised file"), "octagon"],
    aborted_policy: ["warn", L("توقف طبق قوانین سازمان", "Stopped by policy"), "alert"],
    aborted_user: ["", L("لغو شد", "Cancelled"), "x"],
    failed: ["err", L("ناموفق", "Failed"), "octagon"],
  };
  return map[st] || ["", st, "info"];
}
function fileStatus(st) {
  return ({
    clean: ["ok", L("سالم", "Clean")], skipped_junk: ["", L("سیستمی", "System file")], blocked_policy: ["warn", L("غیرمجاز", "Not allowed")],
    infected: ["err", L("آلوده", "Infected")], spoofed: ["err", L("جعلی", "Disguised")], error: ["err", L("خطا", "Error")], scan_error: ["warn", L("بررسی نشد", "Not checked")],
    held_approval: ["warn", L("منتظر تأیید مدیر", "Waiting for approval")],
  })[st] || ["", st];
}

/* 2.15: where a held software file of this transfer stands, in words for the person who brought it */
function swRequestState(r) {
  return ({
    waiting: ["warn", L("منتظر تأیید مدیر", "Waiting for approval")],
    approved: ["tint", L("تأیید شد، در حال ارسال به مقصد", "Approved, being sent")],
    delivered: ["ok", L("تأیید شد و به مقصد رسید", "Approved and delivered")],
    rejected: ["err", L("رد شد", "Turned down")],
    expired: ["", L("کسی تأیید نکرد و پاک شد", "Nobody approved it; deleted")],
  })[r.status] || ["", r.status];
}
function swRequestRow(r) {
  const [k, label] = swRequestState(r);
  const extra = r.status === "delivered" ? `<div class="path-box" style="margin-top:6px">${esc(r.delivered_path || "")}</div>`
    : r.status === "rejected" && r.note ? `<div class="small muted">${L("توضیح مدیر", "Administrator's note")}: ${esc(r.note)}</div>`
    : r.status === "waiting" ? `<div class="small muted">${L(`اگر تا ${when(r.expires_at)} کسی تأیید نکند، فایل پاک می‌شود.`, `If nobody approves it by ${when(r.expires_at)}, it is deleted.`)}</div>` : "";
  return `<div class="item" style="align-items:flex-start"><span class="item-icon ${k === "tint" ? "" : k || "neutral"}">${ic("package", "ic-sm")}</span>
    <span class="grow" style="min-width:0"><span class="item-title" style="display:block;overflow-wrap:anywhere">${esc(r.file_name)}</span>
      <span class="item-sub">${L("کد پیگیری", "Tracking code")}: <span class="ltr">${esc(r.code)}</span>${r.reason ? ` · ${esc(r.reason)}` : ""}</span>${extra}</span>
    <span class="item-end">${stateChip(k, label)}</span></div>`;
}

function renderHistory(main) {
  const list = listBlock(transferList(true));
  main.innerHTML = `<div class="page">${pageHead(L("انتقال‌های من", "My transfers"), L("رسید هر انتقال و نتیجه بررسی تک‌تک فایل‌ها", "A receipt for every transfer with the result for each file"))}${list.html}</div>`;
  list.bind(main);
}
function transferRows(list, mine) {
  return `<div class="group">${list.map((t) => {
    const check = t.kind === "check";
    const [k, label, icon] = statusInfo(t.status, t);
    return `<button type="button" class="item" data-tx="${esc(t.id)}">
      <span class="item-icon ${k === "tint" ? "" : k || "neutral"}">${ic(check && k === "ok" ? "scan" : icon, "ic-sm")}</span>
      <span class="grow" style="min-width:0"><span class="item-title truncate" style="display:block">${check ? L("فقط بررسی، بدون انتقال", "Check only, no transfer") : esc(t.project_name)}</span>
        <span class="item-sub">${[when(t.started_at), mine ? "" : esc(t.username), esc(t.destination_name), check ? L(`${num(t.total_files)} فایل`, `${t.total_files} files`) : L(`${num(t.clean_files)} فایل · ${bytes(t.transferred_bytes)}`, `${t.clean_files} files · ${bytes(t.transferred_bytes)}`)].filter(Boolean).join(" · ")}</span></span>
      <span class="item-end">${stateChip(k, label)}${ic("chev-left", "flip faint")}</span></button>`;
  }).join("")}</div>`;
}
function bindTransferRows(box) { $$("[data-tx]", box).forEach((b) => b.addEventListener("click", () => showTransfer(b.dataset.tx))); }
async function showTransfer(id) {
  try {
    const t = await withPending(L("در حال بارگذاری…", "Loading…"), () => api(`/api/transfers/${encodeURIComponent(id)}`));
    const [k, label] = statusInfo(t.status, t);
    const files = t.files || [];
    sheet({
      title: t.kind === "check" ? L("فقط بررسی، بدون انتقال", "Check only, no transfer") : t.project_name || L("انتقال", "Transfer"),
      sub: `${stateChip(k, label)} <span class="muted">${esc(when(t.started_at))}</span>`,
      wide: true,
      body: `
        <dl class="kv">
          <dt>${L("کاربر", "User")}</dt><dd>${esc(t.username)}</dd>
          ${t.kind === "check" ? "" : `<dt>${L("مقصد", "Destination")}</dt><dd>${esc(t.destination_name)}${t.destination_path ? `<div class="path-box" style="margin-top:6px">${esc(t.destination_path)}</div>` : ""}</dd>`}
          <dt>${L("حافظه", "Drive")}</dt><dd>${esc([t.usb_vendor, t.usb_model].filter(Boolean).join(" "))} <span class="mono faint">${esc(t.usb_serial || "")}</span></dd>
          <dt>${L("نتیجه", "Result")}</dt><dd>${esc(said(t.status_message))}</dd>
          ${t.has_receipt && isAdmin() ? `<dt>${L("رسید امضاشده", "Signed receipt")}</dt><dd>${t.receipt_in_folder ? L("در پوشه مقصد هم ذخیره شده است.", "Also saved in the destination folder.") : L("فقط در کیوسک نگه داشته شده است (کنار فایل‌ها نیست).", "Kept on the kiosk only (not next to the files).")}
            <div style="margin-top:6px"><button type="button" class="btn btn-secondary btn-sm" id="tx-receipt">${ic("download", "ic-sm")}<span>${L("دریافت رسید امضاشده", "Download signed receipt")}</span></button></div></dd>` : ""}
          <dt>${L("شناسه", "ID")}</dt><dd class="mono">${esc(t.id)}</dd>
        </dl>
        ${(t.released_files || []).length ? `<div class="group" style="margin-bottom:12px">${t.released_files.map((r) => `<div class="item"><span class="item-icon ok">${ic("check", "ic-sm")}</span><div class="grow" style="min-width:0"><div class="item-title">${L("بعداً از قرنطینه آزاد شد و به مقصد رسید", "Released from quarantine later and delivered")}</div><div class="item-sub mono ltr" style="overflow-wrap:anywhere">${esc(r.path)}</div>${r.destination_path ? `<div class="path-box" style="margin-top:6px">${esc(r.destination_path)}</div>` : ""}</div></div>`).join("")}</div>` : ""}
        ${(t.software_requests || []).length ? `<div class="group" style="margin-bottom:12px">${t.software_requests.map(swRequestRow).join("")}</div>` : ""}
        <div class="table-card" style="box-shadow:none;border:0.5px solid var(--line)"><div class="table-scroll"><table class="table">
          <thead><tr><th>${L("فایل", "File")}</th><th>${L("وضعیت", "Status")}</th><th>${L("نتیجه بررسی", "Check result")}</th></tr></thead>
          <tbody>${files.map((x) => {
            const [fk, fl] = fileStatus(x.status);
            const eng = (x.scan_results || []).map((r) => `${r.engine_name}: ${ftEngLabel(r.verdict)}${r.threat_name ? ` (${r.threat_name})` : ""}`).join(" · ");
            const cnote = x.status === "clean" && (x.reason || "").includes(" | ") ? x.reason.split(" | ").slice(1).map(said).join(" | ") : "";  // 2.12: content note
            return `<tr><td class="mono small" style="max-width:320px;overflow-wrap:anywhere">${esc(x.relative_path)}</td><td>${stateChip(fk, fl)}</td><td class="small muted">${esc(x.status === "clean" ? eng || said(x.reason) : [said(x.reason), eng].filter(Boolean).join(" · "))}${cnote ? `<div>${ic("info", "ic-sm")} ${esc(cnote)}</div>` : ""}</td></tr>`;
          }).join("") || `<tr><td colspan="3" class="muted">${L("فایلی ثبت نشده", "No files recorded")}</td></tr>`}</tbody></table></div></div>
        ${t.files_total > files.length ? `<p class="small muted">${L(`${num(files.length)} فایل اول از ${num(t.files_total)} فایل.`, `The first ${files.length} of ${t.files_total} files.`)}</p>` : ""}`,
      foot: OWN_SCREEN || !TERMINAL.includes(t.status) ? "" : `<button type="button" class="btn btn-secondary" id="tx-print">${ic("file-text", "ic-sm")}<span>${L("چاپ یا ذخیره PDF", "Print or save as PDF")}</span></button>`,
    });
    $("#tx-print")?.addEventListener("click", () => printReceipt(t));
    const rb = $("#tx-receipt");
    if (rb) rb.addEventListener("click", (e) => busy(e.currentTarget, L("در حال دریافت…", "Downloading…"), async () => {
      try { await downloadCsv(`/api/transfers/${encodeURIComponent(t.id)}/receipt.zip`, `receipt-${t.id}.zip`); } catch (err) { toast(err.message, "err"); }
    }));
  } catch (err) { toast(err.message, "err"); }
}

/* ==================================================================================== first-run setup (2.4)
 * The installer asks only the role question (2.5); this "setup console" walks the administrator through everything the kiosk
 * needs. Public part: welcome + one-time setup code + first administrator (one claim, then it closes). The rest
 * runs with the new administrator's session and embeds the normal admin pages, so every setting made here is the
 * same one the admin panel shows later. Finish closes setup for good (server side). */
/* 2.5: the steps depend on the installation's role (a central console scans and delivers nothing; a web MAV server
 * scans but has no destinations or per-role formats); the server's /api/setup/progress drops the same steps. */
function setupRole() { return S.setup?.role || appRole(); }
const SETUP_SKIP = { central: ["engines", "policy", "roles", "destinations"], mav: ["roles", "destinations"], kiosk: ["console"] };
const SETUP_STEPS = () => SETUP_ALL().filter((x) => !(SETUP_SKIP[setupRole()] || SETUP_SKIP.kiosk).includes(x.id));
const SETUP_ALL = () => [
  { id: "welcome", icon: "shield", color: "#1d5bd6", title: L("خوش آمدید", "Welcome"), pub: true,
    sub: L("زبان را انتخاب و کد راه‌اندازی را وارد کنید.", "Choose the language and type the setup code.") },
  { id: "admin", icon: "user", color: "#1d5bd6", title: L("مدیر اصلی", "First administrator"), pub: true, req: true,
    sub: L("یک حساب مدیر روی خود دستگاه، با رمز قوی؛ حتی وقتی شبکه یا سرورهای سازمان در دسترس نیستند هم کار می‌کند.", "A local administrator with a strong password; it always works, even without the network or the directory server.") },
  { id: "totp", icon: "fingerprint", color: "#1d5bd6", title: L("ورود دومرحله‌ای", "Two-step sign-in"), req: true,
    sub: L("کد QR را با برنامه تأیید هویت روی گوشی اسکن کنید. برای مدیر اصلی این کار اجباری است.", "Scan the QR code with an authenticator app on your phone. Required for the first administrator.") },
  { id: "access", icon: "globe", color: "#059669", title: L("شبکه مدیریت", "Management network"),
    sub: L("تعیین کنید از کدام رایانه‌ها می‌شود وارد پنل مدیریت شد. از روی صفحه خود کیوسک همیشه می‌شود.", "Which computers may open the admin panel. The kiosk's own screen is always allowed.") },
  { id: "organization", icon: "sliders", color: "#059669", title: L("نام و ظاهر", "Name and look"), page: "settings",
    sub: L("نام کیوسک، زبان پیش‌فرض، حالت لمسی و در صورت تمایل لوگو و رنگ سازمان.", "Kiosk name, default language, touch mode and, if you like, your organisation's logo and colour.") },
  { id: "console", icon: "server", color: "#1d5bd6", title: L("نشانی کنسول", "Console address"), req: true,
    sub: L("نشانی‌ای که کیوسک‌ها و سرورها با آن به این کنسول وصل می‌شوند. گواهی‌های امنیتی لازم را نصب‌کننده از قبل ساخته است.", "The address kiosks and servers use to reach this console. The installer already made the security certificates.") },
  { id: "engines", icon: "bug", color: "#e11d48", title: L("آنتی‌ویروس‌ها", "Antivirus engines"), page: "engines", req: true,
    sub: L("آنتی‌ویروس‌های نصب‌شده را اضافه و آزمایش کنید. تعداد آنتی‌ویروس‌های آماده باید دست‌کم به اندازه عددی باشد که در «تنظیمات بررسی» تعیین شده است.", "Add and test the installed engines. You need at least as many healthy engines as the policy's minimum.") },
  { id: "policy", icon: "shield-alert", color: "#e11d48", title: L("تنظیمات بررسی", "Scan policy"), page: "policy",
    sub: L("با فایل آلوده یا جعلی چه شود و چند آنتی‌ویروس باید فایل را پاک بدانند. مقدارهای پیش‌فرض امن‌اند.", "What happens to an infected or disguised file and how many engines must call a file clean. The defaults are safe.") },
  { id: "roles", icon: "key", color: "#059669", title: L("نقش‌ها و فرمت‌ها", "Roles and formats"), page: "roles",
    sub: L("کاربران هر نقش چه نوع فایل‌هایی را، تا چه حجمی و به کدام مقصدها می‌توانند منتقل کنند.", "Which formats each role may transfer, how much, and to which destinations.") },
  { id: "destinations", icon: "server", color: "#b45309", title: L("مقصدها", "Destinations"), page: "destinations", req: true,
    sub: L("فایل‌های سالم کجا ذخیره شوند (پوشه اشتراکی ویندوز، SFTP، NFS یا پوشه‌ای روی همین دستگاه). دست‌کم یک مقصد لازم است.", "Where clean files go (Windows share, SFTP, NFS or a local folder). At least one destination is needed.") },
  { id: "signin", icon: "users", color: "#059669", title: L("کاربران و ورود سازمانی", "Users and company sign-in"), page: "auth",
    sub: L("اختیاری: وصل کردن به حساب‌های شبکه سازمان (Active Directory/LDAP) یا ورود یکپارچه (SSO)، یا ساختن حساب برای کاربران روی همین دستگاه.", "Optional: Active Directory/LDAP or company SSO, or local accounts for the users.") },
  { id: "review", icon: "check-circle", color: "#6b7280", title: L("بررسی نهایی", "Final check"),
    sub: L("همه‌چیز یک‌جا بررسی می‌شود؛ با زدن «پایان»، راه‌اندازی تمام و این صفحه برای همیشه بسته می‌شود.", "Everything is checked in one place; Finish closes setup for good.") },
];
function setupStepIndex(id) { return Math.max(0, SETUP_STEPS().findIndex((x) => x.id === id)); }
function setupStepOk(id) {
  const st = S.setupProgress?.steps || {};
  if (id === "welcome") return Boolean(S.user || S.setupCode);
  if (id === "admin") return Boolean(S.user);
  if (id === "review") return false;
  return Boolean(st[id]?.ok);
}
async function loadSetupStatus() {
  try { S.setup = await api("/api/setup/status", { allow401: true }); } catch { S.setup = { open: false }; }
  return S.setup;
}
function setupNeedsTotp() { return Boolean(S.user && S.user.provider === "local" && !S.user.totp_enabled); }
function setupGo(id) {
  const st = SETUP_STEPS().find((x) => x.id === id);
  if (!st) return;
  if (setupNeedsTotp() && id !== "totp") id = "totp";
  if (!S.user && !st.pub) return;
  if (st.id === "admin" && !S.user && !S.setupCode) return;
  S.setupStep = id;
  if (id === "totp" && st.id !== "totp") { render(); return; }
  if (st.page) { S.admin = st.page; if (st.page === "settings") S.adminTab.settings = S.adminTab.settings || "general"; }
  render();
  window.scrollTo(0, 0);
}
function renderSetup(main) {
  const steps = SETUP_STEPS();
  if (!S.setupStep) S.setupStep = S.user ? "totp" : "welcome";
  if (S.user && (S.setupStep === "welcome" || S.setupStep === "admin" || setupNeedsTotp())) S.setupStep = "totp";
  if (S.setupStep === "done") { renderSetupDone(main); return; }
  const cur = steps[setupStepIndex(S.setupStep)];
  const idx = setupStepIndex(cur.id);
  const doneCount = steps.filter((x) => setupStepOk(x.id)).length;
  const nav = steps.map((x, i) => {
    const locked = !S.user && !x.pub || (x.id === "admin" && !S.user && !S.setupCode) || (S.user && x.pub) || (setupNeedsTotp() && x.id !== "totp");
    const ok = setupStepOk(x.id);
    return `<button type="button" class="nav-item" data-setup="${x.id}" ${x.id === cur.id ? 'aria-current="step"' : ""} ${locked ? "disabled" : ""}>
      <span class="n-icon" style="background:${x.color}">${ic(x.icon)}</span><span class="truncate">${num(i + 1)}. ${esc(x.title)}</span>
      <span class="item-end">${ok ? `<span class="chip ok" title="${L("انجام شد", "Done")}">${ic("check")}</span>` : x.req ? `<span class="chip warn" title="${L("لازم", "Required")}">${L("لازم", "Required")}</span>` : ""}</span></button>`;
  }).join("");
  const next = steps[idx + 1];
  const prev = steps[idx - 1];
  const canPrev = prev && (S.user ? !prev.pub : true);
  const navBtns = `<div class="actions">
      ${canPrev ? `<button type="button" class="btn btn-quiet" id="su-prev">${ic("chev-right", "flip")}<span>${L("قبلی", "Back")}</span></button>` : ""}
      ${S.user && next && !(cur.id === "totp" && S.user.provider === "local" && !S.user.totp_enabled) ? `<button type="button" class="btn btn-primary" id="su-next"><span>${L("بعدی", "Next")}: ${esc(next.title)}</span>${ic("chev-left", "flip")}</button>` : ""}</div>`;
  main.innerHTML = `<div class="admin setup">
    <nav class="sidebar" aria-label="${L("گام‌های راه‌اندازی", "Setup steps")}">
      <div class="setup-intro"><div class="ng-title">${setupRole() === "central" ? L("راه‌اندازی کنسول مرکزی", "Central console setup") : setupRole() === "mav" ? L("راه‌اندازی سرور بررسی فایل", "File check server setup") : L("راه‌اندازی اولیه کیوسک", "Kiosk first-run setup")}</div>
        <div class="setup-meter" role="progressbar" aria-valuemin="0" aria-valuemax="${steps.length}" aria-valuenow="${doneCount}"><i style="width:${Math.round((doneCount / steps.length) * 100)}%"></i></div>
        <div class="small muted">${L(`گام ${num(idx + 1)} از ${num(steps.length)}`, `Step ${idx + 1} of ${steps.length}`)}</div></div>
      <div class="nav-group">${nav}</div>
    </nav>
    <main class="admin-main" id="admin-main">
      <div class="page-head setup-head"><div><div class="small muted">${L(`گام ${num(idx + 1)} از ${num(steps.length)}`, `Step ${idx + 1} of ${steps.length}`)}${cur.req ? ` · <span class="chip warn">${L("لازم", "Required")}</span>` : ["welcome", "review"].includes(cur.id) ? "" : ` · <span class="chip off">${L("اختیاری؛ بعداً هم می‌شود", "Optional; can be done later")}</span>`}</div>
        <h1>${esc(cur.title)}</h1><p>${esc(cur.sub)}</p></div>${navBtns}</div>
      <div id="setup-status-line"></div>
      <div id="setup-body"></div>
    </main></div>`;
  $$("[data-setup]", main).forEach((b) => b.addEventListener("click", () => setupGo(b.dataset.setup)));
  if ($("#su-prev", main)) $("#su-prev", main).addEventListener("click", () => setupGo(prev.id));
  if ($("#su-next", main)) $("#su-next", main).addEventListener("click", () => setupGo(next.id));
  const body = $("#setup-body", main);
  const fn = { welcome: setupWelcome, admin: setupAdmin, totp: setupTotp, access: setupAccess, console: setupConsole, review: setupReview }[cur.id];
  if (fn) { Promise.resolve(fn(body)).catch((err) => { body.innerHTML = errorBlock(err, "su-retry"); const r = $("#su-retry"); if (r) r.addEventListener("click", render); }); }
  else { S.admin = cur.page; body.innerHTML = `<div class="setup-embed"><div id="page"></div></div>`; drawPage(); }
  if (S.user && !setupNeedsTotp()) refreshSetupProgress(cur.id);
}
async function refreshSetupProgress(stepId) {
  try {
    S.setupProgress = await api("/api/setup/progress");
  } catch (err) {
    if (err.status === 404) { await loadSetupStatus(); if (!S.setup.open) { S.view = "admin"; render(); } }
    return;
  }
  const line = $("#setup-status-line");
  const st = S.setupProgress.steps[stepId];
  if (!line || !st) return;
  let msg = "";
  if (stepId === "engines") msg = st.ok ? L(`${num(st.healthy.length)} آنتی‌ویروس آماده؛ حداقل لازم ${num(st.need)}.`, `${st.healthy.length} healthy engine(s); minimum ${st.need}.`) : L(`آنتی‌ویروس آماده: ${num(st.healthy.length)} از ${num(st.need)} تای لازم. آنتی‌ویروس اضافه کنید و «آزمایش سلامت» را بزنید.`, `Healthy engines: ${st.healthy.length} of ${st.need} needed. Add an engine and run its health test.`);
  if (stepId === "destinations") msg = st.ok ? (st.tested_ok.length ? L(`${num(st.enabled)} مقصد فعال؛ ${num(st.tested_ok.length)} مقصد آزمایش را با موفقیت گذرانده است.`, `${st.enabled} enabled destination(s); ${st.tested_ok.length} passed the test.`) : L("مقصد فعال هست ولی هنوز آزمایشش موفق نبوده؛ «آزمایش» را بزنید.", "A destination is enabled but has not passed a test yet; press Test.")) : L("هنوز هیچ مقصد فعالی نیست. «افزودن مقصد» را بزنید.", "No destination is enabled yet. Press “Add destination”.");
  if (stepId === "roles") msg = st.ok ? L(`نقش‌های دارای فرمت: ${st.with_formats.join("، ")}`, `Roles with formats: ${st.with_formats.join(", ")}`) : L("هنوز برای هیچ نقشی نوع فایل مجاز تعیین نشده؛ تا وقتی این کار را نکنید، کاربران هیچ فایلی نمی‌توانند منتقل کنند.", "No user role has any format yet; users of those roles cannot transfer any file.");
  if (!msg) return;
  const kind = st.ok ? (stepId === "destinations" && !st.tested_ok.length ? "warn" : "ok") : st.required ? "warn" : "info";
  line.innerHTML = `<div class="banner ${kind}" style="margin-bottom:16px">${ic(st.ok ? "check-circle" : "info")}<div class="b-body"><div class="b-text">${esc(msg)}</div></div></div>`;
}

/* ---- public: welcome + setup code ---- */
function setupWelcome(box) {
  const valid = S.setup?.code_valid !== false;
  box.innerHTML = `<div class="stack" style="max-width:720px">
    <div class="card stack-sm">
      ${field(L("زبان", "Language"), `<div class="seg" role="group"><button type="button" data-sl="fa" aria-pressed="${S.lang === "fa"}">فارسی</button><button type="button" data-sl="en" aria-pressed="${S.lang === "en"}">English</button></div>`)}
      <div><strong>${L("در این راه‌اندازی چه لازم است:", "What you need for this setup:")}</strong>
        <ul class="setup-need">
          <li>${L("یک گوشی با برنامه تأیید هویت (Google یا Microsoft Authenticator) برای ورود دومرحله‌ای مدیر.", "A phone with an authenticator app (Google or Microsoft Authenticator) for the administrator's two-step sign-in.")}</li>
          <li>${L("نشانی شبکه‌ای که مدیران از آن کار می‌کنند (مثلاً 192.168.10.0/24).", "The network administrators work from (for example 192.168.10.0/24).")}</li>
          ${setupRole() === "central" ? `<li>${L("نام یا نشانی IP ثابتی که کیوسک‌ها این کنسول را با آن می‌بینند، و باز بودن درگاه دستگاه‌ها (پیش‌فرض 8443؛ با sudo kiosk-mav-ctl central-port قابل تغییر است) از شبکه کیوسک‌ها به این سرور.", "A fixed name or IP address the kiosks reach this console at, and the device port (8443 by default; change it with sudo kiosk-mav-ctl central-port) open from the kiosks' network to this server.")}</li>`
            : `<li>${L("اگر شبکه به اینترنت وصل نیست: بسته به‌روزرسانی امضاشده آنتی‌ویروس‌ها، و برای کسپرسکی، فایل مجوز (لایسنس) آن.", "Without internet: the signed antivirus update packages; for Kaspersky, its licence.")}</li>`}
          ${setupRole() === "kiosk" ? `<li>${L("مشخصات مقصد (پوشه اشتراکی و حسابی که فقط اجازه نوشتن در آن را دارد) و در صورت نیاز مشخصات Active Directory یا SSO.", "The destination details (share and its write-only service account) and, if used, your Active Directory or SSO details.")}</li>`
            : `<li>${L("در صورت نیاز مشخصات Active Directory یا SSO سازمان.", "If used, your Active Directory or SSO details.")}</li>`}
        </ul></div>
      <div class="muted small">${L("هر گام را می‌شود نیمه‌کاره گذاشت و بعداً برگشت؛ تا «پایان» را نزنید، کاربران نمی‌توانند از دستگاه استفاده کنند.", "You can leave any step and come back; users cannot use the device until you press Finish.")}</div>
    </div>
    ${valid ? "" : `<div class="banner warn">${ic("alert")}<div class="b-body"><div class="b-title">${L("کد راه‌اندازی معتبری وجود ندارد", "There is no valid setup code")}</div>
      <div class="b-text">${L("کد قبلاً استفاده شده، وقتش تمام شده، یا چون چند بار اشتباه وارد شده باطل شده است. روی خود کیوسک (یا با SSH) این دستور را اجرا کنید تا کد تازه‌ای نشان داده شود:", "It was used, expired, or was cancelled after too many wrong tries. On the kiosk (or over SSH) run this to print a new code:")}</div>
      <div class="path-box" style="margin-top:8px">sudo kiosk-mav-ctl setup-code</div></div></div>`}
    <div class="card stack-sm">
      ${field(L("کد راه‌اندازی", "Setup code"), `<input class="input input-lg ltr mono" id="su-code" autocomplete="off" autocapitalize="characters" spellcheck="false" placeholder="XXXX-XXXX-XXXX-XXXX" value="${esc(S.setupCode || "")}" />`,
        L("این کد ۱۶ حرفی در پایان نصب نشان داده شده است. فقط یک بار و تا ۷۲ ساعت بعد از نصب کار می‌کند. اگر گمش کرده‌اید، روی کیوسک این دستور را اجرا کنید: sudo kiosk-mav-ctl setup-code", "The installer printed this 16-character code at the end. It works once and for 72 hours. Lost it? On the kiosk run: sudo kiosk-mav-ctl setup-code"))}
      <div class="missing-line hidden" id="su-code-err" role="alert"></div>
      <div><button type="button" class="btn btn-primary btn-lg" id="su-code-go">${L("ادامه", "Continue")}${ic("chev-left", "flip")}</button></div>
    </div></div>`;
  $$("[data-sl]", box).forEach((b) => b.addEventListener("click", () => setLang(b.dataset.sl)));
  const go = (e) => busy($("#su-code-go"), L("در حال بررسی…", "Checking…"), async () => {
    const code = val("su-code").trim();
    const err = $("#su-code-err");
    if (!code) { err.textContent = L("کد راه‌اندازی را بنویسید.", "Type the setup code."); err.classList.remove("hidden"); return; }
    try {
      await api("/api/setup/verify-code", { method: "POST", json: { code }, allow401: true });
      S.setupCode = code;
      setupGo("admin");
    } catch (ex) {
      const left = ex.payload?.tries_left;
      err.textContent = ex.payload?.code === "SETUP_CODE_INVALID" ? L(`کد درست نیست. ${num(left)} تلاش دیگر باقی است.`, `Wrong code. ${left} tries left.`) : ex.message;
      err.classList.remove("hidden");
      if (ex.status === 410 || ex.payload?.code === "SETUP_CLAIMED") { await loadSetupStatus(); if (ex.payload?.code === "SETUP_CLAIMED") { S.view = "login"; render(); } }
    }
  });
  $("#su-code-go", box).addEventListener("click", go);
  $("#su-code", box).addEventListener("keydown", (e) => { if (e.key === "Enter") go(e); });
}

/* ---- public: first administrator (the one-time claim) ---- */
function pwChecks(pw, user, min) {
  const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((r) => r.test(pw)).length;
  return [
    [pw.length >= min, L(`دست‌کم ${num(min)} حرف`, `At least ${min} characters`)],
    [classes >= 3, L("سه نوع از: حرف کوچک، حرف بزرگ، عدد، نماد", "Three of: lower case, upper case, digit, symbol")],
    [Boolean(pw) && !(user && pw.toLowerCase().includes(user.toLowerCase())), L("نام کاربری داخل رمز نباشد", "Does not contain the user name")],
  ];
}
function setupAdmin(box) {
  const min = S.setup?.password_min_length || 12;
  const local = S.setup?.local;
  const sugg = S.setup?.suggested_network || "";
  box.innerHTML = `<div class="stack" style="max-width:720px">
    <div class="card"><div class="form-grid">
      ${field(L("نام کاربری مدیر", "Administrator user name"), `<input class="input ltr" id="su-user" value="admin" autocomplete="username" autocapitalize="none" spellcheck="false" />`, L("فقط حروف انگلیسی، عدد و . _ @ -", "Latin letters, digits and . _ @ - only"))}
      ${field(L("نام نمایشی", "Display name"), `<input class="input" id="su-name" value="${esc(L("مدیر سیستم", "System administrator"))}" />`)}
      ${field(L("رمز عبور", "Password"), `<input class="input ltr" type="password" id="su-pw" autocomplete="new-password" />`)}
      ${field(L("تکرار رمز عبور", "Repeat password"), `<input class="input ltr" type="password" id="su-pw2" autocomplete="new-password" />`)}
      <div class="span-2"><ul class="pw-checks" id="su-pw-checks"></ul></div>
    </div></div>
    <div class="card stack-sm">
      ${field(L("شبکه مدیریت", "Management network"), `<input class="input ltr" id="su-nets" value="${esc(sugg)}" placeholder="192.168.10.0/24, 10.0.0.5" />`,
        local ? L("شما روی صفحه خود کیوسک کار می‌کنید و از اینجا همیشه می‌شود وارد پنل مدیریت شد. اگر می‌خواهید از رایانه دیگری هم کیوسک را مدیریت کنید، نشانی شبکه آن را بنویسید؛ اگر خالی بماند، فقط از روی صفحه کیوسک می‌شود مدیریت کرد.", "You are on the kiosk's own screen, which is always allowed. To manage from another computer too, enter its network; empty means the kiosk screen only.")
          : L("نشانی شبکه رایانه‌ای که الان با آن کار می‌کنید از قبل نوشته شده است؛ آن را پاک نکنید، وگرنه در گام بعد دیگر نمی‌توانید وارد شوید. چند شبکه را با ویرگول از هم جدا کنید.", "The network of the computer you are using now is filled in and must stay, or you are locked out of the next step. Separate several with commas."))}
    </div>
    <div class="missing-line hidden" id="su-admin-err" role="alert"></div>
    <div><button type="button" class="btn btn-primary btn-lg" id="su-claim">${ic("user")}<span>${L("ساختن مدیر و ادامه", "Create administrator and continue")}</span></button></div>
  </div>`;
  const draw = () => {
    const checks = pwChecks(val("su-pw"), val("su-user").trim(), min);
    const same = val("su-pw") && val("su-pw") === val("su-pw2");
    $("#su-pw-checks").innerHTML = [...checks, [same, L("تکرار رمز یکی است", "Both passwords match")]].map(([ok, t]) => `<li class="${ok ? "ok" : ""}">${ic(ok ? "check" : "x", "ic-sm")}<span>${esc(t)}</span></li>`).join("");
  };
  ["su-pw", "su-pw2", "su-user"].forEach((id) => $("#" + id, box).addEventListener("input", draw));
  draw();
  $("#su-claim", box).addEventListener("click", (e) => busy(e.currentTarget, L("در حال ساختن…", "Creating…"), async () => {
    const err = $("#su-admin-err");
    const username = val("su-user").trim();
    const pw = val("su-pw");
    const checks = pwChecks(pw, username, min);
    if (!username || checks.some(([ok]) => !ok)) { err.textContent = L("رمز هنوز همه شرط‌های بالا را ندارد.", "The password does not meet all the rules above."); err.classList.remove("hidden"); return; }
    if (pw !== val("su-pw2")) { err.textContent = L("تکرار رمز با رمز یکی نیست.", "The two passwords are different."); err.classList.remove("hidden"); return; }
    try {
      await api("/api/setup/claim", { method: "POST", allow401: true, json: { code: S.setupCode, username, password: pw, display_name: val("su-name").trim(), management_networks: val("su-nets").trim() } });
      S.setupCode = null;
      const me = await api("/api/auth/me");
      S.user = me;
      S.idleMin = Number(me.idle_timeout_minutes) || 10;
      startIdleWatch();
      loadAdminGuide();
      S.setup.stage = "signin";
      toast(L("مدیر ساخته شد. حالا ورود دومرحله‌ای را فعال کنید.", "Administrator created. Now turn on two-step sign-in."), "ok");
      setupGo("totp");
    } catch (ex) {
      err.textContent = ex.message; err.classList.remove("hidden");
      if (ex.status === 410 || ex.payload?.code === "SETUP_CODE_INVALID") { S.setupCode = null; }
    }
  }));
}

/* ---- two-step sign-in with a QR code (required for the local administrator) ---- */
async function setupTotp(box) {
  if (S.user.provider !== "local") { box.innerHTML = `<div class="banner info">${ic("info")}<div class="b-body"><div class="b-text">${L("ورود دومرحله‌ای شما را سیستم ورود سازمان کنترل می‌کند، نه این دستگاه.", "Your company sign-in server handles your two-step sign-in.")}</div></div></div>`; return; }
  if (S.user.totp_enabled) {
    box.innerHTML = `<div class="banner ok" style="max-width:720px">${ic("check-circle")}<div class="b-body"><div class="b-title">${L("ورود دومرحله‌ای فعال است", "Two-step sign-in is on")}</div>
      <div class="b-text">${L("از این به بعد هنگام ورود، کد ۶ رقمی گوشی هم پرسیده می‌شود. اگر گوشی را گم کردید، با یکی از کدهای بازیابی وارد شوید؛ اگر آن را هم ندارید، مدیر دیگری از «کاربران» ورود دومرحله‌ای شما را برمی‌دارد.", "From now on, signing in also asks for the 6-digit code from the phone. Lost the phone? Sign in with a recovery code; without one, another administrator resets it under “Users”.")}</div></div></div>`;
    return;
  }
  const r = await api("/api/auth/totp/setup", { method: "POST" });
  box.innerHTML = `<div class="card stack-sm" style="max-width:560px">${totpEnrollHtml(r, "stp")}
    <div><button type="button" class="btn btn-primary btn-lg" id="stp-ok">${ic("fingerprint")}<span>${L("فعال کن و ادامه", "Turn on and continue")}</span></button></div></div>`;
  const ok = (e) => busy($("#stp-ok"), L("در حال بررسی…", "Checking…"), async () => {
    try {
      const r2 = await api("/api/auth/totp/enable", { method: "POST", json: { code: val("stp-code").trim() } });
      S.user.totp_enabled = true; S.user.recovery_codes_left = r2.recovery_codes.length;
      loadAdminGuide(); // refused until now: during setup the admin API needs the second factor first
      toast(L("ورود دومرحله‌ای فعال شد.", "Two-step sign-in is on."), "ok");
      showRecoveryCodes(r2.recovery_codes, () => setupGo("access"));
    } catch (ex) { const el = $("#stp-err"); el.textContent = ex.message; el.classList.remove("hidden"); }
  });
  $("#stp-ok", box).addEventListener("click", ok);
  $("#stp-code", box).addEventListener("keydown", (e) => { if (e.key === "Enter") ok(e); });
}

/* ---- management network ---- */
async function setupAccess(box) {
  const p = S.setupProgress || await api("/api/setup/progress");
  S.setupProgress = p;
  const nets = p.steps.access.networks || [];
  const you = p.you || {};
  box.innerHTML = `<div class="stack" style="max-width:720px">
    <div class="card"><dl class="kv">
      <dt>${L("نشانی این کیوسک", "This kiosk's address")}</dt><dd class="mono ltr">${esc(you.kiosk_address ? `https://${you.kiosk_address}/` : "—")}</dd>
      <dt>${L("رایانه شما", "Your computer")}</dt><dd class="mono ltr">${you.local ? L("صفحه خود کیوسک", "the kiosk's own screen") : esc(you.ip || "—")}</dd></dl></div>
    <div class="card stack-sm">
      ${field(L("شبکه‌های مدیریت", "Management networks"), `<input class="input ltr" id="su-nets2" value="${esc(nets.join(", "))}" placeholder="192.168.10.0/24, 10.0.0.5" />`,
        L("یک محدوده نشانی (مثل 192.168.10.0/24)، یک نشانی تکی (مثل 10.0.0.5) یا چند مورد که با ویرگول جدا شده‌اند. اگر خالی بماند، فقط از روی صفحه کیوسک می‌شود مدیریت کرد. کاربران عادی همیشه فقط از روی صفحه خود کیوسک وارد می‌شوند.", "A range (192.168.10.0/24), one address (10.0.0.5) or several with commas. Empty means the kiosk screen only. Ordinary users always sign in at the kiosk itself."))}
      <div class="missing-line hidden" id="su-nets-err" role="alert"></div>
      <div><button type="button" class="btn btn-secondary" id="su-nets-save">${L("ذخیره", "Save")}</button></div>
    </div>
    <div class="muted small">${L("نشانی IP خود کیوسک همانی است که هنگام نصب اوبونتو تنظیم شده است. بعد از راه‌اندازی می‌توانید آن را در «سیستم و شبکه › شبکه کیوسک» عوض کنید؛ اگر با تغییر نشانی ارتباط قطع شود، تنظیم قبلی خودکار برمی‌گردد. این فهرست را بعداً با sudo kiosk-mav-ctl admin-networks هم می‌شود دید و عوض کرد.", "The kiosk's own IP address is the one set while installing Ubuntu; after setup it is changed under “System & network › Kiosk network” (with automatic roll-back if the connection is lost). This list can later also be shown and changed with sudo kiosk-mav-ctl admin-networks.")}</div>
  </div>`;
  $("#su-nets-save", box).addEventListener("click", (e) => busy(e.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
    const err = $("#su-nets-err");
    try {
      await api("/api/setup/access", { method: "PUT", json: { management_networks: val("su-nets2").trim() } });
      err.classList.add("hidden");
      toast(L("شبکه مدیریت ذخیره شد.", "Management network saved."), "ok");
      S.setupProgress = null; render();
    } catch (ex) { err.textContent = ex.message; err.classList.remove("hidden"); }
  }));
}

/* ---- final check ---- */
async function setupReview(box) {
  const p = await api("/api/setup/progress");
  S.setupProgress = p;
  const steps = SETUP_STEPS().filter((x) => !["welcome", "review"].includes(x.id));
  const rows = steps.map((x) => {
    const st = p.steps[x.id] || {};
    const kind = st.ok ? "ok" : st.required ? "err" : "warn";
    let detail = "";
    if (x.id === "admin") detail = st.username;
    if (x.id === "access") detail = (st.networks || []).join(", ") || L("فقط صفحه کیوسک", "kiosk screen only");
    if (x.id === "organization") detail = `${st.name} · ${st.language === "en" ? "English" : "فارسی"}`;
    if (x.id === "engines") detail = L(`${num(st.healthy.length)} آماده از ${num(st.enabled)} روشن؛ حداقل لازم ${num(st.need)}`, `${st.healthy.length} healthy of ${st.enabled} enabled; need ${st.need}`);
    if (x.id === "policy") detail = st.malware_action === "strict_abort_rollback" ? L("با پیدا شدن اولین فایل آلوده، کل انتقال لغو می‌شود", "the whole transfer stops at the first infected file") : L("فقط خود فایل آلوده به قرنطینه می‌رود", "only the infected file is quarantined");
    if (x.id === "roles") detail = st.with_formats.length ? st.with_formats.join(", ") : L("برای هیچ نقشی نوع فایل مجاز تعیین نشده", "no role has formats");
    if (x.id === "destinations") detail = L(`${num(st.enabled)} فعال، ${num(st.tested_ok.length)} آزمایش‌شده و سالم`, `${st.enabled} enabled, ${st.tested_ok.length} tested`);
    if (x.id === "signin") detail = [st.ldap ? "LDAP/AD" : "", st.oidc ? "SSO" : "", L(`${num(st.users)} حساب محلی`, `${st.users} local account(s)`)].filter(Boolean).join(" · ");
    if (x.id === "totp") detail = st.ok ? L("فعال", "on") : L("فعال نیست", "off");
    if (x.id === "console") detail = st.ok ? (st.address ? `${st.address}:${st.port}` : L("نشانی خودکار", "automatic address")) : L("گواهی‌های امنیتی کنسول ساخته نشده‌اند", "the console certificates are missing");
    return `<button type="button" class="item" data-setup="${x.id}"><span class="item-icon ${kind}">${ic(st.ok ? "check" : st.required ? "x" : "alert")}</span>
      <span style="min-width:0"><div class="item-title">${esc(x.title)}</div><div class="item-sub truncate">${esc(detail || "")}</div></span>
      <span class="item-end">${st.ok ? "" : st.required ? `<span class="chip err">${L("لازم", "Required")}</span>` : `<span class="chip warn">${L("پیشنهادی", "Recommended")}</span>`}${ic("chev-left", "ic-sm flip")}</span></button>`;
  }).join("");
  const h = p.health || {};
  const probs = (h.problems || []).map((k) => (HEALTH()[k] || [k])[0]);
  box.innerHTML = `<div class="stack" style="max-width:820px">
    <div class="group">${rows}</div>
    ${probs.length ? `<div class="banner warn">${ic("alert")}<div class="b-body"><div class="b-title">${L("هشدارهای سلامت سیستم", "System health warnings")}</div><div class="b-text">${esc(probs.join("، "))}</div></div></div>` : `<div class="banner ok">${ic("check-circle")}<div class="b-body"><div class="b-text">${L("بررسی سلامت سیستم هیچ مشکلی پیدا نکرد.", "The system health check shows no problem.")}</div></div></div>`}
    <div class="group">${toggleRow("su-req-totp", L("ورود دومرحله‌ای برای همه مدیران اجباری باشد", "Require two-step sign-in for every administrator"),
      p.ldap_enabled ? L("هشدار: مدیرانی که با حساب Active Directory وارد می‌شوند کد دومرحله‌ای ندارند؛ اگر این گزینه روشن باشد، نمی‌توانند وارد پنل مدیریت شوند.", "Warning: administrators who sign in with Active Directory have no two-step code and cannot open the panel while this is on.")
        : L("پیشنهاد می‌شود. مدیری که ورود دومرحله‌ای را روشن نکرده، تا آن را روشن نکند نمی‌تواند از پنل مدیریت استفاده کند.", "Recommended. An administrator who has not turned it on reaches the admin panel only after doing so."), !p.ldap_enabled)}</div>
    ${p.blockers.length ? `<div class="banner err">${ic("octagon")}<div class="b-body"><div class="b-title">${L("هنوز نمی‌شود تمام کرد", "You cannot finish yet")}</div><div class="b-text">${esc(p.blockers.map((b) => SETUP_STEPS().find((x) => x.id === b)?.title || b).join("، "))}</div></div></div>` : ""}
    <div class="missing-line hidden" id="su-fin-err" role="alert"></div>
    <div><button type="button" class="btn btn-primary btn-lg" id="su-finish" ${p.blockers.length ? "disabled" : ""}>${ic("check-circle")}<span>${L("پایان راه‌اندازی", "Finish setup")}</span></button></div>
    <div class="muted small">${L("پس از پایان، این صفحه برای همیشه بسته می‌شود. همه این تنظیمات را بعداً هم می‌توانید در پنل مدیریت عوض کنید.", "After Finish this page closes for good and every setting stays available in the admin panel.")}</div>
  </div>`;
  $$("[data-setup]", box).forEach((b) => b.addEventListener("click", () => setupGo(b.dataset.setup)));
  $("#su-finish", box).addEventListener("click", (e) => busy(e.currentTarget, L("در حال پایان…", "Finishing…"), async () => {
    try {
      await api("/api/setup/complete", { method: "POST", json: { require_totp_for_admins: checked("su-req-totp") } });
      S.setup = { open: false };
      S.setupStep = "done";
      render();
    } catch (ex) { const el = $("#su-fin-err"); el.textContent = ex.message; el.classList.remove("hidden"); }
  }));
}
function renderSetupDone(main) {
  main.innerHTML = `<div class="login-wrap"><div class="login-card" style="max-width:560px">
    <div class="l-mark" style="background:var(--ok)">${ic("check")}</div>
    <div><h1>${setupRole() === "central" ? L("کنسول مرکزی آماده است", "The central console is ready") : setupRole() === "mav" ? L("سرور بررسی فایل آماده است", "The file check server is ready") : L("کیوسک آماده است", "The kiosk is ready")}</h1>
      <p class="muted" style="margin-top:6px">${setupRole() === "central" ? L("راه‌اندازی تمام شد. حالا در «دستگاه‌ها» کد اتصال بسازید و کیوسک‌ها را یکی‌یکی به کنسول وصل کنید.", "Setup is closed. Now make a connect code under “Devices” and connect the kiosks one by one.") : setupRole() === "mav" ? L("راه‌اندازی تمام شد. کاربران حالا می‌توانند با مرورگر وارد شوند و فایل بفرستند.", "Setup is closed. Users can now sign in with a browser and send files.") : L("راه‌اندازی تمام شد و این صفحه دیگر از شبکه باز نمی‌شود. کاربران حالا می‌توانند از روی صفحه کیوسک وارد شوند.", "Setup is closed and can no longer be reached from the network. Users can now sign in at the kiosk.")}</p></div>
    <button type="button" class="btn btn-primary btn-lg btn-block" id="sd-admin">${ic("dashboard")}<span>${L("رفتن به پنل مدیریت", "Open the admin panel")}</span></button>
    <button type="button" class="btn btn-secondary btn-lg btn-block" id="sd-guide">${ic("book")}<span>${L("راهنمای کار روزانه مدیر", "Guide for daily administration")}</span></button>
  </div></div>`;
  $("#sd-admin", main).addEventListener("click", () => { S.setupStep = null; S.admin = "overview"; go("admin"); });
  $("#sd-guide", main).addEventListener("click", () => { S.setupStep = null; S.view = "admin"; openGuide(setupRole() === "central" ? "central-intro" : setupRole() === "mav" ? "mav-admin" : "admin-daily"); });
}

/* ==================================================================================== admin panel */
const NAV = () => (isCentral() ? CENTRAL_NAV() : isMav() ? MAV_NAV() : KIOSK_NAV());
/* 2.5.1 navigation: grouped by the job the administrator is doing (Saeed asked for clearer menus and categories).
   The first group has no title (daily look); every page id is unchanged, so guide links and search still work. */
const KIOSK_NAV = () => [
  { title: "", color: "#1d5bd6", items: [["overview", "dashboard", L("نمای کلی", "Overview")], ["support", "lifebuoy", L("درخواست‌های پشتیبانی", "Support requests")]] },
  { title: L("حفاظت فایل", "File protection"), color: "#e11d48", items: [["engines", "bug", L("آنتی‌ویروس‌ها", "Antivirus engines")], ["policy", "shield", L("تنظیمات بررسی", "Scan policy")], ["filetest", "flask", L("آزمایش فایل", "File test")], ["quarantine", "archive-x", L("قرنطینه", "Quarantine")], ["software", "package", L("تأیید نرم‌افزار", "Software approval")]] },
  { title: L("انتقال", "Transfer"), color: "#b45309", items: [["roles", "key", L("نقش‌ها و فرمت‌ها", "Roles & formats")], ["destinations", "server", L("مقصدها", "Destinations")], ["securestore", "usb", L("حافظه امن سازمانی", "Secure org storage")]] },
  { title: L("گزارش‌ها", "Reports"), color: "#0369a1", items: [["report", "book", L("گزارش ماهانه", "Monthly report")], ["transfers", "history", L("انتقال‌ها", "Transfers")], ["scanlogs", "scan", L("بررسی فایل‌ها", "File checks")], ["audit", "file-text", L("رویدادهای سیستم", "System events")]] },
  { title: L("مدیریت", "Administration"), color: "#6b7280", items: [["users", "users", L("کاربران", "Users")], ["auth", "fingerprint", L("روش‌های ورود", "Sign-in methods")], ["system", "activity", L("سیستم و شبکه", "System & network")], ["settings", "sliders", L("تنظیمات", "Settings")]] },
];
const PAGES = {};

function renderAdmin(main) {
  const nav = NAV();
  const navHtml = nav.map((g) => `<div class="nav-group">${g.title ? `<div class="ng-title">${esc(g.title)}</div>` : ""}${g.items.map(([id, icon, label]) =>
    `<button type="button" class="nav-item" data-page="${id}" ${(S.admin === "device" ? "devices" : S.admin) === id ? 'aria-current="page"' : ""}><span class="n-icon" style="background:${g.color}">${ic(icon)}</span><span>${esc(label)}</span></button>`).join("")}</div>`).join("");
  const current = nav.flatMap((g) => g.items).find((i) => i[0] === (S.admin === "device" ? "devices" : S.admin)) || nav[0].items[0];
  const curGroup = nav.find((g) => g.items.includes(current)) || nav[0];
  main.innerHTML = `<div class="admin">
    <nav class="sidebar" aria-label="${L("بخش‌های مدیریت", "Admin sections")}">${navHtml}</nav>
    <main class="admin-main" id="admin-main">
      <div class="mobile-nav"><button type="button" class="btn btn-secondary" id="mnav">${ic("menu")}<span>${esc(current[2])}</span></button></div>
      ${curGroup.title ? `<div class="crumb" aria-hidden="true">${esc(curGroup.title)}<span>›</span>${esc(current[2])}</div>` : ""}
      <div id="page"></div>
    </main></div>`;
  $$("[data-page]", main).forEach((b) => b.addEventListener("click", () => openPage(b.dataset.page)));
  $("#mnav").addEventListener("click", (e) => menu(e.currentTarget, nav.flatMap((g) => g.items).map(([id, icon, label]) => ({ label, icon, run: () => openPage(id) }))));
  drawPage();
}
/* 2.17: a settings page with a Save bar remembers how it looked after it was drawn. While something differs, the bar
 * says so, and leaving the page (menu, tab, search, guide, sign-out, closing the browser) asks first. */
function formState() {
  const box = $("#page");
  if (!box || !$(".actionbar", box)) return null;
  return JSON.stringify([...$$("input, select, textarea", box).filter((x) => !["file", "search"].includes(x.type) && !x.closest("[data-no-guard]")).map((x) => [x.id, x.type === "checkbox" || x.type === "radio" ? x.checked : x.value]),
    ...$$("[role=radio], .swatch[aria-pressed]", box).map((x) => x.getAttribute("aria-checked") || x.getAttribute("aria-pressed"))]);
}
function formClean() { S.formBase = formState(); S.formEl = $("#page")?.firstElementChild || null; formNote(); }
function formDirty() { const el = $("#page")?.firstElementChild; return Boolean(S.formBase && el && el === S.formEl && formState() !== S.formBase); }
function formNote() {
  const info = $("#page .actionbar:not([id]) .ab-info");
  if (info && S.formBase) info.textContent = formDirty() ? L("تغییرات ذخیره نشده", "Unsaved changes") : "";
}
async function leaveForm(run) {
  if (formDirty() && !(await confirmSheet({ title: L("تغییرات ذخیره نشده را رها می‌کنید؟", "Leave without saving?"), text: L("در این صفحه چیزی عوض کرده‌اید که هنوز ذخیره نشده است.", "You changed something on this page that is not saved yet."), confirm: L("رها کن", "Leave"), danger: true }))) return;
  S.formBase = null;
  run();
}
["input", "change", "click"].forEach((ev) => document.addEventListener(ev, () => { if (S.formBase) setTimeout(formNote, 0); }));
addEventListener("beforeunload", (e) => { if (S.user && formDirty()) e.preventDefault(); });

function openPage(id) {
  if (formDirty()) { leaveForm(() => openPage(id)); return; }
  if (S.view === "setup") { // a link inside an embedded admin page goes to the setup step that holds that page
    const st = SETUP_STEPS().find((x) => x.page === id);
    if (st) { setupGo(st.id); return; }
  }
  S.admin = id; render(); window.scrollTo(0, 0);
}
function drawPage() {
  const box = $("#page");
  const fn = PAGES[S.admin] || PAGES.overview;
  box.innerHTML = loadingBlock("breathing", L("در حال بارگذاری…", "Loading…"));
  startOrbs(box);
  S.formBase = null;
  Promise.resolve(fn(box)).then(() => { formClean(); return managedBanner(box); }).catch((err) => {
    if (/^LOCKDOWN_/.test(err.payload?.code || "")) { lockdownScreen(box, err.payload.code); return; } // 2.5
    box.innerHTML = errorBlock(err, "page-retry"); const r = $("#page-retry"); if (r) r.addEventListener("click", drawPage);
  }).finally(() => startOrbs(box));
}
function pageHead(title, sub, actions = "") {
  return `<div class="page-head"><div><h1>${title}</h1>${sub ? `<p>${sub}</p>` : ""}</div>${actions ? `<div class="actions">${actions}</div>` : ""}</div>`;
}
function tabs(page, list) {
  const cur = S.adminTab[page] || list[0][0];
  return { cur, html: `<div class="tabs" role="tablist">${list.map(([id, label]) => `<button type="button" data-tab="${id}" ${cur === id ? 'aria-current="page"' : ""}>${esc(label)}</button>`).join("")}</div>` };
}
function bindTabs(box, page) {
  $$("[data-tab]", box).forEach((b) => b.addEventListener("click", () => leaveForm(() => { S.adminTab[page] = b.dataset.tab; drawPage(); })));
}
const manageBtn = (attr) => `<button type="button" class="btn btn-secondary btn-sm" ${attr}>${L("مدیریت", "Manage")}${ic("chev-down", "ic-sm")}</button>`;

/* ---------------------------------------------------------------- overview */
/* 2.17: things that went wrong while nobody was looking (admin_router._notices) */
function noticeBanner(n) {
  const [title, text, tab] = {
    backup_failed: [L("آخرین پشتیبان گرفته نشد", "The last backup failed"), codeText(n.reason), "backup"],
    certificate: [n.days < 0 ? L("گواهی HTTPS تمام شده است", "The HTTPS certificate has ended") : L(`گواهی HTTPS ${num(n.days)} روز دیگر تمام می‌شود`, `The HTTPS certificate ends in ${n.days} days`), L("گواهی تازه سازمان را نصب کنید؛ وگرنه مرورگرها هشدار می‌دهند.", "Install a new certificate, or browsers will show warnings."), "host"],
    restore_failed: [L("بازیابی انجام نشد و وضع قبلی برگشت", "The restore failed and was undone"), codeText(n.reason), "backup"],
    upgrade_failed: [L("ارتقا انجام نشد و نسخه قبلی برگشت", "The upgrade failed and was undone"), codeText(n.reason), "status"],
  }[n.code] || [n.code, "", "status"];
  return `<div class="banner warn">${ic("alert")}<div class="b-body"><div class="b-title">${title}</div><div class="b-text">${esc(text)}</div><div class="b-actions"><button type="button" class="btn btn-secondary btn-sm" data-sys-tab="${tab}">${L("دیدن", "Open")}${ic("chev-left", "ic-sm flip")}</button></div></div></div>`;
}
const HEALTH = () => ({
  database: [L("پایگاه داده", "Database"), L("جای نگه‌داری سوابق و تنظیمات", "Records and settings")],
  engines: [L("آنتی‌ویروس‌ها", "Antivirus engines"), L("تعداد آنتی‌ویروس آماده کافی است", "Enough healthy engines")],
  scratch_disk: [L("فضای موقت بررسی", "Scratch space"), L("جای خالی کافی برای بررسی فایل‌ها", "Room to check files")],
  deep_validation: [L("بررسی عمیق ویدیو", "Deep video check"), "ffprobe"],
  sandbox: [L("جعبه شنی", "Sandbox"), "bubblewrap"],
  privileged_helper: [L("برنامه کمکی سیستم", "System helper"), L("باز کردن و جدا کردن امن حافظه‌ها", "Safe mount and eject")],
  secrets_encryption: [L("رمزگذاری اطلاعات محرمانه", "Secret encryption"), L("رمزها و کلیدها روی دیسک رمزگذاری شده‌اند", "Passwords are encrypted on disk")],
  kernel_usb_cves: [L("هسته لینوکس", "Linux kernel"), L("وصله امنیتی ضعف‌های USB (مثل USB2Shell) نصب است", "USB vulnerabilities such as USB2Shell are patched")],
  hardening: [L("ایمن‌سازی سیستم", "System hardening"), L("تنظیمات امنیتی که هنگام نصب اعمال شد، هنوز سر جایشان هستند", "The installed security settings are in place")],
});
/* 2.5.3: this device's hardening baseline with the fix for each problem (the same list the central console shows) */
async function localHardeningSheet() {
  let r;
  try { r = await withPending(L("در حال بررسی…", "Checking…"), () => api("/api/admin/hardening")); } catch (err) { toast(err.message, "err"); return; }
  sheet({ title: L("ایمن‌سازی سیستم", "System hardening"), wide: true,
    sub: L(`${num(r.summary.passed)} درست · ${num(r.summary.failed)} ایراد · ${num(r.summary.unknown)} نامشخص`, `${r.summary.passed} OK · ${r.summary.failed} problem(s) · ${r.summary.unknown} unknown`),
    body: `<div class="stack-sm"><p class="muted small">${L("دستورها را روی خود دستگاه در ترمینال و با دسترسی root (sudo) اجرا کنید. بیشتر ایرادها با همین یک دستور برطرف می‌شوند: sudo kiosk-mav-ctl harden", "Run the commands on the device itself in a terminal (as the system administrator). Most problems are fixed with one command: sudo kiosk-mav-ctl harden")}</p>${hardeningList(r.checks)}</div>`,
    foot: `<button type="button" class="btn btn-primary" data-close>${L("بستن", "Close")}</button>` });
}
PAGES.overview = async (box) => {
  if (isCentral()) return centralOverview(box);
  if (isMav()) return mavOverview(box);
  const [o, h] = await Promise.all([api("/api/admin/overview"), api("/api/admin/health").catch(() => null)]);
  const engOk = o.scanners_enabled > 0 && o.scanners_healthy === o.scanners_enabled;
  const checks = h ? Object.entries(h.checks || {}).filter(([, v]) => v && typeof v.ok === "boolean") : [];
  const bad = checks.filter(([, v]) => !v.ok);
  const H = HEALTH();
  const k = h?.checks?.kernel_usb_cves;
  const hk = h?.checks?.hardening;
  // 2.5.1: every problem leads straight to the screen that fixes it (one tap from the overview)
  const FIX = { engines: "engines", scratch_disk: "system", sandbox: "system", privileged_helper: "system", database: "system", deep_validation: "system", secrets_encryption: "system" };
  const fixBtn = (key) => FIX[key] ? `<button type="button" class="btn btn-secondary btn-sm" data-open-page="${FIX[key]}">${L("رفع مشکل", "Fix")}${ic("chev-left", "ic-sm flip")}</button>` : "";
  const firstFix = bad.map(([key]) => key).find((key) => FIX[key]);
  box.innerHTML = `${pageHead(L("نمای کلی", "Overview"), L("وضعیت کیوسک در یک نگاه", "The kiosk at a glance"))}
    <div class="stack">
      ${h && !h.ready ? `<div class="banner err">${ic("octagon")}<div class="b-body"><div class="b-title">${L("انتقال‌ها فعلاً مسدودند", "Transfers are blocked")}</div><div class="b-text">${bad.map(([key]) => esc((H[key] || [key])[0])).join(L("، ", ", ")) || L("یکی از بررسی‌های سلامت سیستم مشکل نشان داده است.", "A health check failed.")}</div>${firstFix ? `<div class="b-actions">${fixBtn(firstFix)}</div>` : ""}</div></div>` : ""}
      ${(o.notices || []).map(noticeBanner).join("")}
      ${k && !k.ok ? `<div class="banner warn">${ic("alert")}<div class="b-body"><div class="b-title">${L(`وصله امنیتی هسته لینوکس (${esc(k.kernel)}) نصب نیست`, `Kernel ${esc(k.kernel)} is not patched`)}</div>
        <div class="b-text">${esc((k.findings || []).filter((x) => x.state === "vulnerable").map((x) => `${x.cve} (${x.name})`).join(L("، ", ", ")))} — ${L("این حمله همان لحظه وصل کردن حافظه انجام می‌شود، پیش از آنکه اسکنی شروع شود. هسته را به‌روز کنید و دستگاه را دوباره راه‌اندازی کنید؛ تا آن موقع حالت «فقط حافظه‌های تأییدشده» (USBGuard) را روشن کنید.", "This attack happens when a drive is plugged in, before any scan. Update the kernel and reboot; until then turn on USBGuard's approved-media mode.")}${k.reboot_pending ? " " + L("هسته تازه نصب شده، ولی دستگاه هنوز دوباره راه‌اندازی نشده است.", "A new kernel is installed but the system has not rebooted yet.") : ""}</div></div></div>` : ""}
      ${k && k.ok && k.verified === false && !k.not_applicable ? `<div class="banner info">${ic("info")}<div class="b-body"><div class="b-title">${L(`نمی‌شود فهمید وصله امنیتی هسته (${esc(k.kernel)}) نصب است یا نه`, `Whether kernel ${esc(k.kernel)} is patched cannot be checked`)}</div>
        <div class="b-text">${L("فهرست تغییرات هسته روی دستگاه پیدا نشد؛ این به آن معنا نیست که وصله نصب نیست. نسخه هسته را با اطلاعیه امنیتی سازنده مقایسه کنید، یا دستگاه را به کنسول مرکزی وصل کنید تا هسته با بانک آسیب‌پذیری‌ها بررسی شود.", "The kernel changelog is not on the device; this does not mean it is unpatched. Compare with the vendor advisory, or connect the device to a central console so the kernel package is checked against the vulnerability database.")}</div></div></div>` : ""}
      ${hk && hk.failed_ids && hk.failed_ids.length ? `<div class="banner ${hk.critical ? "err" : "warn"}" id="ov-harden">${ic("shield-alert")}<div class="b-body"><div class="b-title">${L(`${num(hk.failed)} مورد از ایمن‌سازی سیستم ایراد دارد`, `${hk.failed} system hardening item(s) have a problem`)}</div>
        <div class="b-text">${esc(hk.failed_ids.map((x) => HARDENING_NAMES()[x] || x).join(L("، ", ", ")))}</div><div class="b-actions"><button type="button" class="btn btn-secondary btn-sm" id="ov-harden-show">${L("دیدن ایرادها و راه حلشان", "See the problems and fixes")}</button></div></div></div>` : ""}
      ${(o.scanners_stale || []).length ? `<div class="banner warn" id="ov-stale">${ic("alert")}<div class="b-body"><div class="b-title">${L(`بانک ویروس ${o.scanners_stale.map((x) => `«${esc(x.name)}»`).join("، ")} قدیمی است`, `The database of ${o.scanners_stale.map((x) => `“${esc(x.name)}”`).join(", ")} is too old`)}</div><div class="b-text">${o.scanners_stale.some((x) => x.required) ? L("آنتی‌ویروس الزامی که بانک ویروسش قدیمی است آماده حساب نمی‌شود، و تا به‌روز نشود انتقال‌ها متوقف می‌مانند.", "A required engine with an old database is not counted as healthy and stops transfers.") : L("تا این آنتی‌ویروس به‌روز نشود، نتیجه‌اش در بررسی‌ها حساب نمی‌شود.", "This engine is left out of checks until it is updated.")} <button type="button" class="btn btn-quiet btn-sm" data-open-page="engines">${L("رفتن به آنتی‌ویروس‌ها", "Go to antivirus engines")}</button></div></div></div>` : ""}
      ${o.support_open ? `<div class="banner warn" id="ov-support">${ic("lifebuoy")}<div class="b-body"><div class="b-title">${L(`${num(o.support_open)} درخواست پشتیبانی منتظر است`, `${o.support_open} support request(s) waiting`)}</div><div class="b-text">${L("کسی از روی کیوسک کمک خواسته است.", "Someone at the kiosk asked for help.")} <button type="button" class="btn btn-quiet btn-sm" data-open-page="support">${L("دیدن درخواست‌ها", "See requests")}</button></div></div></div>` : ""}
      ${o.software_waiting ? `<div class="banner warn" id="ov-software">${ic("package")}<div class="b-body"><div class="b-title">${L(`${num(o.software_waiting)} نرم‌افزار منتظر تأیید است`, `${o.software_waiting} software file(s) waiting for approval`)}</div><div class="b-text">${L("کاربری برنامه یا فایل نصب آورده؛ فایل سالم است و در کیوسک منتظر تصمیم شماست. با تأیید، خودش به مقصد کاربر می‌رود.", "Someone brought a program or installer; it is clean and waits on the kiosk for your decision. Once approved it goes to the user's destination by itself.")} <button type="button" class="btn btn-quiet btn-sm" data-open-page="software">${L("بررسی درخواست‌ها", "Review requests")}</button></div></div></div>` : ""}
      <div class="kpis">
        <button type="button" class="kpi kpi-link ${engOk ? "" : "err"}" data-open-page="engines"><div class="k-label">${L("آنتی‌ویروس آماده", "Healthy engines")}</div><div class="k-value">${num(o.scanners_healthy)} / ${num(o.scanners_enabled)}</div><div class="k-hint">${engOk ? L("همه آماده‌اند", "All ready") : L("بعضی آماده نیستند", "Some are not ready")}</div></button>
        <button type="button" class="kpi kpi-link ${o.scratch_disk.used_percent > 85 ? "warn" : ""}" data-open-page="system"><div class="k-label">${L("فضای آزاد برای بررسی", "Free scratch space")}</div><div class="k-value">${num(o.scratch_disk.free_gb, { maximumFractionDigits: 1 })} GB</div><div class="k-hint">${L(`${num(o.scratch_disk.used_percent)}٪ پر`, `${o.scratch_disk.used_percent}% used`)}</div></button>
        <button type="button" class="kpi kpi-link" data-open-page="transfers"><div class="k-label">${L("انتقال موفق", "Completed transfers")}</div><div class="k-value">${num(o.transfers_completed)}</div>${o.checks_total ? `<div class="k-hint">${L(`و ${num(o.checks_total)} بار فقط بررسی`, `and ${o.checks_total} check(s) only`)}</div>` : ""}<div class="k-hint">${o.transfers_blocked_threats ? L(`${num(o.transfers_blocked_threats)} انتقال به‌خاطر فایل خطرناک متوقف شد`, `${o.transfers_blocked_threats} stopped for a threat`) : L(`از ${num(o.transfers_total)} انتقال`, `of ${o.transfers_total} transfers`)}</div></button>
        <button type="button" class="kpi kpi-link ${o.quarantine_count ? "err" : ""}" data-open-page="quarantine"><div class="k-label">${L("در قرنطینه", "In quarantine")}</div><div class="k-value">${num(o.quarantine_count)}</div><div class="k-hint">${o.quarantine_count ? L("باید بررسی شوند", "Needs a look") : L("خالی", "Empty")}</div></button>
      </div>
      <div class="cols">
        <div><div class="section-title">${L("سلامت سیستم", "System health")}</div>
          <div class="group">${checks.map(([key, v]) => `<div class="item"><span class="item-icon ${v.ok ? "ok" : "err"}">${ic(v.ok ? "check" : "x", "ic-sm")}</span>
            <div class="grow"><div class="item-title">${esc((H[key] || [key])[0])}</div><div class="item-sub">${esc((H[key] || ["", ""])[1])}</div></div>
            <span class="item-end">${v.ok ? "" : fixBtn(key)}${stateChip(v.ok ? "ok" : "err", v.ok ? L("سالم", "OK") : L("مشکل", "Problem"))}</span></div>`).join("")}
            <div class="item"><span class="item-icon ${o.usbguard.active ? "ok" : "warn"}">${ic("usb", "ic-sm")}</span><div class="grow"><div class="item-title">USBGuard</div><div class="item-sub">${esc(said(o.usbguard.message))}</div></div>
              <span class="item-end">${stateChip(o.usbguard.active ? "ok" : "warn", o.usbguard.active ? L("فعال", "On") : L("غیرفعال", "Off"))}</span></div>
          </div></div>
        ${(o.media_capabilities || []).length ? `<div><div class="section-title" id="ov-media">${L("حافظه‌هایی که کیوسک می‌خواند", "Drives this kiosk can read")}</div>
          <div class="group">${o.media_capabilities.map((m) => { const t = MEDIA_CAPS()[m.key] || [m.key, ""]; const kind = m.ok ? "ok" : m.optional ? "neutral" : "warn"; return `<div class="item"><span class="item-icon ${kind}">${ic(m.ok ? "check" : m.optional ? "info" : "alert", "ic-sm")}</span>
            <div class="grow"><div class="item-title">${esc(t[0])}</div><div class="item-sub">${esc(t[1])}${m.how ? ` <span class="ltr mono">${esc(m.optional ? m.how : L(`نصب: ${m.how}`, `install: ${m.how}`))}</span>` : ""}</div></div>
            <span class="item-end">${stateChip(m.ok ? "ok" : m.optional ? "" : "warn", m.ok ? L("آماده", "Ready") : m.optional ? L("خاموش", "Off") : L("نصب نیست", "Not installed"))}</span></div>`; }).join("")}</div></div>` : ""}
        <div><div class="section-title">${L("ابزارها", "Tools")}</div>
          <div class="group">
            <button type="button" class="item" id="ov-audit"><span class="item-icon">${ic("link", "ic-sm")}</span><div class="grow"><div class="item-title">${L("بررسی دست‌نخوردگی سوابق", "Verify the event chain")}</div><div class="item-sub">${L("نشان می‌دهد کسی سوابق را پنهانی تغییر نداده است", "Shows the audit records were not altered")}</div></div>${ic("chev-left", "flip faint")}</button>
            <button type="button" class="item" id="ov-key"><span class="item-icon">${ic("key", "ic-sm")}</span><div class="grow"><div class="item-title">${L("کلید بررسی امضای فهرست فایل‌ها (مانیفست)", "Manifest signing key")}</div><div class="item-sub">${L("برای kiosk-mav-verify روی سرور آرشیو", "For kiosk-mav-verify on the archive server")}</div></div>${ic("chev-left", "flip faint")}</button>
            <button type="button" class="item" id="ov-ref"><span class="item-icon neutral">${ic("refresh", "ic-sm")}</span><div class="grow"><div class="item-title">${L("به‌روز کردن این صفحه", "Refresh this page")}</div></div></button>
          </div></div>
      </div>
    </div>`;
  $("#ov-ref").addEventListener("click", drawPage);
  $$("[data-open-page]", box).forEach((b) => b.addEventListener("click", () => openPage(b.dataset.openPage)));
  $$("[data-sys-tab]", box).forEach((b) => b.addEventListener("click", () => { S.adminTab.system = b.dataset.sysTab; openPage("system"); }));
  if ($("#ov-harden-show", box)) $("#ov-harden-show", box).addEventListener("click", () => localHardeningSheet());
  $("#ov-audit").addEventListener("click", async () => {
    try {
      showAuditCheck(await withPending(L("در حال بررسی سوابق…", "Verifying…"), () => api("/api/admin/audit-verify")));
    } catch (err) { toast(err.message, "err"); }
  });
  $("#ov-key").addEventListener("click", async () => {
    try {
      const kk = await api("/api/admin/signing-key");
      const s = sheet({ title: L("کلید بررسی امضای فهرست فایل‌ها (مانیفست)", "Manifest signing key"), sub: `Ed25519 · <span class="mono">${esc(kk.key_id)}</span>`,
        body: `<p class="muted">${L("این کلید را روی سرور آرشیو در ابزار kiosk-mav-verify ثبت کنید؛ با آن می‌شود ثابت کرد هر فایل _SCAN_MANIFEST.json را واقعاً همین کیوسک ساخته و دست نخورده است.", "Pin this key in kiosk-mav-verify on the archive server so every _SCAN_MANIFEST.json signature is checked.")}</p><pre class="pre" style="user-select:all">${esc(kk.public_key_pem)}</pre>`,
        foot: `<button type="button" class="btn btn-primary" id="copy-key">${ic("copy")}<span>${L("کپی", "Copy")}</span></button>` });
      $("#copy-key", s.el).addEventListener("click", async () => { try { await navigator.clipboard.writeText(kk.public_key_pem); toast(L("کپی شد.", "Copied."), "ok"); } catch { toast(L("کپی نشد؛ متن را خودتان انتخاب و کپی کنید.", "Copy failed; select the text."), "warn"); } });
    } catch (err) { toast(err.message, "err"); }
  });
};

/* ---------------------------------------------------------------- dynamic config fields (engines, destinations) */
function dynFields(fields, values = {}, prefix = "cfg", saved = []) {
  return (fields || []).map((f) => {
    const v = values[f.key] !== undefined ? values[f.key] : f.default;
    const id = `${prefix}-${f.key}`;
    // 2.8.2: a field may carry its Persian label, a hint and readable names for select options
    const label = esc(f.label_fa ? L(f.label_fa, f.label) : f.label);
    const hint = f.hint || f.hint_fa ? esc(L(f.hint_fa || f.hint || "", f.hint || f.hint_fa || "")) : "";
    const optName = (o) => (f.option_labels && f.option_labels[o] ? L(f.option_labels[o][0], f.option_labels[o][1]) : o);
    // 2.8.5: every field is wrapped so "show_if" (docs/ENGINE-SETTINGS.md) can hide one that does not apply
    const wrap = (html) => `<div data-fkey="${esc(f.key)}"${f.show_if ? ` data-show-if='${esc(JSON.stringify(f.show_if))}'` : ""}>${html}</div>`;
    if (f.type === "boolean") return wrap(`<div class="group">${toggleRow(id, label, hint, Boolean(v))}</div>`);
    if (f.type === "select") return wrap(field(label, `<select class="select" id="${id}">${(f.options || []).map((o) => `<option value="${esc(o)}" ${o === v ? "selected" : ""}>${esc(optName(o))}</option>`).join("")}</select>`, hint));
    const shown = Array.isArray(v) ? v.join(", ") : v ?? "";
    if (f.type === "password") return wrap(secretField(id, label, saved.includes(f.key), hint));
    return wrap(field(label, `<input class="input ltr" id="${id}" type="${f.type === "number" ? "number" : "text"}" value="${esc(shown)}" />`, hint));
  }).join("");
}
/* 2.8.5: hides the fields whose "show_if" condition is not met; re-run on every change inside root */
function bindShowIf(root, fields, prefix = "cfg") {
  const cur = (k) => { const f = (fields || []).find((x) => x.key === k); const el = $(`#${prefix}-${k}`, root); if (!f || !el) return undefined; return f.type === "boolean" ? el.checked : f.type === "number" ? Number(el.value) : el.value; };
  const apply = () => $$("[data-show-if]", root).forEach((w) => {
    let cond = {}; try { cond = JSON.parse(w.dataset.showIf); } catch { cond = {}; }
    w.classList.toggle("hidden", !Object.entries(cond).every(([k, vals]) => vals.includes(cur(k))));
  });
  root.addEventListener("change", apply);
  apply();
}
function readDynFields(fields, prefix = "cfg") {
  const out = {};
  (fields || []).forEach((f) => {
    const id = `${prefix}-${f.key}`;
    if (f.type === "boolean") out[f.key] = checked(id);
    else if (f.type === "number") out[f.key] = Number(val(id));
    else if (f.type === "list") out[f.key] = val(id).split(",").map((x) => x.trim()).filter(Boolean);
    else if (f.type === "int_list") out[f.key] = val(id).split(",").map((x) => Number(x.trim())).filter((x) => !Number.isNaN(x));
    else if (f.type === "password") { const v = readSecret(id); if (v !== null) out[f.key] = v; }
    else out[f.key] = val(id).trim();
  });
  return out;
}

/* ---------------------------------------------------------------- antivirus engines */
function healthKind(st) { return st === "healthy" ? "ok" : st === "degraded" ? "warn" : st === "unknown" || !st ? "" : "err"; }
function healthLabel(st) { return ({ healthy: L("سالم", "Healthy"), degraded: L("ناقص", "Degraded"), unhealthy: L("خراب", "Unhealthy"), error: L("خطا", "Error"), unknown: L("بررسی نشده", "Not checked") })[st] || st || L("بررسی نشده", "Not checked"); }
/* 2.3.3: the engine health texts the backend stores in English, said in the admin's language with what to do. */
function engineHealthText(e) {
  const m = String(e.last_health_message || "");
  let x = m.match(/database is stale \(([\d.]+)h old > (\d+)h limit\)/i);
  if (x) {
    const age = Number(x[1]), lim = Number(x[2]);
    const days = age >= 48 ? L(` (حدود ${num(Math.round(age / 24))} روز)`, ` (about ${Math.round(age / 24)} days)`) : "";
    return L(`بانک ویروس قدیمی است: آخرین به‌روزرسانی آن ${num(Math.round(age))} ساعت پیش منتشر شده${days}، که از حد مجاز (${num(lim)} ساعت) بیشتر است. تا به‌روز نشود، این آنتی‌ویروس آماده حساب نمی‌شود.`,
      `Database too old: the newest signatures were built ${Math.round(age)} hours ago${days}, more than the ${lim}-hour limit. The engine is not counted as healthy until it is updated.`);
  }
  if (/signature files not found/i.test(m)) return L("فایل‌های بانک ویروس ClamAV پیدا نشد؛ یک بار بانک ویروس را به‌روز کنید یا فایل‌های رسمی آن را بارگذاری کنید.", "No ClamAV database files were found; update the database once or upload the official files.");
  if (/signature age could not be determined/i.test(m)) return L("معلوم نیست بانک ویروس چقدر قدیمی است؛ ClamAV تاریخ آن را گزارش نمی‌کند و فایل‌هایش روی همین دستگاه نیستند.", "The database age is unknown: clamd does not report its version and the database files are not on this machine.");
  if (/clamd unreachable/i.test(m)) return L(`سرویس ClamAV (clamd) پاسخ نمی‌دهد: ${m.replace(/^clamd unreachable:\s*/i, "")}`, m);
  // 2.8.2: ESET for Linux
  if (/ESET real-time protection does not exclude/i.test(m)) return LM("محافظت بلادرنگ ESET محل کار کیوسک را مستثنا نکرده است، پس ESET فایل‌ها را پیش از آنکه Kiosk-MAV بررسی، قرنطینه و گزارش کند پاک می‌کند (مثلاً فایل آزمایشی EICAR). در منوی همین آنتی‌ویروس «مستثنا کردن محل کار کیوسک از محافظت بلادرنگ ESET» را بزنید.", m);
  if (/ESET could not open the file/i.test(m)) return LM("ESET نتوانست فایل را باز کند؛ معمولاً یعنی محافظت بلادرنگ ESET فایل را پاک کرده است. در منوی آنتی‌ویروس ESET «مستثنا کردن محل کار کیوسک از محافظت بلادرنگ ESET» را بزنید.", m);
  if (/ESET is not activated/i.test(m)) return L(`ESET فعال (Activate) نشده است؛ ESET را با کد مجوز یا از کنسول ESET PROTECT فعال کنید. ${m.replace(/^.*\(/, "(")}`, m);
  if (/ESET licence expired/i.test(m)) return L(`مجوز ESET تمام شده است ${m.replace(/^.*\(/, "(")}؛ مجوز را تمدید کنید.`, m);
  if (/ESET for Linux is not installed/i.test(m)) return L("ESET برای لینوکس روی این دستگاه نصب نیست (ESET Server Security یا ESET Endpoint Antivirus).", m);
  if (/ESET cls did not load its detection modules/i.test(m)) return L("اسکنر ESET ماژول‌های شناسایی را بارگذاری نکرد؛ یک بار «به‌روزرسانی بانک ویروس» را بزنید و وضعیت سرویس ESET را بررسی کنید.", m);
  if (/ESET detection engine date could not be determined/i.test(m)) return L("تاریخ بانک ویروس ESET معلوم نیست؛ «به‌روزرسانی بانک ویروس» را بزنید.", m);
  if (/is healthy/i.test(m) && /ESET service is/i.test(m)) return L(`ESET آماده است ولی سرویس ESET روشن نیست و ماژول‌هایش به‌روز نمی‌شوند. ${m}`, m);
  return m;
}
function esetNeedsExclusion(e) { return e.engine_type === "eset" && /ESET real-time protection does not exclude|ESET could not open the file/i.test(String(e.last_health_message || "")); }
async function esetExclusions(e) {
  if (!(await confirmSheet({
    title: LM("مستثنا کردن محل کار کیوسک از محافظت بلادرنگ ESET؟", "Exclude the kiosk work area from ESET real-time protection?"),
    text: LM("پوشه‌های کار کیوسک (فضای موقت بررسی، پوشه آماده‌سازی و محل اتصال فلش‌ها) به «استثناهای کارایی» محافظت بلادرنگ ESET اضافه می‌شوند تا ESET فایل‌ها را پیش از بررسی پاک نکند. این پوشه‌ها بی‌بررسی نمی‌مانند: Kiosk-MAV هر فایل را با خود ESET (اسکنر خط فرمان، که این استثناها را نادیده می‌گیرد) و با آنتی‌ویروس‌های دیگر بررسی، قرنطینه و گزارش می‌کند. بقیه تنظیمات ESET دست نمی‌خورد و نسخه‌ای از تنظیمات قبلی ESET در /var/backups/kiosk-mav ذخیره می‌شود.",
      "The kiosk work folders (scan scratch area, staging folder and USB mount point) are added to ESET real-time protection's performance exclusions, so ESET stops deleting files before they are scanned. They are not left unscanned: Kiosk-MAV scans every file with ESET itself (its command-line scanner ignores these exclusions) and with the other engines, then quarantines and reports. No other ESET setting changes; a copy of ESET's previous settings is kept in /var/backups/kiosk-mav."),
    confirm: L("مستثنا کردن", "Exclude"),
  }))) return;
  const s = sheet({ title: e.name, body: loadingBlock("solving", L("در حال تغییر تنظیمات ESET…", "Changing ESET settings…")) });
  try {
    const r = await api(`/api/scanners/${e.id}/eset-exclusions`, { method: "POST", json: { action: "apply" } });
    const paths = (r.exclusions?.wanted || []).map((p) => `<li class="mono ltr">${esc(p)}</li>`).join("");
    $(".sheet-body", s.el).innerHTML = `<div class="banner ${r.ok ? "ok" : "err"}">${ic(r.ok ? "check" : "octagon")}<div class="b-body"><div class="b-title">${r.ok ? LM("محل کار کیوسک از محافظت بلادرنگ ESET مستثنا شد", "The kiosk work area is excluded from ESET real-time protection") : L("تنظیمات ESET تغییر نکرد", "ESET settings were not changed")}</div>
      <div class="b-text">${r.ok ? L("حالا «آزمایش با فایل EICAR» را بزنید؛ باید فایل آزمایشی را ویروس تشخیص دهد.", "Now run “Test with EICAR”: it must catch the test file.") : esc(said(r.message))}</div></div></div>
      ${paths ? `<p class="muted small" style="margin-top:12px">${L("استثناها", "Exclusions")}:</p><ul>${paths}</ul>` : ""}
      ${r.health?.extra?.managed ? `<div class="banner warn" style="margin-top:12px">${ic("alert")}<div class="b-body"><div class="b-text">${L("این دستگاه با کنسول ESET PROTECT مدیریت می‌شود: همین استثناها را در سیاست (Policy) ESET PROTECT هم اضافه کنید، وگرنه سیاست ممکن است آن‌ها را برگرداند.", "This machine is managed by ESET PROTECT: add the same exclusions to its policy, or the policy may undo them.")}</div></div></div>` : ""}`;
    drawPage();
  } catch (err) { $(".sheet-body", s.el).innerHTML = errorBlock(err); }
}
function isStale(e) { return /database is stale|signature files not found/i.test(String(e.last_health_message || "")); }
function cdnBlockedText(until) {
  return LM(`سرورهای ClamAV (CDN) بانک ویروس را به این کیوسک نمی‌دهند (HTTP 403 یا 429). این سرورها دسترسی برخی کشورها، از جمله ایران، را بسته‌اند و تلاش دوباره فایده‌ای ندارد. «منبع به‌روزرسانی» را روی «سرور به‌روزرسانی داخلی سازمان (آینه)» بگذارید، یا «بسته آفلاین» را انتخاب کنید و فایل‌های رسمی .cvd را بارگذاری کنید.${until ? ` freshclam تا ${until} (به وقت کیوسک) دوباره تلاش نمی‌کند.` : ""}`,
    `The ClamAV servers (CDN) refuse to give this kiosk the database (HTTP 403 or 429). They block some countries, Iran among them, and trying again does not help. Set “Update source…” to “Company mirror”, or choose “Offline package” and upload the official .cvd files.${until ? ` freshclam will not try again before ${until} (kiosk time).` : ""}`);
}
/* 2.6: where an engine runs (this machine, a container, the network), which build scans, and the ClamAV database slots. */
const RUNTIME_LABEL = () => ({ host: L("روی همین دستگاه", "On this machine"), container: L("در کانتینر جداشده", "In an isolated container"), network: L("سرور شبکه", "Network server") });
function shortDigest(d) { const h = String(d || "").replace(/^sha256:/, ""); return h ? `sha256:${h.slice(0, 12)}…` : ""; }
function engineRuntimeLine(e) {
  const r = e.runtime;
  if (!r) return "";
  const kind = { os_package: L("بسته سیستم‌عامل", "OS package"), pack: L("بسته آنتی‌ویروس", "Engine Pack"), network: L("سرویس شبکه", "network service"), program: L("برنامه", "program") }[r.source] || "";
  const src = kind ? `${esc(kind)} <span class="mono">${esc(r.source_detail || "")}</span>${r.source === "pack" && r.serial ? ` ${esc(L(`سریال ${num(r.serial)}`, `serial ${r.serial}`))}` : ""}` : "";
  const icon = { host: "monitor", container: "package", network: "server" }[r.runtime] || "monitor";
  return `<div class="item-sub">${ic(icon, "ic-sm")} ${esc(RUNTIME_LABEL()[r.runtime] || r.runtime)}${src ? ` · ${L("منبع", "source")}: ${src}` : ""}${r.version ? ` · ${L("نسخه", "version")} <span class="mono">${esc(r.version)}</span>` : ""}${r.digest ? ` · <span class="mono" title="${esc(r.digest)}">${esc(shortDigest(r.digest))}</span>` : ""}</div>
    ${r.source === "pack" && !r.verified ? `<div class="item-sub" style="color:var(--err)">${ic("octagon", "ic-sm")} ${esc(L(`این بسته آنتی‌ویروس قابل استفاده نیست و فایل‌ها با آن بررسی نمی‌شوند: ${said(r.message)}`, `This Engine Pack cannot be used; files are not checked with it: ${said(r.message)}`))}</div>` : ""}
    ${engineSlotsLine(e)}`;
}
const SLOT_NAME = (k) => (k === "slot-b" ? "B" : "A");
function engineSlotsLine(e) {
  const s = e.runtime?.db_slots;
  if (!s || !s.enabled) return "";
  const d = (x) => (x && x.daily_version ? L(`daily ${num(x.daily_version, { useGrouping: false })}`, `daily ${x.daily_version}`) : L("خالی", "empty"));
  return `<div class="item-sub">${ic("history", "ic-sm")} ${L("بانک ویروس فعال", "Active database")}: ${L("جای", "slot")} ${SLOT_NAME(s.active)} (${esc(d(s.active_db))}) · ${L("بانک ویروس قبلی", "previous database")}: ${s.can_rollback ? `${L("جای", "slot")} ${SLOT_NAME(s.previous)} (${esc(d(s.previous_db))})` : L("هنوز نیست", "none yet")}</div>`;
}
async function rollbackDb(e) {
  const s = e.runtime?.db_slots || {};
  const prev = s.previous_db?.daily_version;
  if (!(await confirmSheet({
    title: L(`برگشت «${e.name}» به بانک ویروس قبلی؟`, `Return “${e.name}” to the previous database?`),
    text: L(`ClamAV به بانک ویروس قبلی${prev ? ` (daily ${num(prev, { useGrouping: false })})` : ""} برمی‌گردد و مثل هر به‌روزرسانی، اول با فایل آزمایشی EICAR امتحان می‌شود (باید آن را ویروس تشخیص دهد). اگر امتحان رد شود، بانک ویروس فعلی سر جایش می‌ماند. بانک ویروسِ قدیمی‌تر ممکن است «قدیمی» حساب شود و تا به‌روزرسانی بعدی جلوی انتقال‌ها را بگیرد.`,
      `ClamAV returns to the previous database${prev ? ` (daily ${prev})` : ""} and runs the same live test as an update (the EICAR test file must be caught). If the test fails, the current database stays. An older database may count as stale and stop transfers until the next update.`),
    confirm: L("برگشت به بانک ویروس قبلی", "Use the previous database"),
  }))) return;
  const sh = sheet({ title: e.name, body: loadingBlock("solving", L("در حال برگشت و آزمایش…", "Switching back and testing…")) });
  try {
    const r = await api(`/api/scanners/${e.id}/rollback-db`, { method: "POST" });
    $(".sheet-body", sh.el).innerHTML = `<div class="banner ${r.ok ? "ok" : "warn"}">${ic(r.ok ? "check" : "alert")}<div class="b-body"><div class="b-title">${r.ok ? L("بانک ویروس قبلی فعال شد", "The previous database is active") : L("برگشت انجام نشد", "The switch back did not happen")}</div><div class="b-text">${esc(r.ok ? L("آزمایش موفق بود: فایل آزمایشی ویروس (EICAR) شناخته شد و فایل سالم هم بی‌دلیل رد نشد.", "The live test passed (EICAR was caught and a clean file passed).") : r.message || "")}</div></div></div>
      ${r.output ? `<details><summary class="muted small" style="cursor:pointer">${L("خروجی کامل", "Full output")}</summary><pre class="pre" style="margin-top:8px">${esc(r.output)}</pre></details>` : ""}`;
    drawPage();
  } catch (err) { $(".sheet-body", sh.el).innerHTML = errorBlock(err); }
}
function memoryBanner(res) {
  if (!res || !res.total_mb) return "";
  const gb = (mb) => (mb / 1024).toLocaleString(S.lang === "fa" ? "fa-IR" : "en-US", { maximumFractionDigits: 1 });
  if (res.over) return `<div class="banner warn" style="margin-bottom:16px">${ic("alert")}<div class="b-body"><div class="b-title">${L("حافظه (رم) این دستگاه برای این تعداد آنتی‌ویروس کافی نیست", "Not enough memory for all these engines")}</div><div class="b-text">${L(`آنتی‌ویروس‌های روشن روی هم حدود ${gb(res.engines_mb)} گیگابایت رم لازم دارند، ولی از ${gb(res.total_mb)} گیگابایت رم این دستگاه فقط ${gb(res.available_mb)} گیگابایت برای آن‌ها می‌ماند. ممکن است اسکن کند شود یا یکی از آنتی‌ویروس‌ها از کار بیفتد (در این حالت فایل رد می‌شود، نه اینکه بی‌بررسی قبول شود). یک آنتی‌ویروس را خاموش کنید یا رم دستگاه را بیشتر کنید.`, `The enabled engines need about ${gb(res.engines_mb)} GB of RAM, but of this machine's ${gb(res.total_mb)} GB only ${gb(res.available_mb)} GB is left for engines. Scans may slow down or an engine may fail (which holds the file back, never passes it). Turn an engine off or add memory.`)}</div></div></div>`;
  return `<p class="muted small" style="margin:-4px 0 14px">${ic("activity", "ic-sm")} ${L(`رم: آنتی‌ویروس‌ها حدود ${gb(res.engines_mb)} گیگابایت از ${gb(res.available_mb)} گیگابایت آزاد را مصرف می‌کنند (کل رم: ${gb(res.total_mb)} گیگابایت). هر فایل هم‌زمان با حداکثر ${num(res.parallel)} آنتی‌ویروس بررسی می‌شود و بقیه نوبتی.`, `Memory: engines use about ${gb(res.engines_mb)} of the ${gb(res.available_mb)} GB available (${gb(res.total_mb)} GB in total). Each file is checked by up to ${res.parallel} engines at once, the rest one after another.`)}</p>`;
}
function engineBundleSheet() {
  const s = sheet({ title: L("نصب بسته آنتی‌ویروس کانتینری", "Install an engine bundle"),
    body: `<p class="muted">${L("فایل .kmavengine را که کنسول مرکزی ساخته (صفحه «آنتی‌ویروس‌های کانتینری» در کنسول، دکمه «دانلود») انتخاب کنید. امضای آن بررسی می‌شود، کانتینر جدید کنار نسخه فعلی راه می‌افتد و فقط اگر با فایل آزمایشی EICAR درست کار کرد جایگزین می‌شود؛ وگرنه نسخه قبلی سر جایش می‌ماند. نصب حدود یک دقیقه طول می‌کشد.", "Choose the .kmavengine file the central console built (console page “Engine containers”, “Download”). Its signature is checked, the new container starts next to the current one and replaces it only when it handles the EICAR test file correctly; otherwise the current version stays. Installing takes about a minute.")}</p>
      <div class="field"><input type="file" id="ctr-file" accept=".kmavengine"></div><div class="field-error" id="ctr-err" hidden></div>`,
    foot: `<button type="button" class="btn btn-primary" id="ctr-go">${ic("arrow-up")}<span>${L("بررسی و نصب", "Check and install")}</span></button>` });
  const err = (m) => { const el = $("#ctr-err", s.el); el.textContent = m; el.hidden = false; };
  $("#ctr-go", s.el).addEventListener("click", (ev) => busy(ev.currentTarget, L("در حال بررسی امضا و راه‌اندازی کانتینر…", "Checking the signature and starting the container…"), async () => {
    const f = $("#ctr-file", s.el).files[0];
    if (!f) { err(L("فایل بسته را انتخاب کنید.", "Choose the bundle file.")); return; }
    try {
      const r = await uploadForm("/api/scanners/containers/upload", f);
      s.close();
      toast(r.ok ? L(`«${r.engine} ${r.version}» نصب شد و با فایل آزمایشی درست کار کرد.`, `“${r.engine} ${r.version}” installed and passed its test.`)
        : L(`نصب نشد و نسخه قبلی سر جایش ماند: ${said(r.message)}`, `Not installed; the current version stays: ${said(r.message)}`), r.ok ? "ok" : "warn");
      drawPage();
    } catch (ex) { err(ex.message); }
  }));
}
async function containerAction(p, op) {
  const titles = { selftest: L("آزمایش با فایل EICAR…", "Testing with EICAR…"), restart: L("راه‌اندازی دوباره…", "Restarting…"), rollback: L("برگشت به نسخه قبلی…", "Going back to the previous version…"), stop: L("توقف…", "Stopping…"), start: L("راه‌اندازی…", "Starting…"), remove: L("حذف…", "Removing…") };
  if (op === "remove" && !(await confirmSheet({ title: L(`آنتی‌ویروس کانتینری «${p.manifest?.engine?.name || p.pack_id}» حذف شود؟`, `Remove the “${p.manifest?.engine?.name || p.pack_id}” engine container?`), text: L("کانتینر، نسخه قبلی آن و آنتی‌ویروس مربوط در فهرست بالا حذف می‌شوند و فایل‌ها دیگر با آن بررسی نمی‌شوند.", "The container, its previous version and its engine in the list above are removed; files are no longer checked by it."), confirm: L("حذف", "Remove"), danger: true }))) return;
  if (op === "rollback" && !(await confirmSheet({ title: L("برگشت به نسخه قبلی؟", "Go back to the previous version?"), text: L("کانتینر فعلی متوقف و نسخه قبلی (همراه بانک ویروس قبلی) راه‌اندازی می‌شود. نسخه فعلی برای برگشت دوباره نگه داشته می‌شود.", "The current container stops and the previous version (with its previous database) starts. The current one is kept, so you can switch back."), confirm: L("برگشت", "Go back") }))) return;
  try {
    const r = await withPending(titles[op], () => api(`/api/scanners/containers/${encodeURIComponent(p.pack_id)}/${op}`, { method: "POST" }));
    if (op === "selftest") {
      const st = r.selftest || {};
      toast(st.ok ? L(`آزمایش موفق: فایل سالم سالم و EICAR شناخته شد (${st.eicar?.threat || ""}).`, `Test passed: the clean file passed and EICAR was caught (${st.eicar?.threat || ""}).`) : L("آزمایش رد شد؛ آنتی‌ویروس فایل آزمایشی را درست تشخیص نداد.", "The test failed; the engine did not classify the test file correctly."), st.ok ? "ok" : "err");
    } else toast(r.ok ? L("انجام شد.", "Done.") : (said(r.message) || L("انجام نشد.", "Failed.")), r.ok ? "ok" : "err");
    drawPage();
  } catch (err) { toast(err.message, "err"); }
}
// 2.10.1: troubleshooting one engine container (status, log, the engine's own status commands, a shell inside it)
async function engineDiagSheet(p) {
  const name = p.manifest?.engine?.name || p.pack_id;
  const s = sheet({ title: L(`جزئیات «${name}»`, `“${name}” details`), wide: true,
    body: `<p class="muted">${L("در حال خواندن وضعیت از داخل کانتینر… (تا یک دقیقه)", "Reading the state inside the container… (up to a minute)")}</p>`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("بستن", "Close")}</button>` });
  let d;
  try { d = await api(`/api/scanners/containers/${encodeURIComponent(p.pack_id)}/diag`); }
  catch (err) { s.el.querySelector(".sheet-body").innerHTML = `<div class="banner err">${ic("alert")}<div class="b-body"><div class="b-text">${esc(err.message)}</div></div></div>`; return; }
  const pre = (t) => `<pre class="mono small" dir="ltr" style="white-space:pre-wrap;max-height:260px;overflow:auto;background:var(--surface-2);padding:8px;border-radius:8px">${esc(t || "")}</pre>`;
  const h = d.health || {};
  const web = d.declared?.web;
  const net = (d.network || []).filter((n) => n !== "lo");
  s.el.querySelector(".sheet-body").innerHTML = `
    <div class="row wrap" style="gap:8px;margin-bottom:10px">${h.healthy ? stateChip("ok", L("سالم", "Healthy")) : stateChip("err", L("آماده نیست", "Not ready"))}
      ${stateChip(d.status === "Running" ? "ok" : "warn", esc(d.status || ""))}${net.length ? stateChip("err", L("کارت شبکه دارد!", "Has a network card!")) : stateChip("ok", L("بدون شبکه", "No network"))}</div>
    <div class="item-sub">${esc(said(h.message))}</div>
    <div class="item-sub">${L("کانتینر", "Container")} <span class="mono">${esc(d.name)}</span> · ${L("سریال", "Serial")} ${num(d.serial)} · ${L("رم", "RAM")} ${num(d.memory_mb)} MB / ${esc(d.limits?.["limits.memory"] || "")} · CPU ${esc(String(d.cpu_seconds))} s · ${L("پردازه", "processes")} ${num(d.processes)}</div>
    ${web ? `<div class="item-sub">${ic("globe", "ic-sm")} ${L(`این آنتی‌ویروس رابط وب دارد (${esc(web.scheme)}://…:${esc(String(web.port))}${esc(web.path || "/")}). این رابط از بیرون باز نمی‌شود، چون کانتینر عمداً هیچ کارت شبکه‌ای ندارد؛ کارهای لازم با دستورهای وضعیت همین صفحه و ترمینال داخل کانتینر انجام می‌شود.`, `This engine has a web UI (${esc(web.scheme)}://…:${esc(String(web.port))}${esc(web.path || "/")}). It cannot be opened from outside, because the container deliberately has no network card; use the status commands on this page and the terminal inside the container.`)}</div>` : ""}
    <div class="section-title" style="margin-top:14px">${L("دستورهای وضعیت", "Status commands")}${d.own_commands ? ` <span class="chip">${L("فهرست خودتان", "your own list")}</span>` : ""}</div>
    ${(d.commands || []).map((c) => `<div class="item-sub mono" dir="ltr">$ ${esc(c.command)} ${c.rc ? `<span style="color:var(--warn)">(rc ${c.rc})</span>` : ""}</div>${pre(c.output)}`).join("") || `<p class="muted small">${L("دستوری تعریف نشده.", "No command defined.")}</p>`}
    <div class="section-title" style="margin-top:14px">${LM("سرویس رابط کیوسک (kmav-shim)", "Kiosk adapter service (kmav-shim)")}</div>${pre(d.shim?.output)}
    <div class="section-title" style="margin-top:14px">${L("۲۰۰ خط آخر گزارش داخل کانتینر", "Last 200 log lines inside the container")}</div>${pre(d.journal?.output)}`;
}
function engineShell(p) { shellReauthSheet(p.pack_id); }
async function engineAdminSettingsSheet(p) {
  const name = p.manifest?.engine?.name || p.pack_id;
  const cur = await api(`/api/scanners/containers/${encodeURIComponent(p.pack_id)}/settings`).catch(() => ({}));
  const w = cur.web || {};
  const s = sheet({ title: L(`دستورهای وضعیت و رابط وب «${name}»`, `“${name}” status commands and web UI`),
    body: `<p class="muted">${L("اینجا فقط تعیین می‌کنید مدیر چه چیزی از داخل کانتینر ببیند؛ روی نحوه بررسی فایل‌ها و آنتی‌ویروس‌های دیگر هیچ اثری ندارد. خالی گذاشتن یعنی همان چیزی که سازنده بسته تعریف کرده.", "This only sets what an administrator sees inside the container; it never changes how files are checked or any other engine. Leave it empty for what the engine's recipe declares.")}</p>
      ${field(L("دستورهای وضعیت (هر خط یک دستور، حداکثر ۱۲)", "Status commands (one per line, at most 12)"), `<textarea class="input ltr mono" id="ea-diag" rows="6">${esc((cur.diag || []).join("\n"))}</textarea>`)}
      <label class="check"><input type="checkbox" id="ea-web-on" ${w.port ? (w.enabled ? "checked" : "") : ""}/> ${L("این آنتی‌ویروس رابط وب دارد", "This engine has a web UI")}</label>
      <div class="row wrap" style="gap:8px">${field(L("پروتکل", "Scheme"), `<select class="input" id="ea-web-scheme"><option value="https" ${w.scheme !== "http" ? "selected" : ""}>https</option><option value="http" ${w.scheme === "http" ? "selected" : ""}>http</option></select>`)}
        ${field(L("پورت داخل کانتینر", "Port inside the container"), `<input class="input ltr" id="ea-web-port" inputmode="numeric" value="${esc(String(w.port || ""))}"/>`)}
        ${field(L("مسیر", "Path"), `<input class="input ltr" id="ea-web-path" value="${esc(w.path || "/")}"/>`)}</div>
      <div class="missing-line hidden" id="ea-err" role="alert"></div>`,
    foot: `<button type="button" class="btn btn-quiet" id="ea-reset">${L("برگشت به تعریف سازنده", "Back to the recipe's definition")}</button><button type="button" class="btn btn-primary" id="ea-save">${L("ذخیره", "Save")}</button>` });
  const save = (body) => busy($("#ea-save", s.el), L("در حال ذخیره…", "Saving…"), async () => {
    try { await api(`/api/scanners/containers/${encodeURIComponent(p.pack_id)}/settings`, { method: "PUT", json: body }); s.close(); toast(L("ذخیره شد.", "Saved."), "ok"); }
    catch (err) { const e = $("#ea-err", s.el); e.textContent = err.message; e.classList.remove("hidden"); }
  });
  $("#ea-reset", s.el).addEventListener("click", () => save({ diag: null, web: null }));
  $("#ea-save", s.el).addEventListener("click", () => {
    const lines = val("ea-diag").split("\n").map((x) => x.trim()).filter(Boolean);
    const port = Number(val("ea-web-port"));
    save({ diag: lines.length ? lines : null, web: port ? { enabled: $("#ea-web-on", s.el).checked, port, scheme: val("ea-web-scheme"), path: val("ea-web-path") || "/" } : null });
  });
}
// 2.10.1: one tidy list. Each engine is one row (name, state, one short line, at most one problem with one fix);
// the technical details open in a sheet; container engines are the same row (their actions are in its ⋯ menu).
function enginePackOf(e, ctr) {
  const pid = e.engine_type === "pack" ? (e.config?.pack_id || e.runtime?.source_detail) : "";
  return pid ? (ctr?.packs || []).find((p) => p.pack_id === pid) || null : null;
}
function engineWhere(e, p) {
  const r = e.runtime || {};
  if (p || r.runtime === "container") return L("در کانتینر جدا", "In a container");
  if (r.runtime === "network") return L("سرور شبکه", "Network server");
  return L("روی همین دستگاه", "On this machine");
}
function engineProblem(e, p) {
  // the one thing to fix, most important first: [text, button-html]
  if (p && !p.verified) return [L("امضای بسته این آنتی‌ویروس نامعتبر است؛ فایل‌ها با آن بررسی نمی‌شوند.", "This engine's bundle signature is invalid; files are not checked with it."), ""];
  if (e.runtime?.source === "pack" && e.runtime && !e.runtime.verified) return [L(`این بسته آنتی‌ویروس قابل استفاده نیست: ${said(e.runtime.message)}`, `This Engine Pack cannot be used: ${said(e.runtime.message)}`), ""];
  if (!e.enabled) return null;
  if (esetNeedsExclusion(e)) return [engineHealthText(e), `<button type="button" class="btn btn-secondary btn-sm" data-eset-ex="${e.id}">${ic("shield", "ic-sm")}<span>${LM("مستثنا کردن محل کار کیوسک", "Exclude the kiosk work area")}</span></button>`];
  if (e.update?.last_result?.code === "cdn_blocked" && !e.update?.last_result?.ok && e.update?.source === "vendor") return [cdnBlockedText(e.update.last_result.until), `<button type="button" class="btn btn-secondary btn-sm" data-eng-src="${e.id}">${ic("download", "ic-sm")}<span>${L("منبع به‌روزرسانی…", "Update source…")}</span></button>`];
  if (isStale(e)) return [engineHealthText(e), `<button type="button" class="btn btn-secondary btn-sm" data-eng-upd="${e.id}">${ic("refresh", "ic-sm")}<span>${L("به‌روزرسانی بانک ویروس", "Update database")}</span></button>`];
  if (e.last_health_message && e.last_health_status !== "healthy") return [engineHealthText(e), `<button type="button" class="btn btn-secondary btn-sm" data-eng-chk="${e.id}">${ic("activity", "ic-sm")}<span>${L("بررسی دوباره", "Check again")}</span></button>`];
  if (p && !p.running) return [L("کانتینر این آنتی‌ویروس متوقف است.", "This engine's container is stopped."), `<button type="button" class="btn btn-secondary btn-sm" data-ctr-start="${esc(p.pack_id)}">${ic("power", "ic-sm")}<span>${L("راه‌اندازی", "Start")}</span></button>`];
  return null;
}
function engineRow(e, p, presets) {
  const kind = e.enabled ? healthKind(e.last_health_status) || "neutral" : "neutral";
  const prob = engineProblem(e, p);
  const db = e.last_db_version || p?.manifest?.db?.version || "";
  const type = (presets.find((x) => x.engine_type === e.engine_type) || {})[S.lang === "fa" ? "label_fa" : "label"] || "";
  return `<div class="item" data-eng-row="${e.id}" style="cursor:pointer">
    <span class="item-icon ${kind}">${ic(p ? "package" : "bug", "ic-sm")}</span>
    <div class="grow" style="min-width:0">
      <div class="row wrap"><span class="item-title">${esc(e.name)}</span>
        ${e.enabled ? stateChip(healthKind(e.last_health_status), healthLabel(e.last_health_status)) : stateChip("", L("خاموش", "Off"))}
        ${e.required ? "" : stateChip("", L("مشورتی", "Advisory"))}</div>
      <div class="item-sub">${esc(engineWhere(e, p))}${type && !p ? ` · ${esc(type)}` : ""} · ${L("بانک ویروس", "Database")} <span class="mono">${esc(db || "—")}</span>${e.last_db_updated_at ? ` · ${esc(when(e.last_db_updated_at))}` : ""}</div>
      ${prob ? `<div class="item-sub" style="color:var(--warn)">${ic("alert", "ic-sm")} ${esc(prob[0])}</div>${prob[1] ? `<div class="row wrap" style="margin-top:6px;gap:8px">${prob[1]}</div>` : ""}` : ""}
    </div>
    <span class="item-end">${manageBtn(`data-eng="${e.id}"`)}</span></div>`;
}
function orphanPackRow(p) {
  const m = p.manifest || {};
  return `<div class="item"><span class="item-icon ${p.running ? "ok" : "warn"}">${ic("package", "ic-sm")}</span><div class="grow" style="min-width:0">
    <div class="row wrap"><span class="item-title">${esc(m.engine?.name || p.pack_id)}</span>${!p.verified ? stateChip("err", L("امضا نامعتبر", "Signature invalid")) : p.running ? stateChip("ok", L("در حال اجرا", "Running")) : stateChip("warn", L("متوقف", "Stopped"))}</div>
    <div class="item-sub">${L("در کانتینر جدا", "In a container")} · ${L("بانک ویروس", "Database")} <span class="mono">${esc(m.db?.version || "—")}</span></div></div>
    <span class="item-end">${manageBtn(`data-ctr="${esc(p.pack_id)}"`)}</span></div>`;
}
function engineDetailsSheet(e, p) {
  const m = p?.manifest || {}, cur = p?.container || {};
  const row = (k, v) => v ? `<div class="row" style="justify-content:space-between;gap:12px;padding:6px 0;border-bottom:1px solid var(--border)"><span class="muted">${k}</span><span style="text-align:end">${v}</span></div>` : "";
  const r = e.runtime || {};
  const src = (e.update?.sources || []).length > 1 ? esc((UPDATE_SOURCES(e.engine_type)[e.update.source] || [e.update.source])[0]) : "";
  const s = sheet({ title: e.name, body: `
    ${row(L("وضعیت", "State"), e.enabled ? `${stateChip(healthKind(e.last_health_status), healthLabel(e.last_health_status))}` : stateChip("", L("خاموش", "Off")))}
    ${row(L("نقش", "Role"), e.required ? L("الزامی: تا سالم نباشد انتقال انجام نمی‌شود", "Required: no transfer until it is healthy") : L("مشورتی: نتیجه‌اش ثبت می‌شود ولی جلوی انتقال را نمی‌گیرد", "Advisory: its result is recorded but does not block"))}
    ${row(L("محل اجرا", "Runs"), esc(engineWhere(e, p)))}
    ${row(L("نسخه", "Version"), esc(r.version || m.engine?.version || ""))}
    ${row(L("بانک ویروس", "Database"), `<span class="mono">${esc(e.last_db_version || m.db?.version || "—")}</span>${e.last_db_updated_at ? ` · ${esc(when(e.last_db_updated_at))}` : ""}`)}
    ${row(L("منبع به‌روزرسانی", "Update source"), src + (e.update?.last_pack ? ` · «${esc(e.update.last_pack.label || "")}»` : ""))}
    ${p ? row(L("بسته کانتینر", "Container bundle"), `${L("سریال", "serial")} ${num(m.serial)} · ${L("رم", "RAM")} ${num(cur.memory_mb || 0)} / ${num(cur.limit_mb || m.resources?.memory_mb || 0)} MB`) : ""}
    ${p?.previous ? row(L("نسخه قبلی", "Previous version"), L(`سریال ${num(p.previous.serial)} برای برگشت نگه داشته شده`, `serial ${p.previous.serial} kept for rollback`)) : ""}
    <div style="margin-top:10px">${engineRuntimeLine(e)}</div>
    ${e.last_health_message ? `<p class="small muted" style="margin-top:10px">${esc(engineHealthText(e))}</p>` : ""}`,
    foot: `${p ? `<button type="button" class="btn btn-secondary" id="ed-diag">${ic("activity")}<span>${L("عیب‌یابی کانتینر", "Troubleshoot the container")}</span></button>` : ""}<button type="button" class="btn btn-secondary" id="ed-set" data-eng-edit="${e.id}">${ic("sliders")}<span>${L("تنظیمات", "Settings")}</span></button><button type="button" class="btn btn-primary" data-close>${L("بستن", "Close")}</button>` });
  const d = $("#ed-diag", s.el); if (d) d.addEventListener("click", () => { s.close(); engineDiagSheet(p); });
  $("#ed-set", s.el).addEventListener("click", () => { s.close(); engineSheet(e); });
}
function containerMenuItems(p) {
  return [
    { label: L("جزئیات و عیب‌یابی کانتینر", "Container details and troubleshooting"), icon: "activity", run: () => engineDiagSheet(p) },
    { label: L("ترمینال داخل کانتینر", "Terminal inside the container"), icon: "terminal", run: () => engineShell(p) },
    { label: L("دستورهای وضعیت و رابط وب…", "Status commands and web UI…"), icon: "sliders", run: () => engineAdminSettingsSheet(p) },
    { label: L("راه‌اندازی دوباره کانتینر", "Restart the container"), icon: "refresh", run: () => containerAction(p, "restart") },
    ...(p.previous ? [{ label: L("برگشت به نسخه قبلی", "Go back to the previous version"), icon: "undo", run: () => containerAction(p, "rollback") }] : []),
    ...(p.running ? [{ label: L("توقف کانتینر", "Stop the container"), icon: "power", run: () => containerAction(p, "stop") }] : [{ label: L("راه‌اندازی کانتینر", "Start the container"), icon: "power", run: () => containerAction(p, "start") }]),
  ];
}
PAGES.engines = async (box) => {
  const [presets, engines, res, ctr] = await Promise.all([api("/api/scanners/presets"), api("/api/scanners"), api("/api/scanners/resources").catch(() => null), api("/api/scanners/containers").catch(() => null)]);
  S.cache.presets = presets;
  const active = engines.filter((e) => e.enabled);
  const healthy = active.filter((e) => e.last_health_status === "healthy");
  const packOf = (e) => enginePackOf(e, ctr);
  const used = new Set(engines.map((e) => packOf(e)?.pack_id).filter(Boolean));
  const orphans = (ctr?.packs || []).filter((p) => p.manifest && !used.has(p.pack_id));
  box.innerHTML = `${pageHead(L("آنتی‌ویروس‌ها", "Antivirus engines"), L("هر فایل پیش از انتقال با همه آنتی‌ویروس‌های روشن بررسی می‌شود. روی هر ردیف بزنید تا جزئیاتش را ببینید؛ کارها در منوی ⋯ هستند.", "Every file is checked by every active engine before transfer. Tap a row for its details; actions are in its ⋯ menu."),
    `<button type="button" class="btn btn-secondary" id="ctr-upload">${ic("arrow-up")}<span>${L("نصب بسته (.kmavengine)", "Install a bundle (.kmavengine)")}</span></button><button type="button" class="btn btn-primary" id="add-engine">${ic("plus")}<span>${L("افزودن آنتی‌ویروس", "Add engine")}</span></button>`)}
    ${active.length && healthy.length < active.length ? `<div class="banner warn" style="margin-bottom:16px">${ic("alert")}<div class="b-body"><div class="b-title">${L(`${num(active.length - healthy.length)} آنتی‌ویروس آماده نیست؛ انتقال‌ها متوقف می‌مانند`, `${active.length - healthy.length} engine(s) not healthy; transfers wait`)}</div><div class="b-text">${L("کنار هر آنتی‌ویروسِ ناآماده، علت و دکمه رفع آن آمده است.", "Each engine that is not ready shows why, with a button to fix it.")}</div></div></div>` : ""}
    ${res && res.over ? memoryBanner(res) : ""}
    ${ctr && !ctr.helper_ok && ctr.packs.length ? `<div class="banner warn" id="eng-nohelper" style="margin-bottom:16px">${ic("alert")}<div class="b-body"><div class="b-title">${L("وضعیت کانتینرها معلوم نیست", "The state of the containers is unknown")}</div><div class="b-text">${L("برنامه کمکی سیستم جواب نمی‌دهد، پس روشن یا خاموش بودن کانتینرها دیده نمی‌شود و کارهای کانتینر هم انجام نمی‌شود. در «سیستم و شبکه › سرویس‌ها» سرویس kiosk-mav-helper را ببینید یا دستگاه را راه‌اندازی مجدد کنید.", "The system helper does not answer, so this page cannot see whether the containers run and container actions do not work. Check the kiosk-mav-helper service under “System & network › Services” or restart the device.")}</div></div></div>` : ""}
    ${engines.length ? `<div class="group">${engines.map((e) => engineRow(e, packOf(e), presets)).join("")}${orphans.map(orphanPackRow).join("")}</div>`
    : `<div class="card">${emptyState("bug", L("هنوز آنتی‌ویروسی اضافه نشده", "No engine yet"), L("تا آنتی‌ویروسی اضافه نشود، هیچ انتقالی انجام نمی‌شود.", "No transfer can run without an engine."), `<button type="button" class="btn btn-primary" id="add-engine-2">${ic("plus")}<span>${L("افزودن آنتی‌ویروس", "Add engine")}</span></button>`)}</div>`}
    <p class="muted small" style="margin-top:12px">${active.length ? L(`${num(healthy.length)} از ${num(active.length)} آنتی‌ویروس روشن آماده است.`, `${healthy.length} of ${active.length} active engines ready.`) : ""}${res && !res.over && res.total_mb ? ` ${L(`رم آزاد برای آنتی‌ویروس‌ها کافی است (${num(Math.round(res.engines_mb / 1024 * 10) / 10)} از ${num(Math.round(res.available_mb / 1024 * 10) / 10)} گیگابایت).`, `Enough memory for the engines (${Math.round(res.engines_mb / 1024 * 10) / 10} of ${Math.round(res.available_mb / 1024 * 10) / 10} GB).`)}` : ""}${ctr && !ctr.incus ? ` ${L("Incus نصب نیست؛ آنتی‌ویروس کانتینری نمی‌شود نصب کرد.", "Incus is not installed; engine containers cannot be installed.")}` : ""}</p>`;
  const cu = $("#ctr-upload", box); if (cu) cu.addEventListener("click", () => engineBundleSheet());
  $$("[data-ctr]", box).forEach((b) => b.addEventListener("click", () => {
    const p = (ctr?.packs || []).find((x) => x.pack_id === b.dataset.ctr);
    menu(b, [
      { label: L("آزمایش با فایل EICAR", "Test with EICAR"), icon: "flask", run: () => containerAction(p, "selftest") },
      "-", ...containerMenuItems(p),
      "-", { label: L("حذف", "Remove"), icon: "trash", danger: true, run: () => containerAction(p, "remove") },
    ]);
  }));
  $("#add-engine").addEventListener("click", () => engineSheet());
  const a2 = $("#add-engine-2"); if (a2) a2.addEventListener("click", () => engineSheet());
  const byId = (v) => engines.find((x) => x.id === Number(v));
  $$("[data-eng-src]", box).forEach((b) => b.addEventListener("click", (ev) => { ev.stopPropagation(); updateSourceSheet(byId(b.dataset.engSrc)); }));
  $$("[data-eset-ex]", box).forEach((b) => b.addEventListener("click", (ev) => { ev.stopPropagation(); esetExclusions(byId(b.dataset.esetEx)); }));
  $$("[data-eng-upd]", box).forEach((b) => b.addEventListener("click", (ev) => { ev.stopPropagation(); engineAction(byId(b.dataset.engUpd), "update-db"); }));
  $$("[data-eng-chk]", box).forEach((b) => b.addEventListener("click", (ev) => { ev.stopPropagation(); engineAction(byId(b.dataset.engChk), "health"); }));
  $$("[data-ctr-start]", box).forEach((b) => b.addEventListener("click", (ev) => { ev.stopPropagation(); containerAction((ctr?.packs || []).find((x) => x.pack_id === b.dataset.ctrStart), "start"); }));
  $$("[data-eng-row]", box).forEach((r) => r.addEventListener("click", (ev) => {
    if (ev.target.closest("button, a, input")) return;
    const e = byId(r.dataset.engRow);
    engineDetailsSheet(e, packOf(e));
  }));
  $$("[data-eng]", box).forEach((b) => b.addEventListener("click", (ev) => {
    ev.stopPropagation();
    const e = byId(b.dataset.eng);
    const p = packOf(e);
    const toggle = { label: e.enabled ? L("خاموش کردن", "Turn off") : L("روشن کردن", "Turn on"), icon: "power", run: async () => {
      try { await withPending(L("در حال ذخیره…", "Saving…"), () => api(`/api/scanners/${e.id}`, { method: "PUT", json: { enabled: !e.enabled } })); toast(e.enabled ? L("آنتی‌ویروس خاموش شد.", "Engine turned off.") : L("آنتی‌ویروس روشن شد.", "Engine turned on."), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
    } };
    const del = p ? { label: L("حذف (همراه کانتینر)", "Delete (with its container)"), icon: "trash", danger: true, run: () => containerAction(p, "remove") }
      : { label: L("حذف", "Delete"), icon: "trash", danger: true, run: async () => {
        if (!(await confirmSheet({ title: L(`«${e.name}» حذف شود؟`, `Delete “${e.name}”?`), text: L("فایل‌ها دیگر با این آنتی‌ویروس بررسی نمی‌شوند.", "Files will no longer be checked by this engine."), confirm: L("حذف آنتی‌ویروس", "Delete engine"), danger: true }))) return;
        try { await api(`/api/scanners/${e.id}`, { method: "DELETE" }); toast(L("آنتی‌ویروس حذف شد.", "Engine deleted."), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
      } };
    menu(b, [
      { label: L("جزئیات", "Details"), icon: "info", run: () => engineDetailsSheet(e, p) },
      { label: L("بررسی سلامت", "Check health"), icon: "activity", run: () => engineAction(e, "health") },
      { label: L("آزمایش با فایل EICAR", "Test with EICAR"), icon: "flask", run: () => (p ? containerAction(p, "selftest") : engineAction(e, "selftest")) },
      ...(p ? [] : ["-", { label: L("به‌روزرسانی بانک ویروس", "Update database"), icon: "refresh", run: () => engineAction(e, "update-db") },
        ...((e.update?.sources || []).length > 1 ? [{ label: L("منبع به‌روزرسانی…", "Update source…"), icon: "download", run: () => updateSourceSheet(e) }] : []),
        ...(e.runtime?.db_slots?.can_rollback ? [{ label: L("برگشت به بانک ویروس قبلی", "Use the previous database"), icon: "undo", run: () => rollbackDb(e) }] : [])]),
      ...(p ? ["-", ...containerMenuItems(p)] : []),
      "-",
      { label: L("تنظیمات", "Settings"), icon: "sliders", run: () => engineSheet(e) },
      ...(e.engine_type === "eset" ? [{ label: LM("مستثنا کردن محل کار کیوسک از محافظت بلادرنگ ESET", "Exclude the kiosk work area from ESET real-time protection"), icon: "shield", run: () => esetExclusions(e) }] : []),
      toggle,
      "-",
      del,
    ]);
  }));
};
async function engineAction(e, kind) {
  const labels = { health: L("در حال بررسی سلامت…", "Checking health…"), "update-db": L("در حال به‌روزرسانی بانک ویروس…", "Updating database…"), selftest: L("در حال آزمایش…", "Testing…") };
  const s = sheet({ title: e.name, body: loadingBlock(kind === "update-db" ? "connecting" : "solving", labels[kind]) });
  try {
    const r = await api(`/api/scanners/${e.id}/${kind}`, { method: "POST" });
    let body;
    if (kind === "selftest") {
      body = `<div class="banner ${r.passed ? "ok" : "err"}">${ic(r.passed ? "check" : "octagon")}<div class="b-body"><div class="b-title">${r.passed ? L("آزمایش موفق بود", "The test passed") : L("آزمایش رد شد", "The test failed")}</div>
        <div class="b-text">${r.passed ? L("فایل سالم، سالم شناخته شد و فایل آزمایشی ویروس (EICAR) هم شناخته شد.", "The clean file passed and the EICAR test file was caught.") : L("آنتی‌ویروس فایل آزمایشی را درست تشخیص نداد؛ به نتیجه‌اش نمی‌شود اعتماد کرد.", "The engine did not classify the test file correctly.")}</div></div></div>
        <dl class="kv"><dt>${L("سلامت", "Health")}</dt><dd>${esc(healthLabel(r.health?.status))} · ${esc(engineHealthText({ last_health_message: r.health?.message }))}</dd>
        <dt>${L("فایل سالم", "Clean file")}</dt><dd>${esc(ftEngLabel(r.clean_test?.verdict))} (${num(r.clean_test?.duration_ms)} ms)</dd>
        <dt>EICAR</dt><dd>${esc(ftEngLabel(r.eicar_test?.verdict))} <span class="mono">${esc(r.eicar_test?.threat_name || "")}</span> (${num(r.eicar_test?.duration_ms)} ms)</dd></dl>`;
    } else if (kind === "update-db") {
      // 2.3.3: four outcomes, each with its own title: updated; refused by the ClamAV CDN; the run failed;
      // the run worked but the engine is still not healthy (e.g. the source itself has an old database).
      const blocked = r.code === "cdn_blocked" || r.code === "mirror_refused" || r.code === "rolled_back" || r.code === "config_error";
      const ran = r.ran !== undefined ? r.ran : r.ok;
      const title = r.ok ? L("بانک ویروس به‌روز شد", "Database updated")
        : r.code === "cdn_blocked" ? LM("سرورهای ClamAV به این کیوسک به‌روزرسانی نمی‌دهند", "The ClamAV servers refuse the download")
        : r.code === "mirror_refused" ? L("سرور به‌روزرسانی داخلی سازمان درخواست را رد کرد", "The company mirror refused the request")
        : r.code === "rolled_back" ? L("بانک ویروس جدید پذیرفته نشد و بانک ویروس قبلی سر جایش ماند", "The new database was refused; the previous one stays")
        : r.code === "config_error" ? L("به‌روزرسانی شروع نشد: freshclam فایل تنظیماتش را نخواند", "The update did not start: freshclam could not read its settings file")
        : ran ? L("به‌روزرسانی انجام شد ولی آنتی‌ویروس هنوز آماده نیست", "The update ran but the engine is still not healthy")
        : L("به‌روزرسانی انجام نشد", "Update failed");
      const text = r.code === "cdn_blocked" ? cdnBlockedText(r.cooldown_until)
        : r.code === "mirror_refused" ? LM("سرور به‌روزرسانی داخلی سازمان درخواست را رد کرد (پاسخ HTTP 403 یا 429). نشانی آن سرور و اجازه دسترسی این کیوسک به آن را بررسی کنید.", "The company mirror answered HTTP 403 or 429. Check the mirror address and that this kiosk may reach it.")
        : r.code === "rolled_back" ? L(`بانک ویروس جدید در آزمایش رد شد (فایلش خراب بود، ClamAV نتوانست آن را بخواند، یا فایل آزمایشی ویروس EICAR را نشناخت). برای همین ClamAV خودکار با بانک ویروس قبلی کار می‌کند و اسکن‌ها بدون وقفه ادامه دارند. علت:  ${Stringsaid((r.message || "").replace(/^.*علت:\s*/, ""))}`, `The new database failed its test (a damaged file, ClamAV did not load it, or it missed the EICAR test file), so ClamAV stayed on the previous database and scanning goes on. Reason: ${String(r.output || "").match(/KMAV-ROLLED-BACK (.*)/)?.[1] || ""}`)
        : r.code === "config_error" ? L(`برنامه دانلود بانک ویروس (freshclam) نتوانست فایل تنظیماتی را که Kiosk-MAV برایش ساخته بود بخواند، پس چیزی دانلود نشد. بانک ویروس فعلی سر جایش است و بررسی فایل‌ها ادامه دارد. راه حل در راهنما، بخش «مشکلات رایج»، آمده است؛ اگر حل نشد «خروجی کامل» را برای پشتیبانی بفرستید. علت: ${configErrorReason(r.output)}`, `freshclam could not read the settings file Kiosk-MAV made for it, so nothing was downloaded. The current database stays and scanning goes on. The guide’s “Common problems” section has the fix; if it does not help, send the “Full output” to support. Reason: ${configErrorReason(r.output)}`)
        : ran && !r.ok ? engineHealthText({ last_health_message: r.health?.message || "" }) : said(r.message);
      body = `<div class="banner ${r.ok ? "ok" : blocked || ran ? "warn" : "err"}">${ic(r.ok ? "check" : blocked || ran ? "alert" : "octagon")}<div class="b-body"><div class="b-title">${title}</div><div class="b-text">${esc(text)}</div></div></div>
        ${!r.ok && (e.update?.sources || []).length > 1 ? `<div style="margin:12px 0"><button type="button" class="btn btn-secondary" id="ea-src">${ic("download")}<span>${L("منبع به‌روزرسانی…", "Update source…")}</span></button></div>` : ""}
        <dl class="kv"><dt>${L("نسخه", "Version")}</dt><dd class="mono">${esc(r.last_db_version || "—")}</dd><dt>${L("زمان", "Time")}</dt><dd>${esc(when(r.last_db_updated_at))}</dd></dl>
        ${r.output ? `<details><summary class="muted small" style="cursor:pointer">${L("خروجی کامل", "Full output")}</summary><pre class="pre" style="margin-top:8px">${esc(r.output)}</pre></details>` : ""}`;
    } else {
      const st = r.status || r.last_health_status;
      body = `<div class="banner ${healthKind(st) || "info"}">${ic(st === "healthy" ? "check" : "alert")}<div class="b-body"><div class="b-title">${healthLabel(st)}</div><div class="b-text">${esc(engineHealthText({ last_health_message: r.message || r.last_health_message || "" }))}</div></div></div>`;
    }
    $(".sheet-body", s.el).innerHTML = body;
    const srcBtn = $("#ea-src", s.el);
    if (srcBtn) srcBtn.addEventListener("click", () => { s.close(); updateSourceSheet(e); });
    drawPage();
  } catch (err) { $(".sheet-body", s.el).innerHTML = errorBlock(err); }
}
// 2.8.1: the reason line the update helper prints when freshclam cannot read its settings file
function configErrorReason(output) { return String(output || "").match(/KMAV-FC-CONFIG (.*)/)?.[1] || ""; }
// 2.9.2: the console source is the vendor's own management server: Kaspersky Security Center or ESET PROTECT
const UPDATE_SOURCES = (type) => ({
  vendor: [L("سرورهای سازنده", "Vendor servers"), LM("کیوسک از راه اینترنت، مستقیم از سرورهای ClamAV، کسپرسکی یا ESET به‌روز می‌شود، پس باید به اینترنت دسترسی داشته باشد. سرورهای ClamAV به نشانی‌های ایران و چند کشور دیگر سرویس نمی‌دهند؛ در این کشورها «سرور داخلی سازمان» یا «بسته آفلاین» را انتخاب کنید.", "The kiosk updates straight from ClamAV's, Kaspersky's or ESET's servers. The kiosk needs internet access. The ClamAV servers block Iran and some other countries; there, choose a company mirror or an offline package.")],
  mirror: [L("سرور به‌روزرسانی داخلی سازمان (آینه)", "Company mirror"), L("سروری در شبکه خود سازمان که یک نسخه از به‌روزرسانی‌های آنتی‌ویروس‌ها را نگه می‌دارد (مثلاً آینه ClamAV، پوشه به‌روزرسانی کسپرسکی روی یک وب‌سرور داخلی، یا آینه ESET ساخته‌شده با ESET Mirror Tool).", "An internal server that keeps a copy of the databases (for example a ClamAV mirror, a Kaspersky update folder on an internal web server or an ESET Mirror Tool mirror).")],
  console: type === "eset"
    ? [L("کنسول مدیریت ESET (ESET PROTECT)", "ESET PROTECT"), LM("ESET طبق سیاست سرور ESET PROTECT که کیوسک در آن ثبت شده به‌روز می‌شود. Kiosk-MAV فقط تنظیم سرور به‌روزرسانی‌ای را که خودش عوض کرده بود به حالت قبل ESET برمی‌گرداند.", "ESET updates as the policy of the ESET PROTECT server this kiosk is registered with says. Kiosk-MAV only gives back the update server setting it had changed.")]
    : [L("کنسول مدیریت کسپرسکی (KSC)", "Kaspersky Security Center (KSC)"), LM("کیوسک به‌روزرسانی را از سرور مدیریت کسپرسکی (Kaspersky Security Center) می‌گیرد که در آن ثبت شده است.", "Updates come from the Kaspersky Security Center administration server this kiosk is registered with.")],
  offline: [L("بسته آفلاین", "Offline package"), L("برای شبکه‌ای که اینترنت ندارد: بسته‌ای را که با ابزار kiosk-mav-avpack ساخته و با کلید سازمان امضا شده همین‌جا بارگذاری کنید؛ یا برای ClamAV، فایل‌های رسمی main.cvd و daily.cvd و bytecode.cvd را.", "For networks without internet: upload a package built with kiosk-mav-avpack and signed with the organisation's key or, for ClamAV, the official main.cvd, daily.cvd and bytecode.cvd files.")],
  central: [L("از مدیریت متمرکز", "From central management"), LM("کیوسک بسته امضاشده را خودش از سرور مدیریت متمرکز می‌گیرد؛ کافی است بسته یک بار روی آن سرور گذاشته شود.", "The kiosk fetches the same signed package from the central management server itself; publish it once on the server.")],
});
async function uploadForm(url, file) {
  const fd = new FormData();
  fd.append("file", file);
  return sendFile(url, fd);
}
function updateSourceSheet(e) {
  const u = e.update || {};
  const SRC = UPDATE_SOURCES(e.engine_type);
  const lastPack = u.last_pack ? L(`آخرین بسته: «${u.last_pack.label}»، ساخته‌شده در ${when(u.last_pack.created_at)}، نصب‌شده در ${when(u.last_pack.applied_at)}، با کلید ${u.last_pack.key_id}`, `Last package: “${u.last_pack.label}” built ${when(u.last_pack.created_at)}, applied ${when(u.last_pack.applied_at)}, key ${u.last_pack.key_id}`) : "";
  const s = sheet({
    title: L(`منبع به‌روزرسانی «${e.name}»`, `Update source for “${e.name}”`), wide: true,
    body: `<div class="choices" role="radiogroup" id="us-src">${u.sources.map((k) => `
        <button type="button" class="choice" role="radio" data-src="${k}" aria-checked="${u.source === k}"><span class="c-icon">${ic({ vendor: "globe", mirror: "server", console: "dashboard", offline: "package", central: "link" }[k] || "download")}</span>
          <span><span class="c-title">${esc(SRC[k][0])}</span><span class="c-text" style="display:block">${esc(SRC[k][1])}</span></span></button>`).join("")}</div>
      <div id="us-mirror" class="stack" style="margin-top:16px">${field(L("نشانی سرور داخلی (آینه)", "Mirror address"), `<input class="input ltr" id="us-url" maxlength="512" value="${esc(u.mirror_url || "")}" placeholder="${{ kesl: "http://ksc.corp.local/kesl-updates", eset: "http://av-mirror.corp.local/mirror/eset_upd/LinuxServer" }[e.engine_type] || "http://av-mirror.corp.local/clamav"}" />`,
        e.engine_type === "eset" ? L("نشانی کامل پوشه LinuxServer روی وب‌سرور داخلی که خروجی ESET Mirror Tool را منتشر می‌کند (با --updateServer http://update.eset.com/eset_upd/serverlinux)، یا نشانی ESET Bridge. ESET برای لینوکس فقط از HTTP به‌روز می‌شود.", "The full address of the LinuxServer folder on the internal web server that publishes ESET Mirror Tool output (made with --updateServer http://update.eset.com/eset_upd/serverlinux), or an ESET Bridge address. ESET for Linux updates over HTTP only.")
        : e.engine_type === "kesl" ? L("پوشه به‌روزرسانی کسپرسکی که روی یک وب‌سرور داخلی گذاشته شده است (مثلاً خروجی Kaspersky Update Utility).", "A Kaspersky update folder published on an internal web server (for example Kaspersky Update Utility output).")
          : L("سروری که فایل‌های main.cvd و daily.cvd و bytecode.cvd را در اختیار می‌گذارد (مثلاً با ابزار cvdupdate). نشانی باید با http یا https شروع شود.", "A server that publishes main.cvd, daily.cvd and bytecode.cvd (for example with cvdupdate). http or https only."))}</div>
      <div id="us-interval" style="margin-top:12px">${field(L("به‌روزرسانی خودکار هر چند ساعت", "Update automatically every (hours)"), `<input class="input ltr" id="us-hours" type="number" min="0" max="168" value="${num(u.interval_hours ?? 4, { useGrouping: false })}" style="max-width:140px" />`, L("۰ یعنی فقط با دکمه «به‌روزرسانی بانک ویروس».", "0 means only with the “Update database” button."))}</div>
      <div id="us-offline" class="stack" style="margin-top:16px">
        <div class="banner info">${ic("info")}<div class="b-body"><div class="b-text">${L("بسته را روی رایانه‌ای بسازید که به اینترنت یا سرور داخلی دسترسی دارد:", "Build it on a computer that can reach the internet or the mirror:")} <span class="mono ltr" style="display:block;margin-top:4px">kiosk-mav-avpack build --engine ${esc(e.engine_type)} --from ${{ kesl: "/srv/kesl-updates", eset: "/srv/mirror/eset_upd/LinuxServer" }[e.engine_type] || "/var/lib/clamav"} --key org.pem</span></div></div></div>
        ${field(L("فایل بسته (.kmavpack)", "Package file (.kmavpack)"), `<input class="input" type="file" id="us-file" accept=".kmavpack,application/x-tar" />`, L("بسته فقط وقتی نصب می‌شود که با کلید سازمان امضا شده باشد، هیچ فایلی در آن دست نخورده باشد و از بسته قبلی جدیدتر باشد.", "A package is applied only if it carries the organisation key's signature, no file was changed and it is newer than the previous one."))}
        <div><button type="button" class="btn btn-secondary" id="us-upload">${ic("download")}<span>${L("بارگذاری و نصب بسته", "Upload and apply package")}</span></button></div>
        ${u.accepts_cvd ? `<div class="card" style="padding:14px;margin-top:8px" id="us-cvd">
          <div class="c-title" style="font-weight:600">${L("یا: فایل‌های رسمی ClamAV (.cvd)، بدون کلید سازمان", "Or: the official ClamAV files (.cvd), no organisation key")}</div>
          <p class="muted small" style="margin:6px 0 10px">${L("فایل‌های main.cvd، daily.cvd و bytecode.cvd را از سرور داخلی سازمان (cvdupdate) یا از رایانه‌ای که به سرورهای ClamAV دسترسی دارد بیاورید (مثلاً روی فلش) و از رایانه خودتان در همین پنل بارگذاری کنید. هر فایل امضای دیجیتال سازنده (Cisco Talos) را دارد و پیش از نصب بررسی می‌شود. فایلی که از بانک ویروس فعلی قدیمی‌تر باشد، و فایل‌های .cld و .cud (که امضا ندارند) پذیرفته نمی‌شوند.", "Bring main.cvd, daily.cvd and bytecode.cvd from the company mirror (cvdupdate) or from a computer that can reach the ClamAV servers (for example on a USB stick, through the panel from your own computer). Each file carries Cisco Talos' digital signature, which is checked before install; a file older than the current database and .cld/.cud files (which are not signed) are refused.")}</p>
          ${field(L("فایل‌های .cvd", ".cvd files"), `<input class="input" type="file" id="us-cvd-files" multiple accept=".cvd" />`)}
          <div><button type="button" class="btn btn-secondary" id="us-cvd-upload">${ic("download")}<span>${L("بارگذاری و نصب فایل‌ها", "Upload and install files")}</span></button></div>
          ${u.last_cvd ? `<p class="muted small" style="margin-top:8px">${L("آخرین نصب", "Last install")}: ${esc((u.last_cvd.files || []).map((f) => `${f.file} v${f.version}`).join("، "))} (${esc(when(u.last_cvd.applied_at))})</p>` : ""}
        </div>` : ""}</div>
      <div id="us-central" style="margin-top:16px"><div class="banner info">${ic("link")}<div class="b-body"><div class="b-text">${u.central_url ? LM("کیوسک بسته را از این نشانی می‌گیرد:", "The kiosk fetches the package from:") + ` <span class="mono ltr" style="display:block;margin-top:4px;word-break:break-all">${esc(u.central_url)}</span>` : L("نشانی سرور مدیریت متمرکز هنوز وارد نشده است (تنظیمات › مدیریت متمرکز).", "The central management server is not set yet (Settings › Central management).")}</div></div></div></div>
      ${!u.trusted_keys ? `<div class="banner warn" id="us-nokey" style="margin-top:12px">${ic("key")}<div class="b-body"><div class="b-title">${L("کلید امضای سازمان هنوز تعریف نشده", "No organisation public key")}</div><div class="b-text">${LM("بسته‌های آفلاین و مرکزی فقط وقتی پذیرفته می‌شوند که با کلیدی امضا شده باشند که کیوسک به آن اعتماد دارد. برای امنیت، این کلید فقط روی خود کیوسک و در فایل config.yaml (fleet.trusted_public_keys) وارد می‌شود. کلید را با kiosk-mav-avpack keygen بسازید.", "Offline and central packages are accepted only with a trusted public key. For security it is set only on the kiosk itself, in config.yaml (fleet.trusted_public_keys). Make the key with kiosk-mav-avpack keygen.")}</div></div></div>` : ""}
      ${lastPack ? `<p class="muted small" style="margin-top:12px">${esc(lastPack)}</p>` : ""}
      ${u.last_result ? `<p class="muted small">${L("آخرین نتیجه", "Last result")}: ${esc(u.last_result.code === "cdn_blocked" ? cdnBlockedText(u.last_result.until) : said(u.last_result.message))} (${esc(when(u.last_result.at))})</p>` : ""}
      <div class="missing-line hidden" id="us-err" role="alert"></div>`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button>
           <button type="button" class="btn btn-secondary" id="us-save">${L("ذخیره", "Save")}</button>
           <button type="button" class="btn btn-primary" id="us-save-run">${ic("refresh")}<span>${L("ذخیره و به‌روزرسانی", "Save and update")}</span></button>`,
  });
  const pick = () => ($$("[data-src]", s.el).find((x) => x.getAttribute("aria-checked") === "true") || {}).dataset?.src || "vendor";
  const sync = () => {
    const src = pick();
    $("#us-mirror", s.el).classList.toggle("hidden", src !== "mirror");
    $("#us-interval", s.el).classList.toggle("hidden", !["mirror", "central"].includes(src));
    $("#us-offline", s.el).classList.toggle("hidden", src !== "offline");
    $("#us-central", s.el).classList.toggle("hidden", src !== "central");
    $("#us-save-run", s.el).classList.toggle("hidden", src === "offline");
  };
  $$("[data-src]", s.el).forEach((b) => b.addEventListener("click", () => { $$("[data-src]", s.el).forEach((x) => x.setAttribute("aria-checked", String(x === b))); sync(); }));
  sync();
  const err = (m) => { const el = $("#us-err", s.el); el.textContent = m; el.classList.toggle("hidden", !m); };
  const save = async () => {
    await api(`/api/scanners/${e.id}/update-settings`, { method: "PUT", json: { source: pick(), mirror_url: val("us-url").trim(), interval_hours: Number(val("us-hours") || 0) } });
  };
  $("#us-save", s.el).addEventListener("click", (ev) => busy(ev.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
    try { await save(); s.close(); toast(L("منبع به‌روزرسانی ذخیره شد.", "Update source saved."), "ok"); drawPage(); } catch (ex) { err(ex.message); }
  }));
  $("#us-save-run", s.el).addEventListener("click", (ev) => busy(ev.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
    try { await save(); s.close(); engineAction(e, "update-db"); } catch (ex) { err(ex.message); }
  }));
  const cvdBtn = $("#us-cvd-upload", s.el);
  if (cvdBtn) cvdBtn.addEventListener("click", (ev) => busy(ev.currentTarget, L("در حال بررسی امضا و نصب…", "Checking signatures and installing…"), async () => {
    const fl = [...($("#us-cvd-files", s.el).files || [])];
    if (!fl.length) { err(L("فایل‌های .cvd را انتخاب کنید.", "Choose the .cvd files.")); return; }
    try {
      if (pick() !== u.source) await save();
      const fd = new FormData();
      fl.forEach((f) => fd.append("files", f));
      const data = await sendFile(`/api/scanners/${e.id}/update-cvd`, fd);
      s.close();
      toast(data.ok ? L("فایل‌های ClamAV نصب شد و آنتی‌ویروس آماده است.", "The ClamAV files were installed and the engine is healthy.") : L(`فایل‌ها نصب شد ولی آنتی‌ویروس هنوز آماده نیست:  ${engineHealthText({ last_health_message: data.health?.message || "" })}`, `The files were installed but the engine is still not healthy: ${engineHealthText({ last_health_message: data.health?.message || "" })}`), data.ok ? "ok" : "warn");
      drawPage();
    } catch (ex) { err(ex.message); }
  }));
  $("#us-upload", s.el).addEventListener("click", (ev) => busy(ev.currentTarget, L("در حال بررسی و نصب بسته…", "Checking and applying…"), async () => {
    const f = $("#us-file", s.el).files[0];
    if (!f) { err(L("فایل بسته را انتخاب کنید.", "Choose the package file.")); return; }
    try {
      if (pick() !== u.source) await save();
      const r = await uploadForm(`/api/scanners/${e.id}/update-pack`, f);
      s.close();
      toast(L(`بسته «${r.pack?.label || ""}» نصب شد.`, `Package “${r.pack?.label || ""}” applied.`), r.ok ? "ok" : "warn");
      drawPage();
    } catch (ex) { err(ex.message); }
  }));
}
function engineSheet(existing = null) {
  const presets = S.cache.presets || [];
  let type = existing ? existing.engine_type : (presets[0] || {}).engine_type;
  const s = sheet({
    title: existing ? L(`تنظیمات «${existing.name}»`, `“${existing.name}” settings`) : L("افزودن آنتی‌ویروس", "Add an engine"),
    wide: true,
    body: `
      ${existing ? "" : `<div class="field"><label>${L("نوع آنتی‌ویروس", "Engine type")}</label><div class="choices" id="eng-types">${presets.map((p) => `
        <button type="button" class="choice" data-type="${esc(p.engine_type)}" aria-pressed="${p.engine_type === type}" style="min-height:72px;padding:14px">
          <span class="c-icon" style="width:36px;height:36px">${ic("bug", "ic-sm")}</span><span><span class="c-title" style="font-size:15px">${esc(S.lang === "fa" ? p.label_fa || p.label : p.label)}</span></span></button>`).join("")}</div>
        <div class="hint" id="eng-desc"></div></div>`}
      <div class="seg" role="group" id="eng-tabs" style="margin-bottom:12px">
        <button type="button" data-etab="base" aria-pressed="true">${L("تنظیمات پایه", "Base settings")}</button>
        <button type="button" data-etab="vendor" aria-pressed="false" id="eng-vendor-tab"></button></div>
      <div data-etpane="base" class="stack">
        <div class="small muted">${L("این بخش برای همه آنتی‌ویروس‌ها یکسان است.", "This part is the same for every antivirus.")}</div>
        <div class="form-grid">
          ${field(L("نام نمایشی", "Display name"), `<input class="input" id="eng-name" value="${esc(existing?.name || "")}" />`)}
          <div class="group" style="align-self:end">${toggleRow("eng-enabled", L("روشن باشد", "Turned on"), L("آنتی‌ویروس خاموش هیچ فایلی را بررسی نمی‌کند.", "An engine that is off checks no file."), existing ? existing.enabled : true)}</div>
        </div>
        <div class="field"><label>${L("نقش در تصمیم‌گیری", "Role in the decision")}</label><div class="choices" role="radiogroup" id="eng-role">
          <button type="button" class="choice" role="radio" data-role="required" aria-checked="${existing ? existing.required : true}"><span class="c-icon">${ic("shield")}</span><span><span class="c-title">${L("الزامی", "Required")}</span>
            <span class="c-text" style="display:block">${L("اگر این آنتی‌ویروس آماده نباشد یا نتواند فایلی را بررسی کند، انتقال انجام نمی‌شود.", "If this engine is not healthy or cannot check a file, the transfer does not run.")}</span></span></button>
          <button type="button" class="choice" role="radio" data-role="advisory" aria-checked="${existing ? !existing.required : false}"><span class="c-icon">${ic("info")}</span><span><span class="c-title">${L("مشورتی", "Advisory")}</span>
            <span class="c-text" style="display:block">${L("خرابی یا خطای آن انتقال را متوقف نمی‌کند؛ ولی اگر فایلی را آلوده بداند، فایل باز هم منتقل نمی‌شود.", "Its failure or error does not stop transfers, but a file it finds infected is still not transferred.")}</span></span></button></div></div>
        <div class="form-grid">
          ${field(L("مهلت بررسی هر فایل", "Time limit per file"), `<div class="input-row"><input class="input ltr" type="number" min="5" id="eng-timeout" value="${existing?.timeout_seconds ?? 300}" /><span class="input-suffix">${L("ثانیه", "s")}</span></div>`, L("اگر بررسی یک فایل بیشتر طول بکشد، «خطای بررسی» حساب می‌شود.", "A file that takes longer counts as a scan error."))}
          ${field(L("حداکثر قدمت مجاز بانک ویروس", "Oldest database allowed"), `<div class="input-row"><input class="input ltr" type="number" min="0" id="eng-age" value="${existing?.max_db_age_hours ?? 72}" /><span class="input-suffix">${L("ساعت", "h")}</span></div>`, L("بانک قدیمی‌تر از این، آنتی‌ویروس را «آماده نیست» می‌کند. صفر یعنی بررسی نشود.", "An older database makes the engine “not healthy”. 0 means not checked."))}
          ${field(L("بزرگ‌ترین فایل قابل بررسی", "Largest file it checks"), `<div class="input-row"><input class="input ltr" type="number" min="0" id="eng-max" value="${existing?.max_file_size_mb ?? 0}" /><span class="input-suffix">MB</span></div>`, L("صفر یعنی بدون محدودیت.", "0 means no limit."))}
          ${field(L("فایل بزرگ‌تر از این حد", "A bigger file"), `<select class="select" id="eng-oversize"><option value="skip_with_log" ${(existing?.oversize_policy || "skip_with_log") === "skip_with_log" ? "selected" : ""}>${L("به آنتی‌ویروس‌های دیگر سپرده شود (ثبت در گزارش)", "Left to the other engines (logged)")}</option><option value="block" ${existing?.oversize_policy === "block" ? "selected" : ""}>${L("خطای بررسی حساب شود (اگر این آنتی‌ویروس الزامی است، فایل منتقل نمی‌شود)", "Counted as a scan error (a required engine then stops the file)")}</option></select>`, L("اگر هیچ آنتی‌ویروس دیگری فایل را بررسی نکند، فایل در هر حال منتقل نمی‌شود.", "If no other engine checks the file, it is not transferred anyway."))}
        </div>
        ${existing && (existing.update?.sources || []).length > 1 ? `<div class="group"><div class="item"><span class="item-icon neutral">${ic("download", "ic-sm")}</span><div class="grow"><div class="item-title">${L("منبع به‌روزرسانی بانک ویروس", "Database update source")}</div><div class="item-sub">${esc((UPDATE_SOURCES(existing.engine_type)[existing.update.source] || [existing.update.source])[0])}</div></div><span class="item-end"><button type="button" class="btn btn-secondary btn-sm" id="eng-src">${L("تغییر…", "Change…")}</button></span></div></div>` : ""}
      </div>
      <div data-etpane="vendor" class="stack hidden">
        <div class="stack" id="eng-fields"></div>
        <details class="adv-box" id="eng-adv-box"><summary id="eng-adv-sum"></summary><div class="stack" id="eng-adv" style="margin-top:12px"></div></details>
      </div>
      <div class="missing-line hidden" id="eng-err" role="alert"></div>`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button><button type="button" class="btn btn-primary" id="eng-save">${existing ? L("ذخیره تغییرات", "Save changes") : L("افزودن", "Add")}</button>`,
  });
  const setRole = (req) => $$("[data-role]", s.el).forEach((x) => x.setAttribute("aria-checked", String((x.dataset.role === "required") === req)));
  $$("[data-role]", s.el).forEach((b) => b.addEventListener("click", () => setRole(b.dataset.role === "required")));
  $$("[data-etab]", s.el).forEach((b) => b.addEventListener("click", () => {
    $$("[data-etab]", s.el).forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
    $$("[data-etpane]", s.el).forEach((p) => p.classList.toggle("hidden", p.dataset.etpane !== b.dataset.etab));
  }));
  const srcBtn = $("#eng-src", s.el);
  if (srcBtn) srcBtn.addEventListener("click", () => { s.close(); updateSourceSheet(existing); });
  const drawFields = () => {
    const p = presets.find((x) => x.engine_type === type) || { fields: [], defaults: {} };
    const basic = (p.fields || []).filter((f) => !f.advanced);
    const adv = (p.fields || []).filter((f) => f.advanced);
    const short = String(S.lang === "fa" ? p.label_fa || p.label || "" : p.label || "").split("(")[0].trim();
    $("#eng-vendor-tab", s.el).textContent = L(`تنظیمات اختصاصی ${short}`, `${short} settings`);
    $("#eng-fields", s.el).innerHTML = basic.length ? dynFields(basic, existing?.config || {}, "cfg", existing?.has_secret || [])
      : `<div class="small muted">${L("این آنتی‌ویروس تنظیم اختصاصی لازم ندارد؛ مقدارهای پیش‌فرض برای نصب معمولی درست‌اند.", "This engine needs no settings of its own; the defaults fit a standard installation.")}</div>`;
    $("#eng-adv", s.el).innerHTML = dynFields(adv, existing?.config || {}, "cfg", existing?.has_secret || []);
    $("#eng-adv-sum", s.el).textContent = L(`تنظیمات پیشرفته (${num(adv.length)})`, `Advanced settings (${adv.length})`);
    $("#eng-adv-box", s.el).classList.toggle("hidden", !adv.length);
    bindShowIf($("[data-etpane=vendor]", s.el), p.fields, "cfg");
    const d = $("#eng-desc", s.el); if (d) d.textContent = (p.description_fa ? L(p.description_fa, p.description) : p.description) || "";
    if (!existing) {
      $("#eng-name", s.el).value = (p.label || "").split("(")[0].trim();
      $("#eng-max", s.el).value = p.defaults?.max_file_size_mb ?? 0;
      $("#eng-timeout", s.el).value = p.defaults?.timeout_seconds ?? 300;
      $("#eng-age", s.el).value = p.defaults?.max_db_age_hours ?? 72;
      $("#eng-oversize", s.el).value = p.defaults?.oversize_policy || "skip_with_log";
      setRole(p.defaults?.required !== false);
    }
  };
  $$("[data-type]", s.el).forEach((b) => b.addEventListener("click", () => {
    type = b.dataset.type;
    $$("[data-type]", s.el).forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
    drawFields();
  }));
  drawFields();
  $("#eng-save", s.el).addEventListener("click", (e) => busy(e.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
    const p = presets.find((x) => x.engine_type === type) || { fields: [] };
    const body = {
      name: val("eng-name").trim(), enabled: checked("eng-enabled"),
      required: ($("[data-role=required]", s.el).getAttribute("aria-checked") === "true"),
      max_file_size_mb: intVal("eng-max"), timeout_seconds: intVal("eng-timeout"), max_db_age_hours: intVal("eng-age"),
      oversize_policy: val("eng-oversize"),
      config: Object.assign({}, existing?.config || {}, readDynFields(p.fields, "cfg")),
    };
    const err = $("#eng-err", s.el);
    if (body.name.length < 2) { err.textContent = L("یک نام دست‌کم دو حرفی بنویسید.", "Enter a name of at least two letters."); err.classList.remove("hidden"); return; }
    try {
      if (existing) await api(`/api/scanners/${existing.id}`, { method: "PUT", json: body });
      else await api("/api/scanners", { method: "POST", json: Object.assign(body, { engine_type: type }) });
      s.close();
      toast(existing ? L("تغییرات ذخیره شد.", "Saved.") : L("آنتی‌ویروس اضافه شد. حالا «بررسی سلامت» را بزنید.", "Engine added. Now run “Check health”."), "ok");
      drawPage();
    } catch (ex) { err.textContent = ex.message; err.classList.remove("hidden"); }
  }));
}

/* ---------------------------------------------------------------- scan policy */
PAGES.policy = async (box) => {
  const data = await api("/api/admin/policy");
  const p = data.policy;
  const choice = (name, value, title, text, current) => `<button type="button" class="choice" role="radio" data-choice="${name}" data-value="${value}" aria-checked="${current === value}">
    <span><span class="c-title" style="font-size:16px">${title}</span><span class="c-text" style="display:block">${text}</span></span></button>`;
  const draft = { ...p };
  box.innerHTML = `${pageHead(L("تنظیمات بررسی", "Scan policy"), LM("کیوسک با فایل آلوده، جعلی یا غیرمجاز چه کند، و چند آنتی‌ویروس باید یک فایل را بررسی کنند.", "What the kiosk does with infected, disguised or disallowed files."))}
    <div class="stack">
      <div class="banner info">${ic("info")}<div class="b-body"><div class="b-title">${L("فرمت‌های مجاز برای هر نقش جداگانه تعیین می‌شود", "Allowed formats are set per role")}</div>
        <div class="b-text">${L("فهرست کلی فرمت‌ها دیگر وجود ندارد؛ کاربران هر نقش فقط فرمت‌هایی را منتقل می‌کنند که در «نقش‌ها و فرمت‌ها» برای آن نقش انتخاب شده است.", "There is no global format list any more: each role transfers only the formats chosen for it in “Roles & formats”.")}</div></div>
        <button type="button" class="btn btn-secondary btn-sm" id="to-roles">${L("نقش‌ها و فرمت‌ها", "Roles & formats")}</button></div>
      <div><div class="section-title">${L("وقتی بدافزار پیدا شد", "When malware is found")}</div>
        <div class="choices">${choice("malware_action", "strict_abort_rollback", L("کل انتقال متوقف شود", "Stop the whole transfer"), L("هیچ فایلی از آن حافظه به آرشیو نمی‌رسد. پیشنهاد می‌شود.", "No file from that drive reaches the archive. Recommended."), p.malware_action)}
          ${choice("malware_action", "per_file_quarantine", L("فقط همان فایل قرنطینه شود", "Quarantine only that file"), L("فایل‌های سالم دیگر منتقل می‌شوند.", "The other clean files are transferred."), p.malware_action)}</div></div>
      <div><div class="section-title">${L("وقتی فایل جعلی پیدا شد", "When a disguised file is found")}</div>
        <div class="choices">${choice("spoof_action", "strict_abort_rollback", L("کل انتقال متوقف شود", "Stop the whole transfer"), L("فایلی که خودش را چیز دیگری جا زده (مثلاً برنامه‌ای که اسمش شبیه عکس یا سند است) نشانه حمله است. پیشنهاد می‌شود.", "A file pretending to be something else (a program named like a photo or document) is a sign of attack. Recommended."), p.spoof_action)}
          ${choice("spoof_action", "per_file_quarantine", L("فقط همان فایل قرنطینه شود", "Quarantine only that file"), L("فایل‌های سالم دیگر منتقل می‌شوند.", "The other clean files are transferred."), p.spoof_action)}</div></div>
      <div><div class="section-title">${L("فایل‌هایی که نقش کاربر اجازه نمی‌دهد", "Files the user's role does not allow")}</div>
        <div class="choices">${choice("unsupported_action", "block_preflight", L("پیش از اسکن کنار گذاشته شوند", "Leave them out before the scan"), L("کاربر در صفحه بررسی می‌بیند کدام فایل‌ها منتقل نمی‌شوند. پیشنهاد می‌شود.", "The user sees on the review screen which files stay behind. Recommended."), p.unsupported_action)}
          ${choice("unsupported_action", "skip_and_log", L("بدون پیام کنار گذاشته شوند (فقط در گزارش ثبت شود)", "Skip and log them"), L("بقیه فایل‌ها ادامه می‌دهند.", "The rest continue."), p.unsupported_action)}
          ${choice("unsupported_action", "strict_abort_rollback", L("کل انتقال متوقف شود", "Stop the whole transfer"), L("سخت‌گیرانه‌ترین حالت.", "The strictest choice."), p.unsupported_action)}</div></div>
      <div><div class="section-title">${L("آنتی‌ویروس‌ها", "Engines")}</div>
        <div class="card"><div class="form-grid">
          ${field(L("کمترین تعداد آنتی‌ویروس آماده", "Fewest healthy engines"), `<input class="input ltr" type="number" min="1" max="10" id="pol-min" value="${p.min_required_engines}" />`, L("اگر تعداد آنتی‌ویروس‌های آماده کمتر از این شود، انتقال‌ها متوقف می‌شوند.", "Below this, transfers are blocked."))}
          ${field(L("چند آنتی‌ویروس باید فایل را سالم بدانند", "Fewest “clean” verdicts per file"), `<input class="input ltr" type="number" min="1" max="10" id="pol-votes" value="${p.min_clean_verdicts_per_file}" />`, L("آنتی‌ویروسی که فایل را بررسی نکرده یا خطا داده، شمرده نمی‌شود.", "An engine that skipped or failed on the file does not count."))}
        </div></div></div>
      <div><div class="section-title">${L("محافظت‌ها", "Protections")}</div>
        <div class="group">
          ${toggleRow("pol-fc-err", L("اگر آنتی‌ویروس خطا داد، فایل رد شود", "An engine error rejects the file"), L("فایلی که نتیجه بررسی‌اش قطعی نیست منتقل نمی‌شود.", "No file passes without a clear verdict."), p.fail_closed_on_av_error)}
          ${toggleRow("pol-fc-db", L("اگر بانک ویروس قدیمی است، انتقال متوقف شود", "An old database stops transfers"), "", p.fail_closed_on_stale_db)}
          ${toggleRow("pol-ffprobe", L("بررسی ساختار ویدیو (ffprobe)", "Check video structure (ffprobe)"), L("فایل و اطلاعات همراهش (متادیتا) تغییری نمی‌کنند", "The file and its metadata are not changed"), p.verify_ffprobe_media)}
          ${toggleRow("pol-deep", L("اگر بررسی دقیق ساختار ممکن نشد، فایل رد شود", "Reject when the deep check cannot run"), "", p.require_deep_validation)}
          ${toggleRow("pol-trailing", L("دادهٔ ناشناختهٔ بزرگ در انتهای فایل رد شود", "Reject large unknown data after a file's end"), L("برنامه، فایل فشرده یا اسکریپتی که پشت یک فایل چسبانده شده همیشه «جعلی» است. این گزینه بیش از ۶۴ کیلوبایت دادهٔ ناشناخته را هم رد می‌کند (فایل خراب). داده‌های شناخته‌شدهٔ دوربین، مثل ویدیوی «عکس زنده»، همیشه پذیرفته می‌شوند.", "A program, archive or script glued after a file is always disguised. This also refuses more than 64 KB of unknown data (damaged file). Known camera data, such as a motion-photo clip, is always accepted."), p.reject_trailing_data)}
          ${toggleRow("pol-sha", L("اطمینان از یکی بودن فایل مقصد با فایل اصلی (SHA-256)", "End-to-end SHA-256 check"), "", p.verify_end_to_end_sha256)}
          ${toggleRow("pol-cdr", L("بازسازی عکس‌ها (CDR)", "Rebuild photos (CDR)"), L("عکس‌ها از نو ساخته می‌شوند و اطلاعات همراهشان (متادیتا) پاک می‌شود؛ پس فایل مقصد دیگر دقیقاً همان فایل اصلی نیست.", "Photos are re-encoded and their metadata removed, so the file is no longer bit-identical."), p.cdr_images)}
          ${toggleRow("pol-check", L("کاربران بتوانند فقط بررسی کنند، بدون انتقال", "Let users only check a drive, without a transfer"), L("کاربر می‌بیند روی حافظه‌اش چیز خطرناکی هست یا نه؛ چیزی منتقل نمی‌شود.", "People see whether their drive has something dangerous; nothing is transferred."), p.allow_check_only)}
        </div>
        <div class="hint" style="margin:8px 16px 0">${ic("lock", "ic-sm")} ${L("محافظت‌های اصلی را فقط روی خود دستگاه (در فایل config.yaml) می‌شود خاموش کرد.", "The main protections can only be turned off on the appliance itself (config.yaml).")}</div></div>
      <details class="fold"><summary><span class="item-icon neutral">${ic("sliders", "ic-sm")}</span><span class="grow item-title">${L("پیشرفته", "Advanced")}</span>${ic("chev-down", "chev")}</summary>
        <div class="fold-body" style="padding:16px"><div class="stack">
          ${field(L("فایل‌های سیستمی که کنار گذاشته می‌شوند", "System files that are ignored"), `<textarea class="textarea mono" id="pol-junk" rows="6">${esc((p.junk_patterns || []).join("\n"))}</textarea>`, L("هر خط یک الگو، مثل .DS_Store یا Thumbs.db", "One pattern per line, e.g. .DS_Store or Thumbs.db"))}
          <div class="form-grid">
            ${field(L("انتقال هم‌زمان", "Transfers at the same time"), `<input class="input ltr" type="number" min="1" max="16" id="pol-workers" value="${p.max_concurrent_workers}" />`)}
            ${field(L("حداکثر پر شدن فضای موقت", "Scratch space limit"), `<div class="input-row"><input class="input ltr" type="number" min="50" max="98" id="pol-scratch" value="${p.scratch_max_usage_percent}" /><span class="input-suffix">%</span></div>`)}
            ${field(L("نگه‌داری قرنطینه", "Keep quarantine for"), `<div class="input-row"><input class="input ltr" type="number" min="1" id="pol-qdays" value="${p.quarantine_retention_days}" /><span class="input-suffix">${L("روز", "days")}</span></div>`)}
            ${field(L("حداکثر حجم قرنطینه", "Largest size of the quarantine"), `<div class="input-row"><input class="input ltr" type="number" min="0" max="100000" id="pol-qgb" value="${p.quarantine_max_gb}" /><span class="input-suffix">GB</span></div>`, L("صفر یعنی یک‌چهارم دیسک. وقتی پر شود، قدیمی‌ترین فایل‌ها پاک می‌شوند.", "0 means a quarter of the disk. When it is full, the oldest files are deleted."))}
            ${field(L("حداکثر حجم نرم‌افزارهای منتظر تأیید", "Largest size of software waiting for approval"), `<div class="input-row"><input class="input ltr" type="number" min="0" max="100000" id="pol-hgb" value="${p.software_hold_max_gb}" /><span class="input-suffix">GB</span></div>`, L("صفر یعنی یک‌چهارم دیسک. وقتی پر شود، نرم‌افزار تازه‌ای نگه داشته نمی‌شود.", "0 means a quarter of the disk. When it is full, no more software is kept."))}
            ${field(L("نگه‌داری سوابق انتقال", "Keep transfer records for"), `<div class="input-row"><input class="input ltr" type="number" min="7" id="pol-tdays" value="${p.transfer_retention_days}" /><span class="input-suffix">${L("روز", "days")}</span></div>`)}
          </div></div></div></details>
    </div>
    <div class="actionbar hidden" id="pol-bar"><div class="actionbar-inner"><div class="ab-info">${L("تغییرات ذخیره نشده", "Unsaved changes")}</div>
      <button type="button" class="btn btn-quiet" id="pol-undo">${L("برگرداندن", "Undo")}</button><button type="button" class="btn btn-primary btn-lg" id="pol-save">${L("ذخیره تغییرات", "Save changes")}</button></div></div>`;
  const ids = { "pol-min": "min_required_engines", "pol-votes": "min_clean_verdicts_per_file", "pol-workers": "max_concurrent_workers", "pol-scratch": "scratch_max_usage_percent", "pol-qdays": "quarantine_retention_days", "pol-qgb": "quarantine_max_gb", "pol-hgb": "software_hold_max_gb", "pol-tdays": "transfer_retention_days" };
  const toggles = { "pol-fc-err": "fail_closed_on_av_error", "pol-fc-db": "fail_closed_on_stale_db", "pol-ffprobe": "verify_ffprobe_media", "pol-deep": "require_deep_validation", "pol-trailing": "reject_trailing_data", "pol-sha": "verify_end_to_end_sha256", "pol-cdr": "cdr_images", "pol-check": "allow_check_only" };
  const changes = () => {
    const out = {};
    ["malware_action", "spoof_action", "unsupported_action"].forEach((k) => { if (draft[k] !== p[k]) out[k] = draft[k]; });
    Object.entries(ids).forEach(([id, k]) => { const v = intVal(id); if (v !== p[k]) out[k] = v; });
    Object.entries(toggles).forEach(([id, k]) => { const v = checked(id); if (v !== p[k]) out[k] = v; });
    const junk = val("pol-junk").split("\n").map((x) => x.trim()).filter(Boolean);
    if (JSON.stringify(junk) !== JSON.stringify(p.junk_patterns || [])) out.junk_patterns = junk;
    return out;
  };
  const refresh = () => $("#pol-bar").classList.toggle("hidden", !Object.keys(changes()).length);
  $$("[data-choice]", box).forEach((b) => b.addEventListener("click", () => {
    draft[b.dataset.choice] = b.dataset.value;
    $$(`[data-choice="${b.dataset.choice}"]`, box).forEach((x) => x.setAttribute("aria-checked", String(x === b)));
    refresh();
  }));
  box.addEventListener("input", refresh);
  box.addEventListener("change", refresh);
  $("#to-roles").addEventListener("click", () => openPage("roles"));
  $("#pol-undo").addEventListener("click", drawPage);
  $("#pol-save").addEventListener("click", (e) => busy(e.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
    try {
      await api("/api/admin/policy", { method: "PUT", json: changes() });
      toast(L("تنظیمات بررسی ذخیره شد.", "Scan policy saved."), "ok");
      drawPage();
    } catch (err) { toast(err.message, "err"); }
  }));
};

/* ---------------------------------------------------------------- roles & formats (the only format whitelist) */
const FMT_GROUPS = () => ({
  photo: [L("عکس و تصویر", "Photos and images"), "image"], raw: [L("خام دوربین (RAW)", "Camera RAW"), "image"], video: [L("ویدیو", "Video"), "video"],
  cinema: [L("دوربین سینمایی و اسکن فیلم", "Cinema cameras and film scans"), "video"], audio: [L("صدا", "Audio"), "music"], sidecar: [L("فایل‌های همراه فیلم و عکس (زیرنویس، XMP، LUT…)", "Sidecar files (subtitles, XMP, LUT…)"), "file-text"],
  camera: [L("فایل‌های فهرست کارت دوربین (AVCHD، پیش‌نمایش)", "Camera card index files (AVCHD, proxies)"), "camera"],
  document: [L("سند و کتاب (PDF، RTF، EPUB)", "Documents and e-books (PDF, RTF, EPUB)"), "file-text"], office: [L("آفیس (Word، Excel، PowerPoint، Visio، LibreOffice)", "Office (Word, Excel, PowerPoint, Visio, LibreOffice)"), "file-text"],
  email: [L("ایمیل، تقویم و مخاطب", "E-mail, calendar and contacts"), "send"],
  text: [L("متن ساده و تنظیمات", "Plain text and settings"), "file-text"], data: [L("داده (CSV، JSON، Parquet)", "Data (CSV, JSON, Parquet)"), "file-text"],
  design: [L("طراحی و صفحه‌آرایی (فتوشاپ، ایلاستریتور، قلم)", "Design and layout (Photoshop, Illustrator, fonts)"), "image"],
  cad: [L("مهندسی و نقشه‌کشی (اتوکد، مدل سه‌بعدی، برد مدار)", "Engineering and CAD (AutoCAD, 3D models, PCB)"), "file-type"],
  gis: [L("نقشه و جی‌آی‌اس (Shapefile، KML، GPX)", "Maps and GIS (Shapefile, KML, GPX)"), "globe"],
  science: [L("داده‌های علمی (HDF5، NetCDF، MATLAB)", "Scientific data (HDF5, NetCDF, MATLAB)"), "flask"],
  medical: [L("تصویر پزشکی (DICOM)", "Medical images (DICOM)"), "activity"],
  certs: [L("گواهی دیجیتال و کلید", "Certificates and keys"), "key"],
  it: [L("فناوری اطلاعات (ترافیک شبکه، رویداد ویندوز، SQL)", "IT (network captures, Windows events, SQL)"), "terminal"],
  database: [L("پایگاه داده (SQLite، Access)", "Databases (SQLite, Access)"), "server"],
  software: [L("نرم‌افزار و فایل اجرایی (فقط با تأیید مدیر)", "Software (only with an administrator's approval)"), "package"],
  custom: [L("فرمت‌های سفارشی (فقط چند بایت اول فایل بررسی می‌شود)", "Custom formats (signature check only)"), "sliders"],
  other: [L("سایر", "Other"), "file"],
});
// 2.7: every format carries a risk level. Medium/high are marked on the chip; high asks for a confirmation.
const RISK_TEXT = () => ({
  low: L("کم‌خطر", "Low risk"),
  medium: L("خطر متوسط: فایل سالم هم ممکن است محتوای فعال یا اطلاعات حساس داشته باشد؛ کیوسک آن را بررسی می‌کند", "Medium risk: even a genuine file can carry active content or sensitive data; the kiosk inspects it"),
  high: L("پرخطر: این نوع فایل می‌تواند کد اجرایی یا کلید خصوصی داشته باشد؛ فقط برای نقشی که واقعاً لازم دارد", "High risk: this kind of file can carry runnable code or private keys; only for a role that really needs it"),
});
function mbText(mb) { return mb ? bytes(mb * 1024 * 1024) : L("بدون سقف", "no limit"); }
PAGES.roles = async (box) => {
  const t = tabs("roles", [["roles", L("نقش‌ها", "Roles")], ["custom", L("فرمت‌های سفارشی", "Custom formats")]]);
  if (t.cur === "custom") return drawCustomFormats(box, t.html);
  const [roles, cat, dests] = await Promise.all([api("/api/admin/roles"), api("/api/admin/formats"), api("/api/destinations")]);
  S.cache.formats = cat; S.cache.dests = dests;
  box.innerHTML = `${pageHead(L("نقش‌ها و فرمت‌ها", "Roles & formats"), L("هر کاربر یک نقش دارد و نقش تعیین می‌کند چه نوع فایل‌هایی را، تا چه حجمی و به کدام مقصد می‌تواند منتقل کند. فرمت‌های مجاز فقط همین‌جا تعیین می‌شوند.", "Every user has one role. The role decides which formats, how much and to which destination. Formats are set nowhere else."),
    `<button type="button" class="btn btn-primary" id="add-role">${ic("plus")}<span>${L("نقش تازه", "New role")}</span></button>`)}
    ${t.html}
    <div class="group">${roles.map((r) => {
      const exts = r.allowed_extensions || [];
      const destNames = (r.allowed_destination_ids || []).map((id) => (dests.find((d) => d.id === id) || {}).name).filter(Boolean);
      return `<div class="item">
        <span class="item-icon ${r.is_admin ? "" : "ok"}">${ic(r.is_admin ? "shield" : "user", "ic-sm")}</span>
        <div class="grow" style="min-width:0">
          <div class="row wrap"><span class="item-title">${esc(r.display_name)}</span><span class="mono faint small">${esc(r.name)}</span>
            ${r.is_admin ? stateChip("tint", L("مدیر", "Admin")) : ""}${r.is_system ? stateChip("", L("سیستمی", "System")) : ""}
            ${r.active_content_action === "allow" ? stateChip("warn", L("ماکرو و اسکریپت مجاز", "Macros & scripts allowed")) : r.active_content_action === "clean" ? stateChip("tint", L("ماکرو حذف می‌شود", "Macros removed")) : ""}${r.archive_action === "block" ? stateChip("", L("فایل‌های فشرده باز نمی‌شوند", "Archives stay closed")) : ""}${r.software_action === "approved" ? stateChip("warn", r.software_approvals >= 2 ? L("نرم‌افزار با تأیید دو مدیر", "Software, 2 approvals") : L("نرم‌افزار با تأیید مدیر", "Software, admin approval")) : ""}</div>
          <div class="item-sub">${exts.length ? L(`${num(exts.length)} فرمت`, `${exts.length} formats`) : `<span style="color:var(--err)">${L("هیچ فرمتی ندارد؛ کاربران این نقش هیچ فایلی منتقل نمی‌کنند", "No formats: this role transfers nothing")}</span>`}
            · ${L("هر فایل", "per file")} ${mbText(r.max_file_size_mb)} · ${L("هر انتقال", "per transfer")} ${mbText(r.max_session_size_mb)}
            · ${destNames.length ? esc(destNames.join(L("، ", ", "))) : L("همه مقصدها", "all destinations")}</div>
          ${r.description ? `<div class="item-sub">${esc(r.description)}</div>` : ""}
        </div>
        <span class="item-end">${manageBtn(`data-role="${r.id}"`)}</span></div>`;
    }).join("")}</div>`;
  bindTabs(box, "roles");
  $("#add-role").addEventListener("click", () => roleSheet(null));
  $$("[data-role]", box).forEach((b) => b.addEventListener("click", () => {
    const r = roles.find((x) => x.id === Number(b.dataset.role));
    menu(b, [
      { label: L("ویرایش نقش و فرمت‌ها", "Edit role and formats"), icon: "sliders", run: () => roleSheet(r) },
      r.is_system ? null : "-",
      r.is_system ? null : { label: L("حذف", "Delete"), icon: "trash", danger: true, run: async () => {
        if (!(await confirmSheet({ title: L(`نقش «${r.display_name}» حذف شود؟`, `Delete the role “${r.display_name}”?`), text: L("فقط نقشی که به هیچ کاربری داده نشده حذف می‌شود.", "Only a role that no user has can be deleted."), confirm: L("حذف نقش", "Delete role"), danger: true }))) return;
        try { await api(`/api/admin/roles/${r.id}`, { method: "DELETE" }); toast(L("نقش حذف شد.", "Role deleted."), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
      } },
    ]);
  }));
};
function roleSheet(existing) {
  const cat = S.cache.formats || { formats: [], defaults: [] };
  const dests = S.cache.dests || [];
  const picked = new Set(existing ? existing.allowed_extensions : cat.defaults);
  const destPicked = new Set(existing ? existing.allowed_destination_ids : []);
  const G = FMT_GROUPS();
  const groups = {};
  const meta = {};
  cat.formats.forEach((f) => { (groups[f.group] = groups[f.group] || []).push(f.ext); meta[f.ext] = f; });
  const RT = RISK_TEXT();
  const fmtName = (e) => (meta[e] ? (meta[e].label || (S.lang === "fa" && meta[e].name_fa ? `${meta[e].name} · ${meta[e].name_fa}` : meta[e].name) || "") : "");
  const chipTitle = (e) => [fmtName(e), (meta[e]?.also || []).length ? L(`با نام‌های ${meta[e].also.map((x) => "." + x).join("، ")} هم پذیرفته می‌شود`, `Also accepted as ${meta[e].also.map((x) => "." + x).join(", ")}`) : "", meta[e]?.check === "signature" ? L("فقط چند بایت اول فایل بررسی می‌شود (فرمت سفارشی)", "Only the file's leading signature is checked (custom format)") : "",
    meta[e] && meta[e].risk !== "low" ? RT[meta[e].risk] : ""].filter(Boolean).join(" · ");
  const presets = cat.presets || [];
  const act = existing?.active_content_action || "block";
  const arc = existing?.archive_action || "extract";
  let soft = existing?.software_action || "block";
  const s = sheet({
    title: existing ? L(`نقش «${existing.display_name}»`, `Role “${existing.display_name}”`) : L("نقش تازه", "New role"),
    wide: true,
    body: `
      <div class="form-grid">
        ${existing ? "" : field(L("نام فنی", "Technical name"), `<input class="input ltr" id="role-name" placeholder="editor" />`, L("فقط حروف انگلیسی، عدد، - و _. بعداً قابل تغییر نیست.", "Latin letters, digits, - and _. Cannot be changed later."))}
        ${field(L("نام نمایشی", "Display name"), `<input class="input" id="role-display" value="${esc(existing?.display_name || "")}" />`)}
        <div class="span-2">${field(L("توضیح", "Description"), `<input class="input" id="role-desc" value="${esc(existing?.description || "")}" />`)}</div>
      </div>
      <div>
        <div class="row" style="justify-content:space-between;margin-bottom:8px"><div class="section-title" style="margin:0">${L("فرمت‌های مجاز", "Allowed formats")}</div><span class="muted small" id="fmt-count"></span></div>
        <p class="muted small" style="margin:0 0 10px">${L("فقط فرمت‌هایی در این فهرست هستند که کیوسک می‌تواند محتوای واقعی‌شان را بررسی کند. هر فایل دیگری پیش از اسکن کنار گذاشته می‌شود.", "Only formats whose real content the kiosk can verify are listed. Every other file is left out before the scan.")}</p>
        ${presets.length ? `<div class="fmt-presets"><span class="muted small">${L("شروع از یک الگو:", "Start from a template:")}</span>${presets.map((p) => `<button type="button" class="btn btn-plain btn-sm" data-preset="${esc(p.id)}">${esc(L(p.fa, p.en))}</button>`).join("")}</div>
          <p class="muted small" style="margin:0 0 10px">${L("الگو فقط فرمت‌های رایج آن کار را علامت می‌زند و فرمت‌های پرخطر را هیچ‌وقت. بعد از آن هر فرمتی را می‌توانید اضافه یا کم کنید.", "A template ticks the usual formats for that work, never a high-risk one. You can still add or remove any format.")}</p>` : ""}
        <div class="fmt-search">${searchField("fmt-q", L("جستجوی فرمت یا برنامه، مثلاً pdf، اتوکد، اکسل یا نقشه", "Search a format or program, e.g. pdf, AutoCAD, Excel or maps"))}
          <div class="seg" role="group" id="fmt-show" aria-label="${L("نمایش", "Show")}"><button type="button" data-show="all" aria-pressed="true">${L("همه", "All")}</button><button type="button" data-show="on" aria-pressed="false">${L("انتخاب‌شده", "Ticked")}</button></div></div>
        <div class="fmt-match hidden" id="fmt-match"><span class="muted small grow" id="fmt-match-n"></span>
          <button type="button" class="btn btn-plain btn-sm" id="fmt-pick-m">${L("انتخاب همه نتیجه‌ها", "Tick all matches")}</button>
          <button type="button" class="btn btn-plain btn-sm" id="fmt-drop-m">${L("برداشتن همه نتیجه‌ها", "Untick all matches")}</button></div>
        <div class="muted small hidden" id="fmt-none" style="padding:12px 4px">${L("هیچ فرمتی با این جستجو پیدا نشد. فقط فرمت‌هایی که کیوسک می‌تواند بررسی کند در فهرست هستند.", "No format matches. Only formats the kiosk can verify are in the list.")}</div>
        <div class="stack" style="gap:10px">${Object.entries(groups).map(([g, exts]) => `
          <div class="fmt-group" data-group="${g}"><div class="fmt-head"><span class="item-icon neutral" style="width:30px;height:30px">${ic((G[g] || G.other)[1], "ic-sm")}</span>
            <span class="fh-title grow">${esc((G[g] || G.other)[0])}</span>${g === "software" ? `<span class="muted small" data-soft-note>${L("اول بخش «نرم‌افزار و فایل‌های اجرایی» پایین همین صفحه را روی «با تأیید مدیر» بگذارید.", "First set “Software and programs” below to “With an administrator's approval”.")}</span>` : ""}
            <button type="button" class="btn btn-plain btn-sm" data-gall="${g}">${L("همه", "All")}</button><button type="button" class="btn btn-plain btn-sm" data-gnone="${g}">${L("هیچ", "None")}</button></div>
            <div class="fmt-chips">${exts.map((e) => `<button type="button" class="fmt-chip${meta[e]?.risk === "high" ? " risk-high" : meta[e]?.risk === "medium" ? " risk-med" : ""}" data-ext="${e}" aria-pressed="${picked.has(e)}" ${chipTitle(e) ? `title="${esc(chipTitle(e))}"` : ""}>.${e}${meta[e]?.risk === "high" ? `<span class="sr-only"> (${esc(L("پرخطر", "high risk"))})</span>` : ""}</button>`).join("")}</div></div>`).join("")}</div>
        <div class="fmt-legend muted small"><span class="fmt-chip risk-med" aria-hidden="true">.ext</span> ${L("خطر متوسط", "medium risk")} <span class="fmt-chip risk-high" aria-hidden="true">.ext</span> ${L("پرخطر (موقع ذخیره تأیید می‌خواهد)", "high risk (asks you to confirm on save)")} · ${L("نشانگر را روی هر فرمت نگه دارید تا نام و توضیحش را ببینید.", "Hover a format to see its name and notes.")}</div>
      </div>
      <div><div class="section-title">${L("ماکرو و محتوای فعال در اسناد", "Macros and active content in documents")}</div>
        <div class="choices" role="radiogroup" id="role-active">
          <button type="button" class="choice" role="radio" data-act="block" aria-checked="${act === "block"}"><span class="c-icon">${ic("shield")}</span><span><span class="c-title">${L("مسدود شود (پیشنهادی)", "Block it (recommended)")}</span><span class="c-text" style="display:block">${L("سندی که کد خودکار (ماکرو یا JavaScript)، شیء جاسازی‌شده، الگویی که از اینترنت خوانده می‌شود یا رمز داشته باشد منتقل نمی‌شود و دلیلش به کاربر نشان داده می‌شود.", "A document with macros, JavaScript, embedded objects, a remote template or a password is not transferred, and the user sees why.")}</span></span></button>
          <button type="button" class="choice" role="radio" data-act="clean" aria-checked="${act === "clean"}"><span class="c-icon">${ic("refresh")}</span><span><span class="c-title">${L("حذف شود و بقیه سند برود", "Remove it and send the rest")}</span><span class="c-text" style="display:block">${L("کیوسک نسخه‌ای بدون ماکرو، کد و شیء جاسازی‌شده می‌سازد، دوباره با آنتی‌ویروس‌ها بررسی می‌کند و همان را می‌فرستد. اگر نشود پاکش کرد (مثل Word و Excel قدیمی یا سند رمزدار)، سند منتقل نمی‌شود.", "The kiosk makes a copy without macros, code and embedded objects, checks it with every antivirus again and sends that copy. A document that cannot be cleaned (old Word and Excel files, or one with a password) is not transferred.")}</span></span></button>
          <button type="button" class="choice" role="radio" data-act="allow" aria-checked="${act === "allow"}"><span class="c-icon">${ic("alert")}</span><span><span class="c-title">${L("مجاز باشد، ولی ثبت شود", "Allow it, but log it")}</span><span class="c-text" style="display:block">${L("فقط برای نقشی که واقعاً لازم دارد. سند بعد از اسکن منتقل می‌شود و آنچه در آن پیدا شده در رویدادها و فهرست امضاشده انتقال ثبت می‌شود.", "Only for a role that really needs it. The document is transferred after the scan and the findings go to the events and the manifest.")}</span></span></button>
        </div></div>
      <div><div class="section-title">${L("فایل‌های فشرده (zip، 7z، rar، tar)", "Archives (zip, 7z, rar, tar)")}</div>
        <div class="choices" role="radiogroup" id="role-archive">
          <button type="button" class="choice" role="radio" data-arc="extract" aria-checked="${arc === "extract"}"><span class="c-icon">${ic("package")}</span><span><span class="c-title">${L("مثل پوشه باز شوند (پیشنهادی)", "Open them like folders (recommended)")}</span><span class="c-text" style="display:block">${L("کیوسک فایل فشرده را در فضای امن خودش باز می‌کند و کنارش یک پوشه تازه نشان می‌دهد. هر فایل داخل آن مثل بقیه بررسی و اسکن می‌شود و فقط فرمت‌هایی منتقل می‌شوند که برای همین نقش مجاز است.", "The kiosk opens the archive in its own safe area and shows a new folder next to it. Every file inside is checked and scanned like any other, and only this role's allowed formats are transferred.")}</span></span></button>
          <button type="button" class="choice" role="radio" data-arc="block" aria-checked="${arc === "block"}"><span class="c-icon">${ic("archive-x")}</span><span><span class="c-title">${L("باز نشوند", "Don't open them")}</span><span class="c-text" style="display:block">${L("فایل فشرده مثل یک فایل معمولی است و باز نمی‌شود؛ اگر فرمتش برای این نقش مجاز نباشد، منتقل نمی‌شود.", "An archive is just a file; if its format is not allowed for the role, it is not transferred.")}</span></span></button>
        </div></div>
      <div><div class="section-title">${L("نرم‌افزار و فایل‌های اجرایی (برنامه، فایل نصب، اسکریپت، ایمیج دیسک، فرم‌ور)", "Software and programs (programs, installers, scripts, disk images, firmware)")}</div>
        <div class="choices" role="radiogroup" id="role-software">
          <button type="button" class="choice" role="radio" data-soft="block" aria-checked="${soft === "block"}"><span class="c-icon">${ic("shield")}</span><span><span class="c-title">${L("هرگز منتقل نشوند (پیشنهادی)", "Never transfer them (recommended)")}</span><span class="c-text" style="display:block">${L("برای بیشتر نقش‌ها همین درست است. فرمت‌های گروه نرم‌افزار برای این نقش قابل انتخاب نیستند.", "Right for most roles. The software formats cannot be ticked for this role.")}</span></span></button>
          <button type="button" class="choice" role="radio" data-soft="approved" aria-checked="${soft === "approved"}"><span class="c-icon">${ic("alert")}</span><span><span class="c-title">${L("با تأیید مدیر", "With an administrator's approval")}</span><span class="c-text" style="display:block">${L("برای واحدی مثل فناوری اطلاعات که باید به‌روزرسانی، فایل نصب یا فرم‌ور بیاورد. فایلی که همه آنتی‌ویروس‌ها سالم بدانند، رمزشده در کیوسک نگه داشته می‌شود و بقیه انتقال ادامه پیدا می‌کند. مدیر در صفحه «تأیید نرم‌افزار» همه اطلاعات فایل را می‌بیند و با تأییدش فایل خودش به مقصد کاربر می‌رود؛ کاربر لازم نیست دوباره بیاید. اگر تا ۷ روز کسی تصمیم نگیرد، فایل پاک می‌شود. بعد فرمت‌های لازم را در گروه نرم‌افزار بالا علامت بزنید.", "For a team such as IT that must bring updates, installers or firmware. A file every antivirus calls clean is kept on the kiosk, encrypted, and the rest of the transfer goes on. An administrator sees all its details on the “Software approval” page; once approved it goes to the user's destination by itself, with no second visit. Undecided files are deleted after 7 days. Then tick the formats you need in the software group above.")}</span></span></button>
        </div>
        <div id="role-sw-approvals" style="margin-top:10px"><div class="small muted" style="margin-bottom:6px">${L("چند مدیر باید تأیید کنند؟", "How many administrators must approve?")}</div>
          <div class="seg" role="radiogroup">
            <button type="button" role="radio" data-swn="1" aria-checked="${(existing?.software_approvals || 1) < 2}">${L("یک مدیر (پیشنهادی)", "One administrator (recommended)")}</button>
            <button type="button" role="radio" data-swn="2" aria-checked="${(existing?.software_approvals || 1) >= 2}">${L("دو مدیر مختلف", "Two different administrators")}</button>
          </div>
          <div class="small muted" style="margin-top:6px">${L("کسی که فایل را آورده نمی‌تواند خودش تأیید کند، مگر این‌که به اندازه کافی مدیر دیگری در کیوسک نباشد (این مورد جدا در رویدادها ثبت می‌شود).", "The person who brought the file cannot approve it, unless the kiosk has too few other administrators (that case is logged separately).")}</div></div></div>
      <div><div class="section-title">${L("سقف‌ها", "Limits")}</div>
        <div class="form-grid">
          ${field(L("بزرگ‌ترین فایل", "Largest file"), `<div class="input-row"><input class="input ltr" type="number" min="0" id="role-file" value="${existing?.max_file_size_mb ?? 0}" /><span class="input-suffix">MB</span></div>`)}
          ${field(L("حجم هر انتقال", "Size per transfer"), `<div class="input-row"><input class="input ltr" type="number" min="0" id="role-sess" value="${existing?.max_session_size_mb ?? 0}" /><span class="input-suffix">MB</span></div>`)}
          ${field(L("تعداد فایل در هر انتقال", "Files per transfer"), `<input class="input ltr" type="number" min="0" id="role-count" value="${existing?.max_files_per_session ?? 0}" />`, L("صفر یعنی بدون محدودیت.", "0 means no limit."))}
        </div></div>
      <div><div class="section-title">${L("مقصدهای مجاز", "Allowed destinations")}</div>
        <div class="group">${dests.length ? dests.map((d) => `<label class="item" for="rd-${d.id}"><input type="checkbox" class="tick" id="rd-${d.id}" data-dest="${d.id}" ${destPicked.has(d.id) ? "checked" : ""}/>
          <div class="grow"><div class="item-title">${esc(d.name)}</div><div class="item-sub">${esc(d.driver.toUpperCase())}${d.enabled ? "" : " · " + L("خاموش", "off")}</div></div></label>`).join("")
          : `<div class="item no-icon"><div class="grow muted">${L("هنوز مقصدی تعریف نشده.", "No destination yet.")}</div></div>`}</div>
        <div class="hint" style="margin:6px 16px 0">${L("اگر هیچ‌کدام را علامت نزنید، همه مقصدهای فعال مجازند.", "If none is ticked, every enabled destination is allowed.")}</div></div>
      <div class="group">${toggleRow("role-admin", L("دسترسی مدیریت", "Admin access"), L("می‌تواند تنظیمات، کاربران و گزارش‌ها را ببیند و تغییر دهد.", "Can see and change settings, users and reports."), existing ? existing.is_admin : false, { disabled: existing?.name === "admin" })}</div>
      <div class="missing-line hidden" id="role-err" role="alert"></div>`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button><button type="button" class="btn btn-primary" id="role-save">${existing ? L("ذخیره تغییرات", "Save changes") : L("ساختن نقش", "Create role")}</button>`,
  });
  const count = () => { $("#fmt-count", s.el).textContent = L(`${num(picked.size)} از ${num(cat.formats.length)}`, `${picked.size} of ${cat.formats.length}`); };
  const paint = () => { $$("[data-ext]", s.el).forEach((c) => c.setAttribute("aria-pressed", String(picked.has(c.dataset.ext)))); count(); };
  $$("[data-ext]", s.el).forEach((c) => c.addEventListener("click", () => { const e = c.dataset.ext; if (picked.has(e)) picked.delete(e); else picked.add(e); paint(); }));
  // Search: matches the extension or the family name ("raw", "ویدیو"); All / None and "Tick all matches" act on what is shown.
  let q = ""; let show = "all";
  const shown = (g) => $$(`[data-group="${g}"] [data-ext]`, s.el).filter((c) => !c.hidden).map((c) => c.dataset.ext);
  const filter = () => {
    const fq = fold(q); let total = 0;
    // 2.7: a format matches by its extension, or by a word of its name that starts with the query ("AutoCAD"
    // finds dwg/dxf/dwf, "raw" does not find "drawing"); a family matches by its title without the examples in
    // brackets, so "AutoCAD" does not list every engineering format.
    const own = (e) => { const m = meta[e] || {}; return e.includes(fq) || (m.also || []).some((x) => x.includes(fq)) || fold(`${m.name || ""} ${m.name_fa || ""} ${m.label || ""}`).split(/[\s/()·,،-]+/).some((w) => w.startsWith(fq)); };
    $$("[data-group]", s.el).forEach((box) => {
      const g = box.dataset.group; const gName = fold((G[g] || G.other)[0].split("(")[0]) + " " + g;
      let n = 0;
      $$("[data-ext]", box).forEach((c) => {
        const ok = (!fq || own(c.dataset.ext) || gName.includes(fq)) && (show === "all" || picked.has(c.dataset.ext));
        c.hidden = !ok; if (ok) n++;
      });
      box.hidden = n === 0; total += n;
    });
    $("#fmt-none", s.el).classList.toggle("hidden", total > 0);
    $("#fmt-match", s.el).classList.toggle("hidden", !fq || total === 0);
    $("#fmt-match-n", s.el).textContent = L(`${num(total)} فرمت پیدا شد`, `${total} format${total === 1 ? "" : "s"} found`);
  };
  bindSearchField(s.el, "fmt-q", (v) => { q = v; filter(); });
  $$("[data-show]", s.el).forEach((b) => b.addEventListener("click", () => {
    show = b.dataset.show; $$("[data-show]", s.el).forEach((x) => x.setAttribute("aria-pressed", String(x === b))); filter();
  }));
  const visibleAll = () => $$("[data-ext]", s.el).filter((c) => !c.hidden && !c.disabled).map((c) => c.dataset.ext);
  $("#fmt-pick-m", s.el).addEventListener("click", () => { visibleAll().forEach((e) => picked.add(e)); paint(); });
  $("#fmt-drop-m", s.el).addEventListener("click", () => { visibleAll().forEach((e) => picked.delete(e)); paint(); if (show === "on") filter(); });
  $$("[data-gall]", s.el).forEach((b) => b.addEventListener("click", () => { shown(b.dataset.gall).forEach((e) => picked.add(e)); paint(); }));
  $$("[data-gnone]", s.el).forEach((b) => b.addEventListener("click", () => { shown(b.dataset.gnone).forEach((e) => picked.delete(e)); paint(); if (show === "on") filter(); }));
  count();
  $$("[data-preset]", s.el).forEach((b) => b.addEventListener("click", () => {
    const p = presets.find((x) => x.id === b.dataset.preset);
    if (!p) return;
    picked.clear(); p.formats.forEach((e) => picked.add(e)); paint(); filter();
    toast(L(`الگوی «${p.fa}» گذاشته شد: ${num(p.formats.length)} فرمت. هنوز ذخیره نشده است.`, `Template “${p.en}” applied: ${p.formats.length} formats. Not saved yet.`), "ok");
  }));
  const softExts = new Set((groups.software || []));
  const paintSoft = () => {
    $$('[data-group="software"] [data-ext]', s.el).forEach((c) => { c.disabled = soft !== "approved"; });
    const note = $("[data-soft-note]", s.el); if (note) note.hidden = soft === "approved";
    $$('[data-gall="software"], [data-gnone="software"]', s.el).forEach((b) => { b.disabled = soft !== "approved"; });
    const n = $("#role-sw-approvals", s.el); if (n) n.hidden = soft !== "approved";
  };
  $$("[data-swn]", s.el).forEach((b) => b.addEventListener("click", () => $$("[data-swn]", s.el).forEach((x) => x.setAttribute("aria-checked", String(x === b)))));
  $$("[data-soft]", s.el).forEach((b) => b.addEventListener("click", () => {
    soft = b.dataset.soft;
    $$("[data-soft]", s.el).forEach((x) => x.setAttribute("aria-checked", String(x === b)));
    if (soft !== "approved") { softExts.forEach((e) => picked.delete(e)); paint(); }
    paintSoft();
  }));
  paintSoft();
  $$("[data-act]", s.el).forEach((b) => b.addEventListener("click", () => $$("[data-act]", s.el).forEach((x) => x.setAttribute("aria-checked", String(x === b)))));
  $$("[data-arc]", s.el).forEach((b) => b.addEventListener("click", () => $$("[data-arc]", s.el).forEach((x) => x.setAttribute("aria-checked", String(x === b)))));
  $("#role-save", s.el).addEventListener("click", (e) => busy(e.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
    const err = $("#role-err", s.el);
    const show = (m) => { err.textContent = m; err.classList.remove("hidden"); };
    if (!picked.size) return show(L("دست‌کم یک فرمت انتخاب کنید؛ کاربرانِ نقشی که فرمت ندارد هیچ فایلی نمی‌توانند منتقل کنند.", "Pick at least one format: a role without formats transfers nothing."));
    const before = new Set(existing ? existing.allowed_extensions : []);
    const risky = Array.from(picked).filter((e) => meta[e]?.risk === "high" && !before.has(e)).sort();
    if (risky.length && !(await confirmSheet({
      title: L("فرمت پرخطر به این نقش داده شود؟", "Give this role high-risk formats?"),
      text: L(`این فرمت‌ها می‌توانند کد اجرایی یا کلید خصوصی داشته باشند: ${risky.map((e) => "." + e).join("، ")}. تا وقتی بخش «ماکرو و محتوای فعال در اسناد» روی «مسدود شود» است، فایلی که واقعاً چنین محتوایی دارد باز هم منتقل نمی‌شود. این تغییر در رویدادها با هشدار ثبت می‌شود.`,
        `These formats can carry runnable code or private keys: ${risky.map((e) => "." + e).join(", ")}. While “Macros and active content in documents” stays on “Block it”, a file that really carries such content is still not transferred. The change is logged as a warning.`),
      confirm: L("بله، اضافه شود", "Yes, add them"),
    }))) return;
    const body = {
      display_name: val("role-display").trim(), description: val("role-desc").trim(), is_admin: checked("role-admin"),
      max_file_size_mb: intVal("role-file"), max_session_size_mb: intVal("role-sess"), max_files_per_session: intVal("role-count"),
      allowed_extensions: Array.from(picked), allowed_destination_ids: $$("[data-dest]", s.el).filter((x) => x.checked).map((x) => Number(x.dataset.dest)),
      active_content_action: ($$("[data-act]", s.el).find((x) => x.getAttribute("aria-checked") === "true") || {}).dataset?.act || "block",
      archive_action: ($$("[data-arc]", s.el).find((x) => x.getAttribute("aria-checked") === "true") || {}).dataset?.arc || "extract",
      software_action: soft,
      software_approvals: Number(($$("[data-swn]", s.el).find((x) => x.getAttribute("aria-checked") === "true") || {}).dataset?.swn || 1),
    };
    try {
      if (existing) await api(`/api/admin/roles/${existing.id}`, { method: "PUT", json: body });
      else {
        const name = val("role-name").trim().toLowerCase();
        if (!/^[a-z0-9_-]{2,64}$/.test(name)) return show(L("نام فنی باید دست‌کم دو نویسه داشته باشد و فقط از حروف انگلیسی، عدد، - یا _ ساخته شود.", "The technical name needs at least two Latin letters, digits, - or _."));
        await api("/api/admin/roles", { method: "POST", json: Object.assign(body, { name }) });
      }
      s.close();
      toast(L("نقش ذخیره شد.", "Role saved."), "ok");
      drawPage();
    } catch (ex) { show(ex.message); }
  }));
}

/* custom formats: customer-specific file types (signature or plain text) that roles can then allow */
async function drawCustomFormats(box, tabsHtml) {
  const list = await api("/api/admin/custom-formats");
  box.innerHTML = `${pageHead(L("نقش‌ها و فرمت‌ها", "Roles & formats"), L("برای فایل‌های خاص سازمان (مثلاً خروجی یک نرم‌افزار خاص یا فرمتی که فقط داخل سازمان به کار می‌رود)، پسوند و چند بایت ثابت اول فایل را تعریف کنید. بعد آن را مثل هر فرمت دیگری در نقش‌های لازم علامت بزنید.", "For a customer's own file types (an application's export, an in-house format) define the extension and the file's leading signature. Then tick it in the roles like any other format."),
    `<button type="button" class="btn btn-primary" id="add-cfmt">${ic("plus")}<span>${L("فرمت سفارشی تازه", "New custom format")}</span></button>`)}
    ${tabsHtml}
    <div class="banner warn" style="margin-bottom:14px">${ic("alert")}<div>${L("در فرمت سفارشی فقط چند بایت اول فایل بررسی می‌شود و فایل با آنتی‌ویروس‌ها اسکن می‌شود؛ ساختار کامل فایل بررسی نمی‌شود. فایل اجرایی، اسکریپت و فایل نصب هیچ‌وقت قابل تعریف نیستند، و چند بایت اولی که مخصوص فایل‌های اجرایی است همیشه رد می‌شود.", "A custom format gets the leading-signature check and the antivirus scan, not a full structure check. Executables, scripts and installers can never be defined, and executable signatures are always rejected.")}</div></div>
    ${list.length ? `<div class="group">${list.map((f) => `<div class="item">
      <span class="item-icon neutral">${ic("sliders", "ic-sm")}</span>
      <div class="grow" style="min-width:0"><div class="row wrap"><span class="item-title mono">.${esc(f.ext)}</span>${f.label ? `<span class="muted">${esc(f.label)}</span>` : ""}
        ${stateChip("", f.kind === "text" ? L("متن", "Text") : L("امضا", "Signature"))}${f.now_builtin ? stateChip("ok", L("حالا در فهرست اصلی هست", "Now built in")) : ""}</div>
        ${f.now_builtin ? `<div class="item-sub">${L("کیوسک این فرمت را حالا خودش کامل بررسی می‌کند و این تعریف دیگر به کار نمی‌رود. نقش‌ها علامت این فرمت را نگه می‌دارند. اگر این تعریف را حذف کنید، علامتش از نقش‌ها هم برداشته می‌شود.", "The kiosk now checks this format fully itself, so this definition is no longer used. Roles keep their tick. Deleting this definition also unticks the format in the roles.")}</div>` : ""}
        <div class="item-sub mono ltr">${f.kind === "text" ? L("فقط متن ساده (بدون داده باینری)", "plain text, no binary data") : esc(f.signatures.map((x) => `@${x.offset}: ${x.hex.match(/../g).join(" ").toUpperCase()}`).join(" | "))}${f.max_size_mb ? " · ≤ " + esc(mbText(f.max_size_mb)) : ""}</div>
        <div class="item-sub">${f.roles.length ? L("مجاز در: ", "Allowed in: ") + esc(f.roles.join(L("، ", ", "))) : L("هنوز برای هیچ نقشی انتخاب نشده", "Not ticked in any role yet")}</div></div>
      <span class="item-end"><button type="button" class="btn btn-plain btn-sm" data-cdel="${f.id}">${ic("trash", "ic-sm")}<span>${L("حذف", "Delete")}</span></button></span></div>`).join("")}</div>`
      : emptyState("sliders", L("هنوز فرمت سفارشی تعریف نشده", "No custom format yet"), L("فرمت‌های رایج (رسانه، آفیس، PDF، نقشه‌کشی، جی‌آی‌اس، داده‌های علمی، پزشکی، ایمیل، گواهی و فناوری اطلاعات) از قبل در فهرست نقش‌ها هستند و کیوسک خودش بررسی‌شان می‌کند.", "Common formats (media, Office, PDF, CAD, GIS, science, medical, e-mail, certificates and IT) are already in the role list and checked by the kiosk itself."))}`;
  bindTabs(box, "roles");
  $("#add-cfmt").addEventListener("click", customFormatSheet);
  $$("[data-cdel]", box).forEach((b) => b.addEventListener("click", async () => {
    const f = list.find((x) => x.id === Number(b.dataset.cdel));
    if (!(await confirmSheet({ title: L(`فرمت «.${f.ext}» حذف شود؟`, `Delete the format “.${f.ext}”?`), text: L("از همه نقش‌هایی هم که آن را مجاز کرده‌اند برداشته می‌شود.", "It is also removed from every role that allows it."), confirm: L("حذف فرمت", "Delete format"), danger: true }))) return;
    try { await api(`/api/admin/custom-formats/${f.id}`, { method: "DELETE" }); toast(L("فرمت حذف شد.", "Format deleted."), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
  }));
}
function customFormatSheet() {
  const s = sheet({
    title: L("فرمت سفارشی تازه", "New custom format"),
    body: `<div class="form-grid">
        ${field(L("پسوند", "Extension"), `<input class="input ltr mono" id="cf-ext" placeholder="dwg" />`, L("بدون نقطه بنویسید. پسوند فایل اجرایی و اسکریپت پذیرفته نمی‌شود.", "Without the dot. Executables and scripts are refused."))}
        ${field(L("نام نمایشی", "Display name"), `<input class="input" id="cf-label" placeholder="${L("نقشه‌های اتوکد", "AutoCAD drawings")}" />`)}
      </div>
      ${field(L("نوع بررسی", "Check"), `<div class="seg" role="radiogroup" id="cf-kind"><button type="button" role="radio" data-k="signature" aria-checked="true">${L("بایت‌های شناسایی اول فایل", "Leading signature")}</button><button type="button" role="radio" data-k="text" aria-checked="false">${L("متن ساده", "Plain text")}</button></div>`)}
      <div id="cf-sig-box">${field(L("بایت‌های شناسایی (هگز)", "Signature (hex bytes)"), `<div class="input-row"><input class="input ltr mono" id="cf-off" type="number" min="0" value="0" style="max-width:90px" aria-label="${L("فاصله از ابتدا", "Offset")}" /><input class="input ltr mono" id="cf-hex" placeholder="41 43 31 30" /></div>`, L("چند بایت ثابت که هر فایل از این نوع در جای مشخصی دارد: فاصله از ابتدای فایل (به بایت) و خود بایت‌ها به صورت هگز. اگر چند حالت دارد، آن‌ها را با «|» جدا کنید؛ مثلاً 0:41433130 | 0:41433135.", "Offset from the start (bytes) and the bytes that must be there. Separate several with “|”, e.g. 0:41433130 | 0:41433135."))}</div>
      ${field(L("بزرگ‌ترین فایل", "Largest file"), `<div class="input-row"><input class="input ltr" type="number" min="0" id="cf-max" value="0" /><span class="input-suffix">MB</span></div>`, L("صفر یعنی بدون محدودیت.", "0 means no limit."))}
      <div class="missing-line hidden" id="cf-err" role="alert"></div>`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button><button type="button" class="btn btn-primary" id="cf-save">${L("ساختن فرمت", "Create format")}</button>`,
  });
  let kind = "signature";
  $$("[data-k]", s.el).forEach((b) => b.addEventListener("click", () => {
    kind = b.dataset.k; $$("[data-k]", s.el).forEach((x) => x.setAttribute("aria-checked", String(x === b)));
    $("#cf-sig-box", s.el).classList.toggle("hidden", kind !== "signature");
  }));
  $("#cf-save", s.el).addEventListener("click", (e) => busy(e.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
    const raw = val("cf-hex").trim();
    const sigs = kind !== "signature" ? [] : raw.split("|").map((part) => {
      const m = part.trim().match(/^(\d+)\s*:\s*(.+)$/);
      return m ? { offset: Number(m[1]), hex: m[2].trim() } : { offset: intVal("cf-off"), hex: part.trim() };
    }).filter((x) => x.hex);
    try {
      await api("/api/admin/custom-formats", { method: "POST", json: { ext: val("cf-ext").trim(), label: val("cf-label").trim(), kind, signatures: sigs, max_size_mb: intVal("cf-max") } });
      s.close(); toast(L("فرمت ساخته شد. حالا آن را در نقش‌های لازم علامت بزنید.", "Format created. Now tick it in the roles that need it."), "ok"); drawPage();
    } catch (ex) { const el = $("#cf-err", s.el); el.textContent = ex.message; el.classList.remove("hidden"); }
  }));
}

/* Users and sign-in sessions: account.js. */
/* ---------------------------------------------------------------- support & remote sessions (2.2) */
PAGES.support = async (box) => {
  const d = await api("/api/admin/support");
  const r = d.remote;
  const sess = r.session;
  const open = d.requests.filter((x) => x.status === "open");
  const ready = r.enabled && r.servers && r.nft;
  const ctxText = (c) => [c.view === "login" ? L("صفحه ورود", "Sign-in screen") : c.view === "admin" ? L("پنل مدیریت", "Admin panel") : c.view === "history" ? L("انتقال‌های من", "My transfers") : c.step_name ? L(`قدم ${num(Number(c.step) || 0)}: ${c.step_name}`, `Step ${c.step}: ${c.step_name}`) : "", c.device ? L(`حافظه ${c.device}`, `drive ${c.device}`) : ""].filter(Boolean).join(" · ");
  const reqRow = (q) => `<div class="item">
      <span class="item-icon ${q.status === "open" ? "" : "neutral"}">${ic("lifebuoy")}</span>
      <div class="grow" style="min-width:0">
        <div class="row wrap"><span class="item-title">${esc(q.display_name || q.username || L("بدون نام (صفحه ورود)", "No name (sign-in screen)"))}</span>${q.username ? `<span class="mono faint small">${esc(q.username)}</span>` : ""}
          ${q.status === "open" ? stateChip("warn", L("منتظر", "Waiting")) : q.status === "handled" ? stateChip("ok", L("رسیدگی شد", "Handled")) : stateChip("off", L("لغو شد", "Cancelled"))}</div>
        <div class="item-sub">${esc(when(q.created_at))} · ${esc(q.kiosk_name)} · <span class="mono">${esc(q.client_ip)}</span></div>
        ${ctxText(q.context || {}) ? `<div class="item-sub">${ic("dashboard", "ic-sm")} ${esc(ctxText(q.context))}</div>` : ""}
        ${q.context?.error ? `<div class="item-sub" style="color:var(--warn)">${esc(q.context.error)}</div>` : ""}
        ${q.message ? `<div class="item-sub">«${esc(q.message)}»</div>` : ""}
        ${q.handled_by ? `<div class="item-sub faint">${L("رسیدگی:", "Handled by")} ${esc(q.handled_by)} · ${esc(when(q.handled_at))}</div>` : ""}
      </div>
      ${q.status === "open" ? `<span class="item-end row">${ready && !sess ? `<button type="button" class="btn btn-secondary btn-sm" data-remote="${q.id}">${ic("monitor", "ic-sm")}<span>${L("دیدن صفحه", "View screen")}</span></button>` : ""}
        <button type="button" class="btn btn-quiet btn-sm" data-handle="${q.id}">${ic("check", "ic-sm")}<span>${L("رسیدگی شد", "Done")}</span></button></span>` : ""}</div>`;
  let remoteCard;
  if (sess) {
    remoteCard = `<div class="banner warn" id="rs-active">${ic("monitor")}<div class="b-body"><div class="b-title">${L("جلسه از راه دور در حال اجراست", "A remote session is running")}</div>
      <div class="b-text">${L(`${esc(sess.admin)} از نشانی ${esc(sess.admin_ip)}، ${sess.view_only ? "فقط مشاهده" : "با کنترل"}، تا ${when(sess.expires_at)}. روی صفحه کیوسک نوار هشدار دیده می‌شود و کاربر هر وقت بخواهد می‌تواند جلسه را تمام کند.`, `${esc(sess.admin)} from ${esc(sess.admin_ip)}, ${sess.view_only ? "view only" : "with control"}, until ${when(sess.expires_at)}. The kiosk shows a warning bar and the user can end it.`)}${sess.by_console ? ` ${L("این جلسه از کنسول مرکزی شروع شده است؛ نمایشگر فقط برای مدیری باز می‌شود که از همان رایانه‌ای که در کنسول درخواست داد وارد این پنل شده باشد.", "This session was started from the central console; the viewer opens only for an administrator signed in to this panel from the same computer that asked on the console.")}` : ""}</div>
      <div class="row wrap" style="margin-top:10px">${sess.viewer === "web" && sess.mine ? `<button type="button" class="btn btn-primary btn-sm" id="rs-open">${ic("monitor", "ic-sm")}<span>${L("باز کردن نمایشگر در مرورگر", "Open the viewer in the browser")}</span></button>` : ""}<button type="button" class="btn btn-secondary btn-sm" id="rs-stop">${ic("x", "ic-sm")}<span>${L("پایان جلسه", "End session")}</span></button></div></div></div>`;
  } else if (!r.enabled) {
    remoteCard = `<div class="banner info">${ic("lock")}<div class="b-body"><div class="b-title">${L("پشتیبانی از راه دور خاموش است", "Remote support is off")}</div>
      <div class="b-text">${L("برای امنیت، فقط کسی که روی خود کیوسک دسترسی root دارد می‌تواند آن را روشن کند:", "For security, only someone with root on the kiosk itself can turn it on:")} <span class="mono ltr" style="display:block;margin-top:4px">sudo kiosk-mav-ctl remote-support on</span></div></div></div>`;
  } else if (!ready) {
    remoteCard = `<div class="banner warn">${ic("alert")}<div class="b-body"><div class="b-title">${L("ابزار جلسه از راه دور کامل نیست", "Remote session tools are missing")}</div>
      <div class="b-text">${!r.servers ? L("wayvnc (برای نمایش cage) یا x11vnc (برای Xorg) نصب نیست.", "wayvnc (for cage) or x11vnc (for Xorg) is not installed.") : ""} ${!r.nft ? L("nftables نصب نیست؛ بدون آن نمی‌شود جلسه را فقط به رایانه شما محدود کرد، پس جلسه شروع نمی‌شود.", "nftables is not installed; without it the session cannot be limited to your computer, so it does not start.") : ""}</div></div></div>`;
  } else {
    remoteCard = `<div class="banner info">${ic("monitor")}<div class="b-body"><div class="b-title">${L("پشتیبانی از راه دور آماده است", "Remote support is ready")}</div>
      <div class="b-text">${L("صفحه کیوسک را همین‌جا در مرورگر می‌بینید (لازم نیست برنامه‌ای نصب کنید) یا با یک برنامه VNC. جلسه فقط برای همین رایانه شما و برای مدت محدود باز می‌شود.", "You watch the session right here in the browser (nothing to install) or with a VNC app; it opens for this computer of yours only, for a limited time.")}${r.fingerprint ? ` ${L("اثر انگشت گواهی امنیتی", "Certificate fingerprint")}: <span class="mono ltr small">${esc(r.fingerprint)}</span>` : ""}</div>
      <div style="margin-top:10px"><button type="button" class="btn btn-primary btn-sm" id="rs-start">${ic("monitor", "ic-sm")}<span>${L("شروع جلسه از راه دور", "Start a remote session")}</span></button></div></div></div>`;
  }
  box.innerHTML = `${pageHead(L("پشتیبانی", "Support"), L(`درخواست‌های کمک از کیوسک <bdi>${esc(d.kiosk.name)}</bdi> (<bdi>${esc(d.kiosk.address || d.kiosk.host)}</bdi>) و دیدن صفحه کیوسک از راه دور.`, `Help requests from the kiosk <bdi>${esc(d.kiosk.name)}</bdi> (<bdi>${esc(d.kiosk.address || d.kiosk.host)}</bdi>) and viewing its screen remotely.`))}
    ${remoteCard}
    <h2 class="section-title">${L("درخواست‌های پشتیبانی", "Support requests")}${open.length ? ` · ${num(open.length)} ${L("منتظر", "waiting")}` : ""}</h2>
    ${d.requests.length ? `<div class="group">${d.requests.map(reqRow).join("")}</div>` : `<div class="card">${emptyState("lifebuoy", L("درخواستی نیست", "No requests"), L("وقتی کسی روی کیوسک «درخواست پشتیبانی» را بزند، درخواستش اینجا و در رویدادها نشان داده می‌شود.", "When someone taps “Request support” on the kiosk, it appears here and in the events."))}</div>`}`;
  $$("[data-handle]", box).forEach((b) => b.addEventListener("click", (ev) => busy(ev.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
    try { await api(`/api/admin/support/${b.dataset.handle}/handle`, { method: "POST" }); drawPage(); } catch (err) { toast(err.message, "err"); }
  })));
  $$("[data-remote]", box).forEach((b) => b.addEventListener("click", () => remoteStartSheet(r, Number(b.dataset.remote))));
  if ($("#rs-start", box)) $("#rs-start", box).addEventListener("click", () => remoteStartSheet(r, null));
  if ($("#rs-open", box)) $("#rs-open", box).addEventListener("click", () => openRemoteViewer({ view_only: sess.view_only, expires_at: sess.expires_at }));
  if ($("#rs-stop", box)) $("#rs-stop", box).addEventListener("click", (ev) => busy(ev.currentTarget, L("در حال پایان دادن…", "Ending…"), async () => {
    try { await api("/api/admin/remote/stop", { method: "POST" }); toast(L("جلسه تمام شد.", "Session ended."), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
  }));
};
function remoteStartSheet(r, requestId) {
  const mins = [5, 15, 30, 60, 120].filter((m) => m <= r.max_minutes);
  const s = sheet({
    title: L("شروع جلسه از راه دور", "Start a remote session"),
    body: `${field(L("روش اتصال", "Connection"), `<div class="seg" role="radiogroup" id="rs-viewer"><button type="button" role="radio" data-rv="web" aria-checked="true">${L("در مرورگر", "In the browser")}</button><button type="button" role="radio" data-rv="app" aria-checked="false">${L("برنامه VNC", "VNC app")}</button></div>`, L("پیشنهاد: در مرورگر؛ نه برنامه‌ای لازم است، نه رمز جداگانه.", "Suggested: in the browser; nothing to install and no separate password."))}
      ${field(L("نوع دسترسی", "Access"), `<div class="seg" role="radiogroup" id="rs-mode"><button type="button" role="radio" data-vo="1" aria-checked="true">${L("فقط مشاهده", "View only")}</button><button type="button" role="radio" data-vo="0" aria-checked="false">${L("مشاهده و کنترل", "View and control")}</button></div>`, L("پیشنهاد: فقط مشاهده. در حالت «با کنترل»، می‌توانید با موس و صفحه‌کلید خودتان روی کیوسک کار کنید.", "Suggested: view only. With control you can use the kiosk's mouse and keyboard."))}
      ${field(L("مدت", "Duration"), `<select class="select" id="rs-min">${mins.map((m) => `<option value="${m}" ${m === r.default_minutes ? "selected" : ""}>${L(`${num(m)} دقیقه`, `${m} minutes`)}</option>`).join("")}</select>`, L("بعد از این مدت جلسه خودش بسته می‌شود.", "The session closes by itself after this."))}
      <div class="banner info" style="margin-top:4px">${ic("info")}<div class="b-body"><div class="b-text">${L("فقط همین رایانه‌ای که این صفحه را باز کرده می‌تواند وصل شود. روی صفحه کیوسک نوار هشدار دیده می‌شود و کاربر هر وقت بخواهد می‌تواند جلسه را تمام کند. همه چیز در رویدادها ثبت می‌شود.", "Only the computer that has this page open can connect. The kiosk shows a warning bar and the user can end the session. Everything is logged.")}</div></div></div>
      <div class="missing-line hidden" id="rs-err" role="alert"></div>`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button><button type="button" class="btn btn-primary" id="rs-go">${ic("monitor")}<span>${L("شروع", "Start")}</span></button>`,
  });
  $$("[data-vo]", s.el).forEach((b) => b.addEventListener("click", () => $$("[data-vo]", s.el).forEach((x) => x.setAttribute("aria-checked", String(x === b)))));
  $$("[data-rv]", s.el).forEach((b) => b.addEventListener("click", () => $$("[data-rv]", s.el).forEach((x) => x.setAttribute("aria-checked", String(x === b)))));
  $("#rs-go", s.el).addEventListener("click", (ev) => busy(ev.currentTarget, L("در حال شروع…", "Starting…"), async () => {
    const viewOnly = ($$("[data-vo]", s.el).find((x) => x.getAttribute("aria-checked") === "true") || {}).dataset?.vo !== "0";
    const viewer = ($$("[data-rv]", s.el).find((x) => x.getAttribute("aria-checked") === "true") || {}).dataset?.rv === "app" ? "app" : "web";
    try {
      const res = await api("/api/admin/remote/start", { method: "POST", json: { minutes: Number(val("rs-min")), view_only: viewOnly, request_id: requestId, viewer } });
      s.close(); drawPage(); if (res.viewer === "web") openRemoteViewer(res); else remoteDetailsSheet(res);
    } catch (err) { const el = $("#rs-err", s.el); el.textContent = err.message; el.classList.remove("hidden"); }
  }));
}
/* Browser viewer (noVNC, vendored; the backend bridges the WebSocket to the kiosk's VNC server). */
let rfbLoader = null;
function loadRfb() {
  if (window.KMRFB) return Promise.resolve();
  if (!rfbLoader) rfbLoader = new Promise((ok, fail) => {
    const sc = document.createElement("script");
    sc.src = "/static/vendor/novnc/novnc-rfb.js";
    sc.onload = () => (window.KMRFB ? ok() : fail(new Error("viewer")));
    sc.onerror = () => { rfbLoader = null; fail(new Error("viewer")); };
    document.head.appendChild(sc);
  });
  return rfbLoader;
}
async function openRemoteViewer(info) {
  if ($("#rv-overlay")) return;
  const ov = document.createElement("div");
  ov.id = "rv-overlay"; ov.className = "rv-overlay"; ov.setAttribute("role", "dialog"); ov.setAttribute("aria-modal", "true");
  ov.innerHTML = `<div class="rv-bar"><div class="rv-title">${ic("monitor", "ic-sm")} <span>${L("صفحه کیوسک", "Kiosk screen")}</span>
      <span class="chip" id="rv-state">${L("در حال اتصال…", "Connecting…")}</span>
      <span class="chip">${info.view_only ? L("فقط مشاهده", "View only") : L("مشاهده و کنترل", "View and control")}</span></div>
    <div class="row"><button type="button" class="btn btn-secondary btn-sm" id="rv-close">${L("بستن نمایشگر", "Close viewer")}</button>
      <button type="button" class="btn btn-danger btn-sm" id="rv-end">${ic("x", "ic-sm")}<span>${L("پایان جلسه", "End session")}</span></button></div></div>
    <div class="rv-stage" id="rv-stage"></div>`;
  document.body.appendChild(ov);
  let rfb = null;
  const state = (t) => { const e = $("#rv-state", ov); if (e) e.textContent = t; };
  const close = () => { try { if (rfb) rfb.disconnect(); } catch { /* already closed */ } rfb = null; ov.remove(); };
  $("#rv-close", ov).addEventListener("click", close);
  $("#rv-end", ov).addEventListener("click", async () => {
    try { await api("/api/admin/remote/stop", { method: "POST" }); toast(L("جلسه تمام شد.", "Session ended."), "ok"); } catch (err) { toast(err.message, "err"); }
    close(); if (S.view === "admin") drawPage();
  });
  try { await loadRfb(); } catch { state(L("نمایشگر بارگذاری نشد", "Viewer could not load")); return; }
  const url = `${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/api/admin/remote/ws`;
  rfb = new window.KMRFB($("#rv-stage", ov), url, { wsProtocols: ["binary"] });
  rfb.viewOnly = Boolean(info.view_only);
  rfb.scaleViewport = true;
  rfb.resizeSession = false;
  rfb.background = "#000";
  rfb.showDotCursor = true;  // a dot where the pointer is whenever the server sends no cursor image
  rfb.addEventListener("connect", () => state(L("وصل است", "Connected")));
  rfb.addEventListener("disconnect", (ev) => {
    state(ev.detail && ev.detail.clean ? L("قطع شد", "Disconnected") : L("اتصال برقرار نشد یا جلسه تمام شد", "Could not connect, or the session ended"));
    rfb = null;
  });
  rfb.addEventListener("securityfailure", () => state(L("اتصال به دلیل مشکل امنیتی برقرار نشد", "Security failure")));
}
function remoteDetailsSheet(res) {
  const s = sheet({
    title: L("جلسه از راه دور شروع شد", "Remote session started"),
    body: `<p class="muted">${L("با یک برنامه VNC که اتصال رمزگذاری‌شده (TLS یا VeNCrypt) دارد، مثل TigerVNC یا RealVNC، وصل شوید. رمز فقط همین یک بار نشان داده می‌شود؛ آن را یادداشت کنید.", "Connect with a VNC app that supports TLS (VeNCrypt), such as TigerVNC or RealVNC. The password is shown only this once.")}</p>
      <dl class="kv" style="margin-top:12px">
        <dt>${L("نشانی", "Address")}</dt><dd class="mono ltr">${esc(res.host)}:${num(res.port, { useGrouping: false })}</dd>
        <dt>${L("نام کاربری", "User name")}</dt><dd class="mono ltr">support</dd>
        <dt>${L("رمز یک‌بارمصرف", "One-time password")}</dt><dd><span class="mono ltr" id="rs-pw" style="font-size:20px;letter-spacing:2px">${esc(res.password)}</span> <button type="button" class="btn btn-quiet btn-sm" id="rs-copy">${ic("copy", "ic-sm")}<span>${L("کپی", "Copy")}</span></button></dd>
        <dt>${L("دسترسی", "Access")}</dt><dd>${res.view_only ? L("فقط مشاهده", "View only") : L("مشاهده و کنترل", "View and control")}</dd>
        <dt>${L("پایان", "Ends")}</dt><dd>${esc(when(res.expires_at))}</dd>
        ${res.fingerprint ? `<dt>${L("اثر انگشت گواهی امنیتی", "Certificate fingerprint")}</dt><dd class="mono ltr small" style="word-break:break-all">${esc(res.fingerprint)}</dd>` : ""}
      </dl>
      <p class="muted small" style="margin-top:12px">${L("اگر برنامه VNC درباره گواهی امنیتی سؤال کرد، اثر انگشتی را که نشان می‌دهد با همین مقایسه کنید؛ اگر یکی بود، بپذیرید.", "If the VNC app asks about the certificate, compare its fingerprint with this one.")}</p>`,
    foot: `<button type="button" class="btn btn-primary" data-close>${L("بستن", "Close")}</button>`,
  });
  $("#rs-copy", s.el).addEventListener("click", () => { try { navigator.clipboard.writeText(res.password); toast(L("رمز کپی شد.", "Password copied."), "ok"); } catch { /* clipboard blocked */ } });
}

/* ---- secure org storage (2.2) ---- */
// 2.5.1: its own page under Transfer (it was a tab of Users); only a kiosk has it
PAGES.securestore = (box) => (appRole() === "kiosk" ? drawSecureStorage(box, "") : PAGES.overview(box));
async function drawSecureStorage(box, tabsHtml) {
  const ov = await api("/api/admin/secure-storage");
  const drives = ov.drives.filter((d) => !d.retired);
  const byUser = Object.fromEntries(ov.assignments.map((a) => [a.username, a]));
  const people = ov.users.map((u) => ({ username: u.username.toLowerCase(), display: u.display_name || u.username, active: u.is_active }));
  ov.assignments.forEach((a) => { if (!people.some((p) => p.username === a.username)) people.push({ username: a.username, display: a.username, active: true, external: true }); });
  const storageText = (a) => !a ? L("ندارد", "None")
    : a.kind === "drive" ? L(`حافظه سازمانی «${a.label}»`, `Org drive “${a.label}”`) : L(`پوشه شخصی: ${a.label}`, `Personal folder: ${a.label}`);
  box.innerHTML = `${pageHead(L("حافظه امن سازمانی", "Secure org storage"), L("به هر کاربر یک جای امن و شخصی برای ذخیره فایل‌ها بدهید: یک فلش یا هارد سازمانی ثبت‌شده، یا پوشه شخصی روی سرور سازمان. فقط خود آن کاربر این گزینه را در قدم «مقصد» می‌بیند.", "Give each user their own protected destination: a registered org drive or a personal folder on a company server. Only that user sees it in the Destination step."),
    `<button type="button" class="btn btn-primary" id="reg-drive">${ic("plus")}<span>${L("ثبت حافظه سازمانی", "Register an org drive")}</span></button>`)}
    ${tabsHtml}
    <h2 class="section-title">${L("حافظه‌های سازمانی", "Org drives")}</h2>
    ${drives.length ? `<div class="group">${drives.map((d) => `<div class="item">
      <span class="item-icon">${ic("shield")}</span>
      <div class="grow" style="min-width:0">
        <div class="row wrap"><span class="item-title">${esc(d.label)}</span>${d.connected ? stateChip("ok", L("وصل است", "Connected")) : stateChip("off", L("وصل نیست", "Not connected"))}
          ${d.assigned_to ? stateChip("tint", d.assigned_to) : stateChip("warn", L("به کسی داده نشده", "Not assigned"))}</div>
        <div class="item-sub">${esc([[d.vendor, d.model].filter(Boolean).join(" "), d.size_bytes ? bytes(d.size_bytes) : "", d.filesystem].filter(Boolean).join(" · "))} · <span class="mono">${esc(d.serial)}</span></div>
        <div class="item-sub">${L("ثبت ", "Registered ")}${esc(when(d.registered_at))}${d.last_used_at ? L(" · آخرین استفاده ", " · last used ") + esc(when(d.last_used_at)) : ""}</div>
      </div>
      <span class="item-end">${manageBtn(`data-drive="${d.id}"`)}</span></div>`).join("")}</div>`
    : `<div class="empty-line">${ic("shield")}<span>${L("هنوز حافظه‌ای ثبت نشده. حافظه سازمانی را به کیوسک وصل کنید و «ثبت حافظه سازمانی» را بزنید.", "No drive registered yet. Plug the company drive into the kiosk and tap “Register an org drive”.")}</span></div>`}
    <h2 class="section-title">${L("مقصد امن هر کاربر", "Each user's secure destination")}</h2>
    <div class="group">${people.map((p) => { const a = byUser[p.username]; return `<div class="item">
      <span class="avatar" aria-hidden="true">${esc(initials(p.display))}</span>
      <div class="grow" style="min-width:0">
        <div class="row wrap"><span class="item-title">${esc(p.display)}</span><span class="mono faint small">${esc(p.username)}</span>${p.active ? "" : stateChip("warn", L("غیرفعال", "Inactive"))}${p.external ? stateChip("off", "LDAP/SSO") : ""}</div>
        <div class="item-sub">${a ? ic(a.kind === "drive" ? "usb" : "folder", "ic-sm") + " " : ""}${esc(storageText(a))}</div>
      </div>
      <span class="item-end"><button type="button" class="btn btn-secondary btn-sm" data-assign="${esc(p.username)}">${a ? L("تغییر", "Change") : L("تعیین", "Assign")}</button></span></div>`; }).join("")}</div>
    <h2 class="section-title">${L("رسید امضاشده", "Signed receipt")}</h2>
    <div class="group">${toggleRow("ss-receipt", L("روی حافظه‌های سازمانی، رسید امضاشده هم کنار فایل‌ها ذخیره شود", "Also save the signed receipt next to the files on org drives"), L("دو فایل _SCAN_MANIFEST.json و .sig در پوشه هر انتقال. پوشه‌های شخصی از تنظیم همان مقصدی پیروی می‌کنند که رویش ساخته شده‌اند. رسید در هر حال در کیوسک می‌ماند و از «انتقال‌ها» دریافت می‌شود.", "Two files, _SCAN_MANIFEST.json and .sig, in every transfer folder. Personal folders follow the setting of the destination they live on. The receipt always stays on the kiosk and can be downloaded from Transfers."), Boolean(ov.org_drive_receipt))}</div>
    <p class="muted small" style="margin-top:12px">${L("برای کاربر LDAP یا SSO که هنوز یک بار هم وارد نشده، می‌توانید با نام کاربری‌اش حافظه امن تعیین کنید.", "You can also assign an LDAP or SSO user who has not signed in yet, by user name.")}
      <button type="button" class="btn btn-quiet btn-sm" id="assign-other">${L("تعیین با نام کاربری…", "Assign by user name…")}</button></p>`;
  if (tabsHtml) bindTabs(box, "users");
  $("#ss-receipt").addEventListener("change", async (e) => {
    try { await api("/api/admin/secure-storage-settings", { method: "PUT", json: { write_manifest: e.target.checked } }); toast(e.target.checked ? L("از این به بعد رسید امضاشده روی حافظه‌های سازمانی هم ذخیره می‌شود.", "The signed receipt is now saved on org drives too.") : L("از این به بعد روی حافظه‌های سازمانی فقط خود فایل‌ها ذخیره می‌شوند.", "Org drives now get only the files themselves."), "ok"); }
    catch (err) { e.target.checked = !e.target.checked; toast(err.message, "err"); }
  });
  $("#reg-drive").addEventListener("click", () => registerDriveSheet(ov));
  $$("[data-assign]", box).forEach((b) => b.addEventListener("click", () => assignSecureSheet(ov, b.dataset.assign)));
  $("#assign-other").addEventListener("click", () => assignSecureSheet(ov, ""));
  $$("[data-drive]", box).forEach((b) => b.addEventListener("click", () => {
    const d = drives.find((x) => x.id === Number(b.dataset.drive));
    menu(b, [
      { label: L("تغییر نام", "Rename"), icon: "sliders", run: () => renameDriveSheet(d) },
      "-",
      { label: L("بازنشسته کردن حافظه", "Retire drive"), icon: "trash", danger: true, run: async () => {
        if (!(await confirmSheet({ title: L(`حافظه «${d.label}» بازنشسته شود؟`, `Retire the drive “${d.label}”?`),
          text: L("از این به بعد هیچ فایلی روی آن نوشته نمی‌شود و اگر به کاربری داده شده بود، از او گرفته می‌شود. فایل‌هایی که از قبل روی آن هست دست نمی‌خورند. اگر حافظه گم یا دزدیده شده، همین کار را بکنید.", "Nothing is written to it any more, and it is taken away from its user. Files already on it are not touched. Do this if it was lost or stolen."),
          confirm: L("کنار گذاشتن", "Retire"), danger: true }))) return;
        try { const r = await api(`/api/admin/org-drives/${d.id}/retire`, { method: "POST" }); toast(r.unassigned_users.length ? L(`حافظه بازنشسته شد و از ${r.unassigned_users.join("، ")} گرفته شد.`, `Drive retired and taken from ${r.unassigned_users.join(", ")}.`) : L("حافظه بازنشسته شد.", "Drive retired."), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
      } },
    ]);
  }));
}
function registerDriveSheet(ov) {
  const c = ov.candidates;
  const s = sheet({
    title: L("ثبت حافظه سازمانی", "Register an org drive"),
    body: c.length ? `<p class="muted">${L("حافظه‌ای را که سازمان برای این کار در نظر گرفته انتخاب کنید. کیوسک یک فایل شناسایی امضاشده روی آن می‌نویسد و از این به بعد آن را با شماره سریال و همین فایل می‌شناسد.", "Choose the drive the company set aside for this. The kiosk writes a signed marker file to it and from now on knows it by its serial number and that marker.")}</p>
      <div class="choices" role="radiogroup" id="rd-list">${c.map((d, i) => `
        <button type="button" class="choice" role="radio" data-cand="${esc(d.device_id)}" aria-checked="${i === 0 && d.writable}" ${d.writable ? "" : 'aria-disabled="true"'}>
          <span class="c-icon">${ic("usb")}</span><span><span class="c-title">${esc([d.vendor, d.model].filter(Boolean).join(" ") || d.name)}</span>
          <span class="c-text" style="display:block">${esc([bytes(d.size_bytes), d.filesystem].filter(Boolean).join(" · "))} · <span class="mono">${esc(d.serial)}</span></span>
          ${d.writable ? "" : `<span class="c-text" style="display:block;color:var(--warn)">${L("کیوسک روی این نوع حافظه نمی‌نویسد؛ آن را با exFAT، FAT32، NTFS یا ext4 قالب‌بندی کنید.", "This format is not supported. Format it as exFAT, FAT32, NTFS or ext4.")}</span>`}</span></button>`).join("")}</div>
      <div style="margin-top:16px">${field(L("نام حافظه", "Drive name"), `<input class="input" id="rd-label" maxlength="64" placeholder="${L("مثلاً: حافظه مالی ۱", "e.g. Finance 01")}" />`, L("همین نام را روی برچسب خود حافظه هم بنویسید تا کاربرش آن را بشناسد.", "The name you also write on the drive's sticker so its user recognises it."))}</div>
      <div class="banner info" style="margin-top:12px">${ic("info")}<div class="b-body"><div class="b-text">${L("روی حافظه فقط دو فایل کوچک شناسایی نوشته می‌شود و فایل‌های قبلی دست نمی‌خورند. کیوسک فقط هنگام انتقال و فقط در پوشه Kiosk-MAV روی آن می‌نویسد.", "Only two small marker files are written and existing files are left alone. The drive is opened for writing only during a transfer, and only into the Kiosk-MAV folder.")}</div></div></div>
      <div class="missing-line hidden" id="rd-err" role="alert"></div>`
      : `<div class="empty-line">${ic("usb")}<span>${L("هیچ حافظه تازه‌ای وصل نیست. حافظه سازمانی را به کیوسک وصل کنید و دوباره امتحان کنید. اگر رمز دارد، اول قفلش را باز کنید.", "No new drive is connected. Plug the company drive into the kiosk and try again. If it is encrypted, unlock it first.")}</span></div>`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button>${c.length ? `<button type="button" class="btn btn-primary" id="rd-save">${ic("shield")}<span>${L("ثبت حافظه", "Register drive")}</span></button>` : `<button type="button" class="btn btn-secondary" id="rd-retry">${ic("refresh")}<span>${L("بررسی دوباره", "Check again")}</span></button>`}`,
  });
  const retry = $("#rd-retry", s.el);
  if (retry) retry.addEventListener("click", async () => { s.close(); try { registerDriveSheet(await api("/api/admin/secure-storage")); } catch (err) { toast(err.message, "err"); } });
  if (!c.length) return;
  $$("[data-cand]", s.el).forEach((b) => b.addEventListener("click", () => {
    if (b.getAttribute("aria-disabled") === "true") return;
    $$("[data-cand]", s.el).forEach((x) => x.setAttribute("aria-checked", String(x === b)));
  }));
  $("#rd-save", s.el).addEventListener("click", (ev) => busy(ev.currentTarget, L("در حال نوشتن فایل شناسایی…", "Writing the marker…"), async () => {
    const pick = $$("[data-cand]", s.el).find((x) => x.getAttribute("aria-checked") === "true");
    const label = val("rd-label").trim();
    const err = (m) => { const el = $("#rd-err", s.el); el.textContent = m; el.classList.remove("hidden"); };
    if (!pick) return err(L("یک حافظه انتخاب کنید.", "Choose a drive."));
    if (!label) return err(L("برای حافظه یک نام بنویسید.", "Give the drive a name."));
    try {
      await api("/api/admin/org-drives", { method: "POST", json: { device_id: pick.dataset.cand, label } });
      s.close(); toast(L(`حافظه «${label}» ثبت شد. حالا آن را به کاربرش بدهید.`, `“${label}” registered. Now assign it to its user.`), "ok"); drawPage();
    } catch (ex) { err(ex.message); }
  }));
}
function renameDriveSheet(d) {
  const s = sheet({
    title: L("تغییر نام حافظه", "Rename drive"),
    body: `${field(L("نام حافظه", "Drive name"), `<input class="input" id="rn-label" maxlength="64" value="${esc(d.label)}" />`)}<div class="missing-line hidden" id="rn-err" role="alert"></div>`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button><button type="button" class="btn btn-primary" id="rn-save">${L("ذخیره", "Save")}</button>`,
  });
  $("#rn-save", s.el).addEventListener("click", (ev) => busy(ev.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
    try { await api(`/api/admin/org-drives/${d.id}`, { method: "PATCH", json: { label: val("rn-label").trim() } }); s.close(); toast(L("نام حافظه عوض شد.", "Drive renamed."), "ok"); drawPage(); }
    catch (ex) { const el = $("#rn-err", s.el); el.textContent = ex.message; el.classList.remove("hidden"); }
  }));
}
function assignSecureSheet(ov, username) {
  const cur = ov.assignments.find((a) => a.username === username.toLowerCase()) || null;
  const drives = ov.drives.filter((d) => !d.retired);
  const servers = ov.servers;
  const KINDS = [
    ["none", "x", L("ندارد", "None"), L("این کاربر حافظه امن سازمانی ندارد.", "This user has no secure org storage.")],
    ["drive", "usb", L("حافظه سازمانی ثبت‌شده", "Registered org drive"), L("یک فلش یا هارد سازمانی که فقط مال این کاربر است. فایل‌ها بعد از بررسی کامل روی همان حافظه ذخیره می‌شوند.", "A company stick or disk that belongs to this user only. Files are written to it after the full check.")],
    ["folder", "folder", L("پوشه شخصی روی سرور", "Personal folder on a server"), L("هر چه این کاربر می‌فرستد در پوشه خودش روی یکی از سرورهای سازمان ذخیره می‌شود.", "Everything this user sends lands in their own folder on one of the company servers.")],
  ];
  const kind0 = cur ? cur.kind : "none";
  const s = sheet({
    title: username ? L(`حافظه امن سازمانی «${username}»`, `Secure org storage for “${username}”`) : L("تعیین حافظه امن با نام کاربری", "Assign secure storage by user name"), wide: true,
    body: `${username ? "" : field(L("نام کاربری", "User name"), `<input class="input ltr" id="as-user" maxlength="128" autocomplete="off" />`, L("نام کاربری LDAP یا SSO، همان‌طور که هنگام ورود نوشته می‌شود.", "The LDAP or SSO user name, as typed at sign-in."))}
      <div class="choices" role="radiogroup" id="as-kind">${KINDS.map(([k, icon, t, d]) => `
        <button type="button" class="choice" role="radio" data-kind="${k}" aria-checked="${kind0 === k}"><span class="c-icon">${ic(icon)}</span>
          <span><span class="c-title">${esc(t)}</span><span class="c-text" style="display:block">${esc(d)}</span></span></button>`).join("")}</div>
      <div id="as-drive" style="margin-top:16px">${drives.length ? field(L("کدام حافظه؟", "Which drive?"), `<select class="select" id="as-drive-id">${drives.map((d) => {
        const taken = d.assigned_to && d.assigned_to !== username.toLowerCase();
        return `<option value="${d.id}" ${cur?.org_drive_id === d.id ? "selected" : ""} ${taken ? "disabled" : ""}>${esc(d.label)} · ${esc(d.serial)}${taken ? ` (${L("مال", "belongs to")} ${esc(d.assigned_to)})` : ""}</option>`; }).join("")}</select>`,
        L("هر حافظه فقط به یک کاربر داده می‌شود. کاربر هر بار که فایل منتقل می‌کند، آن را به کیوسک وصل می‌کند.", "Each drive goes to one user only. The user plugs it into the kiosk when transferring."))
        : `<div class="banner warn">${ic("info")}<div class="b-body"><div class="b-text">${L("هنوز حافظه سازمانی ثبت نشده. ابتدا آن را در همین صفحه با «ثبت حافظه سازمانی» ثبت کنید.", "No org drive registered yet. Register one first with “Register an org drive” on this page.")}</div></div></div>`}</div>
      <div id="as-folder" class="form-grid" style="margin-top:16px">
        ${field(L("سرور", "Server"), servers.length ? `<select class="select" id="as-dest">${servers.map((d) => `<option value="${d.id}" ${cur?.destination_id === d.id ? "selected" : ""}>${esc(d.name)}${d.enabled ? "" : ` (${L("خاموش", "off")})`}</option>`).join("")}</select>` : `<div class="muted small">${L("ابتدا در «مقصدها» یک سرور تعریف کنید.", "Add a server under Destinations first.")}</div>`)}
        ${field(L("پوشه شخصی", "Personal folder"), `<input class="input ltr" id="as-folder-t" maxlength="200" value="${esc(cur?.kind === "folder" ? cur.folder : "{username}")}" />`, L("به جای {username} نام کاربری هر کاربر گذاشته می‌شود؛ مثلاً people/{username}.", "{username} is replaced with the user name. For example people/{username}."))}
        <div class="span-2 muted small" id="as-preview"></div>
      </div>
      <div class="missing-line hidden" id="as-err" role="alert"></div>`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button>
      ${cur ? `<button type="button" class="btn btn-secondary" id="as-test">${ic("flask")}<span>${L("آزمایش", "Test")}</span></button>` : ""}
      <button type="button" class="btn btn-primary" id="as-save">${L("ذخیره", "Save")}</button>`,
  });
  const pick = () => ($$("[data-kind]", s.el).find((x) => x.getAttribute("aria-checked") === "true") || {}).dataset?.kind || "none";
  const who = () => (username || val("as-user")).trim().toLowerCase();
  const preview = () => {
    const el = $("#as-preview", s.el); const sel = $("#as-dest", s.el);
    if (!el || !sel) return;
    const name = sel.options[sel.selectedIndex]?.text || "";
    el.innerHTML = `${esc(L("فایل‌های این کاربر به اینجا می‌روند: ", "This user's files go to: "))}<bdi class="mono ltr">${esc(`${name} / ${(val("as-folder-t") || "{username}").replaceAll("{username}", who() || "…")}/…`)}</bdi>`;
  };
  const sync = () => {
    const k = pick();
    $("#as-drive", s.el).classList.toggle("hidden", k !== "drive");
    $("#as-folder", s.el).classList.toggle("hidden", k !== "folder");
    preview();
  };
  $$("[data-kind]", s.el).forEach((b) => b.addEventListener("click", () => { $$("[data-kind]", s.el).forEach((x) => x.setAttribute("aria-checked", String(x === b))); sync(); }));
  ["as-folder-t", "as-dest", "as-user"].forEach((id) => { const el = $(`#${id}`, s.el); if (el) el.addEventListener("input", preview); });
  sync();
  const err = (m) => { const el = $("#as-err", s.el); el.textContent = m; el.classList.toggle("hidden", !m); };
  $("#as-save", s.el).addEventListener("click", (ev) => busy(ev.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
    const k = pick();
    if (!who()) return err(L("نام کاربری را بنویسید.", "Type the user name."));
    const body = { kind: k };
    if (k === "drive") { if (!$("#as-drive-id", s.el)) return err(L("ابتدا یک حافظه سازمانی ثبت کنید.", "Register an org drive first.")); body.org_drive_id = Number(val("as-drive-id")); }
    if (k === "folder") { if (!$("#as-dest", s.el)) return err(L("ابتدا یک سرور تعریف کنید.", "Add a server first.")); body.destination_id = Number(val("as-dest")); body.folder = val("as-folder-t").trim() || "{username}"; }
    try {
      await api(`/api/admin/secure-storage/${encodeURIComponent(who())}`, { method: "PUT", json: body });
      s.close(); toast(k === "none" ? L("حافظه امن از این کاربر گرفته شد.", "Secure storage removed for this user.") : L("حافظه امن کاربر ذخیره شد.", "The user's secure storage was saved."), "ok"); drawPage();
    } catch (ex) { err(ex.message); }
  }));
  const tb = $("#as-test", s.el);
  if (tb) tb.addEventListener("click", (ev) => busy(ev.currentTarget, L("در حال آزمایش…", "Testing…"), async () => {
    try { const r = await api(`/api/admin/secure-storage/${encodeURIComponent(who())}/test`, { method: "POST" }); toast(said(r.message) || (r.ok ? L("انجام شد.", "Done.") : L("انجام نشد.", "Failed.")), r.ok ? "ok" : "err"); } catch (ex) { err(ex.message); }
  }));
}
function pwErrors(err) {
  const d = err.detail;
  if (d && typeof d === "object" && Array.isArray(d.errors)) return d.errors.map(said).join(" ");
  return err.message;
}
const PW_HINT = () => L("دست‌کم ۱۲ حرف، با سه نوع از حروف کوچک، بزرگ، عدد و نماد، و متفاوت با نام کاربری.", "At least 12 characters using three of lower case, upper case, digits and symbols, and not the user name.");
function roleOptions(roles, current) { return roles.map((r) => `<option value="${esc(r.name)}" ${r.name === current ? "selected" : ""}>${esc(r.display_name)}</option>`).join(""); }
function userSheet(roles) {
  const s = sheet({
    title: L("کاربر تازه", "New user"),
    body: `<div class="form-grid">
      ${field(L("نام کاربری", "User name"), `<input class="input ltr" id="nu-name" autocomplete="off" />`)}
      ${field(L("نام نمایشی", "Display name"), `<input class="input" id="nu-display" />`)}
      ${field(L("ایمیل", "Email"), `<input class="input ltr" id="nu-email" type="email" />`)}
      ${field(L("نقش", "Role"), `<select class="select" id="nu-role">${roleOptions(roles, "user")}</select>`)}
      <div class="span-2">${field(L("رمز اولیه", "First password"), `<input class="input ltr" id="nu-pw" type="password" autocomplete="new-password" />`, PW_HINT())}</div></div>
      <div class="group">${toggleRow("nu-must", L("در اولین ورود، رمزش را عوض کند", "Must change it on first sign-in"), "", true)}</div>
      <div class="missing-line hidden" id="nu-err" role="alert"></div>`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button><button type="button" class="btn btn-primary" id="nu-save">${L("ساختن حساب", "Create account")}</button>`,
  });
  $("#nu-save", s.el).addEventListener("click", (e) => busy(e.currentTarget, L("در حال ساختن…", "Creating…"), async () => {
    const err = $("#nu-err", s.el);
    try {
      await api("/api/auth/users", { method: "POST", json: { username: val("nu-name").trim(), display_name: val("nu-display").trim(), email: val("nu-email").trim(), role: val("nu-role"), password: val("nu-pw"), must_change_password: checked("nu-must") } });
      s.close(); toast(L("حساب ساخته شد.", "Account created."), "ok"); drawPage();
    } catch (ex) { err.textContent = pwErrors(ex); err.classList.remove("hidden"); }
  }));
}
function userRoleSheet(u, roles) {
  const s = sheet({
    title: L(`نقش ${u.username}`, `Role of ${u.username}`),
    body: `${field(L("نقش", "Role"), `<select class="select" id="ur-role">${roleOptions(roles, u.role)}</select>`, L("با تغییر نقش، این کاربر از همه جا خارج می‌شود و باید دوباره وارد شود.", "Changing the role signs this user out."))}<div class="missing-line hidden" id="ur-err" role="alert"></div>`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button><button type="button" class="btn btn-primary" id="ur-save">${L("ذخیره", "Save")}</button>`,
  });
  $("#ur-save", s.el).addEventListener("click", (e) => busy(e.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
    try { await api(`/api/auth/users/${u.id}`, { method: "PUT", json: { role: val("ur-role") } }); s.close(); toast(L("نقش تغییر کرد.", "Role changed."), "ok"); drawPage(); }
    catch (ex) { const err = $("#ur-err", s.el); err.textContent = ex.message; err.classList.remove("hidden"); }
  }));
}
function userPasswordSheet(u) {
  const s = sheet({
    title: L(`رمز تازه برای ${u.username}`, `New password for ${u.username}`),
    body: `${field(L("رمز تازه", "New password"), `<input class="input ltr" id="up-pw" type="password" autocomplete="new-password" />`, PW_HINT() + " " + L("کاربر همین حالا از همه جا خارج می‌شود و در ورود بعدی باید رمز را عوض کند.", "The user must change it at the next sign-in and is signed out now."))}<div class="missing-line hidden" id="up-err" role="alert"></div>`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button><button type="button" class="btn btn-primary" id="up-save">${L("ذخیره رمز", "Save password")}</button>`,
  });
  $("#up-save", s.el).addEventListener("click", (e) => busy(e.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
    try { await api(`/api/auth/users/${u.id}`, { method: "PUT", json: { password: val("up-pw") } }); s.close(); toast(L("رمز تازه ذخیره شد.", "New password saved."), "ok"); }
    catch (ex) { const err = $("#up-err", s.el); err.textContent = pwErrors(ex); err.classList.remove("hidden"); }
  }));
}
async function drawSessions(box, tabsHtml) {
  const rows = await api("/api/admin/sessions");
  const prov = { local: L("محلی", "Local"), ldap: "LDAP", oidc: "SSO" };
  box.innerHTML = `${pageHead(L("کاربران", "Users"), L("چه کسی الان وارد شده و از کجا.", "Who is signed in right now, and from where."))}${tabsHtml}
    ${rows.length ? `<div class="table-card"><div class="table-scroll"><table class="table">
      <thead><tr><th>${L("کاربر", "User")}</th><th>${L("روش", "Method")}</th><th>${L("نشانی", "Address")}</th><th>${L("آخرین فعالیت", "Last activity")}</th><th>${L("پایان", "Ends")}</th><th></th></tr></thead>
      <tbody>${rows.map((r) => `<tr><td><b>${esc(r.username)}</b> <span class="faint small">${esc(r.role)}</span></td><td>${esc(prov[r.provider] || r.provider)}${r.mfa_verified ? " " + stateChip("ok", "2FA") : ""}</td>
        <td class="mono small">${esc(r.client_ip || "")}</td><td class="small">${esc(when(r.last_seen_at))}</td><td class="small">${esc(when(r.expires_at))}</td>
        <td class="end">${r.username === S.user.username ? "" : `<button type="button" class="btn btn-danger-text btn-sm" data-revoke="${r.id}">${L("بستن", "Close")}</button>`}</td></tr>`).join("")}</tbody></table></div></div>`
    : `<div class="card">${emptyState("users", L("هیچ نشست بازی نیست", "No open sessions"))}</div>`}`;
  bindTabs(box, "users");
  $$("[data-revoke]", box).forEach((b) => b.addEventListener("click", async () => {
    try { await api(`/api/auth/sessions/${b.dataset.revoke}`, { method: "DELETE" }); toast(L("نشست بسته شد.", "Session closed."), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
  }));
}

/* ---------------------------------------------------------------- sign-in methods
 * The form edits a copy of the loaded config, so fields this page does not show (group_role_map, filters,
 * attributes…) are sent back unchanged instead of being reset. */
PAGES.auth = async (box) => {
  const [cfg, roles] = await Promise.all([api("/api/auth/config"), api("/api/admin/roles")]);
  const t = tabs("auth", [["general", L("عمومی", "General")], ["ldap", "LDAP / Active Directory"], ["oidc", "SSO (OIDC)"]]);
  const ld = cfg.ldap; const oi = cfg.oidc;
  const mapText = (m) => Object.entries(m || {}).map(([k, v]) => `${k} = ${v}`).join("\n");
  const parseMap = (txt) => Object.fromEntries(txt.split("\n").map((l) => l.trim()).filter(Boolean).map((l) => { const i = l.lastIndexOf("="); return i < 0 ? null : [l.slice(0, i).trim(), l.slice(i + 1).trim()]; }).filter((x) => x && x[0] && x[1]));
  const roleSel = (id, cur) => `<select class="select" id="${id}">${roleOptions(roles, cur)}</select>`;
  let body = "";
  if (t.cur === "general") {
    body = `<div class="group">${toggleRow("au-local", L("ورود با حساب محلی", "Local accounts"), L("حساب‌هایی که در «کاربران» روی همین دستگاه ساخته می‌شوند.", "User names and passwords made under “Users”."), cfg.local_enabled)}
      ${toggleRow("au-breakglass", LM("ورود اضطراری مدیر محلی از روی صفحه کیوسک", "Emergency local admin sign-in at the kiosk screen"), LM("اگر ورود با حساب محلی بسته باشد (فقط LDAP یا SSO) و شبکه قطع شود، مدیر محلی باز هم می‌تواند از روی صفحه خود کیوسک وارد شود؛ ولی هیچ‌وقت از راه شبکه. پیشنهاد: روشن.", "If local accounts are off (LDAP or SSO only) and the network is down, a local admin can still sign in at the kiosk's own screen; never from the network. Suggested: on."), cfg.local_admin_breakglass !== false)}
      ${toggleRow("au-totp", L("ورود دومرحله‌ای برای مدیران اجباری", "Two-step sign-in required for administrators"), L("مدیری که ورود دومرحله‌ای را روشن نکرده باشد نمی‌تواند وارد پنل مدیریت شود. مدیر محلی و مدیرِ Active Directory آن را از منوی زیر نام خودشان روشن می‌کنند؛ برای کسی که با SSO وارد می‌شود، همان سامانه سازمان کد را می‌پرسد.", "An administrator who has not given a two-step code cannot reach the admin panel. Local and Active Directory administrators turn it on in the menu under their name; for single sign-on, the organisation's own server asks for it."), cfg.require_totp_for_admins)}</div>
      <div class="card"><div class="form-grid">
        ${field(L("حداکثر مدت ماندن در حساب", "Longest session"), `<div class="input-row"><input class="input ltr" type="number" min="5" max="1440" id="au-ttl" value="${cfg.session_ttl_minutes}" /><span class="input-suffix">${L("دقیقه", "min")}</span></div>`)}
        ${field(L("خروج خودکار اگر کاری انجام نشود", "Sign out after idle"), `<div class="input-row"><input class="input ltr" type="number" min="1" max="240" id="au-idle" value="${cfg.idle_timeout_minutes}" /><span class="input-suffix">${L("دقیقه", "min")}</span></div>`, LM("روی کیوسکی که چند نفر از آن استفاده می‌کنند کوتاه نگه دارید. وسط انتقال هیچ‌وقت کسی خودکار خارج نمی‌شود.", "Keep it short on a shared kiosk. It never happens during a transfer."))}
      </div></div>`;
  } else if (t.cur === "ldap") {
    body = `<div class="group">${toggleRow("ld-on", L("ورود با LDAP روشن باشد", "LDAP sign-in on"), "", ld.enabled)}</div>
      <div class="card"><div class="form-grid">
        <div class="span-2">${field(L("نشانی سرور", "Server URL"), `<input class="input ltr" id="ld-url" value="${esc(ld.server_url)}" placeholder="ldaps://dc.example.local:636" />`)}</div>
        ${field("Base DN", `<input class="input ltr" id="ld-base" value="${esc(ld.base_dn)}" />`)}
        ${field("Bind DN", `<input class="input ltr" id="ld-bind" value="${esc(ld.bind_dn)}" />`)}
        ${secretField("ld-pw", L("رمز Bind", "Bind password"), cfg.ldap_has_bind_password)}
        ${field(L("نقش پیش‌فرض", "Default role"), roleSel("ld-role", ld.default_role))}
        ${field(L("گروه مدیران (DN)", "Admin group (DN)"), `<input class="input ltr" id="ld-admin" value="${esc(ld.admin_group_dn)}" />`)}
        ${field(L("مهلت اتصال", "Timeout"), `<div class="input-row"><input class="input ltr" type="number" min="1" id="ld-timeout" value="${ld.timeout_seconds}" /><span class="input-suffix">${L("ثانیه", "s")}</span></div>`)}
        <div class="span-2">${field(L("گروه به نقش", "Group to role"), `<textarea class="textarea mono ltr" id="ld-map" rows="4" placeholder="CN=Editors,OU=Groups,DC=example,DC=local = editor">${esc(mapText(ld.group_role_map))}</textarea>`, L("هر خط: DN گروه = نام فنی نقش", "One per line: group DN = role name"))}</div>
      </div></div>
      <div class="group">
        ${toggleRow("ld-ssl", "LDAPS (SSL)", "", ld.use_ssl)}${toggleRow("ld-tls", "StartTLS", "", ld.start_tls)}
        ${toggleRow("ld-verify", L("بررسی گواهی سرور", "Verify the server certificate"), "", ld.verify_tls)}${toggleRow("ld-nested", L("گروه‌های تودرتو", "Nested groups"), "", ld.resolve_nested_groups)}
      </div>
      <div><button type="button" class="btn btn-secondary" id="ld-test">${ic("activity")}<span>${L("آزمایش اتصال", "Test connection")}</span></button></div>`;
  } else {
    body = `<div class="group">${toggleRow("oi-on", L("ورود با SSO روشن باشد", "SSO sign-in on"), "", oi.enabled)}</div>
      <div class="card"><div class="form-grid">
        ${field(L("نام روی دکمه ورود", "Name on the sign-in button"), `<input class="input" id="oi-name" value="${esc(oi.provider_name)}" />`)}
        ${field("Issuer URL", `<input class="input ltr" id="oi-issuer" value="${esc(oi.issuer_url)}" />`)}
        ${field("Client ID", `<input class="input ltr" id="oi-client" value="${esc(oi.client_id)}" />`)}
        ${secretField("oi-secret", "Client secret", cfg.oidc_has_client_secret)}
        ${field("Redirect URI", `<input class="input ltr" id="oi-redirect" value="${esc(oi.redirect_uri)}" placeholder="${L("خالی = خودکار", "empty = automatic")}" />`)}
        ${field("Scopes", `<input class="input ltr" id="oi-scopes" value="${esc(oi.scopes)}" />`)}
        ${field(L("نقش پیش‌فرض", "Default role"), roleSel("oi-role", oi.default_role))}
        ${field(L("گروه‌های مدیر", "Admin groups"), `<input class="input ltr" id="oi-admins" value="${esc((oi.admin_groups || []).join(", "))}" />`)}
        <div class="span-2">${field(L("گروه به نقش", "Group to role"), `<textarea class="textarea mono ltr" id="oi-map" rows="4" placeholder="editors = editor">${esc(mapText(oi.group_role_map))}</textarea>`, L("هر خط: نام گروه = نام فنی نقش", "One per line: group = role name"))}</div>
      </div></div>
      <div class="group">${toggleRow("oi-verify", L("بررسی گواهی سرور", "Verify the server certificate"), "", oi.verify_tls)}
        ${toggleRow("oi-mfa", L("ورود دومرحله‌ای سامانه سازمان کافی است", "The organisation's two-step sign-in is enough"), L("روشن: کسی که با SSO وارد شده، مرحله دوم را در همان سامانه گذرانده حساب می‌شود. اگر آن سامانه کد نمی‌پرسد، خاموش کنید؛ در این صورت وقتی ورود دومرحله‌ای برای مدیران اجباری است، مدیر باید با حساب محلی یا LDAP وارد شود.", "On: anyone signed in with SSO counts as having passed the second step there. Turn it off if that server asks for no code; administrators then have to use a local or LDAP account while two-step sign-in is required."), oi.trust_provider_mfa !== false)}</div>
      <div><button type="button" class="btn btn-secondary" id="oi-test">${ic("activity")}<span>${L("آزمایش تنظیمات", "Test settings")}</span></button></div>`;
  }
  box.innerHTML = `${pageHead(L("روش‌های ورود", "Sign-in methods"), LM("کاربران با چه حسابی وارد کیوسک شوند.", "Which accounts can sign in to the kiosk."))}${t.html}
    <div class="stack">${body}</div>
    <div class="actionbar"><div class="actionbar-inner"><div class="ab-info"></div><button type="button" class="btn btn-primary btn-lg" id="au-save">${L("ذخیره", "Save")}</button></div></div>`;
  bindTabs(box, "auth");
  const ldap = () => !$("#ld-on") ? ld : Object.assign({}, ld, {
    enabled: checked("ld-on"), server_url: val("ld-url").trim(), base_dn: val("ld-base").trim(), bind_dn: val("ld-bind").trim(), default_role: val("ld-role"),
    admin_group_dn: val("ld-admin").trim(), timeout_seconds: intVal("ld-timeout") || 10, group_role_map: parseMap(val("ld-map")),
    use_ssl: checked("ld-ssl"), start_tls: checked("ld-tls"), verify_tls: checked("ld-verify"), resolve_nested_groups: checked("ld-nested"),
  });
  const oidc = () => !$("#oi-on") ? oi : Object.assign({}, oi, {
    enabled: checked("oi-on"), provider_name: val("oi-name").trim(), issuer_url: val("oi-issuer").trim(), client_id: val("oi-client").trim(), redirect_uri: val("oi-redirect").trim(),
    scopes: val("oi-scopes").trim(), default_role: val("oi-role"), admin_groups: val("oi-admins").split(",").map((x) => x.trim()).filter(Boolean),
    group_role_map: parseMap(val("oi-map")), verify_tls: checked("oi-verify"), trust_provider_mfa: checked("oi-mfa"),
  });
  const lt = $("#ld-test");
  if (lt) lt.addEventListener("click", (e) => busy(e.currentTarget, L("در حال آزمایش…", "Testing…"), async () => {
    try { const r = await api("/api/auth/test-ldap", { method: "POST", json: { ldap: ldap(), bind_password: val("ld-pw") || null } }); toast(said(r.message) || (r.ok ? L("انجام شد.", "Done.") : L("انجام نشد.", "Failed.")), r.ok ? "ok" : "err"); } catch (err) { toast(err.message, "err"); }
  }));
  const ot = $("#oi-test");
  if (ot) ot.addEventListener("click", (e) => busy(e.currentTarget, L("در حال آزمایش…", "Testing…"), async () => {
    try { const r = await api("/api/auth/test-oidc", { method: "POST", json: { oidc: oidc() } }); toast(said(r.message) || (r.ok ? L("انجام شد.", "Done.") : L("انجام نشد.", "Failed.")), r.ok ? "ok" : "err"); } catch (err) { toast(err.message, "err"); }
  }));
  $("#au-save").addEventListener("click", (e) => busy(e.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
    const body = {
      local_enabled: $("#au-local") ? checked("au-local") : cfg.local_enabled,
      session_ttl_minutes: $("#au-ttl") ? intVal("au-ttl") : cfg.session_ttl_minutes,
      idle_timeout_minutes: $("#au-idle") ? intVal("au-idle") : cfg.idle_timeout_minutes,
      local_admin_breakglass: $("#au-breakglass") ? checked("au-breakglass") : null,
      require_totp_for_admins: $("#au-totp") ? checked("au-totp") : cfg.require_totp_for_admins,
      ldap: ldap(), oidc: oidc(),
      ldap_bind_password: readSecret("ld-pw"), oidc_client_secret: readSecret("oi-secret"),
    };
    try { await api("/api/auth/config", { method: "PUT", json: body }); toast(L("روش‌های ورود ذخیره شد.", "Sign-in methods saved."), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
  }));
};

/* ---------------------------------------------------------------- destinations */
PAGES.destinations = async (box) => {
  const [drivers, dests] = await Promise.all([api("/api/destinations/drivers"), api("/api/destinations")]);
  S.cache.drivers = drivers;
  const dLabel = (d) => { const x = drivers.find((y) => y.driver === d) || {}; return S.lang === "fa" ? x.label_fa || x.label || d : x.label || d; };
  box.innerHTML = `${pageHead(L("مقصدها", "Destinations"), L("فایل‌های سالم کجا ذخیره شوند. حسابی که کیوسک با آن به مقصد وصل می‌شود بهتر است فقط اجازه نوشتن داشته باشد، نه خواندن یا پاک کردن.", "Where clean files are copied. The service account should only be able to write."),
    `<button type="button" class="btn btn-primary" id="add-dest">${ic("plus")}<span>${L("مقصد تازه", "New destination")}</span></button>`)}
    ${dests.length ? `<div class="group">${dests.map((d) => `<div class="item">
      <span class="item-icon ${d.enabled ? (d.last_test_status === "error" ? "err" : d.last_test_status === "ok" ? "ok" : "neutral") : "neutral"}">${ic("server", "ic-sm")}</span>
      <div class="grow" style="min-width:0">
        <div class="row wrap"><span class="item-title">${esc(d.name)}</span>${d.is_default ? stateChip("tint", L("پیش‌فرض", "Default")) : ""}${d.enabled ? "" : stateChip("", L("خاموش", "Off"))}
          ${d.last_test_status === "ok" ? stateChip("ok", L("اتصال سالم", "Connected")) : d.last_test_status === "error" ? stateChip("err", L("اتصال ناموفق", "Connection failed")) : stateChip("off", L("هنوز آزمایش نشده", "Not tested yet"))}
          ${d.write_manifest ? stateChip("", L("رسید امضاشده در پوشه", "Signed receipt in folder")) : ""}</div>
        <div class="item-sub">${esc(dLabel(d.driver))} · <span class="mono">${esc(d.path_template)}</span></div>
        ${d.last_test_status === "error" && d.last_test_message ? `<div class="item-sub" style="color:var(--err)">${esc(d.last_test_message)}</div>` : ""}
      </div><span class="item-end">${manageBtn(`data-dest="${d.id}"`)}</span></div>`).join("")}</div>`
    : `<div class="card">${emptyState("server", L("هنوز مقصدی نیست", "No destination yet"), L("تا مقصدی تعریف نشود، کاربران نمی‌توانند انتقال را شروع کنند.", "Without a destination, operators cannot start a transfer."))}</div>`}`;
  $("#add-dest").addEventListener("click", () => destSheet());
  $$("[data-dest]", box).forEach((b) => b.addEventListener("click", () => {
    const d = dests.find((x) => x.id === Number(b.dataset.dest));
    const put = async (json, msg) => { try { await withPending(L("در حال ذخیره…", "Saving…"), () => api(`/api/destinations/${d.id}`, { method: "PUT", json })); toast(msg, "ok"); drawPage(); } catch (err) { toast(err.message, "err"); } };
    menu(b, [
      { label: L("آزمایش اتصال", "Test connection"), icon: "activity", run: async () => {
        try { const r = await withPending(L("در حال آزمایش اتصال…", "Testing the connection…"), () => api(`/api/destinations/${d.id}/test`, { method: "POST" })); toast(said(r.message) || (r.ok ? L("انجام شد.", "Done.") : L("انجام نشد.", "Failed.")), r.ok ? "ok" : "err"); drawPage(); } catch (err) { toast(err.message, "err"); }
      } },
      { label: L("ویرایش", "Edit"), icon: "sliders", run: () => destSheet(d) },
      d.is_default ? null : { label: L("پیش‌فرض شود", "Make default"), icon: "check", run: () => put({ is_default: true }, L("مقصد پیش‌فرض تغییر کرد.", "Default changed.")) },
      { label: d.enabled ? L("خاموش کردن", "Turn off") : L("روشن کردن", "Turn on"), icon: "power", run: () => put({ enabled: !d.enabled }, d.enabled ? L("مقصد خاموش شد.", "Destination turned off.") : L("مقصد روشن شد.", "Destination turned on.")) },
      "-",
      { label: L("حذف", "Delete"), icon: "trash", danger: true, run: async () => {
        if (!(await confirmSheet({ title: L(`مقصد «${d.name}» حذف شود؟`, `Delete “${d.name}”?`), text: L("فایل‌هایی که قبلاً به این مقصد رفته‌اند همان‌جا می‌مانند.", "Files already copied stay where they are."), confirm: L("حذف مقصد", "Delete destination"), danger: true }))) return;
        try { await api(`/api/destinations/${d.id}`, { method: "DELETE" }); toast(L("مقصد حذف شد.", "Destination deleted."), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
      } },
    ]);
  }));
};
function destSheet(existing = null) {
  const drivers = S.cache.drivers || [];
  let drv = existing ? existing.driver : (drivers.find((d) => d.driver === "smb") || drivers[0] || {}).driver;
  const s = sheet({
    title: existing ? L(`ویرایش «${existing.name}»`, `Edit “${existing.name}”`) : L("مقصد تازه", "New destination"),
    wide: true,
    body: `${existing ? "" : `<div class="field"><label>${L("نوع مقصد", "Kind")}</label><div class="choices">${drivers.map((d) => `
        <button type="button" class="choice" data-drv="${d.driver}" aria-pressed="${d.driver === drv}" style="min-height:72px;padding:14px"><span class="c-icon" style="width:36px;height:36px">${ic("server", "ic-sm")}</span>
        <span><span class="c-title" style="font-size:15px">${esc(S.lang === "fa" ? d.label_fa || d.label : d.label)}</span></span></button>`).join("")}</div></div>`}
      <div class="form-grid">
        ${field(L("نام", "Name"), `<input class="input" id="ds-name" value="${esc(existing?.name || "")}" />`)}
        ${field(L("الگوی پوشه", "Folder pattern"), `<input class="input ltr mono" id="ds-path" value="${esc(existing?.path_template || "{date}/{username}/{project}_{transfer_id}")}" />`, "{date} {username} {project} {transfer_id}")}
      </div>
      <div class="section-title" style="margin:8px 0 0">${L("اتصال", "Connection")}</div>
      <div class="stack" id="ds-fields"></div>
      <div class="group">${toggleRow("ds-enabled", L("روشن باشد", "Turned on"), "", existing ? existing.enabled : true)}${toggleRow("ds-default", L("مقصد پیش‌فرض", "Default destination"), "", existing ? existing.is_default : false)}
        ${toggleRow("ds-receipt", L("رسید امضاشده هم کنار فایل‌ها ذخیره شود", "Also save the signed receipt next to the files"), L("دو فایل _SCAN_MANIFEST.json و _SCAN_MANIFEST.json.sig در پوشه هر انتقال. فقط وقتی روشن کنید که در سرور آرشیو با ابزار kiosk-mav-verify بررسی می‌کنید یا ممیزی آن‌ها را لازم دارد؛ برای کاربران عادی فقط شلوغی است. رسید در هر حال در کیوسک می‌ماند و از «انتقال‌ها» دریافت می‌شود.", "Two files, _SCAN_MANIFEST.json and _SCAN_MANIFEST.json.sig, in every transfer folder. Turn on only if the archive checks transfers with kiosk-mav-verify or an audit needs them; for everyday users they are clutter. The receipt always stays on the kiosk and can be downloaded from Transfers."), existing ? Boolean(existing.write_manifest) : false)}</div>
      <div class="missing-line hidden" id="ds-err" role="alert"></div>`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button><button type="button" class="btn btn-primary" id="ds-save">${existing ? L("ذخیره تغییرات", "Save changes") : L("افزودن", "Add")}</button>`,
  });
  const draw = () => { const d = drivers.find((x) => x.driver === drv) || { fields: [] }; $("#ds-fields", s.el).innerHTML = dynFields(d.fields, existing?.config || {}, "dcfg", existing?.config?.has_password ? ["password"] : []); };
  $$("[data-drv]", s.el).forEach((b) => b.addEventListener("click", () => { drv = b.dataset.drv; $$("[data-drv]", s.el).forEach((x) => x.setAttribute("aria-pressed", String(x === b))); draw(); }));
  draw();
  $("#ds-save", s.el).addEventListener("click", (e) => busy(e.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
    const d = drivers.find((x) => x.driver === drv) || { fields: [] };
    const cfg = Object.assign({}, existing?.config || {}, readDynFields(d.fields, "dcfg"));
    delete cfg.has_password;
    cfg.write_manifest = checked("ds-receipt");
    const body = { name: val("ds-name").trim(), path_template: val("ds-path").trim(), enabled: checked("ds-enabled"), is_default: checked("ds-default"), config: cfg };
    const err = $("#ds-err", s.el);
    if (body.name.length < 2) { err.textContent = L("یک نام دست‌کم دو حرفی بنویسید.", "Enter a name of at least two letters."); err.classList.remove("hidden"); return; }
    try {
      if (existing) await api(`/api/destinations/${existing.id}`, { method: "PUT", json: body });
      else await api("/api/destinations", { method: "POST", json: Object.assign(body, { driver: drv }) });
      s.close(); toast(existing ? L("ذخیره شد.", "Saved.") : L("مقصد اضافه شد. حالا «آزمایش اتصال» را بزنید.", "Destination added. Now run “Test connection”."), "ok"); drawPage();
    } catch (ex) { err.textContent = ex.message; err.classList.remove("hidden"); }
  }));
}

/* 2.17: on a phone every table row is a card (styles.css), so each cell carries the name of its column. */
function labelTables() {
  $$("table.table:not([data-cards])").forEach((t) => {
    const names = $$("thead th", t).map((th) => th.textContent.trim());
    if (!names.length) return;
    t.dataset.cards = "1";
    $$("tbody tr", t).forEach((tr) => { let i = 0; [...tr.children].forEach((td) => { if (names[i] && td.colSpan === 1) td.dataset.label = names[i]; i += td.colSpan; }); });
  });
}
/* 2.17: the browser's own file button speaks the browser's language and has no name for a screen reader; every plain
 * file field gets a button in the page's language that also shows what was chosen. */
function dressFileInputs() {
  $$('input[type="file"]:not([hidden]):not(.sr-only)').forEach((inp) => {
    if (inp.disabled && !inp.id) return;
    const name = (inp.closest(".field")?.querySelector("label")?.textContent || "").trim();
    inp.classList.add("sr-only"); inp.classList.remove("input");
    if (!inp.id) inp.id = `file-${Math.random().toString(36).slice(2, 8)}`;
    if (name) inp.setAttribute("aria-label", name);
    const w = document.createElement("div"); w.className = "file-pick";
    w.innerHTML = `<label class="btn btn-secondary btn-sm file-btn" for="${inp.id}">${ic("folder", "ic-sm")}<span>${inp.multiple ? L("انتخاب فایل‌ها…", "Choose files…") : L("انتخاب فایل…", "Choose a file…")}</span></label><span class="small muted fp-names" role="status">${OWN_SCREEN ? esc(ownScreenText()) : L("فایلی انتخاب نشده", "No file chosen")}</span>`;
    inp.after(w); w.prepend(inp);
    inp.addEventListener("change", () => {
      const f = [...inp.files];
      $(".fp-names", w).textContent = !f.length ? L("فایلی انتخاب نشده", "No file chosen") : f.length === 1 ? `${f[0].name} · ${bytes(f[0].size)}` : L(`${num(f.length)} فایل · ${bytes(f.reduce((a, x) => a + x.size, 0))}`, `${f.length} files · ${bytes(f.reduce((a, x) => a + x.size, 0))}`);
    });
  });
}
/* The kiosk's own screen (kiosk-session opens it with ?kiosk=1): its browser can neither open a file nor save one. */
const ownScreenText = () => L("روی صفحه خود کیوسک نمی‌شود فایل انتخاب یا دانلود کرد. پنل مدیریت را در رایانه‌ای از شبکه مدیریت باز کنید.", "Files cannot be chosen or downloaded on the kiosk's own screen. Open the admin panel on a computer in the management network.");
if (OWN_SCREEN) document.addEventListener("click", (e) => {
  const lab = e.target.closest("label");
  const file = e.target.closest('input[type="file"]') || (lab && (lab.control?.type === "file" || lab.querySelector('input[type="file"]')));
  if (file || e.target.closest("a[download]")) { e.preventDefault(); e.stopPropagation(); toast(ownScreenText(), "warn"); }
}, true);
function saveBlob(blob, name) {
  const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = name; document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}
new MutationObserver(() => { labelTables(); dressFileInputs(); }).observe(document.documentElement, { childList: true, subtree: true });
document.addEventListener("keydown", (e) => { if ((e.key === "Enter" || e.key === " ") && e.target.matches?.("tr.clickable")) { e.preventDefault(); e.target.click(); } });

/* ---------------------------------------------------------------- reports: lists.js */
function qs(params) { return Object.entries(params).filter(([, v]) => v !== "" && v != null).map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join("&"); }

/* ---------------------------------------------------------------- file test (2.13)
 * File protection › File test: an administrator drops one file, picks a role and a destination, and sees what the
 * kiosk would do with it in a real transfer, and why. The server runs the transfer's own checks in a dry run
 * (backend/app/filetest.py); this page shows the live phases and each engine as they really happen, then the
 * verdict, real type against the name, every engine's answer, the rule that decided (with a link to it) and what to
 * do. The file is deleted on the server when the test ends; the page keeps the File object so the same file can be
 * tried again with another role or destination without picking it again. */
const FT_PHASES = () => [
  { id: "upload", icon: "arrow-up", t: L("فرستادن فایل", "Sending the file") },
  { id: "type", icon: "file-type", t: L("نوع واقعی و قوانین", "Real type and rules") },
  { id: "content", icon: "scan", t: L("بررسی محتوا", "Content check") },
  { id: "antivirus", icon: "bug", t: L("آنتی‌ویروس‌ها", "Antivirus engines") },
  { id: "decide", icon: "shield", t: L("حکم", "Verdict") },
];
const FT_PHASE_OF = { upload: "upload", open: "type", type: "type", content: "content", antivirus: "antivirus", decide: "decide", done: "decide" };
const FT_VERDICT = () => ({
  pass: ["ok", "check-circle", L("عبور می‌کند", "Goes through")],
  ignored: ["neutral", "info", L("نادیده گرفته می‌شود", "Ignored")],
  not_transferred: ["warn", "alert", L("منتقل نمی‌شود", "Will not be transferred")],
  held: ["warn", "package", L("منتظر تأیید مدیر می‌ماند", "Waits for an administrator")],
  stops: ["err", "octagon", L("انتقال را متوقف می‌کند", "Stops the transfer")],
  disguised: ["err", "shield-alert", L("جعلی است", "Disguised")],
  infected: ["err", "bug", L("ویروس دارد", "Has a virus")],
  start: ["warn", "octagon", L("انتقال شروع نمی‌شود", "The transfer would not start")],
});
const FT_OUTCOME = () => ({
  pass: ["ok", L("منتقل می‌شود", "Transferred")], ignored: ["", L("فایل سیستمی، نادیده", "System file, ignored")],
  not_transferred: ["warn", L("منتقل نمی‌شود", "Not transferred")], held: ["warn", L("منتظر تأیید مدیر", "Waits for approval")], stops: ["err", L("انتقال را متوقف می‌کند", "Stops the transfer")],
  disguised: ["err", L("جعلی", "Disguised")], infected: ["err", L("ویروس", "Virus")],
});
const ftFa = (x, fa, en) => (S.lang === "en" ? (x?.[en] || x?.[fa] || "") : (x?.[fa] || x?.[en] || ""));
const ftSecs = (ms) => L(`${num((ms || 0) / 1000, { maximumFractionDigits: 1 })} ثانیه`, `${num((ms || 0) / 1000, { maximumFractionDigits: 1 })} s`);
const ftRealName = (real) => ftFa(real, "label_fa", "label") || L("محتوای ناشناخته", "unrecognised data");

PAGES.filetest = async (box) => {
  const opts = await api("/api/admin/file-test/options");
  const ft = S.cache.ft || (S.cache.ft = {});
  ft.opts = opts;
  if (!ft.role || !opts.roles.some((r) => r.name === ft.role)) ft.role = (opts.roles.find((r) => !r.is_admin) || opts.roles[0] || {}).name || "";
  if (!ft.dest || !opts.destinations.some((d) => d.id === ft.dest)) ft.dest = (opts.destinations.find((d) => d.enabled) || opts.destinations[0] || {}).id || 0;
  box.innerHTML = `<div id="ft-root">${pageHead(L("آزمایش فایل", "File test"), L("یک یا چند فایل را بیندازید تا ببینید کیوسک در انتقال واقعی با هر کدام چه می‌کند و چرا. فایل‌ها ذخیره نمی‌شوند.", "Drop one or more files to see what the kiosk would do with each in a real transfer, and why. The files are not kept."))}<div id="ft-body" class="stack"></div></div>`;
  if (ft.snap && ft.snap.phase === "done" && ft.snap.result) ftResult(); else if (ft.running) ftLive(); else ftEmpty();
};
const ftRole = () => (S.cache.ft.opts.roles.find((r) => r.name === S.cache.ft.role) || {});
const ftDest = () => (S.cache.ft.opts.destinations.find((d) => d.id === S.cache.ft.dest) || {});
function ftSelects() {
  const { opts, role, dest } = S.cache.ft;
  const sel = (id, label, options, help) => `<div class="field"><label for="${id}">${label}</label><div class="ft-sel"><select class="select" id="${id}">${options}</select>${ic("chev-down", "ic-sm")}</div><div class="hint">${help}</div></div>`;
  return `<div class="ft-setup">
    ${sel("ft-role", L("آزمایش با قوانین کدام نقش؟", "Test with which role's rules?"), opts.roles.map((r) => `<option value="${esc(r.name)}" ${r.name === role ? "selected" : ""}>${esc(r.display_name)}</option>`).join(""), L("فرمت‌ها، فایل فشرده، ماکرو و سقف حجمِ همین نقش برای حکم به کار می‌رود.", "This role's formats, archive, macro and size rules are used for the verdict."))}
    ${sel("ft-dest", L("به کدام مقصد؟", "To which destination?"), opts.destinations.map((d) => `<option value="${d.id}" ${d.id === dest ? "selected" : ""}>${esc(d.name)}${d.enabled ? "" : L(" (خاموش)", " (off)")}</option>`).join(""), L("بررسی می‌شود که مقصد روشن باشد و این نقش اجازهٔ فرستادن به آن را داشته باشد.", "Checks that the destination is on and that this role may send to it."))}
  </div>`;
}
function ftBindSelects(root) {
  const r = $("#ft-role", root); const d = $("#ft-dest", root);
  if (r) r.addEventListener("change", () => { S.cache.ft.role = r.value; });
  if (d) d.addEventListener("change", () => { S.cache.ft.dest = Number(d.value); });
}
function ftEmpty() {
  const body = $("#ft-body"); if (!body) return;
  const { opts } = S.cache.ft;
  const noDest = !opts.destinations.length;
  body.innerHTML = `
    ${OWN_SCREEN ? `<div class="banner info">${ic("monitor")}<div class="b-body"><div class="b-text">${ownScreenText()}</div></div></div>` : ""}
    ${opts.busy_by ? `<div class="banner warn">${ic("alert")}<div class="b-body"><div class="b-title">${L("آزمایش دیگری در حال اجراست", "Another test is running")}</div><div class="b-text">${esc(L(`«${opts.busy_by}» همین حالا فایلی را می‌آزماید. کیوسک هر بار فقط یک آزمایش انجام می‌دهد؛ چند ثانیه بعد دوباره امتحان کنید.`, `“${opts.busy_by}” is testing a file right now. The kiosk runs one test at a time; try again in a few seconds.`))}</div></div></div>` : ""}
    ${noDest ? `<div class="banner warn">${ic("alert")}<div class="b-body"><div class="b-title">${L("هنوز مقصدی ساخته نشده است", "No destination yet")}</div><div class="b-text">${L("برای آزمایش، دست‌کم یک مقصد در «مقصدها» بسازید.", "Create at least one destination in “Destinations” first.")}</div><div class="b-actions"><button type="button" class="btn btn-secondary btn-sm" data-open-page="destinations">${L("رفتن به مقصدها", "Go to Destinations")}</button></div></div></div>` : ""}
    <div class="card">${ftSelects()}</div>
    <label class="mav-drop ft-drop" id="ft-drop" for="ft-file" ${noDest ? 'aria-disabled="true"' : ""}>
      <span class="d-icon">${ic("arrow-up")}</span>
      <span class="d-title">${L("فایل‌ها را اینجا بکشید و رها کنید", "Drag and drop the files here")}</span>
      <span class="d-text">${L(`یا <b>برای انتخاب فایل بزنید</b> · یک یا چند فایل (تا ${num(opts.max_files || 1)} فایل)، روی هم تا ${num(opts.max_mb)} مگابایت`, `or <b>tap to choose files</b> · one or more (up to ${opts.max_files || 1} files), ${opts.max_mb} MB together`)}</span>
      <input type="file" id="ft-file" multiple hidden ${noDest ? "disabled" : ""} /></label>
    <div class="ft-sec-head"><div class="section-title">${L("کیوسک این‌ها را بررسی می‌کند، درست مثل یک انتقال واقعی", "The kiosk checks these, exactly as in a real transfer")}</div></div>
    <div class="ft-checks">
      <div class="ft-check"><span class="item-icon">${ic("file-type", "ic-sm")}</span><b>${L("نوع واقعی فایل", "The file's real type")}</b><span>${L("محتوای فایل با پسوند نامش مقایسه می‌شود تا فایل جعلی (مثلاً برنامه‌ای با نام عکس) پیدا شود.", "The content is compared with the name's extension to find a disguised file (a program named as a photo, for example).")}</span></div>
      <div class="ft-check"><span class="item-icon">${ic("key", "ic-sm")}</span><b>${L("قوانین نقش", "The role's rules")}</b><span>${L("فرمت مجاز، فایل فشرده، ماکرو و سقف حجم نقش انتخاب‌شده؛ برای چند فایل، سقف تعداد و حجم کل یک انتقال هم.", "Allowed formats, archives, macros and the size limit of the chosen role; for several files, a transfer's file count and total size limits too.")}</span></div>
      <div class="ft-check"><span class="item-icon">${ic("bug", "ic-sm")}</span><b>${L("همهٔ آنتی‌ویروس‌ها", "Every antivirus")}</b><span>${L("هر آنتی‌ویروس روشن و YARA جداگانه بررسی می‌کند و نتیجه‌اش جدا نشان داده می‌شود.", "Every enabled antivirus and YARA checks it, and each answer is shown on its own.")}</span></div>
      <div class="ft-check"><span class="item-icon">${ic("server", "ic-sm")}</span><b>${L("تنظیمات بررسی و مقصد", "Scan policy and destination")}</b><span>${L("با فایل آلوده یا جعلی چه شود، چند آنتی‌ویروس لازم است، و اینکه مقصد برای این نقش باز است.", "What happens to an infected or disguised file, how many engines are needed, and whether the destination is open to this role.")}</span></div>
    </div>
    <div class="banner info">${ic("lock")}<div class="b-body"><div class="b-title">${L("فایل‌ها ذخیره نمی‌شوند", "The files are not kept")}</div><div class="b-text">${L("چند فایلی که با هم می‌اندازید، درست مثل یک انتقال با هم آزموده می‌شوند. فایل‌ها فقط در فضای موقت کیوسک بررسی و بلافاصله پاک می‌شوند. چیزی به مقصد یا قرنطینه نمی‌رود و در گزارش انتقال‌ها نمی‌آید؛ فقط یک خط «آزمایش فایل» با نام فایل‌ها و حکم در «رویدادهای سیستم» ثبت می‌شود.", "Files you drop together are tested together, just like one transfer. They are checked only in the kiosk's scratch space and deleted right away. Nothing goes to a destination or quarantine and nothing appears in the transfer reports; only one “File test” line with the files' names and the verdict is written to System events.")}</div></div></div>`;
  ftBindSelects(body);
  $$("[data-open-page]", body).forEach((b) => b.addEventListener("click", () => openPage(b.dataset.openPage)));
  if (noDest) return;
  const drop = $("#ft-drop", body);
  ["dragenter", "dragover"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); }));
  ["dragleave", "drop"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
  drop.addEventListener("drop", (e) => ftPick(Array.from(e.dataTransfer.files || [])));
  $("#ft-file", body).addEventListener("change", (e) => { ftPick(Array.from(e.target.files || [])); e.target.value = ""; });
}
/* 2.16: one or more files; several are tested together, as one transfer. Empty files (and folders, which a browser
   hands over as empty "files") are left out with a message; the count and total size are checked before sending. */
function ftPick(picked) {
  const { opts } = S.cache.ft;
  const empty = picked.filter((f) => !f.size);
  const files = picked.filter((f) => f.size);
  if (empty.length) toast(empty.length === 1 ? L(`«${empty[0].name}» خالی است (یا پوشه است) و کنار گذاشته شد.`, `“${empty[0].name}” is empty (or a folder) and was left out.`) : L(`${num(empty.length)} مورد خالی (یا پوشه) کنار گذاشته شد.`, `${empty.length} empty items (or folders) were left out.`), "warn");
  if (!files.length) return;
  const maxN = opts.max_files || 1; const max = opts.max_mb * 1048576;
  if (files.length > maxN) { toast(L(`در هر آزمایش حداکثر ${num(maxN)} فایل؛ ${num(files.length)} فایل انتخاب شد.`, `At most ${maxN} files in one test; ${files.length} were chosen.`), "warn"); return; }
  const total = files.reduce((a, f) => a + f.size, 0);
  if (total > max) { toast(files.length === 1 ? L(`«${files[0].name}» بزرگ‌تر از ${num(opts.max_mb)} مگابایت است.`, `“${files[0].name}” is larger than ${opts.max_mb} MB.`) : L(`این ${num(files.length)} فایل روی هم ${bytes(total)} است؛ سقف هر آزمایش ${num(opts.max_mb)} مگابایت است.`, `These ${files.length} files come to ${bytes(total)}; one test takes at most ${opts.max_mb} MB.`), "warn"); return; }
  ftStart(files);
}
/* What the file bar shows: the file, or "N files" with their total size. */
function ftBarFile() {
  const ft = S.cache.ft; const fs = ft.files || []; const res = ft.snap?.result;
  if (fs.length > 1) return { name: L(`${num(fs.length)} فایل`, `${fs.length} files`), size: fs.reduce((a, f) => a + f.size, 0), many: true };
  if (fs.length === 1) return fs[0];
  if (res?.count > 1) return { name: L(`${num(res.count)} فایل`, `${res.count} files`), size: res.total_size, many: true };
  return { name: res?.name || "", size: res?.size || 0 };
}
function ftFileBar(f, actions = "") {
  const ft = S.cache.ft;
  return `<div class="ft-file"><span class="item-icon neutral ft-fi">${ic(f.many ? "folder" : "file")}</span>
    <div class="ft-fn"><div class="f-name"><bdi dir="auto">${esc(f.name)}</bdi></div><div class="f-meta">${esc([bytes(f.size), L(`نقش «${ftRole().display_name || ft.role}»`, `role “${ftRole().display_name || ft.role}”`), L(`مقصد «${ftDest().name || ""}»`, `destination “${ftDest().name || ""}”`)].join(" · "))}</div></div>
    ${actions ? `<div class="f-end">${actions}</div>` : ""}</div>`;
}
/* Sends the files one after another: the first takes the kiosk's test slot and gets the test's id, the next ones
   name it, and the last one (last=1) starts the test. A refused file ends the whole test on the kiosk. */
function ftStart(files) {
  const ft = S.cache.ft;
  clearTimeout(S.timers.ft);
  const total = files.reduce((a, f) => a + f.size, 0);
  Object.assign(ft, { files, total, pick: null, snap: { phase: "upload", engines: [], phases_done: [] }, running: true, sent: 0, done: 0, idx: 0, t0: Date.now(), id: null, xhr: null, stopped: false });
  ftLive();
  const fail = (msg) => {
    ft.running = false; ft.xhr = null; ftEmpty(); toast(msg, "err");
    if (ft.id) api(`/api/admin/file-test/${ft.id}/cancel`, { method: "POST" }).catch(() => { /* already ended */ });
  };
  const sendOne = (i) => {
    const file = files[i]; const last = i === files.length - 1;
    ft.idx = i;
    const xhr = new XMLHttpRequest();
    ft.xhr = xhr;
    const q = { role: ft.role, destination_id: ft.dest, last: last ? 1 : 0 };
    if (ft.id) q.test_id = ft.id; else Object.assign(q, { count: files.length, total });
    xhr.open("POST", `/api/admin/file-test?${qs(q)}`);
    xhr.setRequestHeader("Content-Type", "application/octet-stream");
    xhr.setRequestHeader("X-File-Name", encodeURIComponent(file.name));
    xhr.setRequestHeader("X-CSRF-Token", getCookie("kiosk_mav_csrf"));
    xhr.withCredentials = true;
    xhr.upload.onprogress = (ev) => { if (ev.lengthComputable) { ft.sent = ft.done + ev.loaded; ftLiveUpdate(); } };
    xhr.onerror = () => fail(L("ارتباط با کیوسک قطع شد؛ دوباره بفرستید.", "The connection to the kiosk broke; send it again."));
    xhr.onabort = () => { ft.running = false; ft.xhr = null; ftEmpty(); if (ft.id) api(`/api/admin/file-test/${ft.id}/cancel`, { method: "POST" }).catch(() => { /* already ended */ }); };
    xhr.onload = () => {
      ft.xhr = null;
      let data = {}; try { data = JSON.parse(xhr.responseText || "{}"); } catch { data = {}; }
      if (xhr.status === 401) { signedOut(L("نشست شما تمام شد؛ دوباره وارد شوید.", "Your session ended. Please sign in again.")); return; }
      if (xhr.status >= 400) {
        const d = data.detail || {};
        ft.id = null;   // the kiosk already ended the test
        fail(d.code === "BUSY" ? L(`«${d.by}» همین حالا فایلی را می‌آزماید؛ چند ثانیه بعد دوباره امتحان کنید.`, `“${d.by}” is testing a file right now; try again in a few seconds.`)
          : d.code === "NO_SPACE" || xhr.status === 507 ? L("فضای موقت کیوسک برای این فایل‌ها کافی نیست.", "The kiosk's scratch space is too full for these files.")
          : d.code === "TOO_MANY" ? L(`در هر آزمایش حداکثر ${num(d.max || ft.opts.max_files)} فایل.`, `At most ${d.max || ft.opts.max_files} files in one test.`)
          : d.code === "EMPTY" ? L(`«${file.name}» خالی است.`, `“${file.name}” is empty.`)
          : d.code === "GONE" ? L("آزمایش نیمه‌کاره ماند و کیوسک آن را بست؛ دوباره بفرستید.", "The test was left half way and the kiosk closed it; send the files again.")
          : xhr.status === 413 ? L(`فایل‌ها روی هم بزرگ‌تر از ${num(ft.opts.max_mb)} مگابایت‌اند.`, `The files are larger than ${ft.opts.max_mb} MB together.`)
          : apiError(xhr.status, data).message);
        return;
      }
      ft.id = data.id; ft.done += file.size; ft.sent = ft.done;
      if (!last) { ft.snap = { ...data, phase: "upload" }; ftLiveUpdate(); sendOne(i + 1); return; }
      ft.snap = data; ftLiveUpdate(); ftPoll();
    };
    xhr.send(file);
  };
  sendOne(0);
}
function ftPoll() {
  const ft = S.cache.ft;
  clearTimeout(S.timers.ft);
  S.timers.ft = setTimeout(async () => {
    if (!ft.id || !ft.running) return;
    let snap;
    try { snap = await api(`/api/admin/file-test/${ft.id}`); } catch (err) {
      if (err.status === 404) { ft.running = false; if ($("#ft-body")) ftEmpty(); return; }
      ftPoll(); return;
    }
    ft.snap = snap;
    if (snap.phase === "done") { ft.running = false; if ($("#ft-body")) ftResult(); return; }
    if (snap.phase === "failed" || snap.phase === "cancelled") {
      ft.running = false;
      if ($("#ft-body")) { ftEmpty(); if (snap.phase === "failed") toast(L(`آزمایش انجام نشد: ${said(snap.error)}`, `The test did not finish: ${said(snap.error)}`), "err"); }
      return;
    }
    if ($("#ft-body")) ftLiveUpdate();
    ftPoll();
  }, 400);
}
function ftLive() {
  const body = $("#ft-body"); if (!body) return;
  const ft = S.cache.ft;
  body.innerHTML = `${ftFileBar(ftBarFile())}
    <section class="lv" aria-live="polite">
      <ol class="lv-phases ft-phases">${FT_PHASES().map((p) => `<li data-ph="${p.id}"><span class="lv-ph-ic">${ic(p.icon, "ic-sm")}</span><span class="lv-ph-txt"><span class="lv-ph-t">${esc(p.t)}</span><span class="lv-ph-n" data-phn="${p.id}"></span></span></li>`).join("")}</ol>
      <div class="lv-now">${orb("working", 34, "")}<div class="grow" style="min-width:0"><div class="lv-now-t" id="ft-now"></div><div class="lv-now-p" id="ft-cur"></div></div><span class="lv-clock" id="ft-clock">0:00</span></div>
      <div class="lv-meter" id="ft-meter"></div>
      <div class="group" id="ft-engs"></div>
      <div class="row" style="justify-content:flex-end"><button type="button" class="btn btn-danger-text" id="ft-stop">${ic("x", "ic-sm")}<span>${L("توقف آزمایش", "Stop the test")}</span></button></div>
    </section>`;
  startOrbs(body);
  $("#ft-stop", body).addEventListener("click", async () => {
    if (ft.xhr) { ft.xhr.abort(); return; }
    if (ft.id) { try { await api(`/api/admin/file-test/${ft.id}/cancel`, { method: "POST" }); } catch { /* finished meanwhile */ } }
  });
  ftLiveUpdate();
  clearInterval(S.timers.ftClock);
  S.timers.ftClock = setInterval(() => { const c = $("#ft-clock"); if (!c || !ft.running) { clearInterval(S.timers.ftClock); return; } const s = Math.floor((Date.now() - ft.t0) / 1000); c.textContent = `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`; }, 500);
}
function ftLiveUpdate() {
  const ft = S.cache.ft; const snap = ft.snap || {};
  const cur = FT_PHASE_OF[snap.phase] || "upload";
  const order = FT_PHASES().map((p) => p.id);
  $$(".ft-phases li").forEach((li) => {
    const i = order.indexOf(li.dataset.ph); const c = order.indexOf(cur);
    li.classList.toggle("done", i < c); li.classList.toggle("now", i === c);
  });
  const upN = $('[data-phn="upload"]');
  const sending = snap.phase === "upload" && ft.files;
  if (upN) upN.textContent = !sending && ft.id ? L("رسید", "Arrived") : ft.files ? `${num(Math.round((100 * ft.sent) / Math.max(ft.total, 1)))}٪`.replace("٪", L("٪", "%")) : "";
  const now = $("#ft-now"); const curEl = $("#ft-cur"); const meter = $("#ft-meter");
  const NOW = {
    upload: ft.files?.length > 1 ? L(`فایل‌ها به کیوسک فرستاده می‌شوند (${num(ft.idx + 1)} از ${num(ft.files.length)})`, `Sending the files to the kiosk (${ft.idx + 1} of ${ft.files.length})`) : L("فایل به کیوسک فرستاده می‌شود", "Sending the file to the kiosk"),
    open: L("باز کردن فایل (فایل فشرده طبق نقش باز می‌شود)", "Opening the file (archives open as the role says)"),
    type: L("تشخیص نوع واقعی و بررسی قوانین نقش", "Finding the real type and checking the role's rules"),
    content: L("بررسی ساختار و محتوای فایل", "Checking the file's structure and content"),
    antivirus: L("آنتی‌ویروس‌ها فایل را بررسی می‌کنند", "The antivirus engines are checking the file"),
    decide: L("حکم نهایی، طبق تنظیمات بررسی", "The verdict, by the scan policy"),
  };
  if (now) now.textContent = NOW[snap.phase] || NOW.decide;
  if (curEl) curEl.textContent = sending ? ft.files[ft.idx]?.name || "" : snap.current || (snap.files_total > 1 ? (ft.files?.length > 1 ? L(`${num(snap.files_total)} فایل در این آزمایش`, `${snap.files_total} files in this test`) : L(`${num(snap.files_total)} فایل داخل فایل فشرده`, `${snap.files_total} files inside the archive`)) : "");
  if (meter) {
    if (sending) {
      const pct = Math.round((100 * ft.sent) / Math.max(ft.total, 1)); const sp = ft.sent / Math.max((Date.now() - ft.t0) / 1000, 0.1);
      meter.innerHTML = `<div class="progress"><span style="width:${pct}%"></span></div><div class="lv-meter-line">${esc([L(`${bytes(ft.sent)} از ${bytes(ft.total)}`, `${bytes(ft.sent)} of ${bytes(ft.total)}`), rateText(sp), etaText((ft.total - ft.sent) / sp)].filter(Boolean).join(" · "))}</div>`;
    } else meter.innerHTML = "";
  }
  const engs = $("#ft-engs");
  if (engs) {
    const list = snap.engines || [];
    engs.hidden = !list.length;
    engs.innerHTML = list.map((e) => `<div class="item"><span class="item-icon ${e.state === "done" ? ftEngKind(e.verdict) : ""}">${e.state === "run" ? orb("working", 20, "") : ic(e.state === "done" ? ftEngIcon(e.verdict) : "history", "ic-sm")}</span>
      <div class="grow"><div class="item-title">${esc(e.name)}</div><div class="item-sub">${esc(e.state === "wait" ? L("در نوبت", "Waiting") : e.state === "run" ? L("در حال بررسی…", "Checking…") : [e.db_version ? L(`بانک ویروس ${e.db_version}`, `database ${e.db_version}`) : "", e.ms ? ftSecs(e.ms) : ""].filter(Boolean).join(" · "))}</div></div>
      <span class="item-end">${e.state === "done" ? stateChip(ftEngKind(e.verdict), ftEngLabel(e.verdict)) : ""}</span></div>`).join("");
    startOrbs(engs);
  }
}
const ftEngKind = (v) => ({ none: "", clean: "ok", infected: "err", error: "warn", skipped: "warn", skipped_oversize: "warn" }[v] || "warn");
const ftEngIcon = (v) => ({ clean: "check", infected: "bug" }[v] || "alert");
const ftEngLabel = (v) => ({ none: L("بررسی نکرد (فایل سیستمی)", "Not checked (system file)"), clean: L("پاک", "Clean"), infected: L("ویروس یافت", "Threat found"), error: L("خطا", "Error"), skipped: L("بررسی نکرد (فایل بزرگ)", "Skipped (too big)"), skipped_oversize: L("بررسی نکرد (فایل بزرگ)", "Skipped (too big)") }[v] || v);

/* The rule that decided: its words, where it lives and the button that opens it (lit up). */
function ftRule(res, f) {
  const role = res.role.display_name; const ext = (f?.ext || res.ext || "").toUpperCase() || L("بدون پسوند", "no extension");
  const roleGo = { page: "roles", text: role };
  const POL = (sec, name) => `${L("تنظیمات بررسی", "Scan policy")} › ${sec} › ${L(`«${name}»`, `“${name}”`)}`;
  const sp = res.start_problems[0];
  if (sp) {
    return {
      gate: ["bug", "err", L("آنتی‌ویروس آماده به اندازهٔ کافی نیست", "Not enough healthy engines"), `${L("آنتی‌ویروس‌ها", "Antivirus engines")}`, L("رفتن به آنتی‌ویروس‌ها", "Go to engines"), { page: "engines" }],
      dest_off: ["server", "warn", L("این مقصد خاموش است یا دیگر وجود ندارد", "This destination is off or gone"), L("مقصدها", "Destinations"), L("رفتن به مقصدها", "Go to destinations"), { page: "destinations", text: res.destination?.name || "" }],
      dest_role: ["key", "warn", L(`نقش «${role}» اجازهٔ فرستادن به این مقصد را ندارد`, `Role “${role}” may not send to this destination`), `${L("نقش‌ها و فرمت‌ها", "Roles & formats")} › ${role} › ${L("مقصدهای مجاز", "Allowed destinations")}`, L("رفتن به نقش", "Go to the role"), roleGo],
      quota: ["key", "warn", L("سهمیهٔ نقش (تعداد یا حجم کل فایل‌ها) رد شد", "The role's limit (file count or total size) is exceeded"), `${L("نقش‌ها و فرمت‌ها", "Roles & formats")} › ${role}`, L("رفتن به نقش", "Go to the role"), roleGo],
    }[sp.code];
  }
  const c = f?.rule?.code; const v = f?.rule?.value;
  const T = L("تهدیدها", "Threats"); const PR = L("محافظت‌ها", "Protections"); const E = L("آنتی‌ویروس‌ها", "Engines"); const A = L("پیشرفته", "Advanced");
  const map = {
    role_format: ["key", "ok", L(`${ext} در نقش «${role}» مجاز است`, `${ext} is allowed in role “${role}”`), `${L("نقش‌ها و فرمت‌ها", "Roles & formats")} › ${role}`, L("رفتن به نقش", "Go to the role"), roleGo],
    format: ["key", "warn", L(`${ext} در نقش «${role}» مجاز نیست`, `${ext} is not allowed in role “${role}”`), `${L("نقش‌ها و فرمت‌ها", "Roles & formats")} › ${role}`, L("رفتن به نقش", "Go to the role"), roleGo],
    other: ["key", "warn", L(`محتوای واقعی فرمتی است که نقش «${role}» اجازه نمی‌دهد`, `The real content is a format role “${role}” does not allow`), `${L("نقش‌ها و فرمت‌ها", "Roles & formats")} › ${role}`, L("رفتن به نقش", "Go to the role"), roleGo],
    archive: ["key", "warn", L("فایل فشرده باز نشد (رمز دارد، خراب است یا بیش از حد تودرتوست)", "The archive could not be opened (password, damaged or nested too deep)"), `${L("نقش‌ها و فرمت‌ها", "Roles & formats")} › ${role} › ${L("فایل‌های فشرده", "Archives")}`, L("رفتن به نقش", "Go to the role"), roleGo],
    size: ["key", "warn", L(`حجم فایل از سقف نقش «${role}» بیشتر است`, `The file is bigger than role “${role}” allows`), `${L("نقش‌ها و فرمت‌ها", "Roles & formats")} › ${role}`, L("رفتن به نقش", "Go to the role"), roleGo],
    cdr: ["image", "warn", L("عکس بازسازی نشد، پس منتقل نمی‌شود", "The photo could not be rebuilt, so it is not transferred"), POL(PR, L("بازسازی عکس‌ها (CDR)", "Rebuild photos (CDR)")), L("رفتن به تنظیم", "Go to the setting"), { page: "policy", text: L("بازسازی عکس‌ها (CDR)", "Rebuild photos (CDR)") }],
    active_content: ["key", "warn", res.role.active_content_action === "clean" ? L("ماکرو و محتوای فعال این سند را نمی‌شود حذف کرد", "This document's macros and active content cannot be removed") : L(`ماکرو و محتوای فعال در نقش «${role}» مجاز نیست`, `Macros and active content are not allowed in role “${role}”`), `${L("نقش‌ها و فرمت‌ها", "Roles & formats")} › ${role}`, L("رفتن به نقش", "Go to the role"), roleGo],
software: ["package", "warn", v === "held" ? L("نرم‌افزار سالم تا تأیید مدیر در کیوسک نگه داشته می‌شود", "Clean software waits on the kiosk for an administrator") : L("نرم‌افزار فقط وقتی منتقل می‌شود که همهٔ آنتی‌ویروس‌ها آن را سالم بدانند", "Software goes through only when every antivirus says clean"), L("تأیید نرم‌افزار", "Software approval"), L("رفتن به تأیید نرم‌افزار", "Go to software approval"), { page: "software" }],
    spoof_action: ["shield", "err", v === "strict_abort_rollback" ? L("فایل جعلی: کل انتقال متوقف شود", "Disguised file: stop the whole transfer") : L("فایل جعلی: فقط همان فایل قرنطینه شود", "Disguised file: quarantine only that file"), POL(T, L("وقتی فایل جعلی پیدا شد", "When a disguised file is found")), L("رفتن به تنظیم", "Go to the setting"), { page: "policy", spot: '[data-choice="spoof_action"]' }],
    malware_action: ["bug", "err", v === "strict_abort_rollback" ? L("اگر حتی یک آنتی‌ویروس ویروس بیابد: کل انتقال متوقف شود", "If any engine finds a threat: stop the whole transfer") : L("اگر حتی یک آنتی‌ویروس ویروس بیابد: فقط همان فایل قرنطینه شود", "If any engine finds a threat: quarantine only that file"), POL(T, L("وقتی بدافزار پیدا شد", "When malware is found")), L("رفتن به تنظیم", "Go to the setting"), { page: "policy", spot: '[data-choice="malware_action"]' }],
    votes: ["bug", "warn", L(`دست‌کم ${num(v || 1)} آنتی‌ویروس باید فایل را سالم بدانند`, `At least ${v || 1} engine(s) must call the file clean`), POL(E, L("چند آنتی‌ویروس باید فایل را سالم بدانند", "Fewest “clean” verdicts per file")), L("رفتن به تنظیم", "Go to the setting"), { page: "policy", spot: "#pol-votes" }],
    scan_error: ["bug", "warn", L("آنتی‌ویروس الزامی خطا داد؛ فایل بدون بررسی کامل منتقل نمی‌شود", "A required engine failed; a file is never sent unchecked"), POL(PR, L("اگر آنتی‌ویروس خطا داد، فایل رد شود", "An engine error rejects the file")), L("رفتن به تنظیم", "Go to the setting"), { page: "policy", spot: "#pol-fc-err" }],
    deep: ["scan", "warn", L("بررسی دقیق ساختار ممکن نشد و فایل رد می‌شود", "The deep check could not run, so the file is rejected"), POL(PR, L("اگر بررسی دقیق ساختار ممکن نشد، فایل رد شود", "Reject when the deep check cannot run")), L("رفتن به تنظیم", "Go to the setting"), { page: "policy", spot: "#pol-deep" }],
    trailing: ["file-type", "warn", L("دادهٔ ناشناختهٔ بزرگ در انتهای فایل رد شود", "Reject large unknown data after a file's end"), POL(PR, L("دادهٔ ناشناختهٔ بزرگ در انتهای فایل رد شود", "Reject large unknown data after a file's end")), L("رفتن به تنظیم", "Go to the setting"), { page: "policy", spot: "#pol-trailing" }],
    junk: ["info", "", L("فایل سیستمی است و همیشه کنار گذاشته می‌شود", "A system file, always ignored"), POL(A, L("فایل‌های سیستمی که کنار گذاشته می‌شوند", "System files that are ignored")), L("رفتن به تنظیم", "Go to the setting"), { page: "policy", spot: "#pol-junk" }],
    damaged: ["file-type", "warn", L("فایل خراب منتقل نمی‌شود (به قرنطینه هم نمی‌رود)", "A damaged file is not transferred (nor quarantined)"), L("راهنما › تشخیص فایل جعلی", "Guide › Disguised-file detection"), L("خواندن در راهنما", "Read in the guide"), { guide: "content-check" }],
    name: ["file-type", "warn", L("نام فایل خطرناک است (مثلاً دو پسوند یا نویسه‌های پنهان)", "The file name is dangerous (a double extension or hidden characters, for example)"), L("راهنما › فرمت‌ها", "Guide › Formats"), L("خواندن در راهنما", "Read in the guide"), { guide: "content-check" }],
    unsupported: ["file-type", "warn", L("کیوسک نمی‌تواند محتوای این فرمت را بررسی کند", "The kiosk cannot check this format's content"), L("نقش‌ها و فرمت‌ها › فرمت‌های سفارشی", "Roles & formats › Custom formats"), L("خواندن در راهنما", "Read in the guide"), { guide: "custom-formats" }],
  };
  return map[c] || map.format;
}
/* Numbered "What to do" lines for the verdict. */
function ftActions(res, f) {
  const role = res.role.display_name; const dest = res.destination?.name || "";
  const sp = res.start_problems[0];
  if (sp) return {
    gate: [L("در «آنتی‌ویروس‌ها» ببینید کدام آنتی‌ویروس آماده نیست (معمولاً بانک ویروس قدیمی است) و درستش کنید.", "In “Antivirus engines”, find the engine that is not healthy (usually an old database) and fix it."), L("تا آن وقت هیچ انتقالی روی این کیوسک شروع نمی‌شود.", "Until then no transfer starts on this kiosk.")],
    dest_off: [L("مقصد را در «مقصدها» روشن کنید یا مقصد دیگری انتخاب کنید و دوباره بیازمایید.", "Turn the destination on in “Destinations” or pick another one and test again.")],
    dest_role: [L(`اگر کاربران «${role}» باید به «${dest}» بفرستند، این مقصد را در «مقصدهای مجاز» همان نقش اضافه کنید.`, `If “${role}” users must send to “${dest}”, add it to that role's “Allowed destinations”.`), L("وگرنه مقصد درست را انتخاب کنید و دوباره بیازمایید.", "Otherwise pick the right destination and test again.")],
    quota: [L("سقف تعداد یا حجم کل فایل‌های نقش را در «نقش‌ها و فرمت‌ها» ببینید.", "See the role's file count and total size limits in “Roles & formats”.")],
  }[sp.code] || [];
  const v = res.verdict; const c = f?.rule?.code;
  if (v === "pass") return [
    L(`کاری لازم نیست. کاربری با نقش «${role}» می‌تواند این فایل را به «${dest}» منتقل کند.`, `Nothing to do. A user with role “${role}” can transfer this file to “${dest}”.`),
    ...(f?.note ? [L("فایل با یک یادداشت منتقل می‌شود (پایین‌تر آمده است)؛ این یادداشت در گزارش انتقال هم ثبت می‌شود.", "The file goes through with a note (shown below); the note is also written to the transfer report.")] : []),
    ...(f?.rebuilt ? [L(`سند بدون محتوای فعال فرستاده می‌شود (حذف‌شده: ${f.rebuilt.removed.join("، ")}) و نامش در مقصد «${f.rebuilt.saved_as}» است.`, `The document is sent without its active content (removed: ${f.rebuilt.removed.join(", ")}) and is saved as “${f.rebuilt.saved_as}”.`)] : []),
    ...(f?.trusted_publisher ? [L(`چون ناشر «${f.trusted_publisher}» مورد اعتماد است و امضا درست است، بدون انتظار می‌رود.`, `It goes through without waiting because its publisher “${f.trusted_publisher}” is trusted and the signature is correct.`)] : []),
    ...(f?.cdr && !f?.rebuilt ? [L("عکس پیش از رفتن به مقصد بازسازی می‌شود (CDR)؛ پس فایل مقصد بایت‌به‌بایت همان فایل اصلی نیست.", "The photo is rebuilt (CDR) before it is sent, so the copy is not byte-identical.")] : []),
    L("اگر انتظار داشتید رد شود، فرمت‌های این نقش را در «نقش‌ها و فرمت‌ها» ببینید.", "If you expected it to be refused, check this role's formats in “Roles & formats”."),
  ];
  if (v === "infected") return [
    L("فایل را روی هیچ رایانه‌ای باز نکنید.", "Do not open the file on any computer."),
    L("رایانه‌ای که فایل از آن آمده را با آنتی‌ویروس بررسی کنید؛ احتمالاً آلوده است.", "Have the computer the file came from scanned; it is probably infected."),
    L("از فرستنده نسخهٔ سالم بخواهید (مثلاً متن را به‌صورت PDF) و دوباره بیازمایید.", "Ask the sender for a clean copy (the text as a PDF, for example) and test again."),
  ];
  if (v === "disguised") {
    const g = f?.real?.group || "";
    return [
      L("این فایل را منتقل نکنید و از صاحب حافظه بپرسید از کجا آمده است.", "Do not transfer this file; ask the drive's owner where it came from."),
      ["executable", "installer", "script", "shortcut"].includes(g)
        ? L("اگر این برنامه واقعاً باید وارد سازمان شود، با نام و پسوند درست و با نقشی که نرم‌افزار دارد بیاید تا با «تأیید نرم‌افزار» وارد شود، نه با تغییر نام.", "If this program really must come in, it comes under its real name, by a role with software on, through “Software approval”; never renamed.")
        : g === "archive" ? L("اگر محتوای این فایل فشرده لازم است، با پسوند درست (مثلاً .zip) بیاورند تا کیوسک بازش کند و تک‌تک فایل‌ها را بررسی کند.", "If the archive's content is needed, bring it with its real extension (.zip, for example) so the kiosk opens it and checks every file.")
        : L("اگر این نوع سند لازم است، با پسوند درست بیاورند و فرمتش را به نقش اضافه کنید.", "If this kind of document is needed, bring it with its real extension and add the format to the role."),
      L("نتیجهٔ آنتی‌ویروس‌ها روی حکم «جعلی» اثری ندارد؛ پاک بودن از نظر آنتی‌ویروس یعنی فقط بدافزار شناخته‌شده‌ای در آن نیست.", "The antivirus answers do not change the “disguised” verdict; “clean” only means no known malware was found."),
    ];
  }
  if (v === "ignored") return [L("کاری لازم نیست؛ فایل‌های سیستمی (مثل Thumbs.db و .DS_Store) هیچ‌وقت منتقل نمی‌شوند.", "Nothing to do; system files (Thumbs.db, .DS_Store…) are never transferred.")];
  if (v === "stops") return {
    votes: [L("آنتی‌ویروس‌هایی که این فایل را بررسی نکردند (مثلاً به‌خاطر حجم) را در «آنتی‌ویروس‌ها» ببینید.", "In “Antivirus engines”, see which engines did not check this file (its size, for example)."), L("یا در «تنظیمات بررسی» عدد «چند آنتی‌ویروس باید فایل را سالم بدانند» را بازبینی کنید.", "Or review “Fewest clean verdicts per file” in “Scan policy”.")],
    scan_error: [L("خطای آنتی‌ویروس در ردیف همان آنتی‌ویروس آمده است؛ در «آنتی‌ویروس‌ها» آزمایش سلامت را اجرا کنید.", "The engine's error is on its row; run its health test in “Antivirus engines”."), L("کیوسک فایلی را که کامل بررسی نشده هرگز منتقل نمی‌کند.", "The kiosk never sends a file that was not fully checked.")],
    deep: [L("ابزار ffprobe روی کیوسک نصب یا در دسترس نیست؛ در «سیستم و شبکه» وضعیت را ببینید.", "The ffprobe tool is missing on the kiosk; see “System & network”.")],
  }[c] || [L("دلیل در پایین صفحه آمده است.", "The reason is shown below.")];
  return {
    format: [L(`اگر کاربران «${role}» این فرمت را لازم دارند، آن را در «نقش‌ها و فرمت‌ها» به نقش اضافه کنید و دوباره بیازمایید.`, `If “${role}” users need this format, add it to the role in “Roles & formats” and test again.`), L("فایلی که فرمتش مجاز نیست در انتقال واقعی اصلاً باز نمی‌شود.", "In a real transfer a file whose format is not allowed is never opened.")],
    other: [L("محتوای واقعی فایل فرمت دیگری است. اگر آن فرمت لازم است، آن را به نقش اضافه کنید؛ بعد فایل با یادداشت منتقل می‌شود.", "The content is another format. If that format is needed, add it to the role; the file then goes through with a note.")],
    damaged: [L("فایل را روی رایانه باز کنید؛ اگر باز نمی‌شود، از منبع نسخهٔ سالم بگیرید.", "Open the file on a computer; if it does not open, get a good copy from the source."), L("اگر باز می‌شود و مطمئنید سالم است، از راه «درخواست پشتیبانی» نمونه بفرستید.", "If it opens and you are sure it is fine, send a sample through “Request support”.")],
    trailing: [L("بعد از پایان این فایل دادهٔ ناشناختهٔ زیادی چسبیده است. از منبع نسخهٔ تمیز بگیرید.", "A lot of unknown data follows the end of this file. Get a clean copy from the source.")],
    size: [L("سقف حجم فایل نقش را در «نقش‌ها و فرمت‌ها» ببینید.", "See the role's file size limit in “Roles & formats”.")],
    active_content: [L("از فرستنده نسخهٔ بدون ماکرو (مثلاً PDF یا docx) بخواهید.", "Ask the sender for a copy without macros (a PDF or docx, for example)."), L("اگر این نقش واقعاً به ماکرو نیاز دارد، «ماکرو و محتوای فعال» را برای همان نقش مجاز کنید.", "If this role really needs macros, allow “Macros and active content” for that role.")],
    software: v === "held" ? [L("در انتقال واقعی این فایل رمزشده در کیوسک می‌ماند و درخواستش در «تأیید نرم‌افزار» می‌آید؛ با تأیید مدیر خودش به مقصد کاربر می‌رود. آزمایش فایل درخواستی نمی‌سازد.", "In a real transfer the file waits on the kiosk, encrypted, and its request shows in “Software approval”; once approved it goes to the user's destination by itself. A file test files no request."), L("اگر این فایل همیشه لازم است، در «تأیید نرم‌افزار» با «افزودن با کد فایل» از قبل برای همین نقش تأییدش کنید تا بدون انتظار منتقل شود.", "If this file is always needed, approve it in advance for this role with “Add by file code” in “Software approval”, so it goes through without waiting.")]
      : [L("نرم‌افزار فقط وقتی منتقل یا نگه داشته می‌شود که همهٔ آنتی‌ویروس‌ها آن را سالم بدانند؛ نتیجهٔ هر آنتی‌ویروس پایین آمده است.", "Software is transferred or held only when every antivirus says clean; each engine's result is below.")],
    archive: [L("فایل فشردهٔ رمزدار در انتقال واقعی رمز را از کاربر می‌پرسد؛ آزمایش فایل رمز نمی‌پرسد.", "In a real transfer a password-protected archive asks the user for its password; a file test does not.")],
    name: [L("نام فایل را ساده کنید (یک پسوند، بدون نویسه‌های پنهان) و دوباره بیازمایید.", "Rename the file simply (one extension, no hidden characters) and test again.")],
    unsupported: [L("برای فرمت مخصوص سازمان، یک «فرمت سفارشی» با امضای آن بسازید.", "For an organisation's own format, create a “Custom format” with its signature.")],
  }[c] || [L("دلیل در پایین صفحه آمده است.", "The reason is shown below.")];
}
function ftHeroText(res, f) {
  const real = ftRealName(f?.real || res.real);
  const dest = res.destination?.name || "";
  const eff = res.effect === "stops" ? L("و کل انتقال متوقف و برگردانده می‌شود.", "and the whole transfer stops and is rolled back.") : L("بقیهٔ فایل‌های همان انتقال ادامه می‌یابند.", "the other files of that transfer go on.");
  const nInf = (res.files.find((x) => x.outcome === "infected")?.engines || []).filter((e) => e.verdict === "infected").length;
  if (res.archive?.opened && res.files.length > 1) {
    const k = res.counts;
    const head = L(`این فایل فشرده باز می‌شود و ${num(res.files.length)} فایل داخلش جداگانه بررسی می‌شوند: ${num(k.pass)} منتقل می‌شود`, `This archive is opened and its ${res.files.length} files are checked one by one: ${k.pass} transferred`)
      + [k.not_transferred ? L(`، ${num(k.not_transferred)} منتقل نمی‌شود`, `, ${k.not_transferred} left out`) : "", k.held ? L(`، ${num(k.held)} منتظر تأیید مدیر`, `, ${k.held} wait for approval`) : "", k.disguised ? L(`، ${num(k.disguised)} جعلی`, `, ${k.disguised} disguised`) : "", k.infected ? L(`، ${num(k.infected)} ویروسی`, `, ${k.infected} infected`) : "", k.stops ? L(`، ${num(k.stops)} انتقال را متوقف می‌کند`, `, ${k.stops} stop the transfer`) : ""].join("") + ".";
    return head + (res.effect === "stops" ? " " + L("با این نتیجه کل انتقال متوقف و برگردانده می‌شود.", "With this, the whole transfer stops and is rolled back.") : "");
  }
  switch (res.verdict) {
    case "pass": return L(`این فایل ${real} واقعی است و همهٔ بررسی‌ها را گذراند؛ در انتقال واقعی${f?.cdr ? " (پس از بازسازی عکس)" : " بدون تغییر"} به «${dest}» می‌رود.`, `This is a real ${real} and passed every check; in a real transfer it goes to “${dest}”${f?.cdr ? " (after the photo is rebuilt)" : " unchanged"}.`);
    case "disguised": return L(`نام این فایل «<bdi dir="ltr">.${esc(f?.ext || res.ext)}</bdi>» است، ولی در واقع <b>${esc(real)}</b> است. کیوسک آن را منتقل نمی‌کند و به قرنطینه می‌برد؛ ${eff}`, `Its name says “.${esc(f?.ext || res.ext)}”, but it is really <b>${esc(real)}</b>. The kiosk does not transfer it and quarantines it; ${eff}`);
    case "infected": return L(`${num(nInf)} آنتی‌ویروس در این فایل بدافزار پیدا کردند. کیوسک آن را منتقل نمی‌کند و به قرنطینه می‌برد؛ ${eff}`, `${nInf} engine(s) found malware in this file. The kiosk does not transfer it and quarantines it; ${eff}`);
    case "not_transferred": return L("این فایل منتقل نمی‌شود و فقط کنار می‌رود (به قرنطینه نمی‌رود)؛ بقیهٔ فایل‌های انتقال ادامه می‌یابند.", "This file is left out (not quarantined); the other files of the transfer go on.");
    case "ignored": return L("این فایل سیستمی است و کیوسک آن را بی‌صدا کنار می‌گذارد.", "This is a system file; the kiosk quietly leaves it out.");
    case "held": return L("این نرم‌افزار سالم است ولی هنوز برای این نقش تأیید نشده. در انتقال واقعی رمزشده در کیوسک نگه داشته می‌شود، بقیهٔ فایل‌ها منتقل می‌شوند و بعد از تأیید مدیر خودش به همان مقصد می‌رود.", "This software is clean but not yet approved for this role. In a real transfer it waits on the kiosk, encrypted, the other files go on, and after an administrator approves it goes to the same destination by itself.");
    case "stops": return L("کیوسک نتوانست این فایل را کامل بررسی کند و فایلی را که کامل بررسی نشده منتقل نمی‌کند؛ کل انتقال متوقف و برگردانده می‌شود.", "The kiosk could not fully check this file and never sends a file that was not fully checked; the whole transfer stops and is rolled back.");
    case "start": return L("پیش از رسیدن به این فایل، خود انتقال شروع نمی‌شود. دلیلش در «قانونی که این حکم را داد» آمده است.", "The transfer would not even start; the reason is under “The rule that decided”.");
    default: return "";
  }
}
/* 2.16: one dropped file's answer, shaped like a whole single-file result so the same screen shows it. */
function ftView(all, u) {
  return { ...all, name: u.name, size: u.size, sha256: u.sha256, ext: u.ext, real: u.real, claimed: u.claimed, match: u.match,
    archive: u.archive, verdict: u.verdict, counts: u.counts, files: all.files.filter((x) => x.upload === u.index),
    start_problems: [], role: { ...all.role, allows_ext: u.allows_ext }, engines_of: u.engines };
}
function ftResult() {
  const body = $("#ft-body"); if (!body) return;
  const ft = S.cache.ft; const snap = ft.snap; const all = snap.result;
  const ups = all.uploads || [];
  if (ups.length > 1 && (ft.pick == null || !ups[ft.pick])) { ftResultMany(); return; }
  const many = ups.length > 1;
  const res = many ? ftView(all, ups[ft.pick]) : all;
  const f = res.files[0];  // worst first
  const top = res.files.find((x) => x.path === res.name) || f;
  const [k, icon, title] = FT_VERDICT()[res.verdict] || FT_VERDICT().not_transferred;
  const engs = many ? res.engines_of : (snap.engines || []);
  const nBad = engs.filter((e) => e.verdict === "infected").length;
  const nClean = engs.filter((e) => e.verdict === "clean").length;
  const engChip = !engs.length ? stateChip("warn", L("هیچ آنتی‌ویروسی روشن نیست", "No engine is enabled"))
    : nBad ? `<span class="chip err">${ic("bug", "ic-sm")}${esc(L(`${num(nBad)} از ${num(engs.length)} آنتی‌ویروس: ویروس`, `${nBad} of ${engs.length} engines: threat`))}</span>`
    : nClean === engs.length ? `<span class="chip ok">${ic("check", "ic-sm")}${esc(L(`${num(nClean)} از ${num(engs.length)} آنتی‌ویروس: پاک`, `${nClean} of ${engs.length} engines: clean`))}</span>`
    : `<span class="chip warn">${ic("alert", "ic-sm")}${esc(L(`${num(nClean)} از ${num(engs.length)} آنتی‌ویروس: پاک`, `${nClean} of ${engs.length} engines: clean`))}</span>`;
  const typeChip = res.match || top?.verdict === "harmless"
    ? `<span class="chip ok">${ic("check", "ic-sm")}${esc(res.match ? L("نوع درست", "Right type") : L("نام نادرست، ولی بی‌خطر", "Wrong name, but safe"))}</span>`
    : `<span class="chip err">${ic("x", "ic-sm")}${esc(L("نوع با نام نمی‌خواند", "Type does not match the name"))}</span>`;
  const rule = ftRule(res, f);
  const acts = ftActions(res, f);
  const claimed = res.match ? ftRealName(res.real) : ftFa(res.claimed, "label_fa", "label");
  const allowTxt = res.role.allows_ext ? L("در این نقش مجاز است", "Allowed in this role") : L("در این نقش مجاز نیست", "Not allowed in this role");
  const vsNote = !res.match && res.verdict === "disguised" ? L("فایلی که اسم نوع دیگری گرفته معمولاً برای رد شدن از کنترل فرمت است. حکم «جعلی» به آنتی‌ویروس وابسته نیست.", "A file named as another kind is usually trying to get past the format rule. The “disguised” verdict does not depend on the antivirus.")
    : top?.note ? (S.lang === "en" && top.note.real ? `Note: really ${top.note.real}; checked as what it is.` : top.note.text) : "";
  const engRows = engs.map((e) => `<div class="item"><span class="item-icon ${ftEngKind(e.verdict)}">${ic(ftEngIcon(e.verdict), "ic-sm")}</span>
      <div class="grow"><div class="item-title">${esc(e.name)}${e.required ? ` <span class="chip tint">${L("الزامی", "Required")}</span>` : ""}</div><div class="item-sub">${esc([e.db_version ? L(`بانک ویروس ${e.db_version}`, `database ${e.db_version}`) : "", e.ms ? ftSecs(e.ms) : ""].filter(Boolean).join(" · "))}</div>
      ${e.threat ? `<div class="item-sub"><span class="mono ltr ft-threat">${esc(e.threat)}</span></div>` : ""}${e.details && e.verdict !== "clean" ? `<div class="item-sub">${esc(said(e.details))}</div>` : ""}</div>
      <span class="item-end">${stateChip(ftEngKind(e.verdict), ftEngLabel(e.verdict))}</span></div>`).join("")
    || `<div class="item no-icon"><div class="grow muted">${L("هیچ آنتی‌ویروسی روشن نیست؛ در انتقال واقعی هیچ فایلی منتقل نمی‌شود.", "No engine is enabled; a real transfer would send nothing.")}</div></div>`;
  const notInTransfer = f && f.in_transfer === false && f.scanned && engs.length;
  const filesList = res.files.length > 1 ? `<div><div class="ft-sec-head"><div class="section-title">${L("فایل‌های داخل فایل فشرده", "Files inside the archive")}</div><span class="ft-eng-sum muted small">${esc(L(`${num(res.files.length)} فایل`, `${res.files.length} files`))}</span></div>
    <div class="group ft-files">${res.files.slice(0, 200).map((x) => { const [kk, ll] = FT_OUTCOME()[x.outcome] || ["", x.outcome]; return `<div class="item"><span class="item-icon ${kk || "neutral"}">${ic(x.outcome === "pass" ? "check" : x.outcome === "infected" ? "bug" : x.outcome === "disguised" ? "shield-alert" : "alert", "ic-sm")}</span>
      <div class="grow" style="min-width:0"><div class="item-title ltr truncate" dir="auto">${esc(x.path)}</div><div class="item-sub">${esc([bytes(x.size), x.outcome !== "pass" ? said(x.reason) : contentNote(x.note)].filter(Boolean).join(" · "))}</div></div>
      <span class="item-end">${stateChip(kk, ll)}</span></div>`; }).join("")}</div></div>` : "";
  const media = top?.media ? `<dt>${L("ساختار رسانه", "Media")}</dt><dd class="small ltr">${esc(JSON.stringify(top.media).slice(0, 300))}</dd>` : "";
  const tech = `<div class="group"><details class="ft-tech"><summary>${ic("chev-down", "ic-sm")}${L("جزئیات فنی (SHA-256، زمان، نسخه‌ها)", "Technical details (SHA-256, time, versions)")}</summary>
    <dl class="kv ft-kv"><dt>SHA-256</dt><dd class="mono small ltr" style="overflow-wrap:anywhere;user-select:all">${esc(res.sha256)}</dd>
      <dt>${L("اندازه", "Size")}</dt><dd>${esc(bytes(res.size))}</dd>
      <dt>${L("مدت آزمایش", "Test time")}</dt><dd>${esc(duration(res.seconds))}</dd>
      <dt>${L("محتوای واقعی", "Real content")}</dt><dd class="ltr small">${esc((res.real || {}).label || "")} <span class="muted">(${esc((res.real || {}).id || "")})</span></dd>
      ${f?.reason ? `<dt>${L("دلیل ثبت‌شده", "Recorded reason")}</dt><dd class="small" dir="auto">${esc(said(f.reason))}</dd>` : ""}
      ${f?.active_content ? `<dt>${L("محتوای فعال", "Active content")}</dt><dd class="small ltr">${esc(f.active_content.join(", "))}</dd>` : ""}
      ${media}
      <dt>${L("تنظیمات بررسی", "Scan policy")}</dt><dd class="small ltr">malware_action=${esc(res.policy.malware_action)} · spoof_action=${esc(res.policy.spoof_action)} · unsupported_action=${esc(res.policy.unsupported_action)} · min_clean=${esc(res.policy.min_clean_verdicts_per_file)} · reject_trailing_data=${res.policy.reject_trailing_data} · cdr_images=${res.policy.cdr_images}</dd>
      <dt>${L("نقش", "Role")}</dt><dd class="small ltr">${esc(res.role.name)} · archives=${esc(res.role.archive_action)} · active_content=${esc(res.role.active_content_action)} · software=${esc(res.role.software_action)}</dd>
      ${(res.start_problems || []).map((p) => `<dt>${L("مانع شروع", "Start problem")}</dt><dd class="small" dir="auto">${esc(p.code)}: ${esc(said(p.reason))}</dd>`).join("")}
    </dl></details></div>`;
  const backBtn = many ? `<button type="button" class="btn btn-secondary btn-sm" id="ft-back">${ic("chev-right", "ic-sm flip")}<span>${L(`همهٔ ${num(ups.length)} فایل`, `All ${ups.length} files`)}</span></button>` : "";
  const manyNote = many ? `<div class="ft-note">${esc(all.start_problems.length ? L("این فایل با بقیهٔ فایل‌ها یک انتقال است و آن انتقال اصلاً شروع نمی‌شود؛ دلیلش در فهرست همهٔ فایل‌ها آمده است. این صفحه نشان می‌دهد خود این فایل چه حکمی می‌گرفت.", "This file is one transfer with the other files, and that transfer would not start; the reason is on the list of all files. This page shows the verdict this file itself would get.") : L(`این فایل با ${num(ups.length - 1)} فایل دیگر یک انتقال است؛ اینکه کل انتقال متوقف می‌شود یا ادامه می‌یابد به همهٔ آن‌ها بستگی دارد.`, `This file is one transfer with ${ups.length - 1} other file(s); whether the whole transfer stops or goes on depends on all of them.`))}</div>` : "";
  body.innerHTML = `${ftFileBar(many ? { name: res.name, size: res.size } : ftBarFile(), `${backBtn}<button type="button" class="btn btn-secondary btn-sm" id="ft-change">${ic("sliders", "ic-sm")}<span>${L("تغییر نقش یا مقصد", "Change role or destination")}</span></button><button type="button" class="btn btn-primary btn-sm" id="ft-again">${ic("arrow-up", "ic-sm")}<span>${many ? L("آزمایش فایل‌های دیگر", "Test other files") : L("آزمایش فایل دیگر", "Test another file")}</span></button>`)}
    <div class="ft-hero ${k}" role="status"><span class="h-icon">${ic(icon)}</span><div>
      <div class="h-title">${esc(title)}</div>
      <div class="h-text">${ftHeroText(res, f)}</div>${manyNote}
      <div class="h-real">${typeChip}${engChip}${res.start_problems.length ? `<span class="chip warn">${ic("alert", "ic-sm")}${esc(L("انتقال شروع نمی‌شود", "Transfer would not start"))}</span>` : ""}</div></div></div>
    <div class="cols">
      <div class="stack">
        <div><div class="ft-sec-head"><div class="section-title">${L("نوع واقعی در برابر پسوند", "Real type against the extension")}</div></div>
        <div class="group"><div class="ft-vs">
          <div class="v-tile ${res.match ? "good" : ""}"><div class="v-l">${L("نام فایل می‌گوید", "The name says")}</div><div class="v-v"><span class="mono ltr">.${esc(res.ext || "—")}</span> ${esc(claimed)}</div><div class="v-s">${esc(allowTxt)}</div></div>
          <div class="v-mid"><span class="${res.match ? "eq" : "ne"}" aria-label="${res.match ? L("یکی است", "same") : L("فرق دارد", "different")}">${res.match ? "=" : "≠"}</span></div>
          <div class="v-tile ${res.match || top?.verdict === "harmless" ? "good" : top?.verdict === "disguised" || res.verdict === "disguised" ? "bad" : ""}"><div class="v-l">${L("محتوای واقعی", "Real content")}</div><div class="v-v">${esc(ftRealName(res.real))}</div>${res.archive?.opened ? `<div class="v-s">${esc(L(`باز شد: ${num(res.archive.files)} فایل`, `Opened: ${res.archive.files} files`))}</div>` : ""}</div>
        </div>${vsNote ? `<div class="ft-note">${esc(vsNote)}</div>` : ""}</div></div>
        <div><div class="ft-sec-head"><div class="section-title">${L("نتیجهٔ هر آنتی‌ویروس", "Each antivirus engine")}</div>${engs.length ? `<span class="ft-eng-sum">${engChip}</span>` : ""}</div>
        <div class="group">${engRows}</div>
        ${notInTransfer ? `<div class="ft-note" style="padding-top:10px">${L("در انتقال واقعی این فایل پیش از آنتی‌ویروس رد می‌شود و آنتی‌ویروس‌ها آن را نمی‌بینند؛ این نتیجه فقط برای اطلاع شماست.", "In a real transfer this file is refused before the antivirus check and the engines never see it; this is for your information only.")}</div>` : nBad && nBad < engs.length ? `<div class="ft-note" style="padding-top:10px">${L("اینکه یک آنتی‌ویروس چیزی نیابد عادی است؛ برای همین کیوسک چند آنتی‌ویروس دارد. یافتهٔ هر کدام کافی است.", "It is normal for one engine to find nothing; that is why the kiosk has several. A finding from any of them is enough.")}</div>` : ""}</div>
        ${filesList}
      </div>
      <div class="stack">
        <div><div class="ft-sec-head"><div class="section-title">${L("قانونی که این حکم را داد", "The rule that decided")}</div></div>
        ${rule ? `<div class="group ft-rule"><div class="item"><span class="item-icon ${rule[1] || "neutral"}">${ic(rule[0], "ic-sm")}</span><div class="grow"><div class="item-title">${esc(rule[2])}</div><div class="item-sub">${esc(rule[3])}</div></div>
          <span class="item-end"><button type="button" class="btn btn-tinted btn-sm" id="ft-rule-go">${esc(rule[4])}${ic("chev-left", "ic-sm flip")}</button></span></div></div>` : ""}</div>
        <div><div class="ft-sec-head"><div class="section-title">${L("چه کار کنید", "What to do")}</div></div>
        <div class="group">${acts.map((t, i) => `<div class="ft-act"><span class="n">${num(i + 1)}</span><p>${esc(t)}</p></div>`).join("")}</div></div>
        ${tech}
      </div>
    </div>
    <div class="ft-foot">${ic("lock", "ic-sm")}<span>${L("این فایل فقط در فضای موقت بررسی و بلافاصله پاک شد؛ نه به مقصد رفت، نه به قرنطینه. فقط یک خط «آزمایش فایل» در رویدادهای سیستم ثبت شد.", "This file was checked only in scratch space and deleted right away; it went neither to a destination nor to quarantine. Only one “File test” line was written to System events.")}</span></div>`;
  $("#ft-again", body).addEventListener("click", () => { ft.snap = null; ft.files = null; ft.pick = null; ftEmpty(); window.scrollTo(0, 0); });
  $("#ft-change", body).addEventListener("click", ftChangeSheet);
  const back = $("#ft-back", body);
  if (back) back.addEventListener("click", () => { ft.pick = null; ftResult(); window.scrollTo(0, 0); });
  const go = $("#ft-rule-go", body);
  if (go && rule) go.addEventListener("click", () => { const g = rule[5]; if (g.guide) openGuide(g.guide); else searchGo({ go: g }); });
}
/* 2.16: several files tested as one transfer: what happens to the transfer, then one row per file (worst first);
   a row opens that file's full answer (the single-file screen) with a way back. */
const FT_ORDER = ["start", "infected", "disguised", "stops", "not_transferred", "held", "ignored", "pass"];
/* One short line on why a dropped file got its verdict (the full reason is on its own page). */
function ftUpWhy(u, worst) {
  if (u.verdict === "infected") {
    const bad = (u.engines || []).filter((e) => e.verdict === "infected");
    return L(`${bad[0]?.threat || ""} (${num(bad.length)} آنتی‌ویروس)`, `${bad[0]?.threat || ""} (${bad.length} engine${bad.length === 1 ? "" : "s"})`);
  }
  if (u.verdict === "disguised" && !u.match) return L(`در واقع ${ftRealName(u.real)}`, `really ${ftRealName(u.real)}`);
  if (u.verdict === "ignored") return L("فایل سیستمی؛ همیشه کنار گذاشته می‌شود", "a system file; always left out");
  if (u.verdict === "pass") return u.archive?.opened ? "" : ftRealName(u.real);
  return said(worst?.reason);
}
function ftResultMany() {
  const body = $("#ft-body"); if (!body) return;
  const ft = S.cache.ft; const snap = ft.snap; const res = snap.result;
  const ups = [...res.uploads].sort((a, b) => FT_ORDER.indexOf(a.verdict) - FT_ORDER.indexOf(b.verdict) || a.index - b.index);
  const [k, icon, title] = FT_VERDICT()[res.verdict] || FT_VERDICT().not_transferred;
  const n = (v) => res.uploads.filter((u) => u.verdict === v).length;
  const blocked = res.effect === "stops" || res.effect === "no_start";   // even a good file does not arrive
  const parts = [
    [n("pass"), blocked ? L("به‌تنهایی مشکلی ندارد", "without problems") : L("منتقل می‌شود", "transferred")], [n("held"), L("منتظر تأیید مدیر می‌ماند", "waiting for approval")],
    [n("not_transferred"), L("منتقل نمی‌شود", "left out")], [n("ignored"), L("فایل سیستمی است و نادیده گرفته می‌شود", "system file, ignored")],
    [n("disguised"), L("جعلی است", "disguised")], [n("infected"), L("ویروس دارد", "with a virus")],
    [n("stops"), L("انتقال را متوقف می‌کند", "stopping the transfer")],
  ].filter(([c]) => c).map(([c, t]) => L(`${num(c)} فایل ${t}`, `${c} ${t}`));
  const effect = res.effect === "no_start" ? L("ولی خود انتقال شروع نمی‌شود؛ دلیلش در «قانونی که این حکم را داد» آمده است.", "but the transfer itself would not start; the reason is under “The rule that decided”.")
    : res.effect === "stops" ? L("با این نتیجه کل این انتقال متوقف و برگردانده می‌شود و حتی فایل‌های سالم هم به مقصد نمی‌رسند.", "With this, the whole transfer stops and is rolled back, and even the clean files do not reach the destination.")
    : res.effect === "continues" ? L(`فایل‌های مشکل‌دار کنار می‌روند و بقیه به «${res.destination?.name || ""}» می‌روند.`, `The problem files are set aside and the rest go to “${res.destination?.name || ""}”.`)
    : n("pass") === res.uploads.length ? L(`همه در انتقال واقعی به «${res.destination?.name || ""}» می‌روند.`, `In a real transfer they all go to “${res.destination?.name || ""}”.`) : "";
  const hero = L(`${num(res.uploads.length)} فایل با هم، درست مثل یک انتقال، آزموده شد: ${parts.join("، ")}. `, `${res.uploads.length} files were tested together, just like one transfer: ${parts.join(", ")}. `) + effect;
  const engs = snap.engines || [];
  const nBad = engs.filter((e) => e.verdict === "infected").length;
  const nClean = engs.filter((e) => e.verdict === "clean").length;
  const engChip = !engs.length ? stateChip("warn", L("هیچ آنتی‌ویروسی روشن نیست", "No engine is enabled"))
    : nBad ? `<span class="chip err">${ic("bug", "ic-sm")}${esc(L(`${num(nBad)} از ${num(engs.length)} آنتی‌ویروس: ویروس`, `${nBad} of ${engs.length} engines: threat`))}</span>`
    : `<span class="chip ${nClean === engs.length ? "ok" : "warn"}">${ic(nClean === engs.length ? "check" : "alert", "ic-sm")}${esc(L(`${num(nClean)} از ${num(engs.length)} آنتی‌ویروس: پاک`, `${nClean} of ${engs.length} engines: clean`))}</span>`;
  const rows = ups.map((u) => {
    const [kk, ii] = FT_VERDICT()[u.verdict] || FT_VERDICT().not_transferred;
    const ll = u.verdict === "pass" && blocked ? L("بی‌مشکل", "Fine") : (FT_OUTCOME()[u.verdict] || ["", u.verdict])[1];
    const worst = res.files.find((x) => x.upload === u.index && x.outcome === u.verdict && x.outcome !== "pass");
    const sub = [bytes(u.size), u.archive?.opened ? L(`فایل فشرده؛ ${num(u.archive.files)} فایل داخلش`, `archive; ${u.archive.files} files inside`) : "",
      ftUpWhy(u, worst)].filter(Boolean).join(" · ");
    return `<button type="button" class="item" data-up="${u.index}"><span class="item-icon ${kk === "neutral" ? "neutral" : kk}">${ic(ii, "ic-sm")}</span>
      <span class="grow" style="min-width:0"><span class="item-title truncate" style="display:block"><bdi dir="auto">${esc(u.name)}</bdi></span><span class="item-sub" dir="auto">${esc(sub)}</span></span>
      <span class="item-end">${stateChip(kk === "neutral" ? "" : kk, ll)}${ic("chev-left", "flip faint")}</span></button>`;
  }).join("");
  const sp = res.start_problems[0];
  const rule = sp ? ftRule(res, null) : null;
  const acts = sp ? ftActions(res, null) : [
    L("روی هر فایل بزنید تا ببینید چرا این حکم را گرفت، کدام قانون تصمیم گرفت و چه باید کرد.", "Tap a file to see why it got its verdict, which rule decided and what to do."),
    ...(res.effect === "stops" ? [L("یک فایل که انتقال را متوقف می‌کند، کل انتقال را برمی‌گرداند؛ فایل‌های مشکل‌دار را جدا کنید یا «تنظیمات بررسی» را ببینید.", "One file that stops the transfer rolls back the whole transfer; take the problem files out, or see “Scan policy”.")] : []),
  ];
  const engRows = engs.map((e) => `<div class="item"><span class="item-icon ${ftEngKind(e.verdict)}">${ic(ftEngIcon(e.verdict), "ic-sm")}</span>
      <div class="grow"><div class="item-title">${esc(e.name)}${e.required ? ` <span class="chip tint">${L("الزامی", "Required")}</span>` : ""}</div><div class="item-sub">${esc([e.db_version ? L(`بانک ویروس ${e.db_version}`, `database ${e.db_version}`) : "", e.ms ? ftSecs(e.ms) : "", e.found ? L(`در ${num(e.found)} فایل ویروس یافت`, `threat in ${e.found} file(s)`) : ""].filter(Boolean).join(" · "))}</div></div>
      <span class="item-end">${stateChip(ftEngKind(e.verdict), ftEngLabel(e.verdict))}</span></div>`).join("")
    || `<div class="item no-icon"><div class="grow muted">${L("هیچ آنتی‌ویروسی روشن نیست؛ در انتقال واقعی هیچ فایلی منتقل نمی‌شود.", "No engine is enabled; a real transfer would send nothing.")}</div></div>`;
  const tech = `<div class="group"><details class="ft-tech"><summary>${ic("chev-down", "ic-sm")}${L("جزئیات فنی (زمان، تنظیمات)", "Technical details (time, settings)")}</summary>
    <dl class="kv ft-kv"><dt>${L("تعداد فایل", "Files")}</dt><dd>${esc(L(`${num(res.uploads.length)} فایل فرستاده‌شده، ${num(res.files.length)} فایل بررسی‌شده`, `${res.uploads.length} sent, ${res.files.length} checked`))}</dd>
      <dt>${L("حجم کل", "Total size")}</dt><dd>${esc(bytes(res.total_size))}</dd>
      <dt>${L("مدت آزمایش", "Test time")}</dt><dd>${esc(duration(res.seconds))}</dd>
      <dt>${L("تنظیمات بررسی", "Scan policy")}</dt><dd class="small ltr">malware_action=${esc(res.policy.malware_action)} · spoof_action=${esc(res.policy.spoof_action)} · min_clean=${esc(res.policy.min_clean_verdicts_per_file)}</dd>
      <dt>${L("نقش", "Role")}</dt><dd class="small ltr">${esc(res.role.name)} · max_files=${esc(res.role.max_files_per_session || "∞")} · max_total_mb=${esc(res.role.max_session_size_mb || "∞")}</dd>
      ${(res.start_problems || []).map((p) => `<dt>${L("مانع شروع", "Start problem")}</dt><dd class="small" dir="auto">${esc(p.code)}: ${esc(said(p.reason))}</dd>`).join("")}
    </dl></details></div>`;
  body.innerHTML = `${ftFileBar(ftBarFile(), `<button type="button" class="btn btn-secondary btn-sm" id="ft-change">${ic("sliders", "ic-sm")}<span>${L("تغییر نقش یا مقصد", "Change role or destination")}</span></button><button type="button" class="btn btn-primary btn-sm" id="ft-again">${ic("arrow-up", "ic-sm")}<span>${L("آزمایش فایل‌های دیگر", "Test other files")}</span></button>`)}
    <div class="ft-hero ${k}" role="status"><span class="h-icon">${ic(icon)}</span><div>
      <div class="h-title">${esc(res.verdict === "pass" ? L("همه عبور می‌کنند", "All go through") : title)}</div>
      <div class="h-text">${esc(hero)}</div>
      <div class="h-real">${engChip}${sp ? `<span class="chip warn">${ic("alert", "ic-sm")}${esc(L("انتقال شروع نمی‌شود", "Transfer would not start"))}</span>` : ""}</div></div></div>
    <div class="cols">
      <div class="stack">
        <div><div class="ft-sec-head"><div class="section-title">${L("حکم هر فایل", "Each file's verdict")}</div><span class="ft-eng-sum muted small">${esc(L("برای جزئیات روی فایل بزنید", "Tap a file for details"))}</span></div>
        <div class="group ft-ups">${rows}</div></div>
        <div><div class="ft-sec-head"><div class="section-title">${L("نتیجهٔ هر آنتی‌ویروس", "Each antivirus engine")}</div>${engs.length ? `<span class="ft-eng-sum">${engChip}</span>` : ""}</div>
        <div class="group">${engRows}</div></div>
      </div>
      <div class="stack">
        ${rule ? `<div><div class="ft-sec-head"><div class="section-title">${L("قانونی که این حکم را داد", "The rule that decided")}</div></div>
        <div class="group ft-rule"><div class="item"><span class="item-icon ${rule[1] || "neutral"}">${ic(rule[0], "ic-sm")}</span><div class="grow"><div class="item-title">${esc(rule[2])}</div><div class="item-sub">${esc(rule[3])}</div></div>
          <span class="item-end"><button type="button" class="btn btn-tinted btn-sm" id="ft-rule-go">${esc(rule[4])}${ic("chev-left", "ic-sm flip")}</button></span></div></div></div>` : ""}
        <div><div class="ft-sec-head"><div class="section-title">${L("چه کار کنید", "What to do")}</div></div>
        <div class="group">${acts.map((t, i) => `<div class="ft-act"><span class="n">${num(i + 1)}</span><p>${esc(t)}</p></div>`).join("")}</div></div>
        ${tech}
      </div>
    </div>
    <div class="ft-foot">${ic("lock", "ic-sm")}<span>${L("این فایل‌ها فقط در فضای موقت بررسی و بلافاصله پاک شدند؛ نه به مقصد رفتند، نه به قرنطینه. فقط یک خط «آزمایش فایل» با نام فایل‌ها در رویدادهای سیستم ثبت شد.", "These files were checked only in scratch space and deleted right away; they went neither to a destination nor to quarantine. Only one “File test” line with their names was written to System events.")}</span></div>`;
  $$("[data-up]", body).forEach((b) => b.addEventListener("click", () => { ft.pick = Number(b.dataset.up); ftResult(); window.scrollTo(0, 0); }));
  $("#ft-again", body).addEventListener("click", () => { ft.snap = null; ft.files = null; ft.pick = null; ftEmpty(); window.scrollTo(0, 0); });
  $("#ft-change", body).addEventListener("click", ftChangeSheet);
  const go = $("#ft-rule-go", body);
  if (go && rule) go.addEventListener("click", () => { const g = rule[5]; if (g.guide) openGuide(g.guide); else searchGo({ go: g }); });
}
function ftChangeSheet() {
  const ft = S.cache.ft;
  if (!ft.files?.length) { ftEmpty(); return; }
  const s = sheet({
    title: L("تغییر نقش یا مقصد", "Change role or destination"),
    sub: ft.files.length > 1 ? L(`همین ${num(ft.files.length)} فایل با نقش یا مقصد تازه دوباره آزموده می‌شوند.`, `The same ${ft.files.length} files are tested again with the new role or destination.`) : L("همان فایل با نقش یا مقصد تازه دوباره آزموده می‌شود.", "The same file is tested again with the new role or destination."),
    body: ftSelects(),
    foot: `<button type="button" class="btn btn-secondary" data-close>${L("انصراف", "Cancel")}</button><button type="button" class="btn btn-primary" id="ft-rerun">${ic("refresh", "ic-sm")}<span>${L("آزمایش دوباره", "Test again")}</span></button>`,
  });
  const root = s?.el || document;
  ftBindSelects(root);
  $("#ft-rerun", root).addEventListener("click", () => { if (s?.close) s.close(); else $$("[data-close]", root).forEach((b) => b.click()); ftStart(ft.files); });
}

/* ---------------------------------------------------------------- software approval (2.15, "hold and release")
 * A software file (program, installer, script, disk image, firmware) that every antivirus called clean is kept on
 * the kiosk, encrypted, until an administrator decides. The card shows what is needed to decide: who brought it,
 * for which destination, why, what it really is, the publisher named in its signature and every antivirus result.
 * Approving writes it to the user's destination by itself. The approved list lets a file through without asking. */
const SOFT_STATUS = () => ({
  pending: ["tint", L("منتظر تأیید دوم", "Waiting for a second approval")],
  approved: ["ok", L("تأییدشده", "Approved")], rejected: ["", L("ردشده", "Turned down")], revoked: ["", L("لغوشده", "Revoked")],
});
const SW_KIND = () => ({
  pe: L("برنامه ویندوز", "Windows program"), win_pkg: L("بسته نصب ویندوز", "Windows installer package"),
  script: L("اسکریپت (متن دستورها)", "Script (text commands)"), linux_pkg: L("بسته نصب لینوکس", "Linux package"),
  java: L("برنامه جاوا یا اندروید", "Java or Android app"), disk: L("ایمیج دیسک", "Disk image"), firmware: L("فرم‌ور (نرم‌افزار داخلی دستگاه)", "Firmware"),
});
const SW_REQ_STATUS = () => ({
  waiting: ["warn", L("منتظر تأیید", "Waiting")], approved: ["tint", L("تأیید شد، در حال ارسال", "Approved, sending")],
  delivered: ["ok", L("به مقصد رسید", "Delivered")], rejected: ["", L("ردشده", "Turned down")], expired: ["", L("منقضی و پاک‌شده", "Expired, deleted")],
});
function swScanChips(sc) {
  return (sc || []).map((x) => stateChip(x.verdict === "clean" ? "ok" : x.verdict === "infected" ? "err" : "warn",
    `${x.engine}: ${x.verdict === "clean" ? L("سالم", "clean") : x.verdict === "infected" ? L("آلوده", "infected") : x.verdict}`)).join(" ");
}
function swKindText(info) {
  const k = SW_KIND()[info?.kind] || L("نرم‌افزار", "Software");
  const v = info?.version || {};
  const prod = [v.ProductName || v.FileDescription, v.ProductVersion || v.FileVersion].filter(Boolean).join(" ");
  return `${esc(k)}${prod ? ` · <bdi dir="ltr">${esc(prod)}</bdi>` : ""}${v.CompanyName ? ` · ${L("سازنده طبق فایل", "maker per file")}: <bdi dir="ltr">${esc(v.CompanyName)}</bdi>` : ""}`;
}
function swSignText(info) {
  if (info?.kind !== "pe") return `<span class="muted">${L("برای این نوع فایل بررسی نمی‌شود", "Not checked for this kind of file")}</span>`;
  const sg = info.signature || {};
  if (sg.check?.state) return swCheckedSign(sg.check);
  if (sg.state === "named" && sg.publisher) {
    return `${stateChip("tint", L("امضا دارد", "Signed"))} <bdi dir="ltr">${esc(sg.publisher)}</bdi>${sg.issuer ? ` <span class="muted small">(${L("صادرکننده", "issuer")}: <bdi dir="ltr">${esc(sg.issuer)}</bdi>${sg.valid_until ? ` · ${L("تا", "until")} ${esc(sg.valid_until)}` : ""})</span>` : ""}
      <div class="small muted">${L("این نام از خود امضا خوانده شده است. کیوسک بدون اینترنت درستی امضا را بررسی نمی‌کند؛ اگر نام ناشر برایتان مهم است، کد فایل را با کدی که سازنده منتشر کرده مقایسه کنید.", "This name is read from the signature itself. Offline, the kiosk does not verify the signature; if the publisher matters, compare the file code with the one the vendor published.")}</div>`;
  }
  if (sg.state === "unreadable") return stateChip("warn", L("امضا دارد ولی خوانده نشد", "Has a signature that could not be read"));
  return stateChip("warn", L("امضای دیجیتال ندارد", "Not signed"));
}
/* 2.17: the signature is checked on the kiosk itself (scanners/authenticode.py) */
function swCheckedSign(c) {
  const [kind, label, note] = {
    valid: ["ok", L("امضا درست است", "Correct signature"), c.known ? L("فایل بعد از امضا تغییر نکرده و صادرکننده گواهی شناخته‌شده است.", "The file was not changed after signing and the certificate comes from a known authority.") : L("فایل بعد از امضا تغییر نکرده است، ولی صادرکننده گواهی در فهرست این دستگاه نیست؛ نام ناشر را با سایت سازنده مقایسه کنید.", "The file was not changed after signing, but the certificate's authority is not in this device's list; compare the publisher with the vendor's site.")],
    changed: ["err", L("فایل بعد از امضا تغییر کرده", "Changed after signing"), L("تأییدش نکنید؛ این فایل همانی نیست که سازنده امضا کرده است.", "Do not approve it: this is not the file the vendor signed.")],
    damaged: ["err", L("امضا خراب است", "Damaged signature"), ""], certificate: ["warn", L("گواهی امضا معتبر نیست", "The signing certificate is not valid"), ""],
    weak: ["warn", L("امضا با روش قدیمی و ناامن", "Signed with an old, unsafe method"), ""], unsupported: ["warn", L("نوع این امضا را کیوسک نمی‌تواند بررسی کند", "The kiosk cannot check this kind of signature"), ""],
    none: ["warn", L("امضای دیجیتال ندارد", "Not signed"), ""],
  }[c.state] || ["warn", c.state, ""];
  const who = c.publisher && c.state !== "none" ? ` <bdi dir="ltr">${esc(c.publisher)}</bdi>${c.issuer ? ` <span class="muted small">(${L("صادرکننده", "issuer")}: <bdi dir="ltr">${esc(c.issuer)}</bdi>${c.signed_at ? ` · ${L("زمان امضا", "signed")} ${esc(when(c.signed_at))}` : ""})</span>` : ""}` : "";
  return `${stateChip(kind, label)}${who}${note ? `<div class="small muted">${note}</div>` : ""}`;
}
function swHistoryText(h) {
  if (!h) return "";
  const parts = [h.delivered ? L(`${num(h.delivered)} بار تأیید و ارسال شده`, `approved ${h.delivered} time(s)`) : "",
    h.rejected ? L(`${num(h.rejected)} بار رد شده`, `turned down ${h.rejected} time(s)`) : "",
    h.expired ? L(`${num(h.expired)} بار بی‌تصمیم مانده`, `left undecided ${h.expired} time(s)`) : ""].filter(Boolean);
  return parts.length ? esc(parts.join(L("، ", ", "))) : L("اولین بار است که این فایل آورده می‌شود", "First time this file is brought");
}
function swRequestCard(r, me, admins) {
  const [k, label] = SW_REQ_STATUS()[r.status] || ["", r.status];
  const got = (r.approvals || []).length;
  const chip = r.status === "waiting" && r.approvals_needed > 1 ? stateChip("tint", L(`${num(got)} از ${num(r.approvals_needed)} تأیید`, `${got} of ${r.approvals_needed} approvals`))
    : r.status === "approved" && r.error ? stateChip("err", L("ارسال نشد", "Not sent")) : stateChip(k, label);
  const iApproved = (r.approvals || []).some((a) => a.by === me);
  const isRequester = r.username === me;
  const blockedSelf = isRequester && admins - 1 >= r.approvals_needed;
  const canApprove = r.status === "waiting" && !iApproved && !blockedSelf;
  const last = r.status === "waiting" && got + 1 >= r.approvals_needed;
  const info = r.info || {};
  return `<div class="card sw-card" style="margin-bottom:14px" data-sw-card="${r.id}">
    <div class="row wrap" style="gap:8px;align-items:center"><span class="item-icon warn">${ic("package", "ic-sm")}</span>
      <span class="item-title" style="font-size:17px;overflow-wrap:anywhere"><bdi dir="ltr">${esc(r.file_name)}</bdi></span>${chip}</div>
    <div class="small muted" style="margin-top:4px">${L("کد پیگیری", "Tracking code")} <b class="ltr">${esc(r.code)}</b> · ${esc(when(r.created_at))} · ${esc(bytes(r.size_bytes))}</div>
    <dl class="kv" style="margin-top:12px">
      <dt>${L("آورنده", "Brought by")}</dt><dd><bdi>${esc(r.username)}</bdi> · ${L("نقش", "role")} «${esc(r.user_role_label)}»</dd>
      <dt>${L("مقصد", "Destination")}</dt><dd>${esc(r.destination_name)}${r.project_name ? ` · ${esc(r.project_name)}` : ""}</dd>
      <dt>${L("دلیل", "Reason")}</dt><dd>${r.reason ? esc(r.reason) : `<span class="muted">${L("کاربر دلیلی ننوشته است", "The user wrote no reason")}</span>`}</dd>
      <dt>${L("نوع واقعی", "Real kind")}</dt><dd>${swKindText(info)}</dd>
      <dt>${L("امضای دیجیتال", "Digital signature")}</dt><dd>${swSignText(info)}</dd>
      <dt>${L("آنتی‌ویروس‌ها", "Antivirus")}</dt><dd>${swScanChips(r.scan)}</dd>
      <dt>${L("سابقه", "History")}</dt><dd>${swHistoryText(r.history)}${r.listed ? ` · ${L("در فهرست تأییدشده برای نقش دیگری هست", "on the approved list for another role")}` : ""}</dd>
      <dt>${L("کد فایل", "File code")}</dt><dd class="mono small ltr" style="overflow-wrap:anywhere">${esc(r.sha256)}</dd>
      ${got ? `<dt>${L("تأییدها", "Approvals")}</dt><dd>${(r.approvals || []).map((a) => `<bdi>${esc(a.by)}</bdi> (${esc(when(a.at))})${a.self ? ` ${stateChip("warn", L("خود آورنده", "the requester"))}` : ""}`).join(L("، ", ", "))}</dd>` : ""}
      ${r.status === "waiting" ? `<dt>${L("پاک‌شدن خودکار", "Deleted if undecided")}</dt><dd>${esc(when(r.expires_at))}</dd>` : ""}
    </dl>
    ${info.preview ? `<details class="fold" style="margin-top:6px"><summary><span class="grow item-title">${L("چند خط اول اسکریپت", "First lines of the script")}</span>${ic("chev-down", "chev")}</summary><pre class="ltr mono small" style="white-space:pre-wrap;max-height:260px;overflow:auto;padding:10px;margin:0">${esc(info.preview)}</pre></details>` : ""}
    ${r.status === "approved" ? `<div class="banner ${r.error ? "err" : ""}" style="margin-top:10px">${ic(r.error ? "alert" : "activity")}<div class="b-body"><div class="b-text">${r.error ? `${L("ارسال به مقصد انجام نشد", "Could not send to the destination")}: ${esc(r.error)}` : L("دوباره با آنتی‌ویروس‌ها بررسی و به مقصد فرستاده می‌شود…", "Being scanned again and sent to the destination…")}</div></div></div>
      <div class="row" style="gap:8px;margin-top:10px">${r.error ? `<button type="button" class="btn btn-primary" data-sw-retry="${r.id}">${ic("refresh", "ic-sm")}<span>${L("دوباره بفرست", "Send again")}</span></button>` : ""}<button type="button" class="btn btn-danger-text" data-sw-reject="${r.id}">${ic("x", "ic-sm")}<span>${L("رد و پاک کردن", "Turn down and delete")}</span></button></div>` : ""}
    ${r.status === "waiting" ? `
      ${canApprove ? `<div class="choices" role="radiogroup" style="margin-top:12px" data-sw-scope="${r.id}">
        <button type="button" class="choice" role="radio" data-scope="once" aria-checked="true"><span class="c-icon">${ic("check")}</span><span><span class="c-title">${L("فقط همین یک بار", "This once")}</span><span class="c-text" style="display:block">${L("دفعه بعد که کسی همین فایل را بیاورد، دوباره تأیید لازم است.", "If anyone brings this file again, it needs approval again.")}</span></span></button>
        <button type="button" class="choice" role="radio" data-scope="role" aria-checked="false"><span class="c-icon">${ic("shield")}</span><span><span class="c-title">${L(`این فایل برای نقش «${r.user_role_label}» از این به بعد هم مجاز باشد`, `Allow this exact file for role “${r.user_role_label}” from now on`)}</span><span class="c-text" style="display:block">${L("فقط دقیقاً همین فایل (همین کد). هر نسخه دیگری دوباره تأیید می‌خواهد. هر وقت خواستید در «فهرست فایل‌های تأییدشده» پایین همین صفحه لغوش کنید.", "Only this exact file (this code); any other version needs approval again. Revoke it any time in the approved list below.")}</span></span></button>
      </div>` : ""}
      ${iApproved ? `<div class="small" style="color:var(--warn);margin-top:10px">${L("شما تأیید کرده‌اید؛ تأیید بعدی باید با حساب یک مدیر دیگر باشد.", "You approved it; the next approval must come from another administrator's account.")}</div>` : ""}
      ${blockedSelf ? `<div class="small" style="color:var(--warn);margin-top:10px">${L("این فایل را خودتان آورده‌اید؛ یک مدیر دیگر باید تأییدش کند.", "You brought this file; another administrator must approve it.")}</div>` : ""}
      <div class="row wrap" style="gap:8px;margin-top:12px">
        ${canApprove ? `<button type="button" class="btn btn-primary" data-sw-approve="${r.id}">${ic("check", "ic-sm")}<span>${last ? L("تأیید و ارسال به مقصد", "Approve and send") : L(`تأیید (${num(got + 1)} از ${num(r.approvals_needed)})`, `Approve (${got + 1} of ${r.approvals_needed})`)}</span></button>` : ""}
        ${info.signature?.check?.state === "valid" ? `<button type="button" class="btn btn-secondary" data-sw-trust="${r.id}">${ic("shield", "ic-sm")}<span>${L("اعتماد به این ناشر…", "Trust this publisher…")}</span></button>` : ""}
        <button type="button" class="btn btn-danger-text" data-sw-reject="${r.id}">${ic("x", "ic-sm")}<span>${L("رد و پاک کردن", "Turn down and delete")}</span></button>
      </div>` : ""}
  </div>`;
}
PAGES.software = async (box) => {
  const data = await api("/api/admin/software");
  const me = data.me || S.user?.username || "";
  const ST = SOFT_STATUS();
  const roleLabel = Object.fromEntries((data.software_roles || []).map((r) => [r.name, r.label]));
  const roleNames = (roles) => (roles && roles.length ? roles.map((x) => roleLabel[x] || x).join(L("، ", ", ")) : L("همه نقش‌هایی که نرم‌افزار دارند", "every role with software on"));
  const reqs = data.requests || [];
  box.innerHTML = `${pageHead(L("تأیید نرم‌افزار", "Software approval"), L("برنامه، فایل نصب، اسکریپت، ایمیج دیسک و فرم‌ور فقط برای نقشی که نرم‌افزار دارد و فقط وقتی همه آنتی‌ویروس‌ها سالم بدانند پذیرفته می‌شوند. چنین فایلی رمزشده در کیوسک منتظر تصمیم شما می‌ماند و بقیه انتقال ادامه پیدا می‌کند. با تأیید شما، فایل دوباره با آنتی‌ویروس‌ها بررسی می‌شود و خودش به مقصد کاربر می‌رود؛ کاربر لازم نیست دوباره بیاید.", "Programs, installers, scripts, disk images and firmware are accepted only for a role with software on and only when every antivirus says clean. Such a file waits on the kiosk, encrypted, for your decision while the rest of the transfer goes on. When you approve, it is scanned again and goes to the user's destination by itself; the user does not come back."),
    `<button type="button" class="btn btn-secondary" id="add-soft">${ic("plus")}<span>${L("افزودن با کد فایل", "Add by file code")}</span></button>`)}
    ${data.software_roles.length ? `<div class="banner" style="margin-bottom:14px">${ic("info")}<div>${L("نقش‌هایی که نرم‌افزار دارند: ", "Roles with software on: ")}${data.software_roles.map((r) => `${esc(r.label)} (${r.approvals >= 2 ? L("دو مدیر", "two administrators") : L("یک مدیر", "one administrator")})`).join(L("، ", ", "))}</div></div>`
      : `<div class="banner warn" style="margin-bottom:14px">${ic("alert")}<div>${L("هنوز هیچ نقشی نرم‌افزار ندارد، پس کسی نمی‌تواند نرم‌افزار بیاورد. در «نقش‌ها و فرمت‌ها» بخش «نرم‌افزار و فایل‌های اجرایی» را برای نقش لازم روی «با تأیید مدیر» بگذارید.", "No role has software on yet, so nobody can bring software. In “Roles & formats” set “Software and programs” to “With an administrator's approval” for the role that needs it.")}</div></div>`}
    <div class="section-title" id="sw-requests">${L("منتظر تصمیم", "Waiting for a decision")}${reqs.length ? ` (${num(reqs.length)})` : ""}</div>
    ${reqs.length ? reqs.map((r) => swRequestCard(r, me, data.admins || 1)).join("")
      : `<div class="card" style="margin-bottom:14px">${emptyState("package", L("درخواستی منتظر نیست", "Nothing is waiting"), L("وقتی کاربری با نقش مجاز برنامه یا فایل نصب بیاورد، فایل این‌جا با همه اطلاعاتش منتظر تصمیم شما می‌ماند.", "When a user with an allowed role brings a program or installer, it waits here with all its details for your decision."))}</div>`}
    <div class="section-title" style="margin-top:18px">${L("فهرست فایل‌های تأییدشده", "Approved list")}</div>
    <div class="small muted" style="margin-bottom:8px">${L("فایل‌هایی که بدون انتظار منتقل می‌شوند (دقیقاً همین کد، برای نقش‌های نوشته‌شده)، به شرط این‌که همه آنتی‌ویروس‌ها سالم بدانند.", "Files that go through without waiting (this exact code, for the roles shown), as long as every antivirus says clean.")}</div>
    ${data.items.length ? `<div class="group">${data.items.map((r) => {
      const [kind, label] = ST[r.status] || ["", r.status];
      const canSecond = r.status === "pending" && r.proposed_by !== me;
      return `<div class="item">
      <span class="item-icon ${r.status === "approved" ? "ok" : r.status === "pending" ? "warn" : "neutral"}">${ic("package", "ic-sm")}</span>
      <div class="grow" style="min-width:0">
        <div class="row wrap"><span class="item-title truncate">${esc(r.file_name || L("(بی‌نام)", "(no name)"))}</span>${stateChip(kind, label)}</div>
        <div class="item-sub mono small ltr" style="overflow-wrap:anywhere">SHA-256 ${esc(r.sha256)}</div>
        <div class="item-sub">${L("برای", "For")}: ${esc(roleNames(r.roles))}</div>
        ${r.proposed_by ? `<div class="item-sub">${L("ثبت: ", "Added by: ")}<bdi>${esc(r.proposed_by)}</bdi>${r.approved_by && r.approved_by !== r.proposed_by ? ` · ${L("تأیید: ", "approved by: ")}<bdi>${esc(r.approved_by)}</bdi>` : ""}</div>` : ""}
        ${r.note ? `<div class="item-sub">${esc(r.note)}</div>` : ""}
        ${r.status === "pending" && !canSecond ? `<div class="item-sub" style="color:var(--warn)">${L("تأیید دوم باید با حساب یک مدیر دیگر انجام شود.", "The second approval must come from another administrator's account.")}</div>` : ""}
      </div>
      <span class="item-end row" style="gap:6px">${canSecond ? `<button type="button" class="btn btn-secondary btn-sm" data-sapprove="${r.id}">${ic("check", "ic-sm")}<span>${L("تأیید دوم", "Second approval")}</span></button>` : ""}
        ${r.status === "rejected" || r.status === "revoked" ? "" : `<button type="button" class="btn btn-danger-text btn-sm" data-sreject="${r.id}">${ic("x", "ic-sm")}<span>${r.status === "approved" ? L("لغو تأیید", "Revoke") : L("رد", "Turn down")}</span></button>`}</span></div>`;
    }).join("")}</div>`
    : `<div class="card">${emptyState("package", L("فهرست خالی است", "The list is empty"), L("با «فقط همین یک بار» چیزی به این فهرست اضافه نمی‌شود. برای فایلی که مرتب لازم است، هنگام تأیید گزینه «از این به بعد هم مجاز باشد» را بزنید یا با «افزودن با کد فایل» از قبل اضافه‌اش کنید.", "“This once” adds nothing here. For a file needed often, choose “from now on” when approving, or add it in advance with “Add by file code”."))}</div>`}
    ${publishersHtml(data, roleNames, me)}
    ${(data.closed || []).length ? `<details class="fold" style="margin-top:18px"><summary><span class="item-icon neutral">${ic("history", "ic-sm")}</span><span class="grow item-title">${L("درخواست‌های بسته‌شده", "Closed requests")} (${num(data.closed.length)})</span>${ic("chev-down", "chev")}</summary>
      <div class="fold-body"><div class="group">${data.closed.map((r) => {
        const [k, label] = SW_REQ_STATUS()[r.status] || ["", r.status];
        return `<div class="item"><span class="grow" style="min-width:0"><span class="item-title truncate" style="display:block"><bdi dir="ltr">${esc(r.file_name)}</bdi> · <span class="ltr">${esc(r.code)}</span></span>
          <span class="item-sub"><bdi>${esc(r.username)}</bdi> · ${esc(when(r.created_at))}${r.decided_by ? ` · ${L("تصمیم", "decided by")}: <bdi>${esc(r.decided_by)}</bdi>` : ""}${r.note ? ` · ${esc(r.note)}` : ""}${r.delivered_path ? ` · <span class="ltr">${esc(r.delivered_path)}</span>` : ""}</span></span>
          <span class="item-end">${stateChip(k, label)}</span></div>`;
      }).join("")}</div></div></details>` : ""}`;
  $("#add-soft").addEventListener("click", () => softwareSheet(data.software_roles || []));
  bindPublishers(box, data);
  const find = (id) => reqs.find((x) => x.id === Number(id));
  $$("[data-sw-scope]", box).forEach((g) => $$("[data-scope]", g).forEach((b) => b.addEventListener("click", () => $$("[data-scope]", g).forEach((x) => x.setAttribute("aria-checked", String(x === b))))));
  $$("[data-sw-approve]", box).forEach((b) => b.addEventListener("click", (e) => {
    const id = b.dataset.swApprove;
    const scope = ($$(`[data-sw-scope="${id}"] [data-scope]`, box).find((x) => x.getAttribute("aria-checked") === "true") || {}).dataset?.scope || "once";
    busy(e.currentTarget, L("در حال ثبت…", "Saving…"), async () => {
      try {
        const r = await api(`/api/admin/software/requests/${id}/approve`, { method: "POST", json: { scope } });
        toast(r.status === "approved" ? L("تأیید شد. فایل دوباره بررسی و به مقصد فرستاده می‌شود.", "Approved. The file is scanned again and sent to the destination.") : L("تأیید شما ثبت شد؛ یک مدیر دیگر هم باید تأیید کند.", "Your approval is saved; another administrator must approve too."), "ok");
        drawPage();
        if (r.status === "approved") setTimeout(() => { if (S.view === "admin" && S.admin === "software") drawPage(); }, 2500);
      } catch (err) { toast(err.message, "err"); }
    });
  }));
  $$("[data-sw-reject]", box).forEach((b) => b.addEventListener("click", async () => {
    const r = find(b.dataset.swReject);
    const note = await promptSheet({ title: L("این نرم‌افزار رد شود؟", "Turn this software down?"), text: L("فایل نگه‌داشته پاک می‌شود و کاربر در «انتقال‌های من» می‌بیند که رد شده است. اگر بخواهید، دلیل را برایش بنویسید.", "The held file is deleted and the user sees in “My transfers” that it was turned down. You may tell them why."), label: L("توضیح برای کاربر (اختیاری)", "Note for the user (optional)"), confirm: L("رد و پاک کردن", "Turn down and delete"), danger: true, details: esc(`${r.file_name} · ${r.code}`) });
    if (note === null) return;
    try { await api(`/api/admin/software/requests/${r.id}/reject`, { method: "POST", json: { note } }); toast(L("رد شد و فایل پاک شد.", "Turned down; the file was deleted."), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
  }));
  $$("[data-sw-retry]", box).forEach((b) => b.addEventListener("click", (e) => busy(e.currentTarget, L("در حال ارسال…", "Sending…"), async () => {
    try { await api(`/api/admin/software/requests/${b.dataset.swRetry}/retry`, { method: "POST" }); toast(L("دوباره فرستاده می‌شود.", "Sending again."), "ok"); setTimeout(() => drawPage(), 2500); } catch (err) { toast(err.message, "err"); }
  })));
  $$("[data-sapprove]", box).forEach((b) => b.addEventListener("click", async () => {
    const r = data.items.find((x) => x.id === Number(b.dataset.sapprove));
    if (!(await confirmSheet({
      title: L("تأیید دوم این فایل؟", "Give the second approval?"),
      text: L(`بعد از تأیید شما، دقیقاً همین فایل (همین کد) برای ${roleNames(r.roles)} بدون انتظار منتقل می‌شود، به شرط این‌که همه آنتی‌ویروس‌ها سالم بدانند. پیش از تأیید، کد را با کدی که سازنده منتشر کرده مقایسه کنید.`, `After your approval, this exact file (this code) goes through without waiting for ${roleNames(r.roles)}, as long as every antivirus says clean. Before approving, compare the code with the one the vendor published.`),
      details: esc(`${r.file_name}  ${r.sha256}`), confirm: L("تأیید دوم", "Second approval"),
    }))) return;
    try { await api(`/api/admin/software/${r.id}/approve`, { method: "POST", json: {} }); toast(L("ثبت شد.", "Saved."), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
  }));
  $$("[data-sreject]", box).forEach((b) => b.addEventListener("click", async () => {
    const r = data.items.find((x) => x.id === Number(b.dataset.sreject));
    const revoke = r.status === "approved";
    if (!(await confirmSheet({ title: revoke ? L("این فایل از فهرست تأییدشده برداشته شود؟", "Remove this file from the approved list?") : L("این پیشنهاد رد شود؟", "Turn this proposal down?"),
      text: revoke ? L("از همین حالا اگر کسی این فایل را بیاورد، دوباره منتظر تأیید می‌ماند.", "From now on, anyone who brings this file waits for approval again.") : L("فایل به فهرست اضافه نمی‌شود.", "The file is not added to the list."),
      details: esc(r.file_name), confirm: revoke ? L("لغو تأیید", "Revoke") : L("رد", "Turn down"), danger: true }))) return;
    try { await api(`/api/admin/software/${r.id}/reject`, { method: "POST", json: {} }); toast(L("ثبت شد.", "Saved."), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
  }));
};
/* 2.17: every program with a correct signature of a trusted publisher goes through without waiting */
function publishersHtml(data, roleNames, me) {
  const list = data.publishers || [];
  return `<div class="section-title" style="margin-top:18px" id="sw-publishers">${L("ناشران مورد اعتماد", "Trusted publishers")}</div>
    <div class="small muted" style="margin-bottom:8px">${L("هر برنامه ویندوز که امضای درست یکی از این ناشران را داشته باشد بدون انتظار منتقل می‌شود، به شرط این‌که همه آنتی‌ویروس‌ها سالم بدانند. ناشر را از روی درخواست یک فایل اضافه کنید.", "Any Windows program with a correct signature of one of these publishers goes through without waiting, as long as every antivirus says clean. Add a publisher from the request of a file.")}</div>
    ${list.length ? `<div class="group">${list.map((p) => `<div class="item"><span class="item-icon ${p.status === "approved" ? "ok" : "warn"}">${ic("shield", "ic-sm")}</span><div class="grow" style="min-width:0">
      <div class="row wrap"><span class="item-title"><bdi dir="ltr">${esc(p.publisher)}</bdi></span>${p.status === "approved" ? stateChip("ok", L("مورد اعتماد", "Trusted")) : stateChip("tint", L("منتظر تأیید دوم", "Waiting for a second approval"))}</div>
      <div class="item-sub">${L("برای", "For")}: ${esc(roleNames(p.roles))} · ${p.used_count ? L(`${num(p.used_count)} فایل تا حالا، آخرین بار ${when(p.last_used_at)}`, `${p.used_count} file(s) so far, last ${when(p.last_used_at)}`) : L("هنوز به کار نرفته", "not used yet")}</div>
      <div class="item-sub">${L("صادرکننده گواهی", "Certificate from")}: <bdi dir="ltr">${esc(p.pin?.issuer || "")}</bdi> · ${L("ثبت: ", "Added by: ")}<bdi>${esc(p.proposed_by)}</bdi>${p.approved_by && p.approved_by !== p.proposed_by ? ` · ${L("تأیید: ", "approved by: ")}<bdi>${esc(p.approved_by)}</bdi>` : ""}</div></div>
      <span class="item-end row" style="gap:6px">${p.status === "pending" && p.proposed_by !== me ? `<button type="button" class="btn btn-secondary btn-sm" data-pub-ok="${p.id}">${ic("check", "ic-sm")}<span>${L("تأیید دوم", "Second approval")}</span></button>` : ""}<button type="button" class="btn btn-danger-text btn-sm" data-pub-off="${p.id}">${ic("x", "ic-sm")}<span>${L("پایان اعتماد", "Stop trusting")}</span></button></span></div>`).join("")}</div>`
      : `<div class="card">${emptyState("shield", L("هنوز ناشری نیست", "No publisher yet"), L("وقتی برنامه‌ای با امضای درست منتظر تأیید باشد، دکمه «اعتماد به این ناشر» را کنارش می‌بینید.", "When a program with a correct signature waits for approval, it has a “Trust this publisher” button."))}</div>`}`;
}
function bindPublishers(box, data) {
  const act = async (fn, done) => { try { await fn(); toast(done, "ok"); drawPage(); } catch (err) { toast(err.message, "err"); } };
  $$("[data-pub-ok]", box).forEach((b) => b.addEventListener("click", () => act(() => api(`/api/admin/software/publishers/${b.dataset.pubOk}/approve`, { method: "POST" }), L("ثبت شد؛ ناشر از همین حالا مورد اعتماد است.", "Saved; the publisher is trusted from now on."))));
  $$("[data-pub-off]", box).forEach((b) => b.addEventListener("click", async () => {
    const p = data.publishers.find((x) => x.id === Number(b.dataset.pubOff));
    if (await confirmSheet({ title: L(`اعتماد به «${p.publisher}» تمام شود؟`, `Stop trusting “${p.publisher}”?`), text: L("از همین حالا برنامه‌های این ناشر هم منتظر تأیید می‌مانند. فایل‌هایی که قبلاً رفته‌اند دست نمی‌خورند.", "From now on this publisher's programs wait for approval too. Files already sent are not affected."), confirm: L("پایان اعتماد", "Stop trusting"), danger: true }))
      await act(() => api(`/api/admin/software/publishers/${p.id}`, { method: "DELETE" }), L("ثبت شد.", "Saved."));
  }));
  $$("[data-sw-trust]", box).forEach((b) => b.addEventListener("click", () => trustSheet(data.requests.find((x) => x.id === Number(b.dataset.swTrust)), data.software_roles || [])));
}
function trustSheet(r, roles) {
  const c = r.info.signature.check;
  const s = sheet({ title: L("اعتماد به این ناشر", "Trust this publisher"), sub: `<bdi dir="ltr">${esc(c.publisher)}</bdi>`,
    body: `<p class="muted">${L("از این به بعد هر برنامه ویندوز با امضای درست همین ناشر، بدون انتظار منتقل می‌شود؛ نه فقط این فایل. آنتی‌ویروس‌ها همچنان همه را بررسی می‌کنند.", "From now on every Windows program with a correct signature of this publisher goes through without waiting, not only this file. The antivirus engines still check them all.")}</p>
      ${c.known ? "" : `<div class="banner warn">${ic("alert")}<div class="b-body"><div class="b-text">${L("صادرکننده گواهی این ناشر در فهرست این دستگاه نیست. فقط اگر مطمئنید گواهی مال خود سازنده است (مثلاً برنامه داخلی سازمان) ادامه دهید.", "The authority of this certificate is not in this device's list. Go on only if you are sure it belongs to the vendor (for example your organisation's own program).")}</div></div></div>`}
      <div class="section-title">${L("برای کدام نقش‌ها", "For which roles")}</div>
      <div class="group">${roles.map((x) => toggleRow(`tp-${x.name}`, esc(x.label), x.approvals >= 2 ? L("دو مدیر لازم است", "needs two administrators") : "", x.name === r.user_role)).join("")}</div>${errLine("tp-err")}`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button><button type="button" class="btn btn-primary" id="tp-ok">${L("اعتماد", "Trust")}</button>` });
  $("#tp-ok", s.el).addEventListener("click", (e) => busy(e.currentTarget, L("در حال ثبت…", "Saving…"), async () => {
    const pick = roles.filter((x) => checked(`tp-${x.name}`)).map((x) => x.name);
    if (!pick.length) { showErr("tp-err", s.el, L("دست‌کم یک نقش را انتخاب کنید.", "Choose at least one role.")); return; }
    try {
      const p = await api("/api/admin/software/publishers", { method: "POST", json: { request_id: r.id, roles: pick } });
      s.close(); toast(p.status === "approved" ? L("ناشر مورد اعتماد شد. همین فایل را هم جدا تأیید کنید.", "The publisher is trusted. Approve this waiting file too.") : L("ثبت شد؛ یک مدیر دیگر هم باید تأیید کند.", "Saved; another administrator must approve too."), "ok"); drawPage();
    } catch (ex) { showErr("tp-err", s.el, ex.message); }
  }));
}
function softwareSheet(roles) {
  const strict = roles.some((r) => r.approvals >= 2);
  const s = sheet({
    title: L("افزودن نرم‌افزار با کد فایل", "Add software by file code"),
    body: `${field(L("کد فایل (SHA-256)", "File code (SHA-256)"), `<input class="input ltr mono" id="sw-sha" placeholder="e3b0c44298fc1c149afbf4c8996fb924…" />`, L("۶۴ نویسه. سازنده‌های نرم‌افزار معمولاً این کد را کنار لینک دانلود منتشر می‌کنند. در ویندوز با دستور Get-FileHash و در لینوکس با sha256sum هم به دست می‌آید.", "64 characters. Vendors usually publish it next to the download. On Windows Get-FileHash, on Linux sha256sum gives it too."))}
      ${field(L("نام فایل", "File name"), `<input class="input ltr" id="sw-name" placeholder="firmware-2.4.1.bin" />`)}
      ${field(L("یادداشت", "Note"), `<input class="input" id="sw-note" placeholder="${L("مثلاً: به‌روزرسانی فرم‌ور سوییچ، از سایت سازنده", "e.g. switch firmware update, from the vendor site")}" />`)}
      <div><div class="small muted" style="margin-bottom:6px">${L("برای کدام نقش‌ها؟ (هیچ‌کدام را نزنید = همه نقش‌هایی که نرم‌افزار دارند)", "For which roles? (none ticked = every role with software on)")}</div>
        <div class="group">${roles.length ? roles.map((r) => `<label class="item" for="swr-${esc(r.name)}"><input type="checkbox" class="tick" id="swr-${esc(r.name)}" data-swrole="${esc(r.name)}"/><div class="grow"><div class="item-title">${esc(r.label)}</div><div class="item-sub">${r.approvals >= 2 ? L("دو مدیر لازم است", "needs two administrators") : L("یک مدیر کافی است", "one administrator is enough")}</div></div></label>`).join("")
          : `<div class="item"><span class="muted">${L("هنوز هیچ نقشی نرم‌افزار ندارد.", "No role has software on yet.")}</span></div>`}</div></div>
      <div class="hint">${strict ? L("اگر نقشی که انتخاب می‌کنید دو مدیر بخواهد، این کار تأیید اول است و یک مدیر دیگر باید در همین صفحه تأیید دوم را بدهد.", "If a role you choose needs two administrators, this is the first approval and another administrator gives the second on this page.") : L("با ذخیره، فایل از همین حالا بدون انتظار منتقل می‌شود (اگر همه آنتی‌ویروس‌ها سالم بدانند).", "Once saved, the file goes through without waiting (if every antivirus says clean).")}</div>
      <div class="missing-line hidden" id="sw-err" role="alert"></div>`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button><button type="button" class="btn btn-primary" id="sw-save">${L("ذخیره", "Save")}</button>`,
  });
  $("#sw-save", s.el).addEventListener("click", (e) => busy(e.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
    try {
      const picked = $$("[data-swrole]", s.el).filter((x) => x.checked).map((x) => x.dataset.swrole);
      const r = await api("/api/admin/software", { method: "POST", json: { sha256: val("sw-sha").trim(), file_name: val("sw-name").trim(), note: val("sw-note").trim(), roles: picked } });
      s.close();
      toast(r.status === "pending" ? L("ثبت شد. حالا یک مدیر دیگر باید آن را تأیید کند.", "Saved. Another administrator must now approve it.") : L("ثبت شد و از همین حالا مجاز است.", "Saved; it is allowed from now on."), "ok");
      drawPage();
    } catch (ex) { const el = $("#sw-err", s.el); el.textContent = ex.message; el.classList.remove("hidden"); }
  }));
}

/* ---------------------------------------------------------------- settings */
/* ---------------------------------------------------------------- system & network (2.3)
 * The local administrator's console for a kiosk that is cut off: health, network (with automatic undo),
 * ping / traceroute, reachability of everything the kiosk depends on, diagnostic export, restart / shut down
 * and the admin terminal. Everything works without the network; every action is audited on the server. */
const SYS_TABS = () => [["status", L("وضعیت", "Status")], ["network", L("شبکه", "Network")], ["host", L("نام، ساعت و HTTPS", "Name, clock, HTTPS")], ["backup", L("پشتیبان", "Backups")], ["tools", L("عیب‌یابی", "Troubleshoot")],
  ["maint", L("نگه‌داری", "Maintenance")], ["terminal", L("ترمینال", "Terminal")], ["sysset", L("قواعد ایمنی", "Safety rules")]];
const SERVICE_NAMES = () => ({
  "kiosk-mav": L("برنامه اصلی Kiosk-MAV", "Kiosk-MAV service"), "kiosk-mav-helperd": L("برنامه کمکی سیستم", "System helper"),
  "kiosk-mav-display": L("نمایشگر کیوسک", "Kiosk display"), nginx: L("وب‌سرور (HTTPS)", "Web server (HTTPS)"),
  "clamav-daemon": "ClamAV", "clamav-freshclam": L("به‌روزرسانی ClamAV", "ClamAV updates"), usbguard: "USBGuard", kesl: "Kaspersky (KESL)",
  NetworkManager: "NetworkManager", "systemd-networkd": "systemd-networkd", "systemd-resolved": L("DNS سیستم (resolved)", "System DNS (resolved)"),
  "systemd-timesyncd": L("همگام‌سازی ساعت", "Time sync"), chrony: L("همگام‌سازی ساعت (chrony)", "Time sync (chrony)"),
});
const REACH_GROUPS = () => ({ updates: L("منابع به‌روزرسانی آنتی‌ویروس", "Antivirus update sources"), engines: L("آنتی‌ویروس‌های شبکه‌ای", "Network antivirus engines"),
  central: L("کنسول مرکزی (مدیریت متمرکز)", "Central console (central management)"), destinations: L("مقصدها", "Destinations"),
  signin: L("ورود سازمانی", "Company sign-in"), siem: "SIEM", extra: L("سرورهای دیگر", "Other targets") });
let sysPending = null; // { deadline } while a network change waits for "Keep"
function pct(v) { return v == null ? "—" : L(`${num(v, { maximumFractionDigits: 0 })}٪`, `${Math.round(v)}%`); }
function pendingBanner(p) {
  if (!p || !p.deadline) return "";
  const left = Math.max(0, Math.round(p.deadline - Date.now() / 1000));
  return `<div class="banner warn" id="net-pending">${ic("alert")}<div class="b-body"><div class="b-title">${L("تنظیمات تازه شبکه منتظر تأیید شماست", "The new network settings are waiting for you")}</div>
    <div class="b-text">${L(`اگر شبکه درست کار می‌کند «نگه‌داشتن» را بزنید. اگر نزنید، تا <b id="net-left">${num(left)}</b> ثانیه دیگر تنظیمات قبلی خودکار برمی‌گردد.`, `If the network works, tap “Keep”. Otherwise the previous settings come back by themselves in <b id="net-left">${left}</b> seconds.`)}</div>
    <div class="row wrap" style="margin-top:10px"><button type="button" class="btn btn-primary btn-sm" id="net-keep">${ic("check", "ic-sm")}<span>${L("نگه‌داشتن تنظیمات تازه", "Keep the new settings")}</span></button>
      <button type="button" class="btn btn-secondary btn-sm" id="net-undo">${ic("undo", "ic-sm")}<span>${L("برگرداندن تنظیمات قبلی", "Undo now")}</span></button></div></div></div>`;
}
function bindPending(box) {
  const keep = $("#net-keep", box); const undo = $("#net-undo", box);
  if (!keep) return;
  clearInterval(S.timers.netPending);
  S.timers.netPending = setInterval(() => {
    const el = $("#net-left"); if (!el || !sysPending) { clearInterval(S.timers.netPending); return; }
    const left = Math.max(0, Math.round(sysPending.deadline - Date.now() / 1000));
    el.textContent = num(left);
    if (left <= 0) { clearInterval(S.timers.netPending); sysPending = null; toast(L("زمان تمام شد؛ تنظیمات قبلی شبکه برگشت.", "Time is up; the previous network settings are back."), "warn"); setTimeout(drawPage, 4000); }
  }, 1000);
  keep.addEventListener("click", (e) => busy(e.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
    try { await api("/api/admin/system/network/confirm", { method: "POST" }); sysPending = null; toast(L("تنظیمات تازه شبکه ماندگار شد.", "The new network settings are kept."), "ok"); drawPage(); }
    catch (err) { toast(err.message, "err"); sysPending = null; drawPage(); }
  }));
  undo.addEventListener("click", (e) => busy(e.currentTarget, L("در حال برگرداندن…", "Undoing…"), async () => {
    try { await api("/api/admin/system/network/rollback", { method: "POST" }); sysPending = null; toast(L("تنظیمات قبلی شبکه برگشت.", "The previous network settings are back."), "ok"); drawPage(); }
    catch (err) { toast(err.message, "err"); }
  }));
}
PAGES.system = async (box) => {
  const t = tabs("system", SYS_TABS());
  const head = pageHead(L("سیستم و شبکه", "System & network"), appRole() === "kiosk" ? LM("وضعیت، شبکه و عیب‌یابی همین کیوسک. حتی وقتی شبکه قطع است، مدیر محلی از روی صفحه خود کیوسک به این بخش دسترسی دارد.", "Health, network and troubleshooting for this kiosk; works even when the network is down, at the kiosk's own screen with a local admin.")
    : L("وضعیت، شبکه و عیب‌یابی همین سرور. حتی وقتی شبکه قطع است، مدیر محلی از روی صفحه خود سرور به این بخش دسترسی دارد.", "Health, network and troubleshooting for this server; works even when the network is down, at the server's own screen with a local admin."));
  const draw = { status: sysStatus, network: sysNetwork, host: sysHost, backup: sysBackups, tools: sysTools, maint: sysMaint, terminal: sysTerminal, sysset: sysSettings }[t.cur] || sysStatus;
  await draw(box, head + t.html);
  bindTabs(box, "system");
  bindPending(box);
  startOrbs(box);
};

/* ---- status */
async function sysStatus(box, top) {
  const [h, n] = await Promise.all([api("/api/admin/system/health"), api("/api/admin/system/network")]);
  sysPending = n.pending;
  const SN = SERVICE_NAMES();
  const linked = n.interfaces.filter((i) => i.carrier && i.ipv4.length);
  const gw = (n.default_routes[0] || {}).gateway;
  const mem = h.memory; const disk = h.disks.find((d) => d.label === "data") || h.disks[0] || {};
  const badSvc = h.services.filter((s) => s.state !== "active" && (s.essential || s.state === "failed"));
  const tm = h.time || {};
  const temp = (h.temperatures || []).reduce((m, x) => Math.max(m, x.celsius), -999);
  box.innerHTML = `${top}<div class="stack">
    ${pendingBanner(n.pending)}
    <div class="banner ${linked.length && gw ? "ok" : "err"}" id="sys-netline">${ic(linked.length && gw ? "check" : "octagon")}<div class="b-body">
      <div class="b-title">${linked.length && gw ? L("شبکه وصل است", "The network is connected") : !linked.length ? L("شبکه وصل نیست", "The network is not connected") : L("دروازه شبکه (Gateway) تنظیم نشده", "No network gateway is set")}</div>
      <div class="b-text">${linked.map((i) => `<bdi class="mono">${esc(i.name)}</bdi> <bdi class="mono">${esc(i.ipv4.join(", "))}</bdi>`).join(" · ") || L("هیچ کارت شبکه‌ای IP ندارد یا کابل وصل نیست.", "No network card has an address or no cable is plugged in.")}${gw ? ` · ${L("دروازه", "gateway")} <bdi class="mono">${esc(gw)}</bdi>` : ""}${n.dns.servers.length ? ` · DNS <bdi class="mono">${esc(n.dns.servers.join(", "))}</bdi>` : ""}</div>
      <div class="row wrap" style="margin-top:10px"><button type="button" class="btn btn-primary btn-sm" id="sys-diagnose">${ic("activity", "ic-sm")}<span>${L("عیب‌یابی کامل شبکه", "Full network check")}</span></button>
        <button type="button" class="btn btn-secondary btn-sm" data-systab="network">${ic("globe", "ic-sm")}<span>${L("تنظیمات شبکه", "Network settings")}</span></button></div></div></div>
    <div class="kpis">
      <div class="kpi ${h.cpu.percent > 90 ? "warn" : ""}"><div class="k-label">${L("پردازنده", "CPU")}</div><div class="k-value">${pct(h.cpu.percent)}</div><div class="k-hint">${L(`${num(h.cpu.count)} هسته · میزان مشغولی ${num(h.cpu.load[0] || 0, { maximumFractionDigits: 2 })}`, `${h.cpu.count} cores · load ${(h.cpu.load[0] || 0).toFixed(2)}`)}</div></div>
      <div class="kpi ${mem.used_percent > 90 ? "warn" : ""}"><div class="k-label">${L("حافظه (RAM)", "Memory (RAM)")}</div><div class="k-value">${pct(mem.used_percent)}</div><div class="k-hint">${L(`${bytes(mem.available)} آزاد از ${bytes(mem.total)}`, `${bytes(mem.available)} free of ${bytes(mem.total)}`)}</div></div>
      <div class="kpi ${disk.used_percent > 90 ? "err" : disk.used_percent > 80 ? "warn" : ""}"><div class="k-label">${L("دیسک داده", "Data disk")}</div><div class="k-value">${pct(disk.used_percent)}</div><div class="k-hint">${L(`${bytes(disk.free)} آزاد`, `${bytes(disk.free)} free`)}</div></div>
      <div class="kpi"><div class="k-label">${L("روشن از", "Up for")}</div><div class="k-value" style="font-size:20px">${h.uptime_seconds != null ? duration(h.uptime_seconds) : "—"}</div><div class="k-hint">${temp > -999 ? L(`دما ${num(temp)}°`, `${temp}°C`) : `<bdi dir="ltr">${esc(h.kernel)}</bdi>`}</div></div>
    </div>
    <div class="cols">
      <div><div class="section-title">${L("سرویس‌ها", "Services")}${badSvc.length ? ` · ${num(badSvc.length)} ${L("مشکل", "problem(s)")}` : ""}</div>
        <div class="group">${h.services.map((s) => { const ok = s.state === "active"; const kind = ok ? "ok" : s.state === "failed" || s.essential ? "err" : "neutral"; return `<div class="item"><span class="item-icon ${kind}">${ic(ok ? "check" : s.state === "failed" ? "x" : "info", "ic-sm")}</span>
          <div class="grow"><div class="item-title">${esc(SN[s.name] || s.name)}</div><div class="item-sub mono">${esc(s.name)}${s.sub ? ` · ${esc(s.sub)}` : ""}</div></div>
          <span class="item-end">${stateChip(ok ? "ok" : s.state === "failed" || s.essential ? "err" : "off", ok ? L("در حال اجرا", "Running") : s.state === "failed" ? L("خطا", "Failed") : s.state === "missing" ? L("نصب نیست", "Not installed") : s.state === "unknown" ? L("نامعلوم", "Unknown") : L("متوقف", "Stopped"))}</span></div>`; }).join("")}</div></div>
      <div><div class="section-title">${L("ساعت و سیستم", "Time and system")}</div>
        <div class="card"><dl class="kv">
          <dt>${LM("ساعت کیوسک", "Kiosk time")}</dt><dd>${esc(when(tm.utc))} <span class="faint small">(${esc(tm.timezone || "")})</span></dd>
          <dt>${L("همگام با ساعت شبکه (NTP)", "In sync with network time (NTP)")}</dt><dd>${tm.ntp_synced == null ? "—" : tm.ntp_synced ? stateChip("ok", L("بله", "Yes")) : stateChip("warn", L("خیر", "No"))}</dd>
          <dt>${L("نام دستگاه", "Host name")}</dt><dd class="mono">${esc(h.hostname)}</dd>
          <dt>${L("سیستم‌عامل", "Operating system")}</dt><dd><bdi dir="ltr">${esc(h.os || "—")}</bdi> · <bdi class="mono" dir="ltr">${esc(h.kernel)}</bdi></dd>
          <dt>Kiosk-MAV</dt><dd class="mono">${esc(h.version)}</dd>
          ${appRole() === "kiosk" ? `<dt>${L("انتقال در حال اجرا", "Transfers running")}</dt><dd>${num(h.active_transfers)}</dd>` : ""}
        </dl>
        ${tm.ntp_synced === false ? `<p class="small muted" style="margin-top:10px">${L("اگر ساعت دستگاه درست نباشد، کد ورود دومرحله‌ای، اتصال‌های امن (TLS) و به‌روزرسانی آنتی‌ویروس کار نمی‌کنند. کاری کنید که دستگاه به سرور زمان (NTP) سازمان دسترسی داشته باشد.", "A wrong clock breaks two-step codes, TLS certificates and antivirus updates. Make the company time server reachable.")}</p>` : ""}</div>
        <div class="section-title" style="margin-top:16px">${L("دیسک‌ها", "Disks")}</div>
        <div class="group">${h.disks.map((d) => `<div class="item"><span class="item-icon ${d.used_percent > 90 ? "err" : d.used_percent > 80 ? "warn" : "ok"}">${ic("drive", "ic-sm")}</span><div class="grow"><div class="item-title mono">${esc(d.path)}</div><div class="item-sub">${L(`${bytes(d.free)} آزاد از ${bytes(d.total)}`, `${bytes(d.free)} free of ${bytes(d.total)}`)}</div></div><span class="item-end">${pct(d.used_percent)}</span></div>`).join("")}</div>
      </div>
    </div></div>`;
  $$("[data-systab]", box).forEach((b) => b.addEventListener("click", () => { S.adminTab.system = b.dataset.systab; drawPage(); }));
  $("#sys-diagnose", box).addEventListener("click", () => { S.adminTab.system = "tools"; S.cache.autoReach = true; drawPage(); });
}

/* ---- network */
function ifaceRow(i, n) {
  const c = i.configured || {};
  const kind = i.carrier && i.ipv4.length ? "ok" : i.carrier ? "warn" : "neutral";
  const mode = c.mode === "static" ? L("دستی (IP ثابت)", "Manual (static IP)") : c.mode === "dhcp" ? L("خودکار (DHCP)", "Automatic (DHCP)") : i.dhcp_lease ? L("خودکار (DHCP)", "Automatic (DHCP)") : "";
  return `<div class="item">
    <span class="item-icon ${kind}">${ic(i.kind === "wifi" ? "globe" : "server", "ic-sm")}</span>
    <div class="grow" style="min-width:0">
      <div class="row wrap"><span class="item-title mono">${esc(i.name)}</span>
        ${i.carrier && i.ipv4.length ? stateChip("ok", L("وصل", "Connected")) : i.carrier ? stateChip("warn", L("کابل وصل است، ولی نشانی IP ندارد", "Cable in, no address")) : stateChip("off", i.kind === "wifi" ? L("به Wi-Fi وصل نیست", "Not on a network") : L("کابل وصل نیست", "No cable"))}${i.configured?.ssid ? stateChip("", i.configured.ssid) : ""}
        ${mode ? stateChip("", mode) : ""}${i.speed_mbps ? `<span class="faint small">${num(i.speed_mbps)} Mb/s</span>` : ""}</div>
      <div class="item-sub">IP <bdi class="mono">${esc(i.ipv4.join(", ") || "—")}</bdi> · ${L("دروازه", "Gateway")} <bdi class="mono">${esc(i.gateway || c.gateway || "—")}</bdi> · DNS <bdi class="mono">${esc(((n.dns.per_link || {})[i.name] || c.dns || n.dns.servers || []).join(", ") || "—")}</bdi></div>
      <div class="item-sub faint">MAC <bdi class="mono">${esc(i.mac || "—")}</bdi>${i.ipv6.length ? ` · IPv6 <bdi class="mono">${esc(i.ipv6.join(", "))}</bdi>` : ""}${c.backend ? ` · ${esc(c.backend)}` : ""}</div>
      ${c.error ? `<div class="item-sub" style="color:var(--warn)">${esc(said(c.error))}</div>` : ""}
    </div>
    <span class="item-end">${n.can_change && !n.pending ? `${i.kind === "wifi" ? `<button type="button" class="btn btn-secondary btn-sm" data-wifi="${esc(i.name)}">${ic("globe", "ic-sm")}<span>${L("Wi-Fi…", "Wi-Fi…")}</span></button> ` : ""}<button type="button" class="btn btn-secondary btn-sm" data-iface="${esc(i.name)}">${ic("sliders", "ic-sm")}<span>${L("تغییر", "Change")}</span></button>` : ""}</span></div>`;
}
async function sysNetwork(box, top) {
  const n = await api("/api/admin/system/network");
  sysPending = n.pending;
  const blocked = !n.can_change ? `<div class="banner info">${ic("lock")}<div class="b-body"><div class="b-title">${LM("تغییر شبکه فقط روی صفحه خود کیوسک", "Network changes only at the kiosk's own screen")}</div><div class="b-text">${L("شما از رایانه دیگری وصل هستید. برای امنیت، تغییر IP و DNS از راه دور بسته است (این را می‌شود در «قواعد ایمنی» همین صفحه عوض کرد).", "You are connected from another computer. For safety, changing IP and DNS remotely is off (it can be changed under “Settings” on this page).")}</div></div></div>` : "";
  const nohelper = !n.helper ? `<div class="banner warn">${ic("alert")}<div class="b-body"><div class="b-title">${L("برنامه کمکی سیستم در دسترس نیست", "The system helper is not available")}</div><div class="b-text">${LM("وضعیت را می‌بینید، ولی تغییر شبکه، پینگ، خاموش و روشن کردن و گزارش سیستم کار نمی‌کند. روی خود کیوسک این دستور را اجرا کنید: sudo systemctl restart kiosk-mav-helperd", "You can see the status, but changing the network, power actions and the system journal need it. On the kiosk: sudo systemctl restart kiosk-mav-helperd")}</div></div></div>` : n.backend === "none" ? `<div class="banner warn">${ic("alert")}<div class="b-body"><div class="b-title">${LM("برنامه مدیریت شبکه‌ای که کیوسک بشناسد پیدا نشد", "No supported network manager found")}</div><div class="b-text">${L("برای تغییر شبکه، NetworkManager یا netplan باید روی دستگاه باشد.", "Changing the network needs NetworkManager or netplan.")}</div></div></div>` : "";
  const lr = n.last_rollback;
  box.innerHTML = `${top}<div class="stack">
    ${pendingBanner(n.pending)}${blocked}${nohelper}
    ${lr && lr.at && Date.now() / 1000 - lr.at < 86400 ? `<div class="banner info">${ic("undo")}<div class="b-body"><div class="b-title">${L("آخرین تغییر شبکه برگردانده شد", "The last network change was undone")}</div><div class="b-text">${esc(when(new Date(lr.at * 1000).toISOString()))} · ${esc(lr.iface || "")} · ${lr.reason === "timeout" ? L("تأیید نشد و خودکار برگردانده شد", "not kept, undone automatically") : lr.reason === "boot" ? L("پیش از تأیید، دستگاه خاموش شد یا دوباره راه‌اندازی شد", "the kiosk restarted before it was kept") : L("با دست برگردانده شد", "undone by hand")}</div></div></div>` : ""}
    <div class="section-title">${L("کارت‌های شبکه", "Network cards")}</div>
    ${n.interfaces.length ? `<div class="group">${n.interfaces.map((i) => ifaceRow(i, n)).join("")}</div>` : `<div class="card">${emptyState("globe", L("کارت شبکه‌ای پیدا نشد", "No network card found"))}</div>`}
    <div class="card"><dl class="kv">
      <dt>${L("نام دستگاه", "Host name")}</dt><dd class="mono">${esc(n.hostname)}</dd>
      <dt>${L("مسیر پیش‌فرض", "Default route")}</dt><dd class="mono">${esc(n.default_routes.map((d) => `${d.gateway} (${d.dev})`).join(", ") || "—")}</dd>
      <dt>${L("سرورهای DNS", "DNS servers")}</dt><dd class="mono">${esc(n.dns.servers.join(", ") || "—")}${n.dns.search.length ? ` · ${esc(n.dns.search.join(" "))}` : ""}</dd>
      <dt>${L("مدیر شبکه", "Network manager")}</dt><dd>${esc(n.backend)}</dd>
    </dl></div>
  </div>`;
  $$("[data-iface]", box).forEach((b) => b.addEventListener("click", () => networkSheet(n.interfaces.find((i) => i.name === b.dataset.iface), n)));
  $$("[data-wifi]", box).forEach((b) => b.addEventListener("click", () => wifiSheet(n.interfaces.find((i) => i.name === b.dataset.wifi))));
}
function networkSheet(i, n) {
  const c = i.configured || {};
  const cur = (c.addresses && c.addresses[0]) || i.ipv4[0] || "";
  const [addr0, pre0] = cur.split("/");
  let mode = c.mode || (i.dhcp_lease ? "dhcp" : cur ? "static" : "dhcp");
  const dns0 = (c.dns && c.dns.length ? c.dns : (n.dns.per_link || {})[i.name] || []).join(", ");
  const s = sheet({
    title: L(`تنظیمات شبکه ${i.name}`, `Network settings for ${i.name}`),
    body: `${field(L("روش گرفتن نشانی", "How it gets an address"), `<div class="seg" role="radiogroup" id="nw-mode"><button type="button" role="radio" data-m="dhcp" aria-checked="${mode === "dhcp"}">${L("خودکار (DHCP)", "Automatic (DHCP)")}</button><button type="button" role="radio" data-m="static" aria-checked="${mode === "static"}">${L("دستی (IP ثابت)", "Manual (static IP)")}</button></div>`, L("در بیشتر شبکه‌ها «خودکار» درست است. IP ثابت را فقط وقتی بنویسید که واحد شبکه نشانی مشخصی به شما داده باشد.", "Most networks are automatic. Enter a static IP only with the address your network team gave you."))}
      <div id="nw-static" class="form-grid" ${mode === "static" ? "" : "hidden"}>
        ${field(L("نشانی IP", "IP address"), `<input class="input ltr" id="nw-addr" value="${esc(addr0 || "")}" placeholder="192.168.10.25" inputmode="decimal" />`)}
        ${field(L("ماسک یا طول پیشوند", "Subnet mask or prefix"), `<input class="input ltr" id="nw-prefix" value="${esc(pre0 || "24")}" placeholder="24 / 255.255.255.0" />`)}
        <div class="span-2">${field(L("دروازه (Gateway)", "Gateway"), `<input class="input ltr" id="nw-gw" value="${esc(i.gateway || c.gateway || "")}" placeholder="192.168.10.1" inputmode="decimal" />`, L("معمولاً نشانی مودم یا روتر همان شبکه؛ باید با نشانی IP در یک شبکه باشد.", "Usually the router of the same network; it must be inside the same subnet."))}</div>
      </div>
      <div id="nw-dhcp" class="banner info" ${mode === "dhcp" ? "" : "hidden"}>${ic("info")}<div class="b-body"><div class="b-text">${L("نشانی IP، ماسک و دروازه را شبکه خودکار (با DHCP) می‌دهد و اینجا نمی‌شود عوضشان کرد. برای نوشتن دستی نشانی، «دستی (IP ثابت)» را انتخاب کنید.", "The IP address, mask and gateway come from the network's DHCP server and cannot be typed here. To type an address, choose “Manual (static IP)”.")}${i.ipv4[0] ? ` ${L("نشانی فعلی:", "Current address:")} <bdi class="mono">${esc(i.ipv4[0])}</bdi>` : ""}</div></div></div>
      ${field(L("سرورهای DNS (اختیاری)", "DNS servers (optional)"), `<input class="input ltr" id="nw-dns" value="${esc(dns0)}" placeholder="192.168.10.1, 10.0.0.53" />`, L("حداکثر سه نشانی، که با کاما جدا شده باشند. در حالت خودکار اگر خالی بماند، همان DNS که شبکه می‌دهد به کار می‌رود.", "Up to three addresses, comma separated. Empty with automatic means the DNS the network hands out."))}
      ${v6Fields(i)}
      <div class="banner info" style="margin-top:4px">${ic("undo")}<div class="b-body"><div class="b-text">${LM(`بعد از اعمال، ${num(n.rollback_seconds)} ثانیه فرصت دارید «نگه‌داشتن» را بزنید؛ اگر نزنید (مثلاً چون ارتباط قطع شده)، تنظیمات قبلی خودکار برمی‌گردد، حتی اگر کیوسک در این فاصله دوباره راه‌اندازی شود.`, `After applying you have ${n.rollback_seconds} seconds to tap “Keep”; if you don't (for example because the connection dropped), the previous settings come back by themselves, even across a restart.`)}</div></div></div>
      <div class="missing-line hidden" id="nw-err" role="alert"></div>`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button><button type="button" class="btn btn-primary" id="nw-apply">${L("اعمال", "Apply")}</button>`,
  });
  $$("[data-m]", s.el).forEach((b) => b.addEventListener("click", () => { mode = b.dataset.m; $$("[data-m]", s.el).forEach((x) => x.setAttribute("aria-checked", String(x === b))); $("#nw-static", s.el).hidden = mode !== "static"; $("#nw-dhcp", s.el).hidden = mode !== "dhcp"; }));
  bindV6(s.el);
  $("#nw-apply", s.el).addEventListener("click", async (e) => {
    const err = $("#nw-err", s.el);
    const st = mode === "static";
    const body = { iface: i.name, mode, address: st ? val("nw-addr").trim() : "", prefix: st ? val("nw-prefix").trim() : "", gateway: st ? val("nw-gw").trim() : "", dns: val("nw-dns").split(/[\s,،]+/).map((x) => x.trim()).filter(Boolean), ...readV6() };
    if (mode === "static" && (!body.address || !body.prefix)) { err.textContent = L("برای IP ثابت، نشانی IP و ماسک لازم است.", "A static IP needs the address and the mask."); err.classList.remove("hidden"); return; }
    if (!(await confirmSheet({ title: L("تنظیمات شبکه اعمال شود؟", "Apply the network settings?"), text: L("شبکه چند ثانیه قطع می‌شود. اگر از رایانه دیگری وصل هستید، شاید لازم باشد با نشانی تازه دوباره وصل شوید.", "The network drops for a few seconds. If you are connected from another computer, you may need to reconnect at the new address."), confirm: L("اعمال", "Apply") }))) return;
    await busy(e.currentTarget, L("در حال اعمال…", "Applying…"), async () => {
      try {
        const r = await api("/api/admin/system/network/apply", { method: "POST", json: body });
        sysPending = { deadline: r.deadline || Date.now() / 1000 + r.seconds };
        s.close(); toast(L("اعمال شد. اگر شبکه کار می‌کند «نگه‌داشتن» را بزنید.", "Applied. If the network works, tap “Keep”."), "ok"); drawPage();
      } catch (ex) { err.textContent = ex.message; err.classList.remove("hidden"); }
    });
  });
}

/* ---- troubleshoot: ping, traceroute, reachability */
function reachReason(x) {
  if (x.ok && x.error === "udp") return L("فقط پیدا شدن نام بررسی شد؛ اتصال UDP را نمی‌شود از اینجا آزمایش کرد", "Only the name was checked; UDP cannot be tested");
  if (x.ok) return x.tls ? L(`اتصال امن برقرار شد (${x.tls.version || "TLS"})${x.ms != null ? `، ${num(x.ms)} میلی‌ثانیه` : ""}`, `Secure connection works (${x.tls.version || "TLS"})${x.ms != null ? `, ${x.ms} ms` : ""}`) : L(`پاسخ داد${x.ms != null ? ` در ${num(x.ms)} میلی‌ثانیه` : ""}`, `Answered${x.ms != null ? ` in ${x.ms} ms` : ""}`);
  if (x.step === "config") return x.note === "ksc" ? L("نشانی کنسول کسپرسکی (KSC) را در «تنظیمات › مقصدهای دیگر» بنویسید، مثلاً ksc.example.local:13000", "Add the Kaspersky Security Center address under “Settings › Other targets”, e.g. ksc.example.local:13000") : L("نشانی تنظیم نشده", "No address set");
  if (x.step === "dns") return L("نام پیدا نشد (DNS کار نمی‌کند یا نام غلط است)", "Name not found (DNS is not working or the name is wrong)");
  if (x.step === "tcp") return L(`سرور جواب نداد یا پورت ${num(x.port, { useGrouping: false })} بسته است (شاید فایروال جلویش را گرفته)`, `The server did not answer or port ${x.port} is closed (firewall?)`) + (x.error ? ` · ${x.error}` : "");
  if (x.step === "tls") return LM("اتصال امن (TLS) برقرار نشد؛ گواهی یا ساعت کیوسک را بررسی کنید", "The secure connection (TLS) failed; check the certificate or the kiosk clock") + ` · ${x.error}`;
  if (x.step === "file") return L("فایل پیدا نشد", "File not found");
  return said(x.error) || L("ناموفق", "Failed");
}
/* One sentence that says where the chain breaks, from the cable outwards. */
function reachVerdict(r) {
  if (!r.link_up) return ["err", L("کابل شبکه وصل نیست یا کارت شبکه نشانی ندارد", "No network cable, or the network card has no address"), LM("کابل و چراغ پورت شبکه را ببینید. در حالت خودکار، شبکه باید به کیوسک نشانی بدهد (DHCP).", "Check the cable and the port light; with automatic settings the network's DHCP server must answer.")];
  if (!r.has_default_route) return ["err", L("دروازه شبکه (Gateway) تنظیم نشده", "No gateway is set"), L("در «شبکه» دروازه را وارد کنید یا روش خودکار را انتخاب کنید.", "Enter the gateway under “Network” or choose automatic.")];
  if (r.gateway && !r.gateway.ok) return ["warn", L("دروازه به پینگ جواب نمی‌دهد", "The gateway does not answer ping"), L("شاید دروازه فقط به پینگ جواب نمی‌دهد و مشکلی ندارد؛ ولی اگر بقیه بررسی‌ها هم ناموفق‌اند، مشکل از شبکه داخلی است.", "It may only block ping; if everything else fails too, the local network is the problem.")];
  const res = r.results.filter((x) => x.step !== "config");
  if (!r.dns_servers.length) return ["err", L("هیچ سرور DNS تنظیم نشده", "No DNS server is set"), L("در «شبکه» یک DNS وارد کنید.", "Enter a DNS server under “Network”.")];
  const named = res.filter((x) => x.host && !/^[\d.:]+$/.test(x.host));
  if (named.length && named.every((x) => x.step === "dns")) return ["err", L("DNS کار نمی‌کند", "DNS is not working"), L("هیچ نامی پیدا نشد. سرور DNS را در «شبکه» بررسی کنید یا با پینگ به نشانی DNS آن را آزمایش کنید.", "No name could be found. Check the DNS server under “Network” or ping its address.")];
  const bad = res.filter((x) => !x.ok);
  if (!res.length) return ["ok", L("شبکه محلی کار می‌کند", "The local network works"), L("هنوز سرور دیگری (مثل منبع به‌روزرسانی یا مقصد) تنظیم نشده که بررسی شود.", "No outside service is set up yet to check.")];
  if (!bad.length) return ["ok", L("همه چیز در دسترس است", "Everything is reachable"), L(`${num(res.length)} مقصد بررسی شد.`, `${res.length} targets checked.`)];
  return ["warn", L(`${num(bad.length)} مقصد در دسترس نیست`, `${bad.length} target(s) are not reachable`), L("دلیل هر کدام زیرش نوشته شده است.", "The reason is written under each one.")];
}
async function sysTools(box, top) {
  const n = await api("/api/admin/system/network");
  sysPending = n.pending;
  const gw = (n.default_routes[0] || {}).gateway;
  const quick = [gw && [L("دروازه", "Gateway"), gw], ...n.dns.servers.slice(0, 2).map((d) => ["DNS", d])].filter(Boolean);
  box.innerHTML = `${top}<div class="stack">
    ${pendingBanner(n.pending)}
    <div class="card"><div class="row wrap" style="justify-content:space-between"><div><div class="item-title">${L("بررسی دسترسی‌ها", "Reachability check")}</div>
      <div class="item-sub">${L("همه چیز از کابل تا سرورها بررسی می‌شود: دروازه، DNS، منابع به‌روزرسانی آنتی‌ویروس، کنسول مرکزی، SIEM، ورود سازمانی و مقصدها؛ و برای هر خطا دلیلش گفته می‌شود.", "From the cable to the services: gateway, DNS, antivirus update sources, central console, SIEM, company sign-in and destinations, with the reason for each failure.")}</div></div>
      <button type="button" class="btn btn-primary" id="rc-run">${ic("activity")}<span>${L("بررسی کن", "Check now")}</span></button></div>
      <div id="rc-out" style="margin-top:12px"></div></div>
    <div class="card"><div class="item-title" style="margin-bottom:10px">${L("پینگ و مسیریابی (traceroute)", "Ping and traceroute")}</div>
      <div class="input-row"><input class="input ltr" id="pt-host" placeholder="192.168.10.1 / update.example.local" autocomplete="off" spellcheck="false" />
        <button type="button" class="btn btn-secondary" id="pt-ping">${L("پینگ", "Ping")}</button><button type="button" class="btn btn-secondary" id="pt-trace">${L("مسیریابی", "Traceroute")}</button></div>
      ${quick.length ? `<div class="row wrap" style="margin-top:8px">${quick.map(([lab, h]) => `<button type="button" class="chip tint" data-qh="${esc(h)}">${esc(lab)} <bdi class="mono">${esc(h)}</bdi></button>`).join("")}</div>` : ""}
      <div id="pt-out" style="margin-top:12px"></div></div>
  </div>`;
  $$("[data-qh]", box).forEach((b) => b.addEventListener("click", () => { $("#pt-host").value = b.dataset.qh; }));
  const runTool = (kind) => async (e) => {
    const host = val("pt-host").trim(); const out = $("#pt-out");
    if (!host) { toast(L("نام یا نشانی مقصد را بنویسید.", "Type a host name or address."), "warn"); return; }
    out.innerHTML = loadingBlock("connecting", kind === "ping" ? L("در حال پینگ…", "Pinging…") : L("در حال مسیریابی (تا یک دقیقه)…", "Tracing the route (up to a minute)…")); startOrbs(out);
    await busy(e.currentTarget, "…", async () => {
      try {
        const r = await api(`/api/admin/system/${kind === "ping" ? "ping" : "traceroute"}`, { method: "POST", json: { host, count: 4 } });
        const head = kind === "ping" ? `<div class="banner ${r.ok ? "ok" : "err"}">${ic(r.ok ? "check" : "octagon")}<div class="b-body"><div class="b-title">${r.ok ? L(`${esc(r.host)} جواب داد`, `${esc(r.host)} answered`) : L(`${esc(r.host)} جواب نداد`, `${esc(r.host)} did not answer`)}</div><div class="b-text">${L(`${num(r.received)} از ${num(r.sent)} بسته`, `${r.received} of ${r.sent} packets`)}${r.avg_ms != null ? L(` · میانگین ${num(r.avg_ms)} میلی‌ثانیه`, ` · average ${r.avg_ms} ms`) : ""}</div></div></div>` : "";
        out.innerHTML = `${head}<pre class="pre" style="margin-top:8px">${esc(r.output)}</pre>`;
      } catch (err) { out.innerHTML = `<div class="missing-line" role="alert">${esc(err.message)}</div>`; }
    });
  };
  $("#pt-ping").addEventListener("click", runTool("ping"));
  $("#pt-trace").addEventListener("click", runTool("trace"));
  const runReach = async (btn) => {
    const out = $("#rc-out");
    out.innerHTML = loadingBlock("connecting", L("در حال بررسی… (چند ثانیه)", "Checking… (a few seconds)")); startOrbs(out);
    await busy(btn, L("در حال بررسی…", "Checking…"), async () => {
      try {
        const r = await api("/api/admin/system/reachability", { method: "POST" });
        const [kind, title, text] = reachVerdict(r);
        const G = REACH_GROUPS();
        const groups = {};
        r.results.forEach((x) => { (groups[x.group] = groups[x.group] || []).push(x); });
        const line = (ok, title2, sub) => `<div class="item"><span class="item-icon ${ok === null ? "neutral" : ok ? "ok" : "err"}">${ic(ok === null ? "info" : ok ? "check" : "x", "ic-sm")}</span><div class="grow" style="min-width:0"><div class="item-title">${title2}</div><div class="item-sub">${sub}</div></div><span class="item-end">${ok === null ? "" : stateChip(ok ? "ok" : "err", ok ? L("در دسترس", "Reachable") : L("ناموفق", "Failed"))}</span></div>`;
        out.innerHTML = `<div class="banner ${kind}">${ic(kind === "ok" ? "check" : kind === "err" ? "octagon" : "alert")}<div class="b-body"><div class="b-title">${esc(title)}</div><div class="b-text">${esc(text)} <span class="faint">(${L(`${num(r.seconds)} ثانیه`, `${r.seconds} s`)})</span></div></div></div>
          <div class="section-title" style="margin-top:12px">${L("شبکه محلی", "Local network")}</div>
          <div class="group">${line(r.link_up, L("کابل و نشانی IP", "Cable and IP address"), r.link_up ? L("دست‌کم یک کارت شبکه وصل است و نشانی دارد", "At least one card is connected and has an address") : L("هیچ کارت شبکه‌ای وصل نیست یا نشانی ندارد", "No card is connected or has an address"))}
            ${line(r.gateway ? r.gateway.ok : false, L("دروازه (Gateway)", "Gateway"), r.gateway ? `<bdi class="mono">${esc(r.gateway.address)}</bdi>${r.gateway.avg_ms != null ? ` · ${num(r.gateway.avg_ms)} ms` : ""}` : L("تنظیم نشده", "Not set"))}
            ${line(r.dns_servers.length ? null : false, "DNS", r.dns_servers.length ? `<bdi class="mono">${esc(r.dns_servers.join(", "))}</bdi>` : L("تنظیم نشده", "Not set"))}</div>
          ${Object.entries(groups).map(([g, list]) => `<div class="section-title" style="margin-top:12px">${esc(G[g] || g)}</div><div class="group">${list.map((x) => line(x.step === "config" ? null : x.ok, esc(x.name), `${x.host ? `<bdi class="mono">${esc(x.host)}${x.port ? ":" + esc(x.port) : ""}</bdi> · ` : ""}${esc(reachReason(x))}`)).join("")}</div>`).join("")}
          ${!r.results.length ? `<p class="muted small" style="margin-top:12px">${L("هنوز هیچ سرور دیگری برای بررسی تعریف نشده. می‌توانید در «قواعد ایمنی» سرورهای دیگری (مثلاً کنسول کسپرسکی KSC) اضافه کنید.", "No outside service is configured. You can add other targets (such as a KSC console) under “Settings”.")}</p>` : ""}`;
      } catch (err) { out.innerHTML = `<div class="missing-line" role="alert">${esc(err.message)}</div>`; }
    });
  };
  $("#rc-run").addEventListener("click", (e) => runReach(e.currentTarget));
  if (S.cache.autoReach) { S.cache.autoReach = false; runReach($("#rc-run")); }
}

/* ---- maintenance: diagnostic export, restart, shut down */
async function sysMaint(box, top) {
  const [x, h] = await Promise.all([api("/api/admin/system/export"), api("/api/admin/system/health")]);
  const sec = x.secure;
  const secLine = !sec ? L("برای حساب شما حافظه امن سازمانی تعیین نشده است («انتقال › حافظه امن سازمانی»).", "No secure org storage is assigned to your account (“Transfer › Secure org storage”).")
    : sec.available ? L(`مقصد: ${sec.label}`, `Destination: ${sec.label}`) : said(sec.reason);
  box.innerHTML = `${top}<div class="stack">
    <div class="card"><div class="row wrap" style="justify-content:space-between;align-items:flex-start">
      <div class="grow" style="min-width:240px"><div class="item-title">${L("خروجی گزارش عیب‌یابی", "Export a diagnostic report")}</div>
        <div class="item-sub">${L("یک فایل فشرده (tar.gz) که وضعیت سیستم، وضعیت و تنظیمات شبکه، نتیجه بررسی دسترسی‌ها، رویدادهای اخیر و گزارش کار برنامه‌ها را دارد؛ هیچ رمز یا کلیدی در آن نیست. آن را برای واحد پشتیبانی یا شبکه بفرستید.", "One tar.gz with system health, network status and settings, the reachability check, recent events and the service logs; no passwords or keys. For the support or network team.")}</div>
        <div class="item-sub" style="margin-top:6px">${ic(sec && sec.available ? "check" : "info", "ic-sm")} ${esc(secLine)}</div></div>
      <div class="stack-sm"><button type="button" class="btn btn-primary" id="dx-secure" ${sec && sec.available ? "" : "disabled"}>${ic("usb")}<span>${L("ذخیره روی حافظه امن من", "Save to my secure storage")}</span></button>
        <button type="button" class="btn btn-secondary" id="dx-download">${ic("download")}<span>${L("دانلود در همین مرورگر", "Download in this browser")}</span></button></div></div>
      <div class="group" style="margin-top:12px">${toggleRow("dx-reach", L("بررسی دسترسی‌ها هم انجام شود", "Include a reachability check"), L("چند ثانیه بیشتر طول می‌کشد.", "Takes a few more seconds."), true)}</div>
      <div id="dx-out" style="margin-top:8px"></div></div>
    <div class="card"><div class="item-title">${L("راه‌اندازی مجدد و خاموش کردن", "Restart and shut down")}</div>
      <div class="item-sub">${h.active_transfers ? L(`${num(h.active_transfers)} انتقال در حال انجام است؛ پیش از ادامه از شما پرسیده می‌شود.`, `${h.active_transfers} transfer(s) running; you will be asked before going on.`) : L("هیچ انتقالی در حال انجام نیست.", "No transfer is running.")}</div>
      <div class="row wrap" style="margin-top:12px"><button type="button" class="btn btn-secondary" id="pw-reboot">${ic("refresh")}<span>${L("راه‌اندازی مجدد", "Restart")}</span></button>
        <button type="button" class="btn btn-danger" id="pw-off">${ic("power")}<span>${L("خاموش کردن", "Shut down")}</span></button></div>
      <p class="small muted" style="margin-top:10px">${LM("پس از خاموش کردن، کیوسک فقط با دکمه پاور خود دستگاه روشن می‌شود.", "After shutting down, the kiosk only comes back with its own power button.")}</p></div>
  </div>`;
  const out = $("#dx-out");
  const exp = (target) => async (e) => {
    out.innerHTML = loadingBlock("solving", L("در حال جمع کردن گزارش…", "Collecting the report…")); startOrbs(out);
    await busy(e.currentTarget, L("در حال آماده‌سازی…", "Preparing…"), async () => {
      try {
        if (target === "download") {
          if (OWN_SCREEN) throw new Error(ownScreenText());
          const res = await fetch("/api/admin/system/export", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRF-Token": getCookie("kiosk_mav_csrf") }, body: JSON.stringify({ target, reachability: checked("dx-reach") }) });
          if (!res.ok) throw apiError(res.status, await res.text());
          const blob = await res.blob();
          const name = (res.headers.get("Content-Disposition") || "").match(/filename="([^"]+)"/)?.[1] || "kiosk-mav-diag.tar.gz";
          saveBlob(blob, name);
          out.innerHTML = `<div class="banner ok">${ic("check")}<div class="b-body"><div class="b-title">${L("دانلود شد", "Downloaded")}</div><div class="b-text mono">${esc(name)} · SHA-256 ${esc((res.headers.get("X-Content-SHA256") || "").slice(0, 16))}…</div></div></div>`;
        } else {
          const r = await api("/api/admin/system/export", { method: "POST", json: { target, reachability: checked("dx-reach") } });
          out.innerHTML = `<div class="banner ok">${ic("check")}<div class="b-body"><div class="b-title">${L("گزارش روی حافظه امن شما ذخیره شد", "The report is on your secure storage")}</div><div class="b-text">${L("پوشه Kiosk-MAV/Diagnostics", "Folder Kiosk-MAV/Diagnostics")} · <span class="mono">${esc(r.file)}</span> · ${bytes(r.size)}<br><span class="mono small">SHA-256 ${esc(r.sha256)}</span></div></div></div>`;
        }
      } catch (err) { out.innerHTML = `<div class="missing-line" role="alert">${esc(err.message)}</div>`; }
    });
  };
  $("#dx-secure").addEventListener("click", exp("secure"));
  $("#dx-download").addEventListener("click", exp("download"));
  const power = (action) => async () => {
    const reboot = action === "reboot";
    if (!(await confirmSheet({ title: reboot ? LM("کیوسک راه‌اندازی مجدد شود؟", "Restart the kiosk?") : LM("کیوسک خاموش شود؟", "Shut the kiosk down?"),
      text: reboot ? LM("کیوسک حدود یک تا سه دقیقه در دسترس نیست و همه کاربران خارج می‌شوند.", "The kiosk is unavailable for about one to three minutes and everyone is signed out.") : LM("کیوسک خاموش می‌شود و فقط با دکمه پاور خود دستگاه دوباره روشن می‌شود.", "The kiosk turns off and only comes back with its own power button."),
      confirm: reboot ? L("راه‌اندازی مجدد", "Restart") : L("خاموش کردن", "Shut down"), danger: !reboot }))) return;
    const go2 = async (force) => {
      try {
        await api("/api/admin/system/power", { method: "POST", json: { action, force } });
        powerScreen(reboot);
      } catch (err) {
        if (err.payload?.code === "TRANSFERS_RUNNING" && !force) {
          if (await confirmSheet({ title: L("انتقال در حال اجراست", "A transfer is running"), text: err.message, confirm: L("انتقال را قطع کن و ادامه بده", "Stop it and go on"), danger: true })) await go2(true);
        } else toast(err.message, "err");
      }
    };
    await go2(false);
  };
  $("#pw-reboot").addEventListener("click", power("reboot"));
  $("#pw-off").addEventListener("click", power("poweroff"));
}
function powerScreen(reboot) {
  stopTimers(); stopIdleWatch();
  const ov = document.createElement("div");
  ov.className = "rv-overlay power-overlay"; ov.setAttribute("role", "status");
  ov.innerHTML = `<div class="wait-block" style="margin:auto;color:#fff">${orb(reboot ? "connecting" : "breathing", 96, "", true)}<div style="font-size:20px;font-weight:700">${reboot ? LM("کیوسک در حال راه‌اندازی مجدد است…", "The kiosk is restarting…") : LM("کیوسک در حال خاموش شدن است…", "The kiosk is shutting down…")}</div><div class="small" style="opacity:.8">${reboot ? L("این صفحه پس از بالا آمدن خودش دوباره باز می‌شود.", "This page opens again by itself when it is back.") : L("وقتی چراغ دستگاه خاموش شد، می‌توانید برق را قطع کنید.", "You can remove power once the device light is off.")}</div></div>`;
  document.body.appendChild(ov); startOrbs(ov);
  if (reboot) setTimeout(function poll() { fetch("/api/health", { cache: "no-store" }).then((r) => { if (r.ok) location.reload(); else setTimeout(poll, 5000); }).catch(() => setTimeout(poll, 5000)); }, 30000);
}

/* ---- admin terminal */
async function sysTerminal(box, top) {
  const st = await api("/api/admin/system/shell");
  let state;
  if (!st.enabled) state = `<div class="banner info">${ic("lock")}<div class="b-body"><div class="b-title">${L("ترمینال مدیر خاموش است", "The admin terminal is off")}</div><div class="b-text">${LM("برای امنیت، فقط کسی که روی خود کیوسک دسترسی root دارد می‌تواند آن را روشن کند:", "For security, only someone with root on the kiosk itself can turn it on:")} <span class="mono ltr" style="display:block;margin-top:4px">sudo kiosk-mav-ctl admin-shell on</span></div></div></div>`;
  else if (!st.local) state = `<div class="banner info">${ic("monitor")}<div class="b-body"><div class="b-title">${LM("فقط روی صفحه خود کیوسک", "Only at the kiosk's own screen")}</div><div class="b-text">${L("ترمینال هیچ‌وقت از راه شبکه باز نمی‌شود. برای کار از راه دور، از SSH سازمان استفاده کنید.", "The terminal never opens over the network. For remote work use your company's SSH.")}</div></div></div>`;
  else if (!st.can_reauth) state = `<div class="banner warn">${ic("alert")}<div class="b-body"><div class="b-title">${L("با این حساب ممکن نیست", "Not possible with this account")}</div><div class="b-text">${L("برای باز کردن ترمینال باید رمزتان را دوباره وارد کنید، که با ورود سازمانی (SSO) ممکن نیست؛ با حساب محلی یا Active Directory وارد شوید.", "The terminal needs your password again; sign in with a local or Active Directory account.")}</div></div></div>`;
  else state = `<div class="banner ${st.active ? "warn" : "ok"}">${ic(st.active ? "alert" : "check")}<div class="b-body"><div class="b-title">${st.active ? L("یک ترمینال باز است", "A terminal is open") : L("ترمینال آماده است", "The terminal is ready")}</div><div class="b-text">${L(`اگر ${num(st.idle_minutes)} دقیقه با آن کاری نشود بسته می‌شود، و در هر حال حداکثر پس از ${num(st.max_minutes)} دقیقه.`, `It closes after ${st.idle_minutes} idle minutes and after ${st.max_minutes} minutes at most.`)}</div>
      <div style="margin-top:10px"><button type="button" class="btn btn-primary btn-sm" id="sh-open" ${st.active ? "disabled" : ""}>${ic("terminal", "ic-sm")}<span>${L("باز کردن ترمینال", "Open the terminal")}</span></button></div></div></div>`;
  box.innerHTML = `${top}<div class="stack">${state}
    <div class="card"><div class="item-title">${L("چطور کار می‌کند", "How it works")}</div><ul class="small muted" style="margin:8px 0 0;padding-inline-start:20px;line-height:1.9">
      <li>${L("اول رمز حساب مدیریتی خودتان را دوباره وارد می‌کنید.", "First you enter your admin password again.")}</li>
      <li>${L("بعد صفحه ورود خود لینوکس (login) باز می‌شود: با یک حساب کاربری لینوکس وارد شوید و برای کارهای مدیریتی sudo را به کار ببرید.", "Then Linux's own login prompt opens: sign in with a Linux user account and use sudo for administrative work.")}</li>
      <li>${L("زمان باز و بسته شدن ترمینال ثبت می‌شود، ولی دستورهایی که می‌زنید را این برنامه ثبت نمی‌کند (برای ثبت آن‌ها auditd سیستم‌عامل را روشن کنید).", "Opening and closing are logged; the app does not record the commands themselves (turn on the OS's auditd for that).")}</li>
      <li>${LM("یک صفحه‌کلید واقعی باید به کیوسک وصل باشد.", "It needs a physical keyboard.")}</li></ul></div></div>`;
  const o = $("#sh-open", box);
  if (o) o.addEventListener("click", () => shellReauthSheet());
}
function shellReauthSheet(engine) {
  const s = sheet({
    title: L("تأیید دوباره هویت", "Confirm it's you"),
    body: `<p class="muted">${L("برای باز کردن ترمینال، رمز حساب مدیریتی خودتان را دوباره وارد کنید.", "To open the terminal, enter your admin password again.")}</p>
      ${field(L("رمز عبور", "Password"), `<input class="input ltr" type="password" id="sh-pw" autocomplete="current-password" />`)}
      ${field(L("کد دومرحله‌ای (اگر فعال است)", "Two-step code (if turned on)"), `<input class="input ltr" id="sh-otp" inputmode="numeric" maxlength="8" autocomplete="one-time-code" />`)}
      <div class="missing-line hidden" id="sh-err" role="alert"></div>`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button><button type="button" class="btn btn-primary" id="sh-go">${L("ادامه", "Continue")}</button>`,
  });
  const go2 = (e) => busy(e.currentTarget || $("#sh-go", s.el), L("در حال بررسی…", "Checking…"), async () => {
    try {
      const r = await api("/api/admin/system/shell/ticket", { method: "POST", json: { password: val("sh-pw"), otp: val("sh-otp").trim() || null } });
      s.close(); openTerminal(r.ticket, engine);
    } catch (err) { const el = $("#sh-err", s.el); el.textContent = err.message; el.classList.remove("hidden"); }
  });
  $("#sh-go", s.el).addEventListener("click", go2);
  $("#sh-pw", s.el).addEventListener("keydown", (e) => { if (e.key === "Enter") go2({ currentTarget: $("#sh-go", s.el) }); });
}
let xtermLoader = null;
function loadXterm() {
  if (window.Terminal && window.FitAddon) return Promise.resolve();
  if (!xtermLoader) xtermLoader = new Promise((ok, fail) => {
    const css = document.createElement("link"); css.rel = "stylesheet"; css.href = "/static/vendor/xterm/xterm.css"; document.head.appendChild(css);
    const a = document.createElement("script"); a.src = "/static/vendor/xterm/xterm.js";
    a.onload = () => { const b = document.createElement("script"); b.src = "/static/vendor/xterm/addon-fit.js"; b.onload = () => (window.Terminal && window.FitAddon ? ok() : fail(new Error("terminal"))); b.onerror = () => { xtermLoader = null; fail(new Error("terminal")); }; document.head.appendChild(b); };
    a.onerror = () => { xtermLoader = null; fail(new Error("terminal")); };
    document.head.appendChild(a);
  });
  return xtermLoader;
}
async function openTerminal(ticket, engine) {
  if ($("#term-overlay")) return;
  const ov = document.createElement("div");
  ov.id = "term-overlay"; ov.className = "rv-overlay"; ov.setAttribute("role", "dialog"); ov.setAttribute("aria-modal", "true");
  ov.innerHTML = `<div class="rv-bar"><div class="rv-title">${ic("terminal", "ic-sm")} <span>${engine ? L(`ترمینال داخل کانتینر ${esc(engine)}`, `Terminal inside the ${esc(engine)} container`) : L("ترمینال مدیر", "Admin terminal")}</span><span class="chip" id="term-state">${L("در حال اتصال…", "Connecting…")}</span></div>
    <button type="button" class="btn btn-danger btn-sm" id="term-close">${ic("x", "ic-sm")}<span>${L("بستن ترمینال", "Close the terminal")}</span></button></div>
    <div class="term-stage" id="term-stage" dir="ltr"></div>`;
  document.body.appendChild(ov);
  const state = (t) => { const e = $("#term-state", ov); if (e) e.textContent = t; };
  let ws = null; let term = null; let fit = null;
  const onResize = () => { try { fit.fit(); } catch { /* not ready */ } };
  const close = () => { try { if (ws) ws.close(); } catch { /* closed */ } window.removeEventListener("resize", onResize); if (term) term.dispose(); ov.remove(); if (S.view === "admin") drawPage(); };
  $("#term-close", ov).addEventListener("click", close);
  try { await loadXterm(); } catch { state(L("ترمینال بارگذاری نشد", "The terminal could not load")); return; }
  term = new window.Terminal({ cursorBlink: true, fontFamily: "ui-monospace, Menlo, Consolas, monospace", fontSize: 15, theme: { background: "#0b0d12" }, scrollback: 5000 });
  fit = new window.FitAddon.FitAddon();
  term.loadAddon(fit);
  term.open($("#term-stage", ov));
  fit.fit();
  window.addEventListener("resize", onResize);
  const url = `${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/api/admin/system/shell/ws?ticket=${encodeURIComponent(ticket)}&rows=${term.rows}&cols=${term.cols}${engine ? `&engine=${encodeURIComponent(engine)}` : ""}`;
  ws = new WebSocket(url);
  ws.binaryType = "arraybuffer";
  ws.onopen = () => { state(L("وصل است", "Connected")); term.focus(); };
  ws.onmessage = (ev) => {
    if (typeof ev.data === "string") {
      try { const m = JSON.parse(ev.data); if (m.t === "error") state(said(m.m)); if (m.t === "closed") state(L(`بسته شد (${said(m.reason)})`, `Closed (${said(m.reason)})`)); } catch { /* ignore */ }
      return;
    }
    term.write(new Uint8Array(ev.data));
  };
  ws.onclose = (ev) => { if (ev.code === 4401) state(L("اجازه داده نشد؛ دوباره امتحان کنید", "Not allowed; try again")); else if (ev.code === 4409) state(L("یک ترمینال دیگر باز است", "Another terminal is open")); else if (!/\(/.test($("#term-state", ov)?.textContent || "")) state(L("بسته شد", "Closed")); };
  term.onData((d) => { if (ws.readyState === 1) ws.send(JSON.stringify({ t: "i", d })); });
  term.onResize(({ cols, rows }) => { if (ws.readyState === 1) ws.send(JSON.stringify({ t: "r", c: cols, r: rows })); });
}

/* ---- settings */
async function sysSettings(box, top) {
  const c = await api("/api/admin/system/settings");
  box.innerHTML = `${top}<div class="stack">
    <div class="card"><div class="form-grid">
      ${field(L("فرصت تأیید تغییر شبکه", "Time to keep a network change"), `<div class="input-row"><input class="input ltr" type="number" min="30" max="600" id="sc-rb" value="${c.network_rollback_seconds}" /><span class="input-suffix">${L("ثانیه", "s")}</span></div>`, L("اگر در این مدت «نگه‌داشتن» زده نشود، تنظیمات قبلی برمی‌گردد. عددی بین ۳۰ تا ۶۰۰ ثانیه.", "If “Keep” is not tapped in this time, the previous settings come back. 30 to 600."))}
      ${field(L("بستن ترمینال اگر کاری با آن نشود", "Close the terminal after idle"), `<div class="input-row"><input class="input ltr" type="number" min="1" max="60" id="sc-idle" value="${c.shell_idle_minutes}" /><span class="input-suffix">${L("دقیقه", "min")}</span></div>`)}
      ${field(L("حداکثر مدت باز ماندن ترمینال", "Longest terminal session"), `<div class="input-row"><input class="input ltr" type="number" min="5" max="480" id="sc-max" value="${c.shell_max_minutes}" /><span class="input-suffix">${L("دقیقه", "min")}</span></div>`)}
    </div></div>
    <div class="group">
      ${toggleRow("sc-remote", L("تغییر شبکه از رایانه دیگر", "Network changes from another computer"), LM("پیشنهاد: خاموش. روی صفحه خود کیوسک همیشه ممکن است. اگر روشنش کنید، برگشت خودکار تنظیمات باز هم نمی‌گذارد ارتباط برای همیشه قطع شود.", "Suggested: off. Always possible at the kiosk's own screen. If on, the automatic undo still prevents a permanent lock-out."), c.allow_remote_network_changes)}
      ${toggleRow("sc-power", L("راه‌اندازی مجدد و خاموش کردن از پنل", "Restart and shut down from the panel"), LM("از روی صفحه خود کیوسک و از رایانه‌هایی که در شبکه‌های مجاز مدیر هستند.", "From the kiosk's own screen and from the admin networks."), c.allow_power_actions)}
    </div>
    <div class="card">${field(L("سرورهای دیگر برای بررسی دسترسی", "Other targets for the reachability check"), `<textarea class="textarea ltr" id="sc-targets" rows="4" placeholder="ksc.example.local:13000\nhttps://mirror.example.local/\n10.0.0.20:443">${esc((c.extra_targets || []).join("\n"))}</textarea>`, L("هر خط یک سرور: به شکل host:port یا یک نشانی https://…؛ مثل کنسول کسپرسکی (Kaspersky Security Center) یا سرور زمان. حداکثر ۳۰ مورد.", "One per line: host:port or an https://… address, such as the Kaspersky Security Center console or a time server. At most 30."))}</div>
    <div class="banner ${c.shell_enabled ? "warn" : "info"}">${ic(c.shell_enabled ? "alert" : "lock")}<div class="b-body"><div class="b-title">${c.shell_enabled ? L("ترمینال مدیر روشن است", "The admin terminal is on") : L("ترمینال مدیر خاموش است", "The admin terminal is off")}</div><div class="b-text">${LM("این تنظیم عمداً اینجا نیست؛ فقط کسی که روی خود کیوسک دسترسی root دارد می‌تواند عوضش کند:", "This switch is deliberately not here; only root on the kiosk itself:")} <span class="mono ltr">sudo kiosk-mav-ctl admin-shell ${c.shell_enabled ? "off" : "on"}</span></div></div></div>
  </div>
  <div class="actionbar"><div class="actionbar-inner"><div class="ab-info"></div><button type="button" class="btn btn-primary btn-lg" id="sc-save">${L("ذخیره", "Save")}</button></div></div>`;
  $("#sc-save", box).addEventListener("click", (e) => busy(e.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
    try {
      await api("/api/admin/system/settings", { method: "PUT", json: { network_rollback_seconds: intVal("sc-rb"), shell_idle_minutes: intVal("sc-idle"), shell_max_minutes: intVal("sc-max"),
        allow_remote_network_changes: checked("sc-remote"), allow_power_actions: checked("sc-power"), extra_targets: val("sc-targets").split("\n").map((x) => x.trim()).filter(Boolean) } });
      toast(L("تنظیمات ذخیره شد.", "Settings saved."), "ok"); drawPage();
    } catch (err) { toast(err.message, "err"); }
  }));
}

PAGES.settings = async (box) => {
  const t = tabs("settings", [["general", L("عمومی", "General")], isCentral() ? null : ["branding", L("ظاهر سازمان", "Branding")], ["siem", L("ارسال رویدادها (SIEM)", "Event forwarding (SIEM)")],
    isMav() ? ["mav", L("بررسی فایل", "File checks")] : null,
    isCentral() ? ["console", L("کنسول", "Console")] : ["central", L("کنسول مرکزی", "Central console")]].filter(Boolean));
  if (t.cur === "branding") return drawBranding(box, t.html);
  if (t.cur === "central") return drawAgent(box, t.html);
  if (t.cur === "console") return drawConsoleSettings(box, t.html);
  if (t.cur === "mav") return drawMavSettings(box, t.html);
  const data = await api("/api/admin/policy");
  if (t.cur === "siem") {
    const s = data.siem;
    box.innerHTML = `${pageHead(L("تنظیمات", "Settings"), "")}${t.html}
      <div class="stack">
        <div class="group">${toggleRow("si-on", L("ارسال رویدادها به SIEM", "Send events to the SIEM"), L("هر رویدادی که ثبت می‌شود، با قالب Syslog (RFC 5424) به SIEM هم فرستاده می‌شود.", "Every audit event is sent as Syslog (RFC 5424)."), s.enabled)}</div>
        <div class="card"><div class="form-grid">
          ${field(L("پروتکل", "Protocol"), `<div class="seg" role="radiogroup" id="si-proto">${["tls", "tcp", "udp"].map((p) => `<button type="button" data-proto="${p}" aria-checked="${s.protocol === p}" role="radio">${p.toUpperCase()}</button>`).join("")}</div>`, L("TLS پیشنهاد می‌شود؛ با UDP و TCP رویدادها بدون رمزگذاری فرستاده می‌شوند.", "TLS is recommended; UDP and TCP send events unencrypted."))}
          ${field(L("سرور", "Server"), `<input class="input ltr" id="si-host" value="${esc(s.host)}" />`)}
          ${field(L("پورت", "Port"), `<input class="input ltr" type="number" id="si-port" value="${s.port}" />`)}
          ${field("Facility", `<input class="input ltr" id="si-fac" value="${esc(s.facility)}" />`)}
          <div class="span-2">${field(L("فایل CA برای TLS", "CA file for TLS"), `<input class="input ltr" id="si-ca" value="${esc(s.tls_ca_file)}" placeholder="/etc/kiosk-mav/siem-ca.pem" />`)}</div>
        </div></div>
        <div class="group">${toggleRow("si-verify", L("بررسی گواهی سرور", "Verify the server certificate"), "", s.tls_verify)}</div>
        <div><button type="button" class="btn btn-secondary" id="si-test">${ic("check-circle", "ic-sm")}<span>${L("فرستادن رویداد آزمایشی", "Send a test event")}</span></button></div>
        <div role="status" id="si-res"></div>
      </div>
      <div class="actionbar"><div class="actionbar-inner"><div class="ab-info"></div><button type="button" class="btn btn-primary btn-lg" id="si-save">${L("ذخیره", "Save")}</button></div></div>`;
    bindTabs(box, "settings");
    let proto = s.protocol;
    $$("[data-proto]", box).forEach((b) => b.addEventListener("click", () => {
      const prev = proto; proto = b.dataset.proto;
      $$("[data-proto]", box).forEach((x) => x.setAttribute("aria-checked", String(x === b)));
      const port = $("#si-port");
      if (proto === "tls" && port.value === "514") port.value = "6514";
      if (prev === "tls" && proto !== "tls" && port.value === "6514") port.value = "514";
    }));
    const siem = () => ({ enabled: checked("si-on"), protocol: proto, host: val("si-host").trim(), port: intVal("si-port"), facility: val("si-fac").trim(), tls_ca_file: val("si-ca").trim(), tls_verify: checked("si-verify") });
    $("#si-test").addEventListener("click", (e) => busy(e.currentTarget, L("در حال فرستادن…", "Sending…"), async () => {
      const out = $("#si-res"); out.innerHTML = "";
      try {
        const r = await api("/api/admin/siem/test", { method: "POST", json: siem() });
        const title = !r.ok ? TEST_RESULT()[r.kind] || TEST_RESULT().other : r.confirmed ? L("رویداد آزمایشی به سرور رسید؛ در SIEM ببینید ثبت شده باشد.", "The test event reached the server; check that the SIEM shows it.") : L("رویداد آزمایشی فرستاده شد. UDP خبر رسیدن نمی‌دهد؛ حتماً در SIEM ببینید رسیده است یا نه.", "The test event was sent. UDP gives no confirmation, so check in the SIEM that it arrived.");
        out.innerHTML = `<div class="banner ${!r.ok ? "err" : r.confirmed ? "ok" : "info"}">${ic(r.ok ? "check-circle" : "alert")}<div class="b-body"><div class="b-title">${title}</div>${r.error ? `<div class="b-text ltr mono small">${esc(r.error)}</div>` : ""}</div></div>`;
      } catch (err) { toast(err.message, "err"); }
    }));
    $("#si-save").addEventListener("click", (e) => busy(e.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
      try {
        await api("/api/admin/siem", { method: "PUT", json: siem() });
        toast(L("تنظیمات SIEM ذخیره شد.", "SIEM settings saved."), "ok"); drawPage();
      } catch (err) { toast(err.message, "err"); }
    }));
    return;
  }
  const u = data.ui;
  box.innerHTML = `${pageHead(L("تنظیمات", "Settings"), "")}${t.html}
    <div class="stack">
      <div class="card"><div class="form-grid">
        ${field(isCentral() ? L("نام کنسول", "Console name") : isMav() ? L("نام سرور", "Server name") : L("نام کیوسک", "Kiosk name"), `<input class="input" id="ui-name" value="${esc(u.site_name)}" />`, isCentral() ? L("این نام در صفحه ورود کنسول و در پیام‌هایی که کنسول می‌فرستد دیده می‌شود.", "Shown on the console's sign-in page and in the messages it sends.") : L("این نام در درخواست‌های پشتیبانی و گزارش‌ها نشان داده می‌شود. اگر در «ظاهر سازمان» نام دیگری نگذاشته باشید، در صفحه ورود و نوار بالا هم دیده می‌شود.", "This device's name in support requests and reports. If no display name is set under “Branding”, it also shows on the sign-in screen and top bar."))}
        ${field(L("زبان پیش‌فرض", "Default language"), `<div class="seg" role="radiogroup" id="ui-lang"><button type="button" role="radio" data-ul="fa" aria-checked="${u.default_language === "fa"}">فارسی</button><button type="button" role="radio" data-ul="en" aria-checked="${u.default_language === "en"}">English</button></div>`)}
      </div></div>
      <div class="group">${toggleRow("ui-kiosk", L("شروع در حالت لمسی", "Start in touch mode"), L("دکمه‌های بزرگ‌تر و صفحه‌کلید روی صفحه، از همان صفحه ورود. هر کاربر می‌تواند با دکمه دست در نوار بالا آن را برای خودش خاموش یا روشن کند.", "Bigger buttons and an on-screen keyboard from the sign-in screen on. Anyone can switch it for the session with the hand button in the top bar."), u.kiosk_mode)}</div>
    </div>
    <div class="actionbar"><div class="actionbar-inner"><div class="ab-info"></div><button type="button" class="btn btn-primary btn-lg" id="ui-save">${L("ذخیره", "Save")}</button></div></div>`;
  bindTabs(box, "settings");
  let lang = u.default_language;
  $$("[data-ul]", box).forEach((b) => b.addEventListener("click", () => { lang = b.dataset.ul; $$("[data-ul]", box).forEach((x) => x.setAttribute("aria-checked", String(x === b))); }));
  $("#ui-save").addEventListener("click", (e) => busy(e.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
    try {
      await api("/api/admin/ui", { method: "PUT", json: { site_name: val("ui-name").trim() || "Kiosk-MAV", default_language: lang, kiosk_mode: checked("ui-kiosk") } });
      await refreshBrand();
      toast(L("تنظیمات ذخیره شد.", "Settings saved."), "ok"); render();
    } catch (err) { toast(err.message, "err"); }
  }));
};

/* ---- branding (2.2) ---- */
const BRAND_SWATCHES = ["#1d5bd6", "#1e3a8a", "#4f46e5", "#7c3aed", "#0e7490", "#0f766e", "#334155", "#9a3412"];
async function drawBranding(box, tabsHtml) {
  let d = await api("/api/admin/branding");
  const st = { name: d.public_name, tagline: d.tagline, accent: d.accent, pal: d.palette };
  const IMG = () => ({
    logo: [L("لوگو", "Logo"), L("SVG (بهترین) یا PNG با زمینه شفاف؛ ضلع بزرگ‌تر دست‌کم ۵۱۲ پیکسل؛ حداکثر ۱ مگابایت. لوگوی ساده افقی یا مربعی که متن ریز ندارد بهتر خوانده می‌شود.", "SVG (best) or a PNG with a transparent background; at least 512 px on the longer side; at most 1 MB. A simple horizontal or square logo without small text reads best.")],
    logo_dark: [L("لوگو برای ظاهر تیره", "Logo for the dark look"), L("نسخه روشن همان لوگو برای زمینه تیره (با همان شرایط). اگر نگذارید، همان لوگوی اصلی نشان داده می‌شود.", "A light version of the same logo for dark backgrounds (same rules). Without it the main logo is used.")],
    background: [L("پس‌زمینه صفحه ورود", "Sign-in background"), L("JPEG، PNG یا WebP؛ عرض دست‌کم ۱۲۸۰ پیکسل (۱۹۲۰×۱۰۸۰ پیشنهاد می‌شود)؛ حداکثر ۴ مگابایت. تصویری آرام و ساده انتخاب کنید تا فرم ورود روی آن خوانا بماند.", "JPEG, PNG or WebP; at least 1280 px wide (1920×1080 suggested); at most 4 MB. Choose a calm, low-detail image so the sign-in form stays readable.")],
  });
  const vars = () => {
    const p = st.pal?.light;
    return p ? `--tint:${p.tint};--tint-text:${p.tint_text};--on-tint:${p.on_tint};--tint-10:${p.tint_10};--tint-5:${p.tint_5}` : "";
  };
  const previewHtml = () => {
    const b = d.public;
    const logo = b.logo || b.logo_dark;
    return `<div class="brand-preview" id="bp" style="${vars()}">
      <div class="bp-top">${logo ? `<img src="${esc(logo)}" alt="" style="height:28px;max-width:120px;object-fit:contain" />` : `<div class="brand-mark" style="width:28px;height:28px">${ic("shield", "ic-sm")}</div>`}
        <div><div class="bp-name">${esc(st.name || d.site_name)}</div><div class="bp-sub">${esc(st.tagline || L("انتقال امن فایل از حافظه‌های بیرونی", "Secure file transfer from external drives"))}</div></div></div>
      <div class="bp-body" style="${b.background ? `background-image:url('${esc(b.background)}')` : ""}">
        <div class="bp-card">${logo ? `<img src="${esc(logo)}" alt="" style="height:44px;max-width:180px;object-fit:contain" />` : `<div class="brand-mark" style="width:44px;height:44px;border-radius:14px">${ic("shield")}</div>`}
          <div style="font-weight:700">${(isMav() ? L("ورود به سامانه بررسی فایل", "Sign in to the file check service") : L("ورود به کیوسک", "Sign in to the kiosk"))}</div><div class="bp-field"></div><div class="bp-field"></div>
          <div class="bp-btn">${L("ورود", "Sign in")}</div><span class="bp-chip">${L("انتخاب‌شده", "Selected")}</span></div></div></div>`;
  };
  const imgRow = (slot) => {
    const [title, help] = IMG()[slot];
    const has = d.images[slot];
    const src = d.public[slot];
    return `<div class="item" style="align-items:flex-start"><div class="img-slot grow" style="min-width:0">
      <div class="thumb ${slot === "logo_dark" ? "dark" : ""}">${has ? `<img src="${esc(src)}" alt="" />` : `<span class="faint small">${L("ندارد", "None")}</span>`}</div>
      <div class="grow" style="min-width:0"><div class="item-title">${esc(title)}</div><div class="item-sub">${esc(help)}</div>
        <div class="row wrap" style="margin-top:8px"><label class="btn btn-secondary btn-sm file-btn">${ic("arrow-up", "ic-sm")}<span>${has ? L("عوض کردن…", "Replace…") : L("انتخاب تصویر…", "Choose an image…")}</span>
            <input type="file" class="sr-only" data-up="${slot}" aria-label="${esc(title)}" accept="${slot === "background" ? ".jpg,.jpeg,.png,.webp" : ".svg,.png,.jpg,.jpeg,.webp"}" /></label>
          ${has ? `<button type="button" class="btn btn-quiet btn-sm" data-rm="${slot}">${ic("trash", "ic-sm")}<span>${L("حذف", "Remove")}</span></button>` : ""}</div></div></div></div>`;
  };
  const draw = () => {
    box.innerHTML = `${pageHead(L("تنظیمات", "Settings"), "")}${tabsHtml}
      <div class="stack">
        <div class="banner info">${ic("info")}<div class="b-body"><div class="b-text">${L("نام و لوگوی سازمان فقط در صفحه‌هایی دیده می‌شوند که کاربران عادی می‌بینند: صفحه ورود، صفحه‌های انتقال و عنوان مرورگر. در این صفحه‌ها نام و نسخه محصول نشان داده نمی‌شود. پنل مدیریت و همه گزارش‌ها همان نام Kiosk-MAV را نشان می‌دهند. رنگ سازمان همه‌جا به کار می‌رود.", "The organisation's name and logo show on the public layer only: sign-in, transfer screens and the browser title, without the product name or version. The admin panel and all logs keep the real name Kiosk-MAV. The organisation colour applies everywhere.")}</div></div></div>
        <div class="brand-grid" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:20px;align-items:start">
          <div class="stack">
            <div class="card"><div class="form-grid">
              ${field(L("نام نمایشی", "Display name"), `<input class="input" id="br-name" maxlength="40" value="${esc(st.name)}" placeholder="${esc(d.site_name)}" />`, L("به جای نام محصول در صفحه ورود، نوار بالا و عنوان مرورگر نشان داده می‌شود. حداکثر ۴۰ حرف. اگر خالی بماند، «نام کیوسک» نشان داده می‌شود.", "Replaces the product name on sign-in, the top bar and the browser title. At most 40 characters. Empty means the kiosk name."))}
              ${field(L("زیرعنوان", "Tagline"), `<input class="input" id="br-tag" maxlength="80" value="${esc(st.tagline)}" placeholder="${L("انتقال امن فایل از حافظه‌های بیرونی", "Secure file transfer from external drives")}" />`, L("یک جمله کوتاه زیر نام. حداکثر ۸۰ حرف.", "One short line under the name. At most 80 characters."))}
              <div class="span-2">${field(L("رنگ سازمان", "Organisation colour"), `<div class="row wrap" style="gap:10px"><input type="color" id="br-color" value="${esc(st.accent || d.default_accent)}" style="width:48px;height:40px;border:0;background:none;padding:0" aria-label="${L("انتخاب رنگ", "Pick a colour")}" />
                  <input class="input ltr mono" id="br-hex" maxlength="7" value="${esc(st.accent)}" placeholder="${esc(d.default_accent)}" style="max-width:130px" />
                  <div class="swatches">${BRAND_SWATCHES.map((c) => `<button type="button" class="swatch" data-sw="${c}" style="background:${c}" aria-label="${c}" aria-pressed="${(st.accent || d.default_accent) === c}"></button>`).join("")}</div></div>`,
                L("رنگ دکمه اصلی، گزینه‌های انتخاب‌شده و نمادها. قرمز مجاز نیست (چون در کیوسک یعنی خطر). رنگ مناسب برای حالت تیره و رنگ متن روی دکمه، خودکار طوری ساخته می‌شوند که خوانا باشند. اگر خالی بماند، همان آبی پیش‌فرض به کار می‌رود.", "The colour of the main button, selections and icons. Red is not allowed (it means a threat). The dark-look version and the text colour on buttons are made automatically with enough contrast. Empty means the default blue."))}
                <div id="br-msg" style="margin-top:8px"></div></div>
            </div></div>
            <div class="group">${["logo", "logo_dark", "background"].map(imgRow).join("")}</div>
          </div>
          <div class="stack" style="position:sticky;top:84px"><div class="section-title" style="margin:0 4px">${L("پیش‌نمایش زنده", "Live preview")}</div><div id="bp-box">${previewHtml()}</div>
            <p class="muted small">${L("نام، زیرعنوان و رنگ را پیش از ذخیره همین‌جا می‌بینید؛ تصویرها بعد از بارگذاری دیده می‌شوند.", "Name, tagline and colour show here before you save; images after upload.")}</p></div>
        </div>
      </div>
      <div class="actionbar"><div class="actionbar-inner"><div class="ab-info"></div>
        <button type="button" class="btn btn-quiet" id="br-reset">${L("بازگشت به پیش‌فرض", "Back to default")}</button>
        <button type="button" class="btn btn-primary btn-lg" id="br-save">${L("ذخیره", "Save")}</button></div></div>`;
    bindTabs(box, "settings");
    bind();
    formClean();
  };
  const setMsg = () => {
    const el = $("#br-msg", box);
    if (!el) return;
    if (st.error) { el.innerHTML = `<div class="banner warn">${ic("alert")}<div class="b-body"><div class="b-text">${esc(st.error)}</div></div></div>`; return; }
    const w = st.pal?.warnings || [];
    el.innerHTML = w.length ? `<div class="banner warn">${ic("alert")}<div class="b-body"><div class="b-title">${L("هشدار کنتراست", "Contrast warning")}</div><div class="b-text">${w.map(esc).join("<br>")}</div></div></div>`
      : st.pal ? `<div class="muted small">${ic("check", "ic-sm")} ${L(`خوانایی متن روی دکمه (کنتراست) ${num(st.pal.contrast_on_tint)}:۱ است (دست‌کم ۴٫۵:۱ لازم است).`, `Text-on-button contrast ${st.pal.contrast_on_tint}:1 (4.5:1 needed).`)}</div>` : "";
  };
  let timer = null;
  const checkAccent = (hex) => {
    st.accent = hex; clearTimeout(timer);
    $$("[data-sw]", box).forEach((x) => x.setAttribute("aria-pressed", String(x.dataset.sw === (hex || d.default_accent))));
    if (!hex) { st.pal = null; st.error = ""; $("#bp", box).setAttribute("style", ""); setMsg(); return; }
    timer = setTimeout(async () => {
      try {
        const r = await api("/api/admin/branding/check-accent", { method: "POST", json: { accent: hex } });
        if (r.ok) { st.pal = r; st.error = ""; } else { st.error = said(r.message); }
        $("#bp", box).setAttribute("style", st.error ? "" : vars()); setMsg();
      } catch (err) { st.error = err.message; setMsg(); }
    }, 200);
  };
  const bind = () => {
    setMsg();
    const refresh = () => { $("#bp-box", box).innerHTML = previewHtml(); };
    $("#br-name", box).addEventListener("input", (e) => { st.name = e.target.value; refresh(); });
    $("#br-tag", box).addEventListener("input", (e) => { st.tagline = e.target.value; refresh(); });
    $("#br-color", box).addEventListener("input", (e) => { $("#br-hex", box).value = e.target.value; checkAccent(e.target.value); });
    $("#br-hex", box).addEventListener("input", (e) => { const v = e.target.value.trim(); if (!v || /^#[0-9a-fA-F]{6}$/.test(v)) { if (v) $("#br-color", box).value = v; checkAccent(v.toLowerCase()); } });
    $$("[data-sw]", box).forEach((b) => b.addEventListener("click", () => { $("#br-hex", box).value = b.dataset.sw; $("#br-color", box).value = b.dataset.sw; checkAccent(b.dataset.sw); }));
    $$("[data-up]", box).forEach((b) => b.addEventListener("change", async () => {
      const f = b.files[0]; b.value = "";
      if (!f) return;
      try {
        const r = await uploadForm(`/api/admin/branding/${b.dataset.up}`, f);
        d = { ...d, ...r }; await refreshBrand();
        (r.warnings || []).forEach((w) => toast(w, "warn"));
        if (!(r.warnings || []).length) toast(L("تصویر بررسی و ذخیره شد.", "Image checked and saved."), "ok");
        draw(); renderTop();
      } catch (err) { toast(err.message, "err"); }
    }));
    $$("[data-rm]", box).forEach((b) => b.addEventListener("click", (ev) => busy(ev.currentTarget, L("در حال حذف…", "Removing…"), async () => {
      try { d = await api(`/api/admin/branding/${b.dataset.rm}`, { method: "DELETE" }); await refreshBrand(); draw(); renderTop(); } catch (err) { toast(err.message, "err"); }
    })));
    const save = async (body, msg) => {
      const r = await api("/api/admin/branding", { method: "PUT", json: body });
      d = r; Object.assign(st, { name: r.public_name, tagline: r.tagline, accent: r.accent, pal: r.palette, error: "" });
      await refreshBrand(); draw(); renderTop();
      toast(msg, (r.warnings || []).length ? "warn" : "ok");
    };
    $("#br-save", box).addEventListener("click", (ev) => busy(ev.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
      if (st.error) { toast(st.error, "err"); return; }
      try { await save({ public_name: st.name.trim(), tagline: st.tagline.trim(), accent: st.accent || "" }, L("ظاهر سازمان ذخیره شد.", "Branding saved.")); } catch (err) { toast(err.message, "err"); }
    }));
    $("#br-reset", box).addEventListener("click", async () => {
      if (!(await confirmSheet({ title: L("بازگشت به ظاهر پیش‌فرض؟", "Back to the default look?"), text: L("نام نمایشی، زیرعنوان و رنگ پاک می‌شوند. تصویرها را جدا با «حذف» بردارید.", "The display name, tagline and colour are cleared. Remove images separately with “Remove”."), confirm: L("بازگشت", "Reset") }))) return;
      try { await save({ public_name: "", tagline: "", accent: "" }, L("ظاهر پیش‌فرض برگشت.", "Default look restored.")); } catch (err) { toast(err.message, "err"); }
    });
  };
  draw();
}

/* ==================================================================================== 2.5 installation roles
 * One package, three roles chosen once by the installer (`deployment.role`, shown to the page by
 * /api/auth/providers): "kiosk" (the transfer kiosk), "central" (the central management console: devices,
 * groups with settings profiles and optional lockdown, alerts, antivirus updates; no transfers) and "mav"
 * (a web multi-antivirus check: users upload a file in the browser and see each engine's verdict).
 * The role is never changed from the web; see `sudo kiosk-mav-ctl role`. */
function appRole() { const r = S.providers?.app_role; return r === "central" || r === "mav" ? r : "kiosk"; }
function isCentral() { return appRole() === "central"; }
function isMav() { return appRole() === "mav"; }

const CENTRAL_NAV = () => [
  { title: "", color: "#1d5bd6", items: [["overview", "dashboard", L("نمای کلی", "Overview")], ["monitoring", "activity", L("پایش", "Monitoring")], ["alerts", "bell", L("هشدارها", "Alerts")], ["notify", "send", L("اطلاع‌رسانی", "Messages")], ["csupport", "lifebuoy", L("درخواست‌های پشتیبانی", "Support requests")]] },
  { title: L("دستگاه‌ها", "Devices"), color: "#059669", items: [["devices", "monitor", L("دستگاه‌ها", "Devices")], ["groups", "sliders", L("گروه‌ها و تنظیماتشان", "Groups & profiles")], ["rollout", "arrow-up", L("ارتقای دستگاه‌ها", "Upgrade devices")], ["security", "shield-alert", L("امنیت دستگاه‌ها", "Device security")], ["avupdates", "package", L("به‌روزرسانی آنتی‌ویروس", "Antivirus updates")], ["enginectr", "server", L("آنتی‌ویروس‌های کانتینری", "Engine containers")]] },
  { title: L("مدیریت", "Administration"), color: "#6b7280", items: [["users", "users", L("مدیران", "Administrators")], ["auth", "fingerprint", L("روش‌های ورود", "Sign-in methods")], ["report", "book", L("گزارش ماهانه", "Monthly report")], ["audit", "file-text", L("رویدادهای سیستم", "System events")], ["system", "activity", L("سیستم و شبکه", "System & network")], ["settings", "sliders", L("تنظیمات", "Settings")]] },
];
const MAV_NAV = () => [
  { title: "", color: "#1d5bd6", items: [["overview", "dashboard", L("نمای کلی", "Overview")], ["mavscans", "scan", L("فایل‌های بررسی‌شده", "Checked files")], ["report", "book", L("گزارش ماهانه", "Monthly report")]] },
  { title: L("حفاظت فایل", "File protection"), color: "#e11d48", items: [["engines", "bug", L("آنتی‌ویروس‌ها", "Antivirus engines")], ["policy", "shield", L("تنظیمات بررسی", "Scan policy")]] },
  { title: L("مدیریت", "Administration"), color: "#6b7280", items: [["users", "users", L("کاربران", "Users")], ["auth", "fingerprint", L("روش‌های ورود", "Sign-in methods")], ["audit", "file-text", L("رویدادهای سیستم", "System events")], ["system", "activity", L("سیستم و شبکه", "System & network")], ["settings", "sliders", L("تنظیمات", "Settings")]] },
];

/* A signed-in user who is not an administrator has nothing to do on a central console. */
function renderNoConsoleAccess(main) {
  main.innerHTML = `<div class="page"><div class="card stack-sm" style="max-width:560px;margin:40px auto;text-align:center">
    <div class="l-mark" style="margin:0 auto">${ic("lock")}</div>
    <h1>${L("این کنسول فقط برای مدیران است", "This console is for administrators only")}</h1>
    <p class="muted">${L("کنسول مرکزی فقط برای مدیریت کیوسک‌هاست و با آن نمی‌شود فایل منتقل کرد. برای انتقال فایل از خود کیوسک استفاده کنید. اگر فکر می‌کنید باید دسترسی مدیر داشته باشید، با مدیر سیستم تماس بگیرید.", "The central console manages kiosks and has no file transfer. Use a kiosk to transfer files; if you should be an administrator, ask your system administrator.")}</p>
    <div><button type="button" class="btn btn-primary" id="nca-out">${ic("logout")}<span>${L("خروج", "Sign out")}</span></button></div></div></div>`;
  $("#nca-out", main).addEventListener("click", signOut);
}

/* ---------------------------------------------------------------- shared labels */
const LOCKDOWN = () => ({
  off: [L("خاموش", "Off"), L("پنل مدیریت خود دستگاه کامل کار می‌کند؛ اگر کسی آنجا تنظیمی را عوض کند، فقط گزارش می‌شود که «با تنظیمات گروه فرق دارد».", "The local panel works fully; a local change is only reported as “not compliant”.")],
  normal: [L("عادی", "Normal"), L("تنظیماتی که کنسول کنترل می‌کند روی دستگاه قابل تغییر نیستند؛ پنل مدیریت دستگاه فقط از روی صفحه خود دستگاه (و برای کاربرانی که استثنا شده‌اند) باز می‌شود.", "Managed settings are locked on the device; its admin panel opens only on the device's own screen (and for exception users).")],
  strict: [L("سخت‌گیرانه", "Strict"), L("پنل مدیریت دستگاه کاملاً بسته است؛ فقط کاربرانی که استثنا شده‌اند، یا کسی که از همین کنسول کد اضطراری گرفته، می‌توانند بازش کنند.", "The device's admin panel is closed, except for exception users or with an emergency code from this console.")],
});
function lockdownChip(mode) { const t = LOCKDOWN()[mode] || LOCKDOWN().off; return stateChip(mode === "off" ? "off" : mode === "strict" ? "warn" : "tint", L(`قفل: ${t[0]}`, `Lockdown: ${t[0]}`)); }
const DEVICE_STATE = () => ({ online: ["ok", L("آنلاین", "Online")], offline: ["err", L("قطع", "Offline")], off: ["off", L("خاموش", "Shut down")], never: ["warn", L("هنوز وصل نشده", "Not yet seen")], removed: ["off", L("حذف‌شده", "Removed")] });
function deviceStateChip(st) { const [k, l] = DEVICE_STATE()[st] || ["", st]; return stateChip(k, l); }
const ROLE_NAMES = () => ({ kiosk: L("کیوسک", "Kiosk"), mav: L("سرور بررسی فایل", "File check server"), central: L("کنسول", "Console") });
const SEV = () => ({ critical: ["err", L("بحرانی", "Critical")], warning: ["warn", L("هشدار", "Warning")], info: ["", L("اطلاع", "Info")] });
function licAlertItem(e) {
  const left = e.days_left;
  const t = left == null ? L("فعال نیست", "not activated") : left < 0 ? L(`${num(-left)} روز پیش تمام شد`, `ended ${-left} day(s) ago`) : left === 0 ? L("امروز تمام می‌شود", "ends today") : L(`${num(left)} روز مانده`, `${left} day(s) left`);
  return `${e.name} (${t}${e.next ? L("، لایسنس بعدی آماده است", ", next licence ready") : ""})`;
}
function alertText(a) {
  const d = a.detail || {};
  const list = (x) => (x || []).join(L("، ", ", "));
  return ({
    offline: [d.power?.how === "reboot" ? L("دستگاه بعد از راه‌اندازی دوباره برنگشت", "The device did not come back after a restart") : L("ارتباط دستگاه با کنسول قطع است", "The device is offline"), d.last_seen ? L(`آخرین ارتباط: ${when(d.last_seen)}`, `Last seen: ${when(d.last_seen)}`) : ""],
    powered_off: [L("دستگاه خاموش شده است", "The device was shut down"), [d.power?.at ? L(`خاموش شد: ${when(d.power.at)}`, `shut down at ${when(d.power.at)}`) : "", L("به‌صورت عادی؛ با روشن شدن خودش برطرف می‌شود", "normally; clears when it is switched on")].filter(Boolean).join(" · ")],
    unexpected_shutdown: [L("دستگاه ناگهانی خاموش شده بود (قطع برق، ری‌ست سخت یا هنگ)", "The device went down unexpectedly (power cut, hard reset or freeze)"), [d.down_from ? L(`از ${when(d.down_from)}`, `from ${when(d.down_from)}`) : "", d.boot_time ? L(`تا ${when(d.boot_time)}`, `to ${when(d.boot_time)}`) : "", d.down_seconds != null ? durText(d.down_seconds) : ""].filter(Boolean).join(" · ")],
    service_crash: [L("سرویس Kiosk-MAV روی دستگاه ناگهان متوقف شد", "The Kiosk-MAV service stopped unexpectedly on the device"), d.down_seconds != null ? L(`پس از ${durText(d.down_seconds)} دوباره بالا آمد`, `back after ${durText(d.down_seconds)}`) : ""],
    not_ready: [L("دستگاه آماده کار نیست", "The device is not ready"), list((d.problems || []).map((k) => (HEALTH()[k] || [k])[0]))],
    profile_rejected: [L("دستگاه تنظیمات گروه را نپذیرفت", "The device refused the profile"), said(d.reason)],
    stale_db: [L("بانک ویروس قدیمی است", "Antivirus database is old"), list((d.engines || []).map((e) => L(`${e.name} (${num(e.hours)} ساعت)`, `${e.name} (${e.hours} h)`)))],
    engine_problem: [L("یک آنتی‌ویروس آماده نیست", "An antivirus engine is not healthy"), list((d.engines || []).map((e) => e.name))],
    not_compliant: [L("متفاوت با تنظیمات گروه", "Not compliant with the group profile"), list((d.settings || []).map((k) => managedName(k, d.labels?.[S.lang])))],
    emergency_open: [L("پنل دستگاه با کد اضطراری باز است", "The device panel was opened with an emergency code"), d.until ? L(`تا ${when(d.until)}`, `until ${when(d.until)}`) : ""],
    cert_expiring: [L("گواهی امنیتی دستگاه به‌زودی منقضی می‌شود", "The device certificate expires soon"), d.not_after ? when(d.not_after) : ""],
    kernel_usb: [L("وصله امنیتی USB روی هسته لینوکس دستگاه نصب نیست", "The device's Linux kernel lacks the USB patches"), ""],
    hardening: [L("ایمن‌سازی دستگاه ایراد دارد", "The device's hardening has problems"), list((d.checks || []).map((c) => HARDENING_NAMES()[c] || c))],
    vulnerable: [L("ضعف امنیتی که وصله‌اش آماده است ولی روی دستگاه نصب نشده", "Vulnerabilities with a ready fix on the device"), [d.count ? L(`${num(d.count)} بسته`, `${d.count} package(s)`) : "", list(d.packages)].filter(Boolean).join(" · ")],
    release_needed: [L("نسخه جدید Kiosk-MAV لازم است", "A new Kiosk-MAV release is needed"), list(d.components)],
    vuln_feed: [d.reason === "stale" ? L("بانک آسیب‌پذیری قدیمی است", "The vulnerability database is old") : L("بانک آسیب‌پذیری بارگذاری نشده است", "No vulnerability database is loaded"), d.age_days ? L(`${num(Math.round(d.age_days))} روز`, `${Math.round(d.age_days)} days`) : ""],
    vuln_feed_update: [L("نسخه تازه بانک آسیب‌پذیری آماده دانلود است", "A newer vulnerability database is ready to download"), [list(d.feeds), L("امنیت دستگاه‌ها › بانک آسیب‌پذیری › دریافت الان", "Device security › Vulnerability database › Download now")].filter(Boolean).join(" · ")],
    engine_licence: [L("لایسنس آنتی‌ویروس رو به پایان است", "An antivirus licence is ending"), list((d.engines || []).map((e) => licAlertItem(e))) + " · " + L("دستگاه‌ها › آنتی‌ویروس‌های کانتینری", "Devices › Engine containers")],
    console_disk: [L("فضای دیسک خود کنسول رو به اتمام است", "The console's own disk is almost full"), d.total ? L(`${bytes(d.free)} آزاد از ${bytes(d.total)} (${num(d.free_percent)}٪) در ${d.path}`, `${bytes(d.free)} free of ${bytes(d.total)} (${d.free_percent}%) on ${d.path}`) : ""],
    support_waiting: [L("درخواست پشتیبانی منتظر است", "A support request is waiting"), [d.user || "", d.message ? `«${d.message}»` : "", d.count > 1 ? L(`${num(d.count)} درخواست`, `${d.count} requests`) : "", d.at ? when(d.at) : ""].filter(Boolean).join(" · ")],
    drift_corrected: [L("تغییری که روی خود دستگاه داده شده بود به تنظیمات گروه برگردانده شد", "A local change was put back to the profile"), list(d.settings)],
    threats_blocked: [L("فایل خطرناک پیدا و جلویش گرفته شد", "A threat was found and stopped"), d.count ? L(`${num(d.count)} مورد در ۲۴ ساعت`, `${d.count} in 24 h`) : ""],
    audit_cut: [L("بخشی از گزارش رویدادهای دستگاه کم شده یا دست خورده است", "The device's event log was cut or changed"), d.reason === "restored" ? L(`یک پشتیبان روی دستگاه بازیابی شده است؛ شماره آخرین رویداد از ${num(d.before)} به ${num(d.now)} برگشته است`, `a backup was restored on the device; the last event number went back from ${d.before} to ${d.now}`) : d.reason === "shorter" && Number.isInteger(d.now) ? L(`شماره آخرین رویداد از ${num(d.before)} به ${num(d.now)} برگشته است`, `the last event number went back from ${d.before} to ${d.now}`) : L("زنجیره رویدادها با آخرین نشانه ثبت‌شده در کنسول نمی‌خواند", "the event chain does not match the last mark the console kept")],
    engine_build_failed: [L("ساخت زمان‌بندی‌شده آنتی‌ویروس ناموفق بود", "A scheduled antivirus build failed"), (d.engines || []).map((e) => `${AV_NAMES[e.name] || e.name}${e.message ? ` (${codeText(e.message)})` : ""}`).join(L("، ", ", "))],
    backup_failed: [L("پشتیبان‌گیری زمان‌بندی‌شده ناموفق بود", "A scheduled backup failed"), codeText(d.reason || d.error || "")],
    rollout_stopped: [L("ارتقای دستگاه‌ها متوقف شد", "The upgrade of the devices stopped"), [d.device || "", d.reason ? rolloutError({ error: d.reason }) : ""].filter(Boolean).join(": ")],
    device_left: [L("دستگاه از کنسول جدا شد", "The device left the console"), d.reason === "emergency" ? L("با کد اضطراری", "with an emergency code") : said(d.reason)],
  })[a.kind] || [a.kind, ""];
}
const HARDENING_NAMES = () => ({
  sysctl_file: L("فایل تنظیمات امنیتی هسته (sysctl)", "hardening sysctl file"), sysctl_live: L("تنظیمات امنیتی هسته", "kernel hardening settings"),
  udev_media_rule: L("قانون udev برای حافظه‌ها", "udev drive rule"), helpers_root_owned: L("ابزارهای سیستمی", "system tools"),
  app_code_readonly: L("کد برنامه", "program code"), no_v1_sudoers: L("sudo قدیمی", "old sudo grant"), private_files: L("فایل‌های خصوصی", "private files"),
  services: L("سرویس‌های امنیتی", "security services"), usbguard: "USBGuard", kernel_usb_cves: L("وصله USB هسته", "kernel USB patch"),
  reboot_pending: L("دستگاه باید دوباره راه‌اندازی شود", "reboot pending"), usb_deny_before_bind: L("فقط حافظه‌های تأییدشده", "approved media"),
  secure_boot: "Secure Boot", apparmor: "AppArmor", ssh: "SSH",
});
function ageText(h) { return h == null ? "—" : h < 48 ? L(`${num(Math.round(h))} ساعت`, `${Math.round(h)} h`) : L(`${num(Math.round(h / 24))} روز`, `${Math.round(h / 24)} days`); }
async function copyText(t) { try { await navigator.clipboard.writeText(t); toast(L("کپی شد.", "Copied."), "ok"); } catch { toast(L("کپی نشد؛ متن را خودتان انتخاب و کپی کنید.", "Copy failed; select the text."), "warn"); } }

/* ---------------------------------------------------------------- central: overview */
async function centralOverview(box) {
  const o = await api("/api/central/overview");
  const crit = o.alerts.critical || 0; const warn = o.alerts.warning || 0;
  box.innerHTML = `${pageHead(L("نمای کلی", "Overview"), L("همه کیوسک‌ها و سرورهای وصل به این کنسول در یک نگاه", "Every kiosk and server connected to this console at a glance"),
    `<button type="button" class="btn btn-primary" id="co-add">${ic("plus")}<span>${L("افزودن دستگاه", "Add device")}</span></button>`)}
    <div class="stack">
      ${o.ca_ready ? "" : `<div class="banner err">${ic("octagon")}<div class="b-body"><div class="b-title">${L("گواهی‌های امنیتی کنسول ساخته نشده‌اند", "The console certificates are missing")}</div><div class="b-text">${L("بدون آن‌ها هیچ دستگاهی نمی‌تواند وصل شود. روی همین سرور این دستور را اجرا کنید:", "No device can connect without them. On this server run:")} <span class="mono ltr">sudo kiosk-mav-ctl central-init</span></div></div></div>`}
      ${o.console_disk && o.console_disk.level && o.console_disk.level !== "ok" ? `<div class="banner ${o.console_disk.level === "critical" ? "err" : "warn"}">${ic("alert")}<div class="b-body"><div class="b-title">${L("فضای دیسک خود کنسول رو به اتمام است", "The console's own disk is almost full")}</div><div class="b-text">${L(`${bytes(o.console_disk.free)} آزاد از ${bytes(o.console_disk.total)}. اگر دیسک کاملاً پر شود، پایگاه داده کنسول از کار می‌افتد و پنل بالا نمی‌آید. فایل‌های قدیمی (مثلاً لاگ‌ها یا بسته‌های قدیمی) را پاک کنید یا دیسک را بزرگ‌تر کنید.`, `${bytes(o.console_disk.free)} free of ${bytes(o.console_disk.total)}. If the disk fills up, the console's database stops and the panel does not start. Remove old files (logs, old packages) or grow the disk.`)}</div></div></div>` : ""}
      <div class="kpis">
        <div class="kpi ${o.offline ? "err" : ""}"><div class="k-label">${L("دستگاه آنلاین", "Devices online")}</div><div class="k-value">${num(o.online)} / ${num(o.devices)}</div><div class="k-hint">${o.offline || o.off ? [o.offline ? L(`${num(o.offline)} قطع`, `${o.offline} offline`) : "", o.off ? L(`${num(o.off)} خاموش`, `${o.off} shut down`) : ""].filter(Boolean).join(" · ") : o.devices ? L("همه وصل‌اند", "All in contact") : L("هنوز دستگاهی نیست", "No device yet")}</div></div>
        <div class="kpi ${crit ? "err" : warn ? "warn" : ""}"><div class="k-label">${L("هشدار باز", "Open alerts")}</div><div class="k-value">${num(crit + warn)}</div><div class="k-hint">${crit ? L(`${num(crit)} بحرانی`, `${crit} critical`) : warn ? L(`${num(warn)} هشدار`, `${warn} warning(s)`) : L("چیزی نیست", "None")}</div></div>
        <div class="kpi ${o.stale_db ? "warn" : ""}"><div class="k-label">${L("بانک ویروس قدیمی", "Old databases")}</div><div class="k-value">${num(o.stale_db)}</div><div class="k-hint">${L("دستگاه با آنتی‌ویروسِ به‌روزنشده", "devices with an outdated engine")}</div></div>
        <div class="kpi ${o.threats_24h ? "err" : ""}"><div class="k-label">${L("فایل خطرناک در ۲۴ ساعت گذشته", "Threats in 24 h")}</div><div class="k-value">${num(o.threats_24h)}</div><div class="k-hint">${L(`${num(o.transfers_24h)} انتقال`, `${o.transfers_24h} transfers`)}</div></div>
      </div>
      ${!o.devices ? `<div class="card">${emptyState("monitor", L("هنوز دستگاهی وصل نشده", "No device is connected yet"), L("با «افزودن دستگاه» یک کد اتصال یک‌بارمصرف ساخته می‌شود؛ آن را در پنل مدیریت کیوسک، در تنظیمات › کنسول مرکزی وارد کنید.", "“Add device” makes a one-time connect code; paste it in the kiosk's admin panel › Settings › Central console."))}</div>` : `
      <div class="cols">
        <div><div class="section-title">${L("نیاز به توجه", "Needs attention")}</div>
          <div class="group">${o.needs_attention.length ? o.needs_attention.map((d) => `<button type="button" class="item" data-dev="${d.id}"><span class="item-icon ${d.attention === "critical" ? "err" : "warn"}">${ic(d.attention === "critical" ? "octagon" : "alert", "ic-sm")}</span>
            <div class="grow"><div class="item-title">${esc(d.name)}</div><div class="item-sub">${esc([d.group, d.last_ip].filter(Boolean).join(" · "))}</div></div>
            <span class="item-end">${deviceStateChip(d.state)}${ic("chev-left", "flip faint")}</span></button>`).join("")
            : `<div class="item"><span class="item-icon ok">${ic("check", "ic-sm")}</span><div class="grow"><div class="item-title">${L("همه دستگاه‌ها مشکلی ندارند", "Every device is fine")}</div></div></div>`}</div></div>
        <div><div class="section-title">${L("آخرین هشدارها", "Latest alerts")}</div>
          <div class="group">${o.recent_alerts.length ? o.recent_alerts.map((a) => { const [t, sub] = alertText(a); const [k, l] = SEV()[a.severity] || ["", a.severity]; return `<button type="button" class="item" data-dev="${a.device_id || ""}"><span class="item-icon ${k || "neutral"}">${ic("bell", "ic-sm")}</span>
            <div class="grow"><div class="item-title">${esc(t)}</div><div class="item-sub">${esc([a.device, sub].filter(Boolean).join(" · "))}</div></div><span class="item-end">${stateChip(k, l)}</span></button>`; }).join("")
            : `<div class="item no-icon"><div class="grow muted">${L("هیچ هشدار رسیدگی‌نشده‌ای نیست.", "No open alerts.")}</div></div>`}</div>
          <div style="margin-top:8px"><button type="button" class="btn btn-quiet btn-sm" data-open-page="alerts">${L("همه هشدارها", "All alerts")}</button></div></div>
        <div><div class="section-title">${L("نسخه‌ها و هماهنگی با کنسول", "Versions and sync")}</div>
          <div class="group">
            <div class="item no-icon"><div class="grow"><div class="item-title">${L("نسخه‌های Kiosk-MAV", "Kiosk-MAV versions")}</div><div class="item-sub">${Object.entries(o.versions).map(([v, n]) => `${esc(v)} × ${num(n)}`).join(" · ")}</div></div></div>
            <div class="item no-icon"><div class="grow"><div class="item-title">${L("هنوز به‌روز نشده یا با تنظیمات گروه فرق دارد", "Out of sync or not compliant")}</div><div class="item-sub">${L("دستگاه‌هایی که آخرین تنظیمات گروه را هنوز نگرفته‌اند، یا روی خودشان تنظیمی عوض شده است", "Devices that have not taken the latest profile or whose local settings differ")}</div></div><span class="item-end">${stateChip(o.out_of_sync ? "warn" : "ok", num(o.out_of_sync))}</span></div>
            <div class="item no-icon"><div class="grow"><div class="item-title">${L("آماده نیستند", "Not ready")}</div></div><span class="item-end">${stateChip(o.not_ready ? "err" : "ok", num(o.not_ready))}</span></div>
            <div class="item no-icon"><div class="grow"><div class="item-title">${L("گروه‌ها", "Groups")}</div></div><span class="item-end">${stateChip("", num(o.groups))}</span></div>
          </div></div>
      </div>`}
    </div>`;
  $("#co-add", box).addEventListener("click", () => addDeviceSheet());
  $$("[data-dev]", box).forEach((b) => b.addEventListener("click", () => { if (b.dataset.dev) deviceSheet(Number(b.dataset.dev)); }));
  $$("[data-open-page]", box).forEach((b) => b.addEventListener("click", () => openPage(b.dataset.openPage)));
}

/* ---------------------------------------------------------------- central: monitoring (2.8.8) */
function durText(s) {
  if (s == null) return "";
  if (s < 90) return L(`${num(Math.max(1, Math.round(s)))} ثانیه`, `${Math.max(1, Math.round(s))} s`);
  const m = Math.round(s / 60);
  if (m < 90) return L(`${num(m)} دقیقه`, `${m} min`);
  const h = Math.floor(m / 60);
  if (h < 48) return L(`${num(h)} ساعت${m % 60 ? ` و ${num(m % 60)} دقیقه` : ""}`, `${h} h${m % 60 ? ` ${m % 60} min` : ""}`);
  return L(`${num(Math.round(h / 24))} روز`, `${Math.round(h / 24)} days`);
}
const POWER_HOW = () => ({ reboot: L("راه‌اندازی دوباره", "restart"), poweroff: L("خاموش شدن", "power off"), shutdown: L("خاموش شدن", "shutdown"), service_stop: L("توقف سرویس Kiosk-MAV", "Kiosk-MAV service stop") });
/* [title, sub, kind, icon] of one timeline line */
function eventText(e) {
  const d = e.detail || {};
  const H = POWER_HOW();
  const down = d.down_seconds != null ? L(`خاموش بود: ${durText(d.down_seconds)}`, `down for ${durText(d.down_seconds)}`) : "";
  switch (e.kind) {
    case "startup":
      if (d.previous === "unexpected") return [L("بعد از خاموشی ناگهانی روشن شد (قطع برق، ری‌ست سخت یا هنگ)", "Started after an unexpected shutdown (power cut, hard reset or freeze)"), [down, d.down_from ? L(`آخرین نشانه زنده بودن: ${when(d.down_from)}`, `last sign of life: ${when(d.down_from)}`) : ""].filter(Boolean).join(" · "), "err", "alert"];
      if (d.previous === "service_stop") return [L("دستگاه روشن شد (سرویس پیش از خاموشی متوقف شده بود)", "The device started (the service had been stopped before it went down)"), down, "", "power"];
      return [d.previous === "reboot" ? L("دستگاه دوباره راه‌اندازی شد", "The device restarted") : L("دستگاه روشن شد", "The device was switched on"), down, "ok", "power"];
    case "service_start":
      return d.previous === "service_crash" ? [L("سرویس Kiosk-MAV ناگهان متوقف شد و دوباره بالا آمد", "The Kiosk-MAV service stopped unexpectedly and started again"), down, "warn", "alert"]
        : [L("سرویس Kiosk-MAV دوباره راه‌اندازی شد", "The Kiosk-MAV service restarted"), down, "", "refresh"];
    case "shutdown":
      return [d.how === "reboot" ? L("دستگاه در حال راه‌اندازی دوباره", "The device is restarting") : d.how === "service_stop" ? L("سرویس Kiosk-MAV متوقف شد", "The Kiosk-MAV service stopped") : L("دستگاه خاموش شد", "The device was shut down"), L("به‌صورت عادی", "normally"), d.how === "service_stop" ? "warn" : "", "power"];
    case "console_unreachable":
      return [L("دستگاه به کنسول دسترسی نداشت", "The device could not reach the console"), [d.seconds != null ? durText(d.seconds) : "", d.since ? L(`از ${when(d.since)}`, `from ${when(d.since)}`) : "", d.tries ? L(`${num(d.tries)} بار تلاش`, `${d.tries} tries`) : ""].filter(Boolean).join(" · "), "warn", "link"];
    case "offline":
      return [d.power?.how === "reboot" ? L("بعد از راه‌اندازی دوباره برنگشت", "Did not come back after a restart") : L("ارتباط دستگاه با کنسول قطع شد", "The device went offline"), d.last_seen ? L(`آخرین ارتباط: ${when(d.last_seen)}`, `last seen: ${when(d.last_seen)}`) : "", "err", "octagon"];
    case "powered_off":
      return [L("دستگاه خاموش است", "The device is shut down"), d.power?.at ? L(`${H[d.power.how] || ""} در ${when(d.power.at)}`, `${H[d.power.how] || ""} at ${when(d.power.at)}`) : "", "", "power"];
    case "online":
      return [L("دستگاه دوباره به کنسول وصل شد", "The device is back online"), d.seconds != null ? L(`پس از ${durText(d.seconds)} ${d.after === "powered_off" ? "خاموشی" : "قطعی"}`, `after ${durText(d.seconds)} ${d.after === "powered_off" ? "shut down" : "offline"}`) : "", "ok", "check-circle"];
    default:
      return [e.kind, "", "", "activity"];
  }
}
const EVENT_KIND_FILTER = () => [["", L("همه رویدادها", "All events")], ["unexpected", L("فقط خاموشی/توقف ناگهانی", "Unexpected only")], ["startup", L("روشن شدن", "Start-ups")], ["shutdown", L("خاموش شدن و ری‌استارت", "Shutdowns and restarts")], ["offline", L("قطع ارتباط", "Went offline")], ["online", L("برگشت به ارتباط", "Back online")], ["console_unreachable", L("نرسیدن به کنسول", "Console unreachable")], ["service_start", L("راه‌اندازی دوباره سرویس", "Service restarts")]];
function eventsTable(list, withDevice) {
  if (!list.length) return `<div class="card">${emptyState("activity", L("رویدادی در این بازه نیست", "No events in this period"))}</div>`;
  return `<div class="group">${list.map((e) => { const [t, sub, k, icn] = eventText(e); return `<div class="item"><span class="item-icon ${k || "neutral"}">${ic(icn, "ic-sm")}</span>
    <div class="grow"><div class="item-title">${esc(t)}</div><div class="item-sub">${esc([withDevice ? e.device : "", sub].filter(Boolean).join(" · "))}</div></div>
    <span class="item-end small muted nowrap">${esc(when(e.at))}</span>${withDevice && e.device_id ? `<button type="button" class="btn btn-quiet btn-sm" data-dev="${e.device_id}">${L("دستگاه", "Device")}</button>` : ""}</div>`; }).join("")}</div>`;
}
const TRANSFER_STATUS = () => ({ completed: ["ok", L("انجام شد", "Completed")], aborted_malware: ["err", L("متوقف: فایل آلوده", "Stopped: infected file")], aborted_spoof: ["err", L("متوقف: فایل جعلی", "Stopped: disguised file")], aborted_user: ["off", L("لغو به دست کاربر", "Cancelled by user")], failed: ["warn", L("خطا", "Failed")] });
function transfersTable(r, withDevice) {
  if (!r.rows.length) return `<div class="card">${emptyState("file-text", L("گزارش انتقالی نیست", "No transfer reports"), r.transfer_reports === "off" ? L("گزارش انتقال‌ها در تنظیمات کنسول خاموش است.", "Transfer reports are off in the console settings.") : L("کیوسک‌ها بعد از هر ارتباط با کنسول، انتقال‌های تمام‌شده را گزارش می‌کنند.", "Kiosks report finished transfers after each check-in."))}</div>`;
  const ST = TRANSFER_STATUS();
  return `<div class="table-card"><div class="table-scroll"><table class="table"><thead><tr><th>${L("زمان", "Finished")}</th>${withDevice ? `<th>${L("دستگاه", "Device")}</th>` : ""}<th>${L("کاربر و پروژه", "User and project")}</th><th>${L("مقصد", "Destination")}</th><th>${L("فایل‌ها", "Files")}</th><th>${L("حجم", "Size")}</th><th>${L("نتیجه", "Result")}</th></tr></thead><tbody>
    ${r.rows.map((x) => { const [k, l] = ST[x.status] || ["", x.status]; return `<tr class="clickable" data-tr="${x.id}">
      <td class="small nowrap">${esc(when(x.finished_at))}</td>${withDevice ? `<td class="small">${esc(x.device)}</td>` : ""}
      <td>${x.level === "anonymous" ? `<span class="muted small">${L("بی‌نام", "anonymous")}</span>` : `<div class="item-title">${esc(x.user || "—")}</div><div class="small muted">${esc(x.project || "")}</div>`}</td>
      <td class="small">${esc(x.destination || "—")}${x.usb ? `<div class="muted">${esc(x.usb)}</div>` : ""}</td>
      <td class="small nowrap">${L(`${num(x.clean_files)} سالم`, `${x.clean_files} clean`)}${x.infected_files ? ` · <span style="color:var(--err)">${L(`${num(x.infected_files)} آلوده`, `${x.infected_files} infected`)}</span>` : ""}${x.blocked_files ? ` · ${L(`${num(x.blocked_files)} مسدود`, `${x.blocked_files} blocked`)}` : ""}</td>
      <td class="small nowrap">${bytes(x.transferred_bytes)}</td><td>${stateChip(x.threat && x.status === "completed" ? "warn" : k, x.threat && x.status === "completed" ? L("انجام شد، فایل آلوده جدا شد", "Done, infected file kept out") : l)}</td></tr>`; }).join("")}
    </tbody></table></div></div>`;
}
async function transferSheet(id) {
  const x = await api(`/api/central/transfers/${id}`);
  const [k, l] = TRANSFER_STATUS()[x.status] || ["", x.status];
  const FS = { infected: L("آلوده", "Infected"), spoofed: L("جعلی (پسوند و محتوا جور نیست)", "Disguised (type does not match)"), blocked_policy: L("مسدود طبق تنظیمات", "Blocked by policy"), error: L("خطای بررسی", "Scan error") };
  sheet({
    title: L("گزارش انتقال", "Transfer report"), sub: esc(`${x.device} · ${when(x.finished_at)}`),
    body: `<dl class="kv">
      <dt>${L("نتیجه", "Result")}</dt><dd>${stateChip(k, l)}${x.message ? `<div class="small muted">${esc(said(x.message))}</div>` : ""}</dd>
      ${x.level === "full" ? `<dt>${L("کاربر", "User")}</dt><dd>${esc(x.user || "—")}</dd><dt>${L("پروژه", "Project")}</dt><dd>${esc(x.project || "—")}</dd>` : `<dt>${L("کاربر", "User")}</dt><dd class="muted">${L("بی‌نام (تنظیمات کنسول)", "anonymous (console settings)")}</dd>`}
      <dt>${L("مقصد", "Destination")}</dt><dd>${esc(x.destination || "—")}</dd><dt>${L("حافظه USB", "USB drive")}</dt><dd>${esc(x.usb || "—")}</dd>
      <dt>${L("شروع و پایان", "Started and finished")}</dt><dd>${esc(when(x.started_at))} → ${esc(when(x.finished_at))}</dd>
      <dt>${L("فایل‌ها", "Files")}</dt><dd>${L(`${num(x.total_files)} فایل: ${num(x.clean_files)} سالم، ${num(x.infected_files)} آلوده، ${num(x.blocked_files)} مسدود، ${num(x.skipped_files)} نادیده (فایل‌های بی‌ارزش سیستمی)`, `${x.total_files} files: ${x.clean_files} clean, ${x.infected_files} infected, ${x.blocked_files} blocked, ${x.skipped_files} skipped (system junk)`)}</dd>
      <dt>${L("حجم منتقل‌شده", "Transferred")}</dt><dd>${bytes(x.transferred_bytes)} / ${bytes(x.total_bytes)}</dd></dl>
      ${x.stopped.length ? `<div class="section-title">${L("فایل‌هایی که متوقف شدند", "Files that were stopped")}</div><div class="group">${x.stopped.map((f) => `<div class="item"><span class="item-icon ${f.status === "infected" ? "err" : "warn"}">${ic("bug", "ic-sm")}</span>
        <div class="grow"><div class="item-title ${f.path ? "mono" : ""}" style="overflow-wrap:anywhere">${esc(f.path || FS[f.status] || f.status)}</div>
        <div class="item-sub">${esc([FS[f.status] || f.status, f.threats.join(", "), f.engines.join(", "), bytes(f.size)].filter(Boolean).join(" · "))}</div>
        ${f.sha256 ? `<div class="item-sub mono small" style="overflow-wrap:anywhere">SHA-256 ${esc(f.sha256)}</div>` : ""}</div></div>`).join("")}</div>
        <p class="muted small">${L("خود فایل‌ها روی کیوسک در قرنطینه یا رد شده‌اند و به کنسول فرستاده نمی‌شوند.", "The files themselves stay quarantined or rejected on the kiosk; they are never sent to the console.")}</p>` : ""}`,
    foot: `<button type="button" class="btn btn-secondary" data-close>${L("بستن", "Close")}</button>`,
  });
}
async function downloadCsv(url, name) {
  if (OWN_SCREEN) throw new Error(ownScreenText());
  const res = await fetch(url, { credentials: "same-origin" });
  if (!res.ok) throw apiError(res.status, await res.text());
  const blob = await res.blob();
  saveBlob(blob, name);
}
/* ---------------------------------------------------------------- 2.8.9: support requests and commands (console) */
function supportCtxText(c) {
  c = c || {};
  return [c.view === "login" ? L("صفحه ورود", "Sign-in screen") : c.view === "admin" ? L("پنل مدیریت", "Admin panel") : c.view === "history" ? L("انتقال‌های من", "My transfers") : c.step_name ? L(`قدم ${num(Number(c.step) || 0)}: ${c.step_name}`, `Step ${c.step}: ${c.step_name}`) : "", c.device ? L(`حافظه ${c.device}`, `drive ${c.device}`) : ""].filter(Boolean).join(" · ");
}
function devicePanelUrl(addr, hash = "") { return addr ? `https://${addr.includes(":") && !addr.startsWith("[") ? `[${addr}]` : addr}/${hash}` : ""; }
const CMD_ERRORS = () => ({
  REMOTE_OFF: L("پشتیبانی از راه دور روی این دستگاه خاموش است. فقط کسی که روی خود دستگاه دسترسی root دارد می‌تواند روشنش کند: sudo kiosk-mav-ctl remote-support on", "Remote support is off on this device. Only someone with root on the device can turn it on: sudo kiosk-mav-ctl remote-support on"),
  SESSION_RUNNING: L("روی این دستگاه همین حالا یک جلسه از راه دور باز است؛ اول آن را تمام کنید.", "A remote session is already running on this device; end it first."),
  REMOTE_TOOLS_MISSING: L("ابزار جلسه از راه دور (wayvnc یا x11vnc و nftables) روی این دستگاه نصب نیست.", "The remote session tools (wayvnc or x11vnc, and nftables) are not installed on this device."),
});
/* Sends a command and waits (up to ~45 s) for the device's answer over its open connection. */
async function runDeviceCommand(devId, payload, label) {
  const c = await api(`/api/central/devices/${devId}/commands`, { method: "POST", json: payload });
  return withPending(label, () => commandResult(c.id));
}
async function commandResult(id) {
  const end = Date.now() + 45000;
  while (Date.now() < end) {
    await new Promise((r) => setTimeout(r, 1000));
    const s = await api(`/api/central/commands/${id}`);
    if (s.status === "done") return s;
    if (s.status === "failed" || s.status === "expired") {
      throw new Error(CMD_ERRORS()[s.error] || (s.status === "expired" ? L("دستگاه جواب نداد. اگر خاموش یا قطع است، یا نسخه‌اش قدیمی‌تر از ۲.۸.۹ است، فرمان به آن نمی‌رسد.", "The device did not answer. A device that is off, offline or older than 2.8.9 does not get commands.") : said(s.error)));
    }
  }
  throw new Error(L("دستگاه هنوز جواب نداده است؛ کمی بعد وضعیت را ببینید.", "No answer from the device yet; check again in a moment."));
}
function consoleRemoteSheet(dev, requestId) {
  const s = sheet({
    title: L(`جلسه از راه دور با «${dev.name}»`, `Remote session with “${dev.name}”`),
    body: `${field(L("روش اتصال", "Connection"), `<div class="seg" role="radiogroup" id="crs-viewer"><button type="button" role="radio" data-rv="web" aria-checked="true">${L("در مرورگر", "In the browser")}</button><button type="button" role="radio" data-rv="app" aria-checked="false">${L("برنامه VNC", "VNC app")}</button></div>`, L("«در مرورگر»: پنل خود دستگاه باز می‌شود و صفحه‌اش را همان‌جا می‌بینید (با حساب مدیر همان دستگاه وارد شوید). «برنامه VNC»: نشانی و رمز یک‌بارمصرف همین‌جا نشان داده می‌شود.", "In the browser: the device's own panel opens and you watch its screen there (sign in with an administrator account of that device). VNC app: the address and a one-time password are shown here."))}
      ${field(L("نوع دسترسی", "Access"), `<div class="seg" role="radiogroup" id="crs-mode"><button type="button" role="radio" data-vo="1" aria-checked="true">${L("فقط مشاهده", "View only")}</button><button type="button" role="radio" data-vo="0" aria-checked="false">${L("مشاهده و کنترل", "View and control")}</button></div>`)}
      ${field(L("مدت", "Duration"), `<select class="select" id="crs-min">${[5, 15, 30, 60, 120].map((m) => `<option value="${m}" ${m === 15 ? "selected" : ""}>${L(`${num(m)} دقیقه`, `${m} minutes`)}</option>`).join("")}</select>`, L("اگر بیشتر از سقف خود دستگاه باشد، دستگاه آن را به سقف خودش کم می‌کند.", "If it is more than the device's own limit, the device shortens it."))}
      <div class="banner info">${ic("info")}<div class="b-body"><div class="b-text">${L("کنسول هیچ‌وقت به دستگاه وصل نمی‌شود: فرمان از راه ارتباط همیشگی خود دستگاه با کنسول (همان درگاه امن ۸۴۴۳) می‌رسد. جلسه فقط برای نشانی همین رایانه شما باز می‌شود، روی صفحه دستگاه نوار هشدار دیده می‌شود و کاربر هر وقت بخواهد می‌تواند آن را ببندد.", "The console never connects to the device: the command travels over the device's own connection to the console (the same secure port 8443). The session opens for this computer's address only, the device shows a warning bar and its user can end it at any time.")}</div></div></div>
      <div class="missing-line hidden" id="crs-err" role="alert"></div>`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button><button type="button" class="btn btn-primary" id="crs-go">${ic("monitor")}<span>${L("شروع", "Start")}</span></button>`,
  });
  const seg = (attr) => $$(`[${attr}]`, s.el).forEach((b) => b.addEventListener("click", () => $$(`[${attr}]`, s.el).forEach((x) => x.setAttribute("aria-checked", String(x === b)))));
  seg("data-vo"); seg("data-rv");
  $("#crs-go", s.el).addEventListener("click", async (ev) => {
    const viewOnly = ($$("[data-vo]", s.el).find((x) => x.getAttribute("aria-checked") === "true") || {}).dataset?.vo !== "0";
    const viewer = ($$("[data-rv]", s.el).find((x) => x.getAttribute("aria-checked") === "true") || {}).dataset?.rv === "app" ? "app" : "web";
    ev.currentTarget.disabled = true;
    try {
      const r = await runDeviceCommand(dev.id, { kind: "remote.start", minutes: Number(val("crs-min")), view_only: viewOnly, viewer, request_id: requestId || null }, L("در حال شروع جلسه روی دستگاه…", "Starting the session on the device…"));
      s.close();
      const res = r.result || {};
      const addr = dev.address || r.device?.address || "";
      if (viewer === "app") remoteDetailsSheet({ ...res, host: addr });
      else remoteOpenedSheet(dev, addr, res);
      drawPage();
    } catch (err) { const el = $("#crs-err", s.el); el.textContent = err.message; el.classList.remove("hidden"); ev.currentTarget.disabled = false; }
  });
}
function remoteOpenedSheet(dev, addr, res) {
  const url = devicePanelUrl(addr, "#support");
  const s = sheet({
    title: L("جلسه روی دستگاه شروع شد", "The session started on the device"),
    body: `<p>${L("پنل خود دستگاه را باز کنید، با حساب مدیر همان دستگاه وارد شوید و در صفحه «پشتیبانی» دکمه «باز کردن نمایشگر در مرورگر» را بزنید.", "Open the device's own panel, sign in with an administrator account of that device, and on its Support page press “Open the viewer in the browser”.")}</p>
      <dl class="kv" style="margin-top:12px"><dt>${L("دستگاه", "Device")}</dt><dd>${esc(dev.name)}</dd><dt>${L("پنل دستگاه", "Device panel")}</dt><dd class="mono ltr">${esc(url || "—")}</dd>
      <dt>${L("دسترسی", "Access")}</dt><dd>${res.view_only ? L("فقط مشاهده", "View only") : L("مشاهده و کنترل", "View and control")}</dd><dt>${L("پایان", "Ends")}</dt><dd>${esc(when(res.expires_at))}</dd></dl>
      <p class="muted small" style="margin-top:12px">${L("نمایشگر فقط از همین رایانه باز می‌شود. اگر بین شما و دستگاه NAT یا پراکسی هست و دستگاه نشانی دیگری از شما می‌بیند، جلسه را با «برنامه VNC» از رایانه‌ای در همان شبکه شروع کنید.", "The viewer opens only from this computer. If NAT or a proxy between you and the device makes it see a different address for you, start the session with a VNC app from a computer on the same network.")}</p>`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("بستن", "Close")}</button>${url ? `<a class="btn btn-primary" href="${esc(url)}" target="_blank" rel="noopener">${ic("link")}<span>${L("باز کردن پنل دستگاه", "Open the device panel")}</span></a>` : ""}`,
  });
  return s;
}
async function stopRemoteOn(devId) {
  try { await runDeviceCommand(devId, { kind: "remote.stop" }, L("در حال پایان دادن…", "Ending…")); toast(L("جلسه روی دستگاه تمام شد.", "The session on the device ended."), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
}
async function checkinNow(devId) {
  try { await runDeviceCommand(devId, { kind: "checkin" }, L("دستگاه در حال ارتباط با کنسول…", "The device is checking in…")); toast(L("دستگاه همین حالا با کنسول ارتباط گرفت و تنظیمات تازه را گرفت.", "The device checked in and took the latest settings."), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
}
function supportRows(list, showDevice) {
  return `<div class="group">${list.map((q) => {
    const rem = q.remote || {};
    return `<div class="item">
      <span class="item-icon ${q.status === "open" ? "warn" : "neutral"}">${ic("lifebuoy", "ic-sm")}</span>
      <div class="grow" style="min-width:0">
        <div class="row wrap"><span class="item-title">${esc(q.display_name || q.user || L("بدون نام (صفحه ورود)", "No name (sign-in screen)"))}</span>${q.user ? `<span class="mono faint small">${esc(q.user)}</span>` : ""}
          ${q.status === "open" ? stateChip("warn", L("منتظر", "Waiting")) : q.status === "handled" ? stateChip("ok", L("رسیدگی شد", "Handled")) : stateChip("off", L("لغو شد", "Cancelled"))}
          ${showDevice ? `<button type="button" class="btn btn-quiet btn-sm" data-dev="${q.device_id}">${ic("monitor", "ic-sm")}<span>${esc(q.device)}</span></button> ${deviceStateChip(q.device_state)}` : ""}</div>
        <div class="item-sub">${esc(when(q.created_at))} · <span class="mono">${esc(q.address || q.device_address)}</span>${q.hostname ? ` · <span class="mono">${esc(q.hostname)}</span>` : ""}</div>
        ${supportCtxText(q.context) ? `<div class="item-sub">${ic("dashboard", "ic-sm")} ${esc(supportCtxText(q.context))}</div>` : ""}
        ${q.context?.error ? `<div class="item-sub" style="color:var(--warn)">${esc(q.context.error)}</div>` : ""}
        ${q.message ? `<div class="item-sub">«${esc(q.message)}»</div>` : ""}
        ${q.handled_by ? `<div class="item-sub faint">${L("رسیدگی:", "Handled by")} ${esc(q.handled_by)} · ${esc(when(q.handled_at))}</div>` : ""}
      </div>
      ${q.status === "open" ? `<span class="item-end row wrap">
        ${q.device_address ? `<a class="btn btn-secondary btn-sm" href="${esc(devicePanelUrl(q.device_address, "#support"))}" target="_blank" rel="noopener">${ic("link", "ic-sm")}<span>${L("پنل کیوسک", "Kiosk panel")}</span></a>` : ""}
        ${rem.enabled && !rem.session && q.device_state === "online" ? `<button type="button" class="btn btn-secondary btn-sm" data-sremote="${q.id}">${ic("monitor", "ic-sm")}<span>${L("جلسه از راه دور", "Remote session")}</span></button>` : ""}
        <button type="button" class="btn btn-quiet btn-sm" data-shandle="${q.id}">${ic("check", "ic-sm")}<span>${L("رسیدگی شد", "Done")}</span></button></span>` : ""}</div>`;
  }).join("")}</div>`;
}
function bindSupportRows(box, list) {
  $$("[data-dev]", box).forEach((b) => b.addEventListener("click", () => deviceSheet(Number(b.dataset.dev))));
  $$("[data-shandle]", box).forEach((b) => b.addEventListener("click", (ev) => busy(ev.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
    try { await api(`/api/central/support/${b.dataset.shandle}/handle`, { method: "POST" }); toast(L("رسیدگی‌شده ثبت شد؛ روی خود کیوسک هم بسته می‌شود.", "Marked handled; it closes on the kiosk too."), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
  })));
  $$("[data-sremote]", box).forEach((b) => b.addEventListener("click", () => {
    const q = list.find((x) => x.id === Number(b.dataset.sremote));
    consoleRemoteSheet({ id: q.device_id, name: q.device, address: q.device_address }, q.uid);
  }));
}
PAGES.csupport = async (box) => {
  const t = tabs("csupport", [["open", L("منتظر", "Waiting")], ["history", L("سابقه", "History")]]);
  const list = await api(`/api/central/support?scope=${t.cur === "history" ? "history" : "open"}`);
  box.innerHTML = `${pageHead(L("درخواست‌های پشتیبانی", "Support requests"), L("وقتی کسی روی یکی از کیوسک‌ها «درخواست پشتیبانی» را بزند، چند ثانیه بعد اینجا و در هشدارها دیده می‌شود.", "When someone taps “Request support” on a kiosk, it shows up here and in the alerts within seconds."))}
    ${t.html}
    ${list.length ? supportRows(list, true) : `<div class="card">${emptyState("lifebuoy", t.cur === "history" ? L("سابقه‌ای نیست", "No history") : L("درخواستی منتظر نیست", "Nobody is waiting"), L("کیوسک‌هایی که نسخه‌شان ۲.۸.۹ یا تازه‌تر است درخواست‌هایشان را همان لحظه می‌فرستند.", "Kiosks on 2.8.9 or later send their requests right away."))}</div>`}`;
  bindTabs(box, "csupport");
  bindSupportRows(box, list);
};
async function deviceSupportBlock(box, d) {
  const list = await api(`/api/central/support?scope=all&device=${d.id}`);
  const rem = (d.facts || {}).remote_support || {};
  const on = d.state === "online";
  const card = `<div class="card"><div class="section-title" style="margin-top:0">${L("کمک به این دستگاه", "Help this device")}</div>
    <dl class="kv">
      <dt>${L("پشتیبانی از راه دور", "Remote support")}</dt><dd>${rem.enabled === undefined ? stateChip("", L("گزارش نشده (نسخه قدیمی‌تر)", "Not reported (older version)")) : rem.enabled ? stateChip("ok", L("روشن", "On")) : stateChip("off", L("خاموش (روی خود دستگاه: sudo kiosk-mav-ctl remote-support on)", "Off (on the device: sudo kiosk-mav-ctl remote-support on)"))}</dd>
      ${rem.session ? `<dt>${L("جلسه در حال اجرا", "Running session")}</dt><dd>${esc(rem.session_by || "")} · ${L(`تا ${when(rem.session_until)}`, `until ${when(rem.session_until)}`)}</dd>` : ""}
      <dt>${L("پنل دستگاه", "Device panel")}</dt><dd class="mono ltr">${esc(devicePanelUrl(d.last_ip) || "—")}</dd>
    </dl>
    <div class="row wrap" style="margin-top:10px">
      ${d.last_ip ? `<a class="btn btn-secondary btn-sm" href="${esc(devicePanelUrl(d.last_ip, "#support"))}" target="_blank" rel="noopener">${ic("link", "ic-sm")}<span>${L("باز کردن پنل دستگاه", "Open the device panel")}</span></a>` : ""}
      <button type="button" class="btn btn-secondary btn-sm" id="dsp-checkin" ${on ? "" : "disabled"}>${ic("refresh", "ic-sm")}<span>${L("ارتباط همین حالا", "Check in now")}</span></button>
      ${rem.session ? `<button type="button" class="btn btn-danger btn-sm" id="dsp-stop" ${on ? "" : "disabled"}>${ic("x", "ic-sm")}<span>${L("پایان جلسه از راه دور", "End the remote session")}</span></button>`
        : `<button type="button" class="btn btn-primary btn-sm" id="dsp-remote" ${on && rem.enabled ? "" : "disabled"}>${ic("monitor", "ic-sm")}<span>${L("شروع جلسه از راه دور", "Start a remote session")}</span></button>`}
    </div>
    ${on ? "" : `<p class="muted small" style="margin-top:8px">${L("دستگاه الان به کنسول وصل نیست؛ فرمان‌ها فقط به دستگاه آنلاین می‌رسند.", "The device is not connected now; commands reach online devices only.")}</p>`}</div>`;
  return {
    html: `${card}<h2 class="section-title">${L("درخواست‌های پشتیبانی این دستگاه", "This device's support requests")}</h2>${list.length ? supportRows(list, false) : `<div class="card">${emptyState("lifebuoy", L("درخواستی ثبت نشده است", "No requests"))}</div>`}`,
    bind: () => {
      bindSupportRows(box, list);
      if ($("#dsp-checkin", box)) $("#dsp-checkin", box).addEventListener("click", () => checkinNow(d.id));
      if ($("#dsp-stop", box)) $("#dsp-stop", box).addEventListener("click", () => stopRemoteOn(d.id));
      if ($("#dsp-remote", box)) $("#dsp-remote", box).addEventListener("click", () => consoleRemoteSheet({ id: d.id, name: d.name, address: d.last_ip }, null));
    },
  };
}

/* ---------------------------------------------------------------- central: monitoring dashboard (2.9.1) */
const MON_RANGES = () => [["24h", L("۲۴ ساعت", "24 hours")], ["7d", L("۷ روز", "7 days")], ["30d", L("۳۰ روز", "30 days")]];
/* what each slice of the status history means (central/dashboard.py) */
const MON_SLICE = () => ({ up: ["ok", L("در ارتباط", "In contact")], degraded: ["warn", L("در ارتباط ولی آماده کار نبود", "In contact, not ready")], partial: ["partial", L("بخشی از زمان قطع بود", "Partly out of contact")], down: ["err", L("قطع بود", "Out of contact")], off: ["off", L("خاموش عادی", "Shut down on purpose")], none: ["none", L("هنوز وصل نشده بود", "Not connected yet")] });
const MON_STATE = () => ({ online: ["ok", L("آنلاین و آماده", "Online and ready")], degraded: ["warn", L("آنلاین، آماده کار نیست", "Online, not ready")], offline: ["err", L("قطع", "Offline")], off: ["off", L("خاموش", "Shut down")], never: ["none", L("هنوز وصل نشده", "Not yet seen")] });
function pct(v, digits = 1) { return v == null ? "—" : L(`${num(v, { maximumFractionDigits: digits })}٪`, `${num(v, { maximumFractionDigits: digits })}%`); }
const fmtHM = (d) => d.toLocaleTimeString(locale(), { hour: "2-digit", minute: "2-digit", hour12: false });
const fmtDay = (d, long) => d.toLocaleDateString(locale(), long ? { weekday: "long", day: "numeric", month: "long" } : { day: "numeric", month: "short" });
function sliceLabel(iso, sec) {
  const a = new Date(iso); const b = new Date(a.getTime() + sec * 1000);
  return sec >= 86400 ? fmtDay(a, true) : `${fmtDay(a, true)}${L("، ", ", ")}${fmtHM(a)}–${fmtHM(b)}`;
}
/* "▲ 3 vs the period before"; good = which direction is good news (null: neither) */
function monDelta(cur, prev, good, isPct) {
  if (cur == null || prev == null) return `<span class="delta">${L("دوره قبل داده‌ای ندارد", "no data for the period before")}</span>`;
  const d = isPct ? Math.round((cur - prev) * 100) / 100 : cur - prev;
  if (!d) return `<span class="delta">${L("مثل دوره قبل", "same as the period before")}</span>`;
  const cls = good == null ? "" : (d > 0) === (good === "up") ? "good" : "bad";
  const v = isPct ? L(`${num(Math.abs(d), { maximumFractionDigits: 2 })} واحد درصد`, `${Math.abs(d)} pt`) : num(Math.abs(d));
  return `<span class="delta ${cls}">${d > 0 ? "▲" : "▼"} ${v} <span class="muted">${L("نسبت به دوره قبل", "vs the period before")}</span></span>`;
}
function sparkline(vals) {
  const pts = vals.map((v, i) => [i, v]).filter(([, v]) => v != null);
  if (pts.length < 2) return "";
  const lo = Math.min(90, ...pts.map((p) => p[1])); const W = 120; const H = 30;
  const x = (i) => (i * W) / Math.max(1, vals.length - 1); const y = (v) => H - 2 - ((v - lo) / Math.max(1, 100 - lo)) * (H - 4);
  let prev = -2;
  const d = pts.map(([i, v]) => { const s = `${i === prev + 1 ? "L" : "M"}${x(i).toFixed(1)},${y(v).toFixed(1)}`; prev = i; return s; }).join("");
  return `<svg class="spark" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" dir="ltr" aria-hidden="true"><path d="${d}"/></svg>`;
}
/* the tick labels under the status history and the chart: [index, text] */
function monTicks(starts, sec) {
  const n = starts.length; const every = sec === 3600 ? 4 : sec === 4 * 3600 ? 6 : sec === 86400 && n > 10 ? 5 : 1;
  const out = [];
  for (let i = 0; i < n; i += every) {
    const d = new Date(starts[i]);
    out.push([i, sec < 4 * 3600 ? fmtHM(d) : fmtDay(d, false)]);
  }
  return out;
}
function monChart(m) {
  const data = m.chart; const n = data.length;
  if (!data.some((b) => b.clean + b.failed + b.threats)) return `<div class="mon-empty">${ic("file-text")}<div>${m.transfer_reports === "off" ? L("گزارش انتقال‌ها در «تنظیمات» کنسول خاموش است.", "Transfer reports are off in the console's Settings.") : L("در این دوره انتقالی گزارش نشده است.", "No transfers were reported in this period.")}</div></div>`;
  const W = 640; const H = 240; const P = { l: 46, r: 8, t: 12, b: 32 };
  const max = Math.max(1, ...data.map((b) => b.clean + b.failed + b.threats));
  const mag = 10 ** Math.floor(Math.log10(max / 4 || 1)); const step = [1, 2, 5, 10].map((k) => k * mag).find((s) => s * 4 >= max) || mag * 10;
  const top = Math.max(step, Math.ceil(max / step) * step);
  const iw = W - P.l - P.r; const ih = H - P.t - P.b; const cw = iw / n; const bw = Math.max(3, cw * 0.62);
  const y = (v) => P.t + ih - (v / top) * ih;
  let g = "";
  for (let v = 0; v <= top; v += step) g += `<line x1="${P.l}" x2="${W - P.r}" y1="${y(v)}" y2="${y(v)}"/><text x="${P.l - 8}" y="${y(v) + 5}" text-anchor="end">${num(v)}</text>`;
  const bars = data.map((b, i) => {
    const x = P.l + i * cw + (cw - bw) / 2; let base = 0; let out = "";
    const tip = esc(`${sliceLabel(b.start, m.bar_seconds)}\n${L(`${num(b.clean + b.failed + b.threats)} انتقال: ${num(b.clean)} بدون مشکل، ${num(b.threats)} با فایل خطرناک، ${num(b.failed)} ناموفق`, `${b.clean + b.failed + b.threats} transfers: ${b.clean} clean, ${b.threats} with a threat, ${b.failed} failed`)}`);
    for (const k of ["clean", "failed", "threats"]) {
      if (!b[k]) continue;
      out += `<rect class="c-${k}" x="${x.toFixed(1)}" y="${y(base + b[k]).toFixed(1)}" width="${bw.toFixed(1)}" height="${Math.max(1, y(base) - y(base + b[k])).toFixed(1)}" rx="2"/>`;
      base += b[k];
    }
    return `<g data-tip="${tip}"><rect class="hit" x="${(P.l + i * cw).toFixed(1)}" y="${P.t}" width="${cw.toFixed(1)}" height="${ih}"/>${out}</g>`;
  }).join("");
  const labels = monTicks(data.map((b) => b.start), m.bar_seconds).map(([i, t]) => `<text x="${(P.l + i * cw + cw / 2).toFixed(1)}" y="${H - 8}" text-anchor="middle">${esc(t)}</text>`).join("");
  return `<svg class="mon-svg" viewBox="0 0 ${W} ${H}" dir="ltr" role="img" aria-label="${L("نمودار انتقال‌ها", "Transfers chart")}"><g class="grid">${g}</g>${bars}${labels}</svg>`;
}
function monHistory(m, filter) {
  const S1 = MON_SLICE(); const ST = MON_STATE(); const n = m.slices.length;
  const rows = m.rows.filter((r) => !filter || r.state === filter);
  const ticks = monTicks(m.slices, m.slice_seconds).map(([i, t]) => `<span style="left:${((i + 0.5) * 100) / n}%">${esc(t)}</span>`).join("");
  const unit = { 3600: L("یک ساعت", "one hour"), 14400: L("چهار ساعت", "four hours"), 86400: L("یک روز", "one day") }[m.slice_seconds];
  const show = S.cache.monAll ? rows : rows.slice(0, 40);
  return `<div class="card mon-hist">
    <div class="mon-card-head"><div><h2 class="mon-h">${L("تاریخچه وضعیت دستگاه‌ها", "Device status history")}</h2>
      <div class="muted small">${L(`هر خانه ${unit} است؛ نشانگر را روی خانه نگه دارید تا جزئیاتش را ببینید. دستگاه‌های پرمشکل بالاترند.`, `Each cell is ${unit}; hover a cell for its details. Devices with problems come first.`)}</div></div>
      <div class="mon-key">${["up", "degraded", "partial", "down", "off", "none"].map((k) => `<span><i class="sw st-${S1[k][0]}"></i>${esc(S1[k][1])}</span>`).join("")}</div></div>
    ${filter ? `<div class="banner info mon-filter">${ic("info")}<div class="b-body"><div class="b-text">${L(`فقط دستگاه‌های «${ST[filter][1]}»: ${num(rows.length)} از ${num(m.rows.length)}`, `Only “${ST[filter][1]}” devices: ${rows.length} of ${m.rows.length}`)}</div></div><button type="button" class="btn btn-quiet btn-sm" data-mon-state="">${L("نمایش همه", "Show all")}</button></div>` : ""}
    ${rows.length ? `<div class="mon-rows">
      <div class="mon-row mon-axis" aria-hidden="true"><span></span><span class="mon-ticks" dir="ltr">${ticks}<span class="now">${L("الان", "now")}</span></span><span class="small muted">${L("دسترس‌پذیری", "Availability")}</span></div>
      ${show.map((r) => { const [k, l] = ST[r.state] || ["none", r.state]; const inc = r.outages + r.unexpected + r.crashes;
        const cells = r.slices.map((c, i) => c.s === "future" ? `<i class="st-future"></i>` : `<i class="st-${(S1[c.s] || S1.none)[0]}" data-tip="${esc([sliceLabel(m.slices[i], m.slice_seconds), (S1[c.s] || S1.none)[1], c.up != null && c.s !== "off" ? L(`در ارتباط: ${pct(c.up, 0)} از زمان روشن بودن`, `in contact ${pct(c.up, 0)} of the time it was on`) : "", c.off ? L(`خاموش عادی: ${pct(c.off, 0)} از این بازه`, `shut down on purpose ${pct(c.off, 0)} of it`) : "", c.nr ? L(`${num(c.nr)} گزارش «آماده نیست»`, `${c.nr} "not ready" report(s)`) : ""].filter(Boolean).join("\n"))}"></i>`).join("");
        return `<div class="mon-row" role="button" tabindex="0" data-dev="${r.id}">
          <span class="mon-name"><i class="dot st-${k}" title="${esc(l)}"></i><span class="grow"><b>${esc(r.name)}</b><small>${esc([r.group, l].filter(Boolean).join(" · "))}</small></span></span>
          <span class="mon-strip" dir="ltr">${cells}</span>
          <span class="mon-av"><b class="${r.availability == null ? "" : r.availability >= 99 ? "ok" : r.availability >= 95 ? "warn" : "err"}">${pct(r.availability, r.availability != null && r.availability < 99.95 ? 1 : 0)}</b><small>${inc ? L(`${num(inc)} رخداد`, `${inc} incident(s)`) : r.downtime_seconds ? L(`${durText(r.downtime_seconds)} قطع`, `${durText(r.downtime_seconds)} out`) : L("بدون رخداد", "no incident")}</small></span></div>`; }).join("")}
      ${rows.length > show.length ? `<div class="mon-more"><button type="button" class="btn btn-quiet btn-sm" id="mon-all">${L(`نمایش همه ${num(rows.length)} دستگاه`, `Show all ${rows.length} devices`)}</button></div>` : ""}
    </div>` : emptyState("monitor", m.devices ? L("دستگاهی با این وضعیت نیست", "No device in this state") : L("هنوز دستگاهی وصل نشده", "No device is connected yet"))}
  </div>`;
}
function monFeed(m) {
  if (!m.problems.length) return `<div class="mon-empty ok">${ic("check-circle")}<div>${L("در این دوره هیچ قطع ارتباط، خاموشی ناگهانی یا توقف ناگهانی سرویسی ثبت نشده است.", "No outage, unexpected shutdown or service crash in this period.")}</div></div>`;
  return `<div class="mon-feed">${m.problems.map((e) => { const [t, sub, k, icn] = eventText(e); return `<button type="button" class="mon-ev" data-dev="${e.device_id || ""}"><span class="item-icon ${k || "neutral"}">${ic(icn, "ic-sm")}</span>
    <span class="grow"><span class="item-title">${esc(t)}</span><span class="item-sub"><b>${esc(e.device)}</b> · ${esc(when(e.at))}</span>${sub ? `<span class="item-sub mon-ev-more">${esc(sub)}</span>` : ""}</span></button>`; }).join("")}</div>`;
}
function monBody(m) {
  const sm = m.summary; const st = m.states; const tr = sm.transfers; const ST = MON_STATE();
  const f = S.cache.mon || {};
  const contact = st.online + st.degraded;
  const order = ["online", "degraded", "offline", "off", "never"];
  return `<div class="mon-top">
      <div class="card mon-now">
        <div><div class="k-label">${L("وضعیت الان", "Right now")}</div>
          <div class="mon-big">${num(contact)}<small> / ${num(m.devices)}</small></div>
          <div class="small muted">${L("دستگاه با کنسول در ارتباط است", "devices are in contact with the console")}</div></div>
        <div class="mon-stack" role="img" aria-label="${esc(order.map((k) => `${ST[k][1]}: ${st[k]}`).join(", "))}">${order.filter((k) => st[k]).map((k) => `<span class="st-${ST[k][0]}" style="flex:${st[k]}"></span>`).join("") || `<span class="st-none" style="flex:1"></span>`}</div>
        <div class="mon-legend">${order.map((k) => `<button type="button" data-mon-state="${k}" aria-pressed="${f.state === k}" ${st[k] ? "" : "disabled"}><i class="dot st-${ST[k][0]}"></i><span>${esc(ST[k][1])}</span><span class="n">${num(st[k])}</span></button>`).join("")}</div>
      </div>
      <div class="kpi"><div class="k-label">${L("دسترس‌پذیری", "Availability")}</div><div class="k-value ${sm.availability == null ? "" : sm.availability >= 99 ? "ok" : sm.availability >= 95 ? "warn" : "err"}">${pct(sm.availability, 2)}</div>
        ${sparkline(sm.availability_series)}<div class="k-hint">${monDelta(sm.availability, sm.availability_prev, "up", true)}</div></div>
      <div class="kpi"><div class="k-label">${L("قطع ارتباط", "Outages")}</div><div class="k-value ${sm.outages ? "err" : ""}">${num(sm.outages)}</div>
        <div class="k-hint">${sm.downtime_seconds >= 60 ? L(`مجموع زمان قطعی: ${durText(sm.downtime_seconds)}`, `total time out of contact: ${durText(sm.downtime_seconds)}`) : L("زمان قطعی نداشته‌اند", "no time out of contact")}</div><div class="k-hint">${monDelta(sm.outages, sm.outages_prev, "down")}</div></div>
      <div class="kpi"><div class="k-label">${L("خاموشی یا توقف ناگهانی", "Unexpected shutdowns")}</div><div class="k-value ${sm.unexpected ? "warn" : ""}">${num(sm.unexpected)}</div>
        <div class="k-hint">${L("قطع برق، ری‌ست سخت، هنگ یا توقف ناگهانی سرویس", "power cut, hard reset, freeze or service crash")}</div><div class="k-hint">${monDelta(sm.unexpected, sm.unexpected_prev, "down")}</div></div>
      <div class="kpi"><div class="k-label">${L("انتقال فایل", "Transfers")}</div><div class="k-value">${num(tr.count)}</div>
        <div class="k-hint">${tr.threats ? `<span class="chip err">${L(`${num(tr.threats)} با فایل خطرناک`, `${tr.threats} with a threat`)}</span> ` : ""}${L(`${num(tr.files)} فایل · ${bytes(tr.bytes)}`, `${tr.files} files · ${bytes(tr.bytes)}`)}</div><div class="k-hint">${monDelta(tr.count, sm.transfers_prev.count, null)}</div></div>
    </div>
    ${monHistory(m, f.state)}
    <div class="mon-cols">
      <div class="card mon-chart"><div class="mon-card-head"><div><h2 class="mon-h">${L("انتقال‌ها", "Transfers")}</h2><div class="muted small">${m.bar_seconds === 3600 ? L("هر ستون یک ساعت", "one bar per hour") : L("هر ستون یک روز", "one bar per day")}</div></div>
        <div class="mon-key"><span><i class="sw st-tint"></i>${L("بدون مشکل", "Clean")}</span><span><i class="sw st-warn"></i>${L("ناموفق", "Failed")}</span><span><i class="sw st-err"></i>${L("با فایل خطرناک", "With a threat")}</span></div></div>
        ${monChart(m)}</div>
      <div class="card"><div class="mon-card-head"><div><h2 class="mon-h">${L("رخدادهای این دوره", "Incidents in this period")}</h2><div class="muted small">${L("قطع ارتباط، خاموشی ناگهانی و توقف سرویس؛ تازه‌ترین بالا", "Outages, unexpected shutdowns and service crashes; newest first")}</div></div>
        <button type="button" class="btn btn-quiet btn-sm" id="mo-all">${L("همه رویدادها", "All events")}</button></div>
        ${monFeed(m)}</div>
    </div>
    <p class="muted small mon-note">${L(`دسترس‌پذیری یعنی چه سهمی از زمانی که دستگاه روشن بوده با کنسول در ارتباط بوده است. زمانی که دستگاه عمداً خاموش شده (مثلاً شب‌ها) حساب نمی‌شود، ولی قطع برق و قطع شبکه حساب می‌شود. هر دستگاه هر ${num(m.checkin_minutes)} دقیقه به کنسول خبر می‌دهد و بعد از ${num(m.offline_after_minutes)} دقیقه بی‌خبری «قطع» حساب می‌شود.`, `Availability is the share of the time a device was on that it was in contact with the console. Time it was shut down on purpose (at night, say) does not count against it; power cuts and network outages do. Devices check in every ${m.checkin_minutes} minutes and count as offline after ${m.offline_after_minutes} silent minutes.`)}</p>`;
}
/* one tooltip for every [data-tip] in the dashboard */
function monTips(box) {
  let tip = $("#mon-tip");
  if (!tip) { tip = document.createElement("div"); tip.id = "mon-tip"; tip.className = "mon-tip hidden"; tip.setAttribute("role", "tooltip"); document.body.appendChild(tip); }
  const hide = () => tip.classList.add("hidden");
  box.addEventListener("mouseover", (ev) => {
    const t = ev.target.closest("[data-tip]");
    if (!t || !box.contains(t)) { hide(); return; }
    tip.textContent = t.dataset.tip; tip.classList.remove("hidden");
  });
  box.addEventListener("mousemove", (ev) => {
    if (tip.classList.contains("hidden")) return;
    const r = tip.getBoundingClientRect(); const x = Math.min(window.innerWidth - r.width - 8, Math.max(8, ev.clientX - r.width / 2));
    const y = ev.clientY - r.height - 14 < 8 ? ev.clientY + 18 : ev.clientY - r.height - 14;
    tip.style.left = `${x}px`; tip.style.top = `${y}px`;
  });
  box.addEventListener("mouseleave", hide);
  window.addEventListener("scroll", hide, { passive: true, once: true });
}
async function monitoringDashboard(box, head, tabsHtml) {
  const f = S.cache.mon || (S.cache.mon = { range: "24h", group: 0, state: "" });
  const load = () => api(`/api/central/monitoring?range=${f.range}&group=${f.group}&tz=${new Date().getTimezoneOffset()}`);
  let m = await load();
  if (f.state && !m.states[f.state]) f.state = "";
  const gsel = () => `<select class="select" id="mon-group" aria-label="${L("گروه", "Group")}"><option value="0">${L("همه دستگاه‌ها", "All devices")}</option>${m.groups.map((g) => `<option value="${g.id}" ${f.group === g.id ? "selected" : ""}>${esc(g.name)}</option>`).join("")}<option value="-1" ${f.group === -1 ? "selected" : ""}>${L("بدون گروه", "No group")}</option></select>`;
  box.innerHTML = `${head}${tabsHtml}<div class="mon-toolbar">
      <div class="seg" role="group" aria-label="${L("بازه زمانی", "Period")}">${MON_RANGES().map(([k, l]) => `<button type="button" data-mon-range="${k}" aria-pressed="${f.range === k}">${esc(l)}</button>`).join("")}</div>
      ${gsel()}
      <span class="mon-updated small muted"><span id="mon-at">${L(`به‌روز: ${fmtHM(new Date(m.generated_at))}`, `Updated ${fmtHM(new Date(m.generated_at))}`)}</span> · ${L("هر دقیقه خودکار", "refreshes every minute")}
        <button type="button" class="btn btn-quiet btn-sm" id="mon-refresh" aria-label="${L("به‌روز کردن", "Refresh")}">${ic("refresh", "ic-sm")}</button></span>
    </div><div id="mon-body">${monBody(m)}</div>`;
  bindTabs(box, "monitoring");
  const body = $("#mon-body", box);
  const bindBody = () => {
    $$("[data-dev]", body).forEach((b) => { const open = () => { if (b.dataset.dev) deviceSheet(Number(b.dataset.dev)); }; b.addEventListener("click", open); b.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); open(); } }); });
    $$("[data-mon-state]", body).forEach((b) => b.addEventListener("click", () => { f.state = f.state === b.dataset.monState ? "" : b.dataset.monState; S.cache.monAll = false; redraw(); }));
    const all = $("#mon-all", body); if (all) all.addEventListener("click", () => { S.cache.monAll = true; redraw(); });
    $("#mo-all", body).addEventListener("click", () => { S.adminTab = { ...(S.adminTab || {}), monitoring: "events" }; drawPage(); });
  };
  const redraw = () => { body.innerHTML = monBody(m); bindBody(); };
  const refresh = async () => {
    try { m = await load(); if (f.state && !m.states[f.state]) f.state = ""; redraw(); $("#mon-at", box).textContent = L(`به‌روز: ${fmtHM(new Date(m.generated_at))}`, `Updated ${fmtHM(new Date(m.generated_at))}`); } catch { /* keep what is shown; the next minute tries again */ }
  };
  bindBody();
  monTips(body);
  $$("[data-mon-range]", box).forEach((b) => b.addEventListener("click", () => { f.range = b.dataset.monRange; drawPage(); }));
  $("#mon-group", box).addEventListener("change", (ev) => { f.group = Number(ev.target.value) || 0; f.state = ""; drawPage(); });
  $("#mon-refresh", box).addEventListener("click", refresh);
  clearInterval(S.timers.mon);
  S.timers.mon = setInterval(() => {
    if (!document.body.contains(body)) { clearInterval(S.timers.mon); return; }
    if (!document.hidden && !sheetStack.length) refresh();
  }, 60000);
}

PAGES.monitoring = async (box) => {
  const t = tabs("monitoring", [["dashboard", L("داشبورد", "Dashboard")], ["events", L("رویدادها", "Events")], ["transfers", L("گزارش انتقال‌ها", "Transfer reports")]]);
  const head = pageHead(L("پایش", "Monitoring"), L("روشن و خاموش شدن، قطع برق، قطع ارتباط و انتقال‌های همه دستگاه‌ها در یک جا", "Power, outages, contact and transfers of every device in one place"));
  if (t.cur === "events" || t.cur === "transfers") {
    const b = t.cur === "events" ? eventsBlock() : transfersBlock();
    box.innerHTML = `${head}${t.html}<div class="stack">${b.html}</div>`;
    bindTabs(box, "monitoring"); await b.bind(box);
    return;
  }
  await monitoringDashboard(box, head, t.html);
};

/* ---------------------------------------------------------------- central: devices */
const CODE_STATUS = () => ({ open: ["tint", L("منتظر استفاده", "Waiting")], used: ["ok", L("استفاده شد", "Used")], expired: ["off", L("منقضی شد", "Expired")], cancelled: ["off", L("لغو شد", "Cancelled")] });
PAGES.devices = async (box) => {
  const t = tabs("devices", [["list", L("دستگاه‌ها", "Devices")], ["codes", L("کدهای اتصال", "Connect codes")], ["removed", L("حذف‌شده‌ها", "Removed")]]);
  const head = pageHead(L("دستگاه‌ها", "Devices"), L("کیوسک‌ها و سرورهای بررسی فایلی که به این کنسول وصل‌اند. هر دستگاه یک بار با کد اتصال یک‌بارمصرف وصل می‌شود و از آن به بعد با گواهی امنیتی خودش شناخته می‌شود.", "Kiosks and file check servers connected to this console. Each one connects with a one-time code and gets its own certificate."),
    `<button type="button" class="btn btn-primary" id="dv-add">${ic("plus")}<span>${L("افزودن دستگاه", "Add device")}</span></button>`);
  if (t.cur === "codes") {
    // 2.8.6: codes that still work and the history (used / expired / cancelled) are two separate lists
    const [active, hist] = await Promise.all([api("/api/central/connect-codes?scope=active"), api("/api/central/connect-codes?scope=history")]);
    const ST = CODE_STATUS();
    const left = (s) => s >= 3600 ? L(`${num(Math.floor(s / 3600))} ساعت و ${num(Math.floor((s % 3600) / 60))} دقیقه`, `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`) : L(`${num(Math.max(1, Math.floor(s / 60)))} دقیقه`, `${Math.max(1, Math.floor(s / 60))} min`);
    const outcome = (r) => {
      if (r.status === "used") {
        const dn = r.device_name || r.device;
        const stc = r.device_state === "never" ? stateChip("warn", L("هنوز با کنسول تماس نگرفته", "Has not checked in yet"))
          : r.device_state === "removed" || r.device_state === "gone" ? stateChip("off", L("دستگاه حذف شده", "Device removed")) : deviceStateChip(r.device_state);
        return `${r.device_pk ? `<button type="button" class="btn btn-quiet btn-sm" style="padding-inline:6px" data-code-dev="${r.device_pk}">${esc(dn)}</button>` : `<span class="mono">${esc(dn)}</span>`} ${stc}<div class="small muted">${esc(when(r.used_at))}</div>`;
      }
      if (r.status === "cancelled") return `<span class="small">${L(`لغو شد${r.closed_by ? ` به دست ${r.closed_by}` : ""}`, `Cancelled${r.closed_by ? ` by ${r.closed_by}` : ""}`)}</span><div class="small muted">${esc(when(r.closed_at))}</div>`;
      return `<span class="small">${L("هیچ دستگاهی تا پایان مهلت با آن وصل نشد", "No device used it before it expired")}</span><div class="small muted">${esc(when(r.closed_at || r.expires_at))}</div>`;
    };
    const late = (r) => r.late_tries ? `<div class="small" style="color:var(--warn)">${ic("alert", "ic-sm")} ${L(`${num(r.late_tries)} بار بعد از بسته شدن امتحان شد؛ آخرین بار ${when(r.last_try_at)} از ${r.last_try_ip}`, `Tried ${r.late_tries} time(s) after it closed; last ${when(r.last_try_at)} from ${r.last_try_ip}`)}</div>` : "";
    box.innerHTML = `${head}${t.html}
      <div class="row wrap" style="justify-content:space-between;align-items:center;margin-bottom:8px"><div class="section-title" style="margin:0">${L("کدهای منتظر استفاده", "Codes waiting to be used")} <span class="muted">(${num(active.length)})</span></div>
        ${active.length > 1 ? `<button type="button" class="btn btn-quiet btn-sm" id="cc-cancel-all">${ic("x", "ic-sm")}<span>${L("لغو همه کدهای منتظر", "Cancel all waiting codes")}</span></button>` : ""}</div>
      ${active.length ? `<div class="table-card"><div class="table-scroll"><table class="table"><thead><tr><th>${L("نام", "Name")}</th><th>${L("گروه", "Group")}</th><th>${L("وضعیت", "Status")}</th><th>${L("ساخته", "Made")}</th><th>${L("مهلت باقی‌مانده", "Time left")}</th><th></th></tr></thead>
        <tbody>${active.map((r) => `<tr><td>${esc(r.name || "—")}</td><td class="small">${esc(r.group || "—")}</td><td>${stateChip(...ST.open)}</td>
          <td class="small nowrap">${esc(when(r.created_at))} · ${esc(r.created_by)}</td><td class="small nowrap">${esc(left(r.seconds_left))}<div class="muted">${esc(when(r.expires_at))}</div></td>
          <td><button type="button" class="btn btn-quiet btn-sm" data-cancel="${r.id}">${L("لغو", "Cancel")}</button></td></tr>`).join("")}</tbody></table></div></div>`
        : `<div class="card">${emptyState("key", L("هیچ کدی منتظر استفاده نیست", "No code is waiting to be used"), L("برای وصل کردن دستگاه تازه «افزودن دستگاه» را بزنید.", "Press “Add device” to connect a new device."))}</div>`}
      <div class="section-title" style="margin-top:20px">${L("تاریخچه کدها", "Code history")} <span class="muted">(${num(hist.length)})</span></div>
      ${hist.length ? `<div class="table-card"><div class="table-scroll"><table class="table"><thead><tr><th>${L("نام", "Name")}</th><th>${L("گروه", "Group")}</th><th>${L("نتیجه", "Result")}</th><th>${L("دستگاه یا توضیح", "Device or detail")}</th><th>${L("ساخته", "Made")}</th></tr></thead>
        <tbody>${hist.map((r) => `<tr><td>${esc(r.name || "—")}</td><td class="small">${esc(r.group || "—")}</td><td>${stateChip(...(ST[r.status] || ["", r.status]))}</td>
          <td>${outcome(r)}${late(r)}</td><td class="small nowrap">${esc(when(r.created_at))} · ${esc(r.created_by)}</td></tr>`).join("")}</tbody></table></div></div>`
        : `<div class="card">${emptyState("history", L("هنوز کدی استفاده، لغو یا منقضی نشده", "No code was used, cancelled or expired yet"))}</div>`}
      <p class="muted small">${L("خود کد فقط یک بار، همان موقع ساختن، نشان داده می‌شود؛ کنسول خود کد را نگه نمی‌دارد و فقط می‌تواند درستی آن را بررسی کند. هر کد فقط یک بار کار می‌کند؛ کدی که استفاده، لغو یا منقضی شد دیگر هیچ‌وقت کار نمی‌کند.", "The code itself is shown only once, when it is made; the console keeps only its hash. Each code works once; a used, cancelled or expired code never works again.")}</p>`;
    bindTabs(box, "devices");
    $("#dv-add", box).addEventListener("click", () => addDeviceSheet());
    $$("[data-code-dev]", box).forEach((b) => b.addEventListener("click", () => deviceSheet(Number(b.dataset.codeDev))));
    const ca = $("#cc-cancel-all", box);
    if (ca) ca.addEventListener("click", async () => {
      if (!(await confirmSheet({ title: L(`${num(active.length)} کد منتظر لغو شود؟`, `Cancel ${active.length} waiting codes?`), text: L("هیچ دستگاهی دیگر نمی‌تواند با این کدها وصل شود. دستگاه‌هایی که از قبل وصل‌اند عوض نمی‌شوند.", "No device can connect with these codes any more. Devices already connected do not change."), confirm: L("لغو همه", "Cancel all"), danger: true }))) return;
      try { const r = await api("/api/central/connect-codes/cancel-open", { method: "POST" }); toast(L(`${num(r.cancelled)} کد لغو شد.`, `${r.cancelled} code(s) cancelled.`), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
    });
    $$("[data-cancel]", box).forEach((b) => b.addEventListener("click", (e) => busy(e.currentTarget, L("در حال لغو…", "Cancelling…"), async () => {
      try { await api(`/api/central/connect-codes/${b.dataset.cancel}`, { method: "DELETE" }); toast(L("کد لغو شد.", "Code cancelled."), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
    })));
    return;
  }
  const removed = t.cur === "removed";
  const [all, groups] = await Promise.all([api(`/api/central/devices${removed ? "?include_removed=true" : ""}`), api("/api/central/groups")]);
  const f = S.cache.devF || { q: "", g: "" };
  const q = fold(f.q);
  const rows = all.filter((d) => (removed ? d.status !== "active" : true) && (!f.g || String(d.group_id || "") === f.g || (f.g === "none" && !d.group_id))
    && (!q || fold([d.name, d.hostname, d.last_ip, d.device_id, d.group].join(" ")).includes(q)));
  const stale = S.cache.staleHours || 48;
  box.innerHTML = `${head}${t.html}
    <div class="toolbar"><input class="input search" id="dv-q" placeholder="${L("نام، نشانی یا شماره دستگاه…", "Name, address or ID…")}" value="${esc(f.q)}" />
      ${removed ? "" : `<select class="select" id="dv-g" aria-label="${L("گروه", "Group")}"><option value="">${L("همه گروه‌ها", "All groups")}</option><option value="none" ${f.g === "none" ? "selected" : ""}>${L("بدون گروه", "No group")}</option>${groups.map((g) => `<option value="${g.id}" ${f.g === String(g.id) ? "selected" : ""}>${esc(g.name)}</option>`).join("")}</select>`}
      <span class="count">${L(`${num(rows.length)} دستگاه`, `${rows.length} devices`)}</span></div>
    ${rows.length ? `<div class="table-card"><div class="table-scroll"><table class="table">
      <thead><tr><th>${L("دستگاه", "Device")}</th><th>${L("وضعیت", "State")}</th><th>${L("گروه", "Group")}</th><th>${L("آنتی‌ویروس", "Antivirus")}</th><th>${L("تنظیمات گروه", "Profile")}</th><th>${L("نسخه", "Version")}</th><th>${L("آخرین ارتباط", "Last seen")}</th></tr></thead>
      <tbody>${rows.map((d) => `<tr class="clickable" data-dev="${d.id}">
        <td><div class="item-title">${d.attention !== "ok" && !removed ? ic(d.attention === "critical" ? "octagon" : "alert", "ic-sm") + " " : ""}${esc(d.name)}</div><div class="small muted">${esc([ROLE_NAMES()[d.role] || d.role, d.hostname, d.last_ip].filter(Boolean).join(" · "))}</div></td>
        <td>${deviceStateChip(d.state)}${d.ready === false ? " " + stateChip("err", L("آماده نیست", "Not ready")) : ""}</td>
        <td class="small">${esc(d.group || "—")}${d.group ? `<div>${lockdownChip(d.lockdown)}</div>` : ""}</td>
        <td class="small">${d.engines_enabled ? L(`${num(d.engines_healthy)} از ${num(d.engines_enabled)} آماده`, `${d.engines_healthy} of ${d.engines_enabled} healthy`) : "—"}${d.oldest_db_hours != null ? `<div class="${d.oldest_db_hours > stale ? "" : "muted"}">${L("بانک ویروس", "DB")}: ${ageText(d.oldest_db_hours)}</div>` : ""}</td>
        <td>${d.compliance.length ? stateChip("warn", L(`${num(d.compliance.length)} مورد متفاوت با گروه`, `${d.compliance.length} not compliant`)) : d.in_sync ? stateChip("ok", L("همگام", "In sync")) : stateChip("", L("در انتظار", "Pending"))}${d.overrides ? `<div>${stateChip("", L(`${num(d.overrides)} تنظیم مخصوص`, `${d.overrides} own setting(s)`))}</div>` : ""}</td>
        <td class="mono small">${esc(d.version || "—")}</td><td class="small nowrap">${esc(when(d.last_seen) || "—")}</td></tr>`).join("")}</tbody></table></div></div>`
      : `<div class="card">${emptyState("monitor", removed ? L("دستگاه حذف‌شده‌ای نیست", "No removed devices") : L("دستگاهی پیدا نشد", "No device found"), removed ? "" : L("«افزودن دستگاه» را بزنید.", "Press “Add device”."))}</div>`}`;
  bindTabs(box, "devices");
  $("#dv-add", box).addEventListener("click", () => addDeviceSheet());
  let tmr;
  $("#dv-q", box).addEventListener("input", (e) => { clearTimeout(tmr); tmr = setTimeout(() => { S.cache.devF = { ...f, q: e.target.value }; drawPage(); setTimeout(() => { const i = $("#dv-q"); if (i) { i.focus(); i.setSelectionRange(i.value.length, i.value.length); } }, 0); }, 350); });
  if ($("#dv-g", box)) $("#dv-g", box).addEventListener("change", (e) => { S.cache.devF = { ...f, g: e.target.value }; drawPage(); });
  $$("[data-dev]", box).forEach((tr) => tr.addEventListener("click", () => deviceSheet(Number(tr.dataset.dev))));
};

async function addDeviceSheet() {
  let groups = [];
  try { groups = await api("/api/central/groups"); } catch (err) { toast(err.message, "err"); return; }
  const s = sheet({
    title: L("افزودن دستگاه", "Add device"),
    sub: L("یک کد اتصال یک‌بارمصرف ساخته می‌شود. کد فقط همین یک بار نشان داده می‌شود.", "Makes a one-time connect code. The code is shown only this once."),
    body: `<div class="form-grid">
      ${field(L("نام دستگاه (اختیاری)", "Device name (optional)"), `<input class="input" id="ad-name" maxlength="128" placeholder="${L("مثلاً کیوسک لابی ساختمان ۲", "e.g. Building 2 lobby kiosk")}" />`, L("اگر خالی بماند، نامی که خود دستگاه دارد به کار می‌رود.", "Left empty, the device's own name is used."))}
      ${field(L("گروه", "Group"), `<select class="select" id="ad-group"><option value="">${L("بدون گروه (فقط زیر نظر)", "No group (monitoring only)")}</option>${groups.map((g) => `<option value="${g.id}">${esc(g.name)} · ${esc(LOCKDOWN()[g.lockdown][0])}</option>`).join("")}</select>`, L("تنظیمات و قفل این گروه بلافاصله بعد از اتصال روی دستگاه اعمال می‌شود.", "The group's settings profile and lockdown apply right after connecting."))}
      ${field(L("اعتبار کد", "Code valid for"), `<div class="input-row"><input class="input ltr" type="number" min="1" max="168" id="ad-hours" value="24" /><span class="input-suffix">${L("ساعت", "hours")}</span></div>`)}
    </div><div class="missing-line hidden" id="ad-err" role="alert"></div>`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button><button type="button" class="btn btn-primary" id="ad-make">${ic("key")}<span>${L("ساختن کد اتصال", "Make connect code")}</span></button>`,
  });
  $("#ad-make", s.el).addEventListener("click", (e) => busy(e.currentTarget, L("در حال ساختن…", "Making…"), async () => {
    try {
      const g = val("ad-group");
      const r = await api("/api/central/connect-codes", { method: "POST", json: { name: val("ad-name").trim(), group_id: g ? Number(g) : null, hours: intVal("ad-hours") || null } });
      s.close();
      connectCodeSheet(r);
      if (S.view === "admin" && ["devices", "overview"].includes(S.admin)) drawPage();
    } catch (ex) { const el = $("#ad-err", s.el); el.textContent = ex.message; el.classList.remove("hidden"); }
  }));
}
function connectCodeSheet(r) {
  const s = sheet({
    title: L("کد اتصال", "Connect code"), wide: true,
    sub: L(`تا ${when(r.expires_at)} و فقط یک بار کار می‌کند.`, `Works once, until ${when(r.expires_at)}.`),
    body: `<div class="path-box mono ltr" style="user-select:all;overflow-wrap:anywhere;font-size:14px" id="cc-text">${esc(r.connect_code)}</div>
      <ol class="totp-steps" style="margin-top:14px">
        <li>${L("در پنل مدیریت کیوسک (از روی صفحه خود کیوسک یا از رایانه‌ای در شبکه مدیریت) به «تنظیمات › کنسول مرکزی» بروید.", "On the kiosk's admin panel (its own screen or the management network) open “Settings › Central console”.")}</li>
        <li>${L("این کد را در کادر «کد اتصال» وارد کنید و «وصل شدن» را بزنید. یا روی خود دستگاه این دستور را اجرا کنید:", "Paste this code in “Connect code” and press “Connect”. Or on the device itself run:")} <span class="mono ltr">sudo kiosk-mav-ctl central-connect '…'</span></li>
        <li>${L("دستگاه چند ثانیه بعد در فهرست «دستگاه‌ها» دیده می‌شود.", "The device shows in “Devices” a few seconds later.")}</li>
      </ol>
      <div class="banner info">${ic("info")}<div class="b-body"><div class="b-text">${L(`دستگاه باید به ${r.address}:${r.port} دسترسی داشته باشد. بخش آخر کد، اثر انگشت گواهی همین کنسول است؛ پس دستگاه فقط به همین کنسول وصل می‌شود، نه به سرور دیگری که خودش را جای آن جا بزند.`, `The device must reach ${r.address}:${r.port}. The end of the code is this console's certificate fingerprint; the device connects only to a console with that certificate.`)}</div></div></div>`,
    foot: `<button type="button" class="btn btn-secondary" id="cc-copy">${ic("copy")}<span>${L("کپی", "Copy")}</span></button><button type="button" class="btn btn-primary" data-close>${L("تمام", "Done")}</button>`,
  });
  $("#cc-copy", s.el).addEventListener("click", () => copyText(r.connect_code));
}

/* 2.8.7: every device has its own page (it was a pop-up sheet). deviceSheet(id) is kept as the name every caller
 * uses (overview, alerts, connect codes, search) and now opens the page. */
function deviceSheet(id) {
  S.cache.devicePk = Number(id);
  if (S.admin !== "device") S.cache.deviceFrom = S.view === "admin" ? S.admin : "devices";
  openPage("device");
}
const SETTING_SOURCE = () => ({
  group: ["tint", L("از گروه", "From the group")], device: ["warn", L("مخصوص این دستگاه", "Set on this device")],
  local: ["off", L("محلی (کنسول کاری ندارد)", "Local (not managed)")], none: ["", L("مدیریت نمی‌شود", "Not managed")],
});
function settingValueText(r, v) {
  if (v === null || v === undefined) return "—";
  if (r.type === "bool") return v ? L("روشن", "On") : L("خاموش", "Off");
  if (r.type === "choice") { const c = (r.choices || []).find((x) => x.value === v); return c ? L(c.fa, c.en) : String(v); }
  if (r.type === "networks") return (v || []).filter((n) => !["127.0.0.0/8", "::1/128"].includes(n)).join(", ") || L("فقط صفحه خود دستگاه", "Only the device's own screen");
  return String(v);
}
PAGES.device = async (box) => {
  const id = S.cache.devicePk;
  if (!id) { openPage("devices"); return; }
  const [d, groups] = await Promise.all([api(`/api/central/devices/${id}`), api("/api/central/groups")]);
  const f = d.facts || {};
  const active = d.status === "active";
  const engines = f.engines || [];
  const SRC = { central: L("از کنسول", "from the console"), mirror: L("آینه سازمان", "company mirror"), internet: L("اینترنت", "internet"), offline: L("دستی", "manual") };
  const back = S.cache.deviceFrom && S.cache.deviceFrom !== "device" ? S.cache.deviceFrom : "devices";
  const t = tabs("device", [["summary", L("خلاصه", "Summary")], ["settings", L(`تنظیمات${d.overrides ? ` (${num(d.overrides)} مخصوص)` : ""}`, `Settings${d.overrides ? ` (${d.overrides} own)` : ""}`)], ["engines", L("آنتی‌ویروس‌ها", "Antivirus")], ["alerts", L(`هشدارها${d.alerts ? ` (${num(d.alerts)})` : ""}`, `Alerts${d.alerts ? ` (${d.alerts})` : ""}`)], ["events", L("رویدادها", "Events")], ...(d.role === "kiosk" ? [["transfers", L("انتقال‌ها", "Transfers")]] : []), ...(active ? [["support", L(`پشتیبانی${(d.facts || {}).support_open ? ` (${num(d.facts.support_open)})` : ""}`, `Support${(d.facts || {}).support_open ? ` (${d.facts.support_open})` : ""}`)]] : [])]);
  const head = `<div style="margin-bottom:8px"><button type="button" class="btn btn-quiet btn-sm" id="dp-back">${ic("chev-right", "ic-sm flip")}<span>${L("بازگشت", "Back")}</span></button></div>
    ${pageHead(`${esc(d.name)}`, `${deviceStateChip(d.state)} ${lockdownChip(d.lockdown)} <span class="muted small">${esc([ROLE_NAMES()[d.role] || d.role, d.group ? L(`گروه «${d.group}»`, `group “${d.group}”`) : L("بدون گروه", "no group"), d.hostname, d.last_ip].filter(Boolean).join(" · "))}</span>`,
      active ? `<button type="button" class="btn btn-secondary" id="dp-sec">${ic("shield-alert")}<span>${L("ایمن‌سازی و آسیب‌پذیری‌ها", "Hardening and vulnerabilities")}</span></button><button type="button" class="btn btn-secondary" id="dp-more">${L("کارهای بیشتر", "More")}${ic("chev-down", "ic-sm")}</button>`
        : `<button type="button" class="btn btn-danger" id="dp-delete">${ic("trash")}<span>${L("پاک کردن سوابق", "Delete the record")}</span></button>`)}`;
  const banners = `${d.ready === false ? `<div class="banner err">${ic("octagon")}<div class="b-body"><div class="b-title">${L("دستگاه آماده کار نیست", "The device is not ready")}</div><div class="b-text">${esc((d.problems || []).map((k) => (HEALTH()[k] || [k])[0]).join(L("، ", ", ")))}</div></div></div>` : ""}
    ${d.override_until ? `<div class="banner warn">${ic("unlock")}<div class="b-body"><div class="b-title">${L("پنل دستگاه با کد اضطراری باز است", "The device panel is open with an emergency code")}</div><div class="b-text">${L(`تا ${when(d.override_until)}`, `until ${when(d.override_until)}`)}</div></div></div>` : ""}
    ${!active ? `<div class="banner info">${ic("info")}<div class="b-body"><div class="b-title">${L("این دستگاه از کنسول حذف شده است", "This device was removed from the console")}</div><div class="b-text">${L("فقط سوابقش مانده است. برای مدیریت دوباره، دستگاه را با کد اتصال تازه وصل کنید.", "Only its records are left. To manage it again, connect it with a new connect code.")}</div></div></div>` : ""}`;
  let body = "";
  let extra = null;
  if (t.cur === "summary") {
    body = `${d.compliance.length ? `<div class="banner warn">${ic("alert")}<div class="b-body"><div class="b-title">${L("متفاوت با تنظیمات کنسول", "Not compliant with the console's settings")}</div>
        <div class="b-text">${L("روی خود دستگاه عوض شده‌اند:", "Changed on the device itself:")}</div>
        <ul class="plain-list small">${d.compliance.map((c) => `<li><b>${esc(managedName(c.key, d.compliance_labels?.[S.lang]))}</b>: ${L("روی دستگاه", "on the device")} «${esc(plainValue(c.device))}» · ${L("در کنسول", "on the console")} «${esc(plainValue(c.profile))}»</li>`).join("")}</ul>
        ${active ? `<button type="button" class="btn btn-secondary btn-sm" id="dp-reapply2">${ic("undo", "ic-sm")}<span>${L("برگرداندن به تنظیمات کنسول", "Put back to the console's settings")}</span></button>` : ""}</div></div>` : ""}
      <div class="cols">
        <div class="card"><div class="section-title" style="margin-top:0">${L("مشخصات", "Details")}</div>
          <div class="form-grid">
            ${field(L("نام", "Name"), `<input class="input" id="ds-name" maxlength="128" value="${esc(d.name)}" ${active ? "" : "disabled"} />`)}
            ${field(L("گروه", "Group"), `<select class="select" id="ds-group" ${active ? "" : "disabled"}><option value="">${L("بدون گروه (فقط زیر نظر)", "No group (monitoring only)")}</option>${groups.map((g) => `<option value="${g.id}" ${g.id === d.group_id ? "selected" : ""}>${esc(g.name)} · ${esc(LOCKDOWN()[g.lockdown][0])}</option>`).join("")}</select>`, d.overrides ? L("تنظیم‌های مخصوص این دستگاه با عوض شدن گروه هم می‌مانند.", "This device's own settings stay when the group changes.") : "")}
            <div class="span-2">${field(L("یادداشت", "Notes"), `<input class="input" id="ds-notes" maxlength="512" value="${esc(d.notes || "")}" ${active ? "" : "disabled"} />`)}</div>
          </div>
          ${active ? `<div class="row" style="justify-content:flex-end;margin-top:8px"><button type="button" class="btn btn-primary" id="ds-save">${L("ذخیره", "Save")}</button></div>` : ""}</div>
        <div class="card"><div class="section-title" style="margin-top:0">${L("وضعیت", "Status")}</div><dl class="kv">
          <dt>${L("نام دستگاه در شبکه", "Host name")}</dt><dd class="mono">${esc(d.hostname || "—")}</dd>
          <dt>${L("نشانی", "Address")}</dt><dd class="mono">${esc(d.last_ip || "—")}</dd>
          <dt>${L("نسخه", "Version")}</dt><dd class="mono">${esc(d.version || "—")}</dd>
          <dt>${L("آخرین ارتباط", "Last seen")}</dt><dd>${esc(when(d.last_seen) || "—")}</dd>
          <dt>${L("وصل شده", "Connected")}</dt><dd>${esc(when(d.enrolled_at))}</dd>
          <dt>${L("تنظیمات کنسول", "Console settings")}</dt><dd>${d.in_sync ? stateChip("ok", L("همگام", "In sync")) : stateChip("", L("در انتظار ارتباط بعدی", "Waiting for the next check-in"))} <span class="muted small mono">#${num(d.applied_serial)} / #${num(d.desired_serial)}</span></dd>
          <dt>${L("گواهی تا", "Certificate until")}</dt><dd>${esc(when(d.cert_not_after) || "—")}</dd>
          <dt>${L("۲۴ ساعت گذشته", "Last 24 hours")}</dt><dd>${L(`${num(d.transfers_24h)} انتقال · ${num(d.threats_24h)} فایل خطرناک`, `${d.transfers_24h} transfers · ${d.threats_24h} threats`)}</dd>
          <dt>${L("آنتی‌ویروس", "Antivirus")}</dt><dd>${d.engines_enabled ? L(`${num(d.engines_healthy)} از ${num(d.engines_enabled)} آماده`, `${d.engines_healthy} of ${d.engines_enabled} healthy`) : "—"}</dd>
          <dt>${L("شناسه", "ID")}</dt><dd class="mono small">${esc(d.device_id)}</dd>
        </dl></div>
      </div>`;
  } else if (t.cur === "settings") {
    body = await deviceSettingsHtml(d);
  } else if (t.cur === "events" || t.cur === "transfers" || t.cur === "support") {
    extra = t.cur === "events" ? eventsBlock(id) : t.cur === "support" ? await deviceSupportBlock(box, d) : transfersBlock(id);
    body = extra.html;
  } else if (t.cur === "engines") {
    body = engines.length ? `<div class="group">${engines.map((e) => `<div class="item"><span class="item-icon ${!e.enabled ? "neutral" : healthKind(e.health) || "neutral"}">${ic("bug", "ic-sm")}</span>
        <div class="grow"><div class="item-title">${esc(e.name)} ${e.required ? stateChip("tint", L("الزامی", "Required")) : stateChip("", L("مشورتی", "Advisory"))}</div>
        <div class="item-sub">${esc([e.type, e.db_version, e.db_age_hours != null ? L(`بانک ویروس مال ${ageText(e.db_age_hours)} پیش`, `database ${ageText(e.db_age_hours)} old`) : "", SRC[e.update_source] || e.update_source].filter(Boolean).join(" · "))}</div>
        ${e.runtime ? `<div class="item-sub">${esc([RUNTIME_LABEL()[e.runtime] || e.runtime, e.engine_version].filter(Boolean).join(" · "))}${e.digest ? ` · <span class="mono" title="${esc(e.digest)}">${esc(shortDigest(e.digest))}</span>` : ""}</div>` : ""}</div>
        <span class="item-end">${e.enabled ? stateChip(healthKind(e.health), healthLabel(e.health)) : stateChip("off", L("خاموش", "Off"))}</span></div>`).join("")}</div>
      <p class="muted small">${L("آنتی‌ویروس‌ها روی خود دستگاه تنظیم می‌شوند (پنل مدیریت دستگاه › آنتی‌ویروس‌ها)؛ اینجا آخرین وضعیتی است که دستگاه گزارش کرده.", "Engines are set up on the device itself (device admin panel › Antivirus engines); this is what the device last reported.")}</p>`
      : `<div class="card">${emptyState("bug", L("دستگاه آنتی‌ویروسی گزارش نکرده است", "The device reported no antivirus engine"))}</div>`;
  } else {
    body = d.alert_list.length ? `<div class="group">${d.alert_list.map((a) => { const [tt, sub] = alertText(a); const [k, l] = SEV()[a.severity] || ["", a.severity]; return `<div class="item"><span class="item-icon ${a.status === "resolved" ? "neutral" : k || "neutral"}">${ic("bell", "ic-sm")}</span>
        <div class="grow"><div class="item-title">${esc(tt)}</div><div class="item-sub">${esc([sub, when(a.opened_at), a.status === "resolved" ? L("برطرف شد", "resolved") : a.status === "acknowledged" ? L("دیده شد", "acknowledged") : ""].filter(Boolean).join(" · "))}</div></div><span class="item-end">${stateChip(a.status === "resolved" ? "off" : k, l)}</span></div>`; }).join("")}</div>`
      : `<div class="card">${emptyState("bell", L("هشداری ثبت نشده است", "No alerts"))}</div>`;
  }
  box.innerHTML = `${head}<div class="stack">${banners}${t.html}${body}</div>`;
  bindTabs(box, "device");
  $("#dp-back", box).addEventListener("click", () => { S.cache.deviceFrom = null; openPage(back); });
  const reapply = (btn) => busy(btn, L("در حال ارسال…", "Sending…"), async () => {
    try { await api(`/api/central/devices/${id}/reapply`, { method: "POST" }); toast(L("دفعه بعد که دستگاه به کنسول وصل شود، تنظیمات کنسول دوباره روی آن اعمال می‌شود.", "The console's settings are applied again at the device's next check-in."), "ok"); } catch (err) { toast(err.message, "err"); }
  });
  if ($("#dp-reapply2", box)) $("#dp-reapply2", box).addEventListener("click", (e) => reapply(e.currentTarget));
  if ($("#dp-sec", box)) $("#dp-sec", box).addEventListener("click", () => securitySheet(id));
  if ($("#ds-save", box)) $("#ds-save", box).addEventListener("click", (e) => busy(e.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
    const g = val("ds-group");
    try {
      await api(`/api/central/devices/${id}`, { method: "PUT", json: { name: val("ds-name").trim() || d.name, notes: val("ds-notes").trim(), group_id: g ? Number(g) : null, clear_group: !g } });
      toast(L("ذخیره شد. دفعه بعد که دستگاه به کنسول وصل شود، تنظیمات تازه را می‌گیرد.", "Saved. The device takes the new settings at its next check-in."), "ok"); drawPage();
    } catch (err) { toast(err.message, "err"); }
  }));
  if (t.cur === "settings") bindDeviceSettings(box, d);
  if (extra) extra.bind();
  if ($("#dp-more", box)) $("#dp-more", box).addEventListener("click", (e) => menu(e.currentTarget, [
    { label: L("ارتباط همین حالا", "Check in now"), icon: "refresh", run: () => checkinNow(id) },
    { label: L("شروع جلسه از راه دور…", "Start a remote session…"), icon: "monitor", run: () => consoleRemoteSheet({ id, name: d.name, address: d.last_ip }, null) },
    d.last_ip ? { label: L("باز کردن پنل دستگاه", "Open the device panel"), icon: "link", run: () => window.open(devicePanelUrl(d.last_ip, "#support"), "_blank", "noopener") } : null,
    "-",
    { label: L("اعمال دوباره تنظیمات کنسول", "Apply the console's settings again"), icon: "refresh", run: () => reapply(null) },
    { label: L("کد اضطراری برای این دستگاه", "Emergency code for this device"), icon: "unlock", run: () => emergencySheet(d) },
    "-",
    { label: L("حذف از کنسول", "Remove from the console"), icon: "trash", danger: true, run: async () => {
      if (!(await confirmSheet({ title: L(`«${d.name}» از کنسول حذف شود؟`, `Remove “${d.name}” from the console?`), danger: true, confirm: L("حذف", "Remove"),
        text: L("دستگاه از کنسول جدا می‌شود و دوباره مستقل کار می‌کند: دفعه بعد که به کنسول وصل شود، قفلش باز می‌شود و تنظیماتش همان‌طور که هست می‌ماند. از آن به بعد کنسول آن را نمی‌پذیرد؛ برای وصل کردن دوباره، کد اتصال تازه لازم است.", "Like removing a host from vCenter: at its next check-in the device becomes fully local, its lockdown ends and its settings stay as they are. Its certificate is no longer accepted. Connecting again needs a new connect code.") }))) return;
      try { await api(`/api/central/devices/${id}/remove`, { method: "POST" }); toast(L("دستگاه حذف شد.", "Device removed."), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
    } },
  ]));
  if ($("#dp-delete", box)) $("#dp-delete", box).addEventListener("click", async () => {
    if (!(await confirmSheet({ title: L("سابقه این دستگاه پاک شود؟", "Delete this device's record?"), danger: true, confirm: L("پاک کردن", "Delete"), text: L("هشدارها و سابقه ارتباط‌هایش هم پاک می‌شوند. رویدادهای سیستم دست نمی‌خورند.", "Its alerts and check-in history are deleted too. System events stay.") }))) return;
    try { await api(`/api/central/devices/${id}`, { method: "DELETE" }); toast(L("پاک شد.", "Deleted."), "ok"); S.cache.deviceFrom = null; openPage("devices"); } catch (err) { toast(err.message, "err"); }
  });
};

/* 2.8.7: the Settings tab: every setting the console can manage, with where its value comes from. A setting that
 * comes from the group can be changed for this device only (inheritance broken, asked first), made local, or put
 * back to the group ("Use the group's value"). */
async function deviceSettingsHtml(d) {
  const v = await api(`/api/central/devices/${d.id}/settings`);
  S.cache.devSettings = v;
  const SRCN = SETTING_SOURCE();
  const SEC = { mgmt: L("مدیریت دستگاه", "Device management"), ...PROFILE_SECTIONS() };
  const bySec = {};
  v.rows.forEach((r) => { (bySec[r.section] = bySec[r.section] || []).push(r); });
  const filt = S.cache.devSetF || "all";
  const show = (r) => filt === "all" || (filt === "managed" ? r.source !== "none" : filt === "own" ? ["device", "local"].includes(r.source) : true);
  const active = d.status === "active";
  return `<div class="banner info">${ic("info")}<div class="b-body"><div class="b-text">${v.group ? L(`این دستگاه تنظیمات گروه «${v.group}» را به ارث می‌برد. هر تنظیم را می‌توانید فقط برای همین دستگاه عوض کنید؛ آن تنظیم دیگر از گروه پیروی نمی‌کند تا وقتی «برگشت به مقدار گروه» را بزنید.`, `This device inherits the settings of group “${v.group}”. You can change any setting for this device only; that setting then stops following the group until you choose “Use the group's value”.`) : L("این دستگاه گروه ندارد؛ فقط تنظیم‌هایی که اینجا برایش تعیین کنید از کنسول می‌آید.", "This device has no group; only the settings you set here come from the console.")}</div></div></div>
    <div class="toolbar"><div class="seg" role="radiogroup" id="dsf">${[["all", L("همه", "All")], ["managed", L("مدیریت‌شده", "Managed")], ["own", L(`مخصوص این دستگاه (${num(v.counts.device + v.counts.local)})`, `This device only (${v.counts.device + v.counts.local})`)]].map(([k, l]) => `<button type="button" role="radio" data-dsf="${k}" aria-checked="${filt === k}">${l}</button>`).join("")}</div>
      <span class="count">${L(`${num(v.counts.group)} از گروه · ${num(v.counts.device)} مخصوص · ${num(v.counts.local)} محلی`, `${v.counts.group} from the group · ${v.counts.device} own · ${v.counts.local} local`)}</span>
      ${active && v.counts.device + v.counts.local ? `<button type="button" class="btn btn-quiet btn-sm" id="ds-reset">${ic("undo", "ic-sm")}<span>${L("برگرداندن همه به گروه", "All back to the group")}</span></button>` : ""}</div>
    ${!v.in_sync ? `<p class="muted small">${ic("refresh", "ic-sm")} ${L("تغییرها دفعه بعد که دستگاه به کنسول وصل شود (حداکثر چند دقیقه) روی آن اعمال می‌شوند.", "Changes reach the device at its next check-in (a few minutes at most).")}</p>` : ""}
    ${Object.entries(bySec).map(([sec, rows]) => { const vis = rows.filter(show); if (!vis.length) return ""; return `<div class="section-title">${esc(SEC[sec] || sec)}</div>
      <div class="table-card"><div class="table-scroll"><table class="table"><thead><tr><th>${L("تنظیم", "Setting")}</th><th>${L("مقدار روی این دستگاه", "Value on this device")}</th><th>${L("منبع", "Source")}</th><th></th></tr></thead><tbody>
      ${vis.map((r) => { const [k, l] = SRCN[r.source]; const cmp = (v.compliance || []).find((c) => c.key === r.id); return `<tr>
        <td><div class="item-title">${esc(L(r.fa, r.en))}</div>${r.hint_fa ? `<div class="small muted">${esc(L(r.hint_fa, r.hint_en))}</div>` : ""}</td>
        <td class="small">${r.source === "local" || r.source === "none" ? `<span class="muted">${L("هرچه روی خود دستگاه تنظیم شده", "Whatever is set on the device")}</span>` : esc(settingValueText(r, r.value))}
          ${r.source === "device" && r.group_manages ? `<div class="muted">${L("در گروه", "In the group")}: ${esc(settingValueText(r, r.group_value))}</div>` : ""}
          ${r.source === "local" && r.group_manages ? `<div class="muted">${L("در گروه", "In the group")}: ${esc(settingValueText(r, r.group_value))}</div>` : ""}
          ${cmp ? `<div style="color:var(--warn)">${ic("alert", "ic-sm")} ${L("روی دستگاه عوض شده", "Changed on the device")}: ${esc(settingValueText(r, cmp.device))}</div>` : ""}</td>
        <td>${stateChip(k, r.source === "group" ? L(`از گروه «${v.group}»`, `From group “${v.group}”`) : l)}</td>
        <td class="nowrap">${active ? `<button type="button" class="btn btn-secondary btn-sm" data-ds-edit="${esc(r.id)}">${L("تغییر…", "Change…")}</button>
          ${["device", "local"].includes(r.source) ? `<button type="button" class="btn btn-quiet btn-sm" data-ds-inherit="${esc(r.id)}">${ic("undo", "ic-sm")}<span>${r.group_manages ? L("برگشت به مقدار گروه", "Use the group's value") : L("حذف تنظیم مخصوص", "Remove own setting")}</span></button>` : ""}` : ""}</td></tr>`; }).join("")}
      </tbody></table></div></div>`; }).join("")}`;
}
function bindDeviceSettings(box, d) {
  const v = S.cache.devSettings;
  $$("[data-dsf]", box).forEach((b) => b.addEventListener("click", () => { S.cache.devSetF = b.dataset.dsf; drawPage(); }));
  const put = async (body, msg) => {
    try { await api(`/api/central/devices/${d.id}/settings`, { method: "PUT", json: body }); toast(msg, "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
  };
  $$("[data-ds-inherit]", box).forEach((b) => b.addEventListener("click", () => {
    const r = v.rows.find((x) => x.id === b.dataset.dsInherit);
    put({ key: r.id, mode: "inherit" }, r.group_manages ? L("این تنظیم دوباره از گروه پیروی می‌کند.", "This setting follows the group again.") : L("تنظیم مخصوص حذف شد.", "Own setting removed."));
  }));
  const reset = $("#ds-reset", box);
  if (reset) reset.addEventListener("click", async () => {
    if (!(await confirmSheet({ title: L("همه تنظیم‌های مخصوص این دستگاه حذف شود؟", "Remove all of this device's own settings?"), confirm: L("برگرداندن همه", "Put all back"),
      text: L(`${num(v.counts.device + v.counts.local)} تنظیم دوباره از گروه پیروی می‌کند (یا اگر گروه آن را مدیریت نمی‌کند، محلی می‌شود).`, `${v.counts.device + v.counts.local} setting(s) follow the group again (or become local where the group does not manage them).`) }))) return;
    try { const r = await api(`/api/central/devices/${d.id}/settings/reset`, { method: "POST" }); toast(L(`${num(r.removed)} تنظیم به گروه برگشت.`, `${r.removed} setting(s) back to the group.`), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
  });
  $$("[data-ds-edit]", box).forEach((b) => b.addEventListener("click", async () => {
    const r = v.rows.find((x) => x.id === b.dataset.dsEdit);
    // breaking the inheritance is asked first, like ESET PROTECT / KSC
    if (r.source === "group" && !(await confirmSheet({ title: L("این تنظیم فقط برای همین دستگاه عوض شود؟", "Change this setting for this device only?"), confirm: L("بله، فقط برای این دستگاه", "Yes, this device only"),
      text: L(`«${L(r.fa, r.en)}» از گروه «${v.group}» می‌آید. اگر اینجا عوضش کنید، این تنظیم روی این دستگاه دیگر از گروه پیروی نمی‌کند (ارث‌بری برای همین یک تنظیم قطع می‌شود) و تغییرهای بعدی گروه به آن نمی‌رسد. هر وقت خواستید با «برگشت به مقدار گروه» برش گردانید.`, `“${L(r.fa, r.en)}” comes from group “${v.group}”. If you change it here, this setting on this device stops following the group (inheritance is broken for this one setting) and later group changes do not reach it. Choose “Use the group's value” any time to undo.`) }))) return;
    deviceSettingSheet(d, r, v.group, put);
  }));
}
function deviceSettingSheet(d, r, groupName, put) {
  const cur = r.source === "device" ? r.value : r.source === "group" ? r.group_value : r.default;
  const f = { ...r, section: "ds", key: "val" };
  const canLocal = r.section !== "mgmt";
  const s = sheet({
    title: L(r.fa, r.en), sub: esc(d.name),
    body: `<div class="choices" role="radiogroup" id="dss-mode">
        <button type="button" class="choice" role="radio" data-dsm="value" aria-checked="${r.source !== "local"}"><span class="c-icon">${ic("sliders")}</span><span><span class="c-title">${L("مقدار مخصوص این دستگاه", "A value for this device")}</span><span class="c-text" style="display:block">${L("کنسول این مقدار را روی دستگاه اعمال و نگه می‌دارد، هرچه در گروه باشد.", "The console applies and keeps this value on the device, whatever the group says.")}</span></span></button>
        ${canLocal ? `<button type="button" class="choice" role="radio" data-dsm="local" aria-checked="${r.source === "local"}"><span class="c-icon">${ic("unlock")}</span><span><span class="c-title">${L("محلی: کنسول کاری نداشته باشد", "Local: not managed")}</span><span class="c-text" style="display:block">${L("این تنظیم روی این دستگاه مدیریت نمی‌شود و مدیر خود دستگاه تعیینش می‌کند (اگر قفل دستگاه اجازه بدهد).", "This setting is not managed on this device; the device's own administrator sets it (if the device's lockdown allows).")}</span></span></button>` : ""}
      </div>
      <div id="dss-val" style="margin-top:14px">${field(L("مقدار", "Value"), profileInput(f, cur, true), r.group_manages ? L(`مقدار گروه «${groupName}»: ${settingValueText(r, r.group_value)}`, `Group “${groupName}” value: ${settingValueText(r, r.group_value)}`) : "")}</div>
      <div class="missing-line hidden" id="dss-err" role="alert"></div>`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button><button type="button" class="btn btn-primary" id="dss-save">${L("ذخیره برای این دستگاه", "Save for this device")}</button>`,
  });
  const mode = () => ($$("[data-dsm]", s.el).find((x) => x.getAttribute("aria-checked") === "true") || {}).dataset?.dsm || "value";
  const sync = () => { $("#dss-val", s.el).classList.toggle("hidden", mode() !== "value"); };
  $$("[data-dsm]", s.el).forEach((b) => b.addEventListener("click", () => { $$("[data-dsm]", s.el).forEach((x) => x.setAttribute("aria-checked", String(x === b))); sync(); }));
  sync();
  $("#dss-save", s.el).addEventListener("click", (e) => busy(e.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
    const m = mode();
    const body = m === "local" ? { key: r.id, mode: "local" } : { key: r.id, mode: "value", value: readProfileInput(f) };
    s.close();
    await put(body, m === "local" ? L("این تنظیم روی این دستگاه محلی شد.", "This setting is now local on this device.") : L("مقدار مخصوص این دستگاه ذخیره شد.", "This device's own value was saved."));
  }));
}

/* Emergency code: the device shows an 8-character request code (it works with no network); the console
 * answers it for this device only. Unlock opens the device's admin panel for N hours; disconnect makes the
 * device leave the console (fully local). Every answer is audited as CRITICAL with the reason. */
function emergencySheet(d) {
  const s = sheet({
    title: L("کد اضطراری", "Emergency code"),
    sub: esc(d.name),
    body: `<p class="muted">${L("روی دستگاه، در صفحه قفل یا در «تنظیمات › کنسول مرکزی»، «گرفتن کد درخواست» را بزنید و کد ۸ حرفی‌ای را که نشان می‌دهد اینجا بنویسید. کد پاسخی که می‌گیرید فقط برای همین دستگاه و همین درخواست کار می‌کند، و دستگاه برای آن لازم نیست به شبکه وصل باشد (مثلاً می‌شود کد را تلفنی خواند).", "On the device, on its lock screen or under “Settings › Central console”, press “Get a request code”. Type the 8-character code it shows here. The answer works only for this device and this request, and the device needs no network for it.")}</p>
      <div class="form-grid">
        ${field(L("کد درخواست دستگاه", "The device's request code"), `<input class="input input-lg ltr mono" id="em-req" maxlength="12" autocomplete="off" autocapitalize="characters" spellcheck="false" placeholder="XXXX-XXXX" />`)}
        ${field(L("کار", "Action"), `<div class="seg" role="radiogroup" id="em-act"><button type="button" role="radio" data-act="unlock" aria-checked="true">${L("باز کردن پنل", "Open the panel")}</button><button type="button" role="radio" data-act="disconnect" aria-checked="false">${L("جدا کردن از کنسول", "Disconnect")}</button></div>`)}
        <div id="em-hours-f">${field(L("مدت باز ماندن", "Open for"), `<div class="input-row"><input class="input ltr" type="number" min="1" max="24" id="em-hours" value="2" /><span class="input-suffix">${L("ساعت", "hours")}</span></div>`, L("۱ تا ۲۴ ساعت. روی خود دستگاه هم می‌شود زودتر بستش.", "1 to 24 hours. It can be closed earlier on the device."))}</div>
        <div class="span-2">${field(L("دلیل (در رویدادها ثبت می‌شود)", "Reason (recorded in the events)"), `<input class="input" id="em-reason" maxlength="300" placeholder="${L("مثلاً: قطع شبکه ساختمان ۲، درخواست شماره ۱۲۳۴", "e.g. building 2 network outage, ticket 1234")}" />`)}</div>
      </div>
      <div class="missing-line hidden" id="em-err" role="alert"></div>
      <div id="em-out"></div>`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("بستن", "Close")}</button><button type="button" class="btn btn-primary" id="em-go">${ic("key")}<span>${L("ساختن کد پاسخ", "Make the answer code")}</span></button>`,
  });
  let act = "unlock";
  $$("[data-act]", s.el).forEach((b) => b.addEventListener("click", () => { act = b.dataset.act; $$("[data-act]", s.el).forEach((x) => x.setAttribute("aria-checked", String(x === b))); $("#em-hours-f", s.el).hidden = act !== "unlock"; }));
  $("#em-go", s.el).addEventListener("click", (e) => busy(e.currentTarget, L("در حال ساختن…", "Making…"), async () => {
    const err = $("#em-err", s.el);
    const reason = val("em-reason").trim();
    if (reason.length < 3) { err.textContent = L("دلیل را بنویسید.", "Write the reason."); err.classList.remove("hidden"); return; }
    try {
      const r = await api(`/api/central/devices/${d.id}/emergency`, { method: "POST", json: { request_code: val("em-req").trim(), action: act, hours: intVal("em-hours") || 2, reason } });
      err.classList.add("hidden");
      $("#em-out", s.el).innerHTML = `<div class="banner warn">${ic("unlock")}<div class="b-body"><div class="b-title">${r.action === "unlock" ? L(`کد پاسخ (باز کردن پنل برای ${num(r.hours)} ساعت)`, `Answer code (open the panel for ${r.hours} h)`) : L("کد پاسخ (جدا کردن از کنسول)", "Answer code (disconnect)")}</div>
        <div class="path-box mono ltr" style="font-size:20px;letter-spacing:2px;user-select:all;margin-top:8px">${esc(r.answer)}</div>
        <div class="b-text">${L("این کد را روی دستگاه بنویسید. تا ۳۰ دقیقه بعد از ساخته شدن کد درخواست کار می‌کند.", "Type this code on the device. It works until 30 minutes after the request code was made.")}</div></div></div>`;
    } catch (ex) { err.textContent = ex.message; err.classList.remove("hidden"); }
  }));
}

/* ---------------------------------------------------------------- central: groups and settings profiles */
const PROFILE_SECTIONS = () => ({
  policy: L("تنظیمات بررسی", "Scan policy"), auth: L("ورود و نشست", "Sign-in and sessions"), siem: L("ارسال رویدادها (SIEM)", "Event forwarding (SIEM)"),
  ui: L("ظاهر", "Look"), branding: L("ظاهر سازمان", "Branding"), remote_support: L("پشتیبانی", "Support"), system_console: L("سیستم و شبکه", "System & network"),
});
PAGES.groups = async (box) => {
  const groups = await api("/api/central/groups");
  box.innerHTML = `${pageHead(L("گروه‌ها و تنظیماتشان", "Groups & profiles"), L("هر گروه مجموعه‌ای از تنظیمات دارد که روی همه دستگاه‌هایش اعمال می‌شود، و می‌تواند قفل هم داشته باشد تا کسی روی خود دستگاه‌ها آن تنظیمات را عوض نکند.", "Each group has a settings profile applied to all its devices, and an optional lockdown level (like ESXi lockdown)."),
    `<button type="button" class="btn btn-primary" id="gr-add">${ic("plus")}<span>${L("گروه تازه", "New group")}</span></button>`)}
    ${groups.length ? `<div class="group">${groups.map((g) => `<button type="button" class="item" data-g="${g.id}"><span class="item-icon">${ic(g.lockdown === "off" ? "sliders" : "lock", "ic-sm")}</span>
      <div class="grow"><div class="item-title">${esc(g.name)}</div><div class="item-sub">${esc([L(`${num(g.devices)} دستگاه`, `${g.devices} device(s)`), L(`${num(g.managed.length)} تنظیم از کنسول`, `${g.managed.length} managed setting(s)`), g.av_central_updates ? L("به‌روزرسانی آنتی‌ویروس از کنسول", "antivirus updates from the console") : "", setupTotal(g.shared) ? L(`${num(setupTotal(g.shared))} مورد مشترک`, `${setupTotal(g.shared)} shared item(s)`) : "", (g.devices_with_own_settings || []).length ? L(`${num(g.devices_with_own_settings.length)} دستگاه با تنظیم مخصوص`, `${g.devices_with_own_settings.length} device(s) with own settings`) : "", g.description].filter(Boolean).join(" · "))}</div></div>
      <span class="item-end">${lockdownChip(g.lockdown)}${ic("chev-left", "flip faint")}</span></button>`).join("")}</div>`
      : `<div class="card">${emptyState("sliders", L("هنوز گروهی نیست", "No group yet"), L("دستگاهی که گروه ندارد فقط زیر نظر است و هیچ تنظیمی از کنسول نمی‌گیرد.", "A device without a group is only monitored and takes no settings from the console."))}</div>`}
    <div class="banner info" style="margin-top:16px">${ic("info")}<div class="b-body"><div class="b-text">${L("این تنظیم‌ها عمداً روی خود هر دستگاه می‌مانند و کنسول نمی‌تواند عوضشان کند: اتصال Active Directory و SSO، ورود اضطراری مدیر محلی، تغییر شبکه از راه دور، مشخصات آنتی‌ویروس‌ها، نقش‌ها و مقصدها.", "What a profile can never change stays local on purpose: Active Directory and SSO wiring, the local admin's break-glass sign-in, remote network changes, the antivirus engines' details, roles and destinations.")}</div></div></div>`;
  $("#gr-add", box).addEventListener("click", () => groupSheet(null));
  $$("[data-g]", box).forEach((b) => b.addEventListener("click", () => groupSheet(groups.find((g) => g.id === Number(b.dataset.g)))));
};

function profileInput(f, v, on) {
  const id = `pf-${f.section}-${f.key}`;
  const dis = on ? "" : "disabled";
  if (f.type === "bool") return `<span class="switch"><input type="checkbox" id="${id}" ${v ? "checked" : ""} ${dis}/><span class="track"><span class="knob"></span></span></span>`;
  if (f.type === "int") return `<input class="input ltr" type="number" id="${id}" min="${f.min}" max="${f.max}" value="${esc(v)}" ${dis} style="max-width:140px" />`;
  if (f.type === "choice") return `<select class="select" id="${id}" ${dis}>${f.choices.map((c) => `<option value="${esc(c.value)}" ${c.value === v ? "selected" : ""}>${esc(L(c.fa, c.en))}</option>`).join("")}</select>`;
  if (f.type === "networks") return `<input class="input ltr" id="${id}" value="${esc((v || []).filter((n) => !["127.0.0.0/8", "::1/128"].includes(n)).join(", "))}" placeholder="192.168.10.0/24, 10.0.0.5" ${dis} />`;
  return `<input class="input ${f.type === "host" ? "ltr" : ""}" id="${id}" maxlength="${f.max || 253}" value="${esc(v ?? "")}" ${dis} />`;
}
function readProfileInput(f) {
  const el = document.getElementById(`pf-${f.section}-${f.key}`);
  if (f.type === "bool") return el.checked;
  if (f.type === "int") return Math.round(Number(el.value));
  if (f.type === "networks") return el.value.split(/[\s,،;]+/).map((x) => x.trim()).filter(Boolean);
  return el.value.trim();
}
async function groupSheet(g) {
  let sch;
  try { sch = await api("/api/central/profile-schema"); } catch (err) { toast(err.message, "err"); return; }
  const settings = g?.settings || {};
  const st = { lockdown: g?.lockdown || "off" };
  const bySection = {};
  sch.fields.forEach((f) => { (bySection[f.section] = bySection[f.section] || []).push(f); });
  const SEC = PROFILE_SECTIONS();
  const s = sheet({
    title: g ? L(`گروه «${g.name}»`, `Group “${g.name}”`) : L("گروه تازه", "New group"), wide: true,
    sub: g ? L(`${num(g.devices)} دستگاه · آخرین تغییر ${when(g.updated_at)} (${g.updated_by})`, `${g.devices} device(s) · last changed ${when(g.updated_at)} (${g.updated_by})`) : "",
    body: `<div class="stack">
      <div class="form-grid">
        ${field(L("نام گروه", "Group name"), `<input class="input" id="gp-name" maxlength="128" value="${esc(g?.name || "")}" />`)}
        ${field(L("توضیح", "Description"), `<input class="input" id="gp-desc" maxlength="512" value="${esc(g?.description || "")}" />`)}
      </div>
      <div><div class="section-title">${L("قفل (lockdown)", "Lockdown")}</div>
        <div class="group" role="radiogroup" id="gp-lock">${["off", "normal", "strict"].map((m) => `<button type="button" class="item" role="radio" data-lock="${m}" aria-checked="${st.lockdown === m}">
          <span class="item-icon ${st.lockdown === m ? "" : "neutral"}">${ic(m === "off" ? "unlock" : "lock", "ic-sm")}</span><div class="grow"><div class="item-title">${esc(LOCKDOWN()[m][0])}${m === "off" ? ` <span class="chip off">${L("پیش‌فرض", "Default")}</span>` : ""}</div><div class="item-sub">${esc(LOCKDOWN()[m][1])}</div></div>
          <span class="item-end">${st.lockdown === m ? ic("check") : ""}</span></button>`).join("")}</div>
        <div class="form-grid" style="margin-top:12px">
          <div class="span-2">${field(L("کاربران استثنا", "Exception users"), `<input class="input ltr" id="gp-exc" value="${esc((g?.exception_users || []).join(", "))}" placeholder="admin, it.support" />`, L("مدیرانی که حتی وقتی قفل روشن است، می‌توانند پنل دستگاه را از هر جای مجاز باز کنند. نام‌های کاربری را با ویرگول جدا کنید.", "Administrators who can still open the device panel from any allowed place under lockdown. Separate user names with commas."))}</div>
        </div></div>
      <div class="group">
        ${toggleRow("gp-auto", L("برگرداندن خودکار تغییرات محلی", "Put local changes back automatically"), L("برای حالت قفل «خاموش»: اگر کسی روی دستگاه تنظیمی را که از کنسول می‌آید عوض کند، دفعه بعد که دستگاه به کنسول وصل شود به تنظیم گروه برمی‌گردد. در قفل «عادی» و «سخت‌گیرانه» همیشه همین‌طور است.", "For lockdown “Off”: a managed setting changed on the device goes back to the profile at the next check-in. Under “Normal” and “Strict” this always happens."), g?.auto_remediate)}
        ${toggleRow("gp-av", L("به‌روزرسانی آنتی‌ویروس از این کنسول", "Antivirus updates from this console"), L("دستگاه‌های این گروه به‌روزرسانی ClamAV و کسپرسکی را از بخش «به‌روزرسانی آنتی‌ویروس» همین کنسول می‌گیرند (مناسب شبکه‌ای که اینترنت ندارد).", "The group's devices take ClamAV and Kaspersky packages from this console's “Antivirus updates” (good for networks without internet)."), g?.av_central_updates)}
      </div>
      ${(g?.devices_with_own_settings || []).length ? `<div class="banner info">${ic("info")}<div class="b-body"><div class="b-title">${L("بعضی دستگاه‌های این گروه تنظیم مخصوص خودشان را دارند", "Some devices of this group have settings of their own")}</div><div class="b-text">${esc(L(`برای این دستگاه‌ها، تنظیم‌هایی که در صفحه خود دستگاه عوض شده‌اند از تغییرهای این گروه پیروی نمی‌کنند: ${g.devices_with_own_settings.join("، ")}. بقیه تنظیم‌هایشان همچنان از گروه می‌آید.`, `For these devices the settings changed on the device's own page do not follow this group: ${g.devices_with_own_settings.join(", ")}. Their other settings still come from the group.`))}</div></div></div>` : ""}
      <div><div class="section-title">${L("تنظیمات گروه", "Settings profile")}</div>
        <p class="muted small">${L("فقط تنظیم‌هایی که کنارشان «مدیریت» علامت خورده روی دستگاه‌ها اعمال می‌شوند؛ بقیه روی هر دستگاه همان‌طور که هست می‌ماند.", "Only settings ticked “Manage” are applied to the devices; the rest stay untouched and local.")}</p>
        ${Object.entries(bySection).map(([sec, fields]) => `<details class="pf-sec" ${fields.some((f) => settings[f.section]?.[f.key] !== undefined) ? "open" : ""}><summary><strong>${esc(SEC[sec] || sec)}</strong> <span class="muted small" data-count="${sec}"></span></summary>
          <div class="group">${fields.map((f) => { const on = settings[f.section]?.[f.key] !== undefined; const v = on ? settings[f.section][f.key] : f.default; return `<div class="item no-icon pf-row">
            <label class="tick-label"><input type="checkbox" data-pf="${f.section}.${f.key}" ${on ? "checked" : ""} /> <span class="small">${L("مدیریت", "Manage")}</span></label>
            <div class="grow"><div class="item-title">${esc(L(f.fa, f.en))}</div>${f.hint_fa ? `<div class="item-sub">${esc(L(f.hint_fa, f.hint_en))}</div>` : ""}</div>
            <span class="item-end">${profileInput(f, v, on)}</span></div>`; }).join("")}</div></details>`).join("")}
      </div>
      ${g ? groupSetupHtml(g) : `<div class="hint">${L("نقش‌ها، مقصدها و آنتی‌ویروس‌های مشترک را بعد از ساختن گروه می‌توانید از یک دستگاه بردارید.", "After the group exists you can take shared roles, destinations and antivirus choices from a device.")}</div>`}
      <div class="missing-line hidden" id="gp-err" role="alert"></div>
    </div>`,
    foot: `${g ? `<button type="button" class="btn btn-quiet" id="gp-del">${ic("trash")}<span>${L("حذف گروه", "Delete group")}</span></button>` : ""}<span class="grow"></span>
      <button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button><button type="button" class="btn btn-primary" id="gp-save">${L("ذخیره و اعمال", "Save and apply")}</button>`,
  });
  const counts = () => Object.keys(bySection).forEach((sec) => { const n = $$(`[data-pf^="${sec}."]:checked`, s.el).length; const el = $(`[data-count="${sec}"]`, s.el); if (el) el.textContent = n ? L(`(${num(n)} تنظیم از کنسول)`, `(${n} managed)`) : ""; });
  counts();
  const redrawSetup = async () => {
    const fresh = (await api("/api/central/groups")).find((x) => x.id === g.id);
    if (S.view === "admin") drawPage();
    if (!fresh) { s.close(); return; }
    Object.assign(g, { shared: fresh.shared, shared_draft: fresh.shared_draft });  // the rest of this form may hold unsaved typing
    const old = $("#gp-take", s.el).parentElement.parentElement; const el = document.createElement("div");
    el.innerHTML = groupSetupHtml(g); old.replaceWith(el.firstElementChild); bindGroupSetup(s.el, g, redrawSetup);
  };
  if (g) bindGroupSetup(s.el, g, redrawSetup);
  $$("[data-lock]", s.el).forEach((b) => b.addEventListener("click", () => {
    st.lockdown = b.dataset.lock;
    $$("[data-lock]", s.el).forEach((x) => { const on = x === b; x.setAttribute("aria-checked", String(on)); x.querySelector(".item-icon").classList.toggle("neutral", !on); x.querySelector(".item-end").innerHTML = on ? ic("check") : ""; });
  }));
  $$("[data-pf]", s.el).forEach((cb) => cb.addEventListener("change", () => {
    const [sec, key] = cb.dataset.pf.split(".");
    const el = document.getElementById(`pf-${sec}-${key}`);
    if (el) el.disabled = !cb.checked;
    counts();
  }));
  $("#gp-save", s.el).addEventListener("click", (e) => busy(e.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
    const err = $("#gp-err", s.el);
    const out = {};
    sch.fields.forEach((f) => { if ($(`[data-pf="${f.section}.${f.key}"]`, s.el).checked) (out[f.section] = out[f.section] || {})[f.key] = readProfileInput(f); });
    const body = { name: val("gp-name").trim(), description: val("gp-desc").trim(), settings: out, lockdown: st.lockdown,
      exception_users: val("gp-exc").split(/[\s,،;]+/).map((x) => x.trim()).filter(Boolean), auto_remediate: checked("gp-auto"), av_central_updates: checked("gp-av") };
    if (!body.name) { err.textContent = L("نام گروه را بنویسید.", "Write the group name."); err.classList.remove("hidden"); return; }
    if (st.lockdown === "strict" && !(g?.lockdown === "strict") && !(await confirmSheet({ title: L("قفل سخت‌گیرانه روشن شود؟", "Turn on strict lockdown?"), confirm: L("روشن کن", "Turn on"),
      text: L("پنل مدیریت این دستگاه‌ها حتی از روی صفحه خودشان هم بسته می‌شود؛ فقط کاربرانی که استثنا شده‌اند یا کسی که از همین کنسول کد اضطراری گرفته می‌تواند بازش کند. حتی اگر ارتباط دستگاه با کنسول قطع باشد، کد اضطراری کار می‌کند.", "These devices' admin panel closes even on their own screens; only exception users, or an emergency code from this console, open it. The emergency code works even when the console cannot be reached.") }))) return;
    try {
      await api(g ? `/api/central/groups/${g.id}` : "/api/central/groups", { method: g ? "PUT" : "POST", json: body });
      s.close();
      toast(g && g.devices ? L(`ذخیره شد؛ ${num(g.devices)} دستگاه دفعه بعد که به کنسول وصل شوند، تنظیمات تازه را می‌گیرند.`, `Saved; ${g.devices} device(s) take the new profile at their next check-in.`) : L("گروه ذخیره شد.", "Group saved."), "ok");
      if (S.view === "admin") drawPage();
    } catch (ex) { err.textContent = ex.message; err.classList.remove("hidden"); }
  }));
  if ($("#gp-del", s.el)) $("#gp-del", s.el).addEventListener("click", async () => {
    if (!(await confirmSheet({ title: L(`گروه «${g.name}» حذف شود؟`, `Delete group “${g.name}”?`), danger: true, confirm: L("حذف", "Delete"),
      text: L("دستگاه‌های این گروه بدون گروه می‌شوند: قفلشان باز می‌شود و تنظیماتشان همان‌طور که هست می‌ماند.", "Its devices are left without a group: their lockdown ends and their settings stay as they are.") }))) return;
    try { await api(`/api/central/groups/${g.id}`, { method: "DELETE" }); s.close(); toast(L("گروه حذف شد.", "Group deleted."), "ok"); if (S.view === "admin") drawPage(); } catch (err) { toast(err.message, "err"); }
  });
}

/* ---------------------------------------------------------------- central: device security (2.5.3)
 * Hardening baseline each device reports in its check-ins (hardening.py) and the vulnerabilities the console finds
 * by checking each device's software inventory against the offline OSV database (central/vulnscan.py). */
const VSEV = () => ({ critical: ["err", L("بحرانی", "Critical")], high: ["err", L("بالا", "High")], medium: ["warn", L("متوسط", "Medium")], low: ["", L("کم", "Low")], negligible: ["off", L("ناچیز", "Negligible")], unknown: ["off", L("نامشخص", "Unknown")] });
function vsevChip(s) { const [k, l] = VSEV()[s] || VSEV().unknown; return stateChip(k, l); }
const FIX_PATH = () => ({
  os_update: [L("به‌روزرسانی سیستم‌عامل", "Operating system update"), "ok"],
  kiosk_mav_release: [L("نیاز به نسخه جدید Kiosk-MAV", "Needs a new Kiosk-MAV release"), "err"],
  kiosk_mav_upgrade: [L("ارتقای Kiosk-MAV", "Upgrade Kiosk-MAV"), "warn"],
  no_fix_yet: [L("هنوز وصله امنیتی برایش منتشر نشده", "No fix published yet"), "off"],
});
const USE_TEXT = () => ({ running_kernel: L("هسته در حال اجرا", "running kernel"), old_kernel: L("هسته قدیمی نصب‌شده (اجرا نمی‌شود)", "old kernel, installed but not running"), media: L("با حافظه‌ها و فایل‌های ناشناس سروکار دارد", "handles untrusted drives and files"), network: L("با شبکه سروکار دارد", "talks to the network"), kiosk_mav: L("داخل بسته Kiosk-MAV", "inside the Kiosk-MAV package") });
const HSTATE = () => ({ pass: ["ok", L("درست", "OK")], fail: ["warn", L("ایراد", "Problem")], unknown: ["off", L("نامشخص", "Unknown")], na: ["off", L("نامربوط", "N/A")] });
function hardeningList(items) {
  if (!items) return `<p class="muted small">${L("این دستگاه هنوز نتیجه بررسی ایمن‌سازی را نفرستاده است (فقط نسخه ۲.۵.۳ و بعد از آن می‌فرستند). دستگاه را به نسخه تازه‌تر ارتقا دهید.", "This device has not sent hardening results yet (version 2.5.3 and later do). Upgrade the device.")}</p>`;
  const order = { fail: 0, unknown: 1, pass: 2, na: 3 };
  const sevOrder = { critical: 0, warning: 1, info: 2 };
  const rows = [...items].sort((a, b) => (order[a.state] - order[b.state]) || (sevOrder[a.severity] - sevOrder[b.severity]));
  return `<div class="group">${rows.map((h) => { const [k, l] = HSTATE()[h.state] || ["", h.state]; const bad = h.state === "fail" || h.state === "unknown";
    const kk = h.state === "fail" ? (h.severity === "critical" ? "err" : h.severity === "warning" ? "warn" : "neutral") : h.state === "pass" ? "ok" : "neutral";
    return `<div class="item"><span class="item-icon ${kk}">${ic(h.state === "pass" ? "check" : h.state === "fail" ? "alert" : "info", "ic-sm")}</span>
      <div class="grow"><div class="item-title">${esc((h.title || {})[S.lang] || (h.title || {}).en || h.id)}${h.category === "recommended" ? ` <span class="chip">${L("توصیه", "Recommended")}</span>` : ""}</div>
        <div class="item-sub mono ltr" style="text-align:start">${esc(h.observed || "")}</div>
        ${bad && h.fix && (h.fix[S.lang] || h.fix.en) ? `<div class="small" style="margin-top:4px">${esc(h.fix[S.lang] || h.fix.en)}</div>` : ""}
        ${bad && h.command ? `<div class="path-box mono ltr small" style="margin-top:6px;user-select:all">${esc(h.command)}</div>` : ""}</div>
      <span class="item-end">${stateChip(h.state === "fail" ? (h.severity === "critical" ? "err" : h.severity === "warning" ? "warn" : "") : k, h.state === "fail" ? ({ critical: L("بحرانی", "Critical"), warning: L("هشدار", "Warning"), info: L("توصیه", "Advice") })[h.severity] || l : l)}</span></div>`; }).join("")}</div>`;
}
function findingRow(f) {
  const [pl, pk] = FIX_PATH()[f.fix_path] || [f.fix_path, ""];
  return `<details class="card" style="padding:12px 14px"><summary style="cursor:pointer;list-style:none">
      <div class="row" style="justify-content:space-between;gap:10px;flex-wrap:wrap">
        <div><div class="item-title"><span class="mono ltr">${esc(f.package)}</span> <span class="small muted mono ltr">${esc(f.version)}</span></div>
          <div class="small muted">${esc([f.ecosystem, USE_TEXT()[f.use] || ""].filter(Boolean).join(" · "))}</div></div>
        <div class="row" style="gap:6px;flex-wrap:wrap">${vsevChip(f.severity)}${stateChip(pk, pl)}${f.cve_count ? stateChip("", `${num(f.cve_count)} CVE`) : ""}</div></div></summary>
    <div class="stack-sm" style="margin-top:10px">
      ${f.fixed ? `<div class="small">${L("نسخه‌ای که همه ضعف‌های قابل‌رفع را برطرف می‌کند:", "Version that closes every fixable item:")} <span class="mono ltr">${esc(f.fixed)}</span>${f.unfixed ? L(` · ${num(f.unfixed)} مورد هنوز وصله امنیتی ندارد`, ` · ${f.unfixed} item(s) have no fix yet`) : ""}</div>` : `<div class="small muted">${L("برای این بسته هنوز نسخه اصلاح‌شده‌ای منتشر نشده است؛ در بررسی بعدی دوباره نگاه می‌شود.", "No fixed version of this package is published yet; it is checked again at the next assessment.")}</div>`}
      ${f.binaries && f.binaries.length ? `<div class="small muted">${L("بسته‌های نصب‌شده:", "Installed packages:")} <span class="mono ltr">${esc(f.binaries.join(", "))}</span></div>` : ""}
      <div class="small mono ltr" style="overflow-wrap:anywhere">${esc(f.cves.join(" "))}${f.cve_count > f.cves.length ? " …" : ""}</div>
      <div class="table-scroll"><table class="table"><thead><tr><th>${L("شناسه", "ID")}</th><th>${L("شدت", "Severity")}</th><th>${L("رفع در", "Fixed in")}</th><th>${L("شرح", "Summary")}</th></tr></thead>
        <tbody>${f.advisories.map((a) => `<tr><td class="mono small nowrap">${esc(a.id)}</td><td>${vsevChip(a.severity)}</td><td class="mono small ltr">${esc(a.fixed || "—")}</td><td class="small">${esc(a.summary)}</td></tr>`).join("")}</tbody></table></div>
      ${f.advisory_count > f.advisories.length ? `<div class="small muted">${L(`${num(f.advisory_count - f.advisories.length)} مورد دیگر`, `${f.advisory_count - f.advisories.length} more`)}</div>` : ""}
    </div></details>`;
}
async function securitySheet(id) {
  let d;
  try { d = await withPending(L("در حال بارگذاری…", "Loading…"), () => api(`/api/central/devices/${id}/security`)); } catch (err) { toast(err.message, "err"); return; }
  const s = d.summary || {};
  const inv = d.inventory;
  const fixable = d.findings.filter((f) => f.fixed);
  const nofix = d.findings.filter((f) => !f.fixed);
  sheet({
    title: L(`امنیت «${d.name}»`, `Security of “${d.name}”`), wide: true,
    sub: inv ? esc([inv.os.pretty, inv.kernel, d.version && `Kiosk-MAV ${d.version}`].filter(Boolean).join(" · ")) : "",
    body: `<div class="stack">
      ${d.kernel_usb_cves_ok === false ? `<div class="banner warn">${ic("alert")}<div class="b-body"><div class="b-title">${L("هسته لینوکس این دستگاه وصله امنیتی حمله‌های USB (هنگام وصل کردن حافظه) را ندارد", "This device's kernel is not patched against plug-time USB attacks")}</div><div class="b-text">${L("هسته را به‌روز کنید و دستگاه را دوباره راه‌اندازی کنید؛ تا آن موقع حالت «فقط حافظه‌های تأییدشده» را روشن کنید.", "Update the kernel and reboot; until then turn on approved-media mode.")}</div></div></div>` : ""}
      <div><div class="section-title">${L("ایمن‌سازی", "Hardening")}</div>${hardeningList(d.hardening)}</div>
      <div><div class="section-title">${L("آسیب‌پذیری‌ها", "Vulnerabilities")}</div>
        ${!inv ? `<p class="muted small">${L("این دستگاه هنوز فهرست نرم‌افزارهایش را نفرستاده است (نسخه ۲.۵.۳ و بعد از آن، در اولین ارتباط با کنسول می‌فرستند).", "This device has not sent its software list yet (version 2.5.3 and later send it after the first check-in).")}</p>`
          : !d.index_ready ? `<div class="banner info">${ic("info")}<div class="b-body"><div class="b-text">${L("بانک آسیب‌پذیری هنوز بارگذاری نشده است. در «امنیت دستگاه‌ها › بانک آسیب‌پذیری» فایل OSV را بارگذاری کنید.", "No vulnerability database is loaded yet. Send an OSV file under “Device security › Vulnerability database”.")}</div></div></div>`
          : s.supported === false ? `<div class="banner warn">${ic("alert")}<div class="b-body"><div class="b-text">${L(`سیستم‌عامل «${esc(inv.os.pretty || inv.os.id)}» در بانک‌های Ubuntu/Debian نیست؛ برای همین فقط کتابخانه‌های داخل Kiosk-MAV بررسی شدند.`, `The operating system “${esc(inv.os.pretty || inv.os.id)}” is not in the Ubuntu/Debian databases; only the libraries inside Kiosk-MAV were checked.`)}</div></div></div>` : ""}
        ${inv ? `<div class="small muted" style="margin-bottom:8px">${L(`${num(inv.packages)} بسته سیستم‌عامل و ${num(inv.bundled)} کتابخانه داخل Kiosk-MAV · فهرست رسیده در ${when(inv.received_at)} · بررسی‌شده در ${d.evaluated_at ? when(d.evaluated_at) : "(هنوز بررسی نشده)"}`, `${inv.packages} OS packages and ${inv.bundled} libraries inside Kiosk-MAV · list ${when(inv.received_at)} · checked ${d.evaluated_at ? when(d.evaluated_at) : "pending"}`)}</div>` : ""}
        ${d.findings.length ? `<div class="stack-sm">
            ${fixable.length ? `<div class="section-title small">${L(`قابل رفع (${num(fixable.length)} بسته)`, `Fixable (${fixable.length} packages)`)}</div>${fixable.map(findingRow).join("")}` : ""}
            ${nofix.length ? `<div class="section-title small">${L(`هنوز وصله‌ای منتشر نشده (${num(nofix.length)} بسته)`, `No fix published (${nofix.length} packages)`)}</div>${nofix.map(findingRow).join("")}` : ""}
          </div>` : inv && d.index_ready && d.evaluated_at ? `<div class="item"><span class="item-icon ok">${ic("check", "ic-sm")}</span><div class="grow"><div class="item-title">${L("هیچ ضعف امنیتی شناخته‌شده‌ای پیدا نشد", "No known vulnerability found")}</div></div></div>` : ""}
      </div>
    </div>`,
    foot: `<button type="button" class="btn btn-primary" data-close>${L("بستن", "Close")}</button>`,
  });
}
/* 2.8.4: the vulnerability database download (background job on the console) and the upload, with progress */
const FEED_STAGE = () => ({
  queued: L("در صف", "Queued"), checking_space: L("بررسی فضای دیسک کنسول", "Checking the console's disk space"),
  connecting: L("اتصال به سرور", "Connecting"), downloading: L("در حال دانلود", "Downloading"),
  reading: L("در حال بررسی و خواندن فایل", "Checking and reading the file"),
  indexing: L("آماده‌سازی بانک و بررسی دوباره دستگاه‌ها", "Preparing the database and re-checking devices"),
  done: L("تمام شد", "Finished"), failed: L("ناموفق", "Failed"), cancelled: L("لغو شد", "Cancelled"),
});
const FEED_MODES = () => [
  ["off", "x", L("غیرفعال", "Off"), L("کنسول خودش چیزی نمی‌گیرد. فایل‌ها را بارگذاری کنید یا «دریافت الان» را بزنید.", "Nothing automatic. Upload the files or press “Download now”.")],
  ["notify", "bell", L("فقط بررسی کن و خبر بده", "Check and notify only"), L("هر چند ساعت یک بار بررسی می‌کند نسخه تازه منتشر شده یا نه؛ اگر شده هشدار می‌دهد و دانلود با زدن دکمه انجام می‌شود (مثل Windows Update).", "Checks every few hours whether a newer file is published, alerts you, and downloads when you press the button (like Windows Update).")],
  ["auto", "download", L("خودکار دانلود و اعمال کن", "Download and apply automatically"), L("نسخه تازه را خودش در پس‌زمینه دانلود و بارگذاری می‌کند و دستگاه‌ها دوباره بررسی می‌شوند. فایلی که تغییر نکرده دوباره دانلود نمی‌شود.", "Downloads and loads newer files by itself in the background, then re-checks the devices. An unchanged file is not downloaded again.")],
];
function rateText(bps) { return bps ? `${bytes(bps)}/${L("ثانیه", "s")}` : ""; }
function etaText(sec) { if (!isFinite(sec) || sec <= 0) return ""; const m = Math.ceil(sec / 60); return m <= 1 ? L("کمتر از یک دقیقه مانده", "under a minute left") : L(`حدود ${num(m)} دقیقه مانده`, `about ${m} min left`); }
function feedJobHtml(j) {
  if (!j || !j.state || j.state === "idle") return "";
  const S_ = FEED_STAGE();
  if (j.state === "running") {
    const pct = j.stage === "downloading" && j.size ? Math.min(100, Math.round((100 * j.bytes) / j.size)) : null;
    const line = j.stage === "downloading"
      ? [j.size ? L(`${bytes(j.bytes)} از ${bytes(j.size)} (${num(pct)}٪)`, `${bytes(j.bytes)} of ${bytes(j.size)} (${pct}%)`) : bytes(j.bytes), rateText(j.speed), j.size && j.speed ? etaText((j.size - j.bytes) / j.speed) : ""].filter(Boolean).join(" · ")
      : S_[j.stage] || j.stage;
    return `<div class="card stack-sm" role="status" aria-live="polite"><div class="row" style="justify-content:space-between;gap:12px;flex-wrap:wrap">
      <div><div class="item-title">${L("در حال دریافت بانک آسیب‌پذیری", "Downloading the vulnerability database")}${j.name ? ` · ${esc(j.name)}` : ""}</div>
        <div class="small muted">${L(`فایل ${num(j.index || 1)} از ${num(j.total_files || 1)} · مرحله: ${S_[j.stage] || j.stage}`, `File ${j.index || 1} of ${j.total_files || 1} · ${S_[j.stage] || j.stage}`)}${j.reason === "auto" ? " · " + L("به‌روزرسانی خودکار", "automatic update") : ""}</div></div>
      <button type="button" class="btn btn-quiet btn-sm" id="sec-cancel">${ic("x", "ic-sm")}<span>${L("لغو دریافت", "Cancel")}</span></button></div>
      <div class="progress ${pct == null ? "indet" : ""}"><span style="width:${pct == null ? 30 : pct}%"></span></div>
      <div class="small muted">${esc(line)}</div>
      <div class="small muted">${L("می‌توانید از این صفحه بروید؛ دریافت روی خود کنسول ادامه پیدا می‌کند.", "You can leave this page; the download continues on the console.")}</div></div>`;
  }
  const res = j.results || [];
  const kind = j.state === "done" ? "ok" : j.state === "cancelled" ? "warn" : "err";
  return `<div class="banner ${kind === "ok" ? "info" : kind}">${ic(kind === "ok" ? "check" : "alert")}<div class="b-body">
    <div class="b-title">${L("آخرین دریافت بانک آسیب‌پذیری", "Last vulnerability database download")}: ${esc(S_[j.state] || j.state)} · ${esc(when(j.finished_at))}</div>
    <ul class="plain-list small">${res.map((r) => `<li><b>${esc(r.name)}</b>: ${r.ok ? (r.unchanged ? L("فایل روی کنسول به‌روز است؛ دوباره دانلود نشد (برای دانلود اجباری، «دریافت» همان ردیف را بزنید)", "the console's file is up to date; not downloaded again (press that row's “Download” to force it)") : L(`${num(r.records)} مورد بارگذاری شد (${bytes(r.bytes || 0)})`, `${r.records} records loaded (${bytes(r.bytes || 0)})`)) : esc(said(r.error))}</li>`).join("")}</ul>
    ${!res.length && j.error ? `<div class="b-text">${esc(said(j.error))}</div>` : ""}</div></div>`;
}
function feedOnlineCard(on, feeds) {
  const local = (u) => feeds.find((f) => f.url === u.url) || feeds.find((f) => Object.keys(f.families || {}).includes(String(u.name).toLowerCase()));
  const row = (u) => {
    const f = local(u); const rm = u.remote || {};
    const failedLast = u.last_error && (!u.downloaded_at || (u.last_error_at || "") > u.downloaded_at);
    const chip = failedLast ? stateChip("err", L("دریافت نشد", "Download failed")) : u.check_error ? stateChip("warn", L("بررسی نشد", "Could not check"))
      : u.available ? stateChip("tint", L("نسخه تازه آماده دانلود", "Update available")) : u.checked_at && f ? stateChip("ok", L("به‌روز", "Up to date")) : !f ? stateChip("off", L("روی کنسول نیست", "Not on the console")) : stateChip("", L("بررسی نشده", "Not checked"));
    return `<tr><td class="small"><b>${esc(u.name)}</b><div class="muted mono ltr" style="overflow-wrap:anywhere">${esc(u.url)}</div></td>
      <td class="small">${f ? `${L("تازه‌ترین تغییر", "Newest change")}: ${esc(f.newest ? when(f.newest) : "—")}<div class="muted">${L("بارگذاری", "Loaded")}: ${esc(when(f.imported_at))} · ${bytes(f.size)} · ${num(f.records)} ${L("مورد", "records")}</div>` : "—"}</td>
      <td class="small">${rm.last_modified ? `${esc(when(rm.last_modified))}${rm.size ? `<div class="muted">${bytes(rm.size)}</div>` : ""}` : "—"}${u.checked_at ? `<div class="muted">${L("بررسی", "Checked")}: ${esc(when(u.checked_at))}</div>` : ""}</td>
      <td>${chip}${failedLast || u.check_error ? `<div class="small" style="color:var(--err-text,inherit);max-width:280px">${esc(said(failedLast ? u.last_error : u.check_error))}</div>` : ""}</td>
      <td><button type="button" class="btn btn-quiet btn-sm" data-dl-url="${esc(u.url)}">${ic("download", "ic-sm")}<span>${L("دریافت", "Download")}</span></button></td></tr>`;
  };
  return `<div class="card stack-sm">
    <div class="row" style="justify-content:space-between;gap:12px;flex-wrap:wrap"><div><div class="item-title">${L("به‌روزرسانی از اینترنت", "Updates from the internet")}</div>
      <div class="small muted">${[on.last_check_at ? L(`آخرین بررسی: ${when(on.last_check_at)}`, `Last check: ${when(on.last_check_at)}`) : L("هنوز بررسی نشده", "Not checked yet"), on.next_check_at ? L(`بررسی بعدی: ${when(on.next_check_at)}`, `Next check: ${when(on.next_check_at)}`) : ""].filter(Boolean).map(esc).join(" · ")}</div></div>
      <div class="row" style="gap:8px;flex-wrap:wrap"><button type="button" class="btn btn-secondary btn-sm" id="sec-check">${ic("refresh", "ic-sm")}<span>${L("بررسی نسخه تازه", "Check for updates")}</span></button>
        <button type="button" class="btn btn-primary btn-sm" id="sec-fetch">${ic("download", "ic-sm")}<span>${L("دریافت الان", "Download now")}</span></button></div></div>
    <div class="choices" role="radiogroup" aria-label="${L("حالت به‌روزرسانی", "Update mode")}">${FEED_MODES().map(([k, icon, title, text]) => `
      <button type="button" class="choice" role="radio" data-umode="${k}" aria-checked="${on.mode === k}"><span class="c-icon">${ic(icon)}</span><span><span class="c-title">${title}</span><span class="c-text" style="display:block">${text}</span></span></button>`).join("")}</div>
    <div class="table-scroll"><table class="table"><thead><tr><th>${L("منبع", "Source")}</th><th>${L("روی کنسول", "On the console")}</th><th>${L("منتشرشده روی سرور", "Published")}</th><th>${L("وضعیت", "Status")}</th><th></th></tr></thead>
      <tbody>${on.urls.map(row).join("")}</tbody></table></div>
    <div class="small muted">${L("نشانی‌ها را پایین همین صفحه عوض کنید. دریافت فقط وقتی کار می‌کند که کنسول به این نشانی‌ها (یا آینه داخلی سازمان) دسترسی داشته باشد.", "Change the addresses at the bottom of this page. Downloads work only if the console can reach them (or your internal mirror).")}</div>
  </div>`;
}
function bindFeedOnline(box, on) {
  $$("[data-umode]", box).forEach((b) => b.addEventListener("click", async () => {
    if (b.getAttribute("aria-checked") === "true") return;
    try { await api("/api/central/security/settings", { method: "PUT", json: { vuln_update_mode: b.dataset.umode } }); toast(L("حالت به‌روزرسانی ذخیره شد.", "Update mode saved."), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
  }));
  $("#sec-check", box).addEventListener("click", (e) => busy(e.currentTarget, L("در حال بررسی…", "Checking…"), async () => {
    try { const r = await api("/api/central/security/check", { method: "POST" }); const n = r.urls.filter((u) => u.available).length; const bad = r.urls.filter((u) => u.check_error).length;
      toast(bad ? L(`${num(bad)} منبع بررسی نشد؛ جزئیات در جدول.`, `${bad} source(s) could not be checked; see the table.`) : n ? L(`${num(n)} نسخه تازه آماده دانلود است.`, `${n} update(s) available.`) : L("همه به‌روزند.", "Everything is up to date."), bad ? "warn" : "ok"); drawPage();
    } catch (err) { toast(err.message, "err"); }
  }));
  const start = (json) => async () => {
    try { const j = await api("/api/central/security/refresh", { method: "POST", json }); $("#sec-job", box).innerHTML = feedJobHtml(j); bindFeedCancel(box); pollFeedJob(box); }
    catch (err) { toast(err.message, "err"); }
  };
  $("#sec-fetch", box).addEventListener("click", start({}));
  $$("[data-dl-url]", box).forEach((b) => b.addEventListener("click", start({ urls: [b.dataset.dlUrl], force: true })));
  bindFeedCancel(box);
}
function bindFeedCancel(box) {
  const c = $("#sec-cancel", box);
  if (c) c.addEventListener("click", async () => { try { await api("/api/central/security/refresh/cancel", { method: "POST" }); toast(L("دریافت لغو می‌شود…", "Cancelling…"), "ok"); } catch (err) { toast(err.message, "err"); } });
}
function pollFeedJob(box) {
  const token = {}; S.cache.feedPoll = token;
  const tick = async () => {
    if (S.cache.feedPoll !== token || !document.body.contains(box)) return;
    let o; try { o = await api("/api/central/security/refresh"); } catch { setTimeout(tick, 4000); return; }
    const el = $("#sec-job", box); if (!el) return;
    if (o.job.state === "running") { el.innerHTML = feedJobHtml(o.job); bindFeedCancel(box); setTimeout(tick, 1500); return; }
    S.cache.feedPoll = null; drawPage();
  };
  setTimeout(tick, 1000);
}
async function uploadFeed(file, btn, box) {
  const panel = $("#sec-up-progress", box);
  const show = (html) => { if (panel) panel.innerHTML = html; };
  btn.disabled = true; show("");
  try {
    const data = await sendFile("/api/central/security/feeds", file, { checking: L("فایل رسید. کنسول در حال بررسی و خواندن آن است؛ برای فایل Ubuntu ممکن است یک تا چند دقیقه طول بکشد. صفحه را نبندید.", "The file arrived. The console is checking and reading it; for the Ubuntu file this can take a few minutes. Keep this page open.") });
    toast(L(`${num(data.records)} مورد بارگذاری شد. دستگاه‌ها تا یک دقیقه دیگر بررسی می‌شوند.`, `${data.records} records loaded. Devices are checked within a minute.`), "ok"); drawPage();
  } catch (err) {
    show(`<div class="banner ${err.name === "AbortError" ? "warn" : "err"}" style="margin-top:8px">${ic("octagon")}<div class="b-body"><div class="b-title">${L("فایل بارگذاری نشد", "The file was not loaded")}</div><div class="b-text">${esc(err.message)}</div></div></div>`);
  } finally { btn.disabled = false; }
}

PAGES.security = async (box) => {
  const t = tabs("security", [["devices", L("دستگاه‌ها", "Devices")], ["db", L("بانک آسیب‌پذیری", "Vulnerability database")]]);
  const v = await api("/api/central/security");
  const head = pageHead(L("امنیت دستگاه‌ها", "Device security"), L("وضعیت ایمن‌سازی هر دستگاه، و آسیب‌پذیری‌های شناخته‌شده سیستم‌عامل، هسته و کتابخانه‌هایش (با بانک آفلاین OSV). بررسی خودکار و به‌طور منظم انجام می‌شود.", "Each device's hardening and the vulnerabilities of its operating system, kernel and libraries, against an offline OSV database. Checks run automatically and periodically."),
    `<button type="button" class="btn btn-secondary" id="sec-recheck">${ic("refresh")}<span>${L("بررسی دوباره همه", "Check all again")}</span></button>`);
  const fam = { ubuntu: "Ubuntu", debian: "Debian", pypi: "PyPI", npm: "npm", "kiosk-mav": "Kiosk-MAV" };
  const age = v.feed_age_days;
  const feedBanner = !v.feeds.length
    ? `<div class="banner warn">${ic("alert")}<div class="b-body"><div class="b-title">${L("بانک آسیب‌پذیری بارگذاری نشده است", "No vulnerability database is loaded")}</div><div class="b-text">${L("تا آن را بارگذاری نکنید، فقط ایمن‌سازی بررسی می‌شود. فایل‌های all.zip بانک OSV را در زبانه «بانک آسیب‌پذیری» بارگذاری کنید.", "Without it only hardening is checked. Send the OSV all.zip files on the “Vulnerability database” tab.")}</div><div class="b-actions"><button type="button" class="btn btn-secondary btn-sm" data-sec-tab="db">${L("رفتن به بانک آسیب‌پذیری", "Go to the database")}</button></div></div></div>`
    : age != null && age > v.settings.vuln_feed_max_age_days ? `<div class="banner warn">${ic("alert")}<div class="b-body"><div class="b-title">${L(`بانک آسیب‌پذیری ${num(Math.round(age))} روزه است`, `The vulnerability database is ${Math.round(age)} days old`)}</div><div class="b-text">${L("آسیب‌پذیری‌های تازه در آن نیستند. فایل‌های تازه را بارگذاری کنید.", "New vulnerabilities are not seen. Send fresh files.")}</div><div class="b-actions"><button type="button" class="btn btn-secondary btn-sm" data-sec-tab="db">${L("به‌روز کردن بانک آسیب‌پذیری", "Update the database")}</button></div></div></div>` : "";
  if (t.cur === "db") {
    const st = v.settings;
    const on = v.online || { urls: [], job: {}, disk: {} };
    box.innerHTML = `${head}${t.html}<div class="stack">${feedBanner}
      <div id="sec-job">${feedJobHtml(on.job)}</div>
      ${feedOnlineCard(on, v.feeds)}
      <div class="card stack-sm">
        <div class="row" style="justify-content:space-between;gap:12px;flex-wrap:wrap"><div><div class="item-title">${L("فایل‌های بانک (OSV) روی کنسول", "Database files (OSV) on the console")}</div><div class="small muted">${L("اگر فایل تازه‌ای از همان منبع بارگذاری یا دریافت شود، جای فایل قبلی را می‌گیرد.", "A new file for the same source replaces the old one.")}${on.disk && on.disk.total ? " " + L(`فضای آزاد دیسک کنسول: ${bytes(on.disk.free)} از ${bytes(on.disk.total)}`, `Free disk space on the console: ${bytes(on.disk.free)} of ${bytes(on.disk.total)}`) : ""}</div></div>
          <div class="row" style="gap:8px;flex-wrap:wrap"><button type="button" class="btn btn-primary btn-sm" id="sec-up">${ic("arrow-up", "ic-sm")}<span>${L("بارگذاری فایل OSV", "Send an OSV file")}</span></button></div></div>
        <div id="sec-up-progress"></div>
        ${v.feeds.length ? `<div class="table-scroll"><table class="table"><thead><tr><th>${L("فایل", "File")}</th><th>${L("منبع", "Source")}</th><th>${L("موارد", "Records")}</th><th>${L("تازه‌ترین تغییر", "Newest change")}</th><th>${L("بارگذاری", "Loaded")}</th><th></th></tr></thead>
          <tbody>${v.feeds.map((f) => `<tr><td class="small">${esc(f.name)}<div class="muted">${bytes(f.size)}</div></td><td class="small">${esc(Object.keys(f.families).map((k) => fam[k] || k).join("، "))}</td><td class="small">${num(f.records)}</td>
            <td class="small nowrap">${esc(f.newest ? when(f.newest) : "—")}</td><td class="small nowrap">${esc(when(f.imported_at))} · ${esc(f.by)}</td>
            <td><button type="button" class="btn btn-quiet btn-sm" data-del-feed="${f.id}">${L("حذف", "Delete")}</button></td></tr>`).join("")}</tbody></table></div>` : `<div>${emptyState("package", L("هنوز فایلی نیست", "No file yet"))}</div>`}
      </div>
      <div class="banner info">${ic("info")}<div class="b-body"><div class="b-title">${L("گرفتن فایل‌ها بدون اینترنت روی کنسول", "Getting the files without internet on the console")}</div><div class="b-text">${L("این فایل‌ها را روی رایانه‌ای که اینترنت دارد دانلود کنید و اینجا بارگذاری کنید (فقط آن‌هایی که به سیستم‌عامل دستگاه‌هایتان مربوط است):", "On a computer with internet access download these files and send them here (whichever your devices run):")}
        <div class="path-box mono ltr small" style="margin-top:6px;user-select:all">https://storage.googleapis.com/osv-vulnerabilities/Ubuntu/all.zip<br>https://storage.googleapis.com/osv-vulnerabilities/Debian/all.zip<br>https://storage.googleapis.com/osv-vulnerabilities/PyPI/all.zip</div>
        ${L("فایل Ubuntu یا Debian برای سیستم‌عامل و هسته، و فایل PyPI برای کتابخانه‌های داخل Kiosk-MAV. اطلاعیه‌های امنیتی خود Kiosk-MAV (فایل JSON) هم همین‌جا بارگذاری می‌شوند.", "Ubuntu or Debian for the operating system and kernel, and PyPI for the libraries inside Kiosk-MAV. Kiosk-MAV's own advisories (a JSON file with the ecosystem Kiosk-MAV) are sent here too.")}</div></div></div>
      <div class="card"><div class="form-grid">
        ${field(L("بررسی دوره‌ای هر", "Check periodically every"), `<div class="input-row"><input class="input ltr" type="number" min="1" max="168" id="sec-hours" value="${st.vuln_check_hours}" /><span class="input-suffix">${L("ساعت", "hours")}</span></div>`, L("علاوه بر این، هر بار که نرم‌افزار یک دستگاه یا خود بانک عوض شود، دستگاه‌ها دوباره بررسی می‌شوند.", "Devices are also checked whenever their software or the database changes."))}
        ${field(L("هشدار قدیمی بودن بانک پس از", "Warn that the database is old after"), `<div class="input-row"><input class="input ltr" type="number" min="1" max="365" id="sec-age" value="${st.vuln_feed_max_age_days}" /><span class="input-suffix">${L("روز", "days")}</span></div>`)}
        ${field(L("هشدار برای آسیب‌پذیری‌هایی با شدت", "Device alert from severity"), `<select class="select" id="sec-min">${["medium", "high", "critical"].map((x) => `<option value="${x}" ${st.vuln_alert_min_severity === x ? "selected" : ""}>${esc(VSEV()[x][1])} ${L("و بالاتر", "and above")}</option>`).join("")}</select>`, L("فقط برای مواردی که وصله‌شان منتشر شده. برای هسته قدیمی‌ای که نصب است ولی در حال اجرا نیست هشدار داده نمی‌شود.", "Only for items that have a fix. An old kernel that is not running raises no alert."))}
        <div class="span-2"><div class="group">
          ${toggleRow("sec-pro", L("وصله‌های Ubuntu Pro (ESM) هم در نظر گرفته شوند", "Count Ubuntu Pro (ESM) fixes too"), L("فقط اگر سازمان اشتراک Ubuntu Pro دارد.", "Only if your organisation has an Ubuntu Pro subscription."), st.vuln_include_ubuntu_pro)}
        </div></div>
        <div class="span-2">${field(L("نشانی‌های دریافت از اینترنت", "Addresses to fetch from"), `<textarea class="textarea ltr mono" id="sec-urls" rows="3">${esc(st.vuln_feed_urls.join("\n"))}</textarea>`, L("هر خط یک نشانی https؛ می‌تواند نشانی سرور داخلی سازمان (آینه) باشد.", "One https address per line; it can be your organisation's internal mirror."))}</div>
      </div><div style="margin-top:12px"><button type="button" class="btn btn-primary" id="sec-save">${L("ذخیره", "Save")}</button></div></div>
    </div>`;
    bindTabs(box, "security");
    $("#sec-up", box).addEventListener("click", (e) => { const btn = e.currentTarget; const inp = document.createElement("input"); inp.type = "file"; inp.accept = ".zip,.json"; inp.addEventListener("change", () => { if (inp.files.length) uploadFeed(inp.files[0], btn, box); }); inp.click(); });
    bindFeedOnline(box, on);
    if (on.job && on.job.state === "running") pollFeedJob(box);
    $$("[data-del-feed]", box).forEach((b) => b.addEventListener("click", async () => {
      if (!(await confirmSheet({ title: L("این فایل حذف شود؟", "Delete this file?"), confirm: L("حذف", "Delete"), danger: true, text: L("آسیب‌پذیری‌هایی که فقط در این فایل بودند، از بررسی بعدی به بعد دیگر نشان داده نمی‌شوند.", "Vulnerabilities that came only from this file are no longer seen at the next check.") }))) return;
      try { await api(`/api/central/security/feeds/${b.dataset.delFeed}`, { method: "DELETE" }); drawPage(); } catch (err) { toast(err.message, "err"); }
    }));
    $("#sec-save", box).addEventListener("click", (e) => busy(e.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
      try {
        await api("/api/central/security/settings", { method: "PUT", json: { vuln_check_hours: intVal("sec-hours"), vuln_feed_max_age_days: intVal("sec-age"), vuln_alert_min_severity: val("sec-min"),
          vuln_include_ubuntu_pro: checked("sec-pro"), vuln_feed_urls: val("sec-urls").split("\n").map((x) => x.trim()).filter(Boolean) } });
        toast(L("ذخیره شد.", "Saved."), "ok"); drawPage();
      } catch (err) { toast(err.message, "err"); }
    }));
  } else {
    const tt = v.totals;
    box.innerHTML = `${head}${t.html}<div class="stack">${feedBanner}
      <div class="kpis">
        <div class="kpi ${tt.hardening_failed ? "warn" : ""}"><div class="k-label">${L("ایراد ایمن‌سازی", "Hardening problems")}</div><div class="k-value">${num(tt.hardening_failed)} / ${num(tt.devices)}</div><div class="k-hint">${L("دستگاهی که در بررسی ایمن‌سازی ایراد دارد", "devices with a failed baseline check")}</div></div>
        <div class="kpi ${tt.vulnerable ? "err" : ""}"><div class="k-label">${L("نیاز به وصله امنیتی", "Need patching")}</div><div class="k-value">${num(tt.vulnerable)}</div><div class="k-hint">${L(`دستگاه با آسیب‌پذیری «${VSEV()[v.settings.vuln_alert_min_severity][1]}» یا شدیدتر که وصله‌اش منتشر شده`, `devices with a ${v.settings.vuln_alert_min_severity}+ vulnerability that has a fix`)}</div></div>
        <div class="kpi ${v.release.length ? "err" : ""}"><div class="k-label">${L("نسخه جدید Kiosk-MAV", "New Kiosk-MAV release")}</div><div class="k-value">${v.release.length ? L("لازم است", "Needed") : L("لازم نیست", "Not needed")}</div><div class="k-hint">${v.feeds.length ? L(`${num(v.release.length)} جزء داخل بسته Kiosk-MAV`, `${v.release.length} component(s) inside the package`) : L("بدون بانک آسیب‌پذیری نمی‌شود بررسی کرد", "cannot be judged without a database")}</div></div>
        <div class="kpi ${tt.no_inventory ? "warn" : ""}"><div class="k-label">${L("بدون گزارش", "Not reporting")}</div><div class="k-value">${num(tt.no_inventory)}</div><div class="k-hint">${L("دستگاه که فهرست نرم‌افزارش را نفرستاده (نسخه قدیمی)", "devices without a software list (older version)")}</div></div>
      </div>
      ${v.release.length ? `<div class="card stack-sm"><div class="row" style="gap:10px;align-items:flex-start"><span class="item-icon err">${ic("package", "ic-sm")}</span><div class="grow">
          <div class="item-title">${L("یک نسخه جدید Kiosk-MAV لازم است", "A new Kiosk-MAV release is needed")}</div>
          <div class="small muted">${L("این اجزا داخل خود بسته Kiosk-MAV هستند، پس به‌روزرسانی سیستم‌عامل مشکلشان را حل نمی‌کند. باید نسخه تازه‌ای از Kiosk-MAV با این اجزای به‌روزشده ساخته شود (یا از تأمین‌کننده بخواهید) و دستگاه‌ها به آن ارتقا داده شوند.", "These components ship inside the Kiosk-MAV package; an operating system update does not fix them. Build (or ask your supplier for) a release with these components updated and upgrade the devices.")}</div></div></div>
        <div class="table-scroll"><table class="table"><thead><tr><th>${L("جزء", "Component")}</th><th>${L("نسخه فعلی", "Current")}</th><th>${L("رفع در", "Fixed in")}</th><th>${L("شدت", "Severity")}</th><th>${L("دستگاه‌ها", "Devices")}</th><th>CVE</th></tr></thead>
          <tbody>${v.release.map((c) => `<tr><td class="mono small">${esc(c.package)} <span class="muted">(${esc(c.ecosystem)})</span></td><td class="mono small ltr">${esc(c.version)}</td><td class="mono small ltr">${esc(c.fixed || L("هنوز نیست", "none yet"))}</td><td>${vsevChip(c.severity)}</td><td class="small">${num(c.devices)}</td><td class="mono small ltr">${esc((c.cves || []).slice(0, 4).join(" "))}</td></tr>`).join("")}</tbody></table></div></div>` : ""}
      ${v.devices.length ? `<div class="table-card"><div class="table-scroll"><table class="table">
        <thead><tr><th>${L("دستگاه", "Device")}</th><th>${L("ایمن‌سازی", "Hardening")}</th><th>${L("آسیب‌پذیری قابل رفع", "Fixable vulnerabilities")}</th><th>${L("بدون وصله", "No fix yet")}</th><th>${L("هسته", "Kernel")}</th><th>${L("آخرین ارزیابی", "Last checked")}</th></tr></thead>
        <tbody>${v.devices.map((d) => { const h = d.hardening; const s = d.summary || {}; const bs = s.by_severity || {};
          return `<tr class="clickable" data-sec-dev="${d.id}"><td><div class="item-title">${esc(d.name)}</div><div class="small muted">${esc([ROLE_NAMES()[d.role] || d.role, d.version].filter(Boolean).join(" · "))}</div></td>
          <td>${!d.hardening_reported ? stateChip("off", L("گزارش نشده", "Not reported")) : h.critical ? stateChip("err", L(`${num(h.critical)} بحرانی`, `${h.critical} critical`)) : h.warning ? stateChip("warn", L(`${num(h.warning)} ایراد`, `${h.warning} problem(s)`)) : stateChip("ok", L(`${num(h.passed)} درست`, `${h.passed} OK`))}${h.info ? ` <span class="small muted">${L(`${num(h.info)} توصیه`, `${h.info} advice`)}</span>` : ""}</td>
          <td>${!d.inventory ? "—" : !v.feeds.length ? `<span class="small muted">${L("بانک نیست", "no database")}</span>` : s.action_needed ? `${stateChip(s.action_critical ? "err" : "warn", L(`${num(s.action_needed)} بسته`, `${s.action_needed} package(s)`))}<div class="small muted mono ltr">${esc((s.action_top || []).slice(0, 3).join(", "))}</div>` : s.fixable ? stateChip("", L(`${num(s.fixable)} مورد کم‌اهمیت‌تر`, `${s.fixable} lower`)) : stateChip("ok", L("ندارد", "None"))}</td>
          <td class="small">${s.no_fix != null ? num(s.no_fix) : "—"}</td>
          <td class="small mono ltr">${esc(s.kernel || "—")}${s.kernel_findings && s.kernel_findings.cves ? `<div>${vsevChip(s.kernel_findings.severity)} <span class="muted">${num(s.kernel_findings.cves)} CVE</span></div>` : ""}</td>
          <td class="small nowrap">${esc(d.evaluated_at ? when(d.evaluated_at) : "—")}</td></tr>`; }).join("")}</tbody></table></div></div>`
        : `<div class="card">${emptyState("shield", L("هنوز دستگاهی وصل نیست", "No device is connected yet"))}</div>`}
      <p class="muted small">${L("ایمن‌سازی هر بار که دستگاه به کنسول وصل می‌شود (به طور پیش‌فرض هر ۵ دقیقه) بررسی می‌شود. روی هر دستگاه بزنید تا ایرادها و راه حل هر کدام را ببینید. روی خود دستگاه، دستور kiosk-mav-ctl host-check وضعیت را نشان می‌دهد و sudo kiosk-mav-ctl harden تنظیمات امنیتی نصب را برمی‌گرداند.", "Hardening is checked at every device check-in (every 5 minutes by default). Tap a device to see each problem and how to fix it. On the device itself: kiosk-mav-ctl host-check, and to put the installed hardening back: sudo kiosk-mav-ctl harden")}</p>
    </div>`;
    bindTabs(box, "security");
    $$("[data-sec-dev]", box).forEach((tr) => tr.addEventListener("click", () => securitySheet(Number(tr.dataset.secDev))));
  }
  $$("[data-sec-tab]", box).forEach((b) => b.addEventListener("click", () => { S.adminTab.security = b.dataset.secTab; drawPage(); }));
  $("#sec-recheck", box).addEventListener("click", (e) => busy(e.currentTarget, L("در حال بررسی…", "Checking…"), async () => {
    try { const r = await api("/api/central/security/recheck", { method: "POST" }); toast(L(`${num(r.evaluated)} دستگاه بررسی شد.`, `${r.evaluated} device(s) checked.`), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
  }));
};

/* ---------------------------------------------------------------- central: antivirus updates */
// 2.9.2: ESET joins ClamAV and Kaspersky
const AV_NAMES = { clamav: "ClamAV", kesl: "Kaspersky (KESL)", eset: "ESET" };
// 2.10: the central console builds every antivirus engine as a container image and hands it to the devices
const ENGINE_INPUTS = {
  clamav: () => L("بانک ویروس: از تصویر رسمی ClamAV در Docker Hub (پیشنهادی؛ بانک ویروس هر روز تازه است)، از فایل‌های .cvd که در صفحه «به‌روزرسانی آنتی‌ویروس» به کنسول داده‌اید، یا با بارگذاری main.cvd، daily.cvd و bytecode.cvd همین‌جا.", "Database: from the official ClamAV image on Docker Hub (recommended; refreshed daily), from the .cvd files you gave the console on “Antivirus updates”, or by uploading main.cvd, daily.cvd and bytecode.cvd here."),
  yara: () => L("قانون‌های YARA سازمان (فایل‌های .yar یا .yara). قانونی که کامپایل نشود ساخت را متوقف می‌کند. یک قانون آزمایشی EICAR همیشه اضافه می‌شود تا آزمایش سلامت کار کند.", "Your organisation's YARA rules (.yar or .yara). A rule that does not compile stops the build. An EICAR test rule is always added so the health test works."),
  eset: () => L("فایل نصب ESET Server Security for Linux را کنسول خودش از سایت ESET می‌گیرد (فقط اگر کنسول اینترنت ندارد فایل .bin را بدهید). لایسنس: کلید لایسنس در فایلی به نام key.txt (پیشنهادی؛ تمدید با همان کلید خودکار به‌روز می‌شود) یا فایل لایسنس آفلاین (.lf)؛ اختیاری modules.tgz (ماژول‌های یک ESET به‌روز، راهنما) تا فقط تغییرات دانلود شود. هر فایلی که بدهید فقط جای فایل هم‌نوع خودش را می‌گیرد و بقیه سر جایشان می‌مانند. محافظت بلادرنگ و ماژول‌های دیگر در کانتینر خاموش می‌شوند؛ فقط اسکن درخواستی می‌ماند.", "ESET Server Security for Linux's installer is downloaded by the console from ESET (give the .bin only when the console has no internet). Licence: the licence key in a file named key.txt (recommended; a renewal under the same key updates by itself) or an offline licence file (.lf); optionally modules.tgz (the modules of an updated ESET, see the guide) so only the changes are downloaded. Each file you give replaces only the file of its own kind; the others stay. Real-time protection and the other modules are turned off in the container; only on-demand scanning stays."),
  kesl: () => L("بسته نصب Kaspersky Endpoint Security for Linux (فایل .deb؛ اگر نشانی دانلود داخلی دارید، در «نشانی» بدهید تا کنسول خودش بگیرد) و فایل کلید (.key) یا key.txt با کد فعال‌سازی؛ اختیاری updates.tgz (بانک ویروس یک KESL به‌روز، راهنما) تا فقط تغییرات دانلود شود. هر فایلی که بدهید فقط جای فایل هم‌نوع خودش را می‌گیرد. محافظت بلادرنگ (File Threat Protection) و ماژول‌های دیگر خاموش می‌شوند.", "The Kaspersky Endpoint Security for Linux package (.deb; with an internal download address, set it under “Address” and the console takes it itself) and a key file (.key) or key.txt with an activation code; optionally updates.tgz (the databases of an updated KESL, see the guide) so only the changes are downloaded. Each file you give replaces only the file of its own kind. File Threat Protection and the other modules are turned off."),
  mdatp: () => L("بسته mdatp (فایل .deb از Microsoft) و اسکریپت ورود به سازمان (MicrosoftDefenderATPOnboardingLinuxServer.py، از Microsoft Defender portal). حالت فقط-اسکن (passive) و بدون حسگر eBPF تنظیم می‌شود.", "The mdatp package (.deb from Microsoft) and the onboarding script (MicrosoftDefenderATPOnboardingLinuxServer.py from the Microsoft Defender portal). Set to scan-only (passive) without the eBPF sensor."),
};
// 2.10.1: what a running build is doing right now (so a long build never looks stuck)
const BUILD_PHASES = [
  [/^download the official ClamAV image/, () => L("دانلود تصویر رسمی ClamAV (بانک ویروس تازه)", "Downloading the official ClamAV image (fresh database)")],
  [/^update the databases with freshclam/, () => L("تازه کردن بانک ویروس با freshclam", "Refreshing the database with freshclam")],
  [/^launch /, () => L("راه‌اندازی کانتینر ساخت از Ubuntu 24.04", "Starting the build container from Ubuntu 24.04")],
  [/^run the recipe/, () => L("نصب و آماده‌سازی آنتی‌ویروس داخل کانتینر", "Installing and preparing the engine in the container")],
  [/^stop the build container/, () => L("بستن کانتینر ساخت", "Stopping the build container")],
  [/^publish /, () => L("ساختن ایمیج از کانتینر", "Making the image from the container")],
  [/^export the image file/, () => L("نوشتن فایل ایمیج", "Writing the image file")],
  [/^sign and publish/, () => L("امضا و انتشار برای دستگاه‌ها", "Signing and publishing for the devices")],
  // 2.14: refresh of the last published image (no reinstall) and licences
  [/^start from the last published image/, () => L("شروع از آخرین نسخه منتشرشده (بدون نصب دوباره)", "Starting from the last published version (no reinstall)")],
  [/^run the vendor update/, () => L("به‌روزرسانی رسمی خود سازنده داخل کانتینر", "Running the vendor's own update in the container")],
  [/^start ESET in the last published image/, () => L("راه‌اندازی ESET نسخه قبلی", "Starting ESET from the previous version")],
  [/^start Kaspersky in the last published image/, () => L("راه‌اندازی کسپرسکی نسخه قبلی", "Starting Kaspersky from the previous version")],
  [/^activate the new licence/, () => L("فعال کردن لایسنس جدید", "Activating the new licence")],
  [/^add the next licence as the reserve key/, () => L("افزودن لایسنس بعدی به‌عنوان کلید رزرو", "Adding the next licence as the reserve key")],
  [/^update the detection modules from ESET$/, () => L("به‌روزرسانی ماژول‌های ESET", "Updating ESET's modules")],
  [/^update the Kaspersky databases$/, () => L("به‌روزرسانی بانک ویروس کسپرسکی", "Updating Kaspersky's databases")],
];
function buildStepLabel(s) { const m = BUILD_PHASES.find(([re]) => re.test(s)); return m ? m[1]() : s; }
function buildProgress(b, pid) {
  if (!b || b.state !== "building") return "";
  const pr = b.progress || {};
  const steps = pr.steps || [];
  const since = b.started_at ? Math.max(0, Math.round((Date.now() - Date.parse(b.started_at)) / 1000)) : 0;
  const mins = `${Math.floor(since / 60)}:${String(since % 60).padStart(2, "0")}`;
  const list = steps.map((s, i) => {
    const last = i === steps.length - 1;
    const known = BUILD_PHASES.some(([re]) => re.test(s.text));
    return `<div class="row" style="gap:8px;align-items:flex-start${known ? "" : ";padding-inline-start:22px"}">${last ? orb("solving", 16) : ic("check", "ic-sm")}<span class="${known ? "" : "small"}" ${known ? "" : 'dir="ltr"'}>${esc(buildStepLabel(s.text))}</span><span class="small muted mono" style="margin-inline-start:auto">${esc(s.at)}</span></div>`;
  }).join("");
  return `<div class="stack-sm" data-bprog style="border:1px solid var(--border);border-radius:10px;padding:10px">
    <div class="row" style="justify-content:space-between;gap:8px;flex-wrap:wrap"><b>${b.mode === "refresh" ? L("مراحل به‌روزرسانی", "Update steps") : L("مراحل ساخت", "Build steps")}</b><span class="small muted">${L(`زمان سپری‌شده ${mins}`, `elapsed ${mins}`)}${pr.last_line_at ? ` · ${L("آخرین خروجی", "last output")} ${esc(pr.last_line_at)}` : ""}</span>
      <button type="button" class="btn btn-quiet btn-sm" data-ecancel="${esc(pid || "")}">${ic("x", "ic-sm")}<span>${L("لغو", "Cancel")}</span></button></div>
    ${list || `<div class="wait-line">${orb("connecting", 16)}<span>${L("در حال آماده‌سازی…", "Getting ready…")}</span></div>`}
    ${(pr.tail || []).length ? `<pre class="pre" dir="ltr" style="margin:0;max-height:180px;overflow:auto;font-size:11px">${esc(pr.tail.join("\n"))}</pre>` : ""}
    <div class="small muted">${L("ساخت بسته به سرعت اینترنت کنسول از چند دقیقه تا بیش از یک ساعت طول می‌کشد (دانلود بانک ویروس سازنده). تا وقتی «آخرین خروجی» جلو می‌رود، کار در جریان است. می‌توانید از این صفحه بیرون بروید.", "Depending on the console's internet speed a build takes from a few minutes to over an hour (the vendor's database download). While “last output” keeps moving, the build is working. You can leave this page.")}</div></div>`;
}
function scheduleLine(e, tz) {
  const s = e.schedule || {};
  const auto = e.pack_id === "clamav" || e.pack_id === "yara";
  const hrs = Array.from({ length: 24 }, (_, h) => `<option value="${h}" ${Number(s.hour) === h ? "selected" : ""}>${String(h).padStart(2, "0")}:00</option>`).join("");
  return `<div class="stack-sm" style="border-top:1px solid var(--border);padding-top:8px">
    <label class="row" style="gap:8px"><input type="checkbox" data-es-on="${esc(e.pack_id)}" ${s.enabled ? "checked" : ""} ${!auto && !(e.kept_inputs || []).length ? "disabled" : ""}><span>${L("ساخت خودکار با بانک ویروس تازه", "Rebuild automatically with a fresh database")}</span></label>
    <div class="row wrap" style="gap:8px;align-items:center"><span class="small">${L("ساعت", "At")}</span><select class="select" style="width:auto" data-es-hour="${esc(e.pack_id)}" aria-label="${L("ساعت ساخت", "Build hour")}">${hrs}</select>${tz ? `<span class="small muted">${L(`به ساعت کنسول، ${esc(tz)}`, `console time, ${esc(tz)}`)}</span>` : ""}
      <span class="small">${L("هر", "every")}</span><select class="select" style="width:auto" data-es-days="${esc(e.pack_id)}" aria-label="${L("هر چند روز", "Every how many days")}">${[1, 2, 3, 7, 14].map((n) => `<option value="${n}" ${Number(s.every_days) === n ? "selected" : ""}>${L(`${num(n)} روز`, n === 1 ? "day" : `${n} days`)}</option>`).join("")}</select>
      ${e.pack_id === "clamav" ? `<select class="select" style="width:auto" data-es-src="clamav" aria-label="${L("منبع", "Source")}"><option value="official" ${s.source !== "console" ? "selected" : ""}>${L("از تصویر رسمی", "official image")}</option><option value="console" ${s.source === "console" ? "selected" : ""}>${L("از .cvd های کنسول", "console's .cvd files")}</option></select>` : ""}</div>
    <div class="small muted">${e.pack_id === "clamav" ? L("اگر بانک ویروس عوض نشده باشد نسخه جدیدی منتشر نمی‌شود.", "Nothing is published when the database did not change.") : auto ? "" : (e.kept_inputs || []).length ? L(`با فایل‌های آخرین ساخت: ${(e.kept_inputs || []).join("، ")}`, `Uses the files of the last build: ${(e.kept_inputs || []).join(", ")}`) : L("یک بار دستی بسازید؛ ساخت خودکار فایل‌های همان ساخت را دوباره به کار می‌برد.", "Build it once by hand; the automatic build reuses that build's files.")}${s.last_run ? ` · ${L("آخرین اجرای خودکار", "last automatic run")} ${esc(when(s.last_run))}` : ""}</div></div>`;
}
/* 2.14: licences and installers of the container engines: nothing to hand over again */
const SLOT_NAMES = () => ({ installer: L("فایل نصب", "installer"), licence: L("لایسنس", "licence"), seed: L("ماژول‌های اولیه", "starting modules"), rules: L("قانون‌ها", "rules"), databases: L("بانک ویروس", "databases") });
function inputsLine(e) {
  const by = e.inputs || {};
  const names = Object.keys(by);
  if (!names.length || e.pack_id === "clamav") return "";
  const sn = SLOT_NAMES();
  const parts = names.map((k) => `${esc(sn[k] || k.replace(/^file:/, ""))}: <span class="mono ltr">${esc(by[k].join(", "))}</span>`);
  const miss = (e.slots || []).filter((k) => (k === "installer" || k === "licence") && !by[k]);
  return `<div class="small muted">${L("فایل‌هایی که کنسول نگه می‌دارد", "Files the console keeps")}: ${parts.join(" · ")}${miss.length ? ` · <span style="color:var(--danger)">${L("ندارد", "missing")}: ${esc(miss.map((k) => sn[k] || k).join("، "))}</span>` : ""}</div>`;
}
function licenceBlock(e) {
  if (!e.licensed || !e.published) return "";
  const lic = e.licence;
  const left = lic?.days_left;
  const chip = !lic ? stateChip("", L("هنوز خوانده نشده", "Not read yet"))
    : lic.active === false ? stateChip("err", L("فعال نیست", "Not activated"))
    : left == null ? stateChip("", lic.status || "—")
    : left < 0 ? stateChip("err", L("تمام شده", "Ended"))
    : left <= 7 ? stateChip("err", L(`${num(left)} روز مانده`, `${left} day(s) left`))
    : left <= 30 ? stateChip("warn", L(`${num(left)} روز مانده`, `${left} day(s) left`))
    : stateChip("ok", L("معتبر", "Valid"));
  const nxt = (e.next_licence || []).length;
  const res = lic?.reserve;
  const nextText = nxt ? (e.reserve === "vendor" ? L("لایسنس بعدی به‌عنوان کلید رزرو داخل آنتی‌ویروس است و خودش سر موعد جایگزین می‌شود.", "The next licence is the engine's reserve key and takes over by itself when the current one ends.")
      : L("لایسنس بعدی آماده است؛ کنسول یک روز پیش از پایان لایسنس فعلی خودش آن را فعال می‌کند.", "The next licence is ready; the console activates it by itself a day before the current one ends."))
    : res ? L("یک کلید رزرو در آنتی‌ویروس هست.", "The engine holds a reserve key.") : "";
  return `<div class="stack-sm" data-lic="${esc(e.pack_id)}" style="border-top:1px solid var(--border);padding-top:8px">
    <div class="row wrap" style="gap:8px;justify-content:space-between"><div class="row wrap" style="gap:8px"><b>${L("لایسنس", "Licence")}</b>${chip}
      <span class="small muted">${lic?.expires ? L(`تا ${esc(lic.expires)}`, `until ${esc(lic.expires)}`) : ""}${lic?.checked_at ? ` · ${L("خوانده‌شده", "read")} ${esc(when(lic.checked_at))}` : ""}</span></div>
      <div class="row wrap" style="gap:8px"><button type="button" class="btn btn-secondary btn-sm" data-elic="current" data-pid="${esc(e.pack_id)}">${ic("key", "ic-sm")}<span>${L("لایسنس جدید", "New licence")}</span></button>
        <button type="button" class="btn btn-quiet btn-sm" data-elic="next" data-pid="${esc(e.pack_id)}">${ic("plus", "ic-sm")}<span>${L("لایسنس بعدی", "Next licence")}</span></button>
        ${nxt ? `<button type="button" class="btn btn-quiet btn-sm" data-elic-clear="${esc(e.pack_id)}" aria-label="${L("حذف لایسنس بعدی", "Remove the next licence")}">${ic("trash", "ic-sm")}</button>` : ""}</div></div>
    ${nextText ? `<div class="small muted">${nextText}</div>` : ""}
    ${lic?.raw?.length ? `<details><summary class="muted small" style="cursor:pointer">${L("گزارش لایسنس سازنده", "The vendor's licence report")}</summary><pre class="pre" dir="ltr" style="margin-top:6px;max-height:200px;overflow:auto;font-size:11px">${esc(lic.raw.join("\n"))}</pre></details>` : ""}</div>`;
}
const INSTALLER_STAGE = () => ({
  queued: L("در صف", "Queued"), connecting: L("اتصال به سرور سازنده", "Connecting to the vendor"), checking_space: L("بررسی فضای دیسک کنسول", "Checking the console's disk space"),
  downloading: L("در حال دانلود", "Downloading"), verifying: L("بررسی فایل دریافتی", "Checking the downloaded file"), saving: L("جایگزینی فایل نصب", "Replacing the installer"),
  done: L("تمام شد", "Finished"), failed: L("ناموفق", "Failed"), cancelled: L("لغو شد", "Cancelled"),
});
function installerJobHtml(j, pid) {
  if (!j || !j.state) return "";
  const S_ = INSTALLER_STAGE();
  if (j.state === "running") {
    const pct = j.stage === "downloading" && j.size ? Math.min(100, Math.round((100 * j.bytes) / j.size)) : null;
    const line = j.stage === "downloading"
      ? [j.size ? L(`${bytes(j.bytes)} از ${bytes(j.size)} (${num(pct)}٪)`, `${bytes(j.bytes)} of ${bytes(j.size)} (${pct}%)`) : bytes(j.bytes), rateText(j.speed), j.size && j.speed ? etaText((j.size - j.bytes) / j.speed) : ""].filter(Boolean).join(" · ")
      : S_[j.stage] || j.stage;
    return `<div class="stack-sm" role="status" aria-live="polite" style="border:1px solid var(--border);border-radius:10px;padding:10px">
      <div class="row" style="justify-content:space-between;gap:8px;flex-wrap:wrap"><b>${L("دانلود فایل نصب از سازنده", "Downloading the installer from the vendor")}</b>
        <button type="button" class="btn btn-quiet btn-sm" data-icancel="${esc(pid)}">${ic("x", "ic-sm")}<span>${L("لغو دانلود", "Cancel")}</span></button></div>
      <div class="small muted">${L("مرحله", "Stage")}: ${esc(S_[j.stage] || j.stage)}${j.then_build ? " · " + L("بعد از آن ساخت شروع می‌شود", "the build follows") : ""}</div>
      <div class="progress ${pct == null ? "indet" : ""}"><span style="width:${pct == null ? 30 : pct}%"></span></div>
      <div class="small muted">${esc(line)}</div>
      <div class="small muted">${L("می‌توانید از این صفحه بروید؛ دانلود روی خود کنسول ادامه پیدا می‌کند. با لغو، فایل نیمه‌کاره پاک می‌شود و فایل نصب قبلی سر جایش می‌ماند.", "You can leave this page; the download continues on the console. Cancelling deletes the partial file and keeps the previous installer.")}</div></div>`;
  }
  const kind = j.state === "done" ? "info" : j.state === "cancelled" ? "warn" : "err";
  const msg = j.state === "done" ? (j.unchanged ? L("سازنده نسخه تازه‌ای منتشر نکرده است؛ فایل نصب کنسول همان آخرین نسخه است.", "The vendor has published nothing newer; the console's installer is the latest.") : L("فایل نصب تازه گرفته شد.", "A new installer was downloaded.")) : j.state === "cancelled" ? L("دانلود لغو شد؛ فایل نصب قبلی سر جایش است.", "The download was cancelled; the previous installer stays.") : esc(said(j.error));
  return `<div class="banner ${kind}">${ic(kind === "info" ? "check" : "alert")}<div class="b-body"><div class="b-text">${msg} · ${esc(when(j.finished_at))}</div></div></div>`;
}
function installerBlock(e) {
  const i = e.installer;
  if (!i) return "";
  const failedLast = i.last_error && (!i.downloaded_at || (i.last_error_at || "") > i.downloaded_at);
  const chip = !i.url ? stateChip("off", L("دانلود خودکار خاموش", "Automatic download off"))
    : failedLast ? stateChip("err", L("دانلود نشد", "Download failed")) : i.check_error ? stateChip("warn", L("بررسی نشد", "Could not check"))
    : i.available ? stateChip("tint", L("نسخه تازه آماده دانلود", "Update available")) : i.downloaded_at ? stateChip("ok", L("به‌روز", "Up to date")) : stateChip("", L("هنوز دانلود نشده", "Not downloaded yet"));
  return `<div class="stack-sm" style="border-top:1px solid var(--border);padding-top:8px">
    <div class="row wrap" style="gap:8px;justify-content:space-between"><div class="row wrap" style="gap:8px"><b>${L("فایل نصب از سایت سازنده", "Installer from the vendor's site")}</b>${chip}</div>
      <div class="row wrap" style="gap:8px">${i.url ? `<button type="button" class="btn btn-quiet btn-sm" data-icheck="${esc(e.pack_id)}">${ic("refresh", "ic-sm")}<span>${L("بررسی نسخه تازه", "Check for updates")}</span></button>
        <button type="button" class="btn btn-secondary btn-sm" data-idl="${esc(e.pack_id)}" ${i.job?.state === "running" ? "disabled" : ""}>${ic("download", "ic-sm")}<span>${L("دریافت و ساختن", "Download and build")}</span></button>` : ""}
        <button type="button" class="btn btn-quiet btn-sm" data-isrc="${esc(e.pack_id)}">${ic("sliders", "ic-sm")}<span>${L("نشانی", "Address")}</span></button></div></div>
    <div class="small muted mono ltr" style="overflow-wrap:anywhere">${esc(i.url || L("بدون نشانی؛ فایل نصب را با «ساختن» بدهید.", "No address; give the installer with “Build”."))}</div>
    <div class="small muted">${[i.downloaded_at ? L(`آخرین دانلود: ${when(i.downloaded_at)}${i.size ? ` (${bytes(i.size)})` : ""}`, `Last download: ${when(i.downloaded_at)}${i.size ? ` (${bytes(i.size)})` : ""}`) : "", i.checked_at ? L(`آخرین بررسی: ${when(i.checked_at)}`, `Last check: ${when(i.checked_at)}`) : "", i.url && i.auto ? L("پیش از هر ساخت خودکار بررسی می‌شود", "checked before every automatic build") : ""].filter(Boolean).map(esc).join(" · ")}</div>
    ${failedLast || i.check_error ? `<div class="small" style="color:var(--danger)">${esc(said(failedLast ? i.last_error : i.check_error))}</div>` : ""}
    <div data-ijob="${esc(e.pack_id)}">${installerJobHtml(i.job, e.pack_id)}</div></div>`;
}
function bindBuildCancel(box) {
  $$("[data-ecancel]", box).forEach((b) => { if (b.dataset.bound) return; b.dataset.bound = "1"; b.addEventListener("click", async () => {
    if (!(await confirmSheet({ title: L("ساخت لغو شود؟", "Cancel the build?"), text: L("کانتینر ساخت پاک می‌شود و چیزی منتشر نمی‌شود. دستگاه‌ها همان نسخه‌ای را که دارند نگه می‌دارند.", "The build container is deleted and nothing is published. The devices keep the version they run."), confirm: L("لغو ساخت", "Cancel the build"), danger: true }))) return;
    try { await api(`/api/central/engines/${encodeURIComponent(b.dataset.ecancel)}/cancel`, { method: "POST" }); toast(L("ساخت لغو می‌شود…", "Cancelling…"), "ok"); } catch (err) { toast(err.message, "err"); }
  }); });
}
function bindInstallerCancel(box) {
  $$("[data-icancel]", box).forEach((c) => { if (c.dataset.bound) return; c.dataset.bound = "1"; c.addEventListener("click", async () => {
    try { await api(`/api/central/engines/${encodeURIComponent(c.dataset.icancel)}/cancel`, { method: "POST" }); toast(L("دانلود لغو می‌شود…", "Cancelling…"), "ok"); } catch (err) { toast(err.message, "err"); }
  }); });
}
function bindEngineLifecycle(box, d) {
  const find = (pid) => d.engines.find((x) => x.pack_id === pid);
  $$("[data-eref]", box).forEach((b) => b.addEventListener("click", (ev) => busy(ev.currentTarget, L("در حال شروع…", "Starting…"), async () => {
    try { await api(`/api/central/engines/${encodeURIComponent(b.dataset.eref)}/refresh`, { method: "POST" }); toast(L("به‌روزرسانی شروع شد؛ وضعیتش همین‌جا دیده می‌شود.", "The update started; its state shows here."), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
  })));
  bindBuildCancel(box);
  $$("[data-elic]", box).forEach((b) => b.addEventListener("click", () => licenceSheet(find(b.dataset.pid), b.dataset.elic)));
  $$("[data-elic-clear]", box).forEach((b) => b.addEventListener("click", async () => {
    if (!(await confirmSheet({ title: L("لایسنس بعدی حذف شود؟", "Remove the next licence?"), text: L("فقط از کنسول پاک می‌شود. کلید رزروی که از قبل داخل آنتی‌ویروس است با ساخت بعدی از نو باقی نمی‌ماند.", "It is removed from the console only. A reserve key already inside the engine is gone after the next build from scratch."), confirm: L("حذف", "Remove"), danger: true }))) return;
    try { await api(`/api/central/engines/${encodeURIComponent(b.dataset.elicClear)}/licence/next`, { method: "DELETE" }); toast(L("حذف شد.", "Removed."), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
  }));
  $$("[data-icheck]", box).forEach((b) => b.addEventListener("click", (ev) => busy(ev.currentTarget, L("در حال بررسی…", "Checking…"), async () => {
    try { const v = await api(`/api/central/engines/${encodeURIComponent(b.dataset.icheck)}/installer/check`, { method: "POST" });
      toast(v.check_error ? v.check_error : v.available ? L("نسخه تازه آماده دانلود است.", "An update is available.") : L("فایل نصب کنسول همان آخرین نسخه است.", "The console's installer is the latest."), v.check_error ? "err" : "ok"); drawPage();
    } catch (err) { toast(err.message, "err"); }
  })));
  $$("[data-idl]", box).forEach((b) => b.addEventListener("click", (ev) => busy(ev.currentTarget, L("در حال شروع…", "Starting…"), async () => {
    try { await api(`/api/central/engines/${encodeURIComponent(b.dataset.idl)}/installer/download`, { method: "POST", json: { force: false, build: true } }); drawPage(); } catch (err) { toast(err.message, "err"); }
  })));
  $$("[data-isrc]", box).forEach((b) => b.addEventListener("click", () => installerSourceSheet(find(b.dataset.isrc))));
  bindInstallerCancel(box);
}
function licenceSheet(e, which) {
  const isNext = which === "next";
  const eset = e.pack_id === "eset";
  const s = sheet({ title: isNext ? L(`لایسنس بعدی ${e.engine?.name || e.pack_id}`, `Next licence for ${e.engine?.name || e.pack_id}`) : L(`لایسنس جدید ${e.engine?.name || e.pack_id}`, `New licence for ${e.engine?.name || e.pack_id}`),
    body: `<p class="muted small">${isNext
      ? (e.reserve === "vendor" ? L("لایسنسی که بعد از لایسنس فعلی به کار می‌رود. همین الان به‌عنوان کلید رزرو به آنتی‌ویروس داده می‌شود و خود آنتی‌ویروس وقتی لایسنس فعلی تمام شد به آن می‌رود. فایل کلید (.key) بهتر است، چون روی کیوسک‌ها بدون اینترنت هم فعال می‌شود.", "The licence that follows the current one. It is given to the engine as its reserve key now, and the engine switches to it when the current one ends. A key file (.key) is better: it activates on the kiosks without the internet too.")
        : L("لایسنسی که بعد از لایسنس فعلی به کار می‌رود. کنسول آن را نگه می‌دارد و یک روز پیش از پایان لایسنس فعلی خودش فعالش می‌کند و نسخه جدید را به دستگاه‌ها می‌دهد. هر وقت خواستید، حتی ماه‌ها زودتر، آن را بدهید.", "The licence that follows the current one. The console keeps it, activates it by itself a day before the current one ends and hands the new version to the devices. Give it whenever you like, even months ahead."))
      : L("لایسنس فعلی را عوض می‌کند و همین الان فعال می‌شود. فقط لایسنس عوض می‌شود: فایل نصب و بقیه فایل‌ها سر جایشان می‌مانند و آنتی‌ویروس از نو نصب نمی‌شود.", "Replaces the current licence and activates it now. Only the licence changes: the installer and the other files stay, and the engine is not reinstalled.")}</p>
      ${field(eset ? L("کلید لایسنس", "Licence key") : L("کلید یا کد فعال‌سازی", "Key or activation code"), `<input class="input ltr mono" id="lic-code" maxlength="64" autocomplete="off" placeholder="${eset ? "XXXX-XXXX-XXXX-XXXX-XXXX" : "XXXXX-XXXXX-XXXXX-XXXXX"}">`, eset ? L("با کلید، لایسنسی که نزد ESET با همان کلید تمدید شود خودکار به‌روز می‌شود و کاری لازم نیست.", "With a key, a renewal at ESET under the same key updates by itself; nothing to do.") : "")}
      <div class="small muted" style="text-align:center">${L("یا", "or")}</div>
      <div class="field"><label>${eset ? L("فایل لایسنس آفلاین (.lf)", "Offline licence file (.lf)") : L("فایل کلید (.key)", "Key file (.key)")}</label><input type="file" id="lic-file" accept="${eset ? ".lf" : e.pack_id === "kesl" ? ".key" : ""}"></div>
      <div class="field-error" id="lic-err" hidden></div>`,
    foot: `<button type="button" class="btn btn-primary" id="lic-go">${ic("key")}<span>${isNext ? L("ذخیره لایسنس بعدی", "Save the next licence") : L("فعال کردن", "Activate")}</span></button>` });
  const err = (m) => { const el = $("#lic-err", s.el); el.textContent = m; el.hidden = false; };
  $("#lic-go", s.el).addEventListener("click", (ev) => busy(ev.currentTarget, L("در حال ارسال…", "Sending…"), async () => {
    const code = $("#lic-code", s.el).value.trim();
    const file = ($("#lic-file", s.el).files || [])[0];
    if (!code && !file) { err(L("کلید را بنویسید یا فایل لایسنس را انتخاب کنید.", "Type the key or choose the licence file.")); return; }
    if (code && file) { err(L("فقط یکی را بدهید: کلید یا فایل.", "Give one: the key or the file.")); return; }
    const fd = new FormData();
    fd.append("which", which);
    if (code) fd.append("code", code);
    if (file) fd.append("files", file);
    try {
      const data = await sendFile(`/api/central/engines/${encodeURIComponent(e.pack_id)}/licence`, fd);
      s.close();
      const m = { refresh: L("لایسنس ذخیره شد و به‌روزرسانی برای فعال کردنش شروع شد.", "Saved; an update that activates it has started."), full: L("لایسنس ذخیره شد و ساخت شروع شد.", "Saved; the build has started."), download: L("لایسنس ذخیره شد؛ فایل نصب دانلود و بعد ساخته می‌شود.", "Saved; the installer is being downloaded, then the build starts."), queued: L("لایسنس ذخیره شد؛ بعد از ساختی که در جریان است به کار می‌رود.", "Saved; it is used after the build that is running."), stored: isNext ? L("لایسنس بعدی ذخیره شد.", "The next licence is saved.") : L("لایسنس ذخیره شد؛ برای ساختن، فایل نصب هم لازم است.", "Saved; a build also needs the installer.") }[data.build] || L("ذخیره شد.", "Saved.");
      toast(m, "ok"); drawPage();
    } catch (ex) { err(ex.message); }
  }));
}
function installerSourceSheet(e) {
  const i = e.installer || {};
  const s = sheet({ title: L("نشانی دانلود فایل نصب", "Installer download address"),
    body: `<p class="muted small">${L("کنسول فایل نصب را از این نشانی می‌گیرد: پیش از هر ساخت خودکار بررسی می‌کند سازنده نسخه تازه‌ای منتشر کرده یا نه و فقط در آن صورت دانلود و از نو می‌سازد. اگر کنسول به اینترنت دسترسی ندارد، نشانی آینه داخلی سازمان را بدهید یا خالی بگذارید و فایل نصب را با «ساختن» بدهید.", "The console takes the installer from this address: before every automatic build it checks whether the vendor published a newer one, and only then downloads it and builds from scratch. Without internet on the console, give your internal mirror's address, or leave it empty and give the installer with “Build”.")}</p>
      ${field(L("نشانی", "Address"), `<input class="input ltr mono" id="is-url" maxlength="500" value="${esc(i.url || "")}" placeholder="https://">`, i.default_url ? L(`نشانی رسمی سازنده: ${esc(i.default_url)}`, `The vendor's official address: ${esc(i.default_url)}`) : L("این سازنده نشانی عمومی ثابتی ندارد؛ نشانی آینه داخلی یا نشانی‌ای که سازنده به شما داده را بنویسید.", "This vendor has no fixed public address; give your internal mirror or the address the vendor gave you."))}
      ${field(L("اثر انگشت فایل، SHA-256 (اختیاری)", "File fingerprint, SHA-256 (optional)"), `<input class="input ltr mono" id="is-sha" maxlength="100" value="${esc(i.want_sha256 || "")}" autocapitalize="none" spellcheck="false" />`, L("اگر نوشته شود، فقط همان فایل پذیرفته می‌شود. برای نشانی http (بدون رمزگذاری) لازم است.", "When given, only exactly that file is accepted. An http address (without encryption) needs it."))}
      <div class="group">${toggleRow("is-auto", L("پیش از هر ساخت خودکار بررسی شود", "Check before every automatic build"), L("اگر خاموش باشد، فقط با دکمه «دریافت و ساختن» دانلود می‌شود.", "When off, it downloads only with “Download and build”."), i.auto !== false)}</div>
      <div class="field-error" id="is-err" hidden></div>`,
    foot: `${i.default_url ? `<button type="button" class="btn btn-quiet" id="is-default">${L("نشانی رسمی", "Official address")}</button>` : ""}<button type="button" class="btn btn-primary" id="is-go">${L("ذخیره", "Save")}</button>` });
  if ($("#is-default", s.el)) $("#is-default", s.el).addEventListener("click", () => { $("#is-url", s.el).value = i.default_url; });
  $("#is-go", s.el).addEventListener("click", (ev) => busy(ev.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
    try { await api(`/api/central/engines/${encodeURIComponent(e.pack_id)}/installer`, { method: "PUT", json: { url: $("#is-url", s.el).value.trim(), sha256: $("#is-sha", s.el).value.trim(), auto: $("#is-auto", s.el).checked } }); s.close(); toast(L("ذخیره شد.", "Saved."), "ok"); drawPage(); }
    catch (err) { const el = $("#is-err", s.el); el.textContent = err.message; el.hidden = false; }
  }));
}
PAGES.enginectr = async (box) => {
  const d = await api("/api/central/engines");
  const nm = (e) => e.engine?.name || e.pack_id;
  const state = (b) => !b ? "" : b.state === "building" ? stateChip("tint", b.mode === "refresh" ? L("در حال به‌روزرسانی…", "Updating…") : L("در حال ساخت…", "Building…")) : b.state === "failed" ? stateChip("err", L("ساخت ناموفق", "Build failed")) : b.state === "cancelled" ? stateChip("warn", L("لغو شد", "Cancelled")) : stateChip("ok", b.mode === "refresh" ? L("به‌روز شد", "Updated") : L("ساخته شد", "Built"));
  box.innerHTML = `${pageHead(L("آنتی‌ویروس‌های کانتینری", "Engine containers"), L("کنسول هر آنتی‌ویروس را همراه بانک ویروسش در یک کانتینر Incus بدون شبکه می‌سازد، با کلید خودش امضا می‌کند و به دستگاه‌ها می‌دهد. دستگاه نسخه جدید را کنار نسخه فعلی راه می‌اندازد و فقط اگر با فایل آزمایشی EICAR درست کار کرد جایگزین می‌کند.", "The console builds each engine with its database in an Incus container without a network, signs it with its own key and hands it to the devices. A device starts the new version next to the current one and switches only when it handles the EICAR test file correctly."))}
    ${d.incus ? "" : `<div class="banner warn" style="margin-bottom:16px">${ic("alert")}<div class="b-body"><div class="b-title">${L("Incus روی کنسول نصب نیست", "Incus is not installed on the console")}</div><div class="b-text">${L("برای ساختن آنتی‌ویروس‌ها Incus لازم است (راهنما، بخش «آنتی‌ویروس‌های کانتینری»).", "Building engines needs Incus (guide, “Engine containers”).")}</div></div></div>`}
    <div class="stack">${d.engines.map((e) => { const p = e.published, b = e.build; return `<div class="card stack-sm">
      <div class="row" style="justify-content:space-between;gap:12px;flex-wrap:wrap"><div style="min-width:0">
        <div class="row wrap"><span class="item-title">${esc(nm(e))}</span>${state(b)}</div>
        <div class="small muted">${p ? esc(`${L("سریال", "Serial")} ${p.serial} · ${p.engine?.version || ""} · ${L("بانک", "db")} ${p.db?.version || "—"} · ${when(p.published_at)} · ${bytes(p.size)} · ${p.actor}`) : L("هنوز ساخته نشده", "Not built yet")}</div>
        <div class="small muted">${L(`${num(e.devices.length)} دستگاه این آنتی‌ویروس را در کانتینر اجرا می‌کنند`, `${e.devices.length} device(s) run this engine in a container`)}${e.devices.length ? ": " + esc(e.devices.map((x) => `${x.device} (${x.serial ?? "?"})`).join("، ")) : ""}</div>
        ${b && b.state === "failed" ? `<div class="small" style="color:var(--danger)">${esc(said(b.message))}</div>` : ""}
        ${b && b.state === "cancelled" ? `<div class="small muted">${L("ساخت لغو شد؛ چیزی منتشر نشد و دستگاه‌ها همان نسخه قبلی را دارند.", "The build was cancelled; nothing was published and the devices keep their version.")}</div>` : ""}
        ${inputsLine(e)}
        ${b && b.state === "done" && b.unchanged ? `<div class="small muted">${L("ساخت خودکار: بانک ویروس عوض نشده بود؛ چیزی منتشر نشد.", "Automatic build: the database had not changed; nothing was published.")}</div>` : ""}
        <div class="hint">${ENGINE_INPUTS[e.pack_id] ? ENGINE_INPUTS[e.pack_id]() : ""}</div></div>
      <div class="row" style="gap:8px;flex-wrap:wrap">${e.can_refresh ? `<button type="button" class="btn btn-primary btn-sm" data-eref="${esc(e.pack_id)}" ${b?.state === "building" ? "disabled" : ""}>${ic("refresh", "ic-sm")}<span>${L("به‌روزرسانی الان", "Update now")}</span></button>` : ""}
        <button type="button" class="btn ${e.can_refresh ? "btn-secondary" : "btn-primary"} btn-sm" data-eb="${esc(e.pack_id)}" ${b?.state === "building" ? "disabled" : ""}>${ic("package", "ic-sm")}<span>${L("ساختن", "Build")}</span></button>
        ${p ? `<a class="btn btn-secondary btn-sm" href="/api/central/engines/${esc(e.pack_id)}/download">${ic("download", "ic-sm")}<span>${L("دانلود (.kmavengine)", "Download (.kmavengine)")}</span></a>` : ""}</div></div>
      ${p ? `<label class="row" style="gap:8px"><input type="checkbox" data-ea="${esc(e.pack_id)}" ${p.auto_install ? "checked" : ""}><span>${L("روی همه دستگاه‌های متصل هم نصب شود (دستگاه‌هایی که این آنتی‌ویروس را دارند همیشه نسخه جدید را می‌گیرند)", "Also install on every connected device (devices that already run this engine always get the new version)")}</span></label>` : ""}
      ${buildProgress(b, e.pack_id)}
      ${licenceBlock(e)}
      ${installerBlock(e)}
      ${scheduleLine(e, d.tz)}
      ${b && b.log && b.state !== "building" ? `<details><summary class="muted small" style="cursor:pointer">${L("گزارش ساخت", "Build log")}</summary><pre class="pre" style="margin-top:8px;max-height:260px;overflow:auto">${esc(b.log)}</pre></details>` : ""}
    </div>`; }).join("")}</div>`;
  $$("[data-ea]", box).forEach((c) => c.addEventListener("change", async () => {
    try { await api(`/api/central/engines/${c.dataset.ea}/auto-install`, { method: "PUT", json: { on: c.checked } }); toast(L("ذخیره شد.", "Saved."), "ok"); } catch (err) { toast(err.message, "err"); c.checked = !c.checked; }
  }));
  $$("[data-eb]", box).forEach((b) => b.addEventListener("click", () => engineBuildSheet(d.engines.find((x) => x.pack_id === b.dataset.eb))));
  bindEngineLifecycle(box, d);
  const saveSched = async (pid) => {
    const g = (k) => $(`[data-es-${k}="${pid}"]`, box);
    try {
      await api(`/api/central/engines/${encodeURIComponent(pid)}/schedule`, { method: "PUT", json: { enabled: g("on").checked, hour: Number(g("hour").value), every_days: Number(g("days").value), source: g("src") ? g("src").value : "official" } });
      toast(L("ذخیره شد.", "Saved."), "ok");
    } catch (err) { toast(err.message, "err"); drawPage(); }
  };
  $$("[data-es-on],[data-es-hour],[data-es-days],[data-es-src]", box).forEach((c) => c.addEventListener("change", () => saveSched(c.dataset.esOn || c.dataset.esHour || c.dataset.esDays || c.dataset.esSrc)));
  if (d.engines.some((e) => e.installer?.job?.state === "running")) {
    // 2.14: the installer download: refresh only its progress box every 2 s; redraw the page once it ends
    const tickI = async () => {
      if (S.admin !== "enginectr" || !document.body.contains(box)) return;
      let n;
      try { n = await api("/api/central/engines"); } catch { setTimeout(tickI, 6000); return; }
      if (!n.engines.some((e) => e.installer?.job?.state === "running")) { drawPage(); return; }
      n.engines.forEach((e) => { const el = $(`[data-ijob="${e.pack_id}"]`, box); if (el && e.installer) el.innerHTML = installerJobHtml(e.installer.job, e.pack_id); });
      bindInstallerCancel(box);
      setTimeout(tickI, 2000);
    };
    setTimeout(tickI, 2000);
  }
  if (d.engines.some((e) => e.build?.state === "building")) {
    // refresh only the progress boxes every 4 s; redraw the page once a build ends
    const tickP = async () => {
      if (S.admin !== "enginectr" || !document.body.contains(box)) return;
      let n;
      try { n = await api("/api/central/engines"); } catch { setTimeout(tickP, 8000); return; }
      if (n.engines.some((e, i) => (e.build?.state || "") !== (d.engines[i]?.build?.state || ""))) { drawPage(); return; }
      $$("[data-bprog]", box).forEach((el, i) => { const e = n.engines.filter((x) => x.build?.state === "building")[i]; if (e) el.outerHTML = buildProgress(e.build, e.pack_id); });
      bindBuildCancel(box);
      startOrbs(box);
      setTimeout(tickP, 4000);
    };
    setTimeout(tickP, 4000);
  }
};
function engineBuildSheet(e) {
  const clam = e.pack_id === "clamav";
  const s = sheet({ title: L(`ساختن ${e.engine?.name || e.pack_id}`, `Build ${e.engine?.name || e.pack_id}`), wide: true,
    body: `<p class="muted">${ENGINE_INPUTS[e.pack_id] ? ENGINE_INPUTS[e.pack_id]() : ""}</p>
      ${clam ? `<div class="field"><label>${L("منبع بانک ویروس", "Database source")}</label><select class="select" id="eb-src">
        <option value="official">${L("تصویر رسمی ClamAV در Docker Hub", "Official ClamAV image on Docker Hub")}</option>
        <option value="console">${L("فایل‌های .cvd که کنسول دارد", "The .cvd files the console holds")}</option>
        <option value="upload">${L("بارگذاری فایل‌های .cvd", "Upload .cvd files")}</option></select></div>` : ""}
      <div class="field" id="eb-files-f"><label>${L("فایل‌ها", "Files")}</label><input type="file" id="eb-files" multiple></div>
      ${(e.inputs?.installer && e.inputs?.licence) ? `<p class="small muted">${L("کنسول فایل نصب و لایسنس را دارد؛ بدون انتخاب فایل، با همان‌ها از نو ساخته می‌شود. هر فایلی که انتخاب کنید فقط جای فایل هم‌نوع خودش را می‌گیرد.", "The console holds the installer and the licence; with no file chosen it builds from scratch with them. Each file you choose replaces only the file of its own kind.")}</p>` : ""}
      <p class="small muted">${L("ساخت روی کنسول چند دقیقه طول می‌کشد و به اینترنت نیاز دارد (بسته‌های Ubuntu و تصویر پایه). در این مدت می‌توانید از این صفحه بیرون بروید.", "A build takes a few minutes on the console and needs the internet (Ubuntu packages and the base image). You can leave this page meanwhile.")}</p>
      <div class="field-error" id="eb-err" hidden></div>`,
    foot: `<button type="button" class="btn btn-primary" id="eb-go">${ic("package")}<span>${L("شروع ساخت", "Start the build")}</span></button>` });
  const src = $("#eb-src", s.el);
  const sync = () => { $("#eb-files-f", s.el).hidden = clam && src.value !== "upload"; };
  if (src) { src.addEventListener("change", sync); sync(); }
  const err = (m) => { const el = $("#eb-err", s.el); el.textContent = m; el.hidden = false; };
  $("#eb-go", s.el).addEventListener("click", (ev) => busy(ev.currentTarget, L("در حال ارسال…", "Sending…"), async () => {
    const files = [...($("#eb-files", s.el).files || [])];
    const source = clam ? src.value : "upload";
    const kept = e.inputs || {};
    const keptComplete = (e.slots || []).includes("installer") ? Boolean(kept.installer && kept.licence) : false;
    if (source === "upload" && !files.length && keptComplete) {
      // 2.14: nothing chosen: build from scratch with the files the console keeps
      try { await api(`/api/central/engines/${encodeURIComponent(e.pack_id)}/rebuild`, { method: "POST" }); s.close(); toast(L("ساخت از نو با فایل‌های کنسول شروع شد.", "A build from scratch with the console's files started."), "ok"); drawPage(); } catch (ex) { err(ex.message); }
      return;
    }
    if (source === "upload" && !files.length && e.pack_id !== "yara") { err(L("فایل‌های لازم را انتخاب کنید.", "Choose the required files.")); return; }
    const fd = new FormData();
    fd.append("source", source);
    if (source === "upload") files.forEach((f) => fd.append("files", f));
    try {
      await sendFile(`/api/central/engines/${encodeURIComponent(e.pack_id)}/build`, fd);
      s.close(); toast(L("ساخت شروع شد؛ وضعیتش همین‌جا به‌روز می‌شود.", "The build started; its state updates here."), "ok"); drawPage();
    } catch (ex) { err(ex.message); }
  }));
}
PAGES.avupdates = async (box) => {
  const u = await api("/api/central/updates");
  const NAMES = AV_NAMES;
  box.innerHTML = `${pageHead(L("به‌روزرسانی آنتی‌ویروس", "Antivirus updates"), L("کنسول بسته به‌روزرسانی را یک بار می‌گیرد، با کلید خودش امضا می‌کند و به دستگاه‌های گروه‌هایی می‌دهد که «به‌روزرسانی آنتی‌ویروس از این کنسول» برایشان روشن است.", "The console takes an update package once, signs it with its own key and hands it to the devices of groups set to “updates from this console”."))}
    <div class="stack">
      ${u.engines.map((e) => { const p = e.pack; return `<div class="card stack-sm"><div class="row" style="justify-content:space-between;gap:12px;flex-wrap:wrap">
        <div><div class="item-title">${esc(NAMES[e.engine] || e.engine)}</div><div class="small muted">${p ? esc(`${p.label} · ${when(p.created_at)} · ${bytes(p.size)} · ${p.by}`) : L("هنوز بسته‌ای در کنسول نیست", "No package on the console yet")}</div>
          <div class="small muted">${L(`${num(e.devices_using)} دستگاه از کنسول به‌روز می‌شوند`, `${e.devices_using} device(s) update from the console`)}</div></div>
        <div class="row" style="gap:8px;flex-wrap:wrap"><button type="button" class="btn btn-primary btn-sm" data-build="${e.engine}">${ic("package", "ic-sm")}<span>${L("ساختن بسته", "Build a package")}</span></button>${e.engine === "clamav" ? `<button type="button" class="btn btn-secondary btn-sm" data-cvd>${ic("arrow-up", "ic-sm")}<span>${L("فایل‌های رسمی .cvd", "Official .cvd files")}</span></button>` : ""}
          <button type="button" class="btn btn-secondary btn-sm" data-pack="${e.engine}">${ic("package", "ic-sm")}<span>${L("بسته امضاشده .kmavpack", "Signed .kmavpack")}</span></button></div></div></div>`; }).join("")}
      <div class="banner info">${ic("info")}<div class="b-body"><div class="b-text">${L("ClamAV: فایل‌های main.cvd، daily.cvd و bytecode.cvd را روی رایانه‌ای که به سرورهای ClamAV دسترسی دارد بگیرید (مثلاً با cvdupdate) و اینجا بارگذاری کنید؛ امضای سازنده (Talos) بررسی می‌شود و نسخه قدیمی‌تر پذیرفته نمی‌شود. کسپرسکی و ESET: «ساختن بسته» از پوشه به‌روزرسانی (برای ESET پوشه mirror/eset_upd/LinuxServer خروجی ESET Mirror Tool)، یا بسته .kmavpack که با کلید سازمان امضا شده باشد.", "ClamAV: get main.cvd, daily.cvd and bytecode.cvd on a computer with access (for example with cvdupdate) and send them here; their Talos signature is checked and an older version is refused. Kaspersky and ESET: “Build a package” from the update folder (for ESET the Mirror Tool's mirror/eset_upd/LinuxServer folder), or a .kmavpack signed with your organisation key.")}</div></div></div>
      ${buildsCard(u)}
      <div class="card stack-sm">
        ${field(L("کلیدهای عمومی سازمان برای بسته‌های .kmavpack", "Organisation public keys for .kmavpack packages"), `<textarea class="textarea ltr mono" id="up-keys" rows="3" placeholder="base64 Ed25519 / PEM">${esc((u.trusted_keys || []).join("\n"))}</textarea>`, L("هر خط یک کلید Ed25519 (به صورت base64 یا PEM). کنسول فقط بسته‌ای را می‌پذیرد که با یکی از این کلیدها امضا شده باشد.", "One Ed25519 key per line (base64 or PEM). The console accepts only packages signed with one of these."))}
        <div class="small muted">${L("کلید امضای خود کنسول (دستگاه‌ها هنگام اتصال آن را می‌گیرند و فقط به بسته‌هایی که با آن امضا شده اعتماد می‌کنند):", "The console's own signing key (devices pin it when they connect):")} <span class="mono">${esc(u.console_key_id)}</span></div>
        <div><button type="button" class="btn btn-secondary" id="up-keys-save">${L("ذخیره کلیدها", "Save keys")}</button></div>
      </div>
    </div>`;
  const pick = (accept, multiple, fn) => { const inp = document.createElement("input"); inp.type = "file"; inp.accept = accept; inp.multiple = multiple; inp.addEventListener("change", () => { if (inp.files.length) fn(Array.from(inp.files)); }); inp.click(); };
  const send = async (url, files, key) => {
    const fd = new FormData();
    files.forEach((f) => fd.append(key, f));
    return sendFile(url, fd);
  };
  $$("[data-cvd]", box).forEach((b) => b.addEventListener("click", () => pick(".cvd", true, (files) => busy(b, L("در حال بارگذاری و بررسی…", "Uploading and checking…"), async () => {
    try { const r = await send("/api/central/updates/clamav/cvd", files, "files"); toast(L(`بسته ساخته شد: ${r.label}`, `Package ready: ${r.label}`), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
  }))));
  $$("[data-pack]", box).forEach((b) => b.addEventListener("click", () => pick(".kmavpack", false, (files) => busy(b, L("در حال بارگذاری و بررسی…", "Uploading and checking…"), async () => {
    try { const r = await send(`/api/central/updates/${b.dataset.pack}/pack`, files, "file"); toast(L(`بسته ساخته شد: ${r.label}`, `Package ready: ${r.label}`), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
  }))));
  $$("[data-build]", box).forEach((b) => b.addEventListener("click", () => packBuilderSheet(b.dataset.build)));
  bindBuilds(box, u);
  $("#up-keys-save", box).addEventListener("click", (e) => busy(e.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
    try { await api("/api/central/updates/keys", { method: "PUT", json: { keys: val("up-keys").split("\n").map((x) => x.trim()).filter(Boolean) } }); toast(L("کلیدها ذخیره شد.", "Keys saved."), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
  }));
};

/* ---------------------------------------------------------------- 2.9.0: package builder (central) */
function buildsCard(u) {
  const list = u.builds || [];
  return `<div class="card stack-sm"><div class="section-title" style="margin-top:0">${L("بسته‌های ساخته‌شده برای دانلود", "Built packages to download")}</div>
    <p class="small muted">${L("برای کیوسک یا سرور بررسی فایلی که به این کنسول وصل نیست: بسته را دانلود کنید و در پنل همان دستگاه (آنتی‌ویروس‌ها › منبع به‌روزرسانی › بارگذاری بسته) بارگذاری کنید. آن دستگاه باید کلید عمومی این کنسول را در fleet.trusted_public_keys داشته باشد. پنج بسته آخر نگه داشته می‌شود.", "For a kiosk or file check server not connected to this console: download the package and upload it in that device's panel (Antivirus engines › Update source › Upload package). That device must have this console's public key in fleet.trusted_public_keys. The last five packages are kept.")}</p>
    ${list.length ? `<div class="group">${list.map((b) => `<div class="item"><span class="item-icon neutral">${ic("package", "ic-sm")}</span>
      <div class="grow" style="min-width:0"><div class="item-title">${esc(b.label)}</div>
        <div class="item-sub">${esc([AV_NAMES[b.engine] || b.engine, when(b.created_at), L(`${num(b.files)} فایل`, `${b.files} files`), bytes(b.size), b.by, b.published ? L("به دستگاه‌ها هم فرستاده شد", "also sent to the devices") : ""].filter(Boolean).join(" · "))}</div></div>
      <span class="item-end row"><a class="btn btn-secondary btn-sm" href="/api/central/updates/builds/${encodeURIComponent(b.id)}/download" download>${ic("download", "ic-sm")}<span>${L("دانلود", "Download")}</span></a>
        <button type="button" class="btn btn-quiet btn-sm" data-bdel="${esc(b.id)}" aria-label="${L("حذف", "Delete")}">${ic("trash", "ic-sm")}</button></span></div>`).join("")}</div>`
      : `<div class="small muted">${L("هنوز بسته‌ای برای دانلود ساخته نشده است.", "No package built for download yet.")}</div>`}
    <div class="small muted">${L("کلید عمومی این کنسول (برای fleet.trusted_public_keys دستگاه‌های جدا):", "This console's public key (for fleet.trusted_public_keys on separate devices):")}
      <span class="mono ltr" style="display:block;margin-top:4px;overflow-wrap:anywhere">${esc(u.console_public_key || "")}</span>
      <button type="button" class="btn btn-quiet btn-sm" id="up-copy-key" style="margin-top:4px">${ic("copy", "ic-sm")}<span>${L("کپی کلید", "Copy the key")}</span></button></div></div>`;
}
function bindBuilds(box, u) {
  if ($("#up-copy-key", box)) $("#up-copy-key", box).addEventListener("click", () => copyText(u.console_public_key || ""));
  $$("[data-bdel]", box).forEach((b) => b.addEventListener("click", async () => {
    if (!(await confirmSheet({ title: L("این بسته حذف شود؟", "Delete this package?"), text: L("فقط فایل دانلودی از کنسول پاک می‌شود؛ بسته‌ای که به دستگاه‌ها فرستاده شده دست نمی‌خورد.", "Only the download is deleted; what was sent to the devices stays."), confirm: L("حذف", "Delete"), danger: true }))) return;
    try { await api(`/api/central/updates/builds/${encodeURIComponent(b.dataset.bdel)}`, { method: "DELETE" }); toast(L("حذف شد.", "Deleted."), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
  }));
}
function packBuilderSheet(engine) {
  let picked = [];
  const isK = engine !== "clamav"; // a folder or one archive (Kaspersky, ESET)
  const isE = engine === "eset";
  const s = sheet({
    title: isE ? L("ساختن بسته به‌روزرسانی ESET", "Build an ESET update package") : isK ? L("ساختن بسته به‌روزرسانی کسپرسکی (KESL)", "Build a Kaspersky (KESL) update package") : L("ساختن بسته به‌روزرسانی ClamAV", "Build a ClamAV update package"),
    body: `<p class="muted small">${isE ? L("پوشه mirror/eset_upd/LinuxServer را که ESET Mirror Tool برای ESET Server Security for Linux ساخته انتخاب کنید (یا کل پوشه mirror، یا همان را به صورت یک فایل .zip یا .tar.gz). Mirror Tool را با --updateServer http://update.eset.com/eset_upd/serverlinux و فایل لایسنس آفلاین (.lf از ESET Business Account) اجرا کنید. پوشه‌ای که update.ver دارد بالای بسته می‌رود.", "Pick the mirror/eset_upd/LinuxServer folder ESET Mirror Tool made for ESET Server Security for Linux (or the whole mirror folder, or the same as one .zip or .tar.gz). Run Mirror Tool with --updateServer http://update.eset.com/eset_upd/serverlinux and an offline licence file (.lf from ESET Business Account). The folder that holds update.ver becomes the top of the package.")
      : isK ? L("پوشه به‌روزرسانی‌ای را که Kaspersky Update Utility یا اشتراک Kaspersky Security Center ساخته انتخاب کنید، یا همان پوشه را به صورت یک فایل .zip یا .tar.gz بدهید. همه فایل‌ها با همان ساختار پوشه در بسته می‌روند.", "Pick the update folder made by Kaspersky Update Utility or a Kaspersky Security Center share, or give that folder as one .zip or .tar.gz file. Every file goes into the package with the same folder layout.")
      : L("فایل‌های بانک ویروس (main، daily و bytecode با پسوند .cvd، .cld یا .cud)، مثلاً محتوای /var/lib/clamav یا پوشه cvdupdate را انتخاب کنید. daily لازم است.", "Pick the database files (main, daily and bytecode as .cvd, .cld or .cud), for example the contents of /var/lib/clamav or a cvdupdate folder. daily is required.")}</p>
      <div class="row wrap" style="gap:8px">
        <button type="button" class="btn btn-secondary btn-sm" id="pb-folder">${ic("folder", "ic-sm")}<span>${L("انتخاب پوشه", "Pick a folder")}</span></button>
        <button type="button" class="btn btn-secondary btn-sm" id="pb-files">${ic("file", "ic-sm")}<span>${isK ? L("یک فایل .zip یا .tar.gz", "One .zip or .tar.gz file") : L("انتخاب فایل‌ها", "Pick files")}</span></button>
      </div>
      <div class="small" id="pb-picked" style="margin-top:6px">${L("هنوز چیزی انتخاب نشده است.", "Nothing picked yet.")}</div>
      ${field(L("نام بسته", "Package name"), `<input class="input" id="pb-label" maxlength="120" placeholder="${isE ? "ESET 2026-12-12" : isK ? "KESL 2026-12-12" : "ClamAV 2026-12-12"}" />`, L("اختیاری؛ در صفحه دستگاه‌ها و رویدادها دیده می‌شود.", "Optional; shown on device pages and in the events."))}
      <div class="group">${toggleRow("pb-publish", L("فرستادن به دستگاه‌های وصل", "Send to the connected devices"), L("دستگاه‌های گروه‌هایی که «به‌روزرسانی آنتی‌ویروس از این کنسول» دارند، در نوبت بعدی به‌روزرسانی‌شان آن را می‌گیرند.", "Devices of groups with “updates from this console” take it at their next update."), true)}
        ${toggleRow("pb-keep", L("نگه‌داشتن برای دانلود", "Keep for download"), L("برای کیوسک یا سروری که به این کنسول وصل نیست.", "For a kiosk or server not connected to this console."), true)}</div>
      <div class="banner info">${ic("shield")}<div class="b-body"><div class="b-text">${L("بسته با کلید خود کنسول امضا می‌شود. نام، تعداد و حجم فایل‌ها همین‌جا با همان قواعد کیوسک بررسی می‌شود و امضای خود سازنده آنتی‌ویروس (Talos، Kaspersky یا ESET) هنگام نصب روی دستگاه دوباره بررسی می‌شود. سقف یک بسته ۳ گیگابایت است.", "The package is signed with the console's own key. File names, count and size are checked here by the kiosk's own rules, and the antivirus vendor's own signature (Talos, Kaspersky or ESET) is checked again when the device installs it. A package holds at most 3 GB.")}</div></div></div>
      <div class="missing-line hidden" id="pb-err" role="alert"></div>`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("انصراف", "Cancel")}</button><button type="button" class="btn btn-primary" id="pb-go" disabled>${ic("package")}<span>${L("ساختن و امضا", "Build and sign")}</span></button>`,
  });
  const show = () => {
    const total = picked.reduce((a, x) => a + x.file.size, 0);
    $("#pb-picked", s.el).textContent = picked.length ? L(`${num(picked.length)} فایل، ${bytes(total)}`, `${picked.length} file(s), ${bytes(total)}`) : L("هنوز چیزی انتخاب نشده است.", "Nothing picked yet.");
    $("#pb-go", s.el).disabled = !picked.length;
  };
  const choose = (folder) => {
    const inp = document.createElement("input");
    inp.type = "file"; inp.multiple = true;
    if (folder) inp.webkitdirectory = true; else inp.accept = isK ? ".zip,.tar,.gz,.tgz" : ".cvd,.cld,.cud";
    inp.addEventListener("change", () => { picked = Array.from(inp.files).map((f) => ({ file: f, path: f.webkitRelativePath || f.name })); show(); });
    inp.click();
  };
  $("#pb-folder", s.el).addEventListener("click", () => choose(true));
  $("#pb-files", s.el).addEventListener("click", () => choose(false));
  $("#pb-go", s.el).addEventListener("click", async (ev) => {
    const btn = ev.currentTarget; const err = $("#pb-err", s.el); err.classList.add("hidden");
    const fd = new FormData();
    fd.append("engine", engine); fd.append("label", val("pb-label").trim());
    fd.append("publish", checked("pb-publish") ? "1" : "0"); fd.append("keep", checked("pb-keep") ? "1" : "0");
    picked.forEach((x) => { fd.append("paths", x.path); fd.append("files", x.file, x.file.name); });
    btn.disabled = true;
    try {
      const data = await sendFile("/api/central/updates/build", fd, { name: val("pb-label").trim() || L(`${num(picked.length)} فایل`, `${picked.length} files`), checking: L("در حال بررسی و امضا…", "Checking and signing…") });
      s.close();
      toast(L(`بسته «${data.label}» ساخته شد${data.published ? " و به دستگاه‌ها فرستاده می‌شود" : ""}.`, `Package “${data.label}” built${data.published ? " and offered to the devices" : ""}.`), "ok");
      drawPage();
    } catch (ex) { err.textContent = ex.message; err.classList.remove("hidden"); btn.disabled = false; }
  });
}

/* ---------------------------------------------------------------- central: console settings (and the setup step) */
function consoleSettingsForm(c) {
  return `<div class="card"><div class="form-grid">
      <div class="span-2">${field(L("نشانی کنسول برای دستگاه‌ها", "Console address for devices"), `<input class="input ltr" id="cs-addr" value="${esc(c.public_address)}" placeholder="${esc(c.address_in_use)}" />`,
        L(`نام یا IP ثابتی که کیوسک‌ها با آن به این سرور می‌رسند؛ این نشانی داخل کد اتصال قرار می‌گیرد. اگر خالی بماند، نشانی اصلی سرور (${c.address_in_use}) به کار می‌رود. عوض کردن آن، دستگاه‌هایی را که وصل‌اند جدا نمی‌کند.`, `A fixed name or IP the kiosks reach this server at; it goes into the connect code. Left empty, the server's main address (${c.address_in_use}) is used. Changing it does not disconnect connected devices.`))}</div>
      ${field(L("هر چند دقیقه دستگاه‌ها به کنسول وصل شوند", "Device check-in interval"), `<div class="input-row"><input class="input ltr" type="number" min="1" max="60" id="cs-checkin" value="${c.checkin_minutes}" /><span class="input-suffix">${L("دقیقه", "min")}</span></div>`)}
      ${field(L("قطع حساب شدن دستگاه پس از", "Count as offline after"), `<div class="input-row"><input class="input ltr" type="number" min="3" max="1440" id="cs-off" value="${c.offline_after_minutes}" /><span class="input-suffix">${L("دقیقه", "min")}</span></div>`, L("دست‌کم دو برابر فاصله ارتباط دستگاه‌ها.", "At least twice the check-in interval."))}
      ${field(L("قدیمی حساب شدن بانک ویروس پس از", "Antivirus database old after"), `<div class="input-row"><input class="input ltr" type="number" min="6" max="720" id="cs-stale" value="${c.stale_db_hours}" /><span class="input-suffix">${L("ساعت", "hours")}</span></div>`)}
      ${field(L("مدت اعتبار کد اتصال", "Default connect code validity"), `<div class="input-row"><input class="input ltr" type="number" min="1" max="168" id="cs-code" value="${c.connect_code_hours}" /><span class="input-suffix">${L("ساعت", "hours")}</span></div>`)}
      ${field(L("نگه‌داری سابقه ارتباط دستگاه‌ها", "Keep check-in history"), `<div class="input-row"><input class="input ltr" type="number" min="1" max="365" id="cs-hist" value="${c.history_days}" /><span class="input-suffix">${L("روز", "days")}</span></div>`)}
      ${field(L("گزارش انتقال‌ها از کیوسک‌ها", "Transfer reports from kiosks"), `<select class="select" id="cs-trep">${[["full", L("کامل: با نام کاربر، پروژه و مسیر فایل‌های متوقف‌شده", "Full: with user, project and paths of stopped files")], ["anonymous", L("بی‌نام: فقط شمار، حجم، مقصد، حافظه و نام ویروس‌ها", "Anonymous: counts, sizes, destination, drive and threat names only")], ["off", L("خاموش: کیوسک‌ها گزارش انتقال نمی‌فرستند", "Off: kiosks send no transfer reports")]].map(([k, l]) => `<option value="${k}" ${c.transfer_reports === k ? "selected" : ""}>${l}</option>`).join("")}</select>`, L("پایش › گزارش انتقال‌ها. محتوای فایل‌ها هیچ‌وقت فرستاده نمی‌شود.", "Monitoring › Transfer reports. File contents are never sent."))}
      ${field(L("نگه‌داری رویدادها و گزارش انتقال‌ها", "Keep events and transfer reports"), `<div class="input-row"><input class="input ltr" type="number" min="7" max="3650" id="cs-rdays" value="${c.report_days}" /><span class="input-suffix">${L("روز", "days")}</span></div>`)}
    </div></div>
    <div class="card"><dl class="kv"><dt>${L("درگاه دستگاه‌ها", "Device port")}</dt><dd class="mono">${num(c.agent_port)} (mTLS)<div class="small" style="font-family:inherit">${L("برای تغییر روی همین سرور: ", "To change it, on this server: ")}<span class="mono ltr">sudo kiosk-mav-ctl central-port ${L("شماره", "PORT")}</span></div></dd>
      <dt>${L("صادرکننده گواهی‌های کنسول (CA)", "Console certificate authority")}</dt><dd>${c.ca_ready ? stateChip("ok", L("آماده", "Ready")) : stateChip("err", L("ساخته نشده", "Missing"))}</dd>
      ${c.ca_fingerprint ? `<dt>${L("اثر انگشت", "Fingerprint")}</dt><dd class="mono small" style="overflow-wrap:anywhere">${esc(c.ca_fingerprint)}</dd>` : ""}</dl>
      ${c.ca_ready ? "" : `<p class="small" style="margin-top:8px">${L("روی همین سرور این دستور را اجرا کنید:", "On this server run:")} <span class="mono ltr">sudo kiosk-mav-ctl central-init</span></p>`}</div>`;
}
async function saveConsoleSettings() {
  return api("/api/central/settings", { method: "PUT", json: { public_address: val("cs-addr").trim(), checkin_minutes: intVal("cs-checkin"), offline_after_minutes: intVal("cs-off"),
    stale_db_hours: intVal("cs-stale"), connect_code_hours: intVal("cs-code"), history_days: intVal("cs-hist"), transfer_reports: val("cs-trep"), report_days: intVal("cs-rdays") } });
}
async function drawConsoleSettings(box, tabsHtml) {
  const c = await api("/api/central/settings");
  S.cache.staleHours = c.stale_db_hours;
  box.innerHTML = `${pageHead(L("تنظیمات", "Settings"), "")}${tabsHtml}<div class="stack">${consoleSettingsForm(c)}</div>
    <div class="actionbar"><div class="actionbar-inner"><div class="ab-info"></div><button type="button" class="btn btn-primary btn-lg" id="cs-save">${L("ذخیره", "Save")}</button></div></div>`;
  bindTabs(box, "settings");
  $("#cs-save", box).addEventListener("click", (e) => busy(e.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
    try { await saveConsoleSettings(); toast(L("تنظیمات کنسول ذخیره شد.", "Console settings saved."), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
  }));
}
async function setupConsole(box) {
  const c = await api("/api/central/settings");
  box.innerHTML = `<div class="stack">${consoleSettingsForm(c)}
    <div class="missing-line hidden" id="cs-err" role="alert"></div>
    <div><button type="button" class="btn btn-secondary" id="cs-save">${L("ذخیره", "Save")}</button></div>
    <div class="muted small">${L("دستگاه‌ها را پس از پایان راه‌اندازی، در «دستگاه‌ها › افزودن دستگاه» وصل می‌کنید.", "You connect devices after setup, under “Devices › Add device”.")}</div></div>`;
  $("#cs-save", box).addEventListener("click", (e) => busy(e.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
    const err = $("#cs-err");
    try { await saveConsoleSettings(); err.classList.add("hidden"); toast(L("ذخیره شد.", "Saved."), "ok"); S.setupProgress = null; render(); } catch (ex) { err.textContent = ex.message; err.classList.remove("hidden"); }
  }));
}

/* ---------------------------------------------------------------- device side: connection to a central console */
async function agentStatus() { try { return await api("/api/admin/agent"); } catch { return null; } }
async function drawAgent(box, tabsHtml) {
  const a = await api("/api/admin/agent");
  const head = `${pageHead(L("تنظیمات", "Settings"), "")}${tabsHtml}`;
  if (!a.enrolled) {
    box.innerHTML = `${head}<div class="stack">
      <div class="banner info">${ic("info")}<div class="b-body"><div class="b-title">${L("این دستگاه به کنسول مرکزی وصل نیست", "This device is not connected to a central console")}</div><div class="b-text">${L("همه تنظیمات روی خود دستگاه است. وصل کردن به کنسول اختیاری است، و بعد از آن هم پنل مدیریت خود دستگاه کار می‌کند، مگر گروهی که دستگاه در آن است قفل داشته باشد.", "Every setting is local. Connecting is optional and, like adding a host to vCenter, keeps the local panel unless its group has lockdown.")}</div></div></div>
      <div class="card stack-sm">
        ${field(L("کد اتصال", "Connect code"), `<textarea class="textarea ltr mono" id="ag-code" rows="2" placeholder="kmav://console.example.local:8443/XXXX-XXXX-XXXX-XXXX#…" spellcheck="false"></textarea>`, L("کد را در کنسول مرکزی از «دستگاه‌ها › افزودن دستگاه» بگیرید. کد یک‌بارمصرف است و اثر انگشت گواهی کنسول را دارد، پس دستگاه فقط به همان کنسول وصل می‌شود.", "In the central console: “Devices › Add device”. The code works once and carries the console's certificate fingerprint, so the device connects only to that console."))}
        <div class="missing-line hidden" id="ag-err" role="alert"></div>
        <div><button type="button" class="btn btn-primary" id="ag-connect">${ic("link")}<span>${L("وصل شدن", "Connect")}</span></button></div>
      </div></div>`;
    bindTabs(box, "settings");
    $("#ag-connect", box).addEventListener("click", (e) => busy(e.currentTarget, L("در حال اتصال…", "Connecting…"), async () => {
      const err = $("#ag-err");
      try {
        const r = await api("/api/admin/agent/connect", { method: "POST", json: { connect_code: val("ag-code").trim() } });
        toast(L(`به کنسول ${r.status.console} وصل شد.`, `Connected to the console ${r.status.console}.`), "ok"); drawPage();
      } catch (ex) { err.textContent = ex.message; err.classList.remove("hidden"); }
    }));
    return;
  }
  const lk = a.lockdown_in_force;
  const labels = Object.fromEntries((a.managed_labels || []).map((x) => [x.key, L(x.fa, x.en)]));
  box.innerHTML = `${head}<div class="stack">
    <div class="banner ${a.last_error ? "warn" : "ok"}">${ic(a.last_error ? "alert" : "check-circle")}<div class="b-body"><div class="b-title">${L(`وصل به کنسول مرکزی ${a.console}`, `Connected to the central console ${a.console}`)}</div>
      <div class="b-text">${a.last_error ? esc(said(a.last_error)) : L(`آخرین ارتباط: ${when(a.last_checkin) || "—"}. هر ${num(a.checkin_minutes)} دقیقه یک بار به کنسول وصل می‌شود.`, `Last check-in: ${when(a.last_checkin) || "—"}. Checks in every ${a.checkin_minutes} minutes.`)}</div></div></div>
    ${a.override_until ? `<div class="banner warn">${ic("unlock")}<div class="b-body"><div class="b-title">${L(`پنل با کد اضطراری باز است تا ${when(a.override_until)}`, `The panel is open with an emergency code until ${when(a.override_until)}`)}</div>
      <div class="b-text">${L("پس از این زمان قفل گروه دوباره برقرار می‌شود.", "After this the group's lockdown applies again.")} <button type="button" class="btn btn-secondary btn-sm" id="ag-close">${L("بستن همین حالا", "Close it now")}</button></div></div></div>` : ""}
    <div class="card"><dl class="kv">
      <dt>${L("گروه", "Group")}</dt><dd>${esc(a.group || L("بدون گروه (فقط زیر نظر)", "No group (monitoring only)"))}</dd>
      <dt>${L("قفل", "Lockdown")}</dt><dd>${lockdownChip(a.lockdown)}${a.lockdown !== lk ? ` <span class="small muted">(${L("الان", "now")}: ${esc(LOCKDOWN()[lk][0])})</span>` : ""}<div class="small muted">${esc(LOCKDOWN()[a.lockdown]?.[1] || "")}</div></dd>
      ${a.exception_users.length ? `<dt>${L("کاربران استثنا", "Exception users")}</dt><dd class="mono">${esc(a.exception_users.join(", "))}</dd>` : ""}
      <dt>${L("تغییر محلی", "Local changes")}</dt><dd>${a.lockdown !== "off" ? L("تنظیم‌هایی که از کنسول می‌آیند اینجا قابل تغییر نیستند.", "Managed settings cannot be changed here.") : a.auto_remediate ? L("می‌شود عوضشان کرد، ولی دفعه بعد که دستگاه به کنسول وصل شود، به تنظیمات گروه برمی‌گردند.", "Allowed, but put back to the profile at the next check-in.") : L("می‌شود عوضشان کرد؛ ولی در کنسول نوشته می‌شود «متفاوت با تنظیمات گروه».", "Allowed; the console shows it as “not compliant”.")}</dd>
      <dt>${L("به‌روزرسانی آنتی‌ویروس", "Antivirus updates")}</dt><dd>${a.av_central_updates ? L("از کنسول مرکزی", "from the central console") : L("منبع خود دستگاه", "the device's own source")}</dd>
      <dt>${L("تنظیمات گروه که اعمال شده", "Applied profile")}</dt><dd><span class="mono">#${num(a.applied_serial)}</span> · <span class="muted small">${esc(when(a.applied_at))}</span></dd>
      <dt>${L("گزارش انتقال‌ها به کنسول", "Transfer reports to the console")}</dt><dd>${a.transfer_reports === "full" ? L("کامل (با نام کاربر و پروژه)", "Full (with user and project)") : a.transfer_reports === "anonymous" ? L("بی‌نام (فقط شمار و حجم)", "Anonymous (counts and sizes)") : a.transfer_reports === "off" ? L("فرستاده نمی‌شود", "Not sent") : "—"}${a.transfers_reported_at ? ` <span class="muted small">· ${L("آخرین ارسال", "last sent")} ${esc(when(a.transfers_reported_at))}</span>` : ""}<div class="small muted">${L("کنسول تعیین می‌کند. محتوای فایل‌ها هیچ‌وقت فرستاده نمی‌شود. خاموش/روشن شدن و راه‌اندازی دوباره این دستگاه هم به کنسول گزارش می‌شود.", "Set by the console. File contents are never sent. This device's shutdowns, restarts and power cuts are reported too.")}</div></dd>
      <dt>${L("گواهی دستگاه تا", "Device certificate until")}</dt><dd>${esc(when(a.cert_not_after) || "—")} <span class="muted small">${L("(خودکار تمدید می‌شود)", "(renewed automatically)")}</span></dd>
      <dt>${L("شناسه دستگاه", "Device ID")}</dt><dd class="mono small">${esc(a.device_id)}</dd>
    </dl></div>
    ${a.managed.length ? `<div><div class="section-title">${L("تنظیم‌هایی که کنسول مدیریت می‌کند", "Settings the console manages")}</div>
      <div class="group">${a.managed.map((k) => { const c = a.compliance.find((x) => x.key === k); return `<div class="item"><span class="item-icon ${c ? "warn" : "ok"}">${ic(c ? "alert" : "check", "ic-sm")}</span>
        <div class="grow"><div class="item-title">${esc(labels[k] || k)}</div><div class="item-sub">${c ? esc(L(`اینجا: ${plainValue(c.device)} · در تنظیمات گروه: ${plainValue(c.profile)}`, `Changed here: ${plainValue(c.device)} · profile: ${plainValue(c.profile)}`)) : L("مطابق تنظیمات گروه", "As in the profile")}</div></div></div>`; }).join("")}</div></div>` : ""}
    ${managedObjectsHtml(a)}
    <div class="row" style="gap:8px;flex-wrap:wrap">
      <button type="button" class="btn btn-secondary" id="ag-checkin">${ic("refresh")}<span>${L("همین حالا به کنسول وصل شو", "Check in now")}</span></button>
      <button type="button" class="btn btn-secondary" id="ag-emerg">${ic("unlock")}<span>${L("کد اضطراری", "Emergency code")}</span></button>
      <button type="button" class="btn btn-quiet" id="ag-leave">${ic("logout")}<span>${L("جدا شدن از کنسول", "Leave the console")}</span></button>
    </div>
    </div>`;
  bindTabs(box, "settings");
  $("#ag-checkin", box).addEventListener("click", (e) => busy(e.currentTarget, L("در حال ارتباط با کنسول…", "Checking in…"), async () => {
    try { const r = await api("/api/admin/agent/checkin", { method: "POST" }); toast(r.status.last_error ? said(r.status.last_error) : L("ارتباط با کنسول برقرار شد.", "Checked in with the console."), r.status.last_error ? "warn" : "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
  }));
  $("#ag-emerg", box).addEventListener("click", () => emergencyDeviceSheet(a));
  if ($("#ag-close", box)) $("#ag-close", box).addEventListener("click", (e) => busy(e.currentTarget, "…", async () => {
    try { await api("/api/admin/agent/emergency/close", { method: "POST" }); toast(L("پنل دوباره زیر قفل گروه است.", "The panel is under the group's lockdown again."), "ok"); render(); } catch (err) { toast(err.message, "err"); }
  }));
  $("#ag-leave", box).addEventListener("click", async () => {
    if (!(await confirmSheet({ title: L("از کنسول مرکزی جدا شود؟", "Leave the central console?"), confirm: L("جدا شدن", "Leave"), danger: true,
      text: L("دستگاه دوباره مستقل کار می‌کند: قفل برداشته می‌شود، تنظیمات همان‌طور که هست می‌ماند و کنسول از جدا شدن باخبر می‌شود. برای وصل شدن دوباره، کد اتصال تازه لازم است.", "The device becomes fully local: lockdown ends, settings stay as they are and the console is told. Connecting again needs a new connect code.") }))) return;
    try { await api("/api/admin/agent/leave", { method: "POST" }); toast(L("از کنسول جدا شد.", "Left the console."), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
  });
}

/* The device half of the emergency code: get a request code, read it to the console's administrator (phone is
 * fine), type the answer. Works with no network. */
function emergencyDeviceSheet(a, onDone) {
  const s = sheet({
    title: L("کد اضطراری", "Emergency code"),
    sub: L("برای وقتی که کنسول در دسترس نیست یا قفل سخت‌گیرانه پنل را بسته است.", "For when the console cannot be reached or strict lockdown has closed the panel."),
    body: `<ol class="totp-steps">
        <li>${L("«گرفتن کد درخواست» را بزنید.", "Press “Get a request code”.")}</li>
        <li>${L("کد درخواست و نام این دستگاه را به مدیر کنسول مرکزی بگویید (تلفنی هم کافی است). او در کنسول، در «دستگاه‌ها»، این دستگاه را باز می‌کند و «کد اضطراری» را می‌زند.", "Give the request code and this device's name to the central console's administrator (a phone call is fine). They open “Devices › this device › Emergency code” in the console.")}</li>
        <li>${L("کد پاسخی را که می‌گوید اینجا بنویسید.", "Type the answer code they give you here.")}</li></ol>
      <div id="ed-req">${a.emergency_request ? "" : `<button type="button" class="btn btn-secondary" id="ed-get">${ic("key")}<span>${L("گرفتن کد درخواست", "Get a request code")}</span></button>`}</div>
      ${field(L("کد پاسخ", "Answer code"), `<input class="input input-lg ltr mono" id="ed-ans" maxlength="40" autocomplete="off" autocapitalize="characters" spellcheck="false" placeholder="U02-XXXX-XXXX-XXXX" />`)}
      <div class="missing-line hidden" id="ed-err" role="alert"></div>`,
    foot: `<button type="button" class="btn btn-quiet" data-close>${L("بستن", "Close")}</button><button type="button" class="btn btn-primary" id="ed-ok">${L("تأیید کد", "Use the code")}</button>`,
  });
  const showReq = (code, dev) => { $("#ed-req", s.el).innerHTML = `<div class="path-box mono ltr" style="font-size:22px;letter-spacing:3px;user-select:all">${esc(code)}</div><div class="small muted" style="margin-top:4px">${L("شناسه دستگاه", "Device ID")}: <span class="mono">${esc(dev || a.device_id || "")}</span> · ${L("۳۰ دقیقه اعتبار، ۵ بار تلاش", "valid 30 minutes, 5 tries")}</div>`; };
  if (a.emergency_request) showReq(a.emergency_request);
  const get = $("#ed-get", s.el);
  if (get) get.addEventListener("click", (e) => busy(e.currentTarget, "…", async () => {
    try { const r = await api("/api/admin/agent/emergency/request", { method: "POST" }); showReq(r.request_code, r.device_id); } catch (err) { toast(err.message, "err"); }
  }));
  $("#ed-ok", s.el).addEventListener("click", (e) => busy(e.currentTarget, L("در حال بررسی…", "Checking…"), async () => {
    const err = $("#ed-err", s.el);
    try {
      const r = await api("/api/admin/agent/emergency/answer", { method: "POST", json: { answer: val("ed-ans").trim() } });
      s.close();
      toast(r.action === "disconnect" ? L("دستگاه از کنسول جدا شد و حالا مستقل کار می‌کند.", "The device left the console and is fully local.") : L(`پنل مدیریت تا ${when(r.until)} باز است.`, `The admin panel is open until ${when(r.until)}.`), "warn");
      if (onDone) onDone(); else drawPage();
    } catch (ex) { err.textContent = ex.message; err.classList.remove("hidden"); }
  }));
}

/* Shown instead of an admin page when the device's group has lockdown and this administrator may not use the
 * panel here (LOCKDOWN_NORMAL: not on the device's own screen; LOCKDOWN_STRICT: closed except exception users). */
async function lockdownScreen(box, code) {
  const a = await agentStatus();
  const strict = code === "LOCKDOWN_STRICT";
  box.innerHTML = `<div class="card stack-sm" style="max-width:640px;margin:24px auto;text-align:center">
    <div class="l-mark" style="margin:0 auto">${ic("lock")}</div>
    <h1>${L("این دستگاه از کنسول مرکزی مدیریت می‌شود", "This device is managed by a central console")}</h1>
    <p class="muted">${strict ? L("گروه این دستگاه قفل «سخت‌گیرانه» دارد، پس پنل مدیریت اینجا بسته است. تنظیمات را در کنسول مرکزی عوض کنید.", "Its group has “Strict” lockdown: the admin panel is closed here. Change settings in the central console.")
      : L("گروه این دستگاه قفل «عادی» دارد، پس پنل مدیریت فقط از روی صفحه خود دستگاه باز می‌شود. تنظیمات را در کنسول مرکزی عوض کنید یا از روی صفحه خود دستگاه وارد شوید.", "Its group has “Normal” lockdown: the admin panel opens only on the device's own screen. Change settings in the central console or sign in at the device itself.")}</p>
    ${a ? `<dl class="kv" style="text-align:start"><dt>${L("کنسول", "Console")}</dt><dd class="mono">${esc(a.console || "—")}</dd><dt>${L("گروه", "Group")}</dt><dd>${esc(a.group || "—")}</dd><dt>${L("شناسه دستگاه", "Device ID")}</dt><dd class="mono small">${esc(a.device_id || "")}</dd></dl>` : ""}
    <div class="row" style="gap:8px;justify-content:center;flex-wrap:wrap">
      ${a ? `<button type="button" class="btn btn-secondary" id="lk-emerg">${ic("unlock")}<span>${L("کد اضطراری", "Emergency code")}</span></button>` : ""}
      <button type="button" class="btn btn-quiet" id="lk-guide">${ic("book")}<span>${L("راهنمای قفل", "About lockdown")}</span></button>
    </div></div>`;
  if ($("#lk-emerg", box)) $("#lk-emerg", box).addEventListener("click", () => emergencyDeviceSheet(a, () => render()));
  $("#lk-guide", box).addEventListener("click", () => openGuide("agent-lockdown"));
}

/* A short line at the top of the admin pages whose settings a central console manages. */
const MANAGED_PAGES = { policy: ["policy"], auth: ["auth"], settings: ["ui", "branding", "siem"], system: ["system_console"], support: ["remote_support"] };
async function managedBanner(box) {
  const secs = MANAGED_PAGES[S.admin];
  if (!secs || isCentral() || S.view !== "admin") return;
  const a = await agentStatus();
  if (!a || !a.enrolled) return;
  const items = (a.managed_labels || []).filter((x) => secs.includes(x.section));
  if (!items.length) return;
  const locked = a.lockdown_in_force !== "off";
  const el = document.createElement("div");
  el.className = `banner ${locked ? "info" : "info"}`;
  el.id = "managed-banner";
  el.style.marginBottom = "16px";
  el.innerHTML = `${ic(locked ? "lock" : "link")}<div class="b-body"><div class="b-title">${locked ? L("این تنظیم‌ها از کنسول مرکزی کنترل می‌شوند و اینجا قابل تغییر نیستند", "The central console manages these settings; they are locked here") : L("این تنظیم‌ها از کنسول مرکزی می‌آیند", "These settings come from the central console")}</div>
    <div class="b-text">${esc(items.map((x) => L(x.fa, x.en)).join(L("، ", ", ")))}. ${locked ? L("برای تغییر، تنظیمات گروه را در کنسول عوض کنید.", "To change them, edit the group profile in the console.") : a.auto_remediate ? L("اگر اینجا عوضشان کنید، دفعه بعد که دستگاه به کنسول وصل شود به تنظیمات گروه برمی‌گردند.", "A change here goes back to the profile at the next check-in.") : L("می‌توانید اینجا عوضشان کنید، ولی در کنسول نوشته می‌شود «متفاوت با تنظیمات گروه».", "You can change them here, but the console will show the device as “not compliant”.")}</div></div>`;
  const head = $(".page-head", box);
  if ($("#managed-banner", box)) return;
  if (head && head.nextSibling) head.parentNode.insertBefore(el, head.nextSibling); else box.prepend(el);
}

/* ==================================================================================== web MAV (role "mav")
 * The user's page: choose or drop a file, it is uploaded and every enabled engine checks it at once; the result
 * shows each engine's verdict and the overall decision (fail-closed, same rules as the kiosk). The file is
 * deleted on the server right after the check; only its name, size, SHA-256 and the verdicts are kept. */
const MAV_VERDICT = () => ({
  clean: ["ok", "check-circle", L("پاک", "Clean"), L("هیچ آنتی‌ویروسی خطری در فایل پیدا نکرد و به تعداد کافی آنتی‌ویروس آن را بررسی کردند.", "No engine found a threat and enough engines checked it.")],
  infected: ["err", "octagon", L("آلوده", "Infected"), L("دست‌کم یک آنتی‌ویروس در فایل خطر پیدا کرد. این فایل را باز نکنید و به واحد امنیت خبر دهید.", "At least one engine found a threat. Do not open this file; tell your security team.")],
  error: ["warn", "alert", L("نامشخص", "Undecided"), L("بررسی کامل نشد، پس نمی‌شود گفت فایل پاک است. دوباره بفرستید یا با مدیر تماس بگیرید.", "The check did not complete, so the file is not declared clean. Send it again or contact the administrator.")],
  insufficient: ["warn", "alert", L("بررسی ناکافی", "Not enough checks"), L("تعداد آنتی‌ویروس‌هایی که فایل را پاک دانستند کمتر از حدی بود که سازمان لازم دانسته است.", "Fewer engines than required called the file clean.")],
});
function mavVerdict(r) {
  if (r.status === "scanning") return ["tint", "scan", L("در حال بررسی…", "Checking…"), ""];
  return MAV_VERDICT()[r.verdict] || MAV_VERDICT().error;
}
function renderMav(main) {
  const max = S.cache.mavMax || S.providers?.mav_max_upload_mb;
  main.innerHTML = `<div class="page">
    <div class="page-head"><div><h1>${L("بررسی فایل", "Check a file")}</h1><p>${L("فایل را بفرستید تا همه آنتی‌ویروس‌ها هم‌زمان بررسی‌اش کنند. فایل بلافاصله بعد از بررسی از روی سرور پاک می‌شود.", "Send a file and every antivirus engine checks it at once. The file is deleted from the server after the check.")}</p></div></div>
    <label class="mav-drop" id="mav-drop" for="mav-file">
      <span class="item-icon" style="width:56px;height:56px;border-radius:16px;margin:0 auto">${ic("arrow-up", "ic-lg")}</span>
      <div class="item-title" style="margin-top:10px">${L("فایل را اینجا رها کنید یا برای انتخاب بزنید", "Drop a file here or tap to choose")}</div>
      <div class="small muted">${max ? L(`حداکثر ${bytes(max * 1048576)} برای هر فایل`, `Up to ${bytes(max * 1048576)} per file`) : ""}</div>
      <input type="file" id="mav-file" multiple hidden /></label>
    <div id="mav-up" style="margin-top:12px"></div>
    <div class="section-title" style="margin-top:24px">${L("فایل‌های من", "My files")}</div>
    <div id="mav-list">${loadingBlock("breathing", L("در حال بارگذاری…", "Loading…"))}</div></div>`;
  startOrbs(main);
  const drop = $("#mav-drop", main);
  ["dragenter", "dragover"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); }));
  ["dragleave", "drop"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
  drop.addEventListener("drop", (e) => mavUpload(Array.from(e.dataTransfer.files || [])));
  $("#mav-file", main).addEventListener("change", (e) => { mavUpload(Array.from(e.target.files || [])); e.target.value = ""; });
  mavRefresh();
}
function mavUpload(files) {
  const box = $("#mav-up");
  const max = (S.cache.mavMax || S.providers?.mav_max_upload_mb || 0) * 1048576;
  files.slice(0, 3).forEach((file) => {
    if (max && file.size > max) { toast(L(`«${file.name}» بزرگ‌تر از ${bytes(max)} است و فرستاده نشد.`, `“${file.name}” is larger than ${bytes(max)} and was not sent.`), "warn"); return; }
    if (!file.size) { toast(L(`«${file.name}» خالی است.`, `“${file.name}” is empty.`), "warn"); return; }
    const row = document.createElement("div");
    row.className = "banner info";
    row.style.marginBottom = "8px";
    row.innerHTML = `${orb("working", 24, "")}<div class="b-body"><div class="b-title">${esc(file.name)}</div><div class="b-text"><span data-p>${L("در حال فرستادن…", "Uploading…")}</span></div><div class="setup-meter" style="margin-top:6px"><i style="width:0%"></i></div></div>`;
    box.appendChild(row);
    startOrbs(row);
    const xhr = new XMLHttpRequest();
    xhr.open("POST", "/api/mav/scan");
    xhr.withCredentials = true;
    xhr.setRequestHeader("X-CSRF-Token", getCookie("kiosk_mav_csrf"));
    xhr.upload.addEventListener("progress", (e) => { if (e.lengthComputable) { const p = Math.round((e.loaded / e.total) * 100); row.querySelector("i").style.width = p + "%"; row.querySelector("[data-p]").textContent = L(`در حال فرستادن… ${num(p)}٪`, `Uploading… ${p}%`); } });
    xhr.addEventListener("load", () => {
      let data = {}; try { data = JSON.parse(xhr.responseText || "{}"); } catch { /* not json */ }
      if (xhr.status === 401) { signedOut(L("نشست شما تمام شد؛ دوباره وارد شوید.", "Your session ended. Please sign in again.")); return; }
      if (xhr.status >= 400) {
        const d = data.detail;
        row.className = "banner warn";
        row.innerHTML = `${ic("alert")}<div class="b-body"><div class="b-title">${esc(file.name)}</div><div class="b-text">${esc(xhr.status === 413 ? L("فایل از حد مجاز بزرگ‌تر است.", "The file is larger than allowed.") : d?.code === "BUSY" ? L("سه فایل شما در حال بررسی است؛ کمی صبر کنید.", "Three of your files are being checked; wait a moment.") : apiError(xhr.status, data).message)}</div></div>`;
        setTimeout(() => row.remove(), 8000);
        return;
      }
      row.remove();
      mavRefresh();
    });
    xhr.addEventListener("error", () => { row.className = "banner warn"; row.innerHTML = `${ic("alert")}<div class="b-body"><div class="b-title">${esc(file.name)}</div><div class="b-text">${L("ارتباط قطع شد؛ دوباره بفرستید.", "The connection dropped; send it again.")}</div></div>`; });
    xhr.send((() => { const fd = new FormData(); fd.append("file", file); return fd; })());
  });
  if (files.length > 3) toast(L("هم‌زمان حداکثر سه فایل می‌توانید بفرستید.", "At most three files at a time."), "warn");
}
async function mavRefresh() {
  const box = $("#mav-list");
  if (!box) return;
  let rows;
  try { rows = await api("/api/mav/scans?limit=50"); } catch (err) { box.innerHTML = errorBlock(err); return; }
  if (!rows.length) { box.innerHTML = emptyState("scan", L("هنوز فایلی نفرستاده‌اید", "You have not sent any file yet")); }
  else {
    box.innerHTML = `<div class="group">${rows.map((r) => { const [k, icon, l] = mavVerdict(r); return `<button type="button" class="item" data-scan="${esc(r.id)}">
      <span class="item-icon ${k === "tint" ? "" : k}">${r.status === "scanning" ? orb("working", 20, "") : ic(icon, "ic-sm")}</span>
      <span class="grow" style="min-width:0"><span class="item-title truncate" style="display:block">${esc(r.filename)}</span><span class="item-sub">${esc([when(r.created_at), bytes(r.size_bytes), r.engines.length ? L(`${num(r.engines.length)} آنتی‌ویروس`, `${r.engines.length} engines`) : ""].filter(Boolean).join(" · "))}</span></span>
      <span class="item-end">${stateChip(k, l)}${ic("chev-left", "flip faint")}</span></button>`; }).join("")}</div>`;
    startOrbs(box);
    $$("[data-scan]", box).forEach((b) => b.addEventListener("click", () => mavScanSheet(rows.find((r) => r.id === b.dataset.scan))));
  }
  clearInterval(S.timers.mav);
  if (rows.some((r) => r.status === "scanning")) S.timers.mav = setInterval(() => { if ($("#mav-list")) mavRefresh(); else clearInterval(S.timers.mav); }, 2500);
}
function mavScanSheet(r) {
  const [k, icon, l, text] = mavVerdict(r);
  sheet({
    title: r.filename, wide: true, sub: stateChip(k, l),
    body: `<div class="stack">
      ${r.status === "scanning" ? "" : `<div class="banner ${k}">${ic(icon)}<div class="b-body"><div class="b-title">${esc(l)}</div><div class="b-text">${esc(text)}</div></div></div>`}
      <dl class="kv"><dt>${L("اندازه", "Size")}</dt><dd>${esc(bytes(r.size_bytes))}</dd><dt>SHA-256</dt><dd class="mono small" style="overflow-wrap:anywhere;user-select:all">${esc(r.sha256)}</dd>
        <dt>${L("زمان", "Time")}</dt><dd>${esc(when(r.created_at))}${r.duration_ms ? ` · ${duration(r.duration_ms / 1000)}` : ""}</dd>${r.username ? `<dt>${L("کاربر", "User")}</dt><dd>${esc(r.username)} <span class="mono small muted">${esc(r.source_ip || "")}</span></dd>` : ""}
        ${r.reason && r.verdict !== "clean" ? `<dt>${L("توضیح", "Details")}</dt><dd class="small">${esc(said(r.reason))}</dd>` : ""}</dl>
      <div class="group">${(r.engines || []).map((x) => `<div class="item"><span class="item-icon ${x.verdict === "clean" ? "ok" : x.verdict === "infected" ? "err" : "warn"}">${ic(x.verdict === "clean" ? "check" : "alert", "ic-sm")}</span>
        <div class="grow"><div class="item-title">${esc(x.engine)}${x.required ? ` <span class="chip tint">${L("الزامی", "Required")}</span>` : ""}</div><div class="item-sub">${esc([x.verdict === "clean" ? L("پاک", "clean") : x.verdict === "infected" ? L("آلوده", "infected") : L("خطا", "error"), x.threat, x.db_version, x.duration_ms != null ? `${num(x.duration_ms)} ms` : ""].filter(Boolean).join(" · "))}</div></div></div>`).join("")
        || `<div class="item no-icon"><div class="grow muted">${r.status === "scanning" ? L("در حال بررسی…", "Checking…") : L("هیچ آنتی‌ویروسی این فایل را بررسی نکرد.", "No engine checked this file.")}</div></div>`}</div>
    </div>`,
  });
}
async function mavOverview(box) {
  const [m, h, o] = await Promise.all([api("/api/mav/summary"), api("/api/admin/health").catch(() => null), api("/api/admin/overview")]);
  S.cache.mavMax = m.max_upload_mb;
  const by = m.by_verdict || {};
  const engOk = o.scanners_enabled > 0 && o.scanners_healthy === o.scanners_enabled;
  box.innerHTML = `${pageHead(L("نمای کلی", "Overview"), L("سرور بررسی فایل در یک نگاه", "The file check server at a glance"))}
    <div class="stack">
      ${h && !h.ready ? `<div class="banner err">${ic("octagon")}<div class="b-body"><div class="b-title">${L("بررسی فایل فعلاً متوقف است", "File checks are blocked")}</div><div class="b-text">${esc((h.problems || []).map((k) => (HEALTH()[k] || [k])[0]).join(L("، ", ", ")))}</div></div></div>` : ""}
      <div class="kpis">
        <div class="kpi ${engOk ? "" : "err"}"><div class="k-label">${L("آنتی‌ویروس آماده", "Healthy engines")}</div><div class="k-value">${num(o.scanners_healthy)} / ${num(o.scanners_enabled)}</div></div>
        <div class="kpi"><div class="k-label">${L("فایل در ۲۴ ساعت", "Files in 24 h")}</div><div class="k-value">${num(m.scans_24h)}</div></div>
        <div class="kpi ${by.infected ? "err" : ""}"><div class="k-label">${L("آلوده", "Infected")}</div><div class="k-value">${num(by.infected || 0)}</div></div>
        <div class="kpi ${(by.error || 0) + (by.insufficient || 0) ? "warn" : ""}"><div class="k-label">${L("نامشخص یا ناکافی", "Undecided or not enough")}</div><div class="k-value">${num((by.error || 0) + (by.insufficient || 0))}</div></div>
      </div>
      <div class="row" style="gap:8px;flex-wrap:wrap"><button type="button" class="btn btn-secondary" data-open-page="mavscans">${ic("scan")}<span>${L("فایل‌های بررسی‌شده", "Checked files")}</span></button><button type="button" class="btn btn-secondary" data-open-page="engines">${ic("bug")}<span>${L("آنتی‌ویروس‌ها", "Antivirus engines")}</span></button></div>
    </div>`;
  $$("[data-open-page]", box).forEach((b) => b.addEventListener("click", () => openPage(b.dataset.openPage)));
}
async function drawMavSettings(box, tabsHtml) {
  const m = await api("/api/mav/settings");
  box.innerHTML = `${pageHead(L("تنظیمات", "Settings"), "")}${tabsHtml}<div class="stack"><div class="card"><div class="form-grid">
      ${field(L("بزرگ‌ترین فایل", "Largest file"), `<div class="input-row"><input class="input ltr" type="number" min="1" max="3072" id="mv-max" value="${m.max_upload_mb}" /><span class="input-suffix">MB</span></div>`, L("۱ تا ۳۰۷۲ مگابایت. فایل بزرگ‌تر از این، پیش از آنکه کامل فرستاده شود رد می‌شود.", "1 to 3072 MB. A larger file is refused before it is fully sent."))}
      ${field(L("نگه‌داری سابقه بررسی‌ها", "Keep check records"), `<div class="input-row"><input class="input ltr" type="number" min="1" max="3650" id="mv-days" value="${m.history_days}" /><span class="input-suffix">${L("روز", "days")}</span></div>`, L("فقط نام، اندازه، اثر انگشت (SHA-256) و نتیجه‌ها نگه داشته می‌شود؛ خود فایل هیچ‌وقت نگه داشته نمی‌شود.", "Only the name, size, SHA-256 and verdicts; the file itself is never kept."))}
    </div></div><div class="banner info">${ic("info")}<div class="b-body"><div class="b-text">${L("اینکه چند آنتی‌ویروس باید فایل را پاک بدانند و اگر یکی خطا داد چه شود، در «تنظیمات بررسی» تعیین می‌شود.", "How many engines must call a file clean, and what happens when one fails, is under “Scan policy”.")}</div></div></div></div>
    <div class="actionbar"><div class="actionbar-inner"><div class="ab-info"></div><button type="button" class="btn btn-primary btn-lg" id="mv-save">${L("ذخیره", "Save")}</button></div></div>`;
  bindTabs(box, "settings");
  $("#mv-save", box).addEventListener("click", (e) => busy(e.currentTarget, L("در حال ذخیره…", "Saving…"), async () => {
    try { const r = await api("/api/mav/settings", { method: "PUT", json: { max_upload_mb: intVal("mv-max"), history_days: intVal("mv-days") } }); S.cache.mavMax = r.max_upload_mb; if (S.providers) S.providers.mav_max_upload_mb = r.max_upload_mb; toast(L("ذخیره شد.", "Saved."), "ok"); drawPage(); } catch (err) { toast(err.message, "err"); }
  }));
}

/* ==================================================================================== boot */
/* ==================================================================================== guide
 * Content in guide.js (window.KMGuide, docs/GUIDE.md). Three links tie it to the screens, as in 360 home:
 * "?" in the top bar opens the section of the current screen (`pages`), "Go to this screen" opens the
 * section's `where` and lights up its spot with a "Back to the guide" capsule, and the admin search lists
 * guide sections next to settings.
 * Only what every user may read is in guide.js. The administrators' part (backend/app/admin_guide.js:
 * admin chapters and problems, "For administrators" notes, admin words and quick links) is never a static
 * file: the server sends it only to an administrator (GET /api/guide/admin.js, same checks as the admin
 * API). It is loaded after an administrator signs in, merged here, and dropped again on sign-out. */
let guideMerged = null; // { a: window.KMGuideAdmin it was built from, g: merged guide }
const GD = () => {
  const base = window.KMGuide || { chapters: [], words: [], quick: { all: [] } };
  const a = isAdmin() ? window.KMGuideAdmin : null;
  if (!a) return base;
  if (guideMerged && guideMerged.a === a) return guideMerged.g;
  const chapters = base.chapters.map((c) => ({
    ...c,
    sections: [...c.sections, ...((a.append || {})[c.id] || [])].map((s) => ((a.notes || {})[s.id] ? { ...s, admin: a.notes[s.id] } : s)),
  }));
  const at = chapters.findIndex((c) => c.id === a.before);
  chapters.splice(at < 0 ? chapters.length : at, 0, ...(a.chapters || []));
  const g = { chapters, words: [...base.words, ...(a.words || [])], quick: { all: base.quick.all || [], admin: a.quick || [] } };
  guideMerged = { a, g };
  return g;
};
function loadAdminGuide() {
  if (!isAdmin() || window.KMGuideAdmin || $("#km-guide-admin")) return;
  const sc = document.createElement("script");
  sc.id = "km-guide-admin";
  sc.src = `/api/guide/admin.js?v=${Date.now()}`; // never from a cache a later user could reach
  sc.onload = () => {
    if (!isAdmin()) { dropAdminGuide(); return; } // signed out while it was loading
    if (S.view === "guide") render();
  };
  sc.onerror = () => sc.remove(); // e.g. outside the management network: the public guide stays
  document.head.appendChild(sc);
}
function dropAdminGuide() {
  window.KMGuideAdmin = undefined;
  guideMerged = null;
  $$("#km-guide-admin").forEach((x) => x.remove());
}
const gt = (o) => (o ? (o[S.lang] || o.fa || "") : "");
/* 2.5: a chapter or section can name the roles it is for (`roles: ["central"]`); and on a central console or web
 * MAV server a section that points at a screen this role does not have (the transfer steps, a kiosk-only page or
 * setup step) is left out, so each installation's guide only talks about what is on its screens. */
function guideFits(x) {
  const r = appRole();
  if (x.roles && !x.roles.includes(r)) return false;
  const w = x.where;
  if (r === "kiosk" || !w) return true;
  if (w.view === "kiosk" || w.view === "history") return r === "mav" && Boolean(x.roles);
  if (w.view === "admin") return NAV().some((g) => g.items.some((i) => i[0] === w.page));
  if (w.view === "setup" && w.step) return SETUP_STEPS().some((st) => st.id === w.step);
  return true;
}
function guideChapters() {
  const admin = isAdmin();
  return GD().chapters.filter((c) => (admin || c.who !== "admin") && guideFits({ roles: c.roles }))
    .map((c) => ({ ...c, sections: c.sections.filter((s) => (admin || s.who !== "admin") && guideFits(s)) }))
    .filter((c) => c.sections.length);
}
function guideSections() { return guideChapters().flatMap((c) => c.sections.map((s) => ({ c, s }))); }
function guideFind(id) { return guideSections().find((x) => x.s.id === id) || null; }
/* **bold** = a button name as on screen; `code` = a command; [[id]] = link to another section. Everything else is escaped. */
function rich(text) {
  return esc(text).replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
    .replace(/`([^`]+)`/g, '<code class="g-code" dir="ltr">$1</code>') // a command to type, always left-to-right
    .replace(/\s*\(\[\[([a-z0-9-]+)\]\]\)/g, (m, id) => (guideFind(id) ? ` ([[${id}]])` : "")) // a link this person cannot open is dropped with its brackets
    .replace(/\[\[([a-z0-9-]+)\]\]/g, (m, id) => {
    const t = guideFind(id);
    return t ? `<a href="#" class="g-link" data-gs="${id}">${esc(gt(t.s.title))}</a>` : "";
  });
}
function guideContext() {
  let keys = [];
  if (S.view === "setup") keys = [`setup:${S.setupStep || "welcome"}`, "setup"];
  else if (!S.user || S.view === "login") keys = ["login"];
  else if (S.view === "admin") keys = [`${appRole()}:${S.admin}:${S.adminTab[S.admin] || ""}`, `${appRole()}:${S.admin}`, `admin:${S.admin}:${S.adminTab[S.admin] || ""}`, `admin:${S.admin}`];
  else if (isMav() && (S.view === "kiosk" || S.view === "history")) keys = ["mav"];
  else if (S.view === "kiosk") keys = [`kiosk:${S.flow?.step || 1}`, "kiosk"];
  else if (S.view === "history") keys = ["history"];
  else if (S.view === "guide") return S.guide?.id || null;
  for (const k of keys) { const hit = guideSections().find((x) => (x.s.pages || []).includes(k)); if (hit) return hit.s.id; }
  return null;
}
function openGuide(id) {
  if (formDirty()) { leaveForm(() => openGuide(id)); return; }
  if (S.view !== "guide") S.guideFrom = S.view;
  S.guide = { id: id || null, q: S.guide?.q || "" };
  S.guideBack = null;
  S.view = "guide";
  render();
  window.scrollTo(0, 0);
}
function closeGuide() {
  const back = S.guideFrom && S.guideFrom !== "guide" ? S.guideFrom : (S.user ? "kiosk" : "login");
  S.view = S.user ? back : (back === "setup" && setupOpen() ? "setup" : "login");
  render();
}
/* Where "Go to this screen" can take this person now (the sign-in screen only when signed out, admin pages only for admins). */
function guideCanGo(w) {
  if (!w) return false;
  if (w.view === "login") return !S.user;
  if (w.view === "setup") return setupOpen() && (S.user ? isAdmin() : S.setup?.stage === "claim");
  if (!S.user) return false;
  if (w.view === "admin") return isAdmin();
  return true;
}
function guideGo(id) {
  const t = guideFind(id); if (!t || !guideCanGo(t.s.where)) return;
  const w = t.s.where;
  S.guideBack = id;
  if (w.view === "admin") { S.admin = w.page; if (w.tab) S.adminTab[w.page] = w.tab; }
  if (w.view === "setup" || (w.view === "admin" && setupOpen())) { // 2.4: the "Open" button inside setup
    S.view = "setup";
    const st = SETUP_STEPS().find((x) => x.id === w.step || (w.page && x.page === w.page));
    if (st) { setupGo(st.id); } else render();
    if (w.spot) spotlight(w.spot);
    return;
  }
  S.view = w.view;
  render();
  window.scrollTo(0, 0);
  if (w.spot) spotlight(w.spot);
}
/* Lights up a setting or button for a moment once it is on screen (pages load asynchronously). */
function spotlight(sel, tries = 0) {
  const el = typeof sel === "function" ? sel() : $(sel);
  if (!el) { if (tries < 40) setTimeout(() => spotlight(sel, tries + 1), 100); return; }
  const t = el.closest(".field, .group > .item, .choices, .banner, .fmt-group") || el;
  t.scrollIntoView({ block: "center", behavior: "smooth" });
  t.classList.remove("spot"); void t.offsetWidth; t.classList.add("spot");
  setTimeout(() => t.classList.remove("spot"), 2800);
}
function spotText(text) {
  return () => $$("#page .group > .item, #page .table tr").find((r) => r.textContent.includes(text)) || null;
}
function renderGuideBack() {
  $$("#guide-back").forEach((x) => x.remove());
  if (!S.guideBack || S.view === "guide") return;
  const t = guideFind(S.guideBack); if (!t) return;
  const b = document.createElement("div");
  b.id = "guide-back";
  b.className = "guide-back";
  b.innerHTML = `<button type="button" class="gb-go">${ic("book", "ic-sm")}<span>${L("بازگشت به راهنما", "Back to the guide")}</span></button>
    <button type="button" class="gb-x" aria-label="${L("بستن", "Close")}">${ic("x", "ic-sm")}</button>`;
  document.body.appendChild(b);
  $(".gb-go", b).addEventListener("click", () => openGuide(t.s.id));
  $(".gb-x", b).addEventListener("click", () => { S.guideBack = null; b.remove(); });
}
function guideScore(x, words) {
  const s = x.s;
  const parts = [
    [fold(gt(s.title)), 6], [fold((s.keywords?.fa || "") + " " + (s.keywords?.en || "")), 4], [fold(gt(s.summary)), 3],
    [fold([...(s.steps || []), ...(s.tips || []), ...(s.admin || []), s.example].map(gt).join(" ") + " " + (s.trouble || []).map((r) => gt(r[0]) + " " + gt(r[1])).join(" ")), 1],
  ];
  let total = 0;
  for (const w of words) {
    let best = 0;
    for (const [hay, weight] of parts) if (hay.includes(w)) best = Math.max(best, weight);
    if (!best) return 0;
    total += best;
  }
  return total;
}
function guideSearch(q) {
  const words = fold(q).split(/\s+/).filter((w) => w.length > 1 || /\d/.test(w));
  if (!words.length) return [];
  return guideSections().map((x) => ({ x, score: guideScore(x, words) })).filter((r) => r.score).sort((a, b) => b.score - a.score).map((r) => r.x);
}
const sectionRow = (x) => `<button type="button" class="item" data-gs="${x.s.id}">
  <span class="item-icon" style="background:${x.c.color}">${ic(x.c.icon, "ic-sm")}</span>
  <span class="grow" style="min-width:0"><span class="item-title" style="display:block">${esc(gt(x.s.title))}</span><span class="item-sub">${esc(gt(x.s.summary))}</span></span>
  ${ic("chev-left", "flip faint")}</button>`;

function renderGuide(main) {
  const g = S.guide || { id: null, q: "" };
  let html;
  const chapter = guideChapters().find((c) => c.id === g.id);
  const sec = guideFind(g.id);
  const crumbs = (items) => `<nav class="g-crumbs" aria-label="${L("مسیر", "Path")}"><button type="button" class="btn btn-plain btn-sm" data-gs="">${ic("book", "ic-sm")}<span>${L("راهنما", "Guide")}</span></button>${items.map((i) => `${ic("chev-left", "flip faint ic-sm")}${i}`).join("")}</nav>`;
  if (g.id === "words") {
    html = `${crumbs([])}${pageHead(L("واژه‌نامه", "Words used on the screens"), L("هر واژه‌ای که روی صفحه‌ها می‌بینید، یک بار و ساده.", "Every word you see on the screens, explained once and simply."))}
      <div class="group">${GD().words.map(([w, m]) => `<div class="item no-icon"><div class="grow"><div class="item-title">${esc(gt(w))}</div><div class="item-sub" style="white-space:normal">${esc(gt(m))}</div></div></div>`).join("")}</div>`;
  } else if (sec) {
    const s = sec.s;
    const list = guideSections(); const i = list.findIndex((x) => x.s.id === s.id);
    const prev = list[i - 1]; const next = list[i + 1];
    const go = guideCanGo(s.where) ? `<button type="button" class="btn btn-tinted" data-ggo="${s.id}"><span>${L("برو به این صفحه", "Go to this screen")}</span>${ic("chev-left", "flip ic-sm")}</button>` : "";
    html = `${crumbs([`<button type="button" class="btn btn-plain btn-sm" data-gs="${sec.c.id}">${esc(gt(sec.c.title))}</button>`])}
      <article class="g-article">
        <h1 class="g-title">${esc(gt(s.title))}</h1>
        <p class="g-summary">${rich(gt(s.summary))}</p>
        ${go ? `<div class="g-actions">${go}</div>` : ""}
        ${guideShots(s)}
        ${(s.steps || []).length ? `<div class="section-title">${L("قدم به قدم", "Step by step")}</div>
          <ol class="g-steps">${s.steps.map((st, n) => `<li><span class="g-n">${num(n + 1)}</span><span>${rich(gt(st))}</span></li>`).join("")}</ol>` : ""}
        ${(s.tips || []).length ? `<div class="g-tips">${s.tips.map((t) => `<div class="g-tip">${ic("bulb", "ic-sm")}<span>${rich(gt(t))}</span></div>`).join("")}</div>` : ""}
        ${(s.admin || []).length ? `<div class="g-admin"><div class="g-ex-label">${ic("key", "ic-sm")}<span>${L("برای مدیر سیستم", "For administrators")}</span></div>
          <ul>${s.admin.map((t) => `<li>${rich(gt(t))}</li>`).join("")}</ul></div>` : ""}
        ${s.example ? `<div class="g-example"><div class="g-ex-label">${ic("user", "ic-sm")}<span>${L("مثال", "Example")}</span></div><p>${rich(gt(s.example))}</p></div>` : ""}
        ${(s.trouble || []).length ? `<div class="section-title">${L("اگر چیزی درست کار نکرد", "If something goes wrong")}</div>
          <div class="group">${s.trouble.map(([p, f]) => `<div class="item no-icon"><div class="grow"><div class="item-title">${rich(gt(p))}</div><div class="item-sub" style="white-space:normal">${rich(gt(f))}</div></div></div>`).join("")}</div>` : ""}
        <nav class="g-pager">
          ${prev ? `<button type="button" class="btn btn-secondary" data-gs="${prev.s.id}">${ic("chev-right", "flip ic-sm")}<span class="truncate">${esc(gt(prev.s.title))}</span></button>` : "<span></span>"}
          ${next ? `<button type="button" class="btn btn-secondary" data-gs="${next.s.id}"><span class="truncate">${esc(gt(next.s.title))}</span>${ic("chev-left", "flip ic-sm")}</button>` : "<span></span>"}
        </nav>
      </article>`;
  } else if (chapter) {
    html = `${crumbs([])}${pageHead(esc(gt(chapter.title)), esc(gt(chapter.intro)))}
      <div class="group">${chapter.sections.map((s) => sectionRow({ c: chapter, s })).join("")}</div>`;
  } else {
    const quick = [...GD().quick.all, ...(isAdmin() ? GD().quick.admin || [] : [])].map(guideFind).filter(Boolean);
    html = `${pageHead(L("راهنمای کیوسک", "Kiosk guide"), L("هر کار، قدم به قدم و با مثال. در هر صفحه دکمه ؟ بالای صفحه راهنمای همان صفحه را باز می‌کند.", "Every task step by step, with examples. On any screen, the ? button at the top opens the guide for that screen."))}
      <div class="g-search">${searchField("g-q", L("جستجو در راهنما، مثلاً فرمت، رمز یا قرنطینه", "Search the guide, e.g. format, password or quarantine"), g.q)}</div>
      <div id="g-results"></div>
      <div id="g-home">
        <div class="section-title">${L("چطور…", "How do I…")}</div>
        <div class="group">${quick.map(sectionRow).join("")}</div>
        <div class="section-title">${L("فصل‌ها", "Chapters")}</div>
        <div class="g-chapters">${guideChapters().map((c) => `<div class="card g-chap">
          <button type="button" class="g-chap-head" data-gs="${c.id}"><span class="item-icon" style="background:${c.color}">${ic(c.icon, "ic-sm")}</span>
            <span class="grow"><span class="g-chap-t">${esc(gt(c.title))}</span><span class="item-sub" style="display:block">${esc(gt(c.intro))}</span></span></button>
          <ul>${c.sections.map((s) => `<li><a href="#" data-gs="${s.id}">${esc(gt(s.title))}</a></li>`).join("")}</ul></div>`).join("")}
          <div class="card g-chap"><button type="button" class="g-chap-head" data-gs="words"><span class="item-icon neutral">${ic("file-text", "ic-sm")}</span>
            <span class="grow"><span class="g-chap-t">${L("واژه‌نامه", "Words used on the screens")}</span><span class="item-sub" style="display:block">${L("نقش، قرنطینه، SHA-256، CDR و…", "Role, quarantine, SHA-256, CDR…")}</span></span></button></div>
        </div>
      </div>`;
  }
  main.innerHTML = `<div class="page guide">${html}</div>`;
  main.addEventListener("click", guideClicks);
  // a missing picture (e.g. an admin picture outside the management network) is left out, not shown broken
  $$(".g-shot img", main).forEach((im) => im.addEventListener("error", () => im.closest("figure")?.remove(), { once: true }));
  if ($("#g-q", main)) {
    const draw = (v) => {
      S.guide.q = v;
      const res = guideSearch(v); const box = $("#g-results", main);
      $("#g-home", main).classList.toggle("hidden", Boolean(fold(v)));
      box.innerHTML = !fold(v) ? "" : res.length
        ? `<div class="section-title">${L(`${num(res.length)} بخش پیدا شد`, `${res.length} section${res.length === 1 ? "" : "s"} found`)}</div><div class="group">${res.map(sectionRow).join("")}</div>`
        : emptyState("search", L("چیزی پیدا نشد", "Nothing found"), L("کلمه ساده‌تری امتحان کنید، مثلاً «حافظه» یا «نقش».", "Try a simpler word, for example “drive” or “role”."));
    };
    bindSearchField(main, "g-q", draw);
    if (g.q) draw(g.q);
  }
}
/* 2.6: screenshots of the screens a section talks about (`shots: [{ img, cap }]`), in the reader's language.
 * Users' pictures are public files (frontend/guide-img/<img>-<fa|en>.webp); a picture of an admin screen is named
 * admin-… and comes from GET /api/guide/img/ only for a signed-in administrator, like admin_guide.js. */
function guideImgUrl(img) {
  if (!/^[a-z0-9-]{1,80}$/.test(img || "")) return "";
  const file = `${img}-${S.lang === "en" ? "en" : "fa"}.webp`;
  return img.startsWith("admin-") ? (isAdmin() ? `/api/guide/img/${file}` : "") : `/static/guide-img/${file}`;
}
function guideShots(s) {
  const list = (s.shots || []).map((x) => ({ url: guideImgUrl(x.img), cap: gt(x.cap) })).filter((x) => x.url);
  if (!list.length) return "";
  return `<div class="g-shots ${list.length > 1 ? "two" : ""}">${list.map((x) => `<figure class="g-shot">
    <button type="button" class="g-shot-btn" data-gimg="${esc(x.url)}" data-gcap="${esc(x.cap)}" aria-label="${esc(L(`بزرگ‌تر: ${x.cap}`, `Enlarge: ${x.cap}`))}">
      <img src="${esc(x.url)}" alt="${esc(x.cap)}" width="1280" height="800" loading="lazy" decoding="async" /></button>
    <figcaption>${rich(x.cap)}</figcaption></figure>`).join("")}</div>`;
}
function guideClicks(e) {
  const im = e.target.closest("[data-gimg]");
  if (im && S.view === "guide") {
    e.preventDefault();
    sheet({ title: im.dataset.gcap || L("تصویر صفحه", "Screenshot"), wide: true, body: `<img class="g-shot-big" src="${esc(im.dataset.gimg)}" alt="${esc(im.dataset.gcap || "")}" />` });
    return;
  }
  const a = e.target.closest("[data-gs], [data-ggo]");
  if (!a || S.view !== "guide") return;
  e.preventDefault();
  if (a.dataset.ggo) { guideGo(a.dataset.ggo); return; }
  S.guide = { id: a.dataset.gs || null, q: a.dataset.gs ? S.guide.q : S.guide.q };
  render();
  window.scrollTo(0, 0);
}

/* ==================================================================================== admin search
 * One field for everything (/ or Ctrl+K): pages, tabs and settings (static index below, with the spot each one
 * lights up), live records (users, roles, formats, destinations, engines, transfers) and guide sections.
 * A new admin page, tab or setting is added to SEARCH_INDEX in the same change. */
const SEARCH_INDEX = () => {
  const P = Object.fromEntries(NAV().flatMap((g) => g.items.map(([id, icon, label]) => [id, { label, icon, group: g.title || L("وضعیت", "Status") }])));
  const at = (page, tab) => P[page].label + (tab ? " › " + tab : "");
  // 2.5: an entry for a page this installation's role does not have is dropped (filter(Boolean) below)
  const r = appRole();
  const TAB_OK = { "settings:branding": r !== "central", "settings:console": r === "central", "settings:central": r !== "central", "settings:mav": r === "mav", "overview:": r === "kiosk" };
  const fits = (page, tab) => P[page] && TAB_OK[`${page}:${tab || ""}`] !== false;
  const set = (title, page, tab, tabLabel, spot, kw = "") => (fits(page, tab) ? { kind: "setting", title, sub: at(page, tabLabel), icon: P[page].icon, kw, go: { page, tab, spot } } : null);
  const POL = (sec) => L("تنظیمات بررسی", "Scan policy") + " › " + sec;
  const pages = Object.entries(P).map(([id, p]) => ({ kind: "page", title: p.label, sub: p.group, icon: p.icon, kw: id, go: { page: id } }));
  const tabsList = [
    ["users", "external", L("کاربران LDAP و SSO", "LDAP and SSO users"), "ldap sso external directory outside phone authenticator reset کاربر بیرونی سازمانی دامنه"],
    ["users", "sessions", L("نشست‌های باز", "Signed-in sessions"), "sessions online"],
    ["roles", "custom", L("فرمت‌های سفارشی", "Custom formats"), "custom format signature extension magic فرمت سفارشی امضا"],
    ["auth", "ldap", "LDAP / Active Directory", "ldap ad active directory"], ["auth", "oidc", "SSO (OIDC)", "sso oidc keycloak azure"],
    ["settings", "branding", L("ظاهر سازمان", "Branding"), "branding logo colour ظاهر لوگو رنگ"],
    ["settings", "siem", L("ارسال رویدادها (SIEM)", "Event forwarding (SIEM)"), "siem syslog"],
    isCentral() ? ["settings", "console", L("تنظیمات کنسول", "Console settings"), "console address port check-in offline stale نشانی کنسول تماس"]
      : ["settings", "central", L("کنسول مرکزی", "Central console"), "central console vcenter connect code lockdown fleet agent کنسول مرکزی اتصال قفل کد اتصال"],
    isMav() ? ["settings", "mav", L("بررسی فایل", "File checks"), "mav upload size limit history حجم فایل سقف"] : null,
    ["devices", "codes", L("کدهای اتصال", "Connect codes"), "connect code enroll token کد اتصال"],
    ["monitoring", "dashboard", L("داشبورد پایش", "Monitoring dashboard"), "dashboard availability uptime status history outage downtime period 24 hours 7 days 30 days trend داشبورد دسترس پذیری آپتایم تاریخچه وضعیت قطعی قطع ارتباط بازه روند"],
    ["monitoring", "events", L("رویدادهای دستگاه‌ها", "Device events"), "events power cut shutdown reboot restart timeline رویداد قطع برق خاموشی ری استارت"],
    ["monitoring", "transfers", L("گزارش انتقال‌ها", "Transfer reports"), "transfer report csv export user project threat گزارش انتقال خروجی کاربر پروژه"],
    ["security", "db", L("بانک آسیب‌پذیری", "Vulnerability database"), "osv cve vulnerability database feed all.zip ubuntu debian pypi بانک آسیب پذیری فید"],
    ["system", "network", L("شبکه کیوسک", "Kiosk network"), "network ip dhcp static dns gateway interface ethernet شبکه آی پی دی ان اس گیت وی کارت شبکه"],
    ["system", "host", L("نام، ساعت و HTTPS", "Name, clock, HTTPS"), "hostname clock time ntp timezone certificate https tls csr نام دستگاه ساعت تاریخ گواهی منطقه زمانی"],
    ["system", "backup", L("پشتیبان‌گیری و بازیابی", "Backups and restore"), "backup restore kmavbak بکاپ پشتیبان بازیابی ریستور"],
    ["system", "tools", L("عیب‌یابی شبکه", "Network troubleshooting"), "ping traceroute reachability diagnose پینگ تریس روت عیب یابی دسترسی"],
    ["system", "maint", L("نگه‌داری سیستم", "System maintenance"), "logs export diagnostics restart reboot shutdown لاگ خروجی ری استارت خاموش"],
    ["system", "terminal", L("ترمینال مدیر", "Admin terminal"), "shell terminal bash console ssh linux شل ترمینال لینوکس"],
  ].filter((x) => x && fits(x[0], x[1])).map(([page, tab, label, kw]) => ({ kind: "page", title: label, sub: P[page].label, icon: P[page].icon, kw, go: { page, tab } }));
  const A = L("پیشرفته", "Advanced"); const E = L("آنتی‌ویروس‌ها", "Engines"); const PR = L("محافظت‌ها", "Protections");
  const G = L("عمومی", "General");
  const settings = [
    { ...set(L("وقتی بدافزار پیدا شد", "When malware is found"), "policy", null, null, '[data-choice="malware_action"]', "malware virus infected stop quarantine بدافزار ویروس"), sub: POL(L("تهدیدها", "Threats")) },
    { ...set(L("وقتی فایل جعلی پیدا شد", "When a disguised file is found"), "policy", null, null, '[data-choice="spoof_action"]', "disguised spoof fake جعلی"), sub: POL(L("تهدیدها", "Threats")) },
    { ...set(L("فایل‌هایی که نقش کاربر اجازه نمی‌دهد", "Files the user's role does not allow"), "policy", null, null, '[data-choice="unsupported_action"]', "not allowed format غیرمجاز فرمت"), sub: POL(L("تهدیدها", "Threats")) },
    { ...set(L("کمترین تعداد آنتی‌ویروس آماده", "Fewest healthy engines"), "policy", null, null, "#pol-min", "engines minimum healthy موتور"), sub: POL(E) },
    { ...set(L("چند آنتی‌ویروس باید فایل را سالم بدانند", "Fewest “clean” verdicts per file"), "policy", null, null, "#pol-votes", "votes verdicts clean رای"), sub: POL(E) },
    { ...set(L("اگر آنتی‌ویروس خطا داد، فایل رد شود", "An engine error rejects the file"), "policy", null, null, "#pol-fc-err", "fail closed error"), sub: POL(PR) },
    { ...set(L("اگر بانک ویروس قدیمی است، انتقال متوقف شود", "An old database stops transfers"), "policy", null, null, "#pol-fc-db", "database old stale signatures"), sub: POL(PR) },
    { ...set(L("بررسی ساختار ویدیو (ffprobe)", "Check video structure (ffprobe)"), "policy", null, null, "#pol-ffprobe", "ffprobe video deep"), sub: POL(PR) },
    { ...set(L("اگر بررسی دقیق ساختار ممکن نشد، فایل رد شود", "Reject when the deep check cannot run"), "policy", null, null, "#pol-deep", "deep check"), sub: POL(PR) },
    { ...set(L("دادهٔ ناشناختهٔ بزرگ در انتهای فایل رد شود", "Reject large unknown data after a file's end"), "policy", null, null, "#pol-trailing", "polyglot trailing appended چسبانده داده اضافه چندچهره انتهای فایل motion photo عکس زنده"), sub: POL(PR) },
    { ...set(L("اطمینان از یکی بودن فایل مقصد با فایل اصلی (SHA-256)", "End-to-end SHA-256 check"), "policy", null, null, "#pol-sha", "sha256 hash verify"), sub: POL(PR) },
    { ...set(L("بازسازی عکس‌ها (CDR)", "Rebuild photos (CDR)"), "policy", null, null, "#pol-cdr", "cdr rebuild metadata"), sub: POL(PR) },
    { ...set(L("فایل‌های سیستمی که کنار گذاشته می‌شوند", "System files that are ignored"), "policy", null, null, "#pol-junk", "junk ds_store thumbs.db"), sub: POL(A) },
    { ...set(L("انتقال هم‌زمان", "Transfers at the same time"), "policy", null, null, "#pol-workers", "workers concurrent parallel"), sub: POL(A) },
    { ...set(L("حداکثر پر شدن فضای موقت", "Scratch space limit"), "policy", null, null, "#pol-scratch", "scratch disk space"), sub: POL(A) },
    { ...set(L("نگه‌داری قرنطینه", "Keep quarantine for"), "policy", null, null, "#pol-qdays", "quarantine retention days قرنطینه"), sub: POL(A) },
    { ...set(L("نگه‌داری سوابق انتقال", "Keep transfer records for"), "policy", null, null, "#pol-tdays", "retention records history days"), sub: POL(A) },
    set(L("آزمایش یک یا چند فایل (چرا رد شد؟)", "Test one or more files (why was it refused?)"), "filetest", null, null, "#ft-drop", "file test try verdict why refused blocked dry run simulate role destination several multiple files batch آزمایش فایل تست امتحان حکم چرا رد شد شبیه سازی چند فایل چندتایی"),
    set(L("آزمایش با قوانین کدام نقش؟", "Test with which role's rules?"), "filetest", null, null, "#ft-role", "file test role destination نقش مقصد آزمایش"),
    set(L("ورود با حساب محلی", "Local accounts"), "auth", "general", G, "#au-local", "local accounts"),
    set(L("ورود دومرحله‌ای برای مدیران اجباری", "Two-step sign-in required for administrators"), "auth", "general", G, "#au-totp", "totp 2fa mfa two-step admin authenticator qr دومرحله ای مدیر اجباری"),
    set(L("حداکثر مدت ماندن در حساب", "Longest session"), "auth", "general", G, "#au-ttl", "session ttl length"),
    set(L("خروج خودکار اگر کاری انجام نشود", "Sign out after idle"), "auth", "general", G, "#au-idle", "idle timeout بیکاری"),
    set(L("ورود با LDAP روشن باشد", "LDAP sign-in on"), "auth", "ldap", "LDAP", "#ld-on", "ldap active directory"),
    set(L("نشانی سرور LDAP", "LDAP server URL"), "auth", "ldap", "LDAP", "#ld-url", "ldaps url server"),
    set("Base DN / Bind DN", "auth", "ldap", "LDAP", "#ld-base", "base bind dn"),
    set(L("گروه به نقش (LDAP)", "Group to role (LDAP)"), "auth", "ldap", "LDAP", "#ld-map", "group role mapping"),
    set(L("ورود با SSO روشن باشد", "SSO sign-in on"), "auth", "oidc", "SSO", "#oi-on", "sso oidc"),
    set(L("نام روی دکمه ورود", "Name on the sign-in button"), "auth", "oidc", "SSO", "#oi-name", "button label sso"),
    set("Issuer URL / Client ID", "auth", "oidc", "SSO", "#oi-issuer", "issuer client secret oidc"),
    set(isCentral() ? L("نام کنسول", "Console name") : isMav() ? L("نام سرور", "Server name") : L("نام کیوسک", "Kiosk name"), "settings", "general", G, "#ui-name", "site name title"),
    set(L("زبان پیش‌فرض", "Default language"), "settings", "general", G, "#ui-lang", "language persian english زبان"),
    set(L("نام نمایشی و لوگوی سازمان", "Organisation name and logo"), "settings", "branding", L("ظاهر سازمان", "Branding"), "#br-name", "branding logo brand name white label لوگو نام سازمان برند"),
    set(L("رنگ سازمان", "Organisation colour"), "settings", "branding", L("ظاهر سازمان", "Branding"), "#br-color", "colour color theme accent رنگ تم"),
    set(L("پس‌زمینه صفحه ورود", "Sign-in background"), "settings", "branding", L("ظاهر سازمان", "Branding"), '[data-up="background"]', "background login image پس زمینه ورود تصویر"),
    set(L("شروع در حالت لمسی", "Start in touch mode"), "settings", "general", G, "#ui-kiosk", "touch kiosk keyboard لمسی تاچ"),
    set(L("ارسال رویدادها به SIEM", "Send events to the SIEM"), "settings", "siem", "SIEM", "#si-on", "siem syslog"),
    set(L("سرور و پورت SIEM", "SIEM server and port"), "settings", "siem", "SIEM", "#si-host", "host port tls"),
    isCentral() ? null : set(L("وصل شدن به کنسول مرکزی", "Connect to a central console"), "settings", "central", L("کنسول مرکزی", "Central console"), "#ag-code, #ag-checkin", "connect central console code vcenter enroll وصل اتصال کنسول مرکزی"),
    isCentral() ? null : set(L("کد اضطراری قفل", "Lockdown emergency code"), "settings", "central", L("کنسول مرکزی", "Central console"), "#ag-emerg", "emergency unlock lockdown break glass کد اضطراری قفل باز کردن"),
    set(L("افزودن دستگاه (کد اتصال)", "Add device (connect code)"), "devices", null, null, "#dv-add", "add device kiosk connect code enroll افزودن دستگاه کیوسک کد اتصال"),
    set(L("گروه تازه و تنظیمات آن", "New group and settings profile"), "groups", null, null, "#gr-add", "group profile lockdown strict normal exception users گروه پروفایل قفل"),
    set(L("فایل‌های رسمی ClamAV برای دستگاه‌ها", "Official ClamAV files for the devices"), "avupdates", null, null, "[data-cvd]", "cvd main.cvd daily.cvd clamav update offline آپدیت"),
    set(L("کلیدهای عمومی سازمان", "Organisation public keys"), "avupdates", null, null, "#up-keys", "kmavpack trusted keys ed25519 کلید"),
    set(L("ساختن آنتی‌ویروس کانتینری", "Build an engine container"), "enginectr", null, null, "[data-eb]", "incus container engine build kmavengine clamav yara eset kaspersky defender کانتینر ساخت موتور"),
    set(L("لایسنس آنتی‌ویروس (جدید یا بعدی)", "Antivirus licence (new or next)"), "enginectr", null, null, "[data-lic]", "licence license key lf reserve renew expiry eset kaspersky لایسنس مجوز کلید تمدید انقضا رزرو لایسنس بعدی"),
    set(L("دانلود خودکار فایل نصب آنتی‌ویروس", "Automatic installer download"), "enginectr", null, null, "[data-isrc]", "installer download efs bin deb mirror vendor latest فایل نصب دانلود آینه سازنده"),
    set(L("به‌روزرسانی آنتی‌ویروس کانتینری بدون نصب دوباره", "Update an engine container without reinstalling"), "enginectr", null, null, "[data-eref]", "refresh update now rebuild cancel build به روزرسانی الان لغو ساخت"),
    set(L("بارگذاری فایل بانک آسیب‌پذیری (OSV)", "Send a vulnerability database file (OSV)"), "security", "db", L("بانک آسیب‌پذیری", "Vulnerability database"), "#sec-up", "osv all.zip upload cve offline بانک آسیب پذیری آفلاین"),
    set(L("بررسی دوره‌ای آسیب‌پذیری", "Periodic vulnerability check"), "security", "db", L("بانک آسیب‌پذیری", "Vulnerability database"), "#sec-hours", "periodic interval hours vulnerability scan دوره ای"),
    set(L("به‌روزرسانی بانک آسیب‌پذیری از اینترنت", "Vulnerability database updates from the internet"), "security", "db", L("بانک آسیب‌پذیری", "Vulnerability database"), "[data-umode]", "online refresh download internet mirror automatic notify progress دریافت اینترنت آینه خودکار خبر بده دانلود پیشرفت"),
    set(L("ایمن‌سازی و نسخه جدید لازم", "Hardening and release needed"), "security", "devices", L("دستگاه‌ها", "Devices"), "#sec-recheck", "hardening baseline cis kernel patch release هاردنینگ امن سازی هسته وصله نسخه جدید"),
    set(L("نشانی کنسول برای دستگاه‌ها", "Console address for devices"), "settings", "console", L("کنسول", "Console"), "#cs-addr", "address hostname ip public نشانی"),
    set(L("قطع حساب شدن دستگاه پس از", "Count as offline after"), "settings", "console", L("کنسول", "Console"), "#cs-off", "offline alert minutes بی ارتباط"),
    set(L("بزرگ‌ترین فایل", "Largest file"), "settings", "mav", L("بررسی فایل", "File checks"), "#mv-max", "max upload size mb حجم"),
    set(L("حافظه امن سازمانی", "Secure org storage"), "securestore", null, null, "#reg-drive", "secure storage org drive personal folder حافظه امن سازمانی فلش سازمانی پوشه شخصی"),
    set(L("حافظه‌هایی که کیوسک می‌خواند", "Drives this kiosk can read"), "overview", null, null, "#ov-media", "apfs hfs bitlocker filevault luks ntfs exfat nvme thunderbolt drive format مک ویندوز بیت لاکر قالب حافظه"),
    set(L("شروع جلسه از راه دور", "Start a remote session"), "support", null, null, "#rs-start", "remote vnc support screen ریموت راه دور پشتیبانی صفحه"),
    set(L("عیب‌یابی کامل شبکه", "Full network check"), "system", "status", L("وضعیت", "Status"), "#sys-diagnose", "network down offline diagnose cable شبکه قطع وصل نیست عیب یابی"),
    set(L("بررسی دسترسی‌ها", "Reachability check"), "system", "tools", L("عیب‌یابی", "Troubleshoot"), "#rc-run", "reachability update server central console ksc mirror دسترسی آپدیت کنسول مرکزی"),
    set(L("پینگ و مسیریابی", "Ping and traceroute"), "system", "tools", L("عیب‌یابی", "Troubleshoot"), "#pt-host", "ping traceroute tracert tracepath پینگ تریس"),
    set(L("خروجی گزارش عیب‌یابی", "Export a diagnostic report"), "system", "maint", L("نگه‌داری", "Maintenance"), "#dx-secure", "logs export diagnostics usb support bundle لاگ گزارش خروجی فلش"),
    set(L("راه‌اندازی مجدد کیوسک", "Restart the kiosk"), "system", "maint", L("نگه‌داری", "Maintenance"), "#pw-reboot", "restart reboot ری استارت راه اندازی مجدد"),
    set(L("خاموش کردن کیوسک", "Shut the kiosk down"), "system", "maint", L("نگه‌داری", "Maintenance"), "#pw-off", "shutdown power off خاموش"),
    set(L("باز کردن ترمینال", "Open the terminal"), "system", "terminal", L("ترمینال", "Terminal"), "#sh-open", "shell terminal bash شل ترمینال"),
    set(L("فرصت تأیید تغییر شبکه", "Time to keep a network change"), "system", "sysset", L("قواعد ایمنی", "Safety rules"), "#sc-rb", "rollback undo confirm timeout بازگشت خودکار"),
    set(L("تغییر شبکه از رایانه دیگر", "Network changes from another computer"), "system", "sysset", L("قواعد ایمنی", "Safety rules"), "#sc-remote", "remote network change از راه دور"),
    set(L("راه‌اندازی مجدد و خاموش کردن از پنل", "Restart and shut down from the panel"), "system", "sysset", L("قواعد ایمنی", "Safety rules"), "#sc-power", "power reboot allow"),
    set(L("سرورهای دیگر برای بررسی دسترسی", "Other targets for the reachability check"), "system", "sysset", L("قواعد ایمنی", "Safety rules"), "#sc-targets", "ksc kaspersky security center ntp extra target کنسول کسپرسکی"),
    set(L("ورود اضطراری مدیر محلی", "Emergency local admin sign-in"), "auth", "general", G, "#au-breakglass", "break glass local admin offline emergency ورود اضطراری ادمین محلی"),
    set(L("افزودن آنتی‌ویروس", "Add engine"), "engines", null, null, "#add-engine", "new engine antivirus kesl clamav yara"),
    set(L("برگشت به بانک ویروس قبلی ClamAV", "Use the previous ClamAV database"), "engines", null, null, "[data-eng]", "rollback previous database slot a b undo clamav برگشت دیتابیس قبلی جای"),
    set(L("محل اجرا، نسخه و اثر انگشت (digest) آنتی‌ویروس‌ها", "Engine runtime, version and digest"), "engines", null, null, "#add-engine", "runtime container podman host engine pack digest sha256 version memory ram کانتینر بسته موتور رم حافظه نسخه"),
    set(L("منبع به‌روزرسانی آنتی‌ویروس", "Antivirus update source"), "engines", null, null, "[data-eng]", "update source mirror offline package ksc central kmavpack cvd main.cvd daily.cvd cvdupdate 403 429 cdn blocked آپدیت به روزرسانی آینه بسته آفلاین کنسول فایل رسمی مسدود دیتابیس کهنه"),
    set(L("نقش تازه", "New role"), "roles", "roles", null, "#add-role", "new role create"),
    set(L("الگوی آماده نقش (رسانه، اداری، مهندسی، جی‌آی‌اس…)", "Role templates (media, office, engineering, GIS…)"), "roles", "roles", null, "#add-role", "template preset office engineering cad gis it medical research الگو اداری مهندسی نقشه پزشکی پژوهش"),
    set(L("فرمت‌های مهندسی، نقشه، علمی، پزشکی، ایمیل و گواهی", "CAD, GIS, science, medical, e-mail and certificate formats"), "roles", "roles", null, "#add-role", "dwg dxf step stl ifc shp kml gpx dicom dcm hdf5 netcdf eml ics pem crt pcap evtx sqlite autocad اتوکد نقشه جی آی اس تصویر پزشکی گواهی"),
    set(L("سطح خطر فرمت‌ها", "Format risk levels"), "roles", "roles", null, "#add-role", "risk high medium dangerous macro پرخطر خطر متوسط"),
    set(L("نرم‌افزار و فایل‌های اجرایی در نقش", "Software and programs in a role"), "roles", "roles", null, "#add-role", "software exe msi iso firmware script installer نرم افزار برنامه نصب فرم ور اسکریپت ایمیج"),
    set(L("افزودن نرم‌افزار با کد فایل (SHA-256)", "Add software by file code (SHA-256)"), "software", null, null, "#add-soft", "approve software hash sha256 exe msi iso firmware in advance تأیید نرم افزار هش از قبل"),
    set(L("درخواست‌های تأیید نرم‌افزار", "Software approval requests"), "software", null, null, "#sw-requests", "held software waiting approve reject installer exe tracking code R- approved software نرم افزار منتظر تأیید رد کد پیگیری نگه داشته نرم افزارهای تأییدشده"),
    set(L("فرمت سفارشی تازه", "New custom format"), "roles", "custom", L("فرمت‌های سفارشی", "Custom formats"), "#add-cfmt", "custom format new signature"),
    set(L("کاربر تازه", "New user"), "users", "users", null, "#add-user", "new user account create"),
    set(L("ثبت حافظه سازمانی", "Register an org drive"), "securestore", null, null, "#reg-drive", "register org drive usb serial marker ثبت فلش هارد سازمانی سریال"),
    set(L("مقصد امن هر کاربر", "Each user's secure destination"), "securestore", null, null, "[data-assign]", "assign secure storage personal folder user تعیین پوشه شخصی کاربر"),
    set(L("مقصد تازه", "New destination"), "destinations", null, null, "#add-dest", "new destination smb sftp nfs"),
    set(L("رسید امضاشده کنار فایل‌ها (فایل‌های json در مقصد)", "Signed receipt next to the files (.json files in the destination)"), "destinations", null, null, "#add-dest", "receipt manifest _SCAN_MANIFEST json sig kiosk-mav-verify audit رسید مانیفست فهرست امضا فایل json اضافه مقصد ممیزی"),
    set(L("رسید امضاشده روی حافظه‌های سازمانی", "Signed receipt on org drives"), "securestore", null, null, "#ss-receipt", "receipt manifest _SCAN_MANIFEST json org drive رسید مانیفست حافظه سازمانی فایل json"),
    set(L("بررسی دست‌نخوردگی سوابق", "Verify the event chain"), "audit", null, null, "#au-verify", "verify chain audit tamper"),
    // 2.17
    { ...set(L("کاربران بتوانند فقط بررسی کنند، بدون انتقال", "Let users only check a drive, without a transfer"), "policy", null, null, "#pol-check", "check only scan without copy فقط بررسی بدون انتقال"), sub: POL(PR) },
    { ...set(L("حداکثر حجم قرنطینه", "Largest size of the quarantine"), "policy", null, null, "#pol-qgb", "quarantine size limit disk full حجم قرنطینه پر شدن دیسک"), sub: POL(A) },
    { ...set(L("حداکثر حجم نرم‌افزارهای منتظر تأیید", "Largest size of software waiting for approval"), "policy", null, null, "#pol-hgb", "held software size limit disk نرم افزار نگه داشته حجم"), sub: POL(A) },
    set(L("آزاد کردن فایل قرنطینه با تأیید دو مدیر", "Release a quarantined file (two administrators)"), "quarantine", null, null, "[data-q]", "release false positive approve two admins recover آزاد کردن بازگرداندن تأیید دو مدیر اشتباه"),
    set(L("ناشران مورد اعتماد نرم‌افزار", "Trusted software publishers"), "software", null, null, "#sw-publishers", "trusted publisher signature authenticode automatic ناشر امضا مورد اعتماد خودکار"),
    set(L("آزمایش ارسال به SIEM", "Test the SIEM connection"), "settings", "siem", "SIEM", "#si-test", "test siem syslog connection آزمایش"),
    set(L("ورود دومرحله‌ای سامانه سازمان کافی است", "The organisation's two-step sign-in is enough"), "auth", "oidc", "SSO", "#oi-mfa", "mfa two-step sso amr acr دومرحله ای"),
    set(L("بازنشانی ورود دومرحله‌ای یک کاربر", "Reset a user's two-step sign-in"), "users", "users", null, "#add-user", "reset two-step 2fa totp lost phone recovery code گوشی گم شده دومرحله ای بازنشانی کد بازیابی"),
    set(L("گزارش چاپی یا PDF یک دوره", "Printable or PDF report of a period"), "report", null, null, "#rp-print", "monthly report pdf print period management ماهانه گزارش مدیریت چاپ"),
    set("Wi-Fi", "system", "network", L("شبکه", "Network"), "[data-wifi]", "wifi wireless ssid وای فای بی سیم"),
    set(L("نشانی IPv6", "IPv6 address"), "system", "network", L("شبکه", "Network"), "[data-iface]", "ipv6 prefix gateway"),
    set(L("ساعت و سرور زمان (NTP)", "Clock and time server (NTP)"), "system", "host", L("نام، ساعت و HTTPS", "Name, clock, HTTPS"), "#ho-clock", "ntp clock time zone date ساعت تاریخ منطقه زمانی سرور زمان"),
    set(L("نام دستگاه در شبکه", "Name on the network"), "system", "host", L("نام، ساعت و HTTPS", "Name, clock, HTTPS"), "#ho-name", "hostname computer name نام رایانه"),
    set(L("نصب گواهی HTTPS سازمان", "Install your HTTPS certificate"), "system", "host", L("نام، ساعت و HTTPS", "Name, clock, HTTPS"), "#ho-inst", "certificate https tls ssl csr pem browser warning گواهی هشدار مرورگر"),
    set(L("پشتیبان خودکار", "Automatic backup"), "system", "backup", L("پشتیبان", "Backups"), "#bk-set", "automatic backup schedule copy passphrase زمان بندی کپی عبارت رمز"),
    set(L("بازیابی از فایل پشتیبان", "Restore from a backup file"), "system", "backup", L("پشتیبان", "Backups"), "#bk-file", "restore backup file kmavbak new computer بازیابی دستگاه تازه"),
    set(L("ارسال هشدارها با ایمیل، پیامک یا وب‌هوک", "Send alerts by e-mail, SMS or webhook"), "notify", null, null, "#nt-sev", "email smtp sms webhook message notification ایمیل پیامک وب هوک خبر"),
    set(L("ارتقای Kiosk-MAV روی همه دستگاه‌ها", "Upgrade Kiosk-MAV on every device"), "rollout", null, null, "#ro-file, #ro-new", "upgrade update version release rollout trial package ارتقا نسخه بسته آزمایشی آپدیت"),
    set(L("نقش‌ها، مقصدها و آنتی‌ویروس‌های مشترک گروه", "A group's shared roles, destinations and antivirus choices"), "groups", null, null, "#gr-add", "shared template copy roles destinations group مشترک الگو کپی"),
    set(L("اثر انگشت فایل نصب آنتی‌ویروس (SHA-256)", "Installer fingerprint (SHA-256)"), "enginectr", null, null, "[data-isrc]", "installer sha256 fingerprint verify اثر انگشت فایل نصب"),
    set(L("کلید بررسی امضای فهرست فایل‌ها (مانیفست)", "Manifest signing key"), "overview", null, null, "#ov-key", "manifest key verify signature"),
  ];
  // 2.4: while first-run setup is open its steps are searchable too
  const setupSteps = setupOpen() ? SETUP_STEPS().filter((x) => !x.pub).map((x) => ({ kind: "page", title: x.title, sub: L("راه‌اندازی اولیه", "First-run setup"), icon: x.icon,
    kw: `setup wizard first run راه اندازی اولیه ${x.id}`, go: { setup: x.id } })) : [];
  return [...setupSteps, ...pages, ...tabsList, ...settings.filter(Boolean)];
};

async function searchRecords() {
  const c = S.cache.search;
  if (c && Date.now() - c.at < 60000) return c;
  const safe = (p) => p.catch(() => []);
  const [users, roles, formats, dests, engines, transfers] = await Promise.all([
    safe(api("/api/auth/users")), safe(api("/api/admin/roles")), api("/api/admin/formats").catch(() => ({ formats: [] })),
    safe(api("/api/destinations")), safe(api("/api/scanners")), safe(api("/api/transfers?limit=200")),
  ]);
  S.cache.search = { at: Date.now(), users, roles, formats: formats.formats || [], dests, engines, transfers };
  return S.cache.search;
}
/* Persian wording was rewritten in 2.6.0 (docs/FA-STYLE.md). Words people may still type from older screens or
 * habit (e.g. «سیاست», «موتور», «دیتابیس») keep finding the renamed pages and settings in the admin search. */
const OLD_WORDS = [["تنظیمات بررسی", "سیاست"], ["آنتی‌ویروس", "موتور"], ["بانک ویروس", "دیتابیس پایگاه داده"],
  ["تنظیمات گروه", "پروفایل"], ["تنظیماتشان", "پروفایل"], ["ایمن‌سازی", "هاردنینگ"], ["ارتباط", "تماس"],
  ["دست‌نخوردگی سوابق", "زنجیره ممیزی"], ["مدیر محلی", "ادمین"], ["بازنشسته", "کنار گذاشتن"],
  ["قدیمی", "کهنه"], ["قطع", "بی‌ارتباط"], ["(آینه)", "آینه داخلی"], ["اگر کاری انجام نشود", "بی‌کاری"],
  ["حداکثر مدت ماندن در حساب", "طول نشست"], ["بایت‌های شناسایی", "امضای ابتدای فایل"], ["نصب بسته", "اعمال بسته"], ["تأیید نرم‌افزار", "نرم‌افزارهای تأییدشده approved software"]];
function withOldWords(text) {
  const extra = OLD_WORDS.filter(([now]) => text.includes(now)).map(([, old]) => old);
  return extra.length ? `${text} ${extra.join(" ")}` : text;
}
function searchAll(q, rec) {
  const fq = fold(q);
  const words = fq.split(/\s+/).filter(Boolean);
  if (!words.length) return [];
  const hit = (...texts) => { const h = fold(withOldWords(texts.filter(Boolean).join(" "))); return words.every((w) => h.includes(w)); };
  const out = [];
  const add = (group, items) => { if (items.length) out.push({ group, items }); };
  add(L("صفحه‌ها و تنظیمات", "Pages and settings"), SEARCH_INDEX().filter((x) => hit(x.title, x.sub, x.kw)).slice(0, 10));
  if (rec) {
    add(L("کاربران", "Users"), rec.users.filter((u) => hit(u.username, u.display_name, u.role, u.email)).slice(0, 6).map((u) => ({
      title: u.display_name || u.username, sub: [u.username, u.role, u.is_active ? "" : L("غیرفعال", "Inactive")].filter(Boolean).join(" · "), icon: "user",
      go: { page: "users", tab: "users", text: u.username } })));
    add(L("نقش‌ها", "Roles"), rec.roles.filter((r) => hit(r.name, r.display_name, r.description)).slice(0, 6).map((r) => ({
      title: r.display_name, sub: L(`${num((r.allowed_extensions || []).length)} فرمت`, `${(r.allowed_extensions || []).length} formats`) + " · " + r.name, icon: "key",
      go: { page: "roles", text: r.display_name } })));
    const ext = fq.replace(/^\./, "");
    if (ext && /^[a-z0-9]{1,8}$/.test(ext)) {
      add(L("فرمت‌ها", "Formats"), rec.formats.filter((f) => f.ext.startsWith(ext)).slice(0, 8).map((f) => {
        const by = rec.roles.filter((r) => (r.allowed_extensions || []).includes(f.ext)).map((r) => r.display_name);
        return { title: "." + f.ext, sub: by.length ? L(`مجاز برای: ${by.join("، ")}`, `Allowed for: ${by.join(", ")}`) : L("برای هیچ نقشی مجاز نیست", "Not allowed for any role"),
          icon: "file-type", mono: true, go: { page: "roles", text: by[0] || "" } };
      }));
    }
    add(L("مقصدها", "Destinations"), rec.dests.filter((d) => hit(d.name, d.driver, d.path_template)).slice(0, 5).map((d) => ({
      title: d.name, sub: [String(d.driver || "").toUpperCase(), d.is_default ? L("پیش‌فرض", "Default") : "", d.enabled ? "" : L("خاموش", "Off")].filter(Boolean).join(" · "), icon: "server",
      go: { page: "destinations", text: d.name } })));
    add(L("آنتی‌ویروس‌ها", "Antivirus engines"), rec.engines.filter((e) => hit(e.name, e.engine_type)).slice(0, 5).map((e) => ({
      title: e.name, sub: [e.engine_type, healthLabel(e.last_health_status)].join(" · "), icon: "bug", go: { page: "engines", text: e.name } })));
    add(L("انتقال‌ها", "Transfers"), rec.transfers.filter((t) => hit(t.project_name, t.username, t.destination_name, t.id)).slice(0, 6).map((t) => ({
      title: t.project_name || t.id, sub: [t.username, when(t.started_at), statusInfo(t.status, t)[1]].filter(Boolean).join(" · "), icon: "history", run: () => showTransfer(t.id) })));
  }
  add(L("راهنما", "Guide"), guideSearch(q).slice(0, 5).map((x) => ({ title: gt(x.s.title), sub: gt(x.c.title), icon: "book", run: () => openGuide(x.s.id) })));
  return out;
}
function searchGo(it) {
  if (formDirty()) { leaveForm(() => searchGo(it)); return; }
  if (it.run) { it.run(); return; }
  const g = it.go;
  if (g.setup || setupOpen()) { // 2.4: while first-run setup is open everything is reached through its steps
    const st = SETUP_STEPS().find((x) => x.id === g.setup || (g.page && x.page === g.page));
    if (g.tab && g.page) S.adminTab[g.page] = g.tab;
    S.view = "setup";
    if (st) setupGo(st.id); else render();
    if (g.spot) spotlight(g.spot);
    return;
  }
  S.view = "admin"; S.admin = g.page; if (g.tab) S.adminTab[g.page] = g.tab;
  render();
  window.scrollTo(0, 0);
  if (g.spot) spotlight(g.spot);
  else if (g.text) spotlight(spotText(g.text));
}
function openSearch() {
  if (!isAdmin() || $("#gs-q")) return;
  const s = sheet({
    title: L("جستجو در همه‌چیز", "Search everything"), wide: true,
    body: `${searchField("gs-q", L("صفحه، تنظیم، کاربر، نقش، فرمت، مقصد، انتقال…", "Page, setting, user, role, format, destination, transfer…"))}
      <div class="gs-res" id="gs-res" role="listbox"></div>
      <div class="gs-hint muted small">${L("با ↑ ↓ حرکت کنید و Enter بزنید. میانبر: / یا Ctrl+K", "Move with ↑ ↓ and press Enter. Shortcut: / or Ctrl+K")}</div>`,
  });
  s.el.classList.add("gs-sheet");
  const box = $("#gs-res", s.el);
  let rec = null; let flat = []; let cur = 0; let q = "";
  const draw = () => {
    const groups = q.trim() ? searchAll(q, rec)
      : [{ group: L("بخش‌های مدیریت", "Admin sections"), items: SEARCH_INDEX().filter((x) => x.kind === "page" && !x.go.tab) }];
    flat = groups.flatMap((g) => g.items);
    cur = Math.min(cur, Math.max(0, flat.length - 1));
    let n = -1;
    box.innerHTML = !flat.length
      ? emptyState("search", L("چیزی پیدا نشد", "Nothing found"), rec ? L("کلمه دیگری امتحان کنید یا راهنما را ببینید.", "Try another word or look in the guide.") : "")
      : groups.map((g) => `<div class="gs-group">${esc(g.group)}</div><div class="group">${g.items.map((it) => { n++; return `<button type="button" class="item" role="option" data-gi="${n}" aria-selected="${n === cur}">
          <span class="item-icon neutral">${ic(it.icon || "search", "ic-sm")}</span>
          <span class="grow" style="min-width:0"><span class="item-title truncate ${it.mono ? "mono" : ""}" style="display:block">${esc(it.title)}</span>${it.sub ? `<span class="item-sub truncate" style="display:block">${esc(it.sub)}</span>` : ""}</span>
          ${ic("chev-left", "flip faint")}</button>`; }).join("")}</div>`).join("")
      + (q.trim() && !rec ? `<div class="gs-loading">${orb("searching", 20)}<span class="muted small">${L("در حال جستجو در کاربران، نقش‌ها و انتقال‌ها…", "Searching users, roles and transfers…")}</span></div>` : "");
    startOrbs(box);
  };
  const pick = (i) => { const it = flat[i]; if (!it) return; s.close(); searchGo(it); };
  box.addEventListener("click", (e) => { const b = e.target.closest("[data-gi]"); if (b) pick(Number(b.dataset.gi)); });
  const inp = bindSearchField(s.el, "gs-q", (v) => { q = v; cur = 0; draw(); });
  inp.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      cur = (cur + (e.key === "ArrowDown" ? 1 : -1) + flat.length) % Math.max(1, flat.length);
      $$("[data-gi]", box).forEach((b) => b.setAttribute("aria-selected", String(Number(b.dataset.gi) === cur)));
      const sel = $(`[data-gi="${cur}"]`, box); if (sel) sel.scrollIntoView({ block: "nearest" });
    } else if (e.key === "Enter") { e.preventDefault(); pick(cur); }
  });
  draw();
  setTimeout(() => inp.focus(), 80);
  searchRecords().then((r) => { rec = r; if ($("#gs-q")) draw(); });
}
document.addEventListener("keydown", (e) => {
  if (!S.user || !isAdmin() || sheetStack.length) return;
  const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName || "") || document.activeElement?.isContentEditable;
  if ((e.key === "/" && !typing) || ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k")) { e.preventDefault(); openSearch(); }
});

async function boot() {
  const query = new URLSearchParams(location.search);
  if (query.has("sso_error")) { S.ssoError = query.get("sso_error"); query.delete("sso_error"); history.replaceState(null, "", location.pathname + (query.size ? `?${query}` : "")); }
  try {
    const p = await api("/api/auth/providers", { allow401: true });
    S.providers = p;
    applyBrand(p);
    S.lang = p.default_language === "en" ? "en" : "fa";
    if (p.kiosk_mode) setTouch(true);
  } catch { S.providers = { local_enabled: true }; }
  document.documentElement.lang = S.lang;
  document.documentElement.dir = S.lang === "fa" ? "rtl" : "ltr";
  pollRemote();
  setInterval(pollRemote, 10000);
  await loadSetupStatus();
  if (setupOpen()) S.view = "setup";
  try {
    const me = await api("/api/auth/me", { allow401: true });
    if (me && me.username) { signedIn(me); return; }
  } catch { /* not signed in */ }
  render();
}
matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => { if (!document.documentElement.dataset.theme) { renderTop(); startOrbs(); } });
document.addEventListener("DOMContentLoaded", boot);
