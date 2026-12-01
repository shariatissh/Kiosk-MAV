/* Kiosk-MAV Offline Enterprise SPA (Bilingual FA/EN + Kiosk + Review Stage + No-Code Admin Panel) */

const state = {
  lang: "fa",
  idleTimeoutMin: 10,
  user: null,
  selectedUsbId: null,
  currentBrowsePath: "",
  currentBrowseEntries: [],
  selectedPaths: new Set(),
  reviewData: null,
  reviewConfirmedFiles: new Set(),
  activeTxId: null,
  ws: null,
  presets: [],
  drivers: [],
  roles: [],
};

const I18N = {
  fa: {
    subtitle: "کیوسک امن اسکن چندموتوره و انتقال رسانه",
    nav_kiosk: "انتقال رسانه (کیوسک)",
    nav_history: "تاریخچه انتقال‌ها",
    nav_admin: "پنل مدیریت (Admin)",
    logout: "خروج",
    login_title: "ورود به کیوسک امن انتقال رسانه",
    login_desc: "احراز هویت برای اسکن اجباری USB و انتقال ایمن به سرور آرشیو",
    username: "نام کاربری",
    password: "رمز عبور",
    auth_method: "روش احراز هویت",
    auth_auto: "خودکار (Local + Active Directory/LDAP)",
    auth_local: "حساب محلی (Local)",
    login_btn: "ورود به سیستم",
    or: "یا",
    gate_checking: "در حال بررسی سلامت موتورهای آنتی‌ویروس...",
    step1_usb: "۱. انتخاب درایو USB متصل‌شده",
    step2_dest: "۲. مشخصات پروژه و مقصد انتقال (Staging)",
    refresh: "بروزرسانی ↻",
    select_files: "انتخاب فایل‌ها/پوشه‌ها از مسیرهای مختلف (خالی = کل درایو):",
    project_name: "نام پروژه / رویداد (جهت پوشه‌بندی در آرشیو)",
    destination: "مقصد خروجی (Staging Server)",
    start_scan_transfer: "🔍 بررسی و پیش‌نمایش فایل‌ها پیش از انتقال",
    cancel: "لغو انتقال",
    clean_files: "فایل‌های سالم",
    skipped_junk: "فایل سیستمی ردشده",
    blocked_policy: "فرمت غیرمجاز",
    infected_files: "بدافزار / جعلی",
    history_title: "تاریخچه انتقال‌ها و گزارش ممیزی فایل‌ها",
  },
  en: {
    subtitle: "Enterprise Multi-AV Media Sanitization & Transfer Kiosk",
    nav_kiosk: "Media Transfer (Kiosk)",
    nav_history: "Transfer History",
    nav_admin: "Admin Panel",
    logout: "Logout",
    login_title: "Sign In to Secure Media Kiosk",
    login_desc: "Authenticate for mandatory Multi-AV USB scanning & archive staging",
    username: "Username",
    password: "Password",
    auth_method: "Authentication Provider",
    auth_auto: "Auto (Local + Active Directory/LDAP)",
    auth_local: "Local Account",
    login_btn: "Sign In",
    or: "OR",
    gate_checking: "Checking Antivirus Fail-Closed Security Gate...",
    step1_usb: "1. Select Connected USB Drive",
    step2_dest: "2. Project Details & Staging Destination",
    refresh: "Refresh ↻",
    select_files: "Select Folders/Files across any directories (empty = entire drive):",
    project_name: "Project / Shoot Name",
    destination: "Staging Destination",
    start_scan_transfer: "🔍 Review & Preview Files Before Transfer",
    cancel: "Cancel Transfer",
    clean_files: "Clean Files",
    skipped_junk: "OS Junk Skipped",
    blocked_policy: "Blocked Policy",
    infected_files: "Malware / Spoofed",
    history_title: "Transfer History & Audit Receipts",
  },
};

function applyLang(lang) {
  state.lang = lang;
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === "fa" ? "rtl" : "ltr";
  const dict = I18N[lang] || I18N.fa;
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    if (dict[key]) el.textContent = dict[key];
  });
}

function toast(msg, type = "info") {
  const c = document.getElementById("toast-container");
  const el = document.createElement("div");
  el.className = `toast ${type}`;
  el.textContent = msg;
  c.appendChild(el);
  setTimeout(() => el.remove(), 4500);
}

function fmtBytes(b) {
  if (!b) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  let v = Number(b);
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(i === 0 ? 0 : 2)} ${units[i]}`;
}

function fmtDate(val) {
  if (!val) return "ثبت نشده";
  try { return new Date(val).toLocaleString(); } catch { return String(val); }
}

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (m) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[m]));
}

/* v2: the session lives in an HttpOnly cookie the script cannot read; state-changing requests carry the
   double-submit CSRF token from the readable kiosk_mav_csrf cookie. Nothing is kept in web storage. */
function getCookie(name) {
  const m = document.cookie.split("; ").find((c) => c.startsWith(name + "="));
  return m ? decodeURIComponent(m.slice(name.length + 1)) : "";
}

const UNSAFE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

async function api(url, opts = {}) {
  const headers = Object.assign({ "Content-Type": "application/json" }, opts.headers || {});
  const method = (opts.method || "GET").toUpperCase();
  if (UNSAFE_METHODS.has(method)) headers["X-CSRF-Token"] = getCookie("kiosk_mav_csrf");
  const res = await fetch(url, Object.assign({}, opts, { headers, credentials: "same-origin" }));
  if (res.status === 401 && !opts.allow401) {
    resetSessionUi();
    showLogin();
    throw new Error(state.lang === "fa" ? "نشست شما منقضی شده است؛ دوباره وارد شوید." : "Session expired");
  }
  const text = await res.text();
  let data = {};
  try { data = text ? JSON.parse(text) : {}; } catch { data = { detail: text }; }
  if (!res.ok) {
    const err = new Error(typeof data.detail === "string" ? data.detail : (data.detail?.message || `HTTP ${res.status}`));
    err.payload = data.detail;
    throw err;
  }
  return data;
}

function openModal(title, html) {
  document.getElementById("modal-title").textContent = title;
  document.getElementById("modal-body").innerHTML = html;
  document.getElementById("modal-backdrop").classList.remove("hidden");
}
function closeModal() {
  document.getElementById("modal-backdrop").classList.add("hidden");
}

/* ---------- Navigation & Auth ---------- */
function showView(name) {
  ["login", "kiosk", "history", "admin"].forEach((v) => {
    document.getElementById(`view-${v}`).classList.toggle("hidden", v !== name);
  });
  document.querySelectorAll(".nav-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.view === name);
  });
  if (name === "kiosk") loadKioskView();
  if (name === "history") loadHistory();
  if (name === "admin") loadAdminTab("overview");
}

function showLogin() {
  document.getElementById("main-nav").classList.add("hidden");
  document.getElementById("user-pill").classList.add("hidden");
  stopIdleWatch();
  showView("login");
  const otpGroup = document.getElementById("login-otp-group");
  if (otpGroup) otpGroup.classList.add("hidden");
  const u = document.getElementById("login-username");
  if (u) setTimeout(() => u.focus(), 50);
}

/* Wipes everything the previous operator left on screen (shared kiosk terminal). */
function resetSessionUi() {
  if (state.ws) { try { state.ws.close(); } catch {} }
  Object.assign(state, {
    user: null, selectedUsbId: null, currentBrowsePath: "", currentBrowseEntries: [], selectedPaths: new Set(),
    reviewData: null, reviewConfirmedFiles: new Set(), activeTxId: null, ws: null,
  });
  ["login-password", "login-otp", "project-name"].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.value = "";
  });
  ["live-progress-card", "preflight-review-card"].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.classList.add("hidden");
  });
  closeModal();
}

/* ---------- Idle auto-logout (mirrors the server-side idle timeout) ---------- */
let idleTimer = null;
let idleWarnTimer = null;
function activeTransferRunning() {
  const badge = document.getElementById("live-status-badge");
  const st = (badge?.textContent || "").toLowerCase();
  return state.activeTxId && ["running", "queued", "pending"].includes(st);
}
function bumpIdle() {
  if (!state.user) return;
  clearTimeout(idleTimer);
  clearTimeout(idleWarnTimer);
  const ms = Math.max(1, state.idleTimeoutMin) * 60 * 1000;
  idleWarnTimer = setTimeout(() => {
    if (!activeTransferRunning()) toast(state.lang === "fa" ? "به‌دلیل عدم فعالیت تا ۳۰ ثانیه دیگر خارج می‌شوید." : "Signing out in 30 s due to inactivity.", "warn");
  }, Math.max(0, ms - 30000));
  idleTimer = setTimeout(async () => {
    if (activeTransferRunning()) { bumpIdle(); return; } // never log out under a running transfer's progress view
    try { await api("/api/auth/logout", { method: "POST", allow401: true }); } catch {}
    resetSessionUi();
    showLogin();
    toast(state.lang === "fa" ? "به‌دلیل عدم فعالیت از سیستم خارج شدید." : "Signed out due to inactivity.", "info");
  }, ms);
}
function startIdleWatch() {
  ["pointerdown", "keydown", "touchstart", "wheel"].forEach((ev) => document.addEventListener(ev, bumpIdle, { passive: true }));
  bumpIdle();
}
function stopIdleWatch() {
  clearTimeout(idleTimer);
  clearTimeout(idleWarnTimer);
}

/* ---------- Password change (forced on first login / expiry) ---------- */
function openPasswordChange(forced) {
  openModal(state.lang === "fa" ? "تغییر رمز عبور" : "Change password", `
    ${forced ? `<div class="status-banner warn">${state.lang === "fa" ? "پیش از ادامه باید رمز عبور خود را تغییر دهید." : "You must change your password before continuing."}</div>` : ""}
    <form id="pw-change-form" class="form-stack">
      <div class="form-group"><label>${state.lang === "fa" ? "رمز فعلی" : "Current password"}</label>
        <input type="password" id="pw-current" required autocomplete="current-password" /></div>
      <div class="form-group"><label>${state.lang === "fa" ? "رمز جدید (حداقل ۱۲ کاراکتر)" : "New password (min 12 chars)"}</label>
        <input type="password" id="pw-new" required minlength="12" autocomplete="new-password" /></div>
      <div class="form-group"><label>${state.lang === "fa" ? "تکرار رمز جدید" : "Repeat new password"}</label>
        <input type="password" id="pw-new2" required minlength="12" autocomplete="new-password" /></div>
      <button class="btn btn-primary" type="submit">${state.lang === "fa" ? "ذخیره" : "Save"}</button>
    </form>`);
  if (forced) document.getElementById("modal-close").classList.add("hidden");
  document.getElementById("pw-change-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const nw = document.getElementById("pw-new").value;
    if (nw !== document.getElementById("pw-new2").value) { toast(state.lang === "fa" ? "تکرار رمز مطابقت ندارد." : "Passwords do not match.", "err"); return; }
    try {
      await api("/api/auth/password", { method: "POST", body: JSON.stringify({ current_password: document.getElementById("pw-current").value, new_password: nw }) });
      document.getElementById("modal-close").classList.remove("hidden");
      closeModal();
      toast(state.lang === "fa" ? "رمز عبور تغییر کرد." : "Password changed.", "ok");
    } catch (err) {
      const errs = err.payload?.errors;
      toast(errs ? errs.join(" | ") : err.message, "err");
    }
  });
}

async function initAuthProviders() {
  try {
    const p = await fetch("/api/auth/providers").then((r) => r.json());
    document.getElementById("site-title").textContent = p.site_name || "Kiosk-MAV";
    applyLang(p.default_language || "fa");
    if (p.oidc_enabled) {
      document.getElementById("oidc-divider").classList.remove("hidden");
      const btn = document.getElementById("oidc-login-btn");
      btn.classList.remove("hidden");
      document.getElementById("oidc-btn-label").textContent = p.oidc_provider_name || "SSO Login (OAuth2 / OIDC)";
    }
  } catch {}
}

async function bootstrapSession() {
  await initAuthProviders();
  try {
    const me = await api("/api/auth/me");
    onAuthenticated(me);
  } catch {
    showLogin();
  }
}

function onAuthenticated(user) {
  state.user = user;
  state.idleTimeoutMin = Number(user.idle_timeout_minutes) || 10;
  startIdleWatch();
  if (user.must_change_password) setTimeout(() => openPasswordChange(true), 100);
  const isAdmin = Boolean(user.is_admin || user.role === "admin");
  document.getElementById("main-nav").classList.remove("hidden");
  document.getElementById("user-pill").classList.remove("hidden");
  document.getElementById("user-display").textContent = `${user.display_name || user.username} (${user.provider})`;
  document.getElementById("user-role-badge").textContent = (user.role_policy?.display_name || user.role || "").toUpperCase();
  document.getElementById("nav-admin-btn").classList.toggle("hidden", !isAdmin);
  renderRoleQuotaBanner(user.role_policy);
  showView("kiosk");
}

function renderRoleQuotaBanner(rp) {
  const el = document.getElementById("role-quota-banner");
  if (!rp) { el.classList.add("hidden"); return; }
  const parts = [];
  if (rp.max_file_size_mb > 0) parts.push(`حداکثر حجم تک‌فایل: <strong>${rp.max_file_size_mb} MB</strong>`);
  if (rp.max_session_size_mb > 0) parts.push(`حداکثر حجم هر انتقال: <strong>${rp.max_session_size_mb} MB</strong>`);
  if (rp.max_files_per_session > 0) parts.push(`حداکثر تعداد فایل: <strong>${rp.max_files_per_session}</strong>`);
  if (!parts.length) { el.classList.add("hidden"); return; }
  el.classList.remove("hidden");
  el.innerHTML = `<div>👤 <strong>محدودیت‌های نقش «${esc(rp.display_name)}»:</strong> ${parts.join(" | ")}</div>`;
}

/* ---------- Kiosk View ---------- */
async function loadKioskView() {
  await Promise.all([loadGateStatus(), loadUsbDevices(), loadDestinationDropdown()]);
}

async function loadGateStatus() {
  const banner = document.getElementById("gate-banner");
  const icon = document.getElementById("gate-icon");
  const title = document.getElementById("gate-title");
  const detail = document.getElementById("gate-detail");
  const badges = document.getElementById("gate-engines-badges");
  try {
    const g = await api("/api/scanners/gate-status");
    banner.className = `gate-banner ${g.ok ? "ok" : "err"}`;
    icon.textContent = g.ok ? "🛡️" : "⛔";
    title.textContent = g.ok
      ? (state.lang === "fa" ? "دروازه امنیتی آنتی‌ویروس آماده است (Fail-Closed OK)" : "AV Security Gate Ready (Fail-Closed OK)")
      : (state.lang === "fa" ? "انتقال مسدود است — نقص در موتورهای آنتی‌ویروس!" : "Transfers Blocked — AV Fail-Closed Gate Triggered!");
    detail.textContent = g.message;
    badges.innerHTML = (g.engines || []).map((e) =>
      `<span class="badge ${e.healthy ? "badge-ok" : "badge-err"}">${esc(e.name)} (${esc(e.status)})</span>`
    ).join("");
    document.getElementById("start-tx-btn").disabled = !g.ok;
  } catch (err) {
    banner.className = "gate-banner err";
    title.textContent = err.message;
  }
}

async function loadUsbDevices() {
  const listEl = document.getElementById("usb-list");
  try {
    const devs = await api("/api/usb/devices");
    if (!devs.length) {
      listEl.innerHTML = `<div class="muted small">هیچ حافظه USB متصل نیست. فلش یا هارد اکسترنال را متصل کرده و «بروزرسانی» را بزنید.</div>`;
      document.getElementById("usb-browser-box").classList.add("hidden");
      return;
    }
    listEl.innerHTML = devs.map((d) => `
      <div class="usb-item ${state.selectedUsbId === d.id ? "selected" : ""}" data-usb-id="${esc(d.id)}">
        <div>
          <div><strong>💾 ${esc(d.name)}</strong> <span class="badge badge-info">${esc(d.filesystem)}</span></div>
          <div class="muted small mono">${esc(d.vendor)} ${esc(d.model)} | S/N: ${esc(d.serial)} | ${fmtBytes(d.size_bytes)}</div>
        </div>
        <div class="row-gap">
          <button type="button" class="btn btn-outline btn-xs browse-usb-btn" data-usb-id="${esc(d.id)}">📂 مرور و انتخاب</button>
          <button type="button" class="btn btn-ghost btn-xs eject-usb-btn" data-usb-id="${esc(d.id)}">⏏ خارج‌سازی امن</button>
        </div>
      </div>
    `).join("");

    listEl.querySelectorAll(".usb-item").forEach((el) => {
      el.addEventListener("click", (e) => {
        if (e.target.closest("button")) return;
        selectUsb(el.dataset.usbId, true);
      });
    });
    listEl.querySelectorAll(".browse-usb-btn").forEach((btn) => {
      btn.addEventListener("click", () => { selectUsb(btn.dataset.usbId, true); });
    });
    listEl.querySelectorAll(".eject-usb-btn").forEach((btn) => {
      btn.addEventListener("click", () => ejectUsb(btn.dataset.usbId));
    });
  } catch (err) {
    toast(err.message, "err");
  }
}

async function selectUsb(deviceId, openBrowser = false) {
  const switchedDevice = state.selectedUsbId !== deviceId;
  state.selectedUsbId = deviceId;
  // Only clear selectedPaths when switching to a DIFFERENT USB drive so users can pick across many folders!
  if (switchedDevice) {
    state.selectedPaths.clear();
    state.currentBrowsePath = "";
    document.getElementById("preflight-review-card").classList.add("hidden");
  }
  document.querySelectorAll(".usb-item").forEach((el) => {
    el.classList.toggle("selected", el.dataset.usbId === deviceId);
  });
  if (openBrowser) {
    document.getElementById("usb-browser-box").classList.remove("hidden");
    await browseUsbPath(state.currentBrowsePath || "");
  }
}

async function browseUsbPath(path) {
  if (!state.selectedUsbId) return;
  try {
    const data = await api(`/api/usb/devices/${encodeURIComponent(state.selectedUsbId)}/browse?path=${encodeURIComponent(path)}`);
    state.currentBrowsePath = data.current_path || "";
    state.currentBrowseEntries = data.entries || [];
    document.getElementById("usb-current-path").textContent = "/" + state.currentBrowsePath;
    const container = document.getElementById("usb-entries");
    if (!data.entries.length) {
      container.innerHTML = `<div class="browser-row muted">پوشه خالی است</div>`;
    } else {
      container.innerHTML = data.entries.map((item) => {
        const checked = state.selectedPaths.has(item.relative_path) ? "checked" : "";
        const disallowed = !item.is_dir && item.allowed === false;
        const badge = item.is_dir
          ? `<span class="badge badge-info">پوشه</span>`
          : item.is_junk
            ? `<span class="badge badge-info">سیستمی</span>`
            : disallowed
              ? `<span class="badge badge-err" title="${esc(item.deny_reason || "")}">⛔ غیرمجاز</span>`
              : `<span class="badge badge-ok">مجاز</span>`;
        return `
          <div class="browser-row" style="${disallowed ? "opacity:0.65" : ""}">
            <div class="browser-name">
              <input type="checkbox" class="path-cb" data-path="${esc(item.relative_path)}" ${checked} ${disallowed ? "disabled" : ""} />
              <span class="${item.is_dir ? "dir-link" : ""}" data-dir="${esc(item.relative_path)}" style="${item.is_dir ? "text-decoration:underline;color:#93c5fd" : ""}">
                ${item.is_dir ? "📁" : "📄"} ${esc(item.name)}
              </span>
              ${badge}
              ${disallowed && item.deny_reason ? `<span class="small text-err">${esc(item.deny_reason)}</span>` : ""}
            </div>
            <span class="muted small mono">${item.is_dir ? "DIR" : fmtBytes(item.size_bytes)}</span>
          </div>
        `;
      }).join("");
      container.querySelectorAll(".path-cb").forEach((cb) => {
        cb.addEventListener("change", () => {
          if (cb.checked) state.selectedPaths.add(cb.dataset.path);
          else state.selectedPaths.delete(cb.dataset.path);
          updateSelectedSummary();
        });
      });
      container.querySelectorAll(".dir-link").forEach((el) => {
        el.addEventListener("click", () => browseUsbPath(el.dataset.dir));
      });
    }
    updateSelectedSummary();
  } catch (err) {
    toast(err.message, "err");
  }
}

function updateSelectedSummary() {
  const el = document.getElementById("selected-paths-summary");
  const chipsEl = document.getElementById("selected-chips");
  if (!state.selectedPaths.size) {
    el.textContent = "مورد خاصی انتخاب نشده ← کل درایو USB برای پیش‌نمایش بررسی می‌شود (یا از پوشه‌های مختلف فایل/پوشه انتخاب کنید).";
    chipsEl.innerHTML = "";
    return;
  }
  el.textContent = `سبد انتخاب از مسیرهای مختلف (${state.selectedPaths.size} مورد):`;
  chipsEl.innerHTML = Array.from(state.selectedPaths).map((p) => `
    <span class="chip mono">
      ${esc(p)}
      <button type="button" class="rm-chip-btn" data-path="${esc(p)}" title="حذف از سبد">✕</button>
    </span>
  `).join("");
  chipsEl.querySelectorAll(".rm-chip-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.selectedPaths.delete(btn.dataset.path);
      browseUsbPath(state.currentBrowsePath);
    });
  });
}

async function ejectUsb(deviceId) {
  try {
    const res = await api(`/api/usb/devices/${encodeURIComponent(deviceId)}/eject`, { method: "POST" });
    toast(res.message || "USB Ejected", "ok");
    if (state.selectedUsbId === deviceId) {
      state.selectedUsbId = null;
      state.selectedPaths.clear();
      document.getElementById("preflight-review-card").classList.add("hidden");
    }
    loadUsbDevices();
  } catch (err) {
    toast(err.message, "err");
  }
}

async function loadDestinationDropdown() {
  const sel = document.getElementById("tx-destination");
  try {
    const dests = await api("/api/destinations");
    if (!dests.length) {
      sel.innerHTML = `<option value="">-- هیچ مقصدی برای نقش شما تعریف نشده --</option>`;
      return;
    }
    sel.innerHTML = dests.map((d) =>
      `<option value="${d.id}" ${d.is_default ? "selected" : ""}>${esc(d.name)} [${d.driver.toUpperCase()}]</option>`
    ).join("");
  } catch (err) {
    toast(err.message, "err");
  }
}

/* ---------- Step 2.5: Pre-Transfer Review & Confirmation Stage ---------- */
async function openPreTransferReview(e) {
  e.preventDefault();
  if (!state.selectedUsbId) {
    toast("لطفاً ابتدا یک درایو USB را انتخاب کنید.", "err");
    return;
  }
  const project = document.getElementById("tx-project").value.trim();
  const destId = Number(document.getElementById("tx-destination").value);
  if (!project || !destId) {
    toast("نام پروژه و مقصد الزامی است.", "err");
    return;
  }

  const btn = document.getElementById("start-tx-btn");
  btn.disabled = true;
  try {
    const review = await api(`/api/usb/devices/${encodeURIComponent(state.selectedUsbId)}/preflight`, {
      method: "POST",
      body: JSON.stringify({ selected_paths: Array.from(state.selectedPaths) }),
    });
    state.reviewData = review;
    state.reviewConfirmedFiles = new Set((review.valid_files || []).map((f) => f.path));
    renderPreTransferReview();
    const card = document.getElementById("preflight-review-card");
    card.classList.remove("hidden");
    card.scrollIntoView({ behavior: "smooth" });
  } catch (err) {
    toast(err.message, "err");
  } finally {
    btn.disabled = false;
  }
}

function renderPreTransferReview() {
  const r = state.reviewData;
  if (!r) return;

  // Recalculate selected valid counts & bytes dynamically as user checks/unchecks files
  const selectedValidList = (r.valid_files || []).filter((f) => state.reviewConfirmedFiles.has(f.path));
  const selectedCount = selectedValidList.length;
  const selectedBytes = selectedValidList.reduce((acc, f) => acc + (f.size_bytes || 0), 0);

  const rp = r.role_policy || {};
  const quotaErrs = [];
  if (rp.max_files_per_session > 0 && selectedCount > rp.max_files_per_session) {
    quotaErrs.push(`تعداد فایل‌های انتخاب‌شده (${selectedCount}) بیشتر از سقف نقش شما (${rp.max_files_per_session}) است. لطفاً تعدادی فایل را تیک‌برداری کنید.`);
  }
  if (rp.max_session_size_mb > 0 && selectedBytes > rp.max_session_size_mb * 1024 * 1024) {
    quotaErrs.push(`حجم کل انتخاب‌شده (${fmtBytes(selectedBytes)}) بیشتر از سقف نقش شما (${rp.max_session_size_mb} MB) است. لطفاً تعدادی فایل را کم کنید.`);
  }

  document.getElementById("review-subtitle").textContent =
    `بررسی آنی هدر فایل‌ها انجام شد. می‌توانید هر فایلی را پیش از شروع اسکن آنتی‌ویروس از لیست کم کنید و سپس تایید نهایی بزنید.`;

  const alertBox = document.getElementById("review-quota-alert");
  if (quotaErrs.length) {
    alertBox.classList.remove("hidden");
    alertBox.textContent = "⛔ " + quotaErrs.join(" | ");
  } else if (r.spoofed_count > 0) {
    alertBox.classList.remove("hidden");
    alertBox.textContent = `🚨 هشدار امنیتی: ${r.spoofed_count} فایل تغییرنام‌یافته/جعلی (مثل PDF یا EXE با پسوند عکس/فیلم) شناسایی شد و به هیچ وجه منتقل نمی‌شود!`;
  } else {
    alertBox.classList.add("hidden");
  }

  document.getElementById("review-stats").innerHTML = `
    <div class="stat-mini"><div class="muted small">تاییدشده برای انتقال</div><strong class="text-ok">${selectedCount} فایل</strong><div class="small muted mono">${fmtBytes(selectedBytes)}</div></div>
    <div class="stat-mini"><div class="muted small">غیرمجاز (منتقل نمی‌شود)</div><strong class="text-warn">${r.blocked_count || 0}</strong></div>
    <div class="stat-mini"><div class="muted small">تغییرنام‌یافته / جعلی</div><strong class="text-err">${r.spoofed_count || 0}</strong></div>
    <div class="stat-mini"><div class="muted small">فایل سیستمی نادیده‌گرفته‌شده</div><strong>${r.junk_count || 0}</strong></div>
  `;

  const dirsEl = document.getElementById("review-directories-container");
  dirsEl.innerHTML = (r.directories || []).map((dir, idx) => {
    const validRows = (dir.valid_files || []).map((f) => {
      const checked = state.reviewConfirmedFiles.has(f.path) ? "checked" : "";
      return `
        <div class="review-file-row">
          <label class="checkbox-inline">
            <input type="checkbox" class="review-file-cb" data-path="${esc(f.path)}" ${checked} />
            <span class="mono small">${esc(f.name)}</span>
            <span class="badge badge-ok">مجاز — منتقل می‌شود</span>
          </label>
          <span class="mono small muted">${fmtBytes(f.size_bytes)}</span>
        </div>
      `;
    }).join("");

    const blockedRows = (dir.blocked_files || []).map((f) => `
      <div class="review-file-row blocked">
        <div>
          <span class="mono small">⛔ ${esc(f.name)}</span>
          <span class="badge badge-warn">منتقل نمی‌شود</span>
          <span class="small muted"> — ${esc(f.reason)}</span>
        </div>
        <span class="mono small muted">${fmtBytes(f.size_bytes)}</span>
      </div>
    `).join("");

    const spoofRows = (dir.spoofed_files || []).map((f) => `
      <div class="review-file-row spoofed">
        <div>
          <span class="mono small">🚨 ${esc(f.name)}</span>
          <span class="badge badge-err">تغییر نام جعلی — مسدود</span>
          <span class="small text-err"> — ${esc(f.reason)}</span>
        </div>
        <span class="mono small muted">${fmtBytes(f.size_bytes)}</span>
      </div>
    `).join("");

    const validInDirSelected = (dir.valid_files || []).filter((f) => state.reviewConfirmedFiles.has(f.path)).length;
    return `
      <div class="review-dir-card">
        <div class="review-dir-header">
          <div>
            <strong>📁 <span class="mono">${esc(dir.directory)}</span></strong>
            <span class="small muted"> — ${validInDirSelected}/${dir.valid_files.length} مجاز انتخاب‌شده | ${dir.blocked_files.length} غیرمجاز | ${dir.spoofed_files.length} جعلی${dir.junk_count ? ` | ${dir.junk_count} سیستمی` : ""}</span>
          </div>
          ${dir.valid_files.length ? `
            <div class="row-gap">
              <button type="button" class="btn btn-outline btn-xs dir-sel-all" data-idx="${idx}">انتخاب همه مجازها</button>
              <button type="button" class="btn btn-ghost btn-xs dir-unsel-all" data-idx="${idx}">حذف همه این پوشه</button>
            </div>
          ` : ""}
        </div>
        ${spoofRows}${blockedRows}${validRows}
      </div>
    `;
  }).join("") || `<div class="muted">فایلی یافت نشد.</div>`;

  dirsEl.querySelectorAll(".review-file-cb").forEach((cb) => {
    cb.addEventListener("change", () => {
      if (cb.checked) state.reviewConfirmedFiles.add(cb.dataset.path);
      else state.reviewConfirmedFiles.delete(cb.dataset.path);
      renderPreTransferReview();
    });
  });

  dirsEl.querySelectorAll(".dir-sel-all").forEach((btn) => {
    btn.addEventListener("click", () => {
      const d = r.directories[Number(btn.dataset.idx)];
      (d.valid_files || []).forEach((f) => state.reviewConfirmedFiles.add(f.path));
      renderPreTransferReview();
    });
  });

  dirsEl.querySelectorAll(".dir-unsel-all").forEach((btn) => {
    btn.addEventListener("click", () => {
      const d = r.directories[Number(btn.dataset.idx)];
      (d.valid_files || []).forEach((f) => state.reviewConfirmedFiles.delete(f.path));
      renderPreTransferReview();
    });
  });

  const confirmBtn = document.getElementById("review-confirm-btn");
  confirmBtn.textContent = `✅ تایید نهایی و شروع اسکن (${selectedCount} فایل — ${fmtBytes(selectedBytes)})`;
  confirmBtn.disabled = selectedCount === 0 || quotaErrs.length > 0;
}

async function confirmAndStartTransfer() {
  const project = document.getElementById("tx-project").value.trim();
  const destId = Number(document.getElementById("tx-destination").value);
  const confirmedList = Array.from(state.reviewConfirmedFiles);
  if (!confirmedList.length) {
    toast("حداقل یک فایل مجاز را برای انتقال انتخاب کنید.", "err");
    return;
  }

  const confirmBtn = document.getElementById("review-confirm-btn");
  confirmBtn.disabled = true;
  try {
    const tx = await api("/api/transfers/start", {
      method: "POST",
      body: JSON.stringify({
        device_id: state.selectedUsbId,
        destination_id: destId,
        project_name: project,
        selected_paths: confirmedList,
      }),
    });
    document.getElementById("preflight-review-card").classList.add("hidden");
    state.activeTxId = tx.id;
    showLiveProgress(tx.id);
  } catch (err) {
    toast(err.message, "err");
    confirmBtn.disabled = false;
  }
}

/* ---------- Live Progress & Reliable Cancel ---------- */
function showLiveProgress(sessionId) {
  const card = document.getElementById("live-progress-card");
  card.classList.remove("hidden");
  document.getElementById("live-tx-id").textContent = sessionId;
  document.getElementById("live-log").innerHTML = "";
  document.getElementById("live-dest-box").classList.add("hidden");
  const cancelBtn = document.getElementById("cancel-tx-btn");
  cancelBtn.disabled = false;
  cancelBtn.classList.remove("hidden");
  cancelBtn.textContent = I18N[state.lang]?.cancel || "لغو انتقال";

  if (state.ws) { try { state.ws.close(); } catch {} }
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  // The session cookie authenticates the socket; no token ever appears in a URL (v1 leaked it into logs).
  const wsUrl = `${proto}//${location.host}/api/transfers/ws/${encodeURIComponent(sessionId)}`;
  const ws = new WebSocket(wsUrl);
  state.ws = ws;
  let finished = false;

  ws.onmessage = (ev) => {
    const p = JSON.parse(ev.data);
    if (p.type === "heartbeat") return;
    if (p.type === "snapshot") p.message = p.message || p.status_message;
    if (TERMINAL_STATUSES.includes(p.status)) finished = true;
    renderLiveProgress(p);
  };
  ws.onerror = () => { if (!finished) pollTransferFallback(sessionId); };
  ws.onclose = (ev) => { if (!finished && ev.code !== 1000) pollTransferFallback(sessionId); };
  card.scrollIntoView({ behavior: "smooth" });
}

async function pollTransferFallback(sessionId) {
  try {
    const tx = await api(`/api/transfers/${encodeURIComponent(sessionId)}`);
    renderLiveProgress({
      status: tx.status,
      message: tx.status_message,
      total_files: tx.total_files,
      processed_files: tx.processed_files,
      clean_files: tx.clean_files,
      skipped_junk_files: tx.skipped_junk_files,
      blocked_policy_files: tx.blocked_policy_files,
      infected_files: tx.infected_files,
      total_bytes: tx.total_bytes,
      transferred_bytes: tx.transferred_bytes,
      speed_mbps: 0,
      eta_seconds: 0,
      destination_path: tx.destination_path,
    });
    if (["pending", "queued", "running"].includes(tx.status)) {
      setTimeout(() => pollTransferFallback(sessionId), 1000);
    }
  } catch {}
}

const TERMINAL_STATUSES = ["completed", "aborted_malware", "aborted_spoof", "aborted_policy", "aborted_user", "failed"];

function renderLiveProgress(p) {
  const isTerminal = TERMINAL_STATUSES.includes(p.status);
  const pct = p.total_files > 0 ? Math.min(100, Math.round((p.processed_files / p.total_files) * 100)) : 0;
  document.getElementById("live-progress-bar").style.width = `${p.status === "completed" ? 100 : pct}%`;
  document.getElementById("live-pct").textContent = `${p.status === "completed" ? 100 : pct}% (${p.processed_files}/${p.total_files})`;
  document.getElementById("live-speed").textContent = `${p.speed_mbps || 0} MB/s`;
  document.getElementById("live-eta").textContent = `ETA: ${p.eta_seconds || 0}s`;

  document.getElementById("stat-clean").textContent = p.clean_files ?? 0;
  document.getElementById("stat-junk").textContent = p.skipped_junk_files ?? 0;
  document.getElementById("stat-blocked").textContent = p.blocked_policy_files ?? 0;
  document.getElementById("stat-infected").textContent = p.infected_files ?? 0;

  const cancelBtn = document.getElementById("cancel-tx-btn");
  if (isTerminal) {
    cancelBtn.disabled = true;
    cancelBtn.classList.add("hidden");
  }

  const badge = document.getElementById("live-status-badge");
  badge.textContent = (p.status || "").toUpperCase();
  badge.className = "badge " + (
    p.status === "completed" ? "badge-ok"
      : ["running", "pending", "queued"].includes(p.status) ? "badge-info" : "badge-err"
  );

  const msgEl = document.getElementById("live-message");
  msgEl.textContent = p.message || "";
  msgEl.className = "status-banner " + (
    p.status === "completed" ? "ok"
      : isTerminal ? "err" : ""
  );

  if (p.recent_event) {
    const log = document.getElementById("live-log");
    const line = document.createElement("div");
    line.textContent = `[${p.recent_event.status.toUpperCase()}] ${p.recent_event.path} (${fmtBytes(p.recent_event.size_bytes)})`;
    log.prepend(line);
  }

  if (p.status === "completed" && p.destination_path) {
    const box = document.getElementById("live-dest-box");
    box.classList.remove("hidden");
    box.innerHTML = `<strong>✅ مسیر نهایی فایل‌های تاییدشده (همراه با _SCAN_MANIFEST.json):</strong><div class="mono">${esc(p.destination_path)}</div>`;
    toast("انتقال با موفقیت انجام شد. اکنون می‌توانید USB را به صورت ایمن خارج کنید.", "ok");
  } else if (p.status === "aborted_user") {
    toast("انتقال لغو شد و فایل‌های موقت پاکسازی شدند.", "info");
  } else if (p.status === "aborted_malware" || p.status === "aborted_spoof") {
    toast("هشدار امنیتی: بدافزار یا فایل جعلی شناسایی و کل انتقال Rollback شد!", "err");
  }
}

/* ---------- History View ---------- */
async function loadHistory() {
  const tbody = document.getElementById("history-tbody");
  try {
    const list = await api("/api/transfers?limit=100");
    tbody.innerHTML = list.map((t) => {
      const cls = t.status === "completed" ? "badge-ok" : t.status === "running" ? "badge-info" : "badge-err";
      return `
        <tr>
          <td class="mono small">${esc(t.id)}</td>
          <td>${esc(t.username)}</td>
          <td>${esc(t.project_name)}</td>
          <td>${esc(t.destination_name)}</td>
          <td><span class="badge ${cls}">${esc(t.status)}</span></td>
          <td><span class="text-ok">${t.clean_files}</span> / <span class="text-err">${t.infected_files}</span></td>
          <td class="mono">${fmtBytes(t.transferred_bytes)}</td>
          <td class="small muted">${fmtDate(t.started_at)}</td>
          <td><button class="btn btn-outline btn-xs view-tx-btn" data-id="${esc(t.id)}">رسید</button></td>
        </tr>
      `;
    }).join("") || `<tr><td colspan="9" class="muted">انتقالی ثبت نشده است.</td></tr>`;

    tbody.querySelectorAll(".view-tx-btn").forEach((b) => {
      b.addEventListener("click", () => showTransferDetail(b.dataset.id));
    });
  } catch (err) {
    toast(err.message, "err");
  }
}

async function showTransferDetail(id) {
  try {
    const tx = await api(`/api/transfers/${encodeURIComponent(id)}`);
    const rows = (tx.files || []).map((f) => {
      const engSummary = (f.scan_results || []).map((r) => `${r.engine_name}: ${r.verdict} (${r.duration_ms}ms)`).join(" | ");
      return `
        <tr>
          <td class="mono small">${esc(f.relative_path)}</td>
          <td><span class="badge ${f.status === "clean" ? "badge-ok" : f.status === "skipped_junk" ? "badge-info" : "badge-err"}">${esc(f.status)}</span></td>
          <td class="mono small">${esc((f.sha256 || "").slice(0, 16))}…</td>
          <td class="small">${esc(engSummary || f.reason)}</td>
        </tr>
      `;
    }).join("");
    openModal(`جزئیات انتقال ${tx.id}`, `
      <div class="small" style="margin-bottom:12px">
        <div><strong>مسیر مقصد:</strong> <span class="mono">${esc(tx.destination_path)}</span></div>
        <div><strong>دستگاه USB:</strong> ${esc(tx.usb_vendor)} ${esc(tx.usb_model)} (S/N: ${esc(tx.usb_serial)})</div>
        <div><strong>پیام وضعیت:</strong> ${esc(tx.status_message)}</div>
      </div>
      <div class="table-wrap"><table class="data-table"><thead><tr><th>فایل</th><th>وضعیت</th><th>SHA-256</th><th>نتیجه اسکن</th></tr></thead><tbody>${rows}</tbody></table></div>
    `);
  } catch (err) {
    toast(err.message, "err");
  }
}

/* ---------- Admin Panel ---------- */
async function loadAdminTab(tab) {
  document.querySelectorAll(".side-btn").forEach((b) => b.classList.toggle("active", b.dataset.adminTab === tab));
  document.querySelectorAll(".admin-panel").forEach((p) => p.classList.toggle("hidden", p.id !== `admin-tab-${tab}`));
  if (tab === "overview") await loadAdminOverview();
  if (tab === "scanners") await loadAdminScanners();
  if (tab === "destinations") await loadAdminDestinations();
  if (tab === "policy") await loadAdminPolicy();
  if (tab === "auth") await loadAdminAuth();
  if (tab === "quarantine") await loadAdminQuarantine();
  if (tab === "audit") await loadAdminAudit();
}

async function loadAdminOverview() {
  const o = await api("/api/admin/overview");
  document.getElementById("overview-kpis").innerHTML = `
    <div class="stat-mini"><div class="muted small">موتورهای آنتی‌ویروس سالم</div><strong class="${o.scanners_healthy === o.scanners_enabled && o.scanners_enabled > 0 ? "text-ok" : "text-err"}">${o.scanners_healthy} / ${o.scanners_enabled}</strong></div>
    <div class="stat-mini"><div class="muted small">فضای آزاد NVMe Scratch</div><strong>${o.scratch_disk.free_gb} GB</strong><div class="small muted">${o.scratch_disk.used_percent}% پر</div></div>
    <div class="stat-mini"><div class="muted small">انتقال‌های موفق / مسدودشده</div><strong><span class="text-ok">${o.transfers_completed}</span> / <span class="text-err">${o.transfers_blocked_threats}</span></strong></div>
    <div class="stat-mini"><div class="muted small">فایل‌های در قرنطینه</div><strong class="${o.quarantine_count > 0 ? "text-err" : ""}">${o.quarantine_count}</strong></div>
  `;
  document.getElementById("overview-details").innerHTML = `
    <h3>وضعیت سخت‌سازی سیستم</h3>
    <div class="row-gap" style="margin-top:10px">
      <span class="badge ${o.usbguard.active ? "badge-ok" : "badge-warn"}">USBGuard: ${esc(o.usbguard.message)}</span>
      <span class="badge badge-info">سیاست بدافزار: ${esc(o.policy_mode)}</span>
      <span class="badge badge-info">مقاصد فعال: ${o.destinations_enabled}</span>
    </div>
    <div class="row-gap" id="overview-health" style="margin-top:10px"></div>
    <div class="row-gap" style="margin-top:12px">
      <button class="btn btn-outline btn-sm" id="audit-verify-btn">🔗 بررسی یکپارچگی زنجیره ممیزی</button>
      <button class="btn btn-outline btn-sm" id="signing-key-btn">🔏 کلید عمومی امضای مانیفست</button>
    </div>
  `;
  const HEALTH_LABELS = {
    database: "پایگاه داده", engines: "حد نصاب موتورها", scratch_disk: "فضای Scratch", deep_validation: "اعتبارسنجی عمیق (ffprobe)",
    sandbox: "سندباکس bubblewrap", privileged_helper: "سرویس helper روت", secrets_encryption: "رمزنگاری اسرار",
    kernel_usb_cves: "کرنل (آسیب‌پذیری USB مثل USB2Shell)",
  };
  try {
    const h = await api("/api/admin/health");
    document.getElementById("overview-health").innerHTML = Object.entries(h.checks)
      .filter(([k, v]) => v && typeof v.ok === "boolean")
      .map(([k, v]) => `<span class="badge ${v.ok ? "badge-ok" : "badge-err"}">${esc(HEALTH_LABELS[k] || k)}: ${v.ok ? "OK" : "مشکل"}</span>`)
      .join("") + `<span class="badge ${h.ready ? "badge-ok" : "badge-err"}">${h.ready ? "آماده پذیرش انتقال" : "انتقال مسدود (Fail-Closed)"}</span>`;
    const k = h.checks.kernel_usb_cves;
    if (k && !k.ok) {
      document.getElementById("overview-health").insertAdjacentHTML("afterend", `<div class="status-banner warn" style="margin-top:10px">
        ⚠️ کرنل ${esc(k.kernel)} در برابر ${k.findings.filter((f) => f.state !== "patched" && f.state !== "not_affected").map((f) => esc(f.cve + " (" + f.name + ")")).join("، ")} وصله‌شده تشخیص داده نشد.
        این حمله هنگام اتصال فلش و پیش از هر اسکنی رخ می‌دهد. کرنل را به‌روز و ریبوت کنید و تا آن زمان حالت «فقط فلش‌های مجاز» USBGuard را فعال کنید.
        ${k.reboot_pending ? "<br>کرنل جدید نصب شده ولی سیستم هنوز ریبوت نشده است." : ""}</div>`);
    }
  } catch {}
  document.getElementById("audit-verify-btn").addEventListener("click", async () => {
    try {
      const r = await api("/api/admin/audit-verify");
      if (r.ok) toast(`زنجیره ممیزی سالم است (${r.checked} رکورد بررسی شد).`, "ok");
      else toast(`هشدار: زنجیره ممیزی در رکورد ${r.broken_at_id} شکسته است — ${r.reason}`, "err");
    } catch (err) { toast(err.message, "err"); }
  });
  document.getElementById("signing-key-btn").addEventListener("click", async () => {
    try {
      const k = await api("/api/admin/signing-key");
      openModal("کلید عمومی امضای مانیفست (Ed25519)", `<p class="small muted">این کلید را روی سرور آرشیو در ابزار kiosk-mav-verify پین کنید. شناسه کلید: <span class="mono">${esc(k.key_id)}</span></p><pre class="mono small" style="white-space:pre-wrap;user-select:all">${esc(k.public_key_pem)}</pre>`);
    } catch (err) { toast(err.message, "err"); }
  });
}

/* ---- No-Code AV Engines Manager + Manual DB Update ---- */
async function loadAdminScanners() {
  const [presets, engines] = await Promise.all([api("/api/scanners/presets"), api("/api/scanners")]);
  state.presets = presets;
  const el = document.getElementById("scanners-list");
  if (!engines.length) {
    el.innerHTML = `<div class="muted">هیچ آنتی‌ویروسی تعریف نشده است. روی «+ افزودن آنتی‌ویروس جدید» کلیک کنید.</div>`;
    return;
  }
  el.innerHTML = engines.map((e) => {
    const hBadge = e.last_health_status === "healthy" ? "badge-ok" : e.last_health_status === "degraded" ? "badge-warn" : "badge-err";
    return `
      <div class="item-card">
        <div>
          <div class="row-gap">
            <strong>🦠 ${esc(e.name)}</strong>
            <span class="badge badge-info">${esc(e.engine_type.toUpperCase())}</span>
            <span class="badge ${e.enabled ? "badge-ok" : "badge-warn"}">${e.enabled ? "فعال" : "غیرفعال"}</span>
            <span class="badge ${hBadge}">${esc(e.last_health_status)}</span>
            ${e.required ? `<span class="badge badge-err">Fail-Closed</span>` : `<span class="badge badge-info">Advisory</span>`}
          </div>
          <div class="small muted" style="margin-top:6px">
            <strong>نسخه دیتابیس:</strong> <span class="mono">${esc(e.last_db_version || "نامشخص")}</span>
            &nbsp;|&nbsp;
            <strong>آخرین آپدیت موفق:</strong> <span class="mono">${esc(fmtDate(e.last_db_updated_at))}</span>
          </div>
          <div class="small muted">
            سقف حجم: ${e.max_file_size_mb ? e.max_file_size_mb + " MB" : "نامحدود"} | تایم‌اوت: ${e.timeout_seconds}s | وضعیت: ${esc(e.last_health_message || "-")}
          </div>
        </div>
        <div class="row-gap">
          <button class="btn btn-primary btn-sm update-db-btn" data-id="${e.id}" data-name="${esc(e.name)}">🔄 آپدیت دیتابیس</button>
          <button class="btn btn-ok btn-sm selftest-engine-btn" data-id="${e.id}">🧪 تست EICAR</button>
          <button class="btn btn-outline btn-sm toggle-engine-btn" data-id="${e.id}" data-enabled="${e.enabled}">${e.enabled ? "غیرفعال‌سازی" : "فعال‌سازی"}</button>
          <button class="btn btn-danger btn-sm del-engine-btn" data-id="${e.id}" data-name="${esc(e.name)}">حذف</button>
        </div>
      </div>
    `;
  }).join("");

  el.querySelectorAll(".update-db-btn").forEach((b) => {
    b.addEventListener("click", async () => {
      b.disabled = true;
      const oldTxt = b.textContent;
      b.textContent = "⏳ در حال آپدیت...";
      try {
        const r = await api(`/api/scanners/${b.dataset.id}/update-db`, { method: "POST" });
        openModal(`نتیجه آپدیت دیتابیس — ${b.dataset.name}`, `
          <div class="status-banner ${r.ok ? "ok" : "err"}">${esc(r.message)}</div>
          <div class="small" style="margin-bottom:10px">
            <div><strong>نسخه دیتابیس فعلی:</strong> <span class="mono">${esc(r.last_db_version || "-")}</span></div>
            <div><strong>زمان آخرین آپدیت:</strong> <span class="mono">${esc(fmtDate(r.last_db_updated_at))}</span></div>
          </div>
          ${r.output ? `<pre class="pre-json">${esc(r.output)}</pre>` : ""}
        `);
        loadAdminScanners();
      } catch (err) { toast(err.message, "err"); }
      b.textContent = oldTxt;
      b.disabled = false;
    });
  });

  el.querySelectorAll(".selftest-engine-btn").forEach((b) => {
    b.addEventListener("click", async () => {
      b.disabled = true;
      try {
        const r = await api(`/api/scanners/${b.dataset.id}/selftest`, { method: "POST" });
        openModal(`نتیجه تست زنده EICAR — ${r.engine_name}`, `
          <div class="status-banner ${r.passed ? "ok" : "err"}">${r.passed ? "✅ تست با موفقیت کامل قبول شد!" : "❌ تست ناموفق بود"}</div>
          <div class="small">
            <div><strong>سلامت سرویس:</strong> ${esc(r.health.status)} — ${esc(r.health.message)}</div>
            <div><strong>فایل سالم:</strong> ${esc(r.clean_test.verdict)} (${r.clean_test.duration_ms}ms)</div>
            <div><strong>فایل ویروس آزمایشی EICAR:</strong> ${esc(r.eicar_test.verdict)} — تهدید: <span class="mono">${esc(r.eicar_test.threat_name || "-")}</span> (${r.eicar_test.duration_ms}ms)</div>
          </div>
        `);
        loadAdminScanners();
      } catch (err) { toast(err.message, "err"); }
      b.disabled = false;
    });
  });

  el.querySelectorAll(".toggle-engine-btn").forEach((b) => {
    b.addEventListener("click", async () => {
      const next = b.dataset.enabled !== "true";
      try {
        await api(`/api/scanners/${b.dataset.id}`, { method: "PUT", body: JSON.stringify({ enabled: next }) });
        toast(next ? "موتور فعال شد" : "موتور غیرفعال شد", "ok");
        loadAdminScanners();
      } catch (err) { toast(err.message, "err"); }
    });
  });

  el.querySelectorAll(".del-engine-btn").forEach((b) => {
    b.addEventListener("click", async () => {
      if (!confirm(`آنتی‌ویروس "${b.dataset.name}" حذف شود؟`)) return;
      try {
        await api(`/api/scanners/${b.dataset.id}`, { method: "DELETE" });
        toast("موتور حذف شد", "ok");
        loadAdminScanners();
      } catch (err) { toast(err.message, "err"); }
    });
  });
}

function openAddScannerModal() {
  const options = state.presets.map((p) =>
    `<option value="${esc(p.engine_type)}">${esc(p.label_fa || p.label)} (${esc(p.engine_type)})</option>`
  ).join("");
  openModal("افزودن آنتی‌ویروس جدید (بدون کدنویسی)", `
    <form id="add-scanner-form" class="form-stack">
      <div class="form-group">
        <label>نوع موتور آنتی‌ویروس</label>
        <select id="sc-type">${options}</select>
        <div id="sc-desc" class="small muted"></div>
      </div>
      <div class="grid-2">
        <div class="form-group"><label>نام نمایشی موتور</label><input id="sc-name" required placeholder="مثلاً Kaspersky Primary" /></div>
        <div class="form-group"><label>سقف حجم فایل (MB — صفر = نامحدود)</label><input type="number" id="sc-maxsize" value="0" min="0" /></div>
        <div class="form-group"><label>تایم‌اوت اسکن (ثانیه)</label><input type="number" id="sc-timeout" value="300" min="10" /></div>
        <div class="form-group"><label>حداکثر عمر دیتابیس (ساعت — صفر = بدون بررسی)</label><input type="number" id="sc-dbage" value="72" min="0" /></div>
      </div>
      <div class="checkbox-row">
        <label><input type="checkbox" id="sc-enabled" checked /> فعال باشد</label>
        <label><input type="checkbox" id="sc-required" checked /> الزامی (Fail-Closed)</label>
      </div>
      <div id="sc-dynamic-fields" class="form-stack"></div>
      <button type="submit" class="btn btn-primary">ذخیره و افزودن موتور</button>
    </form>
  `);

  const typeSel = document.getElementById("sc-type");
  const renderFields = () => {
    const preset = state.presets.find((p) => p.engine_type === typeSel.value);
    if (!preset) return;
    document.getElementById("sc-desc").textContent = preset.description;
    document.getElementById("sc-name").value = preset.label.split("(")[0].trim();
    document.getElementById("sc-maxsize").value = preset.defaults.max_file_size_mb ?? 0;
    document.getElementById("sc-timeout").value = preset.defaults.timeout_seconds ?? 300;
    document.getElementById("sc-dbage").value = preset.defaults.max_db_age_hours ?? 72;
    document.getElementById("sc-required").checked = Boolean(preset.defaults.required);

    const dyn = document.getElementById("sc-dynamic-fields");
    dyn.innerHTML = (preset.fields || []).map((f) => {
      const def = Array.isArray(f.default) ? f.default.join(", ") : (f.default ?? "");
      if (f.type === "boolean") {
        return `<label class="checkbox-inline"><input type="checkbox" data-cfg-key="${esc(f.key)}" data-cfg-type="boolean" ${f.default ? "checked" : ""} /> ${esc(f.label)}</label>`;
      }
      if (f.type === "select") {
        const opts = (f.options || []).map((o) => `<option value="${esc(o)}" ${o === f.default ? "selected" : ""}>${esc(o)}</option>`).join("");
        return `<div class="form-group"><label>${esc(f.label)}</label><select data-cfg-key="${esc(f.key)}" data-cfg-type="text">${opts}</select></div>`;
      }
      return `<div class="form-group"><label>${esc(f.label)}</label><input type="${f.type === "password" ? "password" : f.type === "number" ? "number" : "text"}" data-cfg-key="${esc(f.key)}" data-cfg-type="${esc(f.type)}" value="${esc(def)}" /></div>`;
    }).join("");
  };
  typeSel.addEventListener("change", renderFields);
  renderFields();

  document.getElementById("add-scanner-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const cfg = {};
    document.querySelectorAll("#sc-dynamic-fields [data-cfg-key]").forEach((inp) => {
      const k = inp.dataset.cfgKey;
      const t = inp.dataset.cfgType;
      if (t === "boolean") cfg[k] = inp.checked;
      else if (t === "number") cfg[k] = Number(inp.value);
      else if (t === "list") cfg[k] = inp.value.split(",").map((x) => x.trim()).filter(Boolean);
      else if (t === "int_list") cfg[k] = inp.value.split(",").map((x) => Number(x.trim())).filter((x) => !Number.isNaN(x));
      else cfg[k] = inp.value.trim();
    });
    try {
      await api("/api/scanners", {
        method: "POST",
        body: JSON.stringify({
          name: document.getElementById("sc-name").value.trim(),
          engine_type: typeSel.value,
          enabled: document.getElementById("sc-enabled").checked,
          required: document.getElementById("sc-required").checked,
          max_file_size_mb: Number(document.getElementById("sc-maxsize").value),
          timeout_seconds: Number(document.getElementById("sc-timeout").value),
          max_db_age_hours: Number(document.getElementById("sc-dbage").value),
          config: cfg,
        }),
      });
      closeModal();
      toast("آنتی‌ویروس جدید اضافه شد.", "ok");
      loadAdminScanners();
    } catch (err) { toast(err.message, "err"); }
  });
}

/* ---- Storage Destinations Manager ---- */
async function loadAdminDestinations() {
  const [drivers, dests] = await Promise.all([api("/api/destinations/drivers"), api("/api/destinations")]);
  state.drivers = drivers;
  const el = document.getElementById("destinations-list");
  el.innerHTML = dests.map((d) => `
    <div class="item-card">
      <div>
        <div class="row-gap">
          <strong>🗄️ ${esc(d.name)}</strong>
          <span class="badge badge-info">${esc(d.driver.toUpperCase())}</span>
          ${d.is_default ? `<span class="badge badge-ok">پیش‌فرض</span>` : ""}
          <span class="badge ${d.last_test_status === "ok" ? "badge-ok" : "badge-warn"}">${esc(d.last_test_status)}</span>
        </div>
        <div class="small muted mono" style="margin-top:4px">Template: ${esc(d.path_template)}</div>
        <div class="small muted">${esc(d.last_test_message || "")}</div>
      </div>
      <div class="row-gap">
        <button class="btn btn-ok btn-sm test-dest-btn" data-id="${d.id}">🧪 تست نوشتن</button>
        <button class="btn btn-danger btn-sm del-dest-btn" data-id="${d.id}" data-name="${esc(d.name)}">حذف</button>
      </div>
    </div>
  `).join("") || `<div class="muted">مقصدی تعریف نشده است.</div>`;

  el.querySelectorAll(".test-dest-btn").forEach((b) => {
    b.addEventListener("click", async () => {
      b.disabled = true;
      try {
        const r = await api(`/api/destinations/${b.dataset.id}/test`, { method: "POST" });
        toast(r.message, r.ok ? "ok" : "err");
        loadAdminDestinations();
      } catch (err) { toast(err.message, "err"); }
      b.disabled = false;
    });
  });

  el.querySelectorAll(".del-dest-btn").forEach((b) => {
    b.addEventListener("click", async () => {
      if (!confirm(`مقصد "${b.dataset.name}" حذف شود؟`)) return;
      try {
        await api(`/api/destinations/${b.dataset.id}`, { method: "DELETE" });
        toast("مقصد حذف شد", "ok");
        loadAdminDestinations();
      } catch (err) { toast(err.message, "err"); }
    });
  });
}

function openAddDestModal() {
  const opts = state.drivers.map((d) => `<option value="${esc(d.driver)}">${esc(d.label_fa || d.label)}</option>`).join("");
  openModal("افزودن مقصد خروجی جدید (Staging)", `
    <form id="add-dest-form" class="form-stack">
      <div class="grid-2">
        <div class="form-group"><label>نام مقصد</label><input id="dst-name" required placeholder="مثلاً Windows Archive SMB" /></div>
        <div class="form-group"><label>نوع پروتکل</label><select id="dst-driver">${opts}</select></div>
      </div>
      <div class="form-group"><label>الگوی پوشه‌بندی خروجی</label><input id="dst-tpl" class="mono" value="{date}/{username}/{project}_{transfer_id}" /></div>
      <label class="checkbox-inline"><input type="checkbox" id="dst-default" checked /> مقصد پیش‌فرض باشد</label>
      <div id="dst-fields" class="form-stack"></div>
      <button type="submit" class="btn btn-primary">ذخیره مقصد</button>
    </form>
  `);

  const drvSel = document.getElementById("dst-driver");
  const renderDrvFields = () => {
    const drv = state.drivers.find((d) => d.driver === drvSel.value);
    const box = document.getElementById("dst-fields");
    box.innerHTML = (drv?.fields || []).map((f) => {
      if (f.type === "boolean") {
        return `<label class="checkbox-inline"><input type="checkbox" data-dst-key="${esc(f.key)}" data-dst-type="boolean" ${f.default ? "checked" : ""} /> ${esc(f.label)}</label>`;
      }
      if (f.type === "select") {
        const o = (f.options || []).map((x) => `<option value="${esc(x)}" ${x === f.default ? "selected" : ""}>${esc(x)}</option>`).join("");
        return `<div class="form-group"><label>${esc(f.label)}</label><select data-dst-key="${esc(f.key)}" data-dst-type="text">${o}</select></div>`;
      }
      return `<div class="form-group"><label>${esc(f.label)}</label><input type="${f.type === "password" ? "password" : f.type === "number" ? "number" : "text"}" data-dst-key="${esc(f.key)}" data-dst-type="${esc(f.type)}" value="${esc(f.default ?? "")}" /></div>`;
    }).join("");
  };
  drvSel.addEventListener("change", renderDrvFields);
  renderDrvFields();

  document.getElementById("add-dest-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const cfg = {};
    document.querySelectorAll("#dst-fields [data-dst-key]").forEach((inp) => {
      const k = inp.dataset.dstKey;
      const t = inp.dataset.dstType;
      cfg[k] = t === "boolean" ? inp.checked : t === "number" ? Number(inp.value) : inp.value.trim();
    });
    try {
      await api("/api/destinations", {
        method: "POST",
        body: JSON.stringify({
          name: document.getElementById("dst-name").value.trim(),
          driver: drvSel.value,
          is_default: document.getElementById("dst-default").checked,
          path_template: document.getElementById("dst-tpl").value.trim(),
          config: cfg,
        }),
      });
      closeModal();
      toast("مقصد ذخیره شد.", "ok");
      loadAdminDestinations();
    } catch (err) { toast(err.message, "err"); }
  });
}

/* ---- Policy, Auth, Roles & Quotas, Quarantine, Detailed Scan Logs & Audit ---- */
async function loadAdminPolicy() {
  const data = await api("/api/admin/policy");
  const p = data.policy;
  document.getElementById("pol-malware-action").value = p.malware_action;
  document.getElementById("pol-spoof-action").value = p.spoof_action;
  document.getElementById("pol-unsupported-action").value = p.unsupported_action;
  document.getElementById("pol-min-engines").value = p.min_required_engines;
  document.getElementById("pol-fail-closed-err").checked = p.fail_closed_on_av_error;
  document.getElementById("pol-fail-closed-db").checked = p.fail_closed_on_stale_db;
  document.getElementById("pol-ffprobe").checked = p.verify_ffprobe_media;
  document.getElementById("pol-sha256").checked = p.verify_end_to_end_sha256;
  document.getElementById("pol-extensions").value = (p.allowed_extensions || []).join(", ");
  document.getElementById("pol-junk").value = (p.junk_patterns || []).join("\n");
}

async function loadAdminAuth() {
  const [cfg, users, roles] = await Promise.all([
    api("/api/auth/config"),
    api("/api/auth/users"),
    api("/api/admin/roles"),
  ]);
  state.roles = roles;

  document.getElementById("auth-local-en").checked = cfg.local_enabled;
  document.getElementById("auth-ldap-en").checked = cfg.ldap.enabled;
  document.getElementById("ldap-url").value = cfg.ldap.server_url || "";
  document.getElementById("ldap-basedn").value = cfg.ldap.base_dn || "";
  document.getElementById("ldap-binddn").value = cfg.ldap.bind_dn || "";
  document.getElementById("ldap-admingrp").value = cfg.ldap.admin_group_dn || "";
  document.getElementById("ldap-filter").value = cfg.ldap.user_filter || "";

  document.getElementById("auth-oidc-en").checked = cfg.oidc.enabled;
  document.getElementById("oidc-name").value = cfg.oidc.provider_name || "";
  document.getElementById("oidc-issuer").value = cfg.oidc.issuer_url || "";
  document.getElementById("oidc-clientid").value = cfg.oidc.client_id || "";
  document.getElementById("oidc-redirect").value = cfg.oidc.redirect_uri || "";
  document.getElementById("oidc-admingrps").value = (cfg.oidc.admin_groups || []).join(", ");

  // Render Role Profiles
  const rolesEl = document.getElementById("roles-list");
  rolesEl.innerHTML = roles.map((r) => `
    <div class="item-card">
      <div>
        <div class="row-gap">
          <strong>🏷️ ${esc(r.display_name)}</strong>
          <span class="badge badge-info mono">${esc(r.name)}</span>
          ${r.is_admin ? `<span class="badge badge-err">دسترسی ادمین</span>` : `<span class="badge badge-ok">اپراتور</span>`}
        </div>
        <div class="small muted" style="margin-top:4px">
          سقف تک‌فایل: <strong>${r.max_file_size_mb ? r.max_file_size_mb + " MB" : "نامحدود"}</strong> |
          سقف کل جلسه: <strong>${r.max_session_size_mb ? r.max_session_size_mb + " MB" : "نامحدود"}</strong> |
          سقف تعداد فایل: <strong>${r.max_files_per_session || "نامحدود"}</strong>
        </div>
        <div class="small muted mono">
          فرمت‌های مجاز: ${r.allowed_extensions?.length ? esc(r.allowed_extensions.join(", ")) : "ارث‌بری از لیست سفید سراسری"}
        </div>
      </div>
      <div class="row-gap">
        <button class="btn btn-outline btn-sm edit-role-btn" data-id="${r.id}">✏️ ویرایش محدودیت</button>
        ${!r.is_system ? `<button class="btn btn-danger btn-sm del-role-btn" data-id="${r.id}" data-name="${esc(r.name)}">حذف</button>` : ""}
      </div>
    </div>
  `).join("");

  rolesEl.querySelectorAll(".edit-role-btn").forEach((b) => {
    b.addEventListener("click", () => {
      const role = state.roles.find((x) => x.id === Number(b.dataset.id));
      if (role) openRoleModal(role);
    });
  });

  rolesEl.querySelectorAll(".del-role-btn").forEach((b) => {
    b.addEventListener("click", async () => {
      if (!confirm(`نقش "${b.dataset.name}" حذف شود؟`)) return;
      try { await api(`/api/admin/roles/${b.dataset.id}`, { method: "DELETE" }); toast("نقش حذف شد", "ok"); loadAdminAuth(); }
      catch (err) { toast(err.message, "err"); }
    });
  });

  // Render Users
  document.getElementById("users-tbody").innerHTML = users.map((u) => `
    <tr>
      <td class="mono">${esc(u.username)}</td>
      <td>${esc(u.display_name)}</td>
      <td><span class="badge ${u.role === "admin" ? "badge-err" : "badge-info"}">${esc(u.role)}</span></td>
      <td>${u.is_active ? "فعال" : "غیرفعال"}</td>
      <td class="row-gap">
        <button class="btn btn-outline btn-xs edit-user-role-btn" data-id="${u.id}" data-user="${esc(u.username)}" data-role="${esc(u.role)}">تغییر نقش</button>
        <button class="btn btn-danger btn-xs del-user-btn" data-id="${u.id}" data-name="${esc(u.username)}">حذف</button>
      </td>
    </tr>
  `).join("");

  document.querySelectorAll(".edit-user-role-btn").forEach((b) => {
    b.addEventListener("click", () => {
      const opts = state.roles.map((r) => `<option value="${esc(r.name)}" ${r.name === b.dataset.role ? "selected" : ""}>${esc(r.display_name)} (${esc(r.name)})</option>`).join("");
      openModal(`تغییر نقش کاربر ${b.dataset.user}`, `
        <form id="chg-role-form" class="form-stack">
          <div class="form-group"><label>انتخاب نقش</label><select id="chg-role-sel">${opts}</select></div>
          <button type="submit" class="btn btn-primary">ذخیره نقش</button>
        </form>
      `);
      document.getElementById("chg-role-form").addEventListener("submit", async (ev) => {
        ev.preventDefault();
        try {
          await api(`/api/auth/users/${b.dataset.id}`, { method: "PUT", body: JSON.stringify({ role: document.getElementById("chg-role-sel").value }) });
          closeModal();
          toast("نقش کاربر تغییر یافت", "ok");
          loadAdminAuth();
        } catch (err) { toast(err.message, "err"); }
      });
    });
  });

  document.querySelectorAll(".del-user-btn").forEach((b) => {
    b.addEventListener("click", async () => {
      if (!confirm(`کاربر ${b.dataset.name} حذف شود؟`)) return;
      try { await api(`/api/auth/users/${b.dataset.id}`, { method: "DELETE" }); toast("حذف شد", "ok"); loadAdminAuth(); }
      catch (err) { toast(err.message, "err"); }
    });
  });
}

function openRoleModal(existing = null) {
  const isEdit = Boolean(existing);
  openModal(isEdit ? `ویرایش نقش و محدودیت‌ها — ${existing.display_name}` : "ایجاد نقش جدید با محدودیت فایل/حجم", `
    <form id="role-form" class="form-stack">
      <div class="grid-2">
        <div class="form-group"><label>شناسه انگلیسی نقش (مثلاً photographer)</label><input id="rl-name" required value="${esc(existing?.name || "")}" ${isEdit ? "disabled" : ""} /></div>
        <div class="form-group"><label>نام نمایشی</label><input id="rl-display" required value="${esc(existing?.display_name || "")}" placeholder="مثلاً عکاس خبری" /></div>
        <div class="form-group"><label>حداکثر حجم تک‌فایل (MB — صفر = نامحدود)</label><input type="number" id="rl-maxfile" min="0" value="${existing?.max_file_size_mb ?? 0}" /></div>
        <div class="form-group"><label>حداکثر حجم کل هر انتقال (MB — صفر = نامحدود)</label><input type="number" id="rl-maxsess" min="0" value="${existing?.max_session_size_mb ?? 0}" /></div>
        <div class="form-group"><label>حداکثر تعداد فایل در هر انتقال (صفر = نامحدود)</label><input type="number" id="rl-maxcnt" min="0" value="${existing?.max_files_per_session ?? 0}" /></div>
      </div>
      <div class="form-group">
        <label>پسوندهای مجاز اختصاصی این نقش (با کاما جدا کنید — خالی = استفاده از لیست سفید سراسری)</label>
        <textarea id="rl-exts" rows="3" class="mono" placeholder="مثال برای عکاس: jpg, jpeg, png, cr3, arw, dng, xmp">${esc((existing?.allowed_extensions || []).join(", "))}</textarea>
      </div>
      <label class="checkbox-inline"><input type="checkbox" id="rl-admin" ${existing?.is_admin ? "checked" : ""} ${existing?.name === "admin" ? "disabled" : ""} /> دارای دسترسی پنل ادمین باشد</label>
      <button type="submit" class="btn btn-primary">${isEdit ? "ذخیره تغییرات نقش" : "ایجاد نقش"}</button>
    </form>
  `);

  document.getElementById("role-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const exts = document.getElementById("rl-exts").value.split(/[,\s]+/).map((x) => x.trim().toLowerCase().replace(/^\./, "")).filter(Boolean);
    const body = {
      display_name: document.getElementById("rl-display").value.trim(),
      is_admin: document.getElementById("rl-admin").checked,
      max_file_size_mb: Number(document.getElementById("rl-maxfile").value),
      max_session_size_mb: Number(document.getElementById("rl-maxsess").value),
      max_files_per_session: Number(document.getElementById("rl-maxcnt").value),
      allowed_extensions: exts,
    };
    try {
      if (isEdit) {
        await api(`/api/admin/roles/${existing.id}`, { method: "PUT", body: JSON.stringify(body) });
      } else {
        body.name = document.getElementById("rl-name").value.trim().toLowerCase();
        await api("/api/admin/roles", { method: "POST", body: JSON.stringify(body) });
      }
      closeModal();
      toast("تنظیمات نقش ذخیره شد", "ok");
      loadAdminAuth();
    } catch (err) { toast(err.message, "err"); }
  });
}

function collectAuthPayload() {
  return {
    local_enabled: document.getElementById("auth-local-en").checked,
    session_ttl_minutes: 480,
    ldap: {
      enabled: document.getElementById("auth-ldap-en").checked,
      server_url: document.getElementById("ldap-url").value.trim(),
      use_ssl: document.getElementById("ldap-url").value.trim().startsWith("ldaps://"),
      start_tls: false,
      verify_tls: true,
      base_dn: document.getElementById("ldap-basedn").value.trim(),
      bind_dn: document.getElementById("ldap-binddn").value.trim(),
      user_filter: document.getElementById("ldap-filter").value.trim() || "(&(objectClass=user)(|(sAMAccountName={username})(uid={username})))",
      admin_group_dn: document.getElementById("ldap-admingrp").value.trim(),
    },
    ldap_bind_password: document.getElementById("ldap-bindpw").value || null,
    oidc: {
      enabled: document.getElementById("auth-oidc-en").checked,
      provider_name: document.getElementById("oidc-name").value.trim() || "Corporate SSO",
      issuer_url: document.getElementById("oidc-issuer").value.trim(),
      client_id: document.getElementById("oidc-clientid").value.trim(),
      redirect_uri: document.getElementById("oidc-redirect").value.trim(),
      admin_groups: document.getElementById("oidc-admingrps").value.split(",").map((x) => x.trim()).filter(Boolean),
    },
    oidc_client_secret: document.getElementById("oidc-secret").value || null,
  };
}

async function loadAdminQuarantine() {
  const list = await api("/api/admin/quarantine");
  document.getElementById("quarantine-tbody").innerHTML = list.map((q) => `
    <tr>
      <td class="small">${fmtDate(q.created_at)}</td>
      <td>${esc(q.username)}</td>
      <td class="mono small">${esc(q.usb_serial)}</td>
      <td class="mono small">${esc(q.original_path)}</td>
      <td class="text-err">${esc(q.threat_name)}</td>
      <td>${esc(q.detected_by)}</td>
      <td class="mono small">${esc(q.sha256.slice(0, 14))}…</td>
      <td><span class="badge ${q.status === "quarantined" ? "badge-err" : "badge-info"}">${esc(q.status)}</span></td>
      <td>${q.status === "quarantined" ? `<button class="btn btn-danger btn-xs purge-q-btn" data-id="${q.id}">امحاء امن</button>` : "-"}</td>
    </tr>
  `).join("") || `<tr><td colspan="9" class="muted">موردی در قرنطینه وجود ندارد.</td></tr>`;

  document.querySelectorAll(".purge-q-btn").forEach((b) => {
    b.addEventListener("click", async () => {
      if (!confirm("فایل قرنطینه‌شده برای همیشه امحاء شود؟")) return;
      try { await api(`/api/admin/quarantine/${b.dataset.id}`, { method: "DELETE" }); toast("فایل امحاء شد", "ok"); loadAdminQuarantine(); }
      catch (err) { toast(err.message, "err"); }
    });
  });
}

async function loadDetailedScanLogs() {
  const status = document.getElementById("scanlog-status-filter")?.value || "";
  const search = document.getElementById("scanlog-search")?.value?.trim() || "";
  const params = new URLSearchParams({ limit: "200" });
  if (status) params.set("status", status);
  if (search) params.set("search", search);

  const logs = await api(`/api/admin/scan-logs?${params.toString()}`);
  const tbody = document.getElementById("scanlogs-tbody");
  tbody.innerHTML = logs.map((f, idx) => {
    const cls = f.status === "clean" ? "badge-ok" : f.status === "skipped_junk" ? "badge-info" : f.status === "blocked_policy" ? "badge-warn" : "badge-err";
    const enginesHtml = (f.scan_results || []).map((r) => {
      const rCls = r.verdict === "clean" ? "badge-ok" : r.verdict === "skipped_oversize" ? "badge-info" : "badge-err";
      return `<span class="badge ${rCls}">${esc(r.engine_name)}: ${esc(r.verdict)}${r.threat_name ? ` (${esc(r.threat_name)})` : ""} [${r.duration_ms}ms]</span>`;
    }).join(" ") || `<span class="small muted">${esc(f.reason)}</span>`;

    return `
      <tr>
        <td class="small">${fmtDate(f.processed_at)}</td>
        <td class="small"><strong>${esc(f.username)}</strong><div class="muted">${esc(f.project_name)}</div></td>
        <td class="mono small">${esc(f.relative_path)}</td>
        <td class="mono small">${fmtBytes(f.size_bytes)}<div class="muted">${esc(f.detected_mime || "-")}</div></td>
        <td><span class="badge ${cls}">${esc(f.status)}</span></td>
        <td>${enginesHtml}</td>
        <td><button class="btn btn-outline btn-xs view-scanlog-btn" data-idx="${idx}">جزئیات</button></td>
      </tr>
    `;
  }).join("") || `<tr><td colspan="7" class="muted">گزارش اسکنی ثبت نشده است.</td></tr>`;

  tbody.querySelectorAll(".view-scanlog-btn").forEach((b) => {
    b.addEventListener("click", () => {
      const f = logs[Number(b.dataset.idx)];
      openModal(`جزئیات اسکن فایل — ${f.relative_path}`, `
        <div class="small" style="margin-bottom:10px">
          <div><strong>شناسه انتقال:</strong> <span class="mono">${esc(f.session_id)}</span> (${esc(f.session_status)})</div>
          <div><strong>اپراتور:</strong> ${esc(f.username)} | <strong>پروژه:</strong> ${esc(f.project_name)} | <strong>مقصد:</strong> ${esc(f.destination_name)}</div>
          <div><strong>سریال USB:</strong> <span class="mono">${esc(f.usb_serial || "-")}</span></div>
          <div><strong>SHA-256:</strong> <span class="mono">${esc(f.sha256 || "-")}</span></div>
          <div><strong>MIME واقعی:</strong> <span class="mono">${esc(f.detected_mime || "-")}</span> | <strong>دلیل:</strong> ${esc(f.reason)}</div>
        </div>
        <h4>نتایج کامل موتورهای آنتی‌ویروس:</h4>
        <pre class="pre-json">${esc(JSON.stringify(f.scan_results || [], null, 2))}</pre>
      `);
    });
  });
}

async function loadAuditTrailTable() {
  const sev = document.getElementById("audit-sev-filter")?.value || "";
  const search = document.getElementById("audit-search")?.value?.trim() || "";
  const params = new URLSearchParams({ limit: "150" });
  if (sev) params.set("severity", sev);
  if (search) params.set("search", search);

  const logs = await api(`/api/admin/audit-logs?${params.toString()}`);
  const tbody = document.getElementById("audit-tbody");
  tbody.innerHTML = logs.map((l, idx) => {
    const cls = l.severity === "CRITICAL" ? "badge-err" : l.severity === "WARNING" ? "badge-warn" : "badge-info";
    return `
      <tr>
        <td class="small">${fmtDate(l.timestamp)}</td>
        <td><span class="badge ${cls}">${esc(l.severity)}</span></td>
        <td class="mono small">${esc(l.actor)}</td>
        <td class="mono small">${esc(l.action)}</td>
        <td class="small">${esc(l.resource_type)} ${esc(l.resource_id)}</td>
        <td><button class="btn btn-outline btn-xs view-audit-btn" data-idx="${idx}">مشاهده جزئیات</button></td>
      </tr>
    `;
  }).join("") || `<tr><td colspan="6" class="muted">رویدادی یافت نشد.</td></tr>`;

  tbody.querySelectorAll(".view-audit-btn").forEach((b) => {
    b.addEventListener("click", () => {
      const l = logs[Number(b.dataset.idx)];
      openModal(`جزئیات رویداد ممیزی — ${l.action}`, `
        <div class="small" style="margin-bottom:10px">
          <div><strong>زمان:</strong> ${fmtDate(l.timestamp)} | <strong>سطح:</strong> ${esc(l.severity)}</div>
          <div><strong>کاربر:</strong> ${esc(l.actor)} | <strong>IP:</strong> <span class="mono">${esc(l.source_ip || "-")}</span></div>
          <div><strong>منبع:</strong> ${esc(l.resource_type)} (${esc(l.resource_id)})</div>
        </div>
        <pre class="pre-json">${esc(JSON.stringify(l.details || {}, null, 2))}</pre>
      `);
    });
  });
}

async function loadAdminAudit() {
  const pol = await api("/api/admin/policy");
  document.getElementById("siem-enabled").checked = pol.siem.enabled;
  document.getElementById("siem-host").value = pol.siem.host || "";
  document.getElementById("siem-port").value = pol.siem.port || 514;
  document.getElementById("siem-proto").value = pol.siem.protocol || "udp";
  await Promise.all([loadDetailedScanLogs(), loadAuditTrailTable()]);
}

/* ---------- Event Listeners ---------- */
document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("lang-toggle").addEventListener("click", () => applyLang(state.lang === "fa" ? "en" : "fa"));
  document.getElementById("modal-close").addEventListener("click", closeModal);

  document.querySelectorAll(".nav-btn").forEach((b) => b.addEventListener("click", () => showView(b.dataset.view)));
  document.querySelectorAll(".side-btn").forEach((b) => b.addEventListener("click", () => loadAdminTab(b.dataset.adminTab)));

  document.getElementById("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const otpEl = document.getElementById("login-otp");
      const res = await fetch("/api/auth/login", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: document.getElementById("login-username").value.trim(),
          password: document.getElementById("login-password").value,
          provider: document.getElementById("login-provider").value,
          otp: otpEl && otpEl.value ? otpEl.value.trim() : null,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        const code = data.detail?.code;
        if (code === "TOTP_REQUIRED" || code === "TOTP_INVALID") {
          document.getElementById("login-otp-group").classList.remove("hidden");
          otpEl.value = "";
          otpEl.focus();
          if (code === "TOTP_REQUIRED") return;
        }
        if (res.status === 429) throw new Error(state.lang === "fa" ? "به‌دلیل تلاش‌های ناموفق، حساب موقتاً قفل شده است." : "Too many failed attempts; try again later.");
        throw new Error(typeof data.detail === "string" ? data.detail : (data.detail?.message || "Login failed"));
      }
      document.getElementById("login-password").value = "";
      if (otpEl) otpEl.value = "";
      const me = await api("/api/auth/me");
      onAuthenticated(me);
    } catch (err) { toast(err.message, "err"); }
  });

  document.getElementById("logout-btn").addEventListener("click", async () => {
    try { await api("/api/auth/logout", { method: "POST", allow401: true }); } catch {}
    resetSessionUi();
    showLogin();
  });

  const pwBtn = document.getElementById("change-pw-btn");
  if (pwBtn) pwBtn.addEventListener("click", () => openPasswordChange(false));

  document.getElementById("refresh-usb-btn").addEventListener("click", loadUsbDevices);
  document.getElementById("usb-up-btn").addEventListener("click", () => {
    const parts = state.currentBrowsePath.split("/").filter(Boolean);
    parts.pop();
    browseUsbPath(parts.join("/"));
  });
  document.getElementById("usb-select-dir-valid-btn").addEventListener("click", () => {
    (state.currentBrowseEntries || []).forEach((item) => {
      if (!item.is_dir && item.allowed && !item.is_junk) state.selectedPaths.add(item.relative_path);
    });
    browseUsbPath(state.currentBrowsePath);
  });
  document.getElementById("usb-clear-sel-btn").addEventListener("click", () => {
    state.selectedPaths.clear();
    browseUsbPath(state.currentBrowsePath);
  });

  document.getElementById("transfer-form").addEventListener("submit", openPreTransferReview);
  document.getElementById("review-back-btn").addEventListener("click", () => {
    document.getElementById("preflight-review-card").classList.add("hidden");
  });
  document.getElementById("review-confirm-btn").addEventListener("click", confirmAndStartTransfer);

  document.getElementById("cancel-tx-btn").addEventListener("click", async () => {
    if (!state.activeTxId) return;
    const btn = document.getElementById("cancel-tx-btn");
    btn.disabled = true;
    btn.textContent = "⏳ در حال لغو و پاکسازی...";
    try {
      await api(`/api/transfers/${encodeURIComponent(state.activeTxId)}/cancel`, { method: "POST" });
      toast("درخواست لغو فوری و Rollback ارسال شد", "info");
    } catch (err) {
      toast(err.message, "err");
      btn.disabled = false;
    }
  });

  document.getElementById("refresh-history-btn").addEventListener("click", loadHistory);
  document.getElementById("open-add-scanner-btn").addEventListener("click", openAddScannerModal);
  document.getElementById("open-add-dest-btn").addEventListener("click", openAddDestModal);
  document.getElementById("open-add-role-btn").addEventListener("click", () => openRoleModal(null));

  document.getElementById("policy-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/api/admin/policy", {
        method: "PUT",
        body: JSON.stringify({
          malware_action: document.getElementById("pol-malware-action").value,
          spoof_action: document.getElementById("pol-spoof-action").value,
          unsupported_action: document.getElementById("pol-unsupported-action").value,
          min_required_engines: Number(document.getElementById("pol-min-engines").value),
          fail_closed_on_av_error: document.getElementById("pol-fail-closed-err").checked,
          fail_closed_on_stale_db: document.getElementById("pol-fail-closed-db").checked,
          verify_ffprobe_media: document.getElementById("pol-ffprobe").checked,
          verify_end_to_end_sha256: document.getElementById("pol-sha256").checked,
          allowed_extensions: document.getElementById("pol-extensions").value.split(/[,\s]+/).map((x) => x.trim().toLowerCase().replace(/^\./, "")).filter(Boolean),
          junk_patterns: document.getElementById("pol-junk").value.split("\n").map((x) => x.trim()).filter(Boolean),
        }),
      });
      toast("سیاست امنیتی ذخیره شد", "ok");
    } catch (err) { toast(err.message, "err"); }
  });

  document.getElementById("auth-config-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/api/auth/config", { method: "PUT", body: JSON.stringify(collectAuthPayload()) });
      toast("تنظیمات احراز هویت ذخیره شد", "ok");
    } catch (err) { toast(err.message, "err"); }
  });

  document.getElementById("test-ldap-btn").addEventListener("click", async () => {
    const p = collectAuthPayload();
    try {
      const r = await api("/api/auth/test-ldap", { method: "POST", body: JSON.stringify({ ldap: p.ldap, bind_password: p.ldap_bind_password }) });
      toast(r.message, r.ok ? "ok" : "err");
    } catch (err) { toast(err.message, "err"); }
  });

  document.getElementById("test-oidc-btn").addEventListener("click", async () => {
    const p = collectAuthPayload();
    try {
      const r = await api("/api/auth/test-oidc", { method: "POST", body: JSON.stringify({ oidc: p.oidc }) });
      toast(r.message, r.ok ? "ok" : "err");
    } catch (err) { toast(err.message, "err"); }
  });

  document.getElementById("open-add-user-btn").addEventListener("click", () => {
    const roleOpts = (state.roles || [{ name: "user", display_name: "اپراتور" }, { name: "admin", display_name: "ادمین" }])
      .map((r) => `<option value="${esc(r.name)}">${esc(r.display_name)} (${esc(r.name)})</option>`).join("");
    openModal("ایجاد کاربر محلی جدید", `
      <form id="add-user-form" class="form-stack">
        <div class="form-group"><label>نام کاربری</label><input id="nu-user" required /></div>
        <div class="form-group"><label>نام نمایشی</label><input id="nu-name" /></div>
        <div class="form-group"><label>رمز عبور (حداقل ۶ کاراکتر)</label><input type="password" id="nu-pass" required minlength="6" /></div>
        <div class="form-group"><label>نقش (همراه با محدودیت‌های حجم/فایل آن نقش)</label><select id="nu-role">${roleOpts}</select></div>
        <button type="submit" class="btn btn-primary">ایجاد کاربر</button>
      </form>
    `);
    document.getElementById("add-user-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await api("/api/auth/users", {
          method: "POST",
          body: JSON.stringify({
            username: document.getElementById("nu-user").value.trim(),
            display_name: document.getElementById("nu-name").value.trim(),
            password: document.getElementById("nu-pass").value,
            role: document.getElementById("nu-role").value,
          }),
        });
        closeModal();
        toast("کاربر جدید ایجاد شد", "ok");
        loadAdminAuth();
      } catch (err) { toast(err.message, "err"); }
    });
  });

  document.getElementById("siem-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/api/admin/siem", {
        method: "PUT",
        body: JSON.stringify({
          enabled: document.getElementById("siem-enabled").checked,
          host: document.getElementById("siem-host").value.trim(),
          port: Number(document.getElementById("siem-port").value),
          protocol: document.getElementById("siem-proto").value,
        }),
      });
      toast("تنظیمات SIEM ذخیره شد", "ok");
    } catch (err) { toast(err.message, "err"); }
  });

  document.getElementById("refresh-quarantine-btn").addEventListener("click", loadAdminQuarantine);
  document.getElementById("refresh-scanlogs-btn").addEventListener("click", loadDetailedScanLogs);
  document.getElementById("scanlog-apply-btn").addEventListener("click", loadDetailedScanLogs);
  document.getElementById("refresh-audit-btn").addEventListener("click", loadAuditTrailTable);
  document.getElementById("audit-apply-btn").addEventListener("click", loadAuditTrailTable);

  bootstrapSession();
});
