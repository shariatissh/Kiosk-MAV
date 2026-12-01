/* Kiosk-MAV Offline Enterprise SPA (Bilingual FA/EN + Kiosk + No-Code Admin Panel) */

const state = {
  lang: "fa",
  token: localStorage.getItem("kiosk_mav_token") || "",
  user: null,
  selectedUsbId: null,
  currentBrowsePath: "",
  selectedPaths: new Set(),
  activeTxId: null,
  ws: null,
  presets: [],
  drivers: [],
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
    select_files: "انتخاب فایل‌ها/پوشه‌ها (اختیاری — خالی = کل درایو):",
    project_name: "نام پروژه / رویداد (جهت پوشه‌بندی در آرشیو)",
    destination: "مقصد خروجی (Staging Server)",
    start_scan_transfer: "🚀 شروع اسکن اجباری و انتقال امن",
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
    select_files: "Select Folders/Files (Optional — empty = entire drive):",
    project_name: "Project / Shoot Name",
    destination: "Staging Destination",
    start_scan_transfer: "🚀 Start Mandatory Multi-AV Scan & Transfer",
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

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (m) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[m]));
}

async function api(url, opts = {}) {
  const headers = Object.assign({ "Content-Type": "application/json" }, opts.headers || {});
  if (state.token) headers["Authorization"] = `Bearer ${state.token}`;
  const res = await fetch(url, Object.assign({}, opts, { headers }));
  if (res.status === 401) {
    state.token = "";
    localStorage.removeItem("kiosk_mav_token");
    showLogin();
    throw new Error("Session expired");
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
  showView("login");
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
  document.getElementById("main-nav").classList.remove("hidden");
  document.getElementById("user-pill").classList.remove("hidden");
  document.getElementById("user-display").textContent = `${user.display_name || user.username} (${user.provider})`;
  document.getElementById("user-role-badge").textContent = user.role.toUpperCase();
  document.getElementById("nav-admin-btn").classList.toggle("hidden", user.role !== "admin");
  showView("kiosk");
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
          <button type="button" class="btn btn-outline btn-xs browse-usb-btn" data-usb-id="${esc(d.id)}">📂 مرور</button>
          <button type="button" class="btn btn-ghost btn-xs eject-usb-btn" data-usb-id="${esc(d.id)}">⏏ خارج‌سازی امن</button>
        </div>
      </div>
    `).join("");

    listEl.querySelectorAll(".usb-item").forEach((el) => {
      el.addEventListener("click", (e) => {
        if (e.target.closest("button")) return;
        selectUsb(el.dataset.usbId);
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
  state.selectedUsbId = deviceId;
  state.selectedPaths.clear();
  state.currentBrowsePath = "";
  document.querySelectorAll(".usb-item").forEach((el) => {
    el.classList.toggle("selected", el.dataset.usbId === deviceId);
  });
  if (openBrowser) {
    document.getElementById("usb-browser-box").classList.remove("hidden");
    await browseUsbPath("");
  }
}

async function browseUsbPath(path) {
  if (!state.selectedUsbId) return;
  try {
    const data = await api(`/api/usb/devices/${encodeURIComponent(state.selectedUsbId)}/browse?path=${encodeURIComponent(path)}`);
    state.currentBrowsePath = data.current_path || "";
    document.getElementById("usb-current-path").textContent = "/" + state.currentBrowsePath;
    const container = document.getElementById("usb-entries");
    if (!data.entries.length) {
      container.innerHTML = `<div class="browser-row muted">پوشه خالی است</div>`;
    } else {
      container.innerHTML = data.entries.map((item) => {
        const checked = state.selectedPaths.has(item.relative_path) ? "checked" : "";
        const disallowed = !item.is_dir && item.allowed === false;
        const badge = item.is_dir
          ? ""
          : item.is_junk
            ? `<span class="badge badge-info">سیستمی</span>`
            : disallowed
              ? `<span class="badge badge-err">⛔ غیرمجاز</span>`
              : `<span class="badge badge-ok">مجاز</span>`;
        return `
          <div class="browser-row" style="${disallowed ? "opacity:0.65" : ""}">
            <div class="browser-name">
              <input type="checkbox" class="path-cb" data-path="${esc(item.relative_path)}" ${checked} ${disallowed ? "disabled" : ""} />
              <span class="${item.is_dir ? "dir-link" : ""}" data-dir="${esc(item.relative_path)}">
                ${item.is_dir ? "📁" : "📄"} ${esc(item.name)}
              </span>
              ${badge}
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
  el.textContent = state.selectedPaths.size
    ? `موارد انتخاب‌شده (${state.selectedPaths.size}): ${Array.from(state.selectedPaths).join(", ")}`
    : "همه فایل‌های موجود روی درایو USB اسکن و منتقل می‌شوند.";
}

async function ejectUsb(deviceId) {
  try {
    const res = await api(`/api/usb/devices/${encodeURIComponent(deviceId)}/eject`, { method: "POST" });
    toast(res.message || "USB Ejected", "ok");
    if (state.selectedUsbId === deviceId) state.selectedUsbId = null;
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
      sel.innerHTML = `<option value="">-- هیچ مقصدی تعریف نشده (از پنل ادمین اضافه کنید) --</option>`;
      return;
    }
    sel.innerHTML = dests.map((d) =>
      `<option value="${d.id}" ${d.is_default ? "selected" : ""}>${esc(d.name)} [${d.driver.toUpperCase()}]</option>`
    ).join("");
  } catch (err) {
    toast(err.message, "err");
  }
}

async function startTransfer(e) {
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
  try {
    const tx = await api("/api/transfers/start", {
      method: "POST",
      body: JSON.stringify({
        device_id: state.selectedUsbId,
        destination_id: destId,
        project_name: project,
        selected_paths: Array.from(state.selectedPaths),
      }),
    });
    state.activeTxId = tx.id;
    showLiveProgress(tx.id);
  } catch (err) {
    if (err.payload && (err.payload.code === "PREFLIGHT_SPOOFED" || err.payload.code === "PREFLIGHT_BLOCKED")) {
      const spoofRows = (err.payload.spoofed_files || []).map((f) =>
        `<tr><td class="mono small">${esc(f.path)}</td><td><span class="badge badge-err">تغییر نام جعلی</span></td><td class="small text-err">${esc(f.reason)}</td></tr>`
      ).join("");
      const blockRows = (err.payload.blocked_files || []).map((f) =>
        `<tr><td class="mono small">${esc(f.path)}</td><td><span class="badge badge-warn">فرمت غیرمجاز</span></td><td class="small">${esc(f.reason)}</td></tr>`
      ).join("");
      openModal("⛔ انتقال پیش از اسکن متوقف شد", `
        <div class="status-banner err">${esc(err.payload.message)}</div>
        <p class="small muted">بررسی آنی هدر فایل‌ها (پیش از کپی و اسکن آنتی‌ویروس) موارد غیرمجاز زیر را شناسایی کرد. لطفاً از بخش «مرور USB» فقط فایل‌ها یا پوشه‌های مجاز عکس/فیلم را انتخاب کنید:</p>
        <div class="table-wrap">
          <table class="data-table">
            <thead><tr><th>فایل</th><th>نوع خطا</th><th>توضیح</th></tr></thead>
            <tbody>${spoofRows}${blockRows}</tbody>
          </table>
        </div>
      `);
    } else {
      toast(err.message, "err");
    }
  }
}

function showLiveProgress(sessionId) {
  const card = document.getElementById("live-progress-card");
  card.classList.remove("hidden");
  document.getElementById("live-tx-id").textContent = sessionId;
  document.getElementById("live-log").innerHTML = "";
  document.getElementById("live-dest-box").classList.add("hidden");

  if (state.ws) { try { state.ws.close(); } catch {} }
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  const wsUrl = `${proto}//${location.host}/api/transfers/ws/${encodeURIComponent(sessionId)}?token=${encodeURIComponent(state.token)}`;
  const ws = new WebSocket(wsUrl);
  state.ws = ws;

  ws.onmessage = (ev) => {
    const p = JSON.parse(ev.data);
    if (p.type === "heartbeat") return;
    renderLiveProgress(p);
  };
  ws.onerror = () => { pollTransferFallback(sessionId); };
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
    if (tx.status === "pending" || tx.status === "running") {
      setTimeout(() => pollTransferFallback(sessionId), 1200);
    }
  } catch {}
}

function renderLiveProgress(p) {
  const pct = p.total_files > 0 ? Math.min(100, Math.round((p.processed_files / p.total_files) * 100)) : 0;
  document.getElementById("live-progress-bar").style.width = `${p.status === "completed" ? 100 : pct}%`;
  document.getElementById("live-pct").textContent = `${p.status === "completed" ? 100 : pct}% (${p.processed_files}/${p.total_files})`;
  document.getElementById("live-speed").textContent = `${p.speed_mbps || 0} MB/s`;
  document.getElementById("live-eta").textContent = `ETA: ${p.eta_seconds || 0}s`;

  document.getElementById("stat-clean").textContent = p.clean_files ?? 0;
  document.getElementById("stat-junk").textContent = p.skipped_junk_files ?? 0;
  document.getElementById("stat-blocked").textContent = p.blocked_policy_files ?? 0;
  document.getElementById("stat-infected").textContent = p.infected_files ?? 0;

  const badge = document.getElementById("live-status-badge");
  badge.textContent = (p.status || "").toUpperCase();
  badge.className = "badge " + (
    p.status === "completed" ? "badge-ok"
      : (p.status === "running" || p.status === "pending") ? "badge-info" : "badge-err"
  );

  const msgEl = document.getElementById("live-message");
  msgEl.textContent = p.message || "";
  msgEl.className = "status-banner " + (
    p.status === "completed" ? "ok"
      : (p.status === "aborted_malware" || p.status === "aborted_spoof" || p.status === "failed") ? "err" : ""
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
          <td class="small muted">${new Date(t.started_at).toLocaleString()}</td>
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
    const rows = (tx.files || []).map((f) => `
      <tr>
        <td class="mono small">${esc(f.relative_path)}</td>
        <td><span class="badge ${f.status === "clean" ? "badge-ok" : f.status === "skipped_junk" ? "badge-info" : "badge-err"}">${esc(f.status)}</span></td>
        <td class="mono small">${esc((f.sha256 || "").slice(0, 16))}…</td>
        <td class="small">${esc(f.reason)}</td>
      </tr>
    `).join("");
    openModal(`جزئیات انتقال ${tx.id}`, `
      <div class="small" style="margin-bottom:12px">
        <div><strong>مسیر مقصد:</strong> <span class="mono">${esc(tx.destination_path)}</span></div>
        <div><strong>دستگاه USB:</strong> ${esc(tx.usb_vendor)} ${esc(tx.usb_model)} (S/N: ${esc(tx.usb_serial)})</div>
        <div><strong>پیام وضعیت:</strong> ${esc(tx.status_message)}</div>
      </div>
      <div class="table-wrap"><table class="data-table"><thead><tr><th>فایل</th><th>وضعیت</th><th>SHA-256</th><th>توضیح</th></tr></thead><tbody>${rows}</tbody></table></div>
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
  `;
}

/* ---- No-Code AV Engines Manager ---- */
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
            سقف حجم: ${e.max_file_size_mb ? e.max_file_size_mb + " MB" : "نامحدود"} | تایم‌اوت: ${e.timeout_seconds}s
            ${e.last_db_version ? ` | DB: <span class="mono">${esc(e.last_db_version)}</span>` : ""}
          </div>
          <div class="small muted">${esc(e.last_health_message || "")}</div>
        </div>
        <div class="row-gap">
          <button class="btn btn-ok btn-sm selftest-engine-btn" data-id="${e.id}">🧪 تست EICAR</button>
          <button class="btn btn-outline btn-sm toggle-engine-btn" data-id="${e.id}" data-enabled="${e.enabled}">${e.enabled ? "غیرفعال‌سازی" : "فعال‌سازی"}</button>
          <button class="btn btn-danger btn-sm del-engine-btn" data-id="${e.id}" data-name="${esc(e.name)}">حذف</button>
        </div>
      </div>
    `;
  }).join("");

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
      toast("آنتی‌ویروس جدید اضافه شد. پیشنهاد می‌شود اکنون «تست EICAR» را اجرا کنید.", "ok");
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
      toast("مقصد ذخیره شد. می‌توانید با دکمه «تست نوشتن» آن را بررسی کنید.", "ok");
      loadAdminDestinations();
    } catch (err) { toast(err.message, "err"); }
  });
}

/* ---- Policy, Auth, Quarantine, Audit ---- */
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
  const [cfg, users] = await Promise.all([api("/api/auth/config"), api("/api/auth/users")]);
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

  document.getElementById("users-tbody").innerHTML = users.map((u) => `
    <tr>
      <td class="mono">${esc(u.username)}</td>
      <td>${esc(u.display_name)}</td>
      <td><span class="badge ${u.role === "admin" ? "badge-err" : "badge-info"}">${esc(u.role)}</span></td>
      <td>${u.is_active ? "فعال" : "غیرفعال"}</td>
      <td><button class="btn btn-danger btn-xs del-user-btn" data-id="${u.id}" data-name="${esc(u.username)}">حذف</button></td>
    </tr>
  `).join("");
  document.querySelectorAll(".del-user-btn").forEach((b) => {
    b.addEventListener("click", async () => {
      if (!confirm(`کاربر ${b.dataset.name} حذف شود؟`)) return;
      try { await api(`/api/auth/users/${b.dataset.id}`, { method: "DELETE" }); toast("حذف شد", "ok"); loadAdminAuth(); }
      catch (err) { toast(err.message, "err"); }
    });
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
      <td class="small">${new Date(q.created_at).toLocaleString()}</td>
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

async function loadAdminAudit() {
  const [pol, logs] = await Promise.all([api("/api/admin/policy"), api("/api/admin/audit-logs?limit=150")]);
  document.getElementById("siem-enabled").checked = pol.siem.enabled;
  document.getElementById("siem-host").value = pol.siem.host || "";
  document.getElementById("siem-port").value = pol.siem.port || 514;
  document.getElementById("siem-proto").value = pol.siem.protocol || "udp";

  document.getElementById("audit-tbody").innerHTML = logs.map((l) => {
    const cls = l.severity === "CRITICAL" ? "badge-err" : l.severity === "WARNING" ? "badge-warn" : "badge-info";
    return `
      <tr>
        <td class="small">${new Date(l.timestamp).toLocaleString()}</td>
        <td><span class="badge ${cls}">${esc(l.severity)}</span></td>
        <td class="mono small">${esc(l.actor)}</td>
        <td class="mono small">${esc(l.action)}</td>
        <td class="small">${esc(l.resource_type)} ${esc(l.resource_id)}</td>
        <td class="mono small">${esc(JSON.stringify(l.details).slice(0, 140))}</td>
      </tr>
    `;
  }).join("");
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
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: document.getElementById("login-username").value.trim(),
          password: document.getElementById("login-password").value,
          provider: document.getElementById("login-provider").value,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Login failed");
      state.token = data.access_token;
      localStorage.setItem("kiosk_mav_token", state.token);
      onAuthenticated(data.user);
    } catch (err) { toast(err.message, "err"); }
  });

  document.getElementById("logout-btn").addEventListener("click", async () => {
    try { await api("/api/auth/logout", { method: "POST" }); } catch {}
    state.token = "";
    localStorage.removeItem("kiosk_mav_token");
    showLogin();
  });

  document.getElementById("refresh-usb-btn").addEventListener("click", loadUsbDevices);
  document.getElementById("usb-up-btn").addEventListener("click", () => {
    const parts = state.currentBrowsePath.split("/").filter(Boolean);
    parts.pop();
    browseUsbPath(parts.join("/"));
  });
  document.getElementById("transfer-form").addEventListener("submit", startTransfer);
  document.getElementById("cancel-tx-btn").addEventListener("click", async () => {
    if (!state.activeTxId) return;
    await api(`/api/transfers/${encodeURIComponent(state.activeTxId)}/cancel`, { method: "POST" });
    toast("درخواست لغو ارسال شد", "info");
  });
  document.getElementById("refresh-history-btn").addEventListener("click", loadHistory);

  document.getElementById("open-add-scanner-btn").addEventListener("click", openAddScannerModal);
  document.getElementById("open-add-dest-btn").addEventListener("click", openAddDestModal);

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
    openModal("ایجاد کاربر محلی جدید", `
      <form id="add-user-form" class="form-stack">
        <div class="form-group"><label>نام کاربری</label><input id="nu-user" required /></div>
        <div class="form-group"><label>نام نمایشی</label><input id="nu-name" /></div>
        <div class="form-group"><label>رمز عبور (حداقل ۶ کاراکتر)</label><input type="password" id="nu-pass" required minlength="6" /></div>
        <div class="form-group"><label>نقش</label><select id="nu-role"><option value="user">اپراتور (User)</option><option value="admin">مدیر سیستم (Admin)</option></select></div>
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
  document.getElementById("refresh-audit-btn").addEventListener("click", loadAdminAudit);

  bootstrapSession();
});
