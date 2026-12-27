/* Kiosk-MAV display helpers (loaded on every page).
 *  - "service unavailable" overlay that polls /api/health and reloads when the backend is back (always)
 *  - no context menu / drag-out / browser shortcuts on the kiosk display (?kiosk=1)
 *  - touch mode: bigger targets + built-in on-screen keyboard (Persian + English), switched at run time
 *    with window.KMTouch.set(on) (top-bar button, Settings > General "start in touch mode", or ?osk=1; ?kiosk=1 alone never turns it on)
 */
(function () {
  "use strict";
  const params = new URLSearchParams(location.search);
  const KIOSK = params.get("kiosk") === "1";
  const OSK = params.get("osk") === "1";

  /* ---------- backend outage overlay (all modes) ----------
   * Only for a server that really does not answer: a failed request is checked against /api/health first, so an
   * error of one action never covers the screen. The page is loaded again when another process answers (a restart or
   * an upgrade); after a mere network break the overlay goes away and the page stays as it was, typed text included. */
  let overlay = null;
  let checking = false;
  let runId = "";
  const origFetch = window.fetch.bind(window);
  const pause = (ms) => new Promise((done) => setTimeout(done, ms));
  function showOutage() {
    if (!overlay) {
      overlay = document.createElement("div");
      overlay.id = "outage-overlay";
      overlay.setAttribute("role", "alert");
      const mark = window.KMOrb ? window.KMOrb.html("breathing", 72, "") : "";
      overlay.innerHTML = '<div class="outage-box">' + mark +
        '<h2>برنامه پاسخ نمی‌دهد؛ چند لحظه صبر کنید…</h2><p>The service is not answering. Please wait.</p></div>';
      document.body.appendChild(overlay);
      if (window.KMOrb) window.KMOrb.scan(overlay);
    }
    overlay.classList.remove("hidden");
  }
  async function answers() {
    const stop = new AbortController();
    const timer = setTimeout(() => stop.abort(), 8000);
    try {
      const r = await origFetch("/api/health", { cache: "no-store", signal: stop.signal });
      // our own answer (also "not healthy") is JSON; nginx answers with a page of its own while the service is down
      if (!(r.headers.get("content-type") || "").includes("json")) return null;
      return r.headers.get("x-kiosk-mav-run") || "?";
    } catch (e) { return null; } finally { clearTimeout(timer); }
  }
  async function checkOutage() {
    if (checking) return;
    checking = true;
    try {
      for (let failed = 0; ; ) {
        const run = await answers();
        if (run) {
          if (runId && run !== runId && overlay && !overlay.classList.contains("hidden")) { location.reload(); return; }
          runId = run;
          if (overlay) overlay.classList.add("hidden");
          return;
        }
        if (++failed >= 2) showOutage();
        await pause(failed < 2 ? 1000 : 3000);
      }
    } finally { checking = false; }
  }
  window.fetch = async function (...args) {
    const ours = String(args[0]).startsWith("/api/");
    try {
      const res = await origFetch(...args);
      if (ours) {
        const run = res.headers.get("x-kiosk-mav-run");
        if (run && !runId) runId = run;
        if (res.status === 502 || res.status === 503 || res.status === 504) checkOutage();
      }
      return res;
    } catch (err) {
      if (ours && err.name !== "AbortError") checkOutage();
      throw err;
    }
  };

  if (KIOSK) {
    document.addEventListener("contextmenu", (e) => e.preventDefault());
    document.addEventListener("dragstart", (e) => e.preventDefault());
    document.addEventListener("keydown", (e) => {
      // Browser shortcuts that make no sense on the kiosk (most are also blocked by managed policy).
      const k = e.key.toLowerCase();
      if ((e.ctrlKey && ["p", "s", "o", "u", "n", "t", "h", "j", "f"].includes(k)) || k === "f1" || k === "f11" || k === "f12" ||
          (e.ctrlKey && e.shiftKey && ["i", "j", "c", "n", "delete"].includes(k)) ||
          (e.shiftKey && k === "escape")) {
        e.preventDefault();
      }
    }, true);
  }


  /* ---------- on-screen keyboard (built on first use of touch mode) ---------- */
  let oskOn = false;
  let oskBuilt = false;
  let hideKb = () => {};
  const ZWNJ = "\u200c";
  const LAYOUTS = {
    en: ["1234567890-", "qwertyuiop", "asdfghjkl@", "zxcvbnm._/"],
    fa: ["۱۲۳۴۵۶۷۸۹۰-", "ضصثقفغعهخحجچ", "شسیبلاتنمکگ", "ظطزژرذدپوئآء"],
    sym: ["1234567890", "!@#$%^&*()", "-_=+[]{}\\|", ";:'\"`~<>/?,."],
    symfa: ["۱۲۳۴۵۶۷۸۹۰", "؟!،؛:.«»()", "ءأإؤةيكـ٪٫٬", "@#$%&*+=/-_"],
    num: ["123", "456", "789", "-0."],
  };
  const PW_ROW = "!@#$%^&*+=?";
  const KEY_NAMES = { shift: ["حروف بزرگ", "Shift"], lang: ["زبان صفحه‌کلید", "Keyboard language"], sym: ["نمادها", "Symbols"],
    zwnj: ["نیم‌فاصله", "Half space"], space: ["فاصله", "Space"], back: ["پاک کردن", "Backspace"], enter: ["بعدی", "Enter"], hide: ["بستن صفحه‌کلید", "Hide the keyboard"] };
  const escKey = (c) => c.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");
  function buildOsk() {
    oskBuilt = true;
    let lang = "fa";
    let sym = false;
    let shift = 0;  // 1 = the next letter, 2 = until switched off
    let target = null;
    let swapped = "";  // the field's own type while the keyboard writes in it
    let repeat = 0;
    const kb = document.createElement("div");
    kb.id = "osk";
    kb.className = "hidden";
    document.body.appendChild(kb);

    function isTextField(el) {
      if (!el || el.readOnly || el.disabled) return false;
      if (el.tagName === "TEXTAREA") return !el.closest(".xterm");
      if (el.tagName !== "INPUT") return false;
      return ["text", "password", "search", "email", "number", "url", "tel", ""].includes((el.type || "").toLowerCase());
    }
    const isNumber = () => Boolean(target) && (swapped === "number" || target.inputMode === "numeric" || target.inputMode === "decimal");
    const isSecret = () => Boolean(target) && (target.type === "password" || target.hasAttribute("data-secret"));
    /* A number or e-mail field has no text cursor for scripts (setRangeText throws), so it is a text field while this
       keyboard writes in it and gets its own type back when it loses the focus or its form is sent. */
    function take(el) {
      target = el;
      swapped = "";
      if (el.type === "number" || el.type === "email") {
        swapped = el.type;
        el.type = "text";
        const end = el.value.length;
        el.setSelectionRange(end, end);
      }
    }
    function giveBack() {
      if (target && swapped) target.type = swapped;
      swapped = "";
      target = null;
    }
    const key = (act, face, cls = "osk-wide", on = false) => `<button type="button" tabindex="-1" class="osk-key ${cls}${on ? " on" : ""}" data-act="${act}" ` +
      `aria-label="${KEY_NAMES[act][document.documentElement.lang === "en" ? 1 : 0]}">${face}</button>`;
    const chars = (row) => '<div class="osk-row">' + Array.from(row).map((ch) => {
      const c = shift && lang === "en" && !sym ? ch.toUpperCase() : ch;
      return `<button type="button" tabindex="-1" class="osk-key" data-ch="${escKey(c)}">${escKey(c)}</button>`;
    }).join("") + "</div>";
    function render() {
      if (isNumber()) {
        kb.innerHTML = '<div class="osk-pad">' + LAYOUTS.num.map(chars).join("") + "</div>" +
          '<div class="osk-row">' + key("back", "⌫") + key("enter", "↵") + key("hide", "⌨✕") + "</div>";
        return;
      }
      const rows = (sym ? LAYOUTS[lang === "fa" ? "symfa" : "sym"] : LAYOUTS[lang]).map(chars);
      if (isSecret() && !sym) rows.unshift(chars(PW_ROW));
      kb.innerHTML = rows.join("") + '<div class="osk-row">' +
        (lang === "en" && !sym ? key("shift", shift === 2 ? "⇪" : "⇧", "osk-wide", shift > 0) : "") +
        key("sym", sym ? (lang === "fa" ? "الف‌ب" : "ABC") : "?!#", "osk-wide", sym) +
        key("lang", lang === "fa" ? "EN" : "فا") +
        key("space", "␣", "osk-space") +
        (lang === "fa" ? key("zwnj", "نیم‌فاصله") : "") +
        key("back", "⌫") + key("enter", "↵") + key("hide", "⌨✕") + "</div>";
    }
    function put(text, from, to) {
      const room = target.maxLength >= 0 ? target.maxLength - (target.value.length - (to - from)) : Infinity;
      if (text.length > room) return;
      target.setRangeText(text, from, to, "end");
      target.dispatchEvent(new Event("input", { bubbles: true }));
    }
    const insert = (text) => put(text, target.selectionStart, target.selectionEnd);
    function erase() {
      const from = target.selectionStart, to = target.selectionEnd;
      if (from !== to) return put("", from, to);
      if (from > 0) put("", from - (/[\udc00-\udfff]/.test(target.value[from - 1]) ? 2 : 1), from);
    }
    function close() {
      stopRepeat();
      giveBack();
      kb.classList.add("hidden");
      document.body.classList.remove("osk-open");
    }
    function enter() {
      if (target.tagName === "TEXTAREA") return insert("\n");
      const field = target;
      const form = field.form;
      // Enter moves to the next empty field first (user name -> password), then submits.
      const fields = form ? Array.from(form.elements).filter((el) => isTextField(el) && el.offsetParent !== null) : [];
      const next = fields.slice(fields.indexOf(field) + 1).find((el) => !el.value);
      if (next) return next.focus();
      field.dispatchEvent(new Event("change", { bubbles: true }));
      if (form) { giveBack(); form.requestSubmit(); if (document.activeElement === field && isTextField(field)) take(field); return undefined; }
      // fields outside a form listen for the Enter key itself
      const open = field.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true }));
      if (open && document.activeElement === field) field.blur();
      return undefined;
    }
    function stopRepeat() { clearTimeout(repeat); repeat = 0; }
    // keep the focus in the field; a held backspace goes on erasing
    kb.addEventListener("pointerdown", (e) => {
      e.preventDefault();
      if (!target || !e.target.closest('[data-act="back"]')) return;
      const again = () => { if (!target) return; erase(); repeat = setTimeout(again, 70); };
      stopRepeat();
      repeat = setTimeout(again, 450);
    });
    kb.addEventListener("mousedown", (e) => e.preventDefault());
    for (const ev of ["pointerup", "pointercancel", "pointerleave"]) kb.addEventListener(ev, stopRepeat);
    kb.addEventListener("click", (e) => {
      const b = e.target.closest(".osk-key");
      if (!b || !target) return;
      const act = b.dataset.act;
      if (b.dataset.ch) {
        insert(b.dataset.ch);
        if (shift === 1) { shift = 0; render(); }
      } else if (act === "space") insert(" ");
      else if (act === "zwnj") insert(ZWNJ);
      else if (act === "back") erase();
      else if (act === "enter") enter();
      else if (act === "shift") { shift = (shift + 1) % 3; render(); }
      else if (act === "sym") { sym = !sym; render(); }
      else if (act === "lang") { lang = lang === "fa" ? "en" : "fa"; shift = 0; render(); }
      else if (act === "hide") close();
    });
    function open(el) {
      if (el !== target) {
        giveBack();
        take(el);
        const latin = isSecret() || swapped === "email" || el.type === "url" || el.classList.contains("ltr") ||
          /username|one-time-code/.test(el.autocomplete || "");
        lang = latin || document.documentElement.lang === "en" ? "en" : "fa";
        sym = false;
        shift = 0;
      }
      render();
      kb.classList.remove("hidden");
      document.body.classList.add("osk-open");
      document.documentElement.style.setProperty("--osk-h", kb.offsetHeight + "px");
      setTimeout(() => { if (target === el) el.scrollIntoView({ block: "center", behavior: "smooth" }); }, 50);
    }
    document.addEventListener("focusin", (e) => { if (oskOn && isTextField(e.target)) open(e.target); });
    // a tap on the field that already has the focus brings a closed keyboard back
    document.addEventListener("click", (e) => { if (oskOn && isTextField(e.target) && e.target !== target && document.activeElement === e.target) open(e.target); });
    document.addEventListener("submit", () => {
      if (!target || !swapped) return;
      const el = target;
      giveBack();
      setTimeout(() => { if (oskOn && document.activeElement === el && isTextField(el)) take(el); });
    }, true);
    document.addEventListener("focusout", (e) => {
      if (e.target !== target) return;
      setTimeout(() => { if (target === e.target && document.activeElement !== target) close(); }, 150);
    });
    hideKb = close;
  }

  /* ---------- touch mode: bigger targets + on-screen keyboard, same screens (docs/DESIGN-LANGUAGE.md) ---------- */
  function setTouch(on) {
    document.documentElement.classList.toggle("kiosk-display", Boolean(on));
    oskOn = Boolean(on);
    if (on && !oskBuilt) buildOsk();
    if (!on) hideKb();
    document.dispatchEvent(new CustomEvent("km-touch", { detail: { on: Boolean(on) } }));
  }
  window.KMTouch = { set: setTouch, get on() { return document.documentElement.classList.contains("kiosk-display"); } };
  if (OSK) setTouch(true);  // ?kiosk=1 only locks the display; the keyboard needs a touch screen (?osk=1)
})();
