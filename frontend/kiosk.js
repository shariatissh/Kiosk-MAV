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

  /* ---------- backend outage overlay (all modes) ---------- */
  let overlay = null;
  let polling = false;
  function showOutage() {
    if (!overlay) {
      overlay = document.createElement("div");
      overlay.id = "outage-overlay";
      overlay.setAttribute("role", "alert");
      const mark = window.KMOrb ? window.KMOrb.html("breathing", 72, "") : "";
      overlay.innerHTML = '<div class="outage-box">' + mark +
        '<h2>برنامه دارد دوباره راه می‌افتد؛ چند لحظه صبر کنید…</h2><p>Service is restarting — please wait.</p></div>';
      document.body.appendChild(overlay);
      if (window.KMOrb) window.KMOrb.scan(overlay);
    }
    overlay.classList.remove("hidden");
    if (polling) return;
    polling = true;
    const tick = async () => {
      try {
        const r = await fetch("/api/health", { cache: "no-store" });
        if (r.ok) { location.reload(); return; }
      } catch (e) { /* still down */ }
      setTimeout(tick, 3000);
    };
    setTimeout(tick, 2000);
  }
  const origFetch = window.fetch.bind(window);
  window.fetch = async function (...args) {
    try {
      const res = await origFetch(...args);
      if ((res.status === 502 || res.status === 503 || res.status === 504) && String(args[0]).startsWith("/api/") && !String(args[0]).startsWith("/api/health")) showOutage();
      return res;
    } catch (err) {
      if (String(args[0]).startsWith("/api/")) showOutage();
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
  function buildOsk() {
    oskBuilt = true;
    const LAYOUTS = {
      en: [["1","2","3","4","5","6","7","8","9","0","-"],["q","w","e","r","t","y","u","i","o","p","_"],["a","s","d","f","g","h","j","k","l","@","."],["z","x","c","v","b","n","m",",","/","!","#"]],
      fa: [["۱","۲","۳","۴","۵","۶","۷","۸","۹","۰","-"],["ض","ص","ث","ق","ف","غ","ع","ه","خ","ح","ج"],["ش","س","ی","ب","ل","ا","ت","ن","م","ک","گ"],["ظ","ط","ز","ر","ذ","د","پ","و","چ","ژ","آ"]],
    };
    let lang = document.documentElement.lang === "en" ? "en" : "fa";
    let shift = false;
    let target = null;
    const kb = document.createElement("div");
    kb.id = "osk";
    kb.className = "hidden";
    kb.setAttribute("aria-hidden", "true");
    document.body.appendChild(kb);

    function isTextField(el) {
      if (!el) return false;
      if (el.tagName === "TEXTAREA") return true;
      if (el.tagName !== "INPUT") return false;
      return ["text", "password", "search", "email", "number", "url", "tel", ""].includes((el.type || "").toLowerCase());
    }
    function render() {
      const rows = LAYOUTS[lang].map((row) => '<div class="osk-row">' + row.map((ch) => {
        const c = shift && lang === "en" ? ch.toUpperCase() : ch;
        return `<button type="button" class="osk-key" data-ch="${c}">${c}</button>`;
      }).join("") + "</div>").join("");
      kb.innerHTML = rows + '<div class="osk-row">' +
        `<button type="button" class="osk-key osk-wide" data-act="shift">⇧</button>` +
        `<button type="button" class="osk-key osk-wide" data-act="lang">${lang === "fa" ? "EN" : "فا"}</button>` +
        `<button type="button" class="osk-key osk-space" data-act="space">␣</button>` +
        `<button type="button" class="osk-key osk-wide" data-act="back">⌫</button>` +
        `<button type="button" class="osk-key osk-wide" data-act="enter">↵</button>` +
        `<button type="button" class="osk-key osk-wide" data-act="hide">⌨✕</button></div>`;
    }
    function insert(text) {
      if (!target) return;
      const start = target.selectionStart ?? target.value.length;
      const end = target.selectionEnd ?? target.value.length;
      target.setRangeText(text, start, end, "end");
      target.dispatchEvent(new Event("input", { bubbles: true }));
    }
    kb.addEventListener("pointerdown", (e) => e.preventDefault()); // keep focus in the field
    kb.addEventListener("click", (e) => {
      const b = e.target.closest(".osk-key");
      if (!b || !target) return;
      const act = b.dataset.act;
      if (b.dataset.ch) { insert(b.dataset.ch); if (shift) { shift = false; render(); } return; }
      if (act === "space") insert(" ");
      else if (act === "back") {
        const s = target.selectionStart, en = target.selectionEnd;
        if (s !== en) target.setRangeText("", s, en, "end");
        else if (s > 0) target.setRangeText("", s - 1, s, "end");
        target.dispatchEvent(new Event("input", { bubbles: true }));
      } else if (act === "enter") {
        const form = target.form;
        // Enter moves to the next empty field first (user name -> password), then submits.
        const fields = form ? Array.from(form.elements).filter((el) => isTextField(el) && !el.disabled && el.offsetParent !== null) : [];
        const next = fields.slice(fields.indexOf(target) + 1).find((el) => !el.value);
        if (next) next.focus();
        else if (form) form.requestSubmit(); else target.blur();
      } else if (act === "shift") { shift = !shift; render(); }
      else if (act === "lang") { lang = lang === "fa" ? "en" : "fa"; render(); }
      else if (act === "hide") { kb.classList.add("hidden"); document.body.classList.remove("osk-open"); }
    });
    document.addEventListener("focusin", (e) => {
      if (oskOn && isTextField(e.target)) {
        target = e.target;
        const latin = target.type === "password" || target.inputMode === "numeric" || target.type === "email" ||
          target.type === "url" || /username|one-time-code/.test(target.autocomplete || "");
        lang = latin ? "en" : (document.documentElement.lang === "en" ? "en" : "fa");
        render();
        kb.classList.remove("hidden");
        document.body.classList.add("osk-open");
        setTimeout(() => target && target.scrollIntoView({ block: "center", behavior: "smooth" }), 50);
      }
    });
    document.addEventListener("focusout", () => {
      setTimeout(() => {
        if (!isTextField(document.activeElement)) { kb.classList.add("hidden"); document.body.classList.remove("osk-open"); target = null; }
      }, 150);
    });
    hideKb = () => { kb.classList.add("hidden"); document.body.classList.remove("osk-open"); target = null; };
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
