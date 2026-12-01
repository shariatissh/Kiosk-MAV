/* Waiting marks: thinking-orbs (Jakub Antalik, MIT, vendor/thinking-orbs.js), the same orbs as the 360 home panel.
 * One orb per kind of wait, so the motion tells what is happening:
 *   searching  · looking for a USB drive, scanning files       working    · copying / saving
 *   connecting · talking to a server (LDAP, OIDC, destinations)
 *   breathing  · page load / generic wait                       solving    · checking engines
 * Drawn with the library's engine on a plain canvas. Unlike the library component it keeps turning (slowly)
 * under "reduce motion", so a wait never looks like a frozen page. Paused offscreen and in hidden tabs.
 *
 * Usage: KMOrb.html("searching", 64) returns a <canvas data-orb> string; KMOrb.scan(root) starts every
 * canvas[data-orb] inside root (app.js calls it after each render). Display size can be any number; the
 * preset (20 / 32 / 64) is picked from it and drawn scaled, so it stays sharp. */
(function () {
  "use strict";
  const T = window.ThinkingOrbs;
  const REDUCED_SPEED = 0.35;
  const live = new Set();

  function preset(size) { return size >= 48 ? 64 : size >= 26 ? 32 : 20; }
  function rgb(hex) {
    const n = parseInt(hex.replace("#", "").slice(0, 6), 16);
    return { r: (n >> 16) & 255, g: (n >> 8) & 255, b: n & 255 };
  }
  function cssVar(name) {
    return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  }
  function isDark() {
    const forced = document.documentElement.dataset.theme;
    if (forced) return forced === "dark";
    return matchMedia("(prefers-color-scheme: dark)").matches;
  }
  const reducedQuery = matchMedia("(prefers-reduced-motion: reduce)");

  function start(canvas) {
    if (!T || canvas.__orb) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    const state = canvas.dataset.orb || "breathing";
    const size = Number(canvas.dataset.size) || 32;
    const onTint = canvas.dataset.ontint === "1";
    const base = preset(size);
    const { mode, speed, opts } = T.resolvePreset(state, base);
    const frameFn = T.MODE_FRAMES[mode];
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    canvas.width = Math.round(size * dpr);
    canvas.height = Math.round(size * dpr);
    canvas.style.width = size + "px";
    canvas.style.height = size + "px";
    const o = { raf: 0, visible: true };
    canvas.__orb = o;
    live.add(canvas);
    const draw = () => {
      const dark = onTint ? false : isDark();
      const tint = rgb(onTint ? "#ffffff" : (cssVar("--tint") || "#1d5bd6"));
      const k = speed * (reducedQuery.matches ? REDUCED_SPEED : 1);
      ctx.setTransform(dpr * (size / base), 0, 0, dpr * (size / base), 0, 0);
      ctx.clearRect(0, 0, base, base);
      T.paintFrame(ctx, frameFn(base, (performance.now() / 1000) * k, opts), dark, tint);
    };
    const loop = () => { draw(); o.raf = requestAnimationFrame(loop); };
    o.start = () => { if (!o.raf && o.visible && document.visibilityState !== "hidden") o.raf = requestAnimationFrame(loop); };
    o.stop = () => { cancelAnimationFrame(o.raf); o.raf = 0; };
    draw();
    if ("IntersectionObserver" in window) {
      o.io = new IntersectionObserver(([e]) => { o.visible = e.isIntersecting; if (o.visible) o.start(); else o.stop(); });
      o.io.observe(canvas);
    }
    o.start();
  }

  function sweep() {
    for (const c of live) {
      if (!c.isConnected) { c.__orb.stop(); if (c.__orb.io) c.__orb.io.disconnect(); live.delete(c); }
    }
  }

  document.addEventListener("visibilitychange", () => {
    for (const c of live) { if (document.visibilityState === "hidden") c.__orb.stop(); else c.__orb.start(); }
  });

  window.KMOrb = {
    html(state, size, label, onTint) {
      const l = String(label || "").replace(/[&<>"']/g, "");
      return `<canvas class="orb" data-orb="${state}" data-size="${size}"${onTint ? ' data-ontint="1"' : ""} role="img" aria-label="${l}" width="${size}" height="${size}" style="width:${size}px;height:${size}px"></canvas>`;
    },
    scan(root) {
      sweep();
      (root || document).querySelectorAll("canvas[data-orb]").forEach(start);
    },
  };
})();
