/* Live file flow (2.8): the picture at the top of the live review and of the scan & transfer screen.
 *
 * Every dot is a real event the server reported (a file found, a file decided); nothing is invented. Dots leave
 * the drive, pass the check gate (a blue scanning beam) and land in one of three bins:
 *   ok   · allowed (review, accent blue) or clean and transferred (scan, green)
 *   warn · will not be transferred (amber)
 *   err  · disguised or infected (red; red is only ever a threat on this kiosk)
 * While folders are still being walked, found files gather in front of the gate and each folder sends a ripple
 * from the drive. When a lot happens at once the newest events are drawn and older ones are only counted (the
 * numbers next to the picture are always exact).
 *
 * Offline, a plain 2D canvas, colours from the CSS tokens (light / dark / brand accent follow by themselves).
 * Under "reduce motion" no dot moves: the picture is redrawn still, only the bins and counters change.
 * Paused in hidden tabs and while the canvas is not on the page.
 *
 * Usage: const flow = KMFlow.create(canvas, { okVar: "--tint" }); flow.push("ok" | "warn" | "err" | "found" | "folder");
 *        flow.phase("walk" | "check" | "done"); flow.wake() after the canvas is put back on the page. */
(function () {
  "use strict";
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  const MAX_QUEUE = 90;   // events waiting for a dot; older ones are only counted
  const TRAVEL = 1.25;    // seconds from the drive to a bin
  const LANES = { ok: 0, warn: 1, err: 2 };

  function css(name, fallback) {
    const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    return v || fallback;
  }
  function withAlpha(color, a) {
    const c = color.trim();
    if (c.startsWith("#")) {
      let h = c.slice(1);
      if (h.length === 3) h = h.split("").map((x) => x + x).join("");
      const n = parseInt(h.slice(0, 6), 16);
      return `rgba(${(n >> 16) & 255},${(n >> 8) & 255},${n & 255},${a})`;
    }
    const m = c.match(/rgba?\(([^)]+)\)/);
    if (m) {
      const p = m[1].split(",").map((x) => x.trim());
      return `rgba(${p[0]},${p[1]},${p[2]},${a})`;
    }
    return c;
  }
  const ease = (t) => (t < 0.5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2);

  function create(canvas, opts) {
    const o = Object.assign({ okVar: "--tint" }, opts || {});
    const ctx = canvas.getContext("2d");
    const st = {
      parts: [], queue: [], ripples: [], phase: "walk", pulse: [0, 0, 0], landed: [0, 0, 0], held: 0,
      gate: 0, raf: 0, last: 0, w: 0, h: 0, dpr: 1, colors: null, colorsAt: 0, dirty: true,
    };

    function colors() {
      const now = performance.now();
      if (!st.colors || now - st.colorsAt > 1000) {
        st.colors = {
          tint: css("--tint", "#1d5bd6"), ok: css(o.okVar, "#1d5bd6"), warn: css("--warn", "#b45309"),
          err: css("--err", "#e11d48"), line: css("--line", "rgba(60,60,67,.16)"), fill: css("--fill", "rgba(118,118,128,.12)"),
          label3: css("--label-3", "rgba(60,60,67,.45)"), surface: css("--surface", "#fff"),
        };
        st.colorsAt = now;
      }
      return st.colors;
    }
    function laneColor(c, lane) { return [c.ok, c.warn, c.err][lane]; }

    function fit() {
      const r = canvas.getBoundingClientRect();
      if (!r.width) return false;
      const dpr = Math.min(2, window.devicePixelRatio || 1);
      if (Math.round(r.width * dpr) !== canvas.width || Math.round(r.height * dpr) !== canvas.height) {
        canvas.width = Math.round(r.width * dpr);
        canvas.height = Math.round(r.height * dpr);
      }
      st.w = r.width; st.h = r.height; st.dpr = dpr;
      return true;
    }
    // geometry in CSS pixels; mirrored for right-to-left pages so the drive is where reading starts
    function geo() {
      const rtl = document.documentElement.dir === "rtl";
      const X = (f) => (rtl ? st.w * (1 - f) : st.w * f);
      const mid = st.h / 2;
      const gap = Math.min(46, st.h * 0.27);
      return { rtl, X, mid, src: X(0.09), gate: X(0.5), bin: X(0.9), laneY: [mid - gap, mid, mid + gap], gateH: st.h * 0.74 };
    }
    function bez(p0, p1, p2, t) { const u = 1 - t; return u * u * p0 + 2 * u * t * p1 + t * t * p2; }

    function spawn(kind) {
      const g = geo();
      const jitter = (Math.random() - 0.5) * st.h * 0.32;
      if (kind === "folder") { st.ripples.push({ t: 0 }); return; }
      if (kind === "found") {
        st.parts.push({ kind, t: 0, dur: TRAVEL * 0.55 * (0.85 + Math.random() * 0.3), y0: g.mid + jitter, hold: (Math.random() - 0.5) * st.h * 0.5 });
        return;
      }
      st.parts.push({ kind, lane: LANES[kind], t: 0, dur: TRAVEL * (0.85 + Math.random() * 0.3), y0: g.mid + jitter, passed: false });
    }

    function drawScene(dt) {
      const c = colors();
      const g = geo();
      const moving = !reduced.matches;
      ctx.setTransform(st.dpr, 0, 0, st.dpr, 0, 0);
      ctx.clearRect(0, 0, st.w, st.h);

      // rails: drive -> gate (a soft fan), gate -> each bin
      ctx.lineWidth = 1;
      ctx.strokeStyle = c.line;
      ctx.beginPath();
      for (const dy of [-0.18, 0, 0.18]) {
        ctx.moveTo(g.src, g.mid + dy * st.h);
        ctx.quadraticCurveTo((g.src + g.gate) / 2, g.mid + dy * st.h * 0.4, g.gate, g.mid);
      }
      for (const y of g.laneY) {
        ctx.moveTo(g.gate, g.mid);
        ctx.quadraticCurveTo((g.gate + g.bin) / 2, y, g.bin, y);
      }
      ctx.stroke();

      // held files in front of the gate (walk phase): a soft cloud that grows with what was found
      if (st.held > 0 && st.phase === "walk") {
        const hx = (g.src + g.gate * 2) / 3;
        const rad = Math.min(st.h * 0.36, 14 + Math.sqrt(st.held) * 2.2);
        const grd = ctx.createRadialGradient(hx, g.mid, 0, hx, g.mid, rad);
        grd.addColorStop(0, withAlpha(c.tint, 0.18));
        grd.addColorStop(1, withAlpha(c.tint, 0));
        ctx.fillStyle = grd;
        ctx.beginPath(); ctx.arc(hx, g.mid, rad, 0, Math.PI * 2); ctx.fill();
      }

      // the drive: a disc with expanding rings for every folder read
      for (const r of st.ripples) {
        r.t += dt;
        const k = r.t / 1.1;
        ctx.strokeStyle = withAlpha(c.tint, Math.max(0, 0.45 * (1 - k)));
        ctx.lineWidth = 1.5;
        ctx.beginPath(); ctx.arc(g.src, g.mid, 18 + k * 34, 0, Math.PI * 2); ctx.stroke();
      }
      st.ripples = st.ripples.filter((r) => r.t < 1.1);
      ctx.fillStyle = withAlpha(c.tint, 0.12);
      ctx.beginPath(); ctx.arc(g.src, g.mid, 19, 0, Math.PI * 2); ctx.fill();
      ctx.strokeStyle = c.tint; ctx.lineWidth = 1.5;
      ctx.beginPath(); ctx.arc(g.src, g.mid, 19, 0, Math.PI * 2); ctx.stroke();
      // a small drive glyph
      ctx.fillStyle = c.tint;
      ctx.beginPath(); ctx.roundRect ? ctx.roundRect(g.src - 8, g.mid - 5, 16, 10, 2.5) : ctx.rect(g.src - 8, g.mid - 5, 16, 10); ctx.fill();
      ctx.fillStyle = c.surface;
      ctx.beginPath(); ctx.arc(g.src + (g.rtl ? -4 : 4), g.mid, 1.6, 0, Math.PI * 2); ctx.fill();

      // the gate and its scanning beam
      const gTop = g.mid - g.gateH / 2;
      ctx.fillStyle = c.fill;
      ctx.beginPath(); ctx.roundRect ? ctx.roundRect(g.gate - 3, gTop, 6, g.gateH, 3) : ctx.rect(g.gate - 3, gTop, 6, g.gateH); ctx.fill();
      const active = st.phase === "check";
      st.gate = Math.max(0, st.gate - dt * 2.2);
      const now = performance.now() / 1000;
      const by = active && moving ? g.mid + Math.sin(now * 2.4) * (g.gateH / 2 - 14) : g.mid;
      const glow = (active ? 0.55 : st.phase === "done" ? 0.25 : 0.18) + st.gate * 0.45;
      const beam = ctx.createLinearGradient(0, by - 26, 0, by + 26);
      beam.addColorStop(0, withAlpha(c.tint, 0));
      beam.addColorStop(0.5, withAlpha(c.tint, Math.min(1, glow + 0.25)));
      beam.addColorStop(1, withAlpha(c.tint, 0));
      ctx.fillStyle = beam;
      ctx.fillRect(g.gate - 3, by - 26, 6, 52);
      if (active || st.gate > 0) {
        const halo = ctx.createRadialGradient(g.gate, by, 0, g.gate, by, 34);
        halo.addColorStop(0, withAlpha(c.tint, 0.22 * glow));
        halo.addColorStop(1, withAlpha(c.tint, 0));
        ctx.fillStyle = halo;
        ctx.beginPath(); ctx.arc(g.gate, by, 34, 0, Math.PI * 2); ctx.fill();
      }

      // dots
      const done = [];
      for (const p of st.parts) {
        p.t += dt / p.dur;
        const t = Math.min(1, p.t);
        let x; let y; let color;
        if (p.kind === "found") {
          const hx = (g.src + g.gate * 2) / 3;
          const e = ease(t);
          x = g.src + (hx - g.src) * e;
          y = p.y0 + (g.mid + p.hold * 0.5 - p.y0) * e;
          color = withAlpha(c.tint, 0.85 * (1 - Math.max(0, t - 0.7) / 0.3));
          if (t >= 1) { done.push(p); st.held += 1; }
        } else if (t < 0.5) {
          const k = ease(t / 0.5);
          x = g.src + (g.gate - g.src) * k;
          y = p.y0 + (g.mid - p.y0) * k;
          color = withAlpha(c.tint, 0.9);
        } else {
          if (!p.passed) { p.passed = true; st.gate = Math.min(1, st.gate + 0.35); }
          const k = ease((t - 0.5) / 0.5);
          const ly = g.laneY[p.lane];
          x = bez(g.gate, (g.gate + g.bin) / 2, g.bin, k);
          y = bez(g.mid, ly, ly, k);
          color = laneColor(c, p.lane);
          if (t >= 1) { done.push(p); st.landed[p.lane] += 1; st.pulse[p.lane] = 1; }
        }
        ctx.fillStyle = color;
        ctx.beginPath(); ctx.arc(x, y, 3.2, 0, Math.PI * 2); ctx.fill();
      }
      if (done.length) st.parts = st.parts.filter((p) => !done.includes(p));

      // bins
      for (let i = 0; i < 3; i++) {
        st.pulse[i] = Math.max(0, st.pulse[i] - dt * 2.5);
        const y = g.laneY[i];
        const col = laneColor(c, i);
        const s = 1 + st.pulse[i] * 0.35;
        if (st.pulse[i] > 0) {
          const halo = ctx.createRadialGradient(g.bin, y, 0, g.bin, y, 22 * s);
          halo.addColorStop(0, withAlpha(col, 0.28 * st.pulse[i]));
          halo.addColorStop(1, withAlpha(col, 0));
          ctx.fillStyle = halo;
          ctx.beginPath(); ctx.arc(g.bin, y, 22 * s, 0, Math.PI * 2); ctx.fill();
        }
        ctx.fillStyle = withAlpha(col, st.landed[i] ? 0.95 : 0.35);
        ctx.beginPath(); ctx.arc(g.bin, y, 6.5 * s, 0, Math.PI * 2); ctx.fill();
      }
    }

    function frame(ts) {
      st.raf = 0;
      if (!canvas.isConnected || document.visibilityState === "hidden") return;
      if (!fit()) return;
      const dt = st.last ? Math.min(0.05, (ts - st.last) / 1000) : 0.016;
      st.last = ts;
      if (reduced.matches) {
        // still picture: everything that arrived is counted, nothing travels
        for (const k of st.queue) {
          if (k in LANES) { st.landed[LANES[k]] += 1; } else if (k === "found") st.held += 1;
        }
        st.queue = []; st.parts = []; st.ripples = [];
        drawScene(0);
        st.dirty = false;
        return;
      }
      // spawn: catch up faster when many events wait, never more than a few dozen dots a second
      const n = Math.min(st.queue.length, Math.max(1, Math.ceil(st.queue.length / 18)));
      for (let i = 0; i < n; i++) spawn(st.queue.shift());
      drawScene(dt);
      const busy = st.parts.length || st.queue.length || st.ripples.length || st.phase === "check" || st.pulse.some((x) => x > 0) || st.gate > 0;
      if (busy) st.raf = requestAnimationFrame(frame);
      else st.last = 0;
    }
    function wake() {
      if (!st.raf) st.raf = requestAnimationFrame(frame);
    }
    document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible") { st.last = 0; wake(); } });
    addEventListener("resize", wake);

    return {
      push(kind) {
        if (kind !== "folder" && kind !== "found" && !(kind in LANES)) return;
        st.queue.push(kind);
        if (st.queue.length > MAX_QUEUE) st.queue.splice(0, st.queue.length - MAX_QUEUE);
        wake();
      },
      phase(p) {
        if (st.phase !== p) { st.phase = p; if (p !== "walk") st.held = 0; wake(); }
      },
      wake() { st.last = 0; wake(); },
    };
  }

  window.KMFlow = { create };
})();
