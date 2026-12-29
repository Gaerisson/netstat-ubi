// Dessin animé : boucle économe (arrêt hors écran ou onglet masqué), couleurs du thème, nombres et courbes en direct.
import { h } from "./dom.js";
import { L, num } from "./i18n.js";
import { now } from "./state.js";
import { tip } from "./charts.js";
import { wheel, factor } from "./view.js";

export const calm = matchMedia("(prefers-reduced-motion: reduce)");
let rolled = -1e9, taken = -1e9;    // dernier cran laissé à la page, dernier cran pris par une carte
addEventListener("wheel", e => { if (!e.defaultPrevented) rolled = performance.now(); }, { passive: true });
/** Molette sur une carte : `zoom(rapport, x, y)` autour du pointeur ; `zoomed()` dit si la carte est déjà grossie. */
export const wheelZoom = (el, zoomed, zoom) => el.addEventListener("wheel", e => {
  const t = performance.now(), w = wheel(e, zoomed(), t - rolled, t - taken);
  if (!w) return;
  e.preventDefault();
  if (w === "zoom") { taken = t; const r = el.getBoundingClientRect(); zoom(factor(e), e.clientX - r.left, e.clientY - r.top); }
}, { passive: false });
let pal, palKey;
/** Les couleurs du thème en cours, relues seulement quand il change. */
export function colors() {
  const root = document.documentElement, k = root.dataset.theme + "";
  if (k !== palKey || !pal) {
    const g = getComputedStyle(root);
    pal = Object.fromEntries(["ok", "no", "dns", "w1", "w2", "ink", "ink2", "ink3", "sf", "sf2", "ln", "warn", "ac", "deep", "in", "out", "lan"].map(n => [n, g.getPropertyValue("--" + n).trim()]));
    pal.light = g.colorScheme === "light";
    palKey = k;
  }
  return pal;
}

/** Toile à la taille de sa boîte. draw(ctx, w, h, t, dt) ; resize(w, h) est appelé avant le premier dessin. */
export function canvas(box, draw, { resize, fps = 60, label } = {}) {
  const c = h("canvas", label ? { role: "img", "aria-label": label } : { "aria-hidden": "true" }), x = c.getContext("2d");
  let W = 0, H = 0, raf = 0, seen = false, last = 0;
  box.append(c);
  const frame = t => {
    raf = 0;
    const dt = last ? t - last : 16;
    if (dt >= 1000 / fps - 3) { last = t; x.clearRect(0, 0, W, H); draw(x, W, H, t, Math.min(dt, 100)); }
    if (!calm.matches) kick();
  };
  const kick = () => { if (!raf && seen && W && H && !document.hidden) raf = requestAnimationFrame(frame); };
  const ro = new ResizeObserver(() => {
    const w = box.clientWidth, ht = box.clientHeight, d = Math.min(2, devicePixelRatio || 1);
    if (!w || !ht || (w === W && ht === H)) return;
    W = w; H = ht; c.width = W * d; c.height = H * d; x.setTransform(d, 0, 0, d, 0, 0);
    resize?.(W, H); last = 0; kick();
  });
  const io = new IntersectionObserver(e => { seen = e.at(-1).isIntersecting; last = 0; kick(); });
  const vis = () => { last = 0; kick(); };
  ro.observe(box); io.observe(box); document.addEventListener("visibilitychange", vis);
  return { c, kick, get size() { return [W, H]; }, stop() { cancelAnimationFrame(raf); raf = -1; seen = false; ro.disconnect(); io.disconnect(); document.removeEventListener("visibilitychange", vis); c.remove(); } };
}

/** Fait glisser un nombre vers sa nouvelle valeur. */
export function roll(e, v, fmt = num) {
  if (e._to === v) return;
  const from = e._at ?? v, t0 = performance.now();
  e._to = v;
  cancelAnimationFrame(e._raf);
  if (v == null || calm.matches || document.hidden || from === v) { e._at = v; e.textContent = fmt(v); return; }
  const step = t => {
    const k = Math.min(1, Math.max(0, (t - t0) / 600)), q = 1 - (1 - k) ** 3;
    e._at = from + (v - from) * q;
    e.textContent = fmt(k < 1 ? e._at : v);
    if (k < 1) e._raf = requestAnimationFrame(step);
  };
  e._raf = requestAnimationFrame(step);
}

const nice = v => { if (!(v > 0)) return 1; const p = 10 ** Math.floor(Math.log10(v)), n = v / p; return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * p; };
/** Courbe qui défile en continu. get() → [[t, …valeurs]] ; series : { i, color, neg, name }. Le bord droit suit l'horloge, avec le retard d'une mesure pour que le trait soit toujours complet. */
export function stream(box, get, series, { span = 120e3, lag = 2600, fmt = num, floor = 1, label } = {}) {
  const top = series.map(() => floor);
  let mx = null;
  const api = canvas(box, (x, W, H, t, dt) => {
    const C = colors(), pts = get() || [], end = now() - lag, from = end - span, vis = pts.filter(p => p[0] > from - 10e3), two = series.some(q => q.neg), foot = 2, y0 = two ? H * .66 : H - foot;
    const px = v => W - (end - v) / span * W;
    const max = neg => nice(Math.max(floor, ...series.flatMap((q, n) => !!q.neg === neg ? vis.map(p => p[q.i] || 0) : [])) * 1.08);
    const goal = [max(false), max(true)];
    for (const n of [0, 1]) top[n] = Math.abs((top[n] ?? floor) - goal[n]) < goal[n] / 200 || calm.matches ? goal[n] : (top[n] ?? floor) + (goal[n] - (top[n] ?? floor)) * Math.min(1, dt / 220);
    x.lineWidth = 1; x.strokeStyle = C.ln; x.font = "11px system-ui, sans-serif";
    for (const f of [1, .5]) { const y = Math.round(y0 - f * (y0 - 14)) + .5; x.beginPath(); x.moveTo(0, y); x.lineTo(W, y); x.stroke(); }
    x.beginPath(); x.moveTo(0, Math.round(y0) + .5); x.lineTo(W, Math.round(y0) + .5); x.stroke();
    series.forEach(q => {
      const col = C[q.color] || q.color, k = q.neg ? (H - foot - y0) / top[1] : (y0 - 14) / top[0], Y = v => y0 + (q.neg ? 1 : -1) * v * k;
      const runs = []; let run = [];
      vis.forEach((p, n) => { if (p[q.i] == null || (n && p[0] - vis[n - 1][0] > 15e3)) { if (run.length) runs.push(run); run = []; } if (p[q.i] != null) run.push([px(p[0]), Y(p[q.i])]); });
      if (run.length) runs.push(run);
      for (const r of runs) {
        if (r.length < 2) continue;
        x.beginPath(); x.moveTo(...r[0]);
        for (let n = 1; n < r.length; n++) { const m = (r[n - 1][0] + r[n][0]) / 2; x.bezierCurveTo(m, r[n - 1][1], m, r[n][1], ...r[n]); }
        x.strokeStyle = col; x.lineWidth = 2; x.lineJoin = "round"; x.stroke();
        x.lineTo(r.at(-1)[0], y0); x.lineTo(r[0][0], y0); x.closePath();
        const g = x.createLinearGradient(0, q.neg ? H : 14, 0, y0); g.addColorStop(0, col); g.addColorStop(1, "transparent");
        x.globalAlpha = .34; x.fillStyle = g; x.fill(); x.globalAlpha = 1;
      }
    });
    const tag = (s, y) => { x.lineWidth = 3; x.strokeStyle = C.sf; x.lineJoin = "round"; x.strokeText(s, 2, y); x.fillStyle = C.ink2; x.fillText(s, 2, y); };
    tag(fmt(top[0]), 11);
    if (two) tag(fmt(top[1]), H - 5);
    if (!vis.length) { x.fillStyle = C.ink3; x.textAlign = "center"; x.fillText(L("En attente des premières mesures", "Waiting for the first readings"), W / 2, H / 2); x.textAlign = "start"; }
    if (mx != null && vis.length) {
      const at = end - (W - mx.x) / W * span, p = vis.reduce((a, b) => Math.abs(b[0] - at) < Math.abs(a[0] - at) ? b : a), X = px(p[0]);
      x.strokeStyle = C.ink3; x.lineWidth = 1; x.beginPath(); x.moveTo(X, 0); x.lineTo(X, H); x.stroke();
      series.forEach(q => { if (p[q.i] == null) return; const k = q.neg ? (H - foot - y0) / top[1] : (y0 - 14) / top[0]; x.fillStyle = C[q.color] || q.color; x.beginPath(); x.arc(X, y0 + (q.neg ? 1 : -1) * p[q.i] * k, 4, 0, 7); x.fill(); });
      mx.p = p;
    }
  }, { label });
  api.c.addEventListener("pointermove", e => {
    mx = { ...mx, x: e.offsetX, y: e.offsetY }; api.kick();
    if (mx.p) tip.show(e, h("strong", new Date(mx.p[0]).toLocaleTimeString(document.documentElement.lang)), series.map(q => h("div.tk", h("i", { css: { background: `var(--${q.color})` } }), h("span", q.name), h("b", mx.p[q.i] == null ? "–" : fmt(mx.p[q.i])))));
  });
  api.c.addEventListener("pointerleave", () => { mx = null; tip.hide(); api.kick(); });
  return api;
}
