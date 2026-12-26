// Graphiques en SVG, sans bibliothèque. Les couleurs viennent du thème, donc un changement de thème n'oblige pas à redessiner.
import { h, s, fill, sync, text } from "./dom.js";
import { L, num, hm, date, time, country } from "./i18n.js";
import { flag } from "./flags.js";
import { now } from "./state.js";

let tipBox;
export const tip = {
  show(e, ...kids) {
    if (!tipBox) document.body.append(tipBox = h("div", { id: "tip", role: "status" }));
    fill(tipBox, kids);
    tipBox.hidden = false;
    const w = tipBox.offsetWidth, ht = tipBox.offsetHeight, x = Math.min(innerWidth - w - 8, Math.max(8, e.clientX + 14)), y = e.clientY - ht - 12;
    tipBox.style.left = x + "px"; tipBox.style.top = (y < 8 ? e.clientY + 18 : y) + "px";
  },
  hide() { if (tipBox) tipBox.hidden = true; },
};
export const key = (color, label, value) => h("div.tk", h("i", { css: { background: color } }), h("span", label), value != null && h("b", value));
const nice = v => { if (!(v > 0)) return 1; const p = 10 ** Math.floor(Math.log10(v)), n = v / p; return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * p; };
/** Dans un widget, la hauteur du dessin suit celle de la carte ; ailleurs, elle est fixe. */
const tall = (box, H) => box.closest(".wg") ? Math.max(80, Math.floor(box.clientHeight)) : H;
/** Redessine quand la taille change ; rend une fonction d'arrêt. */
const sized = (box, draw) => { let was = ""; const o = new ResizeObserver(() => { const n = Math.floor(box.clientWidth), k = n + "x" + tall(box, 0); if (n && k !== was) { was = k; draw(n); } }); o.observe(box); return () => o.disconnect(); };
/** Courbe lissée qui passe par chaque mesure sans jamais dépasser (interpolation monotone). */
const smooth = p => {
  if (p.length < 3) return p.map((q, i) => (i ? "L" : "M") + q[0].toFixed(1) + " " + q[1].toFixed(1)).join("");
  const n = p.length - 1, m = [], k = [];
  for (let i = 0; i < n; i++) m[i] = (p[i + 1][1] - p[i][1]) / (p[i + 1][0] - p[i][0] || 1);
  k[0] = m[0]; k[n] = m[n - 1];
  for (let i = 1; i < n; i++) k[i] = m[i - 1] * m[i] <= 0 ? 0 : 2 * m[i - 1] * m[i] / (m[i - 1] + m[i]);
  let d = "M" + p[0][0].toFixed(1) + " " + p[0][1].toFixed(1);
  for (let i = 0; i < n; i++) { const e = (p[i + 1][0] - p[i][0]) / 3; d += `C${(p[i][0] + e).toFixed(1)} ${(p[i][1] + k[i] * e).toFixed(1)} ${(p[i + 1][0] - e).toFixed(1)} ${(p[i + 1][1] - k[i + 1] * e).toFixed(1)} ${p[i + 1][0].toFixed(1)} ${p[i + 1][1].toFixed(1)}`; }
  return d;
};
let grads = 0;

/** Pouls : une barre toutes les 5 s, autorisé vers le haut, bloqué vers le bas. Le défilement est une seule transition CSS. */
export function pulse(box, get, H0 = 170) {
  let H = H0, mid = 0, W = 0, k0 = 0, g, axis, max = 1, last = [];
  const bw = 7;
  const draw = w => {
    W = w; H = tall(box, H0); mid = Math.round(H * .6); k0 = Math.floor(now() / 5000);
    g = s("g.roll"); axis = s("g.axis");
    const hit = s("rect", { x: 0, y: 0, width: W, height: H, fill: "transparent" });
    const cross = s("line.cross", { y1: 0, y2: H, visibility: "hidden" });
    hit.addEventListener("pointermove", e => {
      const x = e.clientX - box.getBoundingClientRect().left, k = Math.floor(now() / 5000 - (W - x) / bw), d = last.find(i => i.k === k);
      cross.setAttribute("x1", x); cross.setAttribute("x2", x); cross.setAttribute("visibility", "visible");
      tip.show(e, h("strong", time(k * 5000)), key("var(--ok)", L("Autorisées", "Allowed"), num(d?.a || 0)), key("var(--no)", L("Bloquées", "Blocked"), num(d?.b || 0)));
    });
    hit.addEventListener("pointerleave", () => { cross.setAttribute("visibility", "hidden"); tip.hide(); });
    fill(box, s("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: "img", "aria-label": L("Connexions par tranche de 5 secondes, autorisées en haut, bloquées en bas", "Connections per 5 seconds, allowed above, blocked below") }, axis, g, s("line.base", { x1: 0, x2: W, y1: mid, y2: mid }), cross, hit));
    api.update();
  };
  const api = {
    update() {
      if (!W) return;
      const n5 = now() / 5000, from = Math.floor(n5) - Math.ceil(W / bw) - 1;
      if (n5 - k0 > 9000) return draw(W);
      last = get().filter(d => d.k >= from).sort((a, b) => a.k - b.k);
      const top = nice(Math.max(4, ...last.map(d => Math.max(d.a, d.b * 1.5))));
      if (top !== max || !axis.childNodes.length) {
        max = top;
        fill(axis, [.5, 1].map(f => { const y = mid - f * (mid - 14); return [s("line", { x1: 0, x2: W, y1: y, y2: y }), s("text", { x: 2, y: y - 3 }, num(max * f))]; }));
      }
      const ha = mid - 14, hb = H - mid - 6;
      sync(g, last, d => d.k, d => s("g", { transform: `translate(${(d.k - k0) * bw} ${mid})` }, s("rect.a", { x: 1, y: -100, width: bw - 2, height: 100, rx: 2 }), s("rect.b", { x: 1, y: 0, width: bw - 2, height: 100, rx: 1.5 })), (e, d) => {
        const v = d.a + "/" + d.b + "/" + max;
        if (e._v === v) return;
        e._v = v;
        e.firstChild.style.transform = `scaleY(${d.a ? Math.max(.02, d.a / max * ha / 100) : 0})`;
        e.lastChild.style.transform = `scaleY(${d.b ? Math.max(.02, d.b / max * ha / 100 * Math.min(1, hb / ha * 1.5)) : 0})`;
      });
      g.style.transform = `translateX(${W - (n5 - k0) * bw}px)`;
    },
    stop: sized(box, draw),
  };
  return api;
}

/** Courbes sur un axe unique. Une série « neg » est dessinée sous la ligne de base (envoi, sous la réception). */
export function lines(box, H0 = 190) {
  let H = H0, W = 0, series = null, fmt = num, cfg = {};
  const draw = w => {
    W = w || W;
    if (!W) return;
    if (!series) return fill(box, h("p.empty", L("Lecture des mesures…", "Reading measurements…")));
    H = tall(box, H0);
    const all = series.flatMap(x => x.points), up = Math.max(0, ...series.filter(x => !x.neg).flatMap(x => x.points.map(p => p[1] || 0))), dn = Math.max(0, ...series.filter(x => x.neg).flatMap(x => x.points.map(p => p[1] || 0)));
    if (all.length < 2) return fill(box, h("p.empty", L("Pas encore assez de mesures. La courbe se remplit minute après minute.", "Not enough readings yet. The chart fills in minute by minute.")));
    const top = nice(up * 1.05), bot = dn ? nice(dn * 1.05) : 0, pad = 8, foot = 18, inner = H - pad - foot, y0 = pad + inner * (bot ? top / (top + bot) : 1), ky = inner / (top + bot || 1);
    const t0 = cfg.from ?? Math.min(...all.map(p => p[0])), t1 = cfg.to ?? Math.max(...all.map(p => p[0])), G = Math.min(76, 12 + 6.2 * Math.max(...[top, top / 2, bot].map(v => fmt(v).length))), X = t => G + (t - t0) / (t1 - t0 || 1) * (W - G), Y = (v, neg) => y0 + (neg ? 1 : -1) * v * ky;
    const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: "img", "aria-label": cfg.label || "" }), ax = s("g.axis"), tx = s("g.axis");
    for (const [v, neg] of [[top, 0], [top / 2, 0], ...(bot ? [[bot, 1]] : [])]) ax.append(s("line", { x1: G, x2: W, y1: Y(v, neg), y2: Y(v, neg) })), tx.append(s("text", { x: G - 8, y: Y(v, neg) + 4, "text-anchor": "end" }, fmt(v)));
    const days = t1 - t0 > 90000e3, nt = Math.max(1, Math.min(Math.max(2, Math.floor(W / 130)), Math.floor((t1 - t0) / (days ? 86400e3 : 60e3))));     // jamais deux fois le même jour ou la même minute
    for (let i = 0; i <= nt; i++) { const t = t0 + (t1 - t0) * i / nt; tx.append(s("text", { x: X(t), y: H - 3, "text-anchor": i === 0 ? "start" : i === nt ? "end" : "middle" }, days ? new Date(t).toLocaleDateString(document.documentElement.lang, { weekday: "short", day: "numeric" }) : hm(t))); }
    svg.append(ax);
    for (const x of series) {
      const segs = []; let cur = [];
      x.points.forEach((p, i) => { if (i && p[0] - x.points[i - 1][0] > (x.step || 60e3) * 3.5) { segs.push(cur); cur = []; } cur.push(p); });
      segs.push(cur);
      for (const g of segs) {
        if (!g.length) continue;
        const d = smooth(g.map(p => [X(p[0]), Y(p[1] || 0, x.neg)]));
        if (x.area) { const a = s("path.area", { d: d + `L${X(g.at(-1)[0]).toFixed(1)} ${y0}L${X(g[0][0]).toFixed(1)} ${y0}Z` }); const id = "g" + ++grads, stop = (o, v) => { const e = s("stop", { offset: o }); e.style.stopColor = x.color; e.style.stopOpacity = v; return e; };
          svg.append(s("linearGradient", { id, gradientUnits: "userSpaceOnUse", x1: 0, x2: 0, y1: x.neg ? H - foot : pad, y2: y0 }, stop(0, .5), stop(1, .04))); a.style.fill = `url(#${id})`; a.style.opacity = 1; svg.append(a); }
        const l = s("path.line", { d }); l.style.stroke = x.color; if (x.dash) l.setAttribute("stroke-dasharray", "5 4"); svg.append(l);
      }
    }
    svg.append(s("line.base", { x1: G, x2: W, y1: y0, y2: y0 }), tx);
    const cross = s("line.cross", { y1: pad, y2: H - foot, visibility: "hidden" });
    svg.append(cross);
    svg.addEventListener("pointermove", e => {
      const x = e.clientX - box.getBoundingClientRect().left, t = t0 + (x - G) / (W - G) * (t1 - t0), at = series.map(q => q.points.reduce((a, p) => Math.abs(p[0] - t) < Math.abs(a[0] - t) ? p : a, q.points[0] || [0, 0]));
      const c = at.reduce((a, p) => Math.abs(p[0] - t) < Math.abs(a - t) ? p[0] : a, 0);
      cross.setAttribute("x1", X(c)); cross.setAttribute("x2", X(c)); cross.setAttribute("visibility", "visible");
      tip.show(e, h("strong", date(c)), series.map((q, i) => at[i][0] && key(q.color, q.name, fmt(at[i][1]) + (at[i][2] > at[i][1] * 1.05 ? L(`, pointe ${fmt(at[i][2])}`, `, peak ${fmt(at[i][2])}`) : ""))));
    });
    svg.addEventListener("pointerleave", () => { cross.setAttribute("visibility", "hidden"); tip.hide(); });
    fill(box, svg);
  };
  return { set(x, f = num, c = {}) { series = x.filter(q => q.points?.length); fmt = f; cfg = c; draw(); }, stop: sized(box, draw) };
}

/** Une case par heure sur 7 jours : plus la case est pleine, plus il y a eu de blocages. */
export function heat(box, rows) {
  const by = new Map(), H0 = Math.floor(now() / 3600e3);
  for (const [k, , a, b] of rows) { const x = by.get(k) || [0, 0]; x[0] += a; x[1] += b; by.set(k, x); }
  const max = Math.max(1, ...[...by.values()].map(x => x[1])), lang = document.documentElement.lang, day0 = new Date(now()); day0.setHours(0, 0, 0, 0);
  const grid = h("div.heat", { role: "img", "aria-label": L("Blocages par heure sur 7 jours", "Blocked per hour over 7 days") });
  for (let d = 6; d >= 0; d--) {
    const day = new Date(day0); day.setDate(day.getDate() - d);
    grid.append(h("span.hd", day.toLocaleDateString(lang, { weekday: "short", day: "numeric" })));
    for (let i = 0; i < 24; i++) {
      const c = new Date(day); c.setHours(i);
      const k = Math.floor(c / 3600e3), v = by.get(k), e = h("i" + (k > H0 ? ".future" : ""), v && { css: { "--v": Math.round(v[1] ? 14 + 86 * Math.sqrt(v[1] / max) : 0) + "%" } });
      if (k <= H0) e.addEventListener("pointermove", ev => tip.show(ev, h("strong", date(k * 3600e3)), v ? [key("var(--no)", L("Bloquées", "Blocked"), num(v[1])), key("var(--ok)", L("Autorisées", "Allowed"), num(v[0]))] : L("Aucune donnée", "No data")));
      grid.append(e);
    }
  }
  grid.append(h("span.hd"), ...Array.from({ length: 8 }, (_, i) => h("span.hh", i * 3 + " h")));
  grid.addEventListener("pointerleave", tip.hide);
  fill(box, grid);
}

export function spark(e, values, color = "var(--w1)") {
  const n = values.length, max = Math.max(...values, .05);
  if (!e._p) { e._p = s("path"); fill(e, s("svg.spark", { viewBox: "0 0 80 22", preserveAspectRatio: "none", "aria-hidden": "true" }, e._p)); e._p.style.stroke = color; }
  e._p.setAttribute("d", n < 2 ? "" : values.map((v, i) => (i ? "L" : "M") + (80 - (n - 1 - i) * 80 / Math.max(n - 1, 4)).toFixed(1) + " " + (20 - v / max * 18).toFixed(1)).join(""));
}

/** Classement : longueur = total, part bloquée en bout de barre. rows : [clé, autorisé, bloqué] */
export function bars(box, rows, { label = k => k, sub, cc, icon: mark, fmt, onpick, empty, only, title } = {}) {
  if (!rows?.length) return fill(box, h("p.empty", empty || L("Rien sur les 15 dernières minutes.", "Nothing in the last 15 minutes.")));
  let ol = box.firstElementChild;
  if (!ol?.classList.contains("bars")) fill(box, ol = h("ol.bars" + (fmt ? ".wide" : "")));
  const max = Math.max(...rows.map(r => r[1] + r[2]));
  sync(ol, rows, r => r[0], r => {
    const name = h("span.bn"), val = h("b.bv"), no = h("span.bx"), a = h("i.a"), b = h("i.b"), e = h("li", h(onpick ? "button.bar" : "div.bar", { type: onpick && "button", onclick: onpick && (() => onpick(r[0])) }, name, val, h("span.bt", a, b), no));
    Object.assign(e, { name, val, a, b, no });
    return e;
  }, (e, r) => {
    const t = [label(r[0]), sub?.(r[0])].filter(Boolean).join(" ");
    const c = cc?.(r[0]) || "", v = c + t;
    if (e._n !== v) { e._n = v; fill(e.name, mark?.(r[0]), c && flag(c), t); }
    e.name.title = [title ? title(r[0]) : t, c && country(c)].filter(Boolean).join(", ");
    text(e.val, fmt ? fmt(r[1] + r[2]) : num(r[1] + r[2])); text(e.no, !only && r[2] ? L(`${num(r[2])} bloqué${r[2] > 1 ? "s" : ""}`, `${num(r[2])} blocked`) : ""); e.classList.toggle("only", !!only);
    e.a.style.width = r[1] / max * 100 + "%"; e.b.style.width = r[2] / max * 100 + "%";
  });
}
const ARC = "M10 50A40 40 0 0 1 90 50";
export const gauge = (label, v, unit, warn, max = 100) => h("div.gauge" + (v >= warn ? ".hot" : ""),
  s("svg", { viewBox: "0 0 100 56", "aria-hidden": "true" }, s("path", { d: ARC }), v > 0 && s("path", { d: ARC, pathLength: 100, "stroke-dasharray": Math.min(100, v / max * 100).toFixed(1) + " 200" })),
  h("b", v == null ? "–" : num(v, 0) + " " + unit), h("span", label));
