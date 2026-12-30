// Carte vivante : chaque point est une vraie connexion du journal et suit exactement la ligne dessinée.
// Trajet réel : appareil → passerelle → ISP. Le DNS, lui, reste dans le réseau : appareil → résolveur ;
// seules ses questions sans réponse en mémoire repartent par la passerelle et l'ISP.
import { S, client, nameOf, wanOf, wanColor, isp, muted } from "./state.js";
import { h, icon } from "./dom.js";
import { wheelZoom } from "./canvas.js";
import { scale, slide, under } from "./view.js";
import { L, num, rate } from "./i18n.js";
import { thick } from "./cable.js";
import { blaster } from "./blast.js";
import { hue, bulk, speeds, traced } from "./look.js";
import { look } from "./flowset.js";
// effets d'arrivée et d'impact
const calm = matchMedia("(prefers-reduced-motion: reduce)");
const CACHE = 2;    // ms : une réponse DNS plus rapide vient de la mémoire du résolveur

/** Courbe échantillonnée : elle sert à la fois à tracer la ligne et à faire avancer les points. */
const bend = (a, b, vertical) => {
  const mx = (a.x + b.x) / 2, my = (a.y + b.y) / 2, p = vertical ? { x: a.x, y: my } : { x: mx, y: a.y }, q = vertical ? { x: b.x, y: my } : { x: mx, y: b.y }, out = [];
  for (let i = 0; i <= 28; i++) { const t = i / 28, u = 1 - t, k = [u * u * u, 3 * u * u * t, 3 * u * t * t, t * t * t]; out.push([k[0] * a.x + k[1] * p.x + k[2] * q.x + k[3] * b.x, k[0] * a.y + k[1] * p.y + k[2] * q.y + k[3] * b.y]); }
  return out;
};
const route = (...parts) => {
  const pts = parts.flat(), len = [0];
  for (let i = 1; i < pts.length; i++) len.push(len[i - 1] + Math.hypot(pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1]));
  return { pts, len, total: len.at(-1) };
};
const back = p => [...p].reverse();
const at = (r, d) => {
  let lo = 0, hi = r.len.length - 1;
  while (hi - lo > 1) { const m = (lo + hi) >> 1; r.len[m] <= d ? lo = m : hi = m; }
  const k = Math.max(0, Math.min(1, (d - r.len[lo]) / (r.len[hi] - r.len[lo] || 1))), a = r.pts[lo], b = r.pts[hi];
  return [a[0] + (b[0] - a[0]) * k, a[1] + (b[1] - a[1]) * k];
};

export function flow(box, { filter, onpick } = {}) {
  const shows = r => filter ? filter(r) : !muted(r);    // appareils masqués ou muets : absents, comme dans le tableau
  const TOP = 6; let v = { z: 1, x: 0, y: 0 }, held = null;    // vue : grossissement et décalage
  const cv = document.createElement("canvas"), c = cv.getContext("2d");
  cv.setAttribute("role", "img");
  cv.setAttribute("aria-label", L("Carte des connexions en direct entre vos appareils, le résolveur DNS, la passerelle et Internet. Le tableau donne le détail.", "Live map of connections between your devices, the DNS resolver, the gateway and the Internet. The table has the details."));
  box.replaceChildren(cv);
  let W = 0, H = 0, col = {}, dots = [], bursts = [], nodes = [], wans = [], dns = null, foot = 0, raf = 0, seen = true, heat = new Map(), hover = null, rank = [], last = 0;
  const fx = blaster(Math.random, L(false, true));
  const css = () => { const g = getComputedStyle(document.documentElement); col.light = g.colorScheme === "light"; for (const k of ["ok", "no", "dns", "w1", "w2", "ink", "ink2", "ink3", "sf2", "ln", "sf", "warn", "ac", "in", "out", "lan"]) col[k] = g.getPropertyValue("--" + k).trim(); col.font = getComputedStyle(document.body).fontFamily; layout(); kick(); };
  const small = () => W < 620, gate = () => W * (small() ? .56 : .6), HALF = 17;
  const layout = () => {
    if (!W || !S.net) return;
    const room = Math.max(3, Math.min(14, Math.floor((H - 40) / 34))), on = S.net.clients.filter(x => x.ip && x.on !== false && !x.hidden), score = new Map((S.panels?.dev || []).map(r => [r[0], r[1] + r[2]]));
    const want = on.sort((a, b) => (score.get(b.ip) || 0) - (score.get(a.ip) || 0) || (a.name || "").localeCompare(b.name || "")).slice(0, room).map(x => x.ip);
    // l'ordre reste stable tant que les mêmes appareils sont affichés : une carte qui bouge sans cesse ne se lit pas
    rank = [...rank.filter(i => want.includes(i)), ...want.filter(i => !rank.includes(i))];
    const gx = gate(), lx = small() ? 100 : Math.min(190, W * .22), more = on.length > rank.length, step = (H - (more ? 44 : 24)) / Math.max(1, rank.length);
    const o = look(), hasDns = !!S.status?.sources.adguard.on, right = hasDns && o.dns === "right", floor = right ? H - 78 : hasDns ? H * .74 : H, fast = o.link ? speeds(S.topo?.nodes, S.net?.clients) : new Map();
    const lx2 = W - (small() ? 92 : Math.min(190, W * .23));
    foot = right ? H - 78 : H;
    const port = y => ({ x: gx - HALF, y: 26 + (y / H) * (floor - 52) });
    dns = right ? { x: lx2, y: H - 34, r: 19, right } : hasDns ? { x: lx + (gx - HALF - lx) * .56, y: H - 34, r: 19 } : null;
    const place = (n) => { n.line = bend(n, port(n.y)); if (dns) n.ask = right ? [...bend(n, { x: gx - 40, y: dns.y }), [dns.x - dns.r, dns.y]] : bend(n, { x: dns.x - dns.r, y: dns.y }); n.wide = fast.get(n.ip) ? thick(fast.get(n.ip)) : 1; n.big = n.rest ? 0 : bulk(o.size === "rate" ? (n.c?.down || 0) + (n.c?.upl || 0) : score.get(n.ip), o.size); return n; };
    nodes = rank.map((ip, i) => place({ ip, x: lx, y: 12 + step * (i + .5), name: nameOf(ip) || ip, c: client(ip) }));
    if (more) nodes.push(place({ ip: "", x: lx, y: H - 14, name: L(`et ${on.length - rank.length} autres`, `and ${on.length - rank.length} more`), rest: true }));
    if (dns) dns.up = right ? bend({ x: dns.x - 13, y: dns.y - 14 }, { x: gx + HALF, y: foot - 24 }) : bend({ x: dns.x + dns.r, y: dns.y }, { x: gx - HALF, y: H - 44 });
    const l = S.net.wans, rx = lx2;
    wans = l.map((w, i) => { const y = foot * (i + .5) / l.length, v = isp(w.id) || w, n = { id: w.id, x: rx, y, name: w.name, v, up: v.up, active: v.active, color: wanColor(w.id) }; n.tint = col[i ? "w2" : "w1"]; n.line = bend({ x: gx + HALF, y: foot / 2 + (y - foot / 2) * .6 }, n); return n; });
  };
  const node = ip => nodes.find(n => n.ip === ip) || nodes.find(n => n.rest) || nodes.at(-1);
  const exit = id => wans.find(x => x.id === id) || wans.find(x => x.active) || wans[0];

  /** Étapes d'une connexion : lignes suivies, et endroit où elle s'arrête si elle est refusée. */
  const trip = r => {
    const inn = r.s === "in", dev = node(inn ? r.dst : r.src), wan = exit(wanOf(r));
    if (!dev) return null;
    const cross = (a, b) => bend({ x: a.at(-1)[0], y: a.at(-1)[1] }, { x: b[0][0], y: b[0][1] });
    if (r.s === "dns" && dns) {
      const ask = dev.ask;
      if (r.b || !wan || !(r.ms >= CACHE)) return { path: route(ask), hit: ["dns"], end: dns };
      return { path: route(ask, dns.right ? [] : [[dns.x + dns.r, dns.y]], dns.up, cross(dns.up, wan.line), wan.line), hit: ["dns", wan.id], end: wan };
    }
    if (r.s === "lan") { const to = node(r.dst); if (to === dev || !to) return null; const b = back(to.line), edge = [[gate(), dev.line.at(-1)[1]], [gate(), b[0][1]]]; return { path: route(dev.line, ...(r.b ? [] : [edge, b])), hit: [to.ip], end: to }; }
    if (!wan) return null;
    const a = inn ? back(wan.line) : dev.line, b = inn ? back(dev.line) : wan.line;
    if (traced(r)) return { path: route(a), hit: [], end: wan };        // la suite n'est pas connue : la trace s'arrête à la passerelle
    return { path: r.b ? route(a) : route(a, cross(a, b), b), hit: [inn ? dev.ip : wan.id], end: inn ? dev : wan };
  };
  const add = r => {
    if (!nodes.length || dots.length > 170) return;
    const t = trip(r);
    if (t) dots.push({ r, ...t, stop: r.b, k: hue(r, look().hue), t: performance.now() + Math.random() * 1000 * (S.conf?.refresh.ui || 1), big: Math.min(3, Math.log2(r.n || 1)), src: r.s === "in" ? "" : r.src });
  };
  const trace = (pts, a = 0) => { c.beginPath(); c.moveTo(pts[a][0], pts[a][1]); for (let i = a + 1; i < pts.length; i++) c.lineTo(pts[i][0], pts[i][1]); c.stroke(); };
  const warm = (k, T, ms = 900) => Math.max(0, 1 - (T - (heat.get(k) ?? -9e9)) / ms);
  const cut = (s, w) => { if (c.measureText(s).width <= w) return s; while (s.length > 2 && c.measureText(s + "…").width > w) s = s.slice(0, -1); return s + "…"; };
  const frame = T => {
    raf = 0;
    if (!W) return;
    const moving = dots.length || bursts.length || fx.busy;
    if (!moving && T - last < 33) return kick();        // au repos, seul le courant des ISP bouge : 30 images par seconde suffisent
    fx.step(T - last); last = T;
    const dpr = Math.min(2, devicePixelRatio || 1), gx = gate();
    c.setTransform(dpr, 0, 0, dpr, 0, 0); c.clearRect(0, 0, W, H); c.translate(...fx.shift()); c.translate(v.x, v.y); c.scale(v.z, v.z); c.lineCap = "round";
    for (const n of nodes) {
      const w = warm("s" + n.ip, T, 1600), on = hover === n;
      c.lineWidth = (on ? 1 : w * .6) + n.wide; c.strokeStyle = on ? col.ac : w > 0 ? col.ink3 : col.ln; c.globalAlpha = on ? 1 : .55 + w * .3; trace(n.line);
      if (n.ask) { const q = warm("q" + n.ip, T, 1600); c.lineWidth = 1; c.strokeStyle = col.dns; c.globalAlpha = on ? .8 : .1 + q * .35; trace(n.ask); }
    }
    if (dns) { c.strokeStyle = col.dns; c.lineWidth = 1.5; c.globalAlpha = .4; trace(dns.up); }
    let flowing = false;
    for (const n of wans) {
      c.globalAlpha = n.up === false ? .5 : n.active ? .35 : .3; c.strokeStyle = n.up === false ? col.no : n.tint; c.lineWidth = n.active ? 5 : 1.5; c.setLineDash(n.up === false ? [4, 6] : []); trace(n.line);
      const v = (n.v.down || 0) + (n.v.upl || 0);
      if (n.up !== false && v > .05) {      // le courant va plus vite quand le débit réel monte
        const sp = 14 + 26 * Math.log10(1 + v);
        c.globalAlpha = .75; c.lineWidth = 2; c.setLineDash([3, 13]); c.lineDashOffset = calm.matches ? 0 : ((n.v.down || 0) >= (n.v.upl || 0) ? 1 : -1) * T / 1000 * sp; trace(n.line); flowing ||= !calm.matches;
      }
      c.setLineDash([]); c.lineDashOffset = 0;
    }
    // la passerelle : les deux montants du logo
    const g = warm("gate", T, 500);
    c.globalAlpha = 1; c.fillStyle = col.sf2; c.strokeStyle = g > 0 ? col.no : col.ln; c.lineWidth = 1 + g; c.beginPath(); c.roundRect(gx - HALF, 8, HALF * 2, foot - 16, HALF); c.fill(); c.stroke();
    c.fillStyle = col.ink; c.globalAlpha = .85;
    for (const d of [-10, 10]) { c.beginPath(); c.roundRect(gx + d - 2, 24, 4, foot - 48, 2); c.fill(); }
    if (dns) {
      const q = warm("dns", T);
      c.globalAlpha = .16 + q * .2; c.fillStyle = col.dns; c.beginPath(); c.arc(dns.x, dns.y, dns.r + 3 + q * 5, 0, 7); c.fill();
      c.globalAlpha = 1; c.fillStyle = col.sf; c.strokeStyle = col.dns; c.lineWidth = 2; c.beginPath(); c.arc(dns.x, dns.y, dns.r, 0, 7); c.fill(); c.stroke();
      c.fillStyle = col.ink; c.textAlign = "center"; c.textBaseline = "middle"; c.font = `600 11.5px ${col.font}`; c.fillText("DNS", dns.x, dns.y + .5);
      const ms = S.panels?.dns?.ms;
      if (ms != null) { c.fillStyle = col.ink2; c.font = `400 11.5px ${col.font}`; c.fillText("~ " + num(ms, ms < 10 ? 1 : 0) + " ms", dns.x, dns.y - dns.r - 11); }
    }
    const live = [];
    for (const d of dots) {
      if (T < d.t) { live.push(d); continue; }
      const speed = Math.max(.32, d.path.total / 1500), run = calm.matches ? d.path.total : (T - d.t) * speed * look().pace;
      if (!d.lit) { d.lit = true; if (d.src) heat.set((d.k === "dns" || d.r.s === "dns" ? "q" : "s") + (node(d.src)?.ip ?? ""), T); }
      if (run >= d.path.total) {
        const [x, y] = d.path.pts.at(-1);
        if (d.stop) bursts.push({ x, y, t: T, k: d.k });
        if (!calm.matches) { const q = at(d.path, d.path.total - 6), fun = look().fun; if (d.stop) fx.block(x, y, { fun, k: d.k, back: Math.atan2(q[1] - y, q[0] - x) }); else fx.arrive(x, y, d.k, { fun }); }
        if (d.stop && d.r.s !== "dns") heat.set("gate", T); else d.hit.forEach(i => heat.set(i, T));
        continue;
      }
      live.push(d);
      const w = 2.4 + d.big, tail = Math.min(run, 46);
      c.strokeStyle = c.fillStyle = col[d.k];
      for (let i = 0; i < 6; i++) { const a = at(d.path, run - tail * (1 - i / 6)), b = at(d.path, run - tail * (1 - (i + 1) / 6)); c.globalAlpha = .08 + .1 * i; c.lineWidth = w * (.6 + i * .2); c.beginPath(); c.moveTo(...a); c.lineTo(...b); c.stroke(); }
      const p = at(d.path, run);
      if (look().fun && Math.random() < .4) fx.trail(...p, d.k);
      c.globalAlpha = .22; c.beginPath(); c.arc(...p, w * 2.4, 0, 7); c.fill();
      c.globalAlpha = 1; c.beginPath(); c.arc(...p, w, 0, 7); c.fill();
    }
    dots = live;
    bursts = bursts.filter(b => {
      const p = (T - b.t) / 900;
      if (p >= 1) return false;
      c.globalAlpha = 1 - p; c.strokeStyle = col[b.k]; c.lineWidth = 2;
      { const r = 5; c.beginPath(); c.moveTo(b.x - r, b.y - r); c.lineTo(b.x + r, b.y + r); c.moveTo(b.x + r, b.y - r); c.lineTo(b.x - r, b.y + r); c.stroke(); }
      return true;
    });
    c.globalAlpha = 1; c.textBaseline = "middle";
    for (const n of nodes) {
      const w = warm(n.ip, T, 700);
      c.textAlign = "right"; c.fillStyle = n.rest ? col.ink3 : col.ink; c.font = `${hover === n ? 600 : 400} ${small() ? 12 : 13.5}px ${col.font}`; c.fillText(cut(n.name, n.x - 22), n.x - 15 - (n.big || 0) * 3, n.y);
      if (n.rest) continue;
      c.fillStyle = col.sf; c.strokeStyle = w > 0 ? col.ok : n.c?.lan ? col.warn : col.ink3; c.lineWidth = 2; c.beginPath(); c.arc(n.x, n.y, 4.5 + n.big * 6 + w * 2.5, 0, 7); c.fill(); c.stroke();
      if (n.big > 0) { c.fillStyle = c.strokeStyle; c.globalAlpha = .35; c.fill(); c.globalAlpha = 1; }
    }
    for (const n of wans) {
      const w = warm(n.id, T, 700), tx = n.x + 17, tw = W - tx - 4, off = n.up === false;
      c.fillStyle = off ? col.no : n.tint; c.globalAlpha = .2; c.beginPath(); c.arc(n.x, n.y, 11 + w * 6, 0, 7); c.fill(); c.globalAlpha = 1; c.beginPath(); c.arc(n.x, n.y, n.active ? 7 : 5, 0, 7); c.fill();
      c.textAlign = "left"; c.fillStyle = col.ink; c.font = `600 ${small() ? 12 : 14}px ${col.font}`; c.fillText(cut(n.name, tw), tx, n.y - (small() ? 9 : 18));
      c.fillStyle = off ? col.no : col.ink2; c.font = `400 ${small() ? 11 : 12.5}px ${col.font}`;
      if (off) c.fillText(L("coupé", "down"), tx, n.y + 4);
      else if (n.v.down != null) { c.fillText(cut("↓ " + rate(n.v.down), tw), tx, n.y + (small() ? 5 : 0)); c.fillText(cut("↑ " + rate(n.v.upl), tw), tx, n.y + (small() ? 19 : 17)); }
      if (!off && n.v.lat != null && !small()) { c.fillStyle = col.ink3; c.fillText(Math.round(n.v.lat) + " ms", tx, n.y + 34); }
    }
    fx.draw(c, col);
    if (look().fun && !calm.matches) c.setTransform(dpr, 0, 0, dpr, 0, 0), fx.score(c, gate(), H - 8, col, L("bloquées", "blocked"));
    if (dots.length || bursts.length || fx.busy || flowing) kick();
  };
  function kick() { if (!raf && seen && W && !document.hidden) raf = requestAnimationFrame(frame); }
  const relook = () => { dots = []; bursts = []; fx.clear(); layout(); kick(); };
  const ro = new ResizeObserver(() => { const w = box.clientWidth, ht = box.clientHeight; if (!w || !ht || (w === W && ht === H)) return; W = w; H = ht; v = scale(v, 1, 0, 0, W, H, TOP); const d = Math.min(2, devicePixelRatio || 1); cv.width = W * d; cv.height = H * d; cv.style.width = W + "px"; cv.style.height = H + "px"; dots = []; bursts = []; fx.clear(); layout(); kick(); });
  const io = new IntersectionObserver(e => { seen = e.at(-1).isIntersecting; if (seen) kick(); });
  // ── Grossissement et déplacement
  const see = n => { v = n; box.classList.toggle("zoomed", v.z > 1); zout.disabled = zero.disabled = v.z <= 1; zin.disabled = v.z >= TOP; kick(); };
  const zoom = (by, x = W / 2, y = H / 2) => see(by ? scale(v, by, x, y, W, H, TOP) : { z: 1, x: 0, y: 0 });
  const btn = (i, by, t) => h("button", { type: "button", onclick: () => zoom(by) }, icon(i, t));
  const zin = btn("plus", 1.6, L("Agrandir la carte", "Zoom in")), zout = btn("minus", 1 / 1.6, L("Réduire la carte", "Zoom out")), zero = btn("home", 0, L("Revoir toute la carte", "Show the whole map"));
  box.append(h("div.wzoom.flat", zin, zout, zero)); see(v);
  wheelZoom(cv, () => v.z > 1, zoom);
  const hitAt = e => { const r = cv.getBoundingClientRect(), [x, y] = under(v, e.clientX - r.left, e.clientY - r.top); return nodes.find(n => !n.rest && x < n.x + 14 && Math.abs(y - n.y) < 13); };
  const onDns = e => { const r = cv.getBoundingClientRect(), [x, y] = under(v, e.clientX - r.left, e.clientY - r.top); return !!dns && Math.hypot(x - dns.x, y - dns.y) < dns.r + 5; };
  cv.addEventListener("dblclick", e => { if (!hitAt(e) && !onDns(e)) { const r = cv.getBoundingClientRect(); zoom(2, e.clientX - r.left, e.clientY - r.top); } });
  cv.addEventListener("pointerdown", e => { held = { x: e.clientX, y: e.clientY, vx: v.x, vy: v.y, moved: false }; });
  cv.addEventListener("pointermove", e => {
    if (held && e.buttons && v.z > 1) {
      const dx = e.clientX - held.x, dy = e.clientY - held.y;
      if (!held.moved && Math.hypot(dx, dy) > 4) { held.moved = true; cv.setPointerCapture(e.pointerId); }
      if (held.moved) { cv.style.cursor = "grabbing"; return see(slide(v, held.vx + dx, held.vy + dy, W, H)); }
    }
    const n = hitAt(e); cv.style.cursor = n || onDns(e) ? "pointer" : ""; if (n !== hover) { hover = n; kick(); } });
  cv.addEventListener("pointerleave", () => { hover = null; kick(); });
  cv.addEventListener("click", e => { const drag = held?.moved; held = null; if (drag) { cv.style.cursor = ""; return; } const n = hitAt(e); if (n) onpick?.(n.ip); else if (onDns(e)) location.hash = "#/logs/dns"; });
  document.addEventListener("visibilitychange", kick);
  ro.observe(box); io.observe(box); addEventListener("theme", css); addEventListener("look", relook); css();
  const geo = () => JSON.stringify([look().dns, rank, wans.map(w => w.id), !!dns, nodes.length]);
  return {
    rows() { if (seen && !document.hidden && !S.frozen) { S.fresh.filter(shows).slice(-60).forEach(add); kick(); } },
    net() {
      const was = geo(); hover = null; layout();
      if (geo() !== was) dots = dots.flatMap(d => { const t = trip(d.r); return t ? [{ ...d, ...t }] : []; });    // les lignes ont bougé : les points les suivent
      kick();
    },
    stop() { ro.disconnect(); io.disconnect(); removeEventListener("theme", css); removeEventListener("look", relook); document.removeEventListener("visibilitychange", kick); cancelAnimationFrame(raf); raf = 0; seen = false; },
  };
}
