// Carte vivante : chaque point est une vraie connexion du journal.
import { S, client, nameOf, wanOf } from "./state.js";
import { L, rate } from "./i18n.js";
const calm = matchMedia("(prefers-reduced-motion: reduce)");

export function flow(box, { filter, onpick } = {}) {
  const cv = document.createElement("canvas"), c = cv.getContext("2d");
  cv.setAttribute("role", "img");
  cv.setAttribute("aria-label", L("Carte des connexions en direct entre vos appareils, la passerelle et Internet. Le tableau donne le détail.", "Live map of connections between your devices, the gateway and the Internet. The table has the details."));
  box.replaceChildren(cv);
  let W = 0, H = 0, col = {}, dots = [], bursts = [], nodes = [], right = [], raf = 0, seen = true, glow = new Map(), hover = null, rank = [];
  const css = () => { const g = getComputedStyle(document.documentElement); for (const k of ["ok", "no", "dns", "w1", "w2", "ink", "ink2", "ink3", "sf2", "ln", "sf", "warn"]) col[k] = g.getPropertyValue("--" + k).trim(); col.font = getComputedStyle(document.body).fontFamily; kick(); };
  const small = () => W < 560;
  const layout = () => {
    if (!W || !S.net) return;
    const n = small() ? 6 : 8, on = S.net.clients.filter(x => x.ip && x.on !== false && !x.hidden), score = new Map((S.panels?.dev || []).map(r => [r[0], r[1] + r[2]]));
    const want = on.sort((a, b) => (score.get(b.ip) || 0) - (score.get(a.ip) || 0) || (a.name || "").localeCompare(b.name || "")).slice(0, n).map(x => x.ip);
    // l'ordre reste stable tant que les mêmes appareils sont affichés : une carte qui bouge sans cesse ne se lit pas
    rank = [...rank.filter(i => want.includes(i)), ...want.filter(i => !rank.includes(i))];
    const lx = small() ? 96 : 176, step = (H - 44) / Math.max(1, rank.length);
    nodes = rank.map((ip, i) => ({ ip, x: lx, y: 26 + step * (i + .5) - 4, name: nameOf(ip) || ip, c: client(ip) }));
    if (on.length > rank.length) nodes.push({ ip: "", x: lx, y: H - 12, name: L(`et ${on.length - rank.length} autres`, `and ${on.length - rank.length} more`), rest: true });
    const wans = S.net.wans, rx = W - (small() ? 74 : 150), dns = S.status?.sources.adguard.on;
    right = wans.map((w, i) => ({ id: w.id, x: rx, y: H * (dns ? .62 : .84) * (i + .5) / wans.length + 12, name: w.name, sub: w.up ? rate(w.down) : L("coupé", "down"), color: i ? col.w2 : col.w1, up: w.up, active: w.active }));
    if (dns) right.push({ id: "dns", x: rx, y: H * .84, name: "DNS", sub: S.panels?.dns?.ms != null ? Math.round(S.panels.dns.ms) + " ms" : "", color: col.dns, up: true, active: true });
  };
  const gate = () => small() ? W * .55 : W * .52;
  const bez = (a, b, t) => { const m = (a.x + b.x) / 2, u = 1 - t; return { x: u * u * u * a.x + 3 * u * u * t * m + 3 * u * t * t * m + t * t * t * b.x, y: u * u * u * a.y + 3 * u * u * t * a.y + 3 * u * t * t * b.y + t * t * t * b.y }; };
  const curve = (a, b) => { const m = (a.x + b.x) / 2; c.beginPath(); c.moveTo(a.x, a.y); c.bezierCurveTo(m, a.y, m, b.y, b.x, b.y); c.stroke(); };
  const slot = y => ({ x: gate(), y: H / 2 + (y - H / 2) * .72 });
  const node = ip => nodes.find(n => n.ip === ip) || nodes.find(n => n.rest) || nodes.at(-1);

  const add = r => {
    if (filter && !filter(r)) return;
    const wan = right.find(x => x.id === (r.s === "dns" ? "dns" : wanOf(r))) || right.find(x => x.active) || right[0];
    if (!wan || !nodes.length || dots.length > 160) return;
    const inn = r.s === "in", dev = node(inn ? r.dst : r.src), from = inn ? wan : dev, to = r.s === "lan" ? node(r.dst) : inn ? dev : wan;
    if (!from || !to) return;
    dots.push({ from, to, g: slot((from.y + to.y) / 2), stop: r.b, dns: r.s === "dns", t: performance.now() + Math.random() * 1000 * (S.conf?.refresh.ui || 1), big: Math.min(3, Math.log2(r.n || 1)) });
  };
  const frame = T => {
    raf = 0;
    if (!W) return;
    const dpr = Math.min(2, devicePixelRatio || 1);
    c.setTransform(dpr, 0, 0, dpr, 0, 0);
    c.clearRect(0, 0, W, H);
    const gx = gate();
    c.lineWidth = 1; c.strokeStyle = col.ln;
    for (const n of nodes) { c.globalAlpha = hover === n ? 1 : .55; curve(n, slot(n.y)); }
    for (const n of right) { c.globalAlpha = n.up ? .8 : .25; c.setLineDash(n.up ? [] : [4, 5]); c.lineWidth = n.active ? 2 : 1; c.strokeStyle = n.active ? n.color : col.ln; if (n.active) c.globalAlpha = .45; curve(slot(n.y), n); }
    c.setLineDash([]); c.globalAlpha = 1; c.lineWidth = 1;
    // la passerelle : les deux montants du logo
    const top = 16, ht = H - 32;
    c.fillStyle = col.sf2; c.strokeStyle = col.ln;
    c.beginPath(); c.roundRect(gx - 15, top, 30, ht, 15); c.fill(); c.stroke();
    c.fillStyle = col.ink; c.globalAlpha = .85;
    for (const d of [-9, 9]) { c.beginPath(); c.roundRect(gx + d - 2, top + 14, 4, ht - 28, 2); c.fill(); }
    c.globalAlpha = 1;
    const live = [];
    for (const d of dots) {
      if (T < d.t) { live.push(d); continue; }
      const span = calm.matches ? 1 : 1500, p = (T - d.t) / span, end = d.stop ? .5 : 1;
      if (p >= end) { bursts.push({ ...(d.stop ? { x: d.g.x + (d.from.x < gx ? -17 : 17), y: d.g.y } : { x: d.to.x, y: d.to.y }), stop: d.stop, t: T, dns: d.dns }); if (d.to.ip != null && !d.stop) glow.set(d.to.ip, T); continue; }
      live.push(d);
      const q = p < .5 ? bez(d.from, d.g, p * 2) : bez(d.g, d.to, p * 2 - 1), z = p < .5 ? bez(d.from, d.g, Math.max(0, p * 2 - .16)) : bez(d.g, d.to, Math.max(0, p * 2 - 1.16)), k = d.stop ? col.no : d.dns ? col.dns : col.ok, w = 2.6 + d.big;
      c.strokeStyle = k; c.lineCap = "round"; c.globalAlpha = .4; c.lineWidth = w; c.beginPath(); c.moveTo(z.x, z.y); c.lineTo(q.x, q.y); c.stroke();
      c.globalAlpha = 1; c.fillStyle = k; c.beginPath(); c.arc(q.x, q.y, w, 0, 7); c.fill();
    }
    dots = live;
    bursts = bursts.filter(b => {
      const p = (T - b.t) / (b.stop ? 900 : 450);
      if (p >= 1) return false;
      c.globalAlpha = 1 - p; c.strokeStyle = b.stop ? col.no : b.dns ? col.dns : col.ok; c.lineWidth = 2;
      if (b.stop) { const r = 5; c.beginPath(); c.moveTo(b.x - r, b.y - r); c.lineTo(b.x + r, b.y + r); c.moveTo(b.x + r, b.y - r); c.lineTo(b.x - r, b.y + r); c.stroke(); }
      if (!calm.matches || !b.stop) { c.beginPath(); c.arc(b.x, b.y, 5 + p * 12, 0, 7); c.stroke(); }
      return true;
    });
    c.globalAlpha = 1; c.textBaseline = "middle";
    const cut = (s, w) => { if (c.measureText(s).width <= w) return s; while (s.length > 2 && c.measureText(s + "…").width > w) s = s.slice(0, -1); return s + "…"; };
    for (const n of nodes) {
      c.textAlign = "right"; c.fillStyle = n.rest ? col.ink3 : col.ink; c.font = `${hover === n ? 600 : 400} ${small() ? 12 : 13.5}px ${col.font}`;
      c.fillText(cut(n.name, n.x - 16), n.x - 12, n.y);
      if (n.rest) continue;
      const g = 1 - Math.min(1, (T - (glow.get(n.ip) || -9e9)) / 600);
      c.fillStyle = col.sf; c.strokeStyle = g > 0 ? col.ok : n.c?.lan ? col.warn : col.ink3; c.lineWidth = 2; c.beginPath(); c.arc(n.x, n.y, 4.5 + g * 2, 0, 7); c.fill(); c.stroke();
    }
    for (const n of right) {
      c.textAlign = "left"; c.fillStyle = n.up ? n.color : col.ink3; c.beginPath(); c.arc(n.x, n.y, n.active ? 7 : 5, 0, 7); c.fill();
      c.fillStyle = col.ink; c.font = `600 ${small() ? 12 : 14}px ${col.font}`; c.fillText(cut(n.name, W - n.x - 16), n.x + 14, n.y - (n.sub ? 8 : 0));
      if (n.sub) { c.fillStyle = col.ink2; c.font = `400 ${small() ? 11 : 12.5}px ${col.font}`; c.fillText(cut(n.sub, W - n.x - 16), n.x + 14, n.y + 9); }
    }
    if (dots.length || bursts.length) kick();
  };
  function kick() { if (!raf && seen && W) raf = requestAnimationFrame(frame); }
  const ro = new ResizeObserver(() => { const w = box.clientWidth, ht = box.clientHeight; if (!w || (w === W && ht === H)) return; W = w; H = ht; const d = Math.min(2, devicePixelRatio || 1); cv.width = W * d; cv.height = H * d; cv.style.width = W + "px"; cv.style.height = H + "px"; layout(); kick(); });
  const io = new IntersectionObserver(e => { seen = e.at(-1).isIntersecting; if (seen) kick(); });
  const at = e => { const r = cv.getBoundingClientRect(), x = e.clientX - r.left, y = e.clientY - r.top; return nodes.find(n => !n.rest && x < n.x + 14 && Math.abs(y - n.y) < 13); };
  cv.addEventListener("pointermove", e => { const n = at(e); if (n !== hover) { hover = n; cv.style.cursor = n ? "pointer" : ""; kick(); } });
  cv.addEventListener("click", e => { const n = at(e); if (n && onpick) onpick(n.ip); });
  ro.observe(box); io.observe(box); addEventListener("theme", css); css();
  return {
    rows() { if (seen && !document.hidden && !S.frozen) { S.fresh.slice(-60).forEach(add); kick(); } },
    net() { layout(); kick(); },
    stop() { ro.disconnect(); io.disconnect(); removeEventListener("theme", css); cancelAnimationFrame(raf); },
  };
}
