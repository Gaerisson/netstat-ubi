/** Particules au-dessus d'un plan SVG : un calque à part, pour que le plan exporté reste net. */
import { pace, fit, dots, thin, way, at } from "./particles.js";

const MOST = 900, STEP = 7, LANE = 1.8, PARTS = 4;     // particules au plus, pas d'échantillonnage du tracé, écart entre les deux sens, morceaux d'une traîne
const calm = matchMedia("(prefers-reduced-motion: reduce)");

/**
 * canvas : calque ; links() rend [{ id, el (tracé SVG, du parent vers l'enfant), down, up, dim }] ; view() rend { k, x, y } ; look() l'aspect choisi.
 * wake() est à appeler après chaque dessin : la boucle s'arrête d'elle-même quand rien ne circule.
 */
export function drift(canvas, { links, view, look = () => "fine" }) {
  const c = canvas.getContext("2d"), run = new Map(), ways = new Map();
  let frame = 0, last = 0, ink = null, tick = 0;
  const track = l => {
    const d = l.el.getAttribute("d"), w = ways.get(l.id); if (w?.d === d) return w;
    const n = l.el.getTotalLength(), pts = []; for (let i = 0, m = Math.max(1, Math.ceil(n / STEP)); i <= m; i++) { const p = l.el.getPointAtLength(n * i / m); pts.push([p.x, p.y]); }
    const v = Object.assign(way(pts), { d }); ways.set(l.id, v); return v;
  };
  const sprites = () => { const s = getComputedStyle(canvas), a = s.getPropertyValue("--in").trim(), b = s.getPropertyValue("--out").trim(); if (ink?.key !== a + b) ink = { key: a + b, down: a, up: b }; };
  function step(now) {
    frame = 0;
    const dt = Math.min(.05, (now - last) / 1000 || 0), v = view(), W = canvas.clientWidth, H = canvas.clientHeight, r = Math.min(2, devicePixelRatio || 1); last = now;
    if (!canvas.isConnected) return;
    if (canvas.width !== Math.round(W * r) || canvas.height !== Math.round(H * r)) { canvas.width = Math.round(W * r); canvas.height = Math.round(H * r); }
    c.setTransform(1, 0, 0, 1, 0, 0); c.clearRect(0, 0, canvas.width, canvas.height);
    if (!v || !W) return;
    if (tick++ % 40 === 0) sprites();
    const live = [], seen = new Set();
    for (const l of links()) {
      seen.add(l.id);
      for (const side of ["down", "up"]) {
        const want = pace(l[side], look()), key = l.id + side; if (!want) { run.delete(key); continue; }
        const s = run.get(key) || { ...want, at: Math.random() * want.gap }; run.set(key, s);
        const ease = Math.min(1, dt * 2.5); for (const f of ["speed", "gap", "size", "tail"]) s[f] += (want[f] - s[f]) * ease;       // une mesure nouvelle change l'allure sans à-coup
        s.at += s.speed * dt; live.push([l, s, side === "up", track(l)]);
      }
    }
    for (const id of ways.keys()) if (!seen.has(id)) { ways.delete(id); run.delete(id + "down"); run.delete(id + "up"); }
    const less = thin(live.map(([, s, , w]) => [w.total, s.gap]), MOST);
    c.setTransform(r * v.k, 0, 0, r * v.k, r * v.x, r * v.y);
    const lane = Math.max(LANE, 1.4 / v.k);
    c.lineCap = "round";
    for (const [l, s, up, w] of live) {
      const size = fit(s.size, v.k), o = up ? lane : -lane, tail = s.tail * Math.max(1, .5 / v.k), back = up ? 1 : -1, dim = l.dim ? .15 : 1;
      c.fillStyle = c.strokeStyle = up ? ink.up : ink.down; c.lineWidth = size * 2;
      for (const d of dots(w.total, s.at, s.gap * less, up)) {
        const [x, y] = at(w, d), edge = Math.max(0, Math.min(1, d / 12, (w.total - d) / 12)) * dim;                           // naît et s'éteint au bord des boîtes
        if (tail > .5) {                                 // la traîne suit le tracé, coudes compris ; celle d'une comète s'efface
          let px = x, py = y;
          for (let i = 1; i <= PARTS; i++) {
            const [qx, qy] = at(w, Math.max(0, Math.min(w.total, d + back * tail * i / PARTS)));
            c.globalAlpha = edge * (look() === "comet" ? .6 * (1 - (i - 1) / PARTS) : .9); c.beginPath(); c.moveTo(px + o, py + o); c.lineTo(qx + o, qy + o); c.stroke(); px = qx; py = qy;
          }
        }
        if (look() !== "flow") { c.globalAlpha = edge; c.beginPath(); c.arc(x + o, y + o, size, 0, 7); c.fill(); }
      }
    }
    c.globalAlpha = 1;
    if (live.length && !calm.matches) frame = requestAnimationFrame(step);
  }
  const wake = () => { if (!frame) { last = performance.now(); frame = requestAnimationFrame(step); } };
  calm.addEventListener("change", wake);
  return { wake, stop() { cancelAnimationFrame(frame); calm.removeEventListener("change", wake); } };
}
