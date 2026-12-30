// Mode Fun des tableaux : une toile transparente posée sur la page, partagée par tous les tableaux.
// Elle n'existe et ne tourne que le temps des effets.
import { h } from "./dom.js";
import { calm, colors } from "./canvas.js";
import { blaster, pick } from "./blast.js";
import { look } from "./flowset.js";
import { L } from "./i18n.js";

const BLOCKS = 8, OTHERS = 10, STEP = 70;
let fx, c, x, raf = 0, last = 0, W = 0, H = 0, timers = new Set();
const on = () => look().fun && !calm.matches && !document.hidden;

function frame(t) {
  raf = 0;
  const w = innerWidth, ht = innerHeight, d = Math.min(1.5, devicePixelRatio || 1);
  if (w !== W || ht !== H) { W = w; H = ht; c.width = W * d; c.height = H * d; }
  fx.step(last ? Math.min(100, t - last) : 16); last = t;
  x.setTransform(d, 0, 0, d, 0, 0); x.clearRect(0, 0, W, H);
  if (!fx.busy || !on()) { fx.clear(); c.remove(); last = 0; return; }
  const C = colors(), [dx, dy] = fx.shift();
  x.translate(dx, dy); fx.draw(x, C);
  if (fx.combo > 2) {     // une série seulement, sur un fond : le tableau reste lisible dessous
    x.fillStyle = C.sf2; x.strokeStyle = C.no; x.lineWidth = 1; x.beginPath(); x.roundRect(W / 2 - 62, H - 84, 124, 66, 14); x.fill(); x.stroke();
    fx.score(x, W / 2, H - 30, C, L("bloquées", "blocked"));
  }
  raf = requestAnimationFrame(frame);
}
function show(host) {
  if (!c) { c = h("canvas.boom", { "aria-hidden": "true" }); x = c.getContext("2d"); fx = blaster(Math.random, L(false, true)); }
  if (c.parentNode !== host) host.append(c);
  if (!raf) raf = requestAnimationFrame(frame);
}
/** Joue une animation CSS une seule fois : la classe s'en va ensuite, sinon une ligne déplacée la rejouerait. */
const kick = (e, name) => {
  e.classList.remove("new", name); void e.offsetWidth; e.classList.add(name);
  e.onanimationend = v => { if (v.target === e) e.classList.remove(name); };      // celles des lignes remontent aussi jusqu'au cadre
};

function fire(e, kind) {
  const box = e.closest(".tw"), cell = e.querySelector(".c-v") || e.firstElementChild;
  if (!e.isConnected || !box || !cell || !on()) return;
  const host = e.closest("dialog") || document.body, r = e.getBoundingClientRect(), b = box.getBoundingClientRect(), m = (cell.querySelector(".vd .ic") || cell).getBoundingClientRect();
  if (host === document.body && document.querySelector("dialog[open]")) return;
  const left = Math.max(r.left, b.left, 0), right = Math.min(r.right, b.right, innerWidth), y = cell.querySelector(".vd .ic") ? m.top + m.height / 2 : r.top + r.height / 2;
  if (!r.height || right - left < 40 || y < Math.max(0, b.top) || y > Math.min(innerHeight, b.bottom)) return;
  show(host);
  const px = Math.min(right - 12, Math.max(left + 12, m.left + m.width / 2));
  if (kind !== "no") { fx.arrive(px, y, kind, { fun: true, r: 13 }); return; }      // autour de l'icône, sans couvrir le mot
  const was = fx.mega;
  fx.block(px, y, { fun: true }); fx.shatter(left, r.top, right - left, r.height);
  kick(e, "hit");
  if (fx.mega > was) kick(box, "quake");
}

/** Anime les lignes qui viennent d'arriver : make() a posé leur couleur dans e.hot. */
export function boom(body) {
  const l = [...body.children].filter(e => e.hot);
  if (!l.length) return;
  const go = on() ? pick(l.map(e => [e, e.hot]), ([, k]) => k === "no", BLOCKS, OTHERS) : [];
  for (const e of l) e.hot = "";
  if (timers.size > 60) return;
  go.forEach(([e, k], i) => { const id = setTimeout(() => { timers.delete(id); fire(e, k); }, i * STEP); timers.add(id); });
}
