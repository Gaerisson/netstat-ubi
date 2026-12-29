// Forme des courbes, sans dépendance : quel tracé choisir, et comment le dessiner.
export const SHAPES = ["smooth", "line", "steps", "bars"];
const THEME = { abysse: "smooth", aurore: "smooth", neon: "steps", braise: "bars", givre: "line", prairie: "smooth" };
/** Le choix de la personne s'il est connu, sinon la forme qui va avec le thème. */
export const shape = (own, theme) => SHAPES.includes(own) ? own : THEME[theme] || "smooth";

const r = v => Math.round(v * 10) / 10;
const straight = p => p.map((q, i) => (i ? "L" : "M") + r(q[0]) + " " + r(q[1])).join("");
/** Courbe lissée qui passe par chaque mesure sans jamais dépasser (interpolation monotone). */
const smooth = p => {
  if (p.length < 3) return straight(p);
  const n = p.length - 1, m = [], k = [];
  for (let i = 0; i < n; i++) m[i] = (p[i + 1][1] - p[i][1]) / (p[i + 1][0] - p[i][0] || 1);
  k[0] = m[0]; k[n] = m[n - 1];
  for (let i = 1; i < n; i++) k[i] = m[i - 1] * m[i] <= 0 ? 0 : 2 * m[i - 1] * m[i] / (m[i - 1] + m[i]);
  let d = `M${r(p[0][0])} ${r(p[0][1])}`;
  for (let i = 0; i < n; i++) { const e = (p[i + 1][0] - p[i][0]) / 3; d += `C${r(p[i][0] + e)} ${r(p[i][1] + k[i] * e)} ${r(p[i + 1][0] - e)} ${r(p[i + 1][1] - k[i + 1] * e)} ${r(p[i + 1][0])} ${r(p[i + 1][1])}`; }
  return d;
};
/** Tracé d'une suite de points : lissé, droit ou en escalier. */
export const trace = (kind, p) => kind === "steps" ? p.map((q, i) => i ? `H${r(q[0])}V${r(q[1])}` : `M${r(q[0])} ${r(q[1])}`).join("") : kind === "line" ? straight(p) : smooth(p);

/** Barres posées sur la ligne y0. Des points trop serrés partagent une barre, qui garde la valeur la plus haute. */
export function columns(p, y0) {
  const x0 = p[0][0], x1 = p.at(-1)[0], w = Math.max(6, (x1 - x0) / (p.length - 1 || 1)), top = new Map();
  for (const [x, y] of p) { const k = Math.round((x - x0) / w); if (!top.has(k) || Math.abs(y - y0) > Math.abs(top.get(k) - y0)) top.set(k, y); }
  return [...top].map(([k, y]) => {
    const c = x0 + k * w, a = Math.max(x0, c - w / 2 + .75), b = Math.max(a + 2, Math.min(x1, c + w / 2 - .75));
    return `M${r(a)} ${r(y0)}V${r(y)}H${r(b)}V${r(y0)}Z`;
  }).join("");
}
