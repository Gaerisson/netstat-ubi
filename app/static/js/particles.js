/** Particules d'un lien : allure selon le débit, places le long du tracé. Aucun accès à la page, donc essayable seul. */
const LEAST = .02, MOST = 2000;                        // Mb/s : en dessous rien ne passe vraiment, au-dessus l'allure ne monte plus

/** Aspects au choix : [écart, rayon, traîne], chacun de presque rien au débit le plus fort (unités du plan). */
const LOOK = { fine: [[160, 9], [.8, 1.4], [0, 0]], comet: [[200, 26], [.8, 1.4], [9, 24]], flow: [[150, 40], [.7, 1.2], [10, 30]] };
export const LOOKS = [...Object.keys(LOOK), "off"];

/** Allure pour un débit en Mb/s : { speed (px/s), gap (px entre deux particules), size (rayon), tail (longueur de traîne) }, ou null si rien n'est à montrer. */
export function pace(mbps, look = "fine") {
  const l = LOOK[look]; if (!l || !(mbps >= LEAST)) return null;
  const k = Math.log(Math.min(MOST, mbps) / LEAST) / Math.log(MOST / LEAST), mix = ([a, b]) => a + (b - a) * k;      // un débit cent fois plus fort se voit sans rendre les petits invisibles
  return { speed: 30 + 170 * k * k, gap: l[0][0] * (l[0][1] / l[0][0]) ** k, size: mix(l[1]), tail: mix(l[2]) };
}
/** Rayon à dessiner pour un plan affiché à l'échelle k : entre 0,8 et 2 pixels d'écran, quel que soit le zoom. */
export const fit = (size, k) => Math.min(2 / k, Math.max(.8 / k, size));
/** Distances des particules sur un lien de longueur `total`, après un chemin `run` ; `up` : dans l'autre sens. */
export function dots(total, run, gap, up = false) {
  const out = [];
  if (total > 0) for (let d = run % gap; d <= total; d += gap) out.push(up ? total - d : d);
  return out;
}
/** De combien écarter les particules pour ne pas en dessiner plus de `most` ; list : [longueur, écart]. */
export const thin = (list, most) => Math.max(1, list.reduce((n, [total, gap]) => n + total / gap, 0) / most);

/** Tracé fait de points, avec sa longueur cumulée. */
export function way(pts) {
  const len = [0];
  for (let i = 1; i < pts.length; i++) len.push(len[i - 1] + Math.hypot(pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1]));
  return { pts, len, total: len.at(-1) };
}
export function at(w, d) {
  let lo = 0, hi = w.len.length - 1;
  while (hi - lo > 1) { const m = (lo + hi) >> 1; if (w.len[m] <= d) lo = m; else hi = m; }
  const k = Math.max(0, Math.min(1, (d - w.len[lo]) / (w.len[hi] - w.len[lo] || 1))), a = w.pts[lo], b = w.pts[hi];
  return [a[0] + (b[0] - a[0]) * k, a[1] + (b[1] - a[1]) * k];
}
