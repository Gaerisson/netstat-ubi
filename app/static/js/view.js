/** Vue d'une carte : grossissement `z` et décalage `x, y` en pixels. Calculs seuls, sans page, pour rester vérifiables. */
const PAUSE = 400;
const hold = (v, room, z) => Math.min(0, Math.max(room - room * z, v)) || 0;
/** La carte ne quitte jamais son cadre. */
export const slide = (v, x, y, W, H) => ({ z: v.z, x: hold(x, W, v.z), y: hold(y, H, v.z) });
/** Point de la carte sous un point de l'écran. */
export const under = (v, x, y) => [(x - v.x) / v.z, (y - v.y) / v.z];
/** Grossit de `by` en gardant fixe le point visé. */
export const scale = (v, by, x, y, W, H, top = 6) => {
  const z = Math.min(top, Math.max(1, v.z * by)), [a, b] = under(v, x, y);
  return slide({ z }, x - a * z, y - b * z, W, H);
};
/** Que faire d'un cran de molette : "zoom", "hold" (ne rien laisser bouger) ou "" (la page défile).
    La carte ne retient pas la page : vue entière vers l'arrière, ou défilement déjà en cours quand elle passe sous le pointeur. */
export const wheel = (e, zoomed, rolled, taken) => {
  if (e.ctrlKey || e.metaKey) return "zoom";
  if (!e.deltaY || rolled < PAUSE && taken >= PAUSE) return "";
  if (e.deltaY < 0 || zoomed) return "zoom";
  return taken < PAUSE ? "hold" : "";
};
/** Rapport de grossissement d'un cran, borné ; certains navigateurs comptent en lignes et non en pixels. */
export const factor = e => Math.exp(-Math.max(-240, Math.min(240, e.deltaY * (e.deltaMode ? 33 : 1))) / 300);
