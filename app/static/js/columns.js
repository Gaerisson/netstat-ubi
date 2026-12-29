// Colonnes d'un tableau : ordre, largeur et visibilité, en une chaîne courte (« t,src:220,-why »). Sans import : testé avec node.
const MIN = 48, MAX = 900;

/** Colonnes complètes d'après la chaîne enregistrée : l'inconnu est ignoré, une colonne nouvelle prend sa place d'origine. */
export function parse(saved, keys) {
  const out = [];
  for (const part of String(saved || "").split(",")) {
    const [, off, k, w] = /^(-?)([a-z0-9]+)(?::(.*))?$/.exec(part) || [];
    if (keys.includes(k) && !out.some(c => c.k === k)) out.push({ k, off: !!off, w: +w > 0 ? Math.max(MIN, Math.min(MAX, Math.round(+w))) : 0 });
  }
  keys.forEach((k, i) => {
    if (out.some(c => c.k === k)) return;
    const after = i ? out.findIndex(c => c.k === keys[i - 1]) + 1 : 0;
    out.splice(after, 0, { k, off: false, w: 0 });
  });
  return out.some(c => !c.off) ? out : out.map(c => ({ ...c, off: false }));
}

/** Chaîne à enregistrer, vide quand tout est d'origine. */
export function dump(list, keys) {
  const s = list.map(c => (c.off ? "-" : "") + c.k + (c.w ? ":" + c.w : "")).join();
  return s === keys.join() ? "" : s;
}

/** Colonne `k` placée au rang `to`. */
export function move(list, k, to) {
  const c = list.find(x => x.k === k), rest = list.filter(x => x !== c);
  if (c) rest.splice(Math.max(0, to), 0, c);
  return rest;
}

/** Colonne `k` échangée avec sa voisine visible, d'un côté (-1) ou de l'autre (1). */
export function step(list, k, by) {
  let i = list.findIndex(c => c.k === k) + by;
  while (list[i]?.off) i += by;
  return list[i] ? move(list, k, i) : list;
}

/** Affiche ou masque ; la dernière colonne visible reste. */
export const show = (list, k, on) => on || list.some(c => c.k !== k && !c.off) ? list.map(c => c.k === k ? { ...c, off: !on } : c) : list;
export const size = (list, k, w) => list.map(c => c.k === k ? { ...c, w: w ? Math.max(MIN, Math.min(MAX, Math.round(w))) : 0 } : c);
