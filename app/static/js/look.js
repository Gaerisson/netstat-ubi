// Aspect de la carte en direct : choix enregistrés dans ce navigateur, couleurs et tailles qui en découlent.
export const CHOICES = { dns: ["right", "mid"], hue: ["way", "verdict"], size: ["rate", "count", "same"], link: [true, false], pace: [1, .5, 2], fun: [false, true] };

/** Choix lus du navigateur ; ce qui manque ou n'existe plus reprend la première valeur. Le mode Fun ne dure qu'une visite. */
export const read = raw => {
  let v = null;
  try { v = JSON.parse(raw || "null"); } catch { /* réglage illisible : valeurs d'origine */ }
  return Object.fromEntries(Object.entries(CHOICES).map(([k, l]) => [k, k !== "fun" && l.includes(v?.[k]) ? v[k] : l[0]]));
};
/** Trace d'une ouverture de port : écrite avant la décision du pare-feu, elle ne dit pas que la connexion est entrée. */
export const traced = r => !r.b && !!r.redir && r.k !== "dns";
/** Trace venue d'un pays que la passerelle n'accepte pas en entrée : très probablement bloquée juste après. */
export const abroad = (r, geo) => !!geo && traced(r) && !!r.cc && geo.countries.includes(r.cc) !== geo.allow;
/** Une trace n'entre dans les totaux par pays que si la passerelle accepte ce pays ; sinon rien ne dit que la connexion est entrée. */
export const counted = (r, geo) => !traced(r) || !!geo && !abroad(r, geo);
/** Service en ligne vraiment en panne : ni maintenance, ni simple perturbation. */
export const down = r => r.state === "major" || r.state === "critical";
/** Couleur d'une connexion : par sens, ou seulement autorisée et bloquée. Un refus reste toujours visible. */
export const hue = (r, by) => r.b ? "no" : traced(r) ? "warn" : r.s === "dns" ? "dns" : by === "way" ? r.s : "ok";
/** Importance de 0 à 1 : débit en Mbit/s ou nombre de connexions, sur une échelle logarithmique. */
export const bulk = (v, by) => by === "same" || !(v > 0) ? 0 : Math.min(1, by === "rate" ? Math.log10(1 + v * 10) / 5 : Math.log10(1 + v) / 5);

/** Vitesse des liens filaires, par adresse. Le plan ne porte pas l'adresse des appareils : elle vient de leur fiche. */
export function speeds(nodes, clients) {
  const at = new Map((clients || []).map(c => [c.id, c.ip]));
  return new Map((nodes || []).filter(n => n.link?.speed && !n.link.wifi).map(n => [n.ip || at.get(n.id), n.link.speed]).filter(([ip]) => ip));
}

/** Une petite courbe ne se dessine qu'avec assez de points, et s'ils bougent : sinon ce n'est qu'un trait. */
export const trend = v => v.length >= 5 && new Set(v).size > 1;
