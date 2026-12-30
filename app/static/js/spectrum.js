/** Place de chaque borne dans sa bande, en parts de largeur (0 à 1). Calcul pur : aucun affichage ici. */
const span = (a, b, by) => Array.from({ length: (b - a) / by + 1 }, (_, i) => a + i * by);
/** Blocs de canaux contigus : en 5 GHz, les trous entre blocs ne sont pas dessinés. */
const FIVE = [span(36, 64, 4), span(100, 144, 4), span(149, 177, 4)];
const real = v => typeof v === "number" && isFinite(v);

/** 2,4 GHz : les canaux se chevauchent, l'axe suit donc la fréquence. */
function low() {
  const at = ch => ch === 14 ? 2484 : 2407 + 5 * ch, x = f => Math.min(1, Math.max(0, (f - 2400) / 95));
  return { ticks: span(1, 13, 1).map(ch => ({ ch, x: x(at(ch)) })), has: ch => ch >= 1 && ch <= 14,
    // En 40 MHz la passerelle ne dit pas de quel côté le canal s'élargit : vers le milieu de la bande.
    place: (ch, bw) => { const c = at(ch) + (bw >= 40 ? ch <= 7 ? 10 : -10 : 0), w = Math.min(bw, 40) / 2; return { lo: ch, hi: ch, x0: x(c - w), x1: x(c + w) }; } };
}

/** 5 et 6 GHz : une colonne par canal de 20 MHz ; un canal large couvre tout son bloc. */
function high(groups) {
  const all = groups.flat(), n = all.length;
  return { ticks: all.map((ch, i) => ({ ch, x: (i + .5) / n })), has: ch => all.includes(ch),
    place: (ch, bw) => {
      const g = groups.find(g => g.includes(ch)), k = Math.max(1, Math.round(bw / 20)), a = Math.floor(g.indexOf(ch) / k) * k, b = Math.min(g.length, a + k) - 1, at = all.indexOf(g[0]);
      return { lo: g[a], hi: g[b], x0: (at + a) / n, x1: (at + b + 1) / n };
    } };
}

/** `aps` : bornes avec leurs radios. `near` : réseaux voisins comptés par canal, ou null si la passerelle ne les donne pas. */
export function spectrum(aps, near) {
  const out = [];
  for (const band of ["2.4", "5", "6"]) {
    const rs = aps.flatMap(a => (a.radios || []).filter(r => r.band === band).map(r => ({ a, r })));
    if (!rs.length) continue;
    const seen = Array.isArray(near) ? near.filter(v => v.band === band) : null;
    // Le haut de la bande 6 GHz n'est pas ouvert partout : montré seulement s'il sert.
    const top = band === "6" && [...rs.map(x => x.r), ...seen || []].some(v => v.ch > 93) ? 233 : 93;
    const axis = band === "2.4" ? low() : high(band === "5" ? FIVE : [span(1, top, 4)]);
    out.push({ band, ticks: axis.ticks,
      rows: rs.map(({ a, r }) => {
        const util = real(r.util) ? Math.min(100, Math.max(0, r.util)) : null, interf = util === null ? null : Math.min(util, Math.max(0, r.interf || 0));
        return { id: a.id, name: a.name, ch: r.ch, bw: r.bw || null, util, interf, own: util === null ? null : util - interf, ...(axis.has(r.ch) ? axis.place(r.ch, r.bw || 20) : { lo: null, hi: null, x0: null, x1: null }) };
      }),
      near: seen && seen.filter(v => axis.has(v.ch)).map(v => { const p = axis.place(v.ch, 20); return { ch: v.ch, n: v.n, sig: v.sig, x: (p.x0 + p.x1) / 2 }; }) });
  }
  return out;
}
