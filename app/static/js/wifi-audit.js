/** Contrôle du Wi-Fi d'après les relevés de la passerelle : ce qui gêne, borne par borne. Aucun import, testé seul. */
const ORDER = { bad: 0, warn: 1, info: 2 };

/** Premier et dernier canal occupés par une radio, sur la bande donnée. */
export function span(band, ch, bw) {
  if (!ch) return null;
  if (band === "2.4") return bw >= 40 ? [ch - 2, ch + 6] : [ch - 2, ch + 2];
  const n = Math.max(1, Math.round((bw || 20) / 20)), base = band === "6" ? 1 : ch >= 149 ? 149 : 36, first = base + Math.floor((ch - base) / (4 * n)) * 4 * n;
  return [first, first + 4 * (n - 1)];
}
const cross = (a, b) => a && b && a[0] <= b[1] && b[0] <= a[1];

export function audit(aps, clients) {
  const out = [], add = (k, sev, x) => out.push({ k, sev, ...x }), up = aps.filter(a => a.up);
  for (const a of aps) {
    const at = { ap: a.name, id: a.id };
    if (!a.up) { add("down", "bad", at); continue; }
    for (const r of a.radios || []) {
      const x = { ...at, band: r.band, ch: r.ch };
      if (r.band === "2.4") {
        if (r.ch && ![1, 6, 11].includes(r.ch)) add("channel", "warn", x);
        if (r.bw >= 40) add("width", "warn", { ...x, v: r.bw });
        if (r.pw >= 20 && up.length > 1) add("power", "info", { ...x, v: r.pw });
      }
      if (r.util > 70) add("busy", r.util > 90 ? "bad" : "warn", { ...x, v: r.util });
      if (r.interf > 40) add("interf", "warn", { ...x, v: r.interf });
      if (r.retry > 15) add("retry", "warn", { ...x, v: r.retry });
    }
    if (a.link && a.link < 1000) add("cable", "warn", { ...at, v: a.link });
    if (a.update) add("update", "info", at);
  }
  const all = up.flatMap(a => (a.radios || []).map(r => ({ ap: a.name, id: a.id, band: r.band, ch: r.ch, s: span(r.band, r.ch, r.bw) }))), seen = new Set();
  for (const x of all) {
    if (seen.has(x)) continue;
    const near = all.filter(y => y === x || y.id !== x.id && !seen.has(y) && y.band === x.band && (x.band === "2.4" ? x.ch && x.ch === y.ch : cross(x.s, y.s)));
    if (near.length < 2) continue;
    near.forEach(y => seen.add(y));
    add("same", near.length > 2 ? "warn" : "info", { ap: x.ap, id: x.id, band: x.band, ch: x.ch, with: near.map(y => y.ap) });
  }
  for (const c of clients) if (!c.wired && c.on !== false && !c.hidden && c.sig != null && c.sig < -75) add("weak", c.sig < -80 ? "warn" : "info", { dev: c.name || c.ip || c.id, id: c.id, ip: c.ip, ap: c.ap, v: c.sig });
  return out.sort((a, b) => ORDER[a.sev] - ORDER[b.sev]);
}
