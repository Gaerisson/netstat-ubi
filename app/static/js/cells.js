/** Grille des adresses d'un réseau : calcul pur, sans page. Une case par adresse, par blocs de 256. */
const MAX = 8;      // blocs dessinés au plus : au-delà, la grille ne se lit plus

const num = ip => { const p = String(ip || "").split("."); return p.length === 4 && p.every(x => /^\d{1,3}$/.test(x) && +x < 256) ? p.reduce((n, x) => n * 256 + +x, 0) : null; };
const dot = n => [24, 16, 8, 0].map(s => Math.floor(n / 2 ** s) % 256).join(".");

/** {blocks: [{from, cells: [{ip, st: net|gw|fixed|lease|free, on, out, auto, zone, who}]}], more: blocs non montrés, off: appareils hors du réseau} */
export function grid(n) {
  const [ip, bits] = String(n.subnet || "").split("/"), host = num(ip), none = { blocks: [], more: 0, off: [] };
  if (host === null || !/^\d{1,2}$/.test(bits || "") || +bits > 32) return none;
  const size = 2 ** (32 - bits), a = Math.floor(host / size) * size, b = a + size - 1, inside = k => k !== null && k >= a && k <= b;
  const gw = num(n.gw), zones = (n.ranges || []).map(r => [num(r.from), num(r.to)]), start = n.on ? num(n.start) : null, stop = n.on ? num(n.stop) : null;
  const at = new Map(), off = [];
  const put = (k, r, fixed, on) => { const c = at.get(k); if (!c) at.set(k, { fixed, on, who: [r] }); else { c.fixed ||= fixed; c.on ||= on; if (!c.who.includes(r)) c.who.push(r); } };
  for (const r of n.rows || []) {
    const f = num(r.fixed), now = num(r.ip);
    if (inside(f)) put(f, r, true, !!r.online && (now === null || now === f));
    if (inside(now) && now !== f) put(now, r, false, !!r.online);
    if (!inside(f) && !inside(now) && (f ?? now) !== null) off.push(r);
  }
  const block = k => a + Math.floor((k - a) / 256) * 256, total = Math.max(1, size / 256);
  // petit réseau : tout ; grand réseau : seulement les blocs où il y a quelque chose
  const seen = total <= 4 ? Array.from({ length: total }, (_, i) => a + i * 256)
    : [...new Set([...(inside(gw) ? [gw] : []), ...at.keys(), ...zones.filter(z => inside(z[0])).map(z => z[0])].map(block))].sort((x, y) => x - y).slice(0, MAX);
  const cell = k => {
    const c = at.get(k), edge = size > 2 && (k === a || k === b);
    return { ip: dot(k), st: k === gw ? "gw" : c ? c.fixed ? "fixed" : "lease" : edge ? "net" : "free", on: k === gw || !!c?.on, out: !!c && c.who.some(r => r.plan?.st === "out"),
      auto: start !== null && stop !== null && k >= start && k <= stop, zone: zones.findIndex(z => z[0] !== null && k >= z[0] && k <= z[1]), who: c?.who || [] };
  };
  return { blocks: seen.map(s => ({ from: dot(s), cells: Array.from({ length: Math.min(256, size) }, (_, i) => cell(s + i)) })), more: total - seen.length, off };
}

/** Place et remplissage de chaque plage dans son réseau, dans l'ordre des adresses : at et w en % du réseau, pct en % de la plage. */
export function spans(n) {
  const [ip, bits] = String(n.subnet || "").split("/"), host = num(ip);
  if (host === null || !/^\d{1,2}$/.test(bits || "") || +bits > 32) return [];
  const size = 2 ** (32 - bits), a = Math.floor(host / size) * size, b = a + size - 1;
  return (n.ranges || []).map((r, i) => {
    const from = num(r.from), to = num(r.to), all = to - from + 1, used = Math.min(all, Math.max(0, all - (r.left || 0))), raw = used / all * 100;
    return { i, from, to, at: (Math.max(from, a) - a) / size * 100, w: (Math.min(to, b) - Math.max(from, a) + 1) / size * 100, size: all, used, pct: used && used < all ? Math.min(99, Math.max(1, Math.round(raw))) : Math.round(raw) };
  }).filter(x => x.from !== null && x.to !== null && x.from <= b && x.to >= a).sort((x, y) => x.from - y.from).map(({ from, to, ...x }) => x);
}
