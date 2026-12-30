/** Disposition de la topologie : des nœuds du serveur aux coordonnées. Aucun accès à la page, donc essayable seul. */
export const SIZE = { box: [196, 60], leaf: [184, 38] };
const GAP = 22, DROP = 58, RAIL = 16, LINE = 8, COL = 10;

/** Ordre des appareils sous leur équipement : le numéro du port, ou la bande Wi-Fi la plus rapide d'abord. */
const order = (a, b) => (b.link?.wifi ? 1 : 0) - (a.link?.wifi ? 1 : 0) || (parseFloat(b.link?.band) || 0) - (parseFloat(a.link?.band) || 0) || (a.port ?? Infinity) - (b.port ?? Infinity) || 0;

/**
 * Rang de chaque nœud affiché : Internet, accès, passerelle, puis un rang par switch en cascade, les bornes ensemble, et tous les
 * appareils ensuite. Ce qui dépend d'un appareil ou d'une borne passe toujours en dessous.
 */
function rank(out, by) {
  const up = n => by.get(n.up1), top = n => ["net", "wan"].includes(n.k) || n.k === "gw" && (!up(n) || ["net", "wan"].includes(up(n).k));
  const heavy = new Set(), air = new Set(), R = new Map();
  for (const n of out) if (!["dev", "grp"].includes(n.k)) for (let p = up(n); p && !heavy.has(p.id); p = up(p)) heavy.add(p.id);
  const dev = n => ["dev", "grp"].includes(n.k) && !heavy.has(n.id);
  const some = l => l.reduce((a, n) => Math.max(a, R.get(n.id)), -1), run = (l, least) => { for (const n of l) R.set(n.id, Math.max(least, up(n) ? (R.get(n.up1) ?? -1) + 1 : 0)); };
  // `out` donne toujours un parent avant ses enfants.
  for (const n of out) if (n.k === "ap" || air.has(n.up1)) air.add(n.id);
  const head = out.filter(top), sw = out.filter(n => !top(n) && !dev(n) && !air.has(n.id)), ap = out.filter(n => !dev(n) && air.has(n.id));
  run(head, 0); const a = some(head) + 1; run(sw, a); const b = Math.max(a, some(sw) + 1); run(ap, b); const c = Math.max(b, some(ap) + 1);
  run(out.filter(dev), c);
  return { R, band: r => r >= c ? "dev" : r >= b ? "ap" : r >= a ? "sw" : head.find(n => R.get(n.id) === r)?.k };
}

/**
 * nodes : liste du serveur ; closed : identifiants repliés ; all : montrer aussi les nœuds masqués ; leaf : taille d'un appareil.
 * Rend { nodes, by, stages } ; chaque nœud reçoit x (centre), y (haut), w, h, up1 (parent affiché), leaf, inside (nombre replié) ;
 * stages : un étage par sorte d'équipement présente, de haut en bas ({ k, y, h }).
 */
export function layout(nodes, closed = new Set(), all = false, leaf = SIZE.leaf) {
  const src = new Map(nodes.map(n => [n.id, n])), by = new Map(), gone = n => n.hidden && !all;
  const parent = n => { const seen = new Set([n.id]); let p = src.get(n.p); while (p && gone(p) && !seen.has(p.id)) { seen.add(p.id); p = src.get(p.p); } return p && !gone(p) ? p.id : null; };
  for (const n of nodes) if (!gone(n)) by.set(n.id, { ...n, up1: parent(n), kids: [] });
  for (const n of [...by.values()]) {
    if (!n.group || ["net", "wan", "gw"].includes(n.k)) continue;
    const id = `g:${n.up1 || ""}:${n.group}`;
    if (!by.has(id)) by.set(id, { id, k: "grp", name: n.group, up1: n.up1, p: n.p, kids: [], link: {}, sure: true, up: true });
    n.up1 = id;
  }
  for (const n of by.values()) {                       // une boucle ne doit jamais bloquer la page
    const seen = new Set([n.id]); let p = by.get(n.up1);
    while (p) { if (seen.has(p.id)) { n.up1 = null; break; } seen.add(p.id); p = by.get(p.up1); }
  }
  for (const n of by.values()) by.get(n.up1)?.kids.push(n);
  const count = n => n.kids.reduce((a, c) => a + (c.k !== "grp") + count(c), 0);
  const out = [];
  const box = n => {
    const open = !closed.has(n.id);
    n.inside = open ? 0 : count(n); n.total = n.kids.length;
    n.leaf = (n.k === "dev" && !n.kids.length) || (n.k === "grp" && !open);
    [n.w, n.h] = n.leaf ? leaf : SIZE.box;
    out.push(n);
    if (!open || !n.kids.length) return { w: n.w, put: (x, y = 0) => { n.x = x + n.w / 2; n.y = y; } };
    let kids = n.kids, wans = [];
    if (n.k === "net") {                                // les accès Internet sur un rang, la suite sous eux
      wans = kids.filter(c => c.k === "wan");
      kids = [...kids.filter(c => c.k !== "wan"), ...wans.flatMap(w => closed.has(w.id) ? [] : w.kids)];
      for (const w of wans) { w.inside = closed.has(w.id) ? count(w) : 0; w.total = w.kids.length; [w.w, w.h] = SIZE.box; out.push(w); }
    }
    const boxes = kids.map(c => [c, box(c)]), leaves = boxes.filter(([c]) => c.leaf), rest = boxes.filter(([c]) => !c.leaf).map(([, b]) => b);
    if (leaves.length) {
      leaves.sort(([a], [b]) => order(a, b));
      const cols = Math.ceil(leaves.length / COL), per = Math.ceil(leaves.length / cols), lw = leaf[0] + RAIL;
      rest.unshift({ w: cols * lw + (cols - 1) * GAP / 2, put: x => leaves.forEach(([c, b], i) => {
        const col = Math.floor(i / per);
        c.rail = true; b.put(x + col * (lw + GAP / 2) + RAIL, (i % per) * (leaf[1] + LINE));
      }) });
    }
    const inner = rest.reduce((a, b) => a + b.w, 0) + GAP * Math.max(0, rest.length - 1), row = wans.length * (SIZE.box[0] + GAP) - GAP, w = Math.max(n.w, inner, row);
    return { w, put: x => {
      n.x = x + w / 2; n.y = 0;
      let at = x + (w - row) / 2;
      for (const c of wans) { c.x = at + c.w / 2; c.y = 0; at += c.w + GAP; }
      at = x + (w - inner) / 2;
      for (const b of rest) { b.put(at); at += b.w + GAP; }
    } };
  };
  let at = 0, first;
  for (const n of by.values()) if (!by.has(n.up1)) { const b = box(n); b.put(at); at += b.w + GAP * 2; first ??= n.x; }
  // Jusqu'ici, y ne donne que la place dans une colonne d'appareils ; le rang donne la hauteur.
  const { R, band } = rank(out, by), step = SIZE.box[1] + DROP, stages = [];
  for (const n of out) { n.x = Math.round(n.x - first); n.y += R.get(n.id) * step; }
  const low = out.reduce((a, n) => Math.max(a, n.y + n.h), 0) + DROP / 2;
  for (const r of [...new Set(R.values())].sort((a, b) => a - b)) if (stages.at(-1)?.k !== band(r)) stages.push({ k: band(r), y: r * step - DROP / 2 });
  stages.forEach((s, i) => { s.h = (stages[i + 1]?.y ?? low) - s.y; });
  // Un nœud déplacé à la main emmène ce qui dépend de lui, sauf ce qui a sa propre place.
  const moved = new Map(), shift = n => {
    if (moved.has(n.id)) return moved.get(n.id);
    const own = n.x0 !== undefined, up = by.get(n.up1), s = own ? [n.x0 - n.x, n.y0 - n.y] : up && up.k !== "wan" && up.k !== "net" ? shift(up) : [0, 0];
    moved.set(n.id, s); return s;
  };
  for (const n of out) { const o = src.get(n.id); if (o?.x != null && o?.y != null) { n.x0 = o.x; n.y0 = o.y; } }
  for (const n of out) shift(n);
  for (const n of out) { const [dx, dy] = moved.get(n.id), up = moved.get(n.up1) || [0, 0]; n.x += dx; n.y += dy; n.rail = !!n.rail && dx === up[0] && dy === up[1]; }
  return { nodes: out, by: new Map(out.map(n => [n.id, n])), stages };
}

/** Tracé à angles droits arrondis. */
export function line(pts, r = 9) {
  let d = `M${pts[0]}`;
  for (let i = 1; i < pts.length - 1; i++) {
    const [a, b, c] = [pts[i - 1], pts[i], pts[i + 1]], u = Math.hypot(b[0] - a[0], b[1] - a[1]), v = Math.hypot(c[0] - b[0], c[1] - b[1]), k = Math.min(r, u / 2, v / 2);
    if (!u || !v) { d += `L${b}`; continue; }
    d += `L${b[0] + (a[0] - b[0]) * k / u},${b[1] + (a[1] - b[1]) * k / u}Q${b} ${b[0] + (c[0] - b[0]) * k / v},${b[1] + (c[1] - b[1]) * k / v}`;
  }
  return d + `L${pts.at(-1)}`;
}
/** Chemin d'un lien, toujours du parent `a` vers l'enfant `b`. */
export function path(a, b) {
  const y = a.y + a.h;
  if (b.rail) { const rail = b.x - b.w / 2 - RAIL + 5, my = b.y + b.h / 2; return line([[a.x, y], [a.x, y + DROP / 2], [rail, y + DROP / 2], [rail, my], [b.x - b.w / 2, my]]); }
  if (b.y > y + 14) { const m = Math.max(y + 7, Math.min(y + DROP / 2, b.y - 7)); return a.x === b.x ? `M${a.x},${y}L${b.x},${b.y}` : line([[a.x, y], [a.x, m], [b.x, m], [b.x, b.y]]); }
  const side = b.x >= a.x ? 1 : -1, x1 = a.x + side * a.w / 2, x2 = b.x - side * b.w / 2, y1 = a.y + a.h / 2, y2 = b.y + b.h / 2, c = Math.max(40, Math.abs(x2 - x1) / 2);
  return `M${x1},${y1}C${x1 + side * c},${y1} ${x2 - side * c},${y2} ${x2},${y2}`;
}
