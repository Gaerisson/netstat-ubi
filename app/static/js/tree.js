/** Disposition de la topologie : des nœuds du serveur aux coordonnées. Aucun accès à la page, donc essayable seul. */
export const SIZE = { box: [196, 60], leaf: [184, 38] };
const GAP = 22, DROP = 58, RAIL = 16, LINE = 8, COL = 10;

/**
 * nodes : liste du serveur ; closed : identifiants repliés ; all : montrer aussi les nœuds masqués ; leaf : taille d'un appareil.
 * Rend { nodes, by } ; chaque nœud reçoit x (centre), y (haut), w, h, up1 (parent affiché), leaf, inside (nombre replié).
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
    if (!open || !n.kids.length) return { w: n.w, put: (x, y) => { n.x = x + n.w / 2; n.y = y; } };
    let kids = n.kids, wans = [];
    if (n.k === "net") {                                // les accès Internet sur un rang, la suite sous eux
      wans = kids.filter(c => c.k === "wan");
      kids = [...kids.filter(c => c.k !== "wan"), ...wans.flatMap(w => closed.has(w.id) ? [] : w.kids)];
      for (const w of wans) { w.inside = closed.has(w.id) ? count(w) : 0; w.total = w.kids.length; [w.w, w.h] = SIZE.box; out.push(w); }
    }
    const boxes = kids.map(c => [c, box(c)]), leaves = boxes.filter(([c]) => c.leaf), rest = boxes.filter(([c]) => !c.leaf).map(([, b]) => b);
    if (leaves.length) {
      const cols = Math.ceil(leaves.length / COL), per = Math.ceil(leaves.length / cols), lw = leaf[0] + RAIL;
      rest.unshift({ w: cols * lw + (cols - 1) * GAP / 2, put: (x, y) => leaves.forEach(([c, b], i) => {
        const col = Math.floor(i / per);
        c.rail = true; b.put(x + col * (lw + GAP / 2) + RAIL, y + (i % per) * (leaf[1] + LINE));
      }) });
    }
    const inner = rest.reduce((a, b) => a + b.w, 0) + GAP * Math.max(0, rest.length - 1), row = wans.length * (SIZE.box[0] + GAP) - GAP, w = Math.max(n.w, inner, row);
    return { w, put: (x, y) => {
      n.x = x + w / 2; n.y = y;
      let at = x + (w - row) / 2;
      for (const c of wans) { c.x = at + c.w / 2; c.y = y + n.h + DROP; at += c.w + GAP; }
      at = x + (w - inner) / 2;
      for (const b of rest) { b.put(at, y + (n.h + DROP) * (wans.length ? 2 : 1)); at += b.w + GAP; }
    } };
  };
  let at = 0, first;
  for (const n of by.values()) if (!by.has(n.up1)) { const b = box(n); b.put(at, 0); at += b.w + GAP * 2; first ??= n.x; }
  for (const n of out) { n.x = Math.round(n.x - first); n.y = Math.round(n.y); }
  // Un nœud déplacé à la main emmène ce qui dépend de lui, sauf ce qui a sa propre place.
  const moved = new Map(), shift = n => {
    if (moved.has(n.id)) return moved.get(n.id);
    const own = n.x0 !== undefined, up = by.get(n.up1), s = own ? [n.x0 - n.x, n.y0 - n.y] : up && up.k !== "wan" && up.k !== "net" ? shift(up) : [0, 0];
    moved.set(n.id, s); return s;
  };
  for (const n of out) { const o = src.get(n.id); if (o?.x != null && o?.y != null) { n.x0 = o.x; n.y0 = o.y; } }
  for (const n of out) shift(n);
  for (const n of out) { const [dx, dy] = moved.get(n.id), up = moved.get(n.up1) || [0, 0]; n.x += dx; n.y += dy; n.rail = !!n.rail && dx === up[0] && dy === up[1]; }
  return { nodes: out, by: new Map(out.map(n => [n.id, n])) };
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
