// Ce qu'une règle peut viser à partir d'une ligne du tableau ou d'un constat. Module pur : ni page, ni réseau.
const V4 = /^(\d{1,3})(\.\d{1,3}){3}$/;
const NAME = /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/;
const ip = x => V4.test(x || "") ? x : "";
const local = x => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(ip(x)) ? x : "";
const domain = x => { x = String(x || "").toLowerCase().replace(/\.$/, "").replace(/^\*\./, ""); return NAME.test(x) && !x.endsWith(".arpa") ? x : ""; };
const cc = x => /^[A-Z]{2}$/.test(x || "") ? x : "";
const port = x => x > 0 && x < 65536 ? String(x) : "";
const keep = o => Object.fromEntries(Object.entries(o).filter(([, v]) => v));

/** Ligne du tableau → sens, appareil d'ici et valeurs possibles. Objet vide si aucune règle ne peut la viser. */
export function targets(r, { app = x => x, known = () => false } = {}) {
  const way = r.s === "in" ? "in" : "out", far = way === "in" ? r.src : r.dst, proto = { TCP: "tcp", UDP: "udp" }[String(r.pr || "").toUpperCase()] || "";
  const near = way === "in" ? r.dst : r.src;
  const values = r.k === "dns" ? keep({ domain: domain(r.dom) })
    : keep({ ip: ip(far), ...(way === "out" && { domain: domain(r.dom), app: r.a ? app(r.a) : "" }), country: cc(r.cc), port: proto && port(r.p) });
  return Object.keys(values).length ? { way, device: local(near) || (ip(near) && known(near) ? near : ""), proto: r.k === "dns" ? "" : proto, action: r.b ? "allow" : "block", values } : {};
}

/** Constat → blocage proposé, ou null s'il n'y a rien d'utile à bloquer depuis la passerelle.
 *  `known(ip)` : l'adresse est celle d'un appareil du réseau, même hors des plages privées. */
export function remedy(f, hosts = {}, known = () => false) {
  const mine = x => local(x) || (ip(x) && known(x) ? x : ""), d = f.data || {}, here = mine(f.src), out = (what, values) => ({ action: "block", way: "out", device: here, proto: "", what, values: keep(values) });
  if (f.kind === "flood" || !ip(f.src) || d.blocked) return null;
  if (!here) return { action: "block", way: "in", device: "", proto: "", what: "ip", values: keep({ ip: f.src, country: cc(hosts[f.src]?.cc) }) };
  if (f.kind === "dga" || f.kind === "exfil") return null;                                             // aucune destination précise à viser
  if (f.kind === "spam") return out("port", { port: "25" });
  const dom = f.kind === "malware" ? domain(d.dom) : f.kind === "beacon" ? domain(d.dst) : "";
  if (dom) return out("domain", { domain: dom });
  if (ip(d.dst) && !mine(d.dst)) return out("ip", { ip: d.dst, domain: domain(d.dom), country: cc(d.cc || hosts[d.dst]?.cc), port: port(d.port) });
  return !d.dst && d.way === "out" && port(d.port) ? out("port", { port: port(d.port) }) : null;       // entre deux appareils du même réseau, la passerelle ne voit rien passer
}
