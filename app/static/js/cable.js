/** Vitesse d'un lien et contenu du fichier exporté. Aucun accès à la page, donc essayable seul. */
const WIDTH = [1.4, 1.6, 2.4, 4, 6];
/** Classe de vitesse : 0 inconnue, 1 moins de 1 Gb/s, 2 1 Gb/s, 3 2,5 ou 5 Gb/s, 4 10 Gb/s et plus. */
export const band = mbps => !mbps ? 0 : mbps < 1000 ? 1 : mbps < 2500 ? 2 : mbps < 10000 ? 3 : 4;
export const thick = mbps => WIDTH[band(mbps)];

const kept = o => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== null && v !== undefined && v !== ""));

/** Le plan tel qu'affiché, en clair. Seuls les champs nommés ici sortent : rien d'autre ne peut fuir dans le fichier. */
export function record(nodes, links, client, when) {
  return {
    format: "netstat-ubi/topology/1", made: new Date(when).toISOString(),
    nodes: nodes.map(n => {
      const l = n.link || {}, c = client(n.id);
      return kept({ id: n.id, kind: n.k, name: n.name, parent: n.p, port: n.port, online: !!n.up, certain: !!n.sure, from: n.how, ip: n.ip || c?.ip, model: n.model, brand: n.brand,
        link: kept({ mbps: l.speed, wifi: l.wifi, network: l.net, vlan: l.vlan, poe_w: l.poe, errors: l.err, signal: l.sig }) });
    }),
    links: links.map(l => kept({ a: l.a, b: l.b, label: l.label, from: l.how })),
  };
}
export function file(ext, when) {
  const d = new Date(when), z = v => String(v).padStart(2, "0");
  return `topologie-${d.getFullYear()}-${z(d.getMonth() + 1)}-${z(d.getDate())}-${z(d.getHours())}${z(d.getMinutes())}.${ext}`;
}
