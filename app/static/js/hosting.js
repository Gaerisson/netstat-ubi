// Tunnels FRP et conteneurs Portainer : sections de la page Services.
import { h, icon } from "./dom.js";
import { V, shows, picking, named, veiled, who, pencil, fold, fact, boxActions } from "./shelf.js";
import { client } from "./state.js";
import { L, num, bytes, fault } from "./i18n.js";
import { link } from "./link.js";
import { device } from "./table.js";
import { sortable } from "./sortable.js";

const dot = k => h("i.dot." + k);
const wide = h => h.includes(":") ? `[${h}]` : h;
/** Adresse web d'un port publié ; "" quand il n'est joignable que depuis son hôte. */
export const portUrl = (host, p) => !host || p.local || p.type === "udp" || !p.port ? "" : `http${/443$/.test(p.port) || /443$/.test(p.to) ? "s" : ""}://${wide(host)}:${p.port}/`;
export const portPill = (host, p) => { const u = portUrl(host, p), t = `${p.port} → ${p.to}${p.type === "udp" ? " UDP" : ""}`; return u ? h("a.pill", { href: u, target: "_blank", rel: "noopener noreferrer", title: L("Ouvrir ", "Open ") + u, onclick: e => e.stopPropagation() }, t) : h("span.pill", { title: p.local ? L("Joignable seulement depuis son hôte", "Only reachable from its host") : "" }, t); };
export const tunnelHost = x => String(x.local || "").replace(/:\d+$/, "").replace(/^\[|\]$/g, "");

export function frp(m) {
  const n = m.net, server = n.role === "server", all = [...n.proxies].sort((a, b) => b.on - a.on || a.name.localeCompare(b.name));
  const list = all.filter(x => shows("t:" + x.name, [x.name, x.local, x.type, x.port, ...(x.domains || []), client(tunnelHost(x))?.name], { bad: !!x.error, off: !x.on }));
  const where = x => x.domains?.length ? x.domains.map((d, i) => [i > 0 && ", ", link(d, { scheme: x.type === "https" ? "https" : "http" })]) : x.port ? L(`Port ${x.port}`, `Port ${x.port}`) : x.remote || L("sans port public", "no public port");
  const facts = [fact(L("tunnels actifs", "active tunnels"), `${num(all.filter(x => x.on).length)} / ${num(all.length)}`), server && fact(L("clients reliés", "connected clients"), num(n.clients)), server && fact(L("connexions", "connections"), num(n.conns)), server && fact(L("reçus", "received"), bytes(n.rx)), server && fact(L("envoyés", "sent"), bytes(n.tx))];
  const body = [
    !picking() && server && n.tls === false && h("p.hint", L("Le serveur FRP accepte les clients sans chiffrement TLS. Le réglage transport.tls.force l'impose.", "The FRP server accepts clients without TLS encryption. The transport.tls.force setting makes it mandatory.")),
    list.length > 0 && h("ul.hosts.lean", list.map(x => { const ip = tunnelHost(x), c = ip && client(ip), k = "t:" + x.name; return h("li" + (x.on ? "" : ".offl") + veiled(k),
      h("span.stop", dot(x.on ? "good" : x.error ? "bad" : "none"), h("span", where(x))), h("i.wire"),
      h("span.stop", who(k, null, x.name), c ? h("button.plain", { type: "button", onclick: () => device(c.ip) }, c.name || c.ip) : null, x.local && h("small", x.local)),
      h("div.tags", h("span.pill", x.type.toUpperCase()), !x.on && h("span.pill", L("Hors ligne", "Offline")), x.error && h("span.warnt", x.error), server && x.on && h("small.hint", L(`${num(x.conns)} connexion(s), ${bytes(x.rx + x.tx)} aujourd'hui`, `${num(x.conns)} connection(s), ${bytes(x.rx + x.tx)} today`))),
      h("span.acts", V.edit && pencil(k, x.name))); })),
    !all.length && h("p.empty", L("Aucun tunnel déclaré.", "No tunnel declared.")),
  ];
  return { facts, body };
}

const STATE = () => ({ running: L("En marche", "Running"), exited: L("Arrêté", "Stopped"), paused: L("En pause", "Paused"), restarting: L("Redémarre", "Restarting"), created: L("Jamais lancé", "Never started"), dead: L("En échec", "Dead") });
export const sick = c => c.health === "unhealthy" || c.state === "restarting" || c.state === "dead";
export const boxDot = c => dot(sick(c) ? "bad" : c.state === "running" ? "good" : "none");

export function portainer(m) {
  const n = m.net, all = n.envs.flatMap(e => e.containers), run = c => c.state === "running", news = all.filter(c => c.new).length, ill = all.filter(sick).length;
  const facts = [fact(L("en marche", "running"), `${num(all.filter(run).length)} / ${num(all.length)}`), ill > 0 && fact(L("en mauvaise santé", "unhealthy"), num(ill), true), news > 0 && fact(L(news > 1 ? "mises à jour" : "mise à jour", news > 1 ? "updates" : "update"), num(news)), n.left > 0 && h("span", L(`${num(n.left)} image${n.left > 1 ? "s" : ""} à vérifier`, `${num(n.left)} image${n.left === 1 ? "" : "s"} left to check`)), n.version && h("span", n.version)];
  const row = (e, c) => { const k = `c:${e.id}:${c.name}`; return h("tr" + (run(c) ? "" : ".offl") + veiled(k),
    h("td", { "data-v": named(k, c.name) }, who(k, boxDot(c), c.name, c.stack)),
    h("td", { "data-v": c.state, title: c.since }, c.health === "unhealthy" ? h("span.warnt", L("En mauvaise santé", "Unhealthy")) : STATE()[c.state] || c.state),
    h("td.img", { "data-v": c.image }, h("span", c.image), c.new && h("span.pill.new", { title: L("Une image plus récente existe pour cette étiquette. La mise à jour se fait dans Portainer.", "A newer image exists for this tag. The update is done in Portainer.") }, L("Mise à jour disponible", "Update available"))),
    h("td", c.ports.length ? h("span.inl", c.ports.map(p => portPill(e.host, p))) : "–"),
    h("td.acts", h("span.inl", boxActions(k, e.id, c), V.edit && pencil(k, c.name)))); };
  const body = n.envs.map(e => {
    const list = e.containers.filter(c => shows(`c:${e.id}:${c.name}`, [c.name, c.image, c.stack, ...c.ports.map(p => p.port)], { bad: sick(c), off: !run(c), news: c.new })).sort((a, b) => sick(b) - sick(a) || run(b) - run(a) || a.name.localeCompare(b.name));
    if (picking() && !list.length) return null;
    return fold("h3", "env-" + e.id, e.name, e.on ? e.containers.length > 0 && h("span", `${num(e.containers.filter(run).length)} / ${num(e.containers.length)}`) : h("span.pill.no", L("Hors ligne", "Offline")), null,
      e.error ? h("p.warn", icon("warn"), h("span", fault(e.error))) : e.kind !== "docker" && e.on ? h("p.empty", L("Seuls les environnements Docker sont détaillés.", "Only Docker environments are detailed.")) :
      list.length ? h("div.tw", sortable("portainer" + e.id, h("table.tight", h("thead", h("tr", [L("Conteneur", "Container"), L("État", "State"), "Image", L("Ports publiés", "Published ports")].map(t => h("th", t)), h("th"))), h("tbody", list.map(c => row(e, c)))))) : e.on && h("p.empty", e.containers.length ? L("Tous les conteneurs sont masqués.", "Every container is hidden.") : L("Aucun conteneur.", "No container.")));
  });
  return { facts, body };
}
