// Tunnels FRP et conteneurs Portainer : sections de la page Services.
import { h, icon } from "./dom.js";
import { client } from "./state.js";
import { L, num, bytes, fault } from "./i18n.js";
import { link } from "./link.js";
import { device } from "./table.js";
import { sortable } from "./sortable.js";

const facts = l => h("dl.nfacts", l.filter(Boolean).map(([k, v]) => h("div", h("dt", k), h("dd", v))));
const dot = k => h("i.dot." + k);
const wide = h => h.includes(":") ? `[${h}]` : h;
/** Adresse web d'un port publié ; "" quand il n'est joignable que depuis son hôte. */
export const portUrl = (host, p) => !host || p.local || p.type === "udp" || !p.port ? "" : `http${/443$/.test(p.port) || /443$/.test(p.to) ? "s" : ""}://${wide(host)}:${p.port}/`;
export const portPill = (host, p) => { const u = portUrl(host, p), t = `${p.port} → ${p.to}${p.type === "udp" ? " UDP" : ""}`; return u ? h("a.pill", { href: u, target: "_blank", rel: "noopener noreferrer", title: L("Ouvrir ", "Open ") + u, onclick: e => e.stopPropagation() }, t) : h("span.pill", { title: p.local ? L("Joignable seulement depuis son hôte", "Only reachable from its host") : "" }, t); };
export const tunnelHost = x => String(x.local || "").replace(/:\d+$/, "").replace(/^\[|\]$/g, "");

export function frp(m) {
  const n = m.net, server = n.role === "server", list = [...n.proxies].sort((a, b) => b.on - a.on || a.name.localeCompare(b.name));
  const where = x => x.domains?.length ? x.domains.map((d, i) => [i > 0 && ", ", link(d, { scheme: x.type === "https" ? "https" : "http" })]) : x.port ? L(`Port ${x.port}`, `Port ${x.port}`) : x.remote || L("sans port public", "no public port");
  return [
    server ? facts([[L("Clients reliés", "Connected clients"), num(n.clients)], [L("Tunnels actifs", "Active tunnels"), `${num(list.filter(x => x.on).length)} / ${num(list.length)}`], [L("Connexions", "Connections"), num(n.conns)], [L("Reçu / envoyé", "Received / sent"), `${bytes(n.rx)} / ${bytes(n.tx)}`]])
      : facts([[L("Tunnels actifs", "Active tunnels"), `${num(list.filter(x => x.on).length)} / ${num(list.length)}`]]),
    server && n.tls === false && h("p.hint", L("Le serveur FRP accepte les clients sans chiffrement TLS. Le réglage transport.tls.force l'impose.", "The FRP server accepts clients without TLS encryption. The transport.tls.force setting makes it mandatory.")),
    list.length ? h("ul.hosts", list.map(x => { const ip = tunnelHost(x), c = ip && client(ip); return h("li" + (x.on ? "" : ".offl"),
      h("div.route", h("span.stop", dot(x.on ? "good" : x.error ? "bad" : "none"), h("span", where(x))), h("i.wire"),
        h("span.stop", h("b", x.name), c ? h("button.plain", { type: "button", onclick: () => device(c.ip) }, c.name || c.ip) : null, x.local && h("small", x.local))),
      h("div.tags", h("span.pill", x.type.toUpperCase()), !x.on && h("span.pill", L("Hors ligne", "Offline")), x.error && h("span.warnt", x.error), server && x.on && h("small.hint", L(`${num(x.conns)} connexion(s), ${bytes(x.rx + x.tx)} aujourd'hui`, `${num(x.conns)} connection(s), ${bytes(x.rx + x.tx)} today`)))); }))
      : h("p.empty", L("Aucun tunnel déclaré.", "No tunnel declared.")),
  ];
}

const STATE = () => ({ running: L("En marche", "Running"), exited: L("Arrêté", "Stopped"), paused: L("En pause", "Paused"), restarting: L("Redémarre", "Restarting"), created: L("Jamais lancé", "Never started"), dead: L("En échec", "Dead") });
export const sick = c => c.health === "unhealthy" || c.state === "restarting" || c.state === "dead";
export const boxDot = c => dot(sick(c) ? "bad" : c.state === "running" ? "good" : "none");

export function portainer(m) {
  const n = m.net, all = n.envs.flatMap(e => e.containers);
  return [
    facts([[L("Environnements", "Environments"), `${num(n.envs.filter(e => e.on).length)} / ${num(n.envs.length)}`], [L("Conteneurs en marche", "Containers running"), `${num(all.filter(c => c.state === "running").length)} / ${num(all.length)}`], [L("En mauvaise santé", "Unhealthy"), num(all.filter(sick).length)], n.version && [L("Version", "Version"), n.version]]),
    n.envs.map(e => [
      h("h3", e.name, !e.on && [" ", h("span.pill.no", L("Hors ligne", "Offline"))]),
      e.error ? h("p.warn", icon("warn"), h("span", fault(e.error))) : e.kind !== "docker" && e.on ? h("p.empty", L("Seuls les environnements Docker sont détaillés.", "Only Docker environments are detailed.")) :
      e.containers.length ? h("div.tw", sortable("portainer" + (e.id ?? e.name), h("table", h("thead", h("tr", [L("Conteneur", "Container"), L("État", "State"), "Stack", "Image", L("Ports publiés", "Published ports")].map(t => h("th", t)))),
        h("tbody", [...e.containers].sort((a, b) => sick(b) - sick(a) || (b.state === "running") - (a.state === "running") || a.name.localeCompare(b.name)).map(c => h("tr" + (c.state === "running" ? "" : ".offl"),
          h("td", h("span.gname", boxDot(c), h("b", c.name))), h("td", { title: c.since }, c.health === "unhealthy" ? h("span.warnt", L("En mauvaise santé", "Unhealthy")) : STATE()[c.state] || c.state), h("td", c.stack || "–"), h("td", c.image),
          h("td", c.ports.length ? h("span.inl", c.ports.map(p => portPill(e.host, p))) : "–"))))))) : e.on && h("p.empty", L("Aucun conteneur.", "No container.")),
    ]),
  ];
}
