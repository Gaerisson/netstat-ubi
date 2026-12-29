// Services : ce que les modules savent de vos machines virtuelles et de vos domaines.
import { h, icon, fill } from "../dom.js";
import { link } from "../link.js";
import { S, on, api, now, client } from "../state.js";
import { L, num, bytes, ago, date, hm, fault } from "../i18n.js";
import { device } from "../table.js";
import { A, load as loadPorts } from "../actions.js";
import { ending } from "../monitor.js";
import { frp, portainer } from "../hosting.js";
import { sortable } from "../sortable.js";

const share = (a, b) => b > 0 && a != null ? Math.min(100, a / b * 100) : null;
const up = s => s > 0 ? ago(s) : "–";
/** Appareil du réseau derrière une machine ou un nom : par adresse matérielle, puis par adresse IP. */
export const behind = g => S.net?.clients.find(c => g.macs?.includes(c.id)) || (g.ips || []).map(client).find(Boolean);
export const same = (host, c) => host === c.ip || [c.name, c.host].some(n => n && n.toLowerCase() === String(host).toLowerCase().replace(/\.(lan|local|home|localdomain)$/, ""));
const days = c => c?.end ? Math.floor((c.end - now() / 1000) / 86400) : null;

export function meter(label, v, note) {
  return h("div.level" + (v == null ? "" : v >= 90 ? ".hot" : v >= 75 ? ".mid" : ""), h("span", label), h("span.track", { css: { "--v": (v ?? 0) + "%" } }, h("i")), h("b", v == null ? "–" : num(v, v < 10 ? 1 : 0) + " %"), note && h("small", note));
}

const soonEnd = c => !!c && ending(days(c), c.start && (c.end - c.start) / 86400);
export const certPill = c => { const d = days(c); return d == null ? null : h("span.pill" + (soonEnd(c) ? ".no" : ""), icon("lock"), d < 0 ? L("Certificat expiré", "Certificate expired") : L(`${num(d)} jour${d > 1 ? "s" : ""}`, `${num(d)} day${d === 1 ? "" : "s"}`)); };

/** Port ouvert sur Internet qui mène à cette adresse, d'après les ouvertures UniFi. */
const opened = ip => (A.d?.ports || []).filter(p => p.on && ip && p.to === ip);

function proxmox(m, id) {
  const n = m.net, guests = [...n.guests].sort((a, b) => b.on - a.on || a.id - b.id), late = guests.filter(g => g.saved === false).length;
  return [
    h("dl.nfacts", [[L("Nœuds", "Nodes"), `${num(n.nodes.filter(x => x.on).length)} / ${num(n.nodes.length)}`], [L("Machines en marche", "Guests running"), `${num(guests.filter(g => g.on).length)} / ${num(guests.length)}`], late && [L("Sans sauvegarde", "Without backup"), num(late)]].filter(Boolean).map(([k, v]) => h("div", h("dt", k), h("dd", v)))),
    h("ul.nodes", n.nodes.map(x => h("li" + (x.on ? "" : ".offl"), h("h3", h("i.dot." + (x.on ? "good" : "bad")), x.name, h("small", x.on ? L("allumé depuis ", "up for ") + up(x.uptime) : L("éteint ou injoignable", "off or unreachable"))),
      meter(L("Processeur", "CPU"), x.cpu == null ? null : x.cpu * 100, x.maxcpu && L(`${num(x.maxcpu)} cœurs`, `${num(x.maxcpu)} cores`)), meter(L("Mémoire", "Memory"), share(x.mem, x.maxmem), x.maxmem && `${bytes(x.mem)} / ${bytes(x.maxmem)}`), meter(L("Disque système", "System disk"), share(x.disk, x.maxdisk), x.maxdisk && `${bytes(x.disk)} / ${bytes(x.maxdisk)}`)))),
    h("h3", L("Machines et conteneurs", "Machines and containers")),
    guests.length ? h("div.tw", sortable("proxmox-" + id, h("table", h("thead", h("tr", [L("Nom", "Name"), L("Type", "Type"), L("Nœud", "Node")].map(x => h("th", x)), [L("Processeur", "CPU"), L("Mémoire", "Memory"), L("En marche", "Uptime")].map(x => h("th.r", x)), h("th", L("Sauvegarde", "Backup")), h("th", L("Appareil", "Device")))),
      h("tbody", guests.map(g => { const c = behind(g), ip = c?.ip || g.ips?.[0], last = lastBackup(n.backups, g.id); return h("tr" + (g.on ? "" : ".offl"),
        h("td", h("span.gname", h("i.dot." + (g.on ? "good" : "none")), h("b", g.name || g.id), h("small", String(g.id)))), h("td", g.kind === "lxc" ? L("Conteneur", "Container") : L("Machine", "Machine")), h("td.nw", g.node),
        h("td.r", { "data-v": g.on ? g.cpu ?? "" : "" }, g.on && g.cpu != null ? num(g.cpu * 100, 1) + " %" : "–"), h("td.r", { "data-v": g.on ? g.mem ?? "" : "" }, g.on && g.maxmem ? `${bytes(g.mem)} / ${bytes(g.maxmem)}` : "–"), h("td.r", { "data-v": g.on ? g.uptime ?? "" : "" }, g.on ? up(g.uptime) : L("arrêtée", "stopped")),
        h("td", { "data-v": last ? last.t : "" }, last ? h("span" + (last.ok ? "" : ".bad"), { title: date(last.t * 1000) }, last.ok ? L("il y a ", "") + ago(now() / 1000 - last.t) + L("", " ago") : L("Échec", "Failed")) : g.saved === false ? h("span.warnt", L("Aucune prévue", "None scheduled")) : g.saved ? L("Prévue", "Scheduled") : "–"),
        h("td", c?.ip ? h("button.plain", { type: "button", onclick: () => device(c.ip) }, c.name || c.ip) : ip || "–")); }))))) : h("p.empty", L("Le jeton ne voit aucune machine : vérifiez son rôle PVEAuditor.", "The token sees no guest: check its PVEAuditor role.")),
    n.storage.length > 0 && [h("h3", L("Stockage", "Storage")), h("ul.stores", n.storage.map(x => h("li", meter(x.name, x.on ? share(x.used, x.total) : null, x.on ? `${x.node ? x.node + ", " : ""}${bytes(x.used)} / ${bytes(x.total)}` : `${x.node ? x.node + ", " : ""}${L("indisponible", "unavailable")}`))))],
  ];
}
export const lastBackup = (list, vmid) => (list || []).filter(b => String(b.vmid) === String(vmid)).sort((a, b) => b.t - a.t)[0];

function npm(m) {
  const n = m.net, list = [...n.hosts].sort((a, b) => (a.ok === false ? 0 : 1) - (b.ok === false ? 0 : 1) || (a.domains[0] || "").localeCompare(b.domains[0] || "")), soon = n.certs ? n.certs.filter(c => c.used && soonEnd(c)).length : list.filter(x => x.on && soonEnd(x.cert)).length;
  const miss = Object.keys(n.miss || {}), mute = [...list, ...(n.streams || [])].filter(x => x.up === false).length;
  return [
    miss.length > 0 && h("p.hint", L("Non lu, sans doute faute de droits pour ce compte NPM : ", "Not read, probably because this NPM account lacks the rights: ") + miss.map(k => PART()[k] || k).join(", ") + "."),
    h("dl.nfacts", [[L("Domaines publiés", "Published hosts"), num(list.filter(x => x.on).length)], [L("En erreur", "With errors"), num(list.filter(x => x.on && x.ok === false).length)], [L("Services muets", "Silent services"), num(mute)], [L("Certificats à renouveler", "Certificates to renew"), num(soon)]].map(([k, v]) => h("div", h("dt", k), h("dd", v)))),
    list.length > 0 && h("p.hint", L("Les pointillés relient le nom public à la machine qui répond derrière. Ils défilent quand le domaine est actif et restent immobiles quand il est désactivé ; ils ne mesurent pas le trafic.", "The dashes link the public name to the machine that answers behind it. They move when the host is enabled and stay still when it is disabled; they do not measure traffic.")),
    list.length ? h("ul.hosts", list.map(x => {
      const c = machine(x), p = opened(c?.ip || x.host);
      return h("li" + (x.on ? "" : ".offl"), h("div.route",
        h("span.stop", light(x), h("span", x.domains.map(d => link(d, { scheme: x.ssl ? "https" : "http" })))),
        h("i.wire"),
        h("span.stop", owner(x, c), h("small", `${x.scheme}://${x.host}:${x.port}`), answer(x))),
        h("div.tags", !x.on && h("span.pill", L("Désactivé", "Disabled")), x.on && x.ok === false && h("span.warnt", x.err || L("Nginx signale une erreur", "Nginx reports an error")), x.cert ? certPill(x.cert) : x.on && h("span.pill.no", L("Sans certificat", "No certificate")), x.access && h("span.pill", x.list ? L(`Accès : ${x.list}`, `Access: ${x.list}`) : L("Accès restreint", "Restricted access")), p.length > 0 && h("a.pill.in", { href: "#/ports" }, L("Port ouvert directement : ", "Port also opened directly: ") + p.map(o => o.port).join(", "))));
    })) : h("p.empty", L("Aucun domaine configuré, ou le compte n'a pas le droit de les voir.", "No host configured, or the account may not see them.")),
    n.redirects?.length > 0 && [h("h3", PART().redirects), h("ul.hosts", n.redirects.map(x => h("li" + (x.on ? "" : ".offl"), h("div.route", names(x), h("i.wire"), h("span.stop", h("b", x.to), h("small", L(`Code ${x.code}`, `Code ${x.code}`) + (x.path ? L(", chemin conservé", ", path kept") : "")))), h("div.tags", flags(x)))))],
    n.streams?.length > 0 && [h("h3", PART().streams), h("ul.hosts", n.streams.map(x => { const c = machine(x); return h("li" + (x.on ? "" : ".offl"), h("div.route", h("span.stop", light(x), h("b", L(`Port ${x.port}`, `Port ${x.port}`)), h("small", [x.tcp && "TCP", x.udp && "UDP"].filter(Boolean).join(" + "))), h("i.wire"), h("span.stop", owner(x, c), h("small", `${x.host}:${x.to}`), answer(x))), h("div.tags", flags(x))); }))],
    n.dead?.length > 0 && [h("h3", PART().dead), h("ul.hosts", n.dead.map(x => h("li" + (x.on ? "" : ".offl"), names(x), h("div.tags", flags(x)))))],
    n.lists?.length > 0 && [h("h3", PART().lists), h("ul.hosts", n.lists.map(x => h("li", h("span.stop", h("b", x.name || "–"), h("small", x.hosts.length ? x.hosts.join(", ") : L("aucun domaine", "no host"))), h("div.tags", h("span.pill", x.any ? L("Une condition suffit", "Any condition is enough") : L("Toutes les conditions", "All conditions"))))))],
    n.certs?.length > 0 && [h("h3", PART().certs), h("ul.hosts", [...n.certs].sort((a, b) => (a.end ?? Infinity) - (b.end ?? Infinity)).map(c => h("li", h("span.stop", h("b", c.name || c.domains[0] || "–"), h("small", [c.by === "letsencrypt" ? "Let's Encrypt" : c.by === "other" ? L("importé", "imported") : c.by, c.domains.filter(d => d !== c.name).join(", ")].filter(Boolean).join(", "))),
      h("div.tags", c.end && h("small.hint", L("jusqu'au ", "until ") + date(c.end * 1000)), certPill(c), !c.used && h("span.pill", L("Inutilisé", "Unused"))))))],
  ];
}
const PART = () => ({ redirects: L("Redirections", "Redirections"), streams: L("Flux TCP et UDP", "TCP and UDP streams"), dead: L("Domaines fermés (page 404)", "Closed hosts (404 page)"), lists: L("Listes d'accès", "Access lists"), certs: L("Certificats", "Certificates") });
const machine = x => client(x.at || x.host) || S.net?.clients.find(k => same(x.at || x.host, k));
const owner = (x, c) => c?.ip ? h("button.plain", { type: "button", onclick: () => device(c.ip) }, c.name || c.ip) : h("b", x.at || x.host);
const light = x => h("i.dot." + (!x.on ? "none" : x.ok === false || x.up === false ? "bad" : "good"));
const names = x => h("span.stop", light(x), h("span", x.domains.map(d => link(d, { scheme: x.ssl || x.cert ? "https" : "http" }))));
/** Ouverture du port essayée depuis NetStat : « muet » ne veut pas dire que NPM, lui, n'y arrive pas. */
const answer = x => x.up == null ? null : h("small" + (x.up ? ".goodt" : ".warnt"), { title: L("Essai d'ouverture du port depuis NetStat Ubi", "Port opening tried from NetStat Ubi") }, x.up ? L(`répond en ${num(x.ms)} ms`, `answers in ${num(x.ms)} ms`) : L("ne répond pas depuis NetStat", "no answer from NetStat"));
const flags = x => [!x.on && h("span.pill", L("Désactivé", "Disabled")), x.on && x.ok === false && h("span.warnt", x.err || L("Nginx signale une erreur", "Nginx reports an error")), x.cert && certPill(x.cert)];

export default function (root) {
  let stop = false, last = "", first = true;
  const box = h("div"), err = h("p.warn", { hidden: true });
  const part = (k, title, m, body) => h("section.panel", h("div.shead", h("h2", title), h("span.grow"), m.last && h("small.hint", L("Lu à ", "Read at ") + hm(m.last)), h("a.btn", { href: "#/settings/" + k }, icon("settings"), L("Régler", "Settings"))),
    m.error && h("p.warn", icon("warn"), h("span", fault(m.error))), m.net ? body(m) : !m.error && h("p.empty", L("Première lecture…", "First reading…")));
  const load = async () => {
    try {
      if (first && S.conf.unifi?.enabled) { first = false; loadPorts?.()?.catch?.(() => {}); }
      const x = await api("modules"); if (stop) return; err.hidden = true;
      const sig = JSON.stringify([x, A.d?.ports?.length]); if (sig === last) return;
      last = sig;
      fill(box, Object.entries(x.proxmox || {}).map(([id, m]) => part("proxmox", m.name || "Proxmox", m, m => proxmox(m, id))), x.npm && part("npm", x.npm.net?.plus ? "NPMplus" : "Nginx Proxy Manager", x.npm, npm), x.portainer && part("portainer", "Portainer", x.portainer, portainer), x.frp && part("frp", x.frp.net?.version ? "FRP " + x.frp.net.version : "FRP", x.frp, frp),
        !Object.keys(x.proxmox || {}).length && !x.npm && !x.frp && !x.portainer && h("section.panel.start", h("h2", L("Reliez vos services", "Connect your services")), h("p", L("Proxmox montre vos machines, leur charge et leurs sauvegardes. Nginx Proxy Manager montre vos domaines, leur destination et leurs certificats. Portainer montre vos conteneurs, FRP vos tunnels. Chacun est facultatif et seulement lu.", "Proxmox shows your guests, their load and their backups. Nginx Proxy Manager shows your hosts, where they lead and their certificates. Portainer shows your containers, FRP your tunnels. Each is optional and only read.")),
          h("div.acts", h("a.btn.pri", { href: "#/settings/proxmox" }, L("Relier Proxmox", "Connect Proxmox")), h("a.btn", { href: "#/settings/npm" }, L("Relier Nginx Proxy Manager", "Connect Nginx Proxy Manager")), h("a.btn", { href: "#/settings/portainer" }, L("Relier Portainer", "Connect Portainer")), h("a.btn", { href: "#/settings/frp" }, L("Relier FRP", "Connect FRP")))));
    } catch (x) { if (!stop) { err.hidden = false; fill(err, icon("warn"), h("span", fault(x.code))); } }
  };
  fill(box, h("p.empty", L("Lecture…", "Reading…")));
  fill(root, h("header.head", h("h1", "Services"), h("span.grow")), err, box);
  load();
  const t = setInterval(() => document.hidden || load(), 10000), off = on("conf", load);
  return () => { stop = true; clearInterval(t); off(); };
}
