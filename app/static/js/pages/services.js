// Services : ce que les modules savent de vos machines, conteneurs et domaines, et les ordres qu'ils acceptent.
import { h, icon, fill, toast } from "../dom.js";
import { link } from "../link.js";
import { S, on, api, now, client } from "../state.js";
import { L, num, bytes, ago, date, hm, fault } from "../i18n.js";
import { device } from "../table.js";
import { A, load as loadPorts, unlocked } from "../actions.js";
import { ending } from "../monitor.js";
import { frp, portainer } from "../hosting.js";
import { sortable } from "../sortable.js";
import { V, shows, picking, named, veiled, who, pencil, fold, fact, arrange, mover, hostActions, deeds } from "../shelf.js";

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


/* Chaque module rend { facts, body } : de courts repères pour le titre, puis le contenu. */
function proxmox(m, id) {
  const n = m.net, all = [...n.guests].sort((a, b) => b.on - a.on || a.id - b.id), late = all.filter(g => g.saved === false).length, key = g => `g:${id}:${g.id}`;
  const guests = all.filter(g => { const last = lastBackup(n.backups, g.id), c = behind(g); return shows(key(g), [g.name, g.id, g.node, c?.name, ...(g.ips || [])], { bad: g.saved === false || last?.ok === false, off: !g.on }); });
  const facts = [fact(L("en marche", "running"), `${num(all.filter(g => g.on).length)} / ${num(all.length)}`), late > 0 && fact(L("sans sauvegarde", "without backup"), num(late), true)];
  const body = [
    !picking() && h("ul.nodes", n.nodes.map(x => h("li" + (x.on ? "" : ".offl"), h("h3", h("i.dot." + (x.on ? "good" : "bad")), x.name, h("small", x.on ? L("allumé depuis ", "up for ") + up(x.uptime) : L("éteint ou injoignable", "off or unreachable"))),
      meter(L("Processeur", "CPU"), x.cpu == null ? null : x.cpu * 100, x.maxcpu && L(`${num(x.maxcpu)} cœurs`, `${num(x.maxcpu)} cores`)), meter(L("Mémoire", "Memory"), share(x.mem, x.maxmem), x.maxmem && `${bytes(x.mem)} / ${bytes(x.maxmem)}`), meter(L("Disque système", "System disk"), share(x.disk, x.maxdisk), x.maxdisk && `${bytes(x.disk)} / ${bytes(x.maxdisk)}`)))),
    guests.length > 0 && fold("h3", "guests-" + id, L("Machines et conteneurs", "Machines and containers"), null, null, h("div.tw", sortable("proxmox-" + id, h("table.tight", h("thead", h("tr", [L("Nom", "Name"), L("Type", "Type"), L("Nœud", "Node")].map(x => h("th", x)), [L("Processeur", "CPU"), L("Mémoire", "Memory"), L("En marche", "Uptime")].map(x => h("th.r", x)), h("th", L("Sauvegarde", "Backup")), h("th", L("Appareil", "Device")), V.edit && h("th"))),
      h("tbody", guests.map(g => { const c = behind(g), ip = c?.ip || g.ips?.[0], last = lastBackup(n.backups, g.id), k = key(g); return h("tr" + (g.on ? "" : ".offl") + veiled(k),
        h("td", { "data-v": named(k, g.name || String(g.id)) }, who(k, h("i.dot." + (g.on ? "good" : "none")), g.name || String(g.id), String(g.id))), h("td", g.kind === "lxc" ? L("Conteneur", "Container") : L("Machine", "Machine")), h("td.nw", g.node),
        h("td.r", { "data-v": g.on ? g.cpu ?? "" : "" }, g.on && g.cpu != null ? num(g.cpu * 100, 1) + " %" : "–"), h("td.r", { "data-v": g.on ? g.mem ?? "" : "" }, g.on && g.maxmem ? `${bytes(g.mem)} / ${bytes(g.maxmem)}` : "–"), h("td.r", { "data-v": g.on ? g.uptime ?? "" : "" }, g.on ? up(g.uptime) : L("arrêtée", "stopped")),
        h("td", { "data-v": last ? last.t : "" }, last ? h("span" + (last.ok ? "" : ".bad"), { title: date(last.t * 1000) }, last.ok ? L("il y a ", "") + ago(now() / 1000 - last.t) + L("", " ago") : L("Échec", "Failed")) : g.saved === false ? h("span.warnt", L("Aucune prévue", "None scheduled")) : g.saved ? L("Prévue", "Scheduled") : "–"),
        h("td", c?.ip ? h("button.plain", { type: "button", onclick: () => device(c.ip) }, c.name || c.ip) : ip || "–"), V.edit && h("td", pencil(k, g.name || String(g.id)))); })))))),
    !all.length && h("p.empty", L("Le jeton ne voit aucune machine : vérifiez son rôle PVEAuditor.", "The token sees no guest: check its PVEAuditor role.")),
    !picking() && n.storage.length > 0 && fold("h3", "stores-" + id, L("Stockage", "Storage"), null, null, h("ul.stores", n.storage.map(x => h("li", meter(x.name, x.on ? share(x.used, x.total) : null, x.on ? `${x.node ? x.node + ", " : ""}${bytes(x.used)} / ${bytes(x.total)}` : `${x.node ? x.node + ", " : ""}${L("indisponible", "unavailable")}`))))),
  ];
  return { facts, body };
}
export const lastBackup = (list, vmid) => (list || []).filter(b => String(b.vmid) === String(vmid)).sort((a, b) => b.t - a.t)[0];


/** Une adresse servie par NPM, sur une ligne : nom public, trajet, destination, étiquettes et boutons. */
function row(kind, x, name, from, to, tags) {
  const k = `n:${kind}:${x.id}`, own = named(k, "");
  return h("li" + (x.on ? "" : ".offl") + veiled(k), h("span.stop", light(x), own ? h("span.two", h("b", own), h("small", from)) : h("span", from)), to ? h("i.wire", { title: x.on ? L("Domaine actif", "Host enabled") : L("Domaine suspendu", "Host suspended") }) : h("i"), h("span.stop", to), h("div.tags", tags),
    h("span.acts", hostActions(k, kind, x, own || name), V.edit && pencil(k, name)));
}
const web = x => x.domains.map((d, i) => [i > 0 && " ", link(d, { scheme: x.ssl || x.cert ? "https" : "http" })]);

function npm(m) {
  const n = m.net, bad = x => x.on && (x.ok === false || x.up === false || !!x.cert && soonEnd(x.cert));
  const pass = (kind, l, more = () => []) => (l || []).filter(x => shows(`n:${kind}:${x.id}`, [...(x.domains || []), x.host, x.port, ...more(x)], { bad: bad(x), off: !x.on }));
  const hosts = pass("hosts", [...n.hosts].sort((a, b) => bad(b) - bad(a) || b.on - a.on || (a.domains[0] || "").localeCompare(b.domains[0] || "")), x => [machine(x)?.name, x.list]);
  const redirects = pass("redirects", n.redirects, x => [x.to]), streams = pass("streams", n.streams, x => [machine(x)?.name]), dead = pass("dead", n.dead);
  const every = [...n.hosts, ...(n.streams || [])], soon = n.certs ? n.certs.filter(c => c.used && soonEnd(c)).length : n.hosts.filter(x => x.on && soonEnd(x.cert)).length, miss = Object.keys(n.miss || {});
  const wrong = n.hosts.filter(x => x.on && x.ok === false).length, mute = every.filter(x => x.on && x.up === false).length;
  const list = (k, l, make) => l.length > 0 && fold("h3", "npm-" + k, PART()[k], h("span", num(l.length)), null, h("ul.hosts.lean", l.map(make)));
  const facts = [fact(L("domaines actifs", "active hosts"), `${num(n.hosts.filter(x => x.on).length)} / ${num(n.hosts.length)}`), wrong > 0 && fact(L("en erreur", "with errors"), num(wrong), true), mute > 0 && fact(L("sans réponse", "silent"), num(mute), true), soon > 0 && fact(L("certificats à renouveler", "certificates to renew"), num(soon), true)];
  const body = [
    miss.length > 0 && h("p.hint", L("Non lu, sans doute faute de droits pour ce compte NPM : ", "Not read, probably because this NPM account lacks the rights: ") + miss.map(k => PART()[k] || k).join(", ") + "."),
    hosts.length > 0 && h("ul.hosts.lean", hosts.map(x => {
      const c = machine(x), p = opened(c?.ip || x.host);
      return row("hosts", x, x.domains[0] || "–", web(x), [owner(x, c), h("small", `${x.scheme}://${x.host}:${x.port}`), x.on && answer(x)],
        [flags(x), !x.cert && x.on && h("span.pill.no", L("Sans certificat", "No certificate")), x.access && h("span.pill", x.list ? L(`Accès : ${x.list}`, `Access: ${x.list}`) : L("Accès restreint", "Restricted access")), p.length > 0 && h("a.pill.in", { href: "#/ports" }, L("Port ouvert directement : ", "Port also opened directly: ") + p.map(o => o.port).join(", "))]);
    })),
    !n.hosts.length && h("p.empty", L("Aucun domaine configuré, ou le compte n'a pas le droit de les voir.", "No host configured, or the account may not see them.")),
    list("redirects", redirects, x => row("redirects", x, x.domains[0] || "–", web(x), [h("b", x.to), h("small", L(`Code ${x.code}`, `Code ${x.code}`) + (x.path ? L(", chemin conservé", ", path kept") : ""))], flags(x))),
    list("streams", streams, x => row("streams", x, `Port ${x.port}`, [h("b", `Port ${x.port}`), " ", h("small", [x.tcp && "TCP", x.udp && "UDP"].filter(Boolean).join(" + "))], [owner(x, machine(x)), h("small", `${x.host}:${x.to}`), x.on && answer(x)], flags(x))),
    list("dead", dead, x => row("dead", x, x.domains[0] || "–", web(x), null, flags(x))),
    !picking() && n.lists?.length > 0 && fold("h3", "npm-lists", PART().lists, h("span", num(n.lists.length)), null, h("ul.hosts", n.lists.map(x => h("li", h("span.stop", h("b", x.name || "–"), h("small", x.hosts.length ? x.hosts.join(", ") : L("aucun domaine", "no host"))), h("div.tags", h("span.pill", x.any ? L("Une condition suffit", "Any condition is enough") : L("Toutes les conditions", "All conditions")))))), true),
    !picking() && n.certs?.length > 0 && fold("h3", "npm-certs", PART().certs, h("span", num(n.certs.length)), null, h("ul.hosts", [...n.certs].sort((a, b) => (a.end ?? Infinity) - (b.end ?? Infinity)).map(c => h("li", h("span.stop", h("b", c.name || c.domains[0] || "–"), h("small", [c.by === "letsencrypt" ? "Let's Encrypt" : c.by === "other" ? L("importé", "imported") : c.by, c.domains.filter(d => d !== c.name).join(", ")].filter(Boolean).join(", "))),
      h("div.tags", c.end && h("small.hint", L("jusqu'au ", "until ") + date(c.end * 1000)), certPill(c), !c.used && h("span.pill", L("Inutilisé", "Unused")))))), true),
  ];
  return { facts, body };
}
const PART = () => ({ redirects: L("Redirections", "Redirections"), streams: L("Flux TCP et UDP", "TCP and UDP streams"), dead: L("Domaines fermés (page 404)", "Closed hosts (404 page)"), lists: L("Listes d'accès", "Access lists"), certs: L("Certificats", "Certificates") });
const machine = x => client(x.at || x.host) || S.net?.clients.find(k => same(x.at || x.host, k));
const owner = (x, c) => c?.ip ? h("button.plain", { type: "button", onclick: () => device(c.ip) }, c.name || c.ip) : h("b", x.at || x.host);
const light = x => h("i.dot." + (!x.on ? "none" : x.ok === false || x.up === false ? "bad" : "good"));
/** Ouverture du port essayée depuis NetStat : « muet » ne veut pas dire que NPM, lui, n'y arrive pas. */
const answer = x => x.up == null ? null : h("small" + (x.up ? ".goodt" : ".warnt"), { title: L("Essai d'ouverture du port depuis NetStat Ubi", "Port opening tried from NetStat Ubi") }, x.up ? L(`répond en ${num(x.ms)} ms`, `answers in ${num(x.ms)} ms`) : L("sans réponse", "no answer"));
const flags = x => [!x.on && h("span.pill", L("Suspendu", "Suspended")), x.on && x.ok === false && h("span.warnt", x.err || L("Nginx signale une erreur", "Nginx reports an error")), x.cert && certPill(x.cert)];

const start = () => h("section.panel.start", h("h2", L("Reliez vos services", "Connect your services")), h("p", L("Proxmox montre vos machines, leur charge et leurs sauvegardes. Nginx Proxy Manager montre vos domaines et permet de les suspendre. Portainer montre vos conteneurs, leurs journaux et leurs mises à jour, et permet de les redémarrer. FRP montre vos tunnels. Chacun est facultatif.", "Proxmox shows your guests, their load and their backups. Nginx Proxy Manager shows your hosts and lets you suspend them. Portainer shows your containers, their logs and updates, and lets you restart them. FRP shows your tunnels. Each is optional.")),
  h("div.acts", h("a.btn.pri", { href: "#/settings/proxmox" }, L("Relier Proxmox", "Connect Proxmox")), h("a.btn", { href: "#/settings/npm" }, L("Relier Nginx Proxy Manager", "Connect Nginx Proxy Manager")), h("a.btn", { href: "#/settings/portainer" }, L("Relier Portainer", "Connect Portainer")), h("a.btn", { href: "#/settings/frp" }, L("Relier FRP", "Connect FRP"))));

export default function (root) {
  let stop = false, last = "", first = true, data = null;
  Object.assign(V, { q: "", only: "", edit: false });
  const box = h("div"), err = h("p.warn", { hidden: true }), seg = h("div.seg", { role: "group", "aria-label": L("Filtrer", "Filter") });
  const find = h("input", { type: "search", placeholder: L("Chercher un service", "Find a service"), "aria-label": L("Chercher un service", "Find a service"), oninput: () => { V.q = find.value.trim().toLowerCase(); draw(); } });
  const edit = h("button", { type: "button", "aria-pressed": "false", onclick: () => { V.edit = !V.edit; draw(); } });
  const tools = h("div.tools.svc", { hidden: true }, h("label.search", icon("search"), find), seg, h("span.grow"), edit);
  const check = async () => { if (!await unlocked()) return; try { const { left } = await api("host/check", {}); toast(left ? L(`Vérification lancée pour ${num(left)} image${left > 1 ? "s" : ""}`, `Checking ${num(left)} image${left === 1 ? "" : "s"}`) : L("Rien à vérifier pour l'instant", "Nothing to check right now")); } catch (x) { toast(fault(x.code), "bad", 9000); } };

  function parts(x) {
    const l = Object.entries(x.proxmox || {}).map(([id, m]) => ["proxmox-" + id, "proxmox", m.name || "Proxmox", m, m => proxmox(m, id)]);
    if (x.npm) l.push(["npm", "npm", x.npm.net?.plus ? "NPMplus" : "Nginx Proxy Manager", x.npm, npm]);
    if (x.portainer) l.push(["portainer", "portainer", "Portainer", x.portainer, portainer]);
    if (x.frp) l.push(["frp", "frp", x.frp.net?.version ? "FRP " + x.frp.net.version : "FRP", x.frp, frp]);
    const by = Object.fromEntries(l.map(p => [p[0], p]));
    return arrange(Object.keys(by)).map(k => by[k]);
  }
  function section([key, k, title, m, make], keys) {
    const before = V.hits, r = m.net ? make(m) : null;
    if (picking() && V.hits === before) return null;
    return h("section.panel", fold("h2", key, title, r?.facts, [
      m.last && h("small.hint", L("Lu à ", "Read at ") + hm(m.last)), V.edit && keys.length > 1 && mover(key, keys),
      key === "portainer" && m.net && S.conf?.portainer?.updates !== false && h("button.icon", { type: "button", title: L("Vérifier les mises à jour", "Check for updates"), "aria-label": L("Vérifier les mises à jour", "Check for updates"), onclick: check }, icon("undo")),
      h("a.btn.icon", { href: "#/settings/" + k, title: L("Régler", "Settings"), "aria-label": L("Régler ", "Settings: ") + title }, icon("settings"))],
      r?.body ?? (!m.error && h("p.empty", L("Première lecture…", "First reading…")))), m.error && h("p.warn", icon("warn"), h("span", fault(m.error))));
  }
  function draw() {
    if (stop || !data) return;
    // Le contenu est refait en entier : on rend le clavier au bouton qui l'avait.
    const sel = "button, a, summary", held = box.contains(document.activeElement) ? document.activeElement : null, same = e => (e.getAttribute("aria-label") || e.textContent), tag = held && same(held), rank = held && [...box.querySelectorAll(sel)].filter(e => same(e) === tag).indexOf(held);
    V.hits = 0; V.count = {};
    const l = parts(data), keys = l.map(p => p[0]), all = l.map(p => section(p, keys)), c = V.count;
    fill(box, all, !l.length && start(),
      picking() && !V.hits && h("section.panel", h("p.empty", L("Aucun service ne correspond. ", "No service matches. "), h("button.plain", { type: "button", onclick: () => { V.q = V.only = find.value = ""; draw(); } }, L("Tout afficher", "Show all")))),
      !picking() && data.deeds?.length > 0 && h("section.panel", fold("h2", "deeds", L("Derniers ordres", "Latest orders"), h("span", num(data.deeds.length)), null, deeds(data.deeds), true)));
    if (held) [...box.querySelectorAll(sel)].filter(e => same(e) === tag)[rank]?.focus({ preventScroll: true });
    tools.hidden = !l.length;
    fill(seg, [["", L("Tout", "All")], ["bad", L("À surveiller", "Needs attention")], ["off", L("Arrêtés", "Stopped")], ["news", L("Mises à jour", "Updates")]].map(([k, t]) => (!k || c[k] || V.only === k) && h("button", { type: "button", "aria-pressed": String(V.only === k), onclick: () => { V.only = k; draw(); } }, t, k && h("small", num(c[k] || 0)))));
    edit.setAttribute("aria-pressed", String(V.edit));
    fill(edit, icon("edit"), V.edit ? L("Terminer", "Done") : L("Personnaliser", "Customise"), c.hidden > 0 && h("small", L(`${num(c.hidden)} masqué${c.hidden > 1 ? "s" : ""}`, `${num(c.hidden)} hidden`)));
  }
  const load = async () => {
    try {
      if (first && S.conf.unifi?.enabled) { first = false; loadPorts?.()?.then?.(draw, () => {}); }
      const x = await api("modules"); if (stop) return; err.hidden = true;
      const sig = JSON.stringify([x, A.d?.ports?.length]); if (sig === last) return;
      last = sig; data = x; draw();
    } catch (x) { if (!stop) { err.hidden = false; fill(err, icon("warn"), h("span", fault(x.code))); } }
  };
  Object.assign(V, { draw, load });
  fill(box, h("p.empty", L("Lecture…", "Reading…")));
  fill(root, h("header.head", h("h1", "Services"), h("span.grow")), tools, err, box);
  load();
  const t = setInterval(() => document.hidden || load(), 10000), off = on("conf", () => { draw(); load(); });
  return () => { stop = true; clearInterval(t); off(); };
}
