// PC et serveurs : une carte par machine, toutes sources réunies (lecteur Windows ou Linux, Proxmox, Portainer).
import { h, s, icon, fill } from "../dom.js";
import { S, on, api, now, client } from "../state.js";
import { L, num, bytes, ago } from "../i18n.js";
import { device } from "../table.js";
import { devIcon } from "../marks.js";
import { sources, merge, ofMachine, mine, facts, gauges, restart, PC } from "../system.js";
import { same } from "./services.js";
import { system, watch, pick, curve } from "../fleet.js";

const host = u => { try { return new URL(u).hostname; } catch { return ""; } };
const sheet = async (id, url, name) => (await import("./settings.js")).pcSheet(id, url, name);
const OPEN = new Set();      // cartes dont les détails restent dépliés d'une relecture à l'autre

/** Une ligne par machine réelle : la même vue par plusieurs sources n'apparaît qu'une fois. */
function gather(x) {
  const rows = new Map(), put = (c, name, more) => { const k = c.id || "n:" + name.toLowerCase(), old = rows.get(k); if (old) Object.assign(old, more); else rows.set(k, { key: k, c, name: c.name || name, ip: c.ip, ...more }); };
  for (const [id, m] of Object.entries(x.machines || {})) {
    const c = client(m.host) || S.net?.clients.find(c => mine(m, c));
    put(c || { ip: m.host, name: "" }, m.name || m.net?.host || m.host, { id, m });
  }
  for (const [id, p] of Object.entries(x.proxmox || {})) {
    const nodes = p.net?.nodes || [], at = host(S.conf.proxmox?.[id]?.url);
    for (const n of nodes) put((nodes.length === 1 && client(at)) || S.net?.clients.find(c => same(n.name, c)) || { name: n.name, type: "hypervisor" }, n.name, {});
    for (const g of p.net?.guests || []) if (g.kind === "qemu") put(S.net?.clients.find(c => g.macs?.includes(c.id)) || { id: g.macs?.[0], ip: g.ips?.[0], name: g.name, type: "vm" }, g.name, {});
  }
  for (const e of x.portainer?.net?.envs || []) if (e.sys && e.host) put(client(e.host) || { ip: e.host, name: "" }, e.name || e.host, {});
  return [...rows.values()].map(r => ({ ...r, o: merge(sources(r.c, x)) || (r.m && merge([ofMachine(r.m)])) })).filter(r => r.o);
}

const WHY = () => ({ off: L("Ne répond plus", "Not answering"), cpu: L("Processeur chargé", "Busy CPU"), mem: L("Mémoire presque pleine", "Memory almost full"), disk: L("Disque presque plein", "Disk almost full"), temp: L("Très chaud", "Very hot") });
const flow = v => v == null ? "–" : bytes(v) + "/s";

const ENOUGH = 15;  // une mesure toutes les 20 s : cinq minutes avant de montrer une courbe
function trends(o) {
  const l = o.hist || []; if (l.length < ENOUGH) return null;
  const end = now() / 1000, most = i => Math.max(0, ...l.map(r => r[i] ?? 0)), pc = v => num(v * 100) + " %", net = Math.max(most(3), most(4));
  const one = (label, lines, value, peak) => h("div.trend", h("span", label), h("b", value), s("svg", { viewBox: "0 0 100 22", preserveAspectRatio: "none", role: "img", "aria-label": `${label} : ${value}, ${peak}` }, lines.map(([d, k]) => s("path", { d, class: k }))), h("small", peak));
  const peak = v => L("pic ", "peak ") + v;
  return h("div.trends", { title: L("Dernière heure", "Last hour") },
    one(L("Processeur", "CPU"), [[curve(l, 1, end, 1), "a"]], o.cpu == null ? "–" : pc(o.cpu), peak(pc(most(1)))),
    one(L("Mémoire", "Memory"), [[curve(l, 2, end, 1), "a"]], o.maxmem ? pc(o.mem / o.maxmem) : "–", peak(pc(most(2)))),
    net > 0 && one(L("Réseau", "Network"), [[curve(l, 3, end, net), "a"], [curve(l, 4, end, net), "b"]], h("span.inout", h("span", { title: L("Reçu", "Received") }, icon("down"), flow(o.rx)), h("span", { title: L("Envoyé", "Sent") }, icon("up"), flow(o.tx))), peak(flow(net))));
}

function card(r) {
  const o = r.o, os = system(o), why = watch(o), W = WHY(), win = os === "windows", c = r.c.id && r.c.type ? r.c : { ...r.c, type: r.c.type || "server" }, known = !!client(r.ip);
  const rest = facts(o).filter(([k]) => k !== L("Système", "System") && k !== L("Démarré depuis", "Up for"));
  if (o.rx != null && !(o.hist?.length >= ENOUGH)) rest.push([L("Réseau", "Network"), L("reçu ", "in ") + flow(o.rx) + L(", envoyé ", ", out ") + flow(o.tx)]);
  if (o.temp != null) rest.push([L("Température", "Temperature"), num(o.temp) + " °C"]);
  if (o.maxswap) rest.push([win ? L("Fichier d'échange", "Page file") : L("Mémoire d'échange", "Swap"), `${bytes(o.swap)} / ${bytes(o.maxswap)}`]);
  const more = h("details", { open: OPEN.has(r.key), ontoggle: e => e.target.open ? OPEN.add(r.key) : OPEN.delete(r.key) }, h("summary", L("Détails", "Details"), o.failed?.length > 0 && h("small", win ? L(`${num(o.failed.length)} service(s) arrêté(s)`, `${num(o.failed.length)} stopped service(s)`) : L(`${num(o.failed.length)} service(s) en échec`, `${num(o.failed.length)} failed service(s)`))),
    h("dl", rest.map(([k, v]) => h("div", h("dt", k), h("dd", v)))),
    o.failed?.length > 0 && [h("p.hint", win ? L("Services à démarrage automatique actuellement arrêtés. Windows en arrête certains de lui-même : ce n'est pas forcément une panne.", "Services set to start automatically that are stopped now. Windows stops some of them itself: not necessarily a fault.") : L("Services que Linux signale en échec :", "Services Linux reports as failed:")), h("ul.svcs", o.failed.map(n => h("li", n)))],
    h("p.hint", L("Lu par ", "Read from ") + o.from.join(", ") + "."));
  return h("li.mach" + (o.quiet ? ".offl" : why.length ? ".look" : ""),
    h("header", devIcon({ ...c, on: !o.quiet }), h("div", h("h2", r.name), h("p", [o.os || (os === "linux" ? "Linux" : os === "windows" ? "Windows" : L("Système inconnu", "Unknown system")), r.ip].filter(Boolean).join(", "))),
      h("span.when", o.quiet ? o.asleep ? L("Éteinte", "Off") : W.off : o.boot ? L("allumé depuis ", "up for ") + ago(Math.max(1, now() / 1000 - o.boot)) : "")),
    (why.some(k => W[k] && k !== "off") || o.reboot) && h("p.tags", why.filter(k => W[k] && k !== "off").map(k => h("span.pill.no", W[k])), o.reboot && restart()),
    !o.quiet && [h("div", gauges(o.hist?.length >= ENOUGH ? { disks: o.disks } : o)), trends(o)], more,
    h("div.acts", known && h("button", { type: "button", onclick: () => device(r.ip) }, icon("eye"), L("Fiche complète", "Full sheet")), r.id && h("button", { type: "button", onclick: () => sheet(r.id) }, icon("edit"), L("Modifier", "Edit"))));
}

export default function (root) {
  let x = null, was = "", q = "", kind = "", timer, gone = false, bad = false;
  const list = h("ul.fleet"), info = h("p.hint", { role: "status" }), lone = h("section.panel", { hidden: true }), chips = h("div.chips", { role: "group", "aria-label": L("Filtrer", "Filter") });
  const field = h("input", { type: "search", placeholder: L("Nom, adresse ou système", "Name, address or system"), "aria-label": L("Rechercher", "Search"), oninput: () => { q = field.value; draw(true); } });
  const bar = h("div.tools.svc", h("label.search", icon("search"), field), chips);
  fill(root, h("header.head", h("h1", L("PC et serveurs", "PCs and servers")), h("span.grow"), h("button.pri", { type: "button", onclick: () => sheet() }, icon("plus"), L("Ajouter une machine", "Add a machine"))), bar, info, list, lone);

  function draw(force) {
    const on = o => Object.values(o || {}).some(v => v.enabled), read = on(S.conf.machines) || on(S.conf.proxmox) || S.conf.portainer?.enabled;
    const rows = x ? gather(x) : [], sig = JSON.stringify([rows.map(r => [r.key, r.name, r.ip, r.o]), Math.floor(now() / 60000), read, bad, S.net?.clients.length]);
    if (!force && sig === was) return; was = sig;
    if (list.contains(document.activeElement) && !force) { was = ""; return; }      // ne pas retirer un bouton sous le clavier
    const n = k => pick(rows, "", k).length, opts = [["", L("Toutes", "All"), rows.length], ["watch", L("À regarder", "To check"), n("watch")], ["windows", "Windows", n("windows")], ["linux", "Linux", n("linux")], ["off", L("Éteintes", "Off"), n("off")]];
    if (kind && !n(kind)) kind = "";
    bar.hidden = rows.length < 2;
    fill(chips, opts.filter(([k, , m]) => !k || m).map(([k, t, m]) => h("button.chip", { type: "button", "aria-pressed": String(kind === k), onclick: () => { kind = k; draw(true); } }, t, h("b", num(m)))));
    const seen = pick(rows, q, kind);
    fill(list, seen.map(card)); list.hidden = !seen.length;
    info.textContent = bad ? L("Lecture impossible pour l'instant, nouvel essai en cours.", "Can't read for now, trying again.") : read && !x ? L("Lecture des machines…", "Reading the machines…") : rows.length && !seen.length ? L("Aucune machine ne correspond.", "No machine matches.") : "";
    info.hidden = !info.textContent;
    const rest = (S.net?.clients || []).filter(c => PC.has(c.type) && c.ip && !rows.some(r => r.id && (r.c.id === c.id || r.ip === c.ip))).sort((a, b) => b.on - a.on || a.name.localeCompare(b.name));
    lone.hidden = !!(read && !x) || !rest.length && rows.length > 0;
    fill(lone, h("h2", rest.length ? L("Sans lecteur", "Without a reader") : L("Aucune machine lue", "No machine read yet")),
      h("p.hint", L("Un petit lecteur gratuit, à installer sur la machine, donne son processeur, sa mémoire, ses disques, son réseau et ses services. NetStat Ubi ne fait que lire. ", "A small free reader, installed on the machine, gives its CPU, memory, disks, network and services. NetStat Ubi only reads. "), h("a", { href: "#/settings/machines" }, L("Voir comment l'installer", "See how to install it"))),
      h("ul.lone", rest.map(c => h("li", devIcon(c, true), h("span", h("b", c.name), h("small.num", c.ip)), h("span.acts", h("button", { type: "button", "aria-label": L(`${c.name} : c'est un Windows`, `${c.name}: it runs Windows`), onclick: () => sheet(null, `http://${c.ip}:9182`, c.name) }, "Windows"), h("button", { type: "button", "aria-label": L(`${c.name} : c'est un Linux`, `${c.name}: it runs Linux`), onclick: () => sheet(null, `http://${c.ip}:9100`, c.name) }, "Linux"))))));
  }
  async function load() {
    clearTimeout(timer);
    try { x = await api("modules"); bad = false; } catch { bad = true; }
    if (gone) return;
    draw(); timer = setTimeout(load, 15000);
  }
  draw(true); load();
  const subs = [on("conf", () => { draw(true); load(); })];
  return () => { gone = true; clearTimeout(timer); subs.forEach(f => f()); };
}
