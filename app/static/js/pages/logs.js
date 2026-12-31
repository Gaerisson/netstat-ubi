// Logs : ce qui est arrivé à l'outil, les lignes brutes de la passerelle, les journaux des conteneurs.
import { h, icon, fill, sync, toast } from "../dom.js";
import { S, api, now, alertData } from "../state.js";
import { L, num, hm, date, alertText, fault } from "../i18n.js";
import { seg } from "../panels.js";
import { deedText, logs as container } from "../shelf.js";
import { actionText } from "../actions.js";
import { dnsview } from "../dnsview.js";

const LVL = () => ({ bad: L("Erreur", "Error"), warn: L("Attention", "Warning"), info: L("Information", "Information"), good: L("Rétabli", "Recovered") });
const SRC = () => ({ source: L("Sources", "Sources"), alert: L("Alertes", "Alerts"), action: L("Passerelle", "Gateway"), service: "Services", access: L("Accès", "Access"), settings: L("Réglages", "Settings"), system: "NetStat Ubi", gateway: "Syslog" });
const ICON = { source: "network", alert: "alerts", action: "wall", service: "services", access: "lock", settings: "settings", system: "info", gateway: "in" };
const TAG = () => ({ firewall: L("Pare-feu", "Firewall"), threat: L("Menace", "Threat"), unknown: L("Non reconnue", "Not recognised"), other: L("Sans intérêt ici", "Not used here") });
const SECT = () => ({ events: L("collecte des événements", "event collection"), auth: L("mot de passe", "password"), actions: "actions", packets: L("paquets", "packets"), unifi: "UniFi", adguard: "AdGuard Home", ha: "Home Assistant", kuma: "Uptime Kuma", proxmox: "Proxmox", machines: L("ordinateurs", "computers"), npm: "Nginx Proxy Manager", frp: "FRP", portainer: "Portainer", services: "services", monitors: L("surveillance", "monitoring"), outages: L("services en ligne", "online services"), intel: L("listes de menaces", "threat lists"), mqtt: "MQTT", syslog: "syslog", refresh: L("rythme de lecture", "refresh rate"), keep: L("durée de conservation", "retention"), wans: L("accès internet", "internet links"), devices: L("appareils", "devices"), plan: L("plan d'adresses", "address plan"), switches: "switches", hosts: L("noms", "names"), audit: "audit", alerts: L("alertes", "alerts") });

/** Une ligne du journal en clair ; null pour un détail absent. */
const say = e => {
  const d = e.d, k = `${e.src}.${e.kind}`;
  if (e.src === "alert") return [alertText(e.kind, alertData(d)), d.end ? L("terminée à ", "over at ") + date(d.end) : L("en cours", "ongoing")];
  if (e.src === "service") return [deedText(d), d.ok ? L("fait", "done") : fault(d.why), d.who];
  if (e.src === "action") return [...actionText(d), d.auto ? L("automatique", "automatic") : d.who, d.why && fault(d.why)];
  const T = {
    "system.start": () => [L(`Démarrage de NetStat Ubi ${d.v}`, `NetStat Ubi ${d.v} started`)],
    "system.error": () => [L("Erreur interne", "Internal error"), `${d.where} : ${d.what}`, d.why],
    "source.down": () => [e.lvl === "info" ? L(`${d.name} est éteint ou injoignable`, `${d.name} is off or unreachable`) : L(`${d.name} ne répond plus`, `${d.name} stopped answering`), fault(d.err)],
    "source.up": () => [L(`${d.name} répond de nouveau`, `${d.name} is answering again`)],
    "gateway.sender": () => [L("Envoi syslog refusé : cet expéditeur n'est pas autorisé", "Syslog refused: this sender is not allowed"), d.ip],
    "settings.changed": () => [L("Réglages modifiés : ", "Settings changed: ") + d.what.map(x => SECT()[x] || x).join(", "), d.ip],
    "access.login": () => [L("Connexion à NetStat Ubi", "Signed in to NetStat Ubi"), d.ip],
    "access.refused": () => [L("Mot de passe refusé", "Wrong password"), d.ip],
    "access.unlock": () => [L("Code d'action accepté", "Action code accepted"), d.ip],
    "access.code": () => [L("Code d'action refusé", "Wrong action code"), d.ip],
    "access.locked": () => [L("Trop d'essais : adresse bloquée quelques minutes", "Too many attempts: address blocked for a few minutes"), d.ip],
  }[k];
  return T ? T() : [k];
};

function save(name, lines) {
  const u = URL.createObjectURL(new Blob([lines.join("\n") + "\n"], { type: "text/plain;charset=utf-8" })), a = h("a", { href: u, download: name });
  a.click(); setTimeout(() => URL.revokeObjectURL(u), 5000);
}

export default function (root, _, sub) {
  let tab = sub === "dns" ? "dns" : "own", dns = null, rows = null, raw = null, envs = null, lvl = "", src = "", tag = "", find = "", live = true, gone = false, err = "", more = 200;
  const field = h("input", { type: "search", placeholder: L("Chercher", "Search"), "aria-label": L("Chercher dans les logs", "Search the logs"), oninput: e => { find = e.target.value.trim().toLowerCase(); more = 200; draw(); } });
  const hold = h("button", { type: "button", onclick: () => { live = !live; face(); if (live) pull(); } }), out = h("button", { type: "button", onclick: () => dump() }, icon("save"), L("Enregistrer en texte", "Save as text"));
  const face = () => fill(hold, icon(live ? "pause" : "play"), live ? L("Figer", "Freeze") : L("Reprendre", "Resume"));
  const chips = h("div.chips"), info = h("p.hint"), warn = h("p.warn", { hidden: true }), box = h("div"), grow = h("button", { type: "button", hidden: true, onclick: () => { more += 200; draw(); } }, L("Afficher la suite", "Show more"));
  const tabs = seg([["own", "NetStat Ubi"], ["raw", L("Lignes de la passerelle", "Gateway lines")], ["ct", L("Conteneurs", "Containers")], ["dns", L("Temps DNS", "DNS time")]], tab, v => { tab = v; more = 200; err = ""; box._ul = null; fill(box); draw(); pull(); });
  const has = t => !find || t.toLowerCase().includes(find);
  const mine = () => (rows || []).map(e => ({ e, t: say(e).filter(Boolean) })).filter(({ e, t }) => has(t.join(" ") + " " + SRC()[e.src]));
  const theirs = () => (raw?.lines || []).filter(x => has(x.text));
  const shown = () => mine().filter(({ e }) => (!lvl || e.lvl === lvl) && (!src || e.src === src));
  const seen = () => theirs().filter(x => !tag || x.tag === tag);

  const pick = (list, names, val, set, all) => {
    const n = {}; for (const k of list) n[k] = (n[k] || 0) + 1;
    return [["", all, list.length], ...Object.entries(names).filter(([k]) => n[k] || k === val).map(([k, v]) => [k, v, n[k] || 0])]
      .map(([k, v, c]) => h("button.chip", { type: "button", "aria-pressed": String(k === val), onclick: () => { set(k); more = 200; draw(); } }, v, " ", h("small", num(c))));
  };
  const draw = () => {
    if (gone) return;
    warn.hidden = !err; if (err) fill(warn, icon("warn"), h("span", err));
    out.hidden = tab === "ct" || tab === "dns"; hold.hidden = tab === "ct"; look.hidden = info.hidden = tab === "dns"; grow.hidden = true;
    ({ own, raw: lines, ct, dns: time })[tab]();
  };
  const own = () => {
    if (!rows) return fill(chips), fill(info, L("Lecture…", "Reading…"));
    const all = mine(), l = shown();
    fill(chips, pick(all.filter(x => !src || x.e.src === src).map(x => x.e.lvl), LVL(), lvl, k => lvl = k, L("Tout", "All")), h("i.lsep"),
      pick(all.filter(x => !lvl || x.e.lvl === lvl).map(x => x.e.src), SRC(), src, k => src = k, L("Toutes origines", "Any origin")));
    fill(info, L("Pannes et retours des sources, connexions, réglages modifiés, ordres envoyés et alertes.", "Sources lost and back, sign-ins, changed settings, orders sent and alerts."));
    if (!l.length) { box._ul = null; return fill(box, h("p.empty", rows.length ? L("Rien ne correspond à ce filtre.", "Nothing matches this filter.") : L("Rien à signaler pour le moment.", "Nothing to report yet."))); }
    if (!box._ul) fill(box, box._ul = h("ol.llist"));
    sync(box._ul, l.slice(0, more), x => x.e.first + x.e.src + x.e.kind + JSON.stringify(x.e.d), () => h("li"), (li, { e, t }) => {
      const k = e.at + "|" + e.n + "|" + t.join("|"); if (li._k === k) return; li._k = k; li.className = e.lvl;
      fill(li, h("time", { title: e.n > 1 ? L("Première fois : ", "First seen: ") + date(e.first) : null }, date(e.at)), h("span.lic", { title: LVL()[e.lvl] }, icon(ICON[e.src], LVL()[e.lvl])),
        h("div", h("b", t[0]), e.n > 1 && h("span.pill", L(`${num(e.n)} fois`, `${num(e.n)} times`)), t.length > 1 && h("small", t.slice(1).join(", "))), h("span.lsrc", SRC()[e.src]));
    });
    grow.hidden = l.length <= more;
  };
  const lines = () => {
    if (!raw) return fill(chips), fill(info, L("Lecture…", "Reading…"));
    const g = raw.gateway, all = theirs(), l = seen();
    fill(chips, pick(all.map(x => x.tag), TAG(), tag, k => tag = k, L("Tout", "All")));
    fill(info, L(`${num(g.received)} lignes reçues depuis le démarrage, ${num(g.unknown)} non reconnues, ${num(g.rejected)} refusées. Seules les 500 dernières sont gardées, en mémoire.`, `${num(g.received)} lines received since start, ${num(g.unknown)} not recognised, ${num(g.rejected)} refused. Only the last 500 are kept, in memory.`));
    box._ul = null;
    if (!l.length) return fill(box, h("p.empty", raw.lines.length ? L("Rien ne correspond à ce filtre.", "Nothing matches this filter.") : L("Aucune ligne reçue. Vérifiez l'envoi syslog dans la page Sécurité.", "No line received. Check syslog sending on the Security page.")));
    const top = box.firstChild?.scrollTop || 0;
    fill(box, h("div.slog.lraw", { tabindex: 0, role: "region", "aria-label": L("Lignes de la passerelle", "Gateway lines") }, l.slice(0, more).map(x => h("p", { title: TAG()[x.tag] }, h("time", { title: date(x.at) }, hm(x.at)), h("i.ltag." + x.tag), h("span", x.text)))));
    box.firstChild.scrollTop = top;
    grow.hidden = l.length <= more;
  };
  const time = () => {
    fill(chips); box._ul = null;
    if (dns) dnsview(box, dns); else fill(box, h("p.empty", err ? L("Lecture impossible.", "Cannot read.") : L("Lecture…", "Reading…")));
  };
  const ct = () => {
    fill(chips); box._ul = null;
    if (!envs) return fill(info, L("Lecture…", "Reading…"));
    fill(info, L("Choisissez un conteneur pour lire ses 300 dernières lignes. Le code d'action est demandé, car un journal peut contenir des données privées.", "Choose a container to read its last 300 lines. The action code is asked for, because a log may hold private data."));
    const l = envs.map(v => [v, (v.containers || []).filter(c => has(c.name + " " + (c.image || "")))]).filter(([, c]) => c.length);
    if (!l.length) return fill(box, h("p.empty", envs.length ? L("Aucun conteneur ne correspond.", "No container matches.") : L("Reliez Portainer dans les réglages pour lire les journaux de vos conteneurs.", "Connect Portainer in the settings to read your containers' logs.")));
    fill(box, l.map(([v, c]) => h("section.lct", h("h3", v.name, " ", h("small", num(c.length))), h("div.lcts", c.slice().sort((a, b) => a.name.localeCompare(b.name)).map(x => h("button", { type: "button", onclick: () => container(v.id, x) }, h("i.dot." + (x.state === "running" ? "ok" : "none")), h("span", x.name)))))));
  };
  const dump = () => {
    const iso = t => new Date(t).toISOString(), l = tab === "raw" ? seen().map(x => `${iso(x.at)}\t${x.tag}\t${x.text}`) : shown().map(({ e, t }) => `${iso(e.at)}\t${e.lvl}\t${e.src}\t${t.join(" | ")}${e.n > 1 ? ` (x${e.n})` : ""}`);
    if (!l.length) return toast(L("Rien à enregistrer avec ce filtre", "Nothing to save with this filter"), "bad");
    save(`netstat-ubi-${tab === "raw" ? "passerelle" : "logs"}-${iso(now()).slice(0, 16).replace(/[:T]/g, "-")}.txt`, l);
  };
  const pull = async () => {
    const t = tab;
    try {
      if (t === "own") rows = (await api("diary")).rows; else if (t === "raw") raw = await api("diary?raw=1"); else if (t === "dns") dns = await api("dns"); else envs = (await api("modules")).portainer?.net?.envs || [];
      err = "";
    } catch (x) { err = fault(x.code); }
    if (t === tab) draw();
  };
  const look = h("label.search", icon("search"), field);
  face(); draw(); pull();
  const clock = setInterval(() => { if (live && !document.hidden && tab !== "ct" && !getSelection()?.toString()) pull(); }, 5000);
  fill(root, h("header.head", h("h1", "Logs"), h("span.grow"), tabs, h("a.btn", { href: "/#/settings" }, icon("settings"), L("Réglages", "Settings"))), h("section.panel.lpage", h("div.tools.svc", look, hold, out), chips, info, warn, box, grow));
  return () => { gone = true; clearInterval(clock); };
}
