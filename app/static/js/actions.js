import { feedName } from "./feeds.js";
import { h, icon, fill, text, toast, dialog } from "./dom.js";
import { api, save } from "./state.js";
import { L, num, date, fault, country } from "./i18n.js";

/** Dernier état connu des actions : baux, ouvertures, journal, verrou. */
export const A = { d: null, until: 0 };
const subs = new Set(), tell = () => { for (const f of [...subs]) f(); };
/** S'abonner à l'état ; rend la fonction de désinscription. */
export const watch = f => { subs.add(f); return () => subs.delete(f); };
const mark = left => { A.until = left > 0 ? Date.now() + left * 1000 : 0; };
export const left = () => Math.max(0, Math.round((A.until - Date.now()) / 1000));
export async function load() { const d = await api("control"); A.d = d; mark(d.act.left); tell(); return d; }
const again = () => load().catch(() => {});
export const ready = () => { const a = A.d?.act; return !!(a && a.enabled && a.key && a.code); };
const ms = t => t < 1e11 ? t * 1000 : t;
export const when = t => date(ms(t));

export const PROTO = { tcp: "TCP", udp: "UDP", tcp_udp: "TCP + UDP" };
const wanName = w => w === "both" ? L("Tous les accès Internet", "Every Internet connection") : w === "wan2" ? "WAN 2" : "WAN 1";
export const source = v => v === "?" ? L("Adresses filtrées par la passerelle", "Addresses filtered by the gateway") : v && v !== "any" ? v : L("Tout Internet", "The whole Internet");
const KIND = {
  "dhcp.set": () => L("Réserver une adresse", "Reserve an address"), "dhcp.free": () => L("Libérer une réservation", "Release a reservation"), name: () => L("Renommer", "Rename"), note: () => L("Écrire la note", "Write the note"),
  block: () => L("Bloquer un appareil", "Block a device"), unblock: () => L("Débloquer un appareil", "Unblock a device"), poe: () => L("Redémarrer l'alimentation du port", "Restart the port's power"),
  "port.open": () => L("Ouvrir un port", "Open a port"), "port.pause": () => L("Suspendre une ouverture", "Pause an opening"), "port.resume": () => L("Réactiver une ouverture", "Resume an opening"),
  "port.close": () => L("Fermer une ouverture", "Close an opening"), "port.restore": () => L("Rétablir une ouverture", "Restore an opening"),
  "rule.add": () => L("Ajouter une règle de pare-feu", "Add a firewall rule"), "rule.close": () => L("Retirer une règle de pare-feu", "Remove a firewall rule"), "rule.restore": () => L("Remettre une règle de pare-feu", "Put a firewall rule back"), vpn: () => L("Sortie Internet par VPN", "Internet access through VPN"),
  "syslog.set": () => L("Envoyer le journal à NetStat", "Send the log to NetStat"), "syslog.restore": () => L("Rétablir l'ancien envoi du journal", "Restore the previous log target"),
  "logs.set": () => L("Compléter les journaux", "Complete the logging"), "logs.restore": () => L("Rétablir les anciens journaux", "Restore the previous logging"),
  "deny.set": () => L("Modifier la liste noire", "Change the blocklist"),
};
const GO = {
  "dhcp.set": () => L("Réserver", "Reserve"), "dhcp.free": () => L("Libérer", "Release"), name: () => L("Renommer", "Rename"), note: () => L("Écrire la note", "Write the note"), block: () => L("Bloquer", "Block"), unblock: () => L("Débloquer", "Unblock"), poe: () => L("Redémarrer", "Restart"),
  "port.open": () => L("Ouvrir", "Open"), "port.pause": () => L("Suspendre", "Pause"), "port.resume": () => L("Réactiver", "Resume"), "port.close": () => L("Fermer", "Close"), "port.restore": () => L("Rétablir", "Restore"),
  "rule.add": () => L("Ajouter la règle", "Add the rule"), "rule.close": () => L("Retirer la règle", "Remove the rule"), "rule.restore": () => L("Remettre la règle", "Put the rule back"), vpn: () => L("Appliquer", "Apply"),
  "syslog.set": () => L("Envoyer", "Send"), "syslog.restore": () => L("Rétablir", "Restore"), "logs.set": () => L("Compléter", "Complete"), "logs.restore": () => L("Rétablir", "Restore"), "deny.set": () => L("Appliquer", "Apply"),
};
const HARD = ["block", "poe", "port.open", "port.close", "port.resume", "rule.add"];
const label = k => ({ ip: L("Adresse réservée", "Reserved address"), name: L("Nom", "Name"), note: "Note", blocked: L("Accès au réseau", "Network access"), power: L("Alimentation", "Power"), cycle: L("Alimentation", "Power"), on: L("État", "State"), proto: L("Protocole", "Protocol"),
  port: L("Port vu d'Internet", "Port seen from the Internet"), to: L("Appareil", "Device"), to_port: L("Port sur l'appareil", "Port on the device"), source: L("Autorisé depuis", "Allowed from"), wan: L("Accès Internet", "Internet connection"), minutes: L("Durée", "Duration"), server: L("Journal envoyé à", "Log sent to"), events: L("Types d'événements", "Event types"),
  log_rules: L("Journal activé sur les règles", "Logging turned on for rules"), log_forwards: L("Journal activé sur les ouvertures", "Logging turned on for port openings"), log_new: L("Règles créées", "Rules created"),
  deny_n: L("Adresses et réseaux bloqués", "Addresses and networks blocked"), deny_lists: L("Listes connues", "Known lists"), deny_add: L("Ajoutées", "Added"), deny_del: L("Retirées", "Removed"), deny_note: L("Note modifiée", "Note changed") })[k] || k;
export const span = m => !m ? L("Sans limite", "No limit") : m < 60 ? L(`${m} minutes`, `${m} minutes`) : m < 1440 ? L(`${num(m / 60, m % 60 ? 1 : 0)} h`, `${num(m / 60, m % 60 ? 1 : 0)} h`) : L(`${num(m / 1440, m % 1440 ? 1 : 0)} j`, `${num(m / 1440, m % 1440 ? 1 : 0)} d`);
const value = (k, v) => k === "server" ? v || L("Aucun serveur", "No server") : k === "events" || k === "deny_n" ? num(v) : k === "deny_lists" && v ? v.split(", ").map(feedName).join(", ") : k === "blocked" ? v ? L("Bloqué", "Blocked") : L("Autorisé", "Allowed") : k === "on" ? v ? L("Active", "Active") : L("Suspendue", "Paused") : k === "power" ? num(v, 1) + " W" : k === "cycle" ? L("Coupée quelques secondes, puis rétablie", "Off for a few seconds, then back on")
  : k === "proto" ? PROTO[v] || v : k === "source" ? source(v) : k === "wan" ? wanName(v) : k === "minutes" ? span(v) : k === "ip" ? v || L("Aucune, automatique", "None, automatic") : v === "" || v == null ? L("aucun", "none") : String(v);
/** Les règles de pare-feu et le VPN ont leurs propres mots : « port » n'y désigne pas une ouverture. */
const WHAT = () => ({ ip: L("Adresse", "Address"), country: L("Pays", "Country"), domain: L("Site", "Site"), app: L("Application", "Application"), port: "Port" });
const ruleLabel = (k, o) => ({ action: L("Décision", "Decision"), way: L("Sens", "Direction"), value: WHAT()[o.what], port: "Port", proto: L("Protocole", "Protocol"), minutes: L("Durée", "Duration"), vpn: L("Sortie par", "Goes out through"), strict: L("Si le VPN tombe", "If the VPN drops") })[k];
const ruleValue = (k, v, o) => k === "action" ? v === "allow" ? L("Autoriser", "Allow") : L("Bloquer", "Block") : k === "way" ? v === "in" ? L("Depuis Internet vers le réseau", "From the Internet to the network") : L("Depuis le réseau vers l'extérieur", "From the network outwards")
  : k === "value" ? o.what === "country" ? country(v) : v : k === "port" ? v || L("Tous", "All") : k === "proto" ? PROTO[v] || (o.port || o.what === "port" ? PROTO.tcp_udp : L("Tous", "All")) : k === "minutes" ? span(v)
  : k === "vpn" ? v || L("Connexion habituelle", "Usual connection") : v ? L("Accès Internet coupé", "Internet access cut") : L("Retour à la connexion habituelle", "Back to the usual connection");
const WARN = {
  inbound: d => L(`${d} pourra être joint depuis l'extérieur. Il faut aussi une ouverture de port pour que cela serve en IPv4.`, `${d} will be reachable from outside. In IPv4 a port opening is needed too.`),
  everyone: () => L("La règle s'applique à tous les appareils du réseau principal.", "The rule applies to every device on the main network."),
  onezone: d => L(`Ces autres zones ne sont pas couvertes : ${d}.`, `These other zones are not covered: ${d}.`),
  "country-unknown": () => L("La restriction par pays de la passerelle n'a pas pu être lue. Si elle bloque ce pays, cette autorisation n'aura aucun effet.", "The gateway's country restriction could not be read. If it blocks this country, this permission will have no effect."),
  "country-blocked": d => L(`${country(d)} est bloqué par la restriction par pays de la passerelle, qui passe avant les règles. Cette autorisation n'aura aucun effet tant qu'elle reste active.`, `${country(d)} is blocked by the gateway's country restriction, which comes before rules. This permission will have no effect while it is on.`),
  otherroute: d => L(`Une autre règle de routage vise déjà cet appareil : ${d}. Elle peut l'emporter.`, `Another routing rule already covers this device: ${d}. It may win.`),
  renew: d => L(`L'appareil garde ${d} jusqu'au renouvellement de son bail. Reconnectez-le pour changer tout de suite.`, `The device keeps ${d} until its lease renews. Reconnect it to switch right away.`),
  othernet: d => L(`Cette adresse appartient au réseau « ${d} ». L'appareil doit y être raccordé.`, `This address belongs to the “${d}” network. The device must be connected to it.`),
  forwarded: d => L(`Une ouverture de port mène à cette adresse : ${d}. Elle ne suivra pas l'appareil.`, `A port opening leads to this address: ${d}. It will not follow the device.`),
  self: () => L("C'est l'appareil depuis lequel vous consultez cette page : vous perdrez l'accès.", "This is the device you are viewing this page from: you will lose access."),
  vital: d => L(`Cet appareil rend un service au réseau${d ? " : " + d : ""}. Le bloquer peut couper Internet ou cette page.`, `This device serves the network${d ? ": " + d : ""}. Blocking it may cut the Internet or this page.`),
  feeds: d => L(`Ce port alimente ou relie : ${d}. Ils seront coupés pendant le redémarrage.`, `This port powers or links: ${d}. They will go down during the restart.`),
  gateway: () => L("Cette ouverture mène à la passerelle elle-même. Elle serait exposée à Internet.", "This opening leads to the gateway itself. It would be exposed to the Internet."),
  admin: d => L(`Port d'administration (${d}) : il sera attaqué dès son ouverture.`, `Administration port (${d}): it will be attacked as soon as it opens.`),
  any: () => L("Ouvert à tout Internet : n'importe qui pourra s'y connecter. Limitez la source si vous le pouvez.", "Open to the whole Internet: anyone can connect. Restrict the source if you can."),
  lease: d => L(`L'adresse ${d} n'est pas réservée. Si elle change, l'ouverture mènera à un autre appareil.`, `The address ${d} is not reserved. If it changes, the opening will lead to another device.`),
  "syslog-other": d => L(`Le journal part aujourd'hui vers ${d}. Cet outil ne le recevra plus.`, `The log currently goes to ${d}. That tool will stop receiving it.`),
  "syslog-events": () => L("Des types d'événements seront ajoutés au journal : passerelle, sécurité et règles par défaut du pare-feu.", "Event types will be added to the log: gateway, security and default firewall rules."),
  "logs-volume": () => L("La passerelle enverra davantage de lignes : la base de NetStat grossira plus vite.", "The gateway will send more lines: NetStat's database will grow faster."),
  "logs-allow": () => L("Les règles créées autorisent un trafic déjà autorisé par défaut, et le journalisent. Placées après les vôtres, elles n'ouvrent rien de plus.", "The rules created allow traffic already allowed by default, and log it. Placed after yours, they open nothing more."),
  "deny-auto": () => L("Le contenu des listes connues change seul : les nouvelles adresses seront bloquées sans vous redemander. Une liste peut contenir une erreur ; un site qui ne répond plus se cherche ici.", "The content of known lists changes by itself: new addresses will be blocked without asking you again. A list may contain a mistake; if a site stops answering, look here."),
  "syslog-stop": () => L("NetStat ne recevra plus les connexions en direct.", "NetStat will no longer receive live connections."),
};
const about = (a, kind = "") => /^rule\./.test(kind) && !a.name && !a.ip ? L("Tous les appareils", "All devices") : [a.name || a.mac || "", a.port != null && (a.to ? `${a.port}, ${L("vers", "to")} ${a.to}` : `port ${a.port}`), !a.port && a.ip].filter(Boolean).join(", ") || (kind === "deny.set" ? L("Liste noire", "Blocklist") : L("Passerelle", "Gateway"));
/** Tableau avant / après : seules les lignes utiles, celles qui changent sont mises en avant. */
function diff(p) {
  const B = p.before || {}, N = p.after || {}, keys = [...new Set([...Object.keys(B), ...Object.keys(N)])];
  if (p.kind === "poe") return h("p.big", value("cycle"));
  if (p.kind.startsWith("rule.") || p.kind === "vpn") {
    const v = (o, k) => o[k] === undefined ? "" : ruleValue(k, o[k], o), o = { ...B, ...N }, both = Object.keys(B).length && Object.keys(N).length, rows = keys.filter(k => ruleLabel(k, o) && !(k === "port" && o.what === "port") && !(k === "strict" && !o.vpn));
    if (!both) return h("dl.adiff.one" + (Object.keys(N).length ? "" : ".gone"), rows.map(k => [h("dt", ruleLabel(k, o)), h("dd", v(o, k))]));
    return h("div.tw0", h("table.adiff", h("thead", h("tr", h("th"), h("th", L("Avant", "Before")), h("th", L("Après", "After")))), h("tbody", rows.filter(k => B[k] !== N[k]).map(k => h("tr", h("th", { scope: "row" }, ruleLabel(k, o)), h("td", v(B, k)), h("td.new", v(N, k)))))));
  }
  const only = !Object.keys(B).length ? N : !Object.keys(N).length ? B : null;
  if (only) return h("dl.adiff.one" + (only === B ? ".gone" : ""), keys.map(k => [h("dt", label(k)), h("dd", value(k, only[k]))]));
  return h("div.tw0", h("table.adiff", h("thead", h("tr", h("th"), h("th", L("Avant", "Before")), h("th", L("Après", "After")))),
    h("tbody", keys.filter(k => B[k] !== N[k]).map(k => h("tr", h("th", { scope: "row" }, label(k)), h("td", value(k, B[k])), h("td.new", value(k, N[k])))))));
}

/** Demande le code si le verrou est fermé. Rend vrai si les actions sont possibles. */
export async function guard() {
  try { if (!A.d || !left()) await load(); } catch (x) { toast(fault(x.code), "bad"); return false; }
  const a = A.d.act;
  if (!a.key) {
    const d = dialog(L("Clé UniFi à saisir", "UniFi key needed"), h("div", h("p", L("Aucune clé ne permet d'agir pour l'instant. Reliez la passerelle, ou saisissez sa clé à nouveau si le code a été oublié.", "No key allows acting yet. Connect the gateway, or enter its key again if the code was forgotten.")),
      h("div.acts", h("a.btn.pri", { href: "#/settings/unifi", onclick: () => { document.querySelectorAll("dialog").forEach(x => x.close()); if (location.pathname !== "/") location.href = "/#/settings/unifi"; } }, icon("settings"), L("Ouvrir le réglage", "Open the setting")))));
    return !d;
  }
  if (!a.code) return first(a);
  if (!a.enabled) {
    if (!(left() > 0 || await unlock())) return false;
    try { await save({ actions: { enabled: true } }); await load(); } catch (x) { toast(fault(x.code), "bad"); return false; }
  }
  return left() > 0 || unlock();
}
/** Verrou seul, sans exiger que la clé soit déjà saisie (réglages). */
/** Première action : on choisit un code, et c'est tout. La clé de la passerelle est réutilisée. */
function first(a) {
  return new Promise(ok => {
    let won = false;
    const code = h("input", { type: "password", autocomplete: "new-password", required: true, minlength: 6, maxlength: 64 }), err = h("p.err", { role: "alert" }), b = h("button.pri", { type: "submit" }, icon("lock"), L("Choisir ce code", "Use this code"));
    const d = dialog(L("Choisissez un code d'action", "Choose an action code"), h("form.set", { onsubmit: async e => {
      e.preventDefault(); b.disabled = true; text(err, "");
      try { const r = await api("act/code", { code: code.value }); mark(r.left); await save({ actions: { enabled: true } }); await load(); won = true; d.close(); }
      catch (x) { text(err, x.code === "code" ? L("Code refusé : 6 à 64 caractères", "Code refused: 6 to 64 characters") : fault(x.code)); }
      b.disabled = false;
    } }, h("p", L("Il sera demandé avant chaque modification du réseau. Consulter reste libre.", "It will be asked before any change to the network. Viewing stays open.")),
      a.rights === "no" && h("p.state.warn", icon("warn"), h("span", L("D'après la passerelle, le compte de votre clé ne peut que lire. L'action sera refusée tant que ce compte n'a pas le droit de modifier Network.", "According to the gateway, your key's account can only read. The action will be refused until that account may change Network."))),
      h("label.fld", h("span", L("Code (6 caractères au moins)", "Code (at least 6 characters)")), code), err, h("div.acts", b)));
    d.done = () => ok(won);
    code.focus();
  });
}
export async function unlocked() { try { await load(); } catch {} return left() > 0 || unlock(); }
export function unlock() {
  return new Promise(ok => {
    let won = false;
    const code = h("input", { type: "password", autocomplete: "off", required: true, minlength: 6, maxlength: 64 }), err = h("p.err", { role: "alert" }), b = h("button.pri", { type: "submit" }, icon("lock"), L("Déverrouiller 10 minutes", "Unlock for 10 minutes"));
    const d = dialog(L("Code d'action", "Action code"), h("form.set", { onsubmit: async e => {
      e.preventDefault(); b.disabled = true;
      try { const r = await api("act/unlock", { code: code.value }); mark(r.left); won = true; tell(); again(); d.close(); }
      catch (x) { text(err, x.code === "code" ? L("Code refusé", "Wrong code") : fault(x.code)); code.select(); }
      b.disabled = false;
    } }, h("p", L("Consulter reste libre. Modifier le réseau demande ce code.", "Viewing stays open. Changing the network needs this code.")), h("label.fld", h("span", L("Code", "Code")), code), err, h("div.acts", b)));
    d.done = () => ok(won);
    code.focus();
  });
}
export async function lock() { try { await api("act/lock", {}); } catch {} mark(0); tell(); again(); }

/** Aperçu, confirmation, puis résultat constaté sur l'équipement. Rend vrai si l'action a réussi. */
function confirm(p) {
  return new Promise(ok => {
    let won = false, sent = false;
    const hard = p.strong !== "", word = h("input", { autocomplete: "off", spellcheck: "false", autocapitalize: "off" }), err = h("p.err", { role: "alert" });
    const b = h("button." + (hard || HARD.includes(p.kind) ? "danger" : "pri"), { type: "submit", disabled: hard }, GO[p.kind]());
    word.addEventListener("input", () => { b.disabled = word.value.trim() !== p.strong; });
    const no = h("button", { type: "button", onclick: () => d.close() }, L("Annuler", "Cancel"));
    const d = dialog(KIND[p.kind](), h("form.set.aplan", { onsubmit: async e => {
      e.preventDefault(); if (sent) return; sent = true; b.disabled = true; text(err, ""); b.classList.add("busy"); text(b, L("Envoi et vérification…", "Sending and checking…"));
      try {
        const r = await api("act/do", { token: p.token, ...(hard && { word: word.value.trim() }) });
        won = r.state === "ok"; d.close();
        toast(won ? L("Fait, et vérifié sur la passerelle", "Done, and checked on the gateway") : state(r)[1] + (r.why ? " : " + fault(r.why) : ""), won ? "ok" : r.state === "failed" ? "bad" : "warn", won ? 5000 : 12000);
      } catch (x) { sent = false; text(b, GO[p.kind]()); b.classList.remove("busy"); b.disabled = ["stale", "changed", "locked"].includes(x.code); text(err, fault(x.code)); }
      again();
    } }, h("p.awho", icon(ICON[p.kind] || "info"), h("b", about(p.about, p.kind))), diff(p),
      p.warn.length > 0 && h("ul.awarn", p.warn.map(([k, d]) => h("li", icon("warn"), h("span", (WARN[k] || (() => k))(d))))),
      hard && h("label.fld", h("span", L("Pour confirmer, retapez ", "To confirm, retype "), h("b", p.strong)), word), err, h("div.acts", b, no)));
    d.done = () => ok(won);
    (hard ? word : HARD.includes(p.kind) ? no : b).focus();
  });
}
const ICON = { "dhcp.set": "lock", "dhcp.free": "link", name: "info", note: "edit", block: "stop", unblock: "check", poe: "cable", "port.open": "in", "port.pause": "pause", "port.resume": "play", "port.close": "close", "port.restore": "in", "rule.add": "wall", "rule.close": "close", "rule.restore": "wall", vpn: "lock", "syslog.set": "in", "syslog.restore": "in", "logs.set": "in", "logs.restore": "in", "deny.set": "stop" };
async function flow(ask) {
  if (!await guard()) return false;
  let p;
  try { p = await ask(); } catch (x) {
    if (x.code !== "locked") throw x;
    mark(0); if (!await unlock()) return false;
    p = await ask();
  }
  return confirm(p);
}
/** Lance une action ; l'erreur de préparation revient à l'appelant (formulaire). */
export const plan = (kind, args) => flow(() => api("act/plan", { kind, args }));
/** Même chose pour un simple bouton : l'erreur s'affiche. */
export const run = (kind, args) => plan(kind, args).catch(x => { toast(fault(x.code), "bad", 9000); return false; });
const undo = id => flow(() => api("act/undo", { id })).catch(x => { toast(fault(x.code), "bad", 9000); return false; });

/** Nom donné à l'appareil dans UniFi, donc pour tous les outils qui le lisent. */
export async function rename(mac, name) {
  if (!await guard()) return false;
  return new Promise(ok => {
    let won = false;
    const e = h("input", { value: name || "", required: true, maxlength: 60, autocomplete: "off" }), err = h("p.err", { role: "alert" });
    const d = dialog(L("Renommer dans UniFi", "Rename in UniFi"), h("form.set", { onsubmit: async ev => { ev.preventDefault(); text(err, ""); try { won = await plan("name", { mac, name: e.value.trim() }); if (won) d.close(); } catch (x) { text(err, fault(x.code)); e.focus(); } } },
      h("label.fld", h("span", L("Nom", "Name")), e), err, h("div.acts", h("button.pri", { type: "submit" }, L("Voir l'aperçu", "Preview")))));
    d.done = () => ok(won); e.select();
  });
}
/** Écrit la note dans UniFi, après l'aperçu habituel ; rend vrai si c'est fait. */
export const annotate = async (mac, note) => await guard() && plan("note", { mac, note }).catch(x => (toast(fault(x.code), "bad", 9000), false));
/** Bloque l'appareil ; s'il l'est déjà, propose de le débloquer. */
export const block = mac => plan("block", { mac }).catch(x => x.code === "same" ? run("unblock", { mac }) : (toast(fault(x.code), "bad", 9000), false));

/** Bandeau du verrou, avec le temps restant. */
export function bar() {
  const el = h("div.abar"), clock = h("b.count");
  let was;
  const draw = () => {
    const n = left(), a = A.d?.act, k = !a ? "" : !ready() ? "off" : n ? "open" : "shut";
    text(clock, `${Math.floor(n / 60)}:${String(n % 60).padStart(2, "0")}`);
    if (k === was) return; was = k; el.className = "abar " + k; el.hidden = !k;
    if (k === "off") fill(el, icon("eye"), h("span", L("Lecture seule : les actions ne sont pas réglées.", "Read only: actions are not set up.")), h("a.btn", { href: "/#/settings/actions" }, L("Régler", "Set up")));
    else if (k === "shut") fill(el, icon("lock"), h("span", L("Verrouillé : la consultation est libre, le code débloque les actions.", "Locked: viewing is open, the code unlocks actions.")), h("button", { type: "button", onclick: unlock }, L("Déverrouiller", "Unlock")));
    else if (k) fill(el, icon("check"), h("span", L("Actions déverrouillées, encore ", "Actions unlocked, "), clock, L("", " left")), h("button", { type: "button", onclick: lock }, icon("lock"), L("Verrouiller", "Lock")));
  };
  const t = setInterval(draw, 1000), un = watch(draw); draw();
  return { el, off: () => { clearInterval(t); un(); } };
}

const state = e => e.state === "ok" ? ["ok", L("Vérifié", "Checked")] : e.state === "failed" ? ["no", L("Refusé", "Failed")] : e.state === "pending" ? ["wait", L("En cours", "In progress")]
  : e.state === "unseen" ? ["warn", L("Envoyé, mais non constaté", "Sent, but not seen")] : ["warn", L("Résultat inconnu", "Unknown result")];
/** Journal des actions, avec annulation. `only` limite aux actions dont le nom commence ainsi. */
export function log(only) {
  const box = h("div.alog");
  let was;
  const draw = () => {
    const rows = (A.d?.log || []).filter(e => !only || only.some(k => e.kind.startsWith(k))).slice().sort((a, b) => b.at - a.at).slice(0, 30), sig = JSON.stringify(rows); if (sig === was) return; was = sig;
    fill(box, rows.length ? h("ol", rows.map(e => { const [c, t] = state(e); return h("li", h("span.adot." + c, icon(ICON[e.kind] || "info")), h("div", h("b", KIND[e.kind]?.() || e.kind), h("span", about(e.about, e.kind))),
      h("div.ast", h("span." + c, t), h("small", [when(e.at), e.auto ? L("automatique", "automatic") : e.who, e.why && fault(e.why)].filter(Boolean).join(", "))),
      e.undo && ready() ? h("button", { type: "button", onclick: () => undo(e.id) }, L("Annuler", "Undo")) : h("span")); })) : h("p.empty", L("Aucune action pour le moment. Chacune sera notée ici, avec un bouton pour l'annuler.", "No action yet. Each one will be listed here, with a button to undo it.")));
  };
  const un = watch(draw); draw();
  return { el: box, off: un };
}
/** Une action du journal en clair : ce qui a été fait, puis sur quoi. */
export const actionText = e => [KIND[e.kind]?.() || e.kind, about(e.about || {}, e.kind)];
/** Page commune : bandeau, contenu, rafraîchissement ; rend la fonction de départ. */
export function page(root, title, head, body, draw, logs) {
  const b = bar(), l = log(logs), err = h("p.warn", { hidden: true });
  fill(root, h("header.head", h("h1", title), h("span.grow"), head), b.el, err, body, h("section.panel", h("h2", L("Journal des actions", "Action log")), l.el));
  const show = () => { const e = A.d?.error; err.hidden = !e; if (e) fill(err, icon("warn"), h("span", e === "off" ? L("Reliez d'abord la passerelle UniFi dans les réglages.", "Connect the UniFi gateway in the settings first.") : L("La passerelle ne répond pas comme prévu : ", "The gateway is not answering as expected: ") + fault(e))); draw(A.d); };
  const un = watch(show), pull = () => document.hidden || load().catch(x => { err.hidden = false; fill(err, icon("warn"), h("span", fault(x.code))); }), t = setInterval(pull, 15000);
  if (A.d) show(); pull();
  return () => { clearInterval(t); un(); b.off(); l.off(); };
}
