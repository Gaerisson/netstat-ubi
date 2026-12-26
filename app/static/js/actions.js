import { h, icon, fill, text, toast, dialog } from "./dom.js";
import { api } from "./state.js";
import { L, num, date, fault } from "./i18n.js";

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
export const source = v => v && v !== "any" ? v : L("Tout Internet", "The whole Internet");
const KIND = {
  "dhcp.set": () => L("Réserver une adresse", "Reserve an address"), "dhcp.free": () => L("Libérer une réservation", "Release a reservation"), name: () => L("Renommer", "Rename"),
  block: () => L("Bloquer un appareil", "Block a device"), unblock: () => L("Débloquer un appareil", "Unblock a device"), poe: () => L("Redémarrer l'alimentation du port", "Restart the port's power"),
  "port.open": () => L("Ouvrir un port", "Open a port"), "port.pause": () => L("Suspendre une ouverture", "Pause an opening"), "port.resume": () => L("Réactiver une ouverture", "Resume an opening"),
  "port.close": () => L("Fermer une ouverture", "Close an opening"), "port.restore": () => L("Rétablir une ouverture", "Restore an opening"),
};
const GO = {
  "dhcp.set": () => L("Réserver", "Reserve"), "dhcp.free": () => L("Libérer", "Release"), name: () => L("Renommer", "Rename"), block: () => L("Bloquer", "Block"), unblock: () => L("Débloquer", "Unblock"), poe: () => L("Redémarrer", "Restart"),
  "port.open": () => L("Ouvrir", "Open"), "port.pause": () => L("Suspendre", "Pause"), "port.resume": () => L("Réactiver", "Resume"), "port.close": () => L("Fermer", "Close"), "port.restore": () => L("Rétablir", "Restore"),
};
const HARD = ["block", "poe", "port.open", "port.close", "port.resume"];
const label = k => ({ ip: L("Adresse réservée", "Reserved address"), name: L("Nom", "Name"), blocked: L("Accès au réseau", "Network access"), power: L("Alimentation", "Power"), cycle: L("Alimentation", "Power"), on: L("État", "State"), proto: L("Protocole", "Protocol"),
  port: L("Port vu d'Internet", "Port seen from the Internet"), to: L("Appareil", "Device"), to_port: L("Port sur l'appareil", "Port on the device"), source: L("Autorisé depuis", "Allowed from"), wan: L("Accès Internet", "Internet connection"), minutes: L("Durée", "Duration") })[k] || k;
export const span = m => !m ? L("Sans limite", "No limit") : m < 60 ? L(`${m} minutes`, `${m} minutes`) : m < 1440 ? L(`${num(m / 60, m % 60 ? 1 : 0)} h`, `${num(m / 60, m % 60 ? 1 : 0)} h`) : L(`${num(m / 1440, m % 1440 ? 1 : 0)} j`, `${num(m / 1440, m % 1440 ? 1 : 0)} d`);
const value = (k, v) => k === "blocked" ? v ? L("Bloqué", "Blocked") : L("Autorisé", "Allowed") : k === "on" ? v ? L("Active", "Active") : L("Suspendue", "Paused") : k === "power" ? num(v, 1) + " W" : k === "cycle" ? L("Coupée quelques secondes, puis rétablie", "Off for a few seconds, then back on")
  : k === "proto" ? PROTO[v] || v : k === "source" ? source(v) : k === "wan" ? wanName(v) : k === "minutes" ? span(v) : k === "ip" ? v || L("Aucune, automatique", "None, automatic") : v === "" || v == null ? L("aucun", "none") : String(v);
const WARN = {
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
};
const about = a => [a.name || a.mac || "", a.port != null && (a.to ? `${a.port}, ${L("vers", "to")} ${a.to}` : `port ${a.port}`), !a.port && a.ip].filter(Boolean).join(", ");
/** Tableau avant / après : seules les lignes utiles, celles qui changent sont mises en avant. */
function diff(p) {
  const B = p.before || {}, N = p.after || {}, keys = [...new Set([...Object.keys(B), ...Object.keys(N)])];
  if (p.kind === "poe") return h("p.big", value("cycle"));
  const only = !Object.keys(B).length ? N : !Object.keys(N).length ? B : null;
  if (only) return h("dl.adiff.one" + (only === B ? ".gone" : ""), keys.map(k => [h("dt", label(k)), h("dd", value(k, only[k]))]));
  return h("div.tw0", h("table.adiff", h("thead", h("tr", h("th"), h("th", L("Avant", "Before")), h("th", L("Après", "After")))),
    h("tbody", keys.filter(k => B[k] !== N[k]).map(k => h("tr", h("th", { scope: "row" }, label(k)), h("td", value(k, B[k])), h("td.new", value(k, N[k])))))));
}

/** Demande le code si le verrou est fermé. Rend vrai si les actions sont possibles. */
export async function guard() {
  try { if (!A.d || !left()) await load(); } catch (x) { toast(fault(x.code), "bad"); return false; }
  if (!ready()) {
    const d = dialog(L("Actions non réglées", "Actions not set up"), h("div", h("p", L("Pour agir sur le réseau depuis cette page, activez les actions, donnez une clé UniFi d'écriture et choisissez un code. Trois champs, une seule fois.", "To act on the network from this page, turn actions on, add a UniFi write key and choose a code. Three fields, once.")),
      h("div.acts", h("a.btn.pri", { href: "#/settings/actions", onclick: () => { document.querySelectorAll("dialog").forEach(x => x.close()); if (location.pathname !== "/") location.href = "/#/settings/actions"; } }, icon("settings"), L("Régler les actions", "Set up actions")))));
    return !d;
  }
  return left() > 0 || unlock();
}
/** Verrou seul, sans exiger que la clé soit déjà saisie (réglages). */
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
    } }, h("p.awho", icon(ICON[p.kind] || "info"), h("b", about(p.about))), diff(p),
      p.warn.length > 0 && h("ul.awarn", p.warn.map(([k, d]) => h("li", icon("warn"), h("span", (WARN[k] || (() => k))(d))))),
      hard && h("label.fld", h("span", L("Pour confirmer, retapez ", "To confirm, retype "), h("b", p.strong)), word), err, h("div.acts", b, no)));
    d.done = () => ok(won);
    (hard ? word : HARD.includes(p.kind) ? no : b).focus();
  });
}
const ICON = { "dhcp.set": "lock", "dhcp.free": "link", name: "info", block: "stop", unblock: "check", poe: "cable", "port.open": "in", "port.pause": "pause", "port.resume": "play", "port.close": "close", "port.restore": "in" };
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
    fill(box, rows.length ? h("ol", rows.map(e => { const [c, t] = state(e); return h("li", h("span.adot." + c, icon(ICON[e.kind] || "info")), h("div", h("b", KIND[e.kind]?.() || e.kind), h("span", about(e.about))),
      h("div.ast", h("span." + c, t), h("small", [when(e.at), e.auto ? L("automatique", "automatic") : e.who, e.why && fault(e.why)].filter(Boolean).join(", "))),
      e.undo && ready() ? h("button", { type: "button", onclick: () => undo(e.id) }, L("Annuler", "Undo")) : h("span")); })) : h("p.empty", L("Aucune action pour le moment. Chacune sera notée ici, avec un bouton pour l'annuler.", "No action yet. Each one will be listed here, with a button to undo it.")));
  };
  const un = watch(draw); draw();
  return { el: box, off: un };
}
/** Page commune : bandeau, contenu, rafraîchissement ; rend la fonction de départ. */
export function page(root, title, head, body, draw, logs) {
  const b = bar(), l = log(logs), err = h("p.warn", { hidden: true });
  fill(root, h("header.head", h("h1", title), h("span.grow"), head), b.el, err, body, h("section.panel", h("h2", L("Journal des actions", "Action log")), l.el));
  const show = () => { const e = A.d?.error; err.hidden = !e; if (e) fill(err, icon("warn"), h("span", e === "off" ? L("Reliez d'abord la passerelle UniFi dans les réglages.", "Connect the UniFi gateway in the settings first.") : L("La passerelle ne répond pas comme prévu : ", "The gateway is not answering as expected: ") + fault(e))); draw(A.d); };
  const un = watch(show), pull = () => document.hidden || load().catch(x => { err.hidden = false; fill(err, icon("warn"), h("span", fault(x.code))); }), t = setInterval(pull, 15000);
  if (A.d) show(); pull();
  return () => { clearInterval(t); un(); b.off(); l.off(); };
}
