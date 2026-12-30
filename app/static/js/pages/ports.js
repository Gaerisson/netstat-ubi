import { h, icon, fill, text, dialog } from "../dom.js";
import { S } from "../state.js";
import { L, num, fault } from "../i18n.js";
import { port as service, guess } from "../doors.js";
import { seg } from "../panels.js";
import { portlist } from "../portlist.js";
import { flag } from "../flags.js";
import { devIcon } from "../marks.js";
import { page, plan, run, guard, PROTO, source, span, when } from "../actions.js";

const low = v => String(v || "").toLowerCase(), who = ip => S.net?.clients.find(c => c.ip === ip);
const TIMES = [60, 240, 1440, 10080, 43200, 0];
const KNOWN = [["", 0, "tcp"], ["HTTPS", 443, "tcp"], ["HTTP", 80, "tcp"], ["Minecraft", 25565, "tcp"], ["Plex", 32400, "tcp"], ["WireGuard", 51820, "udp"], ["OpenVPN", 1194, "udp"], ["Valheim", 2456, "udp"]];

async function open() {
  if (!await guard()) return;
  const fld = (t, e, help) => h("label.fld", h("span", t), e, help && h("small", help)), I = p => h("input", { autocomplete: "off", spellcheck: "false", ...p }), err = h("p.err", { role: "alert" });
  const devs = [...(S.net?.clients || [])].filter(c => c.ip).sort((a, b) => a.name.localeCompare(b.name)), ids = "dl" + Math.random().toString(36).slice(2, 8);
  const name = I({ required: true, maxlength: 60 }), prt = I({ required: true, maxlength: 40, inputmode: "numeric", placeholder: "443" }), to = I({ required: true, maxlength: 15, list: ids, placeholder: "192.168.1.10" }), dst = I({ maxlength: 40, inputmode: "numeric", placeholder: L("Le même", "The same") }), src = I({ maxlength: 60, placeholder: "203.0.113.7" });
  const proto = h("select", Object.entries(PROTO).map(([k, t]) => h("option", { value: k }, t))), mins = h("select", TIMES.map(m => h("option", { value: m }, m === 60 ? L("1 heure", "1 hour") : m ? span(m) : L("Sans limite", "No limit")))), wan = h("select", [["wan", "WAN 1"], ["wan2", "WAN 2"], ["both", L("Les deux", "Both")]].map(([k, t]) => h("option", { value: k }, t)));
  const pre = h("select", { onchange: () => { const [n, p, t] = KNOWN[pre.value]; if (p) { name.value = n; prt.value = p; proto.value = t; to.focus(); } } }, KNOWN.map(([n, p], i) => h("option", { value: i }, p ? `${n} (${p})` : L("Service au choix", "Any service"))));
  let mine = "", hand = false; const tip = h("small", { "aria-live": "polite" }); // un nom ou un protocole choisi à la main n'est jamais remplacé
  proto.addEventListener("change", () => { hand = true; }); pre.addEventListener("change", () => { hand = false; mine = name.value; text(tip, ""); });
  prt.addEventListener("input", () => { const g = guess(prt.value); if (!name.value || name.value === mine) name.value = mine = (g?.name || "").slice(0, 60); if (!hand) proto.value = g?.proto || "tcp"; text(tip, g ? L(`Port connu : ${g.name}, ${PROTO[g.proto]}.`, `Known port: ${g.name}, ${PROTO[g.proto]}.`) : ""); });
  const all = h("input", { type: "radio", name: "src", checked: true }), one = h("input", { type: "radio", name: "src" }); src.addEventListener("focus", () => { one.checked = true; }); one.addEventListener("change", () => src.focus());
  const at = { name, port: prt, to, to_port: dst, source: src, proto, wan, minutes: mins };
  const d = dialog(L("Ouvrir un port", "Open a port"), h("form.set.popen", { onsubmit: async e => {
    e.preventDefault(); text(err, ""); for (const x of Object.values(at)) x.removeAttribute("aria-invalid");
    const p = prt.value.replace(/\s/g, "");
    try { if (await plan("port.open", { name: name.value.trim(), proto: proto.value, port: p, to: to.value.trim(), to_port: dst.value.replace(/\s/g, "") || p, source: one.checked ? src.value.trim() || "?" : "", wan: wan.value, minutes: +mins.value })) d.close(); }
    catch (x) { text(err, fault(x.code)); const f = at[x.field]; f?.setAttribute("aria-invalid", "true"); f?.focus(); }
  } }, h("div.two", fld(L("Service", "Service"), pre), fld(L("Nom", "Name"), name)),
    h("div.two", fld(L("Port vu d'Internet", "Port seen from the Internet"), prt, L("Un port, une plage (27015-27020) ou plusieurs ports (80,443)", "One port, a range (27015-27020) or several ports (80,443)")), fld(L("Protocole", "Protocol"), proto, tip)),
    h("div.two", fld(L("Appareil de destination", "Destination device"), to), fld(L("Port sur l'appareil", "Port on the device"), dst)), h("datalist", { id: ids }, devs.map(c => h("option", { value: c.ip }, c.name))),
    h("fieldset", h("legend", L("Qui peut se connecter ?", "Who can connect?")), h("label", all, h("span", L("Tout Internet", "The whole Internet"))), h("label", one, h("span", L("Une adresse ou un réseau précis", "One address or network"))), src),
    h("div.two", fld(L("Refermer automatiquement après", "Close automatically after"), mins, L("NetStat Ubi doit rester en marche pour refermer.", "NetStat Ubi must keep running to close it.")), fld(L("Accès Internet", "Internet connection"), wan)), err,
    h("div.acts", h("button.pri", { type: "submit" }, L("Voir l'aperçu", "Preview")), h("button", { type: "button", onclick: () => d.close() }, L("Annuler", "Cancel")))));
}

const tabs = sub => seg([["", L("Ouvertures", "Openings")], ["devices", L("Ports des appareils", "Device ports")]], sub === "devices" ? "devices" : "", k => { location.hash = "#/ports" + (k && "/" + k); });

export default function (root, params, sub) {
  if (sub === "devices") {
    const box = h("div"); fill(root, h("header.head", h("h1", L("Ports des appareils", "Device ports")), h("span.grow"), tabs(sub)), box);
    return portlist(box);
  }
  let was = "";
  const box = h("div.dnets");
  const soon = t => { const m = Math.round((t * 1000 - Date.now()) / 60000); return m <= 0 ? L("fermeture en cours", "closing now") : L("se ferme dans ", "closes in ") + span(m); };
  const card = r => { const c = who(r.to), all = !r.source || r.source === "any"; return h("li.pcard" + (r.on ? "" : ".paused") + (r.on && r.admin ? ".risk" : ""),
    h("div.pflow", h("div.pend" + (all ? ".wide" : ""), icon("globe"), h("b", source(r.source)), h("small", r.wan === "both" ? "WAN 1 + 2" : r.wan === "wan2" ? "WAN 2" : "WAN 1")),
      h("div.pipe" + (r.on ? r.hits ? ".hot" : ".on" : ""), h("b.num", r.port), h("i"), h("small", PROTO[r.proto] || r.proto)),
      h("div.pend", devIcon(c, true), h("b", c?.name || r.to), h("small.num", (c ? r.to + " : " : "port ") + (r.to_port || r.port)))),
    h("div.pinfo", r.idle && h("p.hint", L(`Une limite à ${r.idle} est enregistrée dans UniFi, mais elle est désactivée : tout Internet peut entrer.`, `A limit to ${r.idle} is saved in UniFi, but it is turned off: the whole Internet can get in.`)), h("div", h("b", r.name || L("Sans nom", "Unnamed")), h("span.pill" + (r.on ? ".in" : ""), r.on ? L("Ouvert", "Open") : L("Suspendu", "Paused")), r.on && r.admin && h("span.pill.no", icon("warn"), L("Port d'administration", "Administration port")), r.until > 0 && h("span.pill.us", soon(r.until)), r.err && h("span.pill.no", L("Fermeture non faite : ", "Not closed: ") + fault(r.err))),
      h("p", r.hits ? [L(`${num(r.hits)} connexions depuis ${num(r.ips)} adresses en 24 h`, `${num(r.hits)} connections from ${num(r.ips)} addresses in 24 h`), ", ", L("dernière le ", "last on "), when(r.last), " ", r.cc.map(k => flag(k))] : r.on ? r.logged ? L("Aucune connexion venue d'Internet en 24 h.", "No connection from the Internet in 24 h.")
        : L("Trafic inconnu : le journal de cette ouverture est éteint dans UniFi.", "Traffic unknown: logging is off for this opening in UniFi.") : L("Rien ne passe tant que l'ouverture est suspendue.", "Nothing gets through while the opening is paused.")),
      h("div.acts", r.on ? h("button", { type: "button", onclick: () => run("port.pause", { id: r.id }) }, icon("pause"), L("Suspendre", "Pause")) : h("button", { type: "button", onclick: () => run("port.resume", { id: r.id }) }, icon("play"), L("Réactiver", "Resume")),
        h("button", { type: "button", onclick: () => run("port.close", { id: r.id }) }, icon("trash"), L("Fermer", "Close"))))); };
  function draw(d) {
    const x = d?.ports, sig = JSON.stringify(x) + Math.floor(Date.now() / 60000); if (!x) { fill(box, !d && h("p.empty", L("Lecture de la passerelle…", "Reading the gateway…"))); was = ""; return; } if (sig === was) return; was = sig;
    const on = x.filter(r => r.on), all = on.filter(r => !r.source || r.source === "any").length, rows = [...x].sort((a, b) => b.on - a.on || b.hits - a.hits || low(a.name).localeCompare(low(b.name)));
    fill(box, h("section.panel", h("dl.nfacts", [[L("Ouvertures actives", "Active openings"), on.length], [L("Ouvertes à tout Internet", "Open to the whole Internet"), all], [L("Suspendues", "Paused"), x.length - on.length], [L("À fermeture programmée", "Closing on schedule"), x.filter(r => r.until).length]].map(([k, v]) => h("div", h("dt", k), h("dd", num(v))))),
      rows.length > 0 && h("div.legend.plegend", [["hot", L("Traits animés : du trafic est passé en 24 h", "Moving dashes: traffic in the last 24 h")], ["on", L("Trait plein : ouvert, sans trafic vu", "Solid line: open, no traffic seen")], ["", L("Trait gris : suspendu", "Grey line: paused")], ["risk", L("Trait sur fond rouge : port d'administration", "Line on red: administration port")]].map(([k, t]) => h("span.pkey" + (k === "risk" ? ".risk" : ""), h("span.pipe" + (k === "hot" || k === "risk" ? ".hot" : k && "." + k), h("i")), t)),
        h("span.pkey", h("span.pend.wide", icon("globe")), L("Globe orange : tout Internet peut entrer", "Orange globe: the whole Internet can get in"))),
      rows.length ? h("ul.pcards", rows.map(card)) : h("p.empty", L("Aucun port ouvert : rien ne peut entrer depuis Internet par ce moyen.", "No open port: nothing can come in from the Internet this way."))),
      h("p.hint", L("Si un autre routeur se trouve devant la passerelle (box en mode routeur), le port doit aussi y être ouvert.", "If another router sits in front of the gateway (ISP box in router mode), the port must be opened there too.")));
  }
  return page(root, L("Ouvertures de ports", "Port openings"), [tabs(""), h("button.pri", { type: "button", onclick: open }, icon("in"), L("Ouvrir un port", "Open a port"))], box, draw, ["port"]);
}
