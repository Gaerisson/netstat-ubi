// Menaces : ce que NetStat a repéré, la preuve, et le blocage proposé. Rien n'est bloqué sans confirmation.
import { h, icon, fill, toast } from "../dom.js";
import { S, on, api, save, now, client } from "../state.js";
import { tabs } from "../feeds.js";
import { L, num, date, ago, country, fault, ruleName } from "../i18n.js";
import { port } from "../doors.js";
import { flag } from "../flags.js";
import { why, device } from "../table.js";
import { remedy } from "../target.js";
import { ask } from "../rule.js";
import { log, load as actions, bar, block } from "../actions.js";

const SEV = () => ({ bad: L("Grave", "Serious"), warn: L("À vérifier", "To check"), info: L("Pour information", "For information") });
const LOCAL = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/;
const isMine = ip => LOCAL.test(ip) || !!client(ip);
const list = (l, max = 12) => (l || []).slice(0, max).join(", ") + (l?.length > max ? L(` et ${l.length - max} autres`, ` and ${l.length - max} more`) : "");

/** Ce que signifie le constat et ce qu'il est utile de faire. */
const told = (f, d) => ({
  scan: d.open?.length && f.sev === "info" ? L("Cette adresse a essayé de nombreux ports. Seuls ceux que vous avez ouverts exprès lui ont répondu.", "This address tried many ports. Only the ones you opened on purpose answered.") : d.open?.length ? L("Cette adresse a essayé de nombreux ports, et la passerelle en a laissé passer.", "This address tried many ports and the gateway let some through.") : L("Cette adresse a essayé de nombreux ports. Tout a été bloqué : c'est le bruit habituel d'Internet.", "This address tried many ports. All were blocked: this is usual Internet noise."),
  sweep: L("Cette adresse essaie le même port sur plusieurs de vos adresses.", "This address tries the same port on several of your addresses."),
  inner: L("Cet appareil de votre réseau en essaie beaucoup d'autres. C'est normal pour un outil d'inventaire, inquiétant pour une caméra ou une prise.", "This device on your network tries many others. Normal for an inventory tool, worrying for a camera or a plug."),
  flood: L("Beaucoup de connexions arrivent en même temps. La passerelle les écarte, mais une attaque qui remplit la ligne ne peut être arrêtée que par votre opérateur.", "Many connections arrive at once. The gateway drops them, but an attack that fills the line can only be stopped by your provider."),
  risky: L("Première connexion de cet appareil vers cette destination.", "First connection from this device to this destination."),
  ips: d.blocked ? L("La passerelle a reconnu une menace et l'a bloquée.", "The gateway recognised a threat and blocked it.") : L("La passerelle a reconnu une menace et l'a laissée passer.", "The gateway recognised a threat and let it through."),
  c2: d.blocked ? L("Cet appareil a cherché à joindre une adresse signalée malveillante ; la passerelle l'a empêché. L'appareil reste suspect : vérifiez ce qui l'a fait.", "This device tried to reach an address reported as malicious; the gateway stopped it. The device remains suspect: check what did it.") : L("Cet appareil a cherché à joindre une adresse signalée malveillante, et la passerelle l'a laissé faire. C'est un signe suspect, pas une preuve : une adresse peut avoir changé de propriétaire.", "This device tried to reach an address reported as malicious, and the gateway let it. This is suspicious, not proof: an address may have changed owner."),
  malware: d.blocked ? L("Cet appareil a demandé un domaine signalé malveillant ; AdGuard l'a bloqué. L'appareil reste suspect : vérifiez ce qui l'a demandé.", "This device asked for a domain reported as malicious; AdGuard blocked it. The device remains suspect: check what asked for it.") : d.missing ? L("Cet appareil a demandé un domaine signalé malveillant, qui n'existe plus. Rien n'a été joint, mais l'appareil est suspect.", "This device asked for a domain reported as malicious that no longer exists. Nothing was reached, but the device is suspect.") : L("Cet appareil a demandé un domaine signalé malveillant, et a reçu une réponse. Il est suspect : vérifiez-le, puis bloquez le domaine.", "This device asked for a domain reported as malicious and got an answer. It is suspect: check it, then block the domain."),
  beacon: L("Cet appareil contacte toujours la même destination, à un rythme très régulier. Un programme malveillant qui attend des ordres fait cela, mais aussi beaucoup d'objets connectés : si vous connaissez la destination, marquez-la comme normale.", "This device keeps contacting the same destination at a very regular pace. Malware waiting for orders does this, but so do many connected objects: if you know the destination, mark it as normal."),
  spam: L("Cet appareil contacte de nombreux serveurs de courrier en direct. Un appareil de la maison n'a presque jamais à le faire : il sert peut-être à envoyer du courrier indésirable.", "This device contacts many mail servers directly. A home device almost never needs to: it may be used to send spam."),
  dga: L("Cet appareil demande de nombreux domaines qui n'existent pas. Certains programmes malveillants cherchent ainsi leur serveur ; une application mal réglée peut faire de même.", "This device asks for many domains that do not exist. Some malware looks for its server this way; a misconfigured application can do the same."),
  exfil: L("Cet appareil a envoyé bien plus de données que d'habitude. Une sauvegarde ou un envoi de photos l'explique souvent ; sinon, vérifiez-le.", "This device sent far more data than usual. A backup or a photo upload often explains it; otherwise, check it."),
})[f.kind];
const LISTS = { feodo: "Feodo Tracker", drop4: "Spamhaus DROP", drop6: "Spamhaus DROP", urlhaus: "URLhaus", threatfox: "ThreatFox" };
const every = s => s < 90 ? L(`${num(s)} s`, `${num(s)} s`) : L(`${num(Math.round(s / 60))} min`, `${num(Math.round(s / 60))} min`);
const FAR = ["c2", "malware", "beacon"];

export default function (root) {
  let all = false, only = "", data = null, at = 0, last = -1, sig = "";
  const open = new Map();      // cartes et groupes dépliés ou repliés à la main
  const box = h("div"), top = h("div.verdict", { role: "status" }), noise = h("section.panel.z-x.noise", { hidden: true }), normal = h("section.panel.z-x", { hidden: true }), far = h("section.panel.z-x", { hidden: true }), about = h("section.panel.z-x"), count = h("p.hint");
  const old = h("input", { type: "checkbox", onchange: () => { all = old.checked; draw(true); } });
  const host = ip => { const o = data.hosts[ip] || {}; return [o.cc && flag(o.cc), h("b", o.name || ip), o.name && h("span.n2", ip), o.cc && h("span.n2", country(o.cc))]; };
  const post = async f => { try { await f(); await load(true); } catch (x) { toast(fault(x.code), "bad", 9000); } };
  const mark = (ip, yes) => post(() => { const l = data.normal.map(x => x.ip).filter(x => x !== ip); return save({ alerts: { normal: yes ? [...l, ip] : l } }); });
  const pass = (dst, yes) => post(() => { const l = data.ok.filter(x => x !== dst); return save({ intel: { ok: yes ? [...l, dst] : l } }); });
  const seen = (l, done) => post(() => api("threat", { i: l.map(f => f.i), done }));
  const fold = (key, first, name) => { const on = open.get(key) ?? first; return [on, h("button.fold", { type: "button", "aria-expanded": String(on), onclick: () => { open.set(key, !on); draw(true); } }, h("span.chv", { "aria-hidden": "true" }), name)]; };
  const card = f => {
    const d = f.data, fix = remedy(f, data.hosts, isMine), mine = isMine(f.src), who = f.kind === "inner" && !f.done && S.conf?.actions?.enabled && client(f.src)?.id, row = (k, v) => v != null && v !== "" && v !== false && [h("dt", k), h("dd", v)];
    const [on, name] = fold("f" + f.i, f.sev === "bad" && !f.done, d.name && f.kind === "ips" ? d.name : ruleName(f.kind)[0]);
    return h("li.thr." + f.sev + (f.done ? ".done" : "") + (on ? "" : ".shutd"), h("span.adot", icon(f.sev === "info" ? "info" : "warn")),
      h("div", h("h3", name, h("span.pill", SEV()[f.sev]), h("span.n2", ago((now() - f.last) / 1000, true))), f.src && h("p.thost", host(f.src), d.dst && f.kind !== "spam" && [h("span.n2", L("vers", "to")), host(d.dst)]), on && [h("p", told(f, d)),
        h("dl.proof", row({ dga: L("Domaines inexistants demandés", "Missing domains requested"), beacon: L("Contacts relevés", "Contacts seen") }[f.kind] || L("Cibles essayées", "Targets tried"), d.count && num(d.count)), row(L("Exemples", "Examples"), d.doms && list(d.doms)), row(L("Rythme", "Pace"), d.every && L("toutes les ", "every ") + every(d.every)), row(L("Ports essayés", "Ports tried"), d.ports && list(d.ports)), row("Port", d.port && port(d.port)), row(L("Ports laissés passer", "Ports let through"), d.open?.length ? list(d.open) : ["scan", "sweep", "inner"].includes(f.kind) && L("rien", "nothing")),
          f.kind === "exfil" ? [row(L("Envoyé en 24 h", "Sent in 24 h"), num(d.value) + L(" Go", " GB")), row(L("D'habitude", "Usually"), num(d.usual) + L(" Go", " GB"))] : row(L("Connexions en une minute", "Connections in a minute"), d.value && num(d.value)), row(L("Sources différentes", "Different sources"), d.sources && num(d.sources)), row(L("Site", "Site"), d.dom), row(L("Raison", "Reason"), f.kind === "risky" && why(d.why)), row(L("Signalé par", "Reported by"), d.list && (LISTS[d.list] || d.list)), row(L("Motif du signalement", "Reported for"), d.list && d.why), row(L("Date dans la liste", "Date in the list"), d.list && d.date), row(L("Bloqué", "Blocked"), FAR.includes(f.kind) && d.list && (d.blocked ? L("oui", "yes") : L("non", "no"))),
          row(L("Vu", "Seen"), date(f.first) + (f.n > 1 ? L(`, ${num(f.n)} fois, la dernière il y a ${ago((now() - f.last) / 1000)}`, `, ${num(f.n)} times, last ${ago((now() - f.last) / 1000)} ago`) : "")))]),
      h("div.tacts", on && fix && !f.done && h("button.pri", { type: "button", onclick: () => ask(fix) }, icon("stop"), L("Proposer un blocage", "Suggest a block")), on && fix?.values.ip && !f.done && h("a.btn", { href: "#/deny?ip=" + encodeURIComponent(fix.values.ip) }, icon("deny"), L("Mettre en liste noire", "Add to blocklist")), on && who && h("button" + (fix ? "" : ".pri"), { type: "button", onclick: () => block(who) }, icon("stop"), L("Couper l'appareil…", "Cut device off…")), on && mine && h("button", { type: "button", onclick: () => device(f.src) }, icon("devices"), L("Voir l'appareil", "See device")),
        on && f.src && h("a.btn", { href: "/#/live?" + new URLSearchParams({ q: f.src }) }, icon("live"), L("Voir le trafic", "See traffic")),
        h("button", { type: "button", onclick: () => seen([f], !f.done) }, icon("check"), f.done ? L("À revoir", "Review again") : L("C'est vu", "Mark as seen")),
        on && mine && !f.done && ["inner", "risky", "scan", "sweep", "spam", "dga", "exfil"].includes(f.kind) && h("button", { type: "button", onclick: () => mark(f.src, true) }, L("Appareil normal", "Normal device")),
        on && !f.done && FAR.includes(f.kind) && d.name && !data.ok.includes(d.name) && h("button", { type: "button", onclick: () => pass(d.name, true) }, L("Destination normale", "Normal destination"))));
  };
  // Un appareil bavard ou vingt adresses qui font la même chose tiennent sur une ligne.
  const groups = rows => { const m = new Map(); for (const f of rows) { const k = [f.done, f.sev, f.kind, isMine(f.src) ? f.src : ""].join("|"); m.set(k, [...m.get(k) || [], f]); } return [...m.values()]; };
  const pack = g => {
    const f = g[0], who = [...new Set(g.map(x => x.src))], [on, name] = fold(`g${f.done}${f.sev}${f.kind}${isMine(f.src) ? f.src : ""}`, false, ruleName(f.kind)[0]);
    return h("li.thr.pack." + f.sev + (f.done ? ".done" : ""), h("span.adot", icon(f.sev === "info" ? "info" : "warn")),
      h("div", h("h3", name, h("span.many", `×${num(g.length)}`), h("span.pill", SEV()[f.sev]), h("span.n2", ago((now() - Math.max(...g.map(x => x.last))) / 1000, true))),
        h("p.thost", who.slice(0, 3).map(x => h("span.thost", host(x))), who.length > 3 && h("span.n2", L(`et ${num(who.length - 3)} autres`, `and ${num(who.length - 3)} more`)))),
      h("div.tacts", h("button", { type: "button", onclick: () => seen(g, !f.done) }, icon("check"), f.done ? L("Tout à revoir", "Review all again") : L("Tout est vu", "Mark all as seen"))),
      on && h("ul.thrs", g.map(card)));
  };
  const verdict = left => {
    const n = k => left.filter(f => f.sev === k).length, bad = n("bad"), warn = n("warn"), info = n("info"), kind = bad ? "bad" : warn ? "warn" : "ok";
    const pick = (k, v, t) => (v || only === k) && h("button.chip." + k, { type: "button", "aria-pressed": String(only === k), onclick: () => { only = only === k ? "" : k; draw(true); } }, h("b", num(v)), " ", t);
    top.className = "verdict " + kind;
    fill(top, h("span.vic", icon(kind === "ok" ? "check" : "warn")),
      h("div", h("h2", bad ? L(bad > 1 ? `${num(bad)} constats graves à traiter` : "Un constat grave à traiter", bad > 1 ? `${num(bad)} serious findings to handle` : "One serious finding to handle") : warn ? L(warn > 1 ? `${num(warn)} constats à vérifier, rien de grave` : "Un constat à vérifier, rien de grave", warn > 1 ? `${num(warn)} findings to check, nothing serious` : "One finding to check, nothing serious") : L("Rien d'inquiétant", "Nothing worrying")),
        h("p", data.noise.n ? L(`${num(data.noise.src)} adresse${data.noise.src > 1 ? "s" : ""} d'Internet ${data.noise.src > 1 ? "ont" : "a"} essayé votre connexion cette semaine : `, `${num(data.noise.src)} Internet address${data.noise.src > 1 ? "es" : ""} probed your connection this week: `) + (data.noise.open.length ? L("tout est bloqué, sauf les ports que vous avez ouverts.", "all blocked, except the ports you opened.") : L("tout est bloqué.", "all blocked.")) : L("Aucun essai venu d'Internet cette semaine.", "No probing from the Internet this week."))),
      h("div.chips", pick("bad", bad, L("graves", "serious")), pick("warn", warn, L("à vérifier", "to check")), pick("info", info, L("pour information", "for information"))));
  };
  const bars = (l, name) => h("ul.nbars", l.map(([k, v]) => h("li", h("span", name(k)), h("i", { css: { "--w": v / l[0][1] } }), h("b", num(v)))));
  const quiet = rows => {
    const d = data.noise, m = data.show; noise.hidden = !d.n; if (!d.n) return;
    const pick = h("select", { "aria-label": L("Affichage du bruit", "How to show noise"), onchange: () => post(() => save({ alerts: { noise: pick.value } })) }, [["group", L("Regroupé", "Grouped")], ["list", L("Détaillé", "Detailed")], ["hide", L("Masqué", "Hidden")]].map(([v, t]) => h("option", { value: v, selected: v === m }, t)));
    fill(noise, h("header", h("h2", L("Bruit d'Internet", "Internet noise")), h("span.n2", L(`${num(d.src)} adresses, ${num(d.tries)} essais en 7 jours`, `${num(d.src)} addresses, ${num(d.tries)} attempts in 7 days`)), h("span.grow"), pick),
      m !== "hide" && [h("p.hint", d.open.length ? L(`Des robots essaient toutes les adresses d'Internet. Chez vous, ils sont bloqués, sauf vers les ports que vous avez ouverts exprès (${list(d.open)}). Ces essais ne déclenchent aucune alerte.`, `Robots probe every address on the Internet. Yours were blocked, except towards the ports you opened on purpose (${list(d.open)}). These attempts raise no alert.`) : L("Des robots essaient toutes les adresses d'Internet. Tout a été bloqué ; ces essais ne déclenchent aucune alerte.", "Robots probe every address on the Internet. Everything was blocked; these attempts raise no alert.")),
        h("div.nsum", d.cc.length > 0 && h("div", h("h3", L("Pays", "Countries")), bars(d.cc.slice(0, 5), k => [flag(k), " ", country(k)])), d.ports.length > 0 && h("div", h("h3", L("Ports visés", "Ports targeted")), bars(d.ports.slice(0, 5), k => port(k))), d.nets.length > 0 && h("div", h("h3", L("Plages d'adresses", "Address ranges")), bars(d.nets, k => k)))],
      m === "list" && h("ul.thrs", rows.map(card)));
  };
  const draw = force => {
    const s = JSON.stringify(data) + all; if (s === sig && !force) return; sig = s;
    const real = data.rows.filter(f => !f.noise), left = real.filter(f => !f.done), hid = real.length - left.length, rank = { bad: 0, warn: 1, info: 2 };
    const rows = (all ? real : left).filter(f => !only || f.sev === only).sort((a, b) => a.done - b.done || rank[a.sev] - rank[b.sev] || b.last - a.last);
    verdict(left); quiet(data.rows.filter(f => f.noise));
    fill(count, hid ? h("label.inl", old, h("span", L(`Afficher aussi les constats déjà vus (${num(hid)})`, `Also show findings already seen (${num(hid)})`))) : "");
    fill(box, rows.length ? h("ul.thrs", groups(rows).map(g => g.length > 1 ? pack(g) : card(g[0]))) : h("p.empty", data.on ? L("Rien à signaler. NetStat surveille les balayages, les rafales, les destinations signalées malveillantes et les comportements suspects.", "Nothing to report. NetStat watches for scans, bursts, destinations reported as malicious and suspect behaviour.") : L("Rien à signaler. NetStat surveille les balayages, les rafales, les nouvelles destinations à risque et les comportements suspects.", "Nothing to report. NetStat watches for scans, bursts, new risky destinations and suspect behaviour.")));
    far.hidden = !data.ok.length;
    fill(far, h("h2", L("Destinations jugées normales", "Destinations considered normal")), h("p.hint", L("Elles ne sont plus signalées, quel que soit l'appareil.", "They are no longer reported, whatever the device.")), h("ul.norm", data.ok.map(x => h("li", h("span", h("b", x)), h("button", { type: "button", onclick: () => pass(x, false) }, L("Surveiller à nouveau", "Watch again"))))));
    fill(about, h("h2", L("Ce que NetStat peut voir", "What NetStat can see")), h("p.hint", L("NetStat n'est pas un antivirus : il voit les destinations des appareils, jamais leurs fichiers. Un constat dit qu'un appareil est suspect, pas qu'il est infecté.", "NetStat is not an antivirus: it sees where devices connect, never their files. A finding says a device is suspect, not that it is infected.")),
      h("p.hint", L("Il ne voit que ce que la passerelle et AdGuard journalisent. Les échanges entre deux appareils d'un même réseau, un DNS chiffré ou un VPN lui échappent. Les comportements inhabituels demandent 7 jours d'observation.", "It only sees what the gateway and AdGuard log. Traffic between two devices on the same network, encrypted DNS or a VPN escape it. Unusual behaviour needs 7 days of observation.")),
      data.inbound > 0 && h("p.hint", L(`${num(data.inbound)} entrée(s) venue(s) d'adresses signalées depuis le démarrage : ce sont des essais ordinaires d'Internet vers vos redirections, pas un appareil suspect.`, `${num(data.inbound)} inbound attempt(s) from reported addresses since startup: ordinary Internet probing of your forwarded ports, not a suspect device.`)),
      h("p", h("a.btn", { href: "/#/settings/intel" }, icon("settings"), data.on ? L("Listes de réputation", "Reputation lists") : L("Activer les listes de réputation", "Enable reputation lists"))));
    normal.hidden = !data.normal.length;
    fill(normal, h("h2", L("Appareils jugés normaux", "Devices considered normal")), h("p.hint", L("Leurs explorations ne sont plus signalées.", "Their probing is no longer reported.")), h("ul.norm", data.normal.map(x => h("li", h("span", h("b", x.name || x.ip), " ", x.name && h("span.n2", x.ip)), h("button", { type: "button", onclick: () => mark(x.ip, false) }, L("Surveiller à nouveau", "Watch again"))))));
  };
  const load = async force => {
    if (!force && last === S.status?.threats && Date.now() - at < 15e3) return;
    last = S.status?.threats; at = Date.now();
    try { data = await api("threats"); draw(); } catch { at = 0; if (!data) fill(box, h("p.empty", L("Constats indisponibles pour l'instant.", "Findings unavailable right now."))); }
  };
  const lock = bar(), hist = log(["rule.", "vpn"]);
  fill(root, h("header.head", h("h1", L("Sécurité", "Security")), tabs("threats"), h("span.grow"), h("a.btn", { href: "/#/settings/alerts" }, icon("settings"), L("Régler les seuils", "Set thresholds"))), lock.el || lock,
    top, h("div.board", h("section.panel.z-x", h("h2", L("Constats", "Findings")), h("p.hint", L("NetStat signale, vous décidez : aucun blocage n'est automatique.", "NetStat reports, you decide: nothing is blocked automatically.")), count, box), noise, normal, far, about, h("section.panel.z-x", h("h2", L("Règles posées depuis NetStat", "Rules added from NetStat")), hist.el || hist)));
  load(true); actions().catch(() => {});
  const off = on("status", () => load());
  return () => { off(); lock.off?.(); hist.off?.(); };
}
