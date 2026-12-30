// Menaces : ce que NetStat a repéré, la preuve, et le blocage proposé. Rien n'est bloqué sans confirmation.
import { h, icon, fill, toast } from "../dom.js";
import { S, on, api, save, now, client } from "../state.js";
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
  scan: d.open?.length ? L("Cette adresse a essayé de nombreux ports, et la passerelle en a laissé passer.", "This address tried many ports and the gateway let some through.") : L("Cette adresse a essayé de nombreux ports. Tout a été bloqué : c'est le bruit habituel d'Internet.", "This address tried many ports. All were blocked: this is usual Internet noise."),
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
  let all = false, data = null, at = 0, last = -1, sig = "";
  const box = h("div"), normal = h("section.panel.z-x", { hidden: true }), far = h("section.panel.z-x", { hidden: true }), about = h("section.panel.z-x"), count = h("p.hint");
  const old = h("input", { type: "checkbox", onchange: () => { all = old.checked; draw(true); } });
  const host = ip => { const o = data.hosts[ip] || {}; return [o.cc && flag(o.cc), h("b", o.name || ip), o.name && h("span.n2", ip), o.cc && h("span.n2", country(o.cc))]; };
  const post = async f => { try { await f(); await load(true); } catch (x) { toast(fault(x.code), "bad", 9000); } };
  const mark = (ip, yes) => post(() => { const l = data.normal.map(x => x.ip).filter(x => x !== ip); return save({ alerts: { normal: yes ? [...l, ip] : l } }); });
  const pass = (dst, yes) => post(() => { const l = data.ok.filter(x => x !== dst); return save({ intel: { ok: yes ? [...l, dst] : l } }); });
  const card = f => {
    const d = f.data, fix = remedy(f, data.hosts, isMine), mine = isMine(f.src), who = f.kind === "inner" && !f.done && S.conf?.actions?.enabled && client(f.src)?.id, row = (k, v) => v != null && v !== "" && v !== false && [h("dt", k), h("dd", v)];
    return h("li.thr." + f.sev + (f.done ? ".done" : ""), h("span.adot", icon(f.sev === "info" ? "info" : "warn")),
      h("div", h("h3", d.name && f.kind === "ips" ? d.name : ruleName(f.kind)[0], h("span.pill", SEV()[f.sev])), f.src && h("p.thost", host(f.src), d.dst && f.kind !== "spam" && [h("span.n2", L("vers", "to")), host(d.dst)]), h("p", told(f, d)),
        h("dl.proof", row({ dga: L("Domaines inexistants demandés", "Missing domains requested"), beacon: L("Contacts relevés", "Contacts seen") }[f.kind] || L("Cibles essayées", "Targets tried"), d.count && num(d.count)), row(L("Exemples", "Examples"), d.doms && list(d.doms)), row(L("Rythme", "Pace"), d.every && L("toutes les ", "every ") + every(d.every)), row(L("Ports essayés", "Ports tried"), d.ports && list(d.ports)), row("Port", d.port && port(d.port)), row(L("Ports laissés passer", "Ports let through"), d.open?.length ? list(d.open) : ["scan", "sweep", "inner"].includes(f.kind) && L("rien", "nothing")),
          f.kind === "exfil" ? [row(L("Envoyé en 24 h", "Sent in 24 h"), num(d.value) + L(" Go", " GB")), row(L("D'habitude", "Usually"), num(d.usual) + L(" Go", " GB"))] : row(L("Connexions en une minute", "Connections in a minute"), d.value && num(d.value)), row(L("Sources différentes", "Different sources"), d.sources && num(d.sources)), row(L("Site", "Site"), d.dom), row(L("Raison", "Reason"), f.kind === "risky" && why(d.why)), row(L("Signalé par", "Reported by"), d.list && (LISTS[d.list] || d.list)), row(L("Motif du signalement", "Reported for"), d.list && d.why), row(L("Date dans la liste", "Date in the list"), d.list && d.date), row(L("Bloqué", "Blocked"), FAR.includes(f.kind) && d.list && (d.blocked ? L("oui", "yes") : L("non", "no"))),
          row(L("Vu", "Seen"), date(f.first) + (f.n > 1 ? L(`, ${num(f.n)} fois, la dernière il y a ${ago((now() - f.last) / 1000)}`, `, ${num(f.n)} times, last ${ago((now() - f.last) / 1000)} ago`) : "")))),
      h("div.tacts", fix && !f.done && h("button.pri", { type: "button", onclick: () => ask(fix) }, icon("stop"), L("Proposer un blocage", "Suggest a block")), who && h("button" + (fix ? "" : ".pri"), { type: "button", onclick: () => block(who) }, icon("stop"), L("Couper l'appareil…", "Cut device off…")), mine && h("button", { type: "button", onclick: () => device(f.src) }, icon("devices"), L("Voir l'appareil", "See device")),
        f.src && h("a.btn", { href: "/#/live?" + new URLSearchParams({ q: f.src }) }, icon("live"), L("Voir le trafic", "See traffic")),
        h("button", { type: "button", onclick: () => post(() => api("threat", { i: f.i, done: !f.done })) }, icon("check"), f.done ? L("À revoir", "Review again") : L("C'est vu", "Mark as seen")),
        mine && !f.done && ["inner", "risky", "scan", "sweep", "spam", "dga", "exfil"].includes(f.kind) && h("button", { type: "button", onclick: () => mark(f.src, true) }, L("Appareil normal", "Normal device")),
        !f.done && FAR.includes(f.kind) && d.name && !data.ok.includes(d.name) && h("button", { type: "button", onclick: () => pass(d.name, true) }, L("Destination normale", "Normal destination"))));
  };
  const draw = force => {
    const s = JSON.stringify(data) + all; if (s === sig && !force) return; sig = s;
    const rows = data.rows.filter(f => all || !f.done), hid = data.rows.length - data.rows.filter(f => !f.done).length;
    fill(count, hid ? h("label.inl", old, h("span", L(`Afficher aussi les constats déjà vus (${num(hid)})`, `Also show findings already seen (${num(hid)})`))) : "");
    fill(box, rows.length ? h("ul.thrs", rows.map(card)) : h("p.empty", data.on ? L("Rien à signaler. NetStat surveille les balayages, les rafales, les destinations signalées malveillantes et les comportements suspects.", "Nothing to report. NetStat watches for scans, bursts, destinations reported as malicious and suspect behaviour.") : L("Rien à signaler. NetStat surveille les balayages, les rafales, les nouvelles destinations à risque et les comportements suspects.", "Nothing to report. NetStat watches for scans, bursts, new risky destinations and suspect behaviour.")));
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
  fill(root, h("header.head", h("h1", L("Menaces", "Threats")), h("span.grow"), h("a.btn", { href: "/#/settings/alerts" }, icon("settings"), L("Régler les seuils", "Set thresholds"))), lock.el || lock,
    h("div.board", h("section.panel.z-x", h("h2", L("Constats", "Findings")), h("p.hint", L("NetStat signale, vous décidez : aucun blocage n'est automatique.", "NetStat reports, you decide: nothing is blocked automatically.")), count, box), normal, far, about, h("section.panel.z-x", h("h2", L("Règles posées depuis NetStat", "Rules added from NetStat")), hist.el || hist)));
  load(true); actions().catch(() => {});
  const off = on("status", () => load());
  return () => { off(); lock.off?.(); hist.off?.(); };
}
