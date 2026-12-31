// Sécurité : une note, ce qu'il faut corriger d'abord, et ce que le pare-feu laisse vraiment entrer.
import { h, icon, fill } from "../dom.js";
import { on, api } from "../state.js";
import { L, num, ago, country } from "../i18n.js";
import { port } from "../doors.js";
import { flag } from "../flags.js";
import { device } from "../table.js";
import { kpis, runner, accepted, choices, local } from "../checks.js";

const SEV = () => ({ bad: L("Grave", "Serious"), warn: L("À corriger", "To fix"), info: L("Conseil", "Advice") });
const APP = { unifi: "UniFi", adguard: "AdGuard", npm: "Nginx Proxy Manager", kuma: "Uptime Kuma", ha: "Home Assistant", frp: "FRP", portainer: "Portainer" };
const goto = (href, ico, label) => h("a.btn", { href }, icon(ico), label);

/** Titre, explication et correction d'un constat. */
const told = (x, who) => ({
  nolog: () => [L("Le journal du pare-feu n'arrive pas", "The firewall log is not coming in"), x.heard ? L("La passerelle envoie des messages, mais aucune ligne de pare-feu : sans elles, NetStat ne voit ni les entrées ni les blocages.", "The gateway sends messages but no firewall line: without them, NetStat sees neither inbound traffic nor blocks.") : L("NetStat ne reçoit aucun message de la passerelle : il ne voit ni les entrées ni les blocages.", "NetStat receives no message from the gateway: it sees neither inbound traffic nor blocks."), goto("/#/settings/log", "settings", L("Vérifier la liaison", "Check the link"))],
  threat: () => [L(`${num(x.n)} constat${x.n > 1 ? "s" : ""} de menace à examiner`, `${num(x.n)} threat finding${x.n > 1 ? "s" : ""} to review`), L("Balayages, rafales ou destinations inhabituelles, avec un blocage proposé quand il est utile.", "Scans, bursts or unusual destinations, with a suggested block when useful."), goto("/#/threats", "threats", L("Voir les menaces", "See threats"))],
  clear: () => [L(`${who} utilise un service sans chiffrement sur Internet`, `${who} uses an unencrypted service on the Internet`), L("Ce qui passe par là, identifiants compris, peut être lu en chemin. Choisissez la version chiffrée du service.", "Anything sent this way, logins included, can be read in transit. Use the encrypted version of the service.")],
  share: () => [L(`${who} partage des fichiers vers Internet`, `${who} shares files over the Internet`), L("Le partage de fichiers Windows ou NFS est fait pour le réseau local. Passez par un VPN, ou bloquez ce port en sortie.", "Windows or NFS file sharing is meant for the local network. Use a VPN, or block this port outbound.")],
  admin: () => [L(`${who} reçoit une prise en main depuis Internet`, `${who} is reachable for remote control from the Internet`), L("Un port d'administration ouvert est essayé en permanence par des robots. Fermez l'ouverture et passez par le VPN.", "An open administration port is constantly probed by bots. Close the opening and use the VPN."), goto("/#/ports", "ports", L("Voir les ouvertures", "See openings"))],
  remote: () => [L(`${who} prend la main sur une machine d'Internet`, `${who} remotely controls a machine on the Internet`), L("C'est normal si vous administrez un serveur loué. Sinon, vérifiez cet appareil.", "Normal if you manage a rented server. Otherwise, check this device.")],
  nocode: () => [L("Les actions n'ont pas de code", "Actions have no code"), L("La première personne du réseau qui choisira ce code pourra modifier la passerelle depuis cette page. Choisissez-le maintenant, ou utilisez une clé en lecture seule.", "The first person on the network to choose this code will be able to change the gateway from this page. Set it now, or use a read-only key."), goto("/#/settings/actions", "lock", L("Choisir le code", "Set the code"))],
  plain: () => [L("NetStat se connecte sans chiffrement", "NetStat connects without encryption"), L(`Les identifiants de ${x.names.map(k => APP[k] || k).join(", ")} circulent en clair sur votre réseau. Utilisez une adresse en https si le service le permet.`, `The logins for ${x.names.map(k => APP[k] || k).join(", ")} travel in the clear on your network. Use an https address if the service allows it.`), goto("/#/settings", "settings", L("Changer l'adresse", "Change the address"))],
  cert: () => [x.days < 0 ? L(`Le certificat de ${x.name} a expiré`, `The certificate for ${x.name} has expired`) : L(`Le certificat de ${x.name} expire dans ${num(x.days)} j`, `The certificate for ${x.name} expires in ${num(x.days)} d`), L("Il aurait déjà dû se renouveler seul : vérifiez le renouvellement automatique et l'accès au port 80.", "It should have renewed by itself: check automatic renewal and access to port 80."), goto("/#/services", "services", L("Voir les services", "See services"))],
  open: () => [L("Des ports de votre réseau répondent à Internet", "Ports on your network answer the Internet"), L(`Ports atteints sur 24 h : ${[...new Set(x.ports)].slice(0, 12).join(", ")}. Gardez seulement ceux qui servent.`, `Ports reached in 24 h: ${[...new Set(x.ports)].slice(0, 12).join(", ")}. Keep only those you use.`), goto("/#/ports", "ports", L("Voir les ouvertures", "See openings"))],
  community: () => [L("Des switchs sont lus sans chiffrement", "Some switches are read without encryption"), L(`${x.names.join(", ")} : en SNMP 1 ou 2, le nom de communauté circule en clair sur le réseau. Passez en version 3 si le switch la propose, sinon limitez l'accès à l'adresse de NetStat.`, `${x.names.join(", ")}: with SNMP 1 or 2, the community name travels in the clear on the network. Move to version 3 if the switch offers it, otherwise restrict access to the address of NetStat.`), goto("/#/settings/switches", "settings", L("Régler les switchs", "Set up switches"))],
  update: () => [L("Mises à jour UniFi disponibles", "UniFi updates available"), x.names.join(", ")],
  wait: () => [L("Le journal du pare-feu est attendu", "Waiting for the firewall log"), L("NetStat vient de démarrer. La note revient dès les premières lignes reçues.", "NetStat has just started. The score comes back with the first lines received.")],
  telnet: () => [L(`${who} accepte Telnet`, `${who} accepts Telnet`), L(`Le port ${x.p} transmet tout en clair, mot de passe compris. Désactivez Telnet dans l'appareil et utilisez SSH ou HTTPS.`, `Port ${x.p} sends everything in clear text, password included. Turn Telnet off in the device and use SSH or HTTPS.`)],
  web: () => [L(`${who} demande un mot de passe sans chiffrement`, `${who} asks for a password without encryption`), L(`Sa page de connexion (port ${x.p}) n'existe qu'en HTTP : le mot de passe peut être lu sur le réseau. Activez HTTPS dans l'appareil s'il le propose.`, `Its sign-in page (port ${x.p}) only exists over HTTP: the password can be read on the network. Turn HTTPS on in the device if it offers it.`)],
  tls: () => [L(`${who} accepte un chiffrement dépassé`, `${who} accepts outdated encryption`), L(`TLS ${x.vers.join(", ")} sur le port ${x.p}. Mettez l'appareil à jour, ou n'y laissez que TLS 1.2 et 1.3.`, `TLS ${x.vers.join(", ")} on port ${x.p}. Update the device, or only allow TLS 1.2 and 1.3.`)],
  late: () => [L(`${who} présente un certificat expiré`, `${who} shows an expired certificate`), L(`Port ${x.p}, expiré depuis ${num(x.days)} jour${x.days > 1 ? "s" : ""}. Renouvelez-le : à force de passer l'avertissement, on ne remarque plus un vrai problème.`, `Port ${x.p}, expired ${num(x.days)} day${x.days > 1 ? "s" : ""} ago. Renew it: once people get used to skipping the warning, a real problem goes unnoticed.`)],
  desk: () => [L(`${who} accepte la prise en main à distance`, `${who} accepts remote control`), L(`Le bureau à distance répond sur le port ${x.p}. Désactivez-le s'il ne sert pas, ou limitez-le aux machines qui en ont besoin.`, `Remote desktop answers on port ${x.p}. Turn it off if unused, or limit it to the machines that need it.`)],
  base: () => [L(`${who} expose ${x.what} au réseau`, `${who} exposes ${x.what} to the network`), L(`Le port ${x.p} répond à tout appareil du réseau. Faites écouter ${x.what} sur la machine seule, ou filtrez l'accès. NetStat n'a pas tenté de s'y connecter : il ne dit pas si un mot de passe est demandé.`, `Port ${x.p} answers any device on the network. Make ${x.what} listen on the machine only, or filter access. NetStat did not try to sign in: it cannot tell whether a password is required.`)],
  newport: () => [L(`${who} a ouvert ${x.ports.length > 1 ? "de nouveaux ports" : "un nouveau port"}`, `${who} opened ${x.ports.length > 1 ? "new ports" : "a new port"}`), L(`${x.ports.map(port).join(", ")}. Normal après une installation ou une mise à jour. Sinon, cherchez quel programme l'a ouvert.`, `${x.ports.map(port).join(", ")}. Normal after an installation or an update. Otherwise, find which program opened it.`)],
  upnp: () => [L("La passerelle ouvre des ports à la demande", "The gateway opens ports on request"), L("UPnP est actif : n'importe quel appareil du réseau, même infecté, peut ouvrir un accès depuis Internet. Désactivez-le dans UniFi si aucun jeu ni console n'en a besoin.", "UPnP is on: any device on the network, even an infected one, can open access from the Internet. Turn it off in UniFi if no game or console needs it.")],
  mix: () => [L(`Ordinateurs et objets connectés partagent le réseau ${x.name}`, `Computers and smart devices share the ${x.name} network`), L(`${num(x.n)} objet${x.n > 1 ? "s" : ""} (caméra, prise, aspirateur…) y côtoie${x.n > 1 ? "nt" : ""} vos ordinateurs. Un réseau séparé limite ce qu'un objet piraté peut atteindre.`, `${num(x.n)} device${x.n > 1 ? "s" : ""} (camera, plug, vacuum…) next to your computers. A separate network limits what a hacked device can reach.`)],
  factory: () => [L(`${who} : avez-vous changé son mot de passe d'usine ?`, `${who}: did you change its factory password?`), L(`Les appareils ${x.what} de ce type ont souvent été livrés avec un mot de passe connu de tous. NetStat ne l'a pas essayé : c'est à vous de le vérifier.`, `${x.what} devices of this type have often shipped with a password everyone knows. NetStat did not try it: this one is for you to check.`), h("a.btn", { href: "http://" + x.ip, target: "_blank", rel: "noopener noreferrer" }, icon("globe"), L("Ouvrir sa page", "Open its page"))],
})[x.k]?.() || [x.k, ""];

const list = l => l.slice(0, 8).map(([cc, n]) => h("span.pill", flag(cc), ` ${country(cc)} ${num(n)}`));

/** Ce que disent les entrées des dernières 24 h, en clair. */
function doors(d, geo, why) {
  const q = [], add = (t, ...p) => q.push(h("h3", t), ...p.map(x => typeof x === "string" ? h("p", x) : x));
  const only = geo?.on && geo.in && geo.allow, names = (geo?.countries || []).slice(0, 6).map(country).join(", ");
  if (d.log === "none") add(L("Rien à dire pour l'instant", "Nothing to say yet"), L("Aucune ligne de pare-feu n'est arrivée.", "No firewall line has come in."));
  if (d.log === "empty") add(L("Aucune entrée sur 24 heures", "No inbound traffic in 24 hours"), L("Le pare-feu parle, mais d'aucune connexion venue d'Internet. Si votre box est devant la passerelle, c'est elle qui écarte ce bruit.", "The firewall talks, but about no connection from the Internet. If your provider's box sits in front of the gateway, it drops that noise."));
  if (["passed", "traces"].includes(d.log)) add(L("Rien n'apparaît comme bloqué : est-ce normal ?", "Nothing shows as blocked: is that normal?"), L("Presque jamais. Une adresse publique reçoit des essais toute la journée. Le plus probable : la passerelle bloque, mais ne journalise pas ces blocages. Activez la journalisation du trafic bloqué dans UniFi. Autre cas : une box placée devant les écarte déjà.", "Almost never. A public address is probed all day. Most likely the gateway blocks but does not log those blocks. Turn on logging of blocked traffic in UniFi. Another case: a provider box in front already drops them."));
  if (d.abroad.length) add(L("Des pays non autorisés apparaissent comme acceptés", "Countries that are not allowed show as accepted"), only ? L(`Votre passerelle n'autorise que ${names} en entrée.`, `Your gateway only allows ${names} inbound.`) : L("Votre passerelle bloque ces pays en entrée.", "Your gateway blocks these countries inbound."), h("div.chips", list(d.abroad)),
    L("Causes possibles : une réponse à une connexion partie de chez vous, une règle placée avant la restriction, ou un pays mal attribué à l'adresse. Ouvrez une de ces lignes dans Direct pour voir sa règle.", "Possible causes: a reply to a connection started from your side, a rule placed before the restriction, or an address assigned to the wrong country. Open one of these lines in Live to see its rule."));
  if (d.knocking.length) add(L("Pays bloqués à l'entrée", "Countries blocked at the door"), L("Ils frappent, la porte reste fermée : voir un pays ici ne veut pas dire qu'il est entré.", "They knock, the door stays shut: seeing a country here does not mean it got in."), h("div.chips", list(d.knocking)));
  if (d.traces) add(L("Redirections de port", "Port forwards"), L(`${num(d.traces)} lignes sont des traces de redirection. La passerelle les écrit avant de décider : un pays étranger peut donc y figurer et être bloqué juste après.`, `${num(d.traces)} lines are port-forward traces. The gateway writes them before deciding: a foreign country can appear there and be blocked right after.`));
  if (!geo) add(L("Restriction par pays inconnue", "Country restriction unknown"), ({
    off: L("NetStat ne peut pas lire ce réglage de la passerelle : il faut la clé des actions.", "NetStat cannot read this gateway setting: the actions key is needed."),
    cert: L("Le certificat de la passerelle a changé : validez-le dans les réglages.", "The gateway certificate changed: trust it in the settings."),
    nogeo: L("La passerelle répond, mais ne donne aucun réglage de restriction par pays.", "The gateway answers, but gives no country restriction setting."),
  })[why] || L("La passerelle n'a pas répondu comme prévu. NetStat réessaiera.", "The gateway did not answer as expected. NetStat will try again."));
  return q;
}

export default function (root) {
  let at = 0, sig = "", gone = false;
  const note = h("section.panel.z-m.secnote"), ind = h("section.panel.z-x"), auto = h("section.panel.z-m"), box = h("div"), okd = h("div"), inb = h("section.panel.z-x");
  const run = runner(auto, () => load(true));
  const label = (x, hosts) => x.name && x.ip ? x.name : x.ip && (hosts[x.ip]?.name || x.ip);
  const card = (x, hosts) => {
    const who = label(x, hosts), [title, body, act] = told(x, who);
    return h("li.thr." + x.sev, h("span.adot", icon(x.sev === "info" ? "info" : "warn")), h("div", h("h3", title, h("span.pill", SEV()[x.sev])), body && h("p", body), local(x),
      x.peer && h("p.thost", h("span.n2", x.k === "admin" ? L("depuis", "from") : L("vers", "to")), h("b", hosts[x.peer]?.name || x.peer), h("span.n2", port(x.p)), h("span.n2", L(`${num(x.n)} fois, la dernière il y a ${ago((Date.now() - x.t) / 1000)}`, `${num(x.n)} times, last ${ago((Date.now() - x.t) / 1000)} ago`)))),
    h("div.tacts", act, x.ip && h("button", { type: "button", onclick: () => device(x.ip) }, icon("devices"), L("Voir l'appareil", "See device")), choices(x, title, () => load(true))));
  };
  const load = async force => {
    if (force !== true && Date.now() - at < 30e3) return;
    at = Date.now();
    let d;
    try { d = await api("audit"); } catch { at = 0; if (!sig) fill(box, h("p.empty", L("Bilan indisponible pour l'instant.", "Summary unavailable right now."))); return; }
    const s = JSON.stringify(d);
    if (gone || s === sig) return;
    sig = s;
    const todo = d.find.filter(x => !x.ok), n = k => todo.filter(x => x.sev === k).length, v = d.score, tone = v == null ? "" : v >= 85 ? "ok" : v >= 60 ? "warn" : "bad";
    fill(note, h("h2", L("Note de sécurité", "Security score")), h("p.secnum" + (tone && "." + tone), v == null ? "–" : num(v), h("small", v == null ? "" : "/ 100")), h("p.hint", v == null ? L("Pas de note tant que le pare-feu n'envoie rien : elle serait bonne faute de données.", "No score until the firewall sends something: it would look good for lack of data.") : L(`${n("bad")} grave${n("bad") > 1 ? "s" : ""}, ${n("warn")} à corriger, ${n("info")} en conseil`, `${n("bad")} serious, ${n("warn")} to fix, ${n("info")} advice`)),
      h("p.hint", L("Calculée sur ce que NetStat reçoit et sur la vérification de vos appareils. Aucun mot de passe n'est essayé.", "Computed from what NetStat receives and from checking your devices. No password is tried.")));
    kpis(ind, d); run.show(d.run); fill(okd, accepted(d.find.filter(x => x.ok), x => told(x, label(x, d.hosts))[0], () => load(true)));
    fill(box, todo.length ? h("ul.thrs", todo.map(x => card(x, d.hosts))) : h("p.empty", L("Rien à corriger parmi les points vérifiés.", "Nothing to fix among the points checked.")));
    fill(inb, h("h2", L("Entrées depuis Internet, sur 24 heures", "Inbound from the Internet, 24 hours")), h("dl.facts", h("dt", L("Acceptées", "Accepted")), h("dd", num(d.doors.passed)), h("dt", L("Bloquées", "Blocked")), h("dd", num(d.doors.blocked)), h("dt", L("Traces de redirection", "Forward traces")), h("dd", num(d.doors.traces))), h("div.secwhy", doors(d.doors, d.geo, d.geo_why)));
  };
  fill(root, h("header.head", h("h1", L("Sécurité", "Security")), h("nav.seg.duotabs", { "aria-label": L("Sécurité", "Security") }, h("a", { href: "#/security", "aria-current": "page" }, L("Audit", "Audit")), h("a", { href: "#/threats" }, L("Menaces", "Threats"))), h("span.grow"), h("a.btn", { href: "/#/wifi" }, icon("wifi"), L("Audit du Wi-Fi", "Wi-Fi audit"))),
    h("div.board", ind, note, auto, h("section.panel.z-x", h("h2", L("À faire, du plus urgent au moins urgent", "To do, most urgent first")), box, okd), inb));
  load();
  const off = on("status", load);
  return () => { gone = true; off(); run.stop(); };
}
