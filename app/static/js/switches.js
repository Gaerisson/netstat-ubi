// Réglages des commutateurs lus par SNMP ou par leur page web, et recherche facultative sur le réseau.
import { h, icon, fill, text, toast, dialog } from "./dom.js";
import { S, api, save } from "./state.js";
import { L, num, ago, fault } from "./i18n.js";
import { field, patch, blame, ask } from "./pages/settings.js";
import { FAMILIES, family, why, gives } from "./swguide.js";

const BLANK = { enabled: true, name: "", host: "", port: 161, version: "3", community: "", user: "", auth: "sha", password: "" };

/** Fiche d'un commutateur : l'essai de connexion passe avant l'enregistrement. */
export function sheet(id, { brand, ...preset } = {}) {
  const old = id && S.conf.switches[id], key = id || "s" + Date.now().toString(36), v = { ...BLANK, ...old, ...preset };
  const f = (k, label, o) => field(`switches.${key}.${k}`, label, { ...o, value: v[k] });
  const F = {
    host: f("host", L("Adresse IP du switch", "Switch IP address"), { ph: "192.168.1.10" }),
    name: f("name", L("Nom affiché", "Displayed name"), { max: 60, help: L("Facultatif : sinon, le nom donné par le switch.", "Optional: otherwise the name given by the switch.") }),
    version: f("version", L("Mode de lecture", "Reading method"), { opts: [["3", L("SNMP v3, avec mot de passe", "SNMP v3, with a password")], ["2c", L("SNMP v2c, avec communauté", "SNMP v2c, with a community")], ["web", L("Page web du switch, sans SNMP", "Switch web page, without SNMP")]] }),
    user: f("user", L("Utilisateur", "User")),
    auth: f("auth", L("Protocole d'authentification", "Authentication protocol"), { opts: [["sha", "SHA-1"], ["sha256", "SHA-256"], ["sha512", "SHA-512"], ["md5", "MD5"]] }),
    password: f("password", L("Mot de passe", "Password"), { type: "secret" }),
    community: f("community", L("Communauté de lecture", "Read community"), { type: "secret" }),
    port: f("port", L("Port", "Port"), { type: "number", min: 1, max: 65535 }),
    enabled: f("enabled", L("Lire ce switch", "Read this switch"), { type: "switch" }),
  };
  const all = Object.values(F), skip = { 3: ["community"], "2c": ["user", "auth", "password"], web: ["community", "auth"] }, note = h("p.hint"), res = h("div.result", { "aria-live": "polite" }), err = h("p.err", { role: "alert" });
  const used = () => Object.entries(F).filter(([k]) => !skip[F.version.get()].includes(k)).map(x => x[1]);
  const mode = () => {
    const mode = F.version.get(), port = mode === "web" ? [161, 80] : [80, 161];
    guide();
    for (const [k, f] of Object.entries(F)) f.el.hidden = skip[mode].includes(k);
    if (+F.port.e.value === port[0]) F.port.e.value = port[1];
    text(note, mode === "web" ? L("Le mot de passe est celui de la page d'administration. Cette page n'est pas chiffrée : un TP-Link le reçoit en clair, un Netgear sous une forme brouillée mais peu sûre. N'utilisez pas ce mot de passe ailleurs. L'utilisateur ne sert que pour TP-Link, laissez-le vide pour Netgear. Le switch n'accepte que peu de sessions : NetStat Ubi peut fermer celle que vous avez ouverte.",
      "The password is the one for the administration page. That page is not encrypted: a TP-Link receives it in clear, a Netgear in a scrambled but weak form. Do not use this password elsewhere. The user is only needed for TP-Link, leave it empty for Netgear. The switch accepts few sessions: NetStat Ubi may close the one you opened.")
      : mode === "3" ? L("Le mot de passe SNMP compte 8 caractères au minimum et ne circule jamais sur le réseau. Sur le switch, choisissez le niveau « authentification sans chiffrement » (authNoPriv). Les mesures lues circulent donc en clair, mais pas le mot de passe.", "The SNMP password has at least 8 characters and never travels over the network. On the switch, choose the “authentication, no privacy” level (authNoPriv). Readings therefore travel in clear, but not the password itself.")
      : L("En v2c, la communauté circule en clair sur le réseau. Préférez la v3 si le switch la propose, et une communauté en lecture seule.", "With v2c, the community travels in clear over the network. Prefer v3 if the switch offers it, and a read-only community."));
  };
  // Le choix de la marque ne sert qu'à montrer le bon menu : il n'est pas enregistré.
  const pick = h("select", { onchange: () => { if (!old) F.version.e.value = FAMILIES.find(x => x.id === pick.value)?.none ? "web" : F.version.get() === "web" ? "3" : F.version.get(); mode(); } }, h("option", { value: "" }, L("Autre marque", "Other brand")), FAMILIES.map(x => h("option", { value: x.id }, FAM[x.id]()))), how = h("div.guide");
  const guide = () => fill(how, F.version.get() === "web"
    ? h("p.about", L("Pour les modèles sans SNMP, NetStat Ubi lit la page web du switch : état, vitesse et compteurs des ports. Rien à régler sur le switch.", "For models without SNMP, NetStat Ubi reads the switch web page: port state, speed and counters. Nothing to set on the switch."))
    : h("details", { open: !old }, h("summary", L("À régler d'abord sur le switch", "Set this on the switch first")), steps(pick.value)));
  pick.value = v.version === "web" && brand ? brand.startsWith("TP") ? "tplink-easy" : "netgear-plus" : family(brand);
  F.version.e.addEventListener("change", mode); mode();
  const store = async () => { await save(patch(used())); toast(L("Switch enregistré", "Switch saved")); d.close(); };
  const test = h("button.pri", { type: "submit" }, icon("link"), L("Tester et enregistrer", "Test and save"));
  const el = h("form.set.tform", { onsubmit: async e => {
    e.preventDefault(); test.disabled = true; blame(all, {}, err); fill(res, h("p.wait", L("Lecture en cours…", "Reading…")));
    try {
      const r = await api("test", { src: "switch", ...(old && { id }), ...Object.fromEntries(used().map(x => [x.path.split(".")[2], x.get()])) });
      if (r.ok) { const mode = F.version.get(); await store(); found(r.info, mode); }
      else fill(res, h("p.bad", icon("warn"), fault(r.error)), advice(r.error, F.version.get()), !["missing", "secret"].includes(r.error) && h("button", { type: "button", onclick: () => store().catch(oops) }, L("Enregistrer quand même", "Save anyway")));
    } catch (x) { oops(x); }
    test.disabled = false;
  } }, h("label.fld", h("span", L("Marque", "Brand")), pick), how, all.map(x => x.el), note, res, err, h("div.acts", test, old && h("button.danger", { type: "button", onclick: () => { d.close(); ask(L("Retirer ce switch ?", "Remove this switch?"), L("Ses réglages et ses identifiants sont effacés de NetStat Ubi. Rien ne change sur le switch.", "Its settings and credentials are erased from NetStat Ubi. Nothing changes on the switch."), L("Retirer", "Remove"), () => save({ switches: { [id]: null } })); } }, L("Retirer", "Remove"))));
  // L'essai nomme le champ sans la fiche (« switches.host »), l'enregistrement avec.
  const oops = x => { fill(res); blame(all, x.field ? { code: x.code, field: `switches.${key}.${x.field.split(".").pop()}` } : x, err); };
  const d = dialog(old ? L("Modifier le switch", "Edit the switch") : L("Ajouter un switch", "Add a switch"), el);
}

const FAM = { netgear: () => L("Netgear administrable (GS308T, GS110…)", "Netgear managed (GS308T, GS110…)"), "netgear-plus": () => L("Netgear Plus (GS105E, GS108E…)", "Netgear Plus (GS105E, GS108E…)"),
  tplink: () => "TP-Link Omada", cisco: () => "Cisco Business", mikrotik: () => "MikroTik", zyxel: () => "Zyxel", "tplink-easy": () => L("TP-Link Easy Smart (TL-SG108E…)", "TP-Link Easy Smart (TL-SG108E…)") };
const PATH = {
  netgear: () => L("Dans la page du switch, ouvrez System, puis SNMP.", "In the switch page, open System, then SNMP."),
  tplink: () => L("Avec un contrôleur Omada, ouvrez les réglages du site, puis Services, puis SNMP. Sans contrôleur, ouvrez Maintenance, puis SNMP dans la page du switch.", "With an Omada controller, open the site settings, then Services, then SNMP. Without a controller, open Maintenance, then SNMP in the switch page."),
  cisco: () => L("Activez d'abord le service SNMP dans Security, puis TCP/UDP Services. Réglez-le ensuite dans le menu SNMP.", "First enable the SNMP service in Security, then TCP/UDP Services. Then set it up in the SNMP menu."),
  mikrotik: () => L("Dans WebFig ou WinBox, ouvrez IP, puis SNMP. Cochez Enabled et modifiez la communauté.", "In WebFig or WinBox, open IP, then SNMP. Tick Enabled and edit the community."),
  zyxel: () => L("Dans la page du switch, ouvrez Configuration, puis Management, puis SNMP.", "In the switch page, open Configuration, then Management, then SNMP."),
};

/** Marche à suivre sur le switch, avec le menu de la marque quand il est connu. */
const steps = fam => h("ol.steps",
  h("li", PATH[fam]?.() || L("Dans la page d'administration du switch, ouvrez SNMP, souvent sous System ou Management.", "In the switch administration page, open SNMP, often under System or Management.")),
  h("li", L("Activez SNMPv3, créez un utilisateur en lecture seule, authentification SHA, sans chiffrement.", "Enable SNMPv3, create a read-only user, SHA authentication, no encryption.")),
  h("li", L("Sinon, créez une communauté v2c en lecture seule, et limitez-la à l'adresse de NetStat Ubi si le switch le permet.", "Otherwise create a read-only v2c community, limited to the NetStat Ubi address if the switch allows it.")),
  h("li", L("Activez aussi LLDP : les liaisons entre switchs seront alors lues au lieu d'être déduites.", "Enable LLDP as well: links between switches are then read instead of deduced.")));

/** Points à vérifier après un essai raté. */
const CHECK = {
  on: () => L("SNMP est activé sur le switch, et le réglage a été enregistré.", "SNMP is enabled on the switch, and the setting was saved."),
  address: () => L("L'adresse est bien celle du switch, et le port est 161 sauf réglage contraire.", "The address is the switch's own, and the port is 161 unless changed."),
  limit: () => L("Le switch accepte les demandes venant de NetStat Ubi : liste d'adresses permises, réseau d'administration, pare-feu entre deux réseaux.", "The switch accepts requests from NetStat Ubi: allowed address list, management network, firewall between two networks."),
  community: () => L("La communauté est exacte, majuscules comprises. Un switch ne répond rien quand elle est fausse.", "The community is exact, including capitals. A switch stays silent when it is wrong."),
  user: () => L("Le nom d'utilisateur SNMP et son mot de passe sont exacts. Ce ne sont pas toujours ceux de la page d'administration.", "The SNMP user name and password are exact. They are not always those of the administration page."),
  proto: () => L("Le protocole d'authentification est le même des deux côtés : SHA-1, SHA-256, SHA-512 ou MD5.", "The authentication protocol is the same on both sides: SHA-1, SHA-256, SHA-512 or MD5."),
  page: () => L("La page d'administration du switch s'ouvre dans un navigateur, à cette adresse et sur ce port (80 en général).", "The switch administration page opens in a browser, at this address and port (usually 80)."),
  busy: () => L("Personne n'est connecté à la page du switch : ces modèles n'acceptent que quelques sessions. Attendez quelques minutes.", "Nobody is signed in to the switch page: these models accept few sessions. Wait a few minutes."),
  webpass: () => L("Le mot de passe est celui de la page d'administration du switch. N'insistez pas : certains modèles se bloquent après plusieurs échecs.", "The password is the one for the switch administration page. Do not keep trying: some models lock after several failures."),
  webuser: () => L("Sur un TP-Link, l'utilisateur est rempli, souvent « admin ». Un Netgear n'en demande pas.", "On a TP-Link, the user is filled in, often “admin”. A Netgear does not ask for one."),
  model: () => L("Le modèle est un Netgear Plus (GS105E, GS108E, GS308E…) ou un TP-Link Easy Smart. Les autres pages web ne sont pas reconnues : utilisez SNMP si le switch le propose.", "The model is a Netgear Plus (GS105E, GS108E, GS308E…) or a TP-Link Easy Smart. Other web pages are not recognised: use SNMP if the switch offers it."),
  level: () => L("L'utilisateur est réglé sur « authentification sans chiffrement » (authNoPriv).", "The user is set to “authentication, no privacy” (authNoPriv)."),
  version: () => L("Le switch parle bien la version de SNMP choisie. Essayez l'autre.", "The switch speaks the chosen SNMP version. Try the other one."),
};
const advice = (code, version) => { const l = why(code, version); return l.length > 0 && h("div.checks", h("p", L("À vérifier :", "Check that:")), h("ul", l.map(k => h("li", CHECK[k]())))); };

/** Ce que le switch fournit, et pour chaque manque : la conséquence, puis le réglage à changer. */
function found(i, version) {
  const T = {
    ports: n => [L(`${num(n)} ports, avec leur vitesse et leur débit`, `${num(n)} ports, with speed and throughput`), L("Aucun port lu", "No port read"),
      version === "web" ? L("La page du switch n'a donné aucun port.", "The switch page gave no port.") : L("Ni vitesse ni débit ne seront affichés. Donnez à l'utilisateur ou à la communauté la vue complète (1.3.6.1).", "No speed or throughput will be shown. Give the user or community the full view (1.3.6.1).")],
    fdb: n => [L(`${num(n)} appareils situés sur leur port`, `${num(n)} devices located on their port`), L("Position des appareils non fournie", "Device location not provided"),
      L("La topologie ne saura pas quel appareil est sur quel port. Vérifiez que la vue SNMP couvre tout (1.3.6.1), sinon le modèle ne le permet pas.", "The topology will not know which device is on which port. Check that the SNMP view covers everything (1.3.6.1); otherwise the model does not allow it.")],
    neigh: n => [L(`Voisins annoncés par LLDP : ${num(n)}`, `Neighbours announced by LLDP: ${num(n)}`), L("Aucun voisin LLDP", "No LLDP neighbour"),
      L("Les liaisons entre switchs seront déduites. Activez LLDP, en émission et en réception, sur ce switch et sur ses voisins.", "Links between switches will be deduced. Enable LLDP, transmit and receive, on this switch and its neighbours.")],
    poe: () => [L("Puissance PoE par port", "PoE power per port"), L("Puissance PoE non fournie", "PoE power not provided"),
      L("Normal si ce switch n'alimente aucun appareil. Sinon, le modèle ne publie pas cette mesure.", "Expected if this switch powers no device. Otherwise the model does not publish this reading.")],
  };
  dialog(L("Ce que ce switch fournit", "What this switch provides"), h("div", h("p", h("b", [i.brand, i.model || i.name].filter(Boolean).join(" ") || L("Switch", "Switch"))), h("ul.gives",
    gives(i, version).map(({ k, n }) => { const [yes, no, how] = T[k](n); return h("li", icon(n ? "check" : "warn"), n ? h("span", yes) : h("span", h("b", no), h("small", how))); })),
    version === "web" && h("p.about", L("Cette page ne dit pas quel appareil est sur quel port, ni à quel switch celui-ci est relié. Vous pouvez placer les liaisons vous-même dans la topologie.", "This page does not say which device is on which port, nor which switch this one is linked to. You can place the links yourself in the topology."))));
}

/** Recherche lancée à la main : un essai par adresse, à débit limité. */
function search() {
  const net = h("input", { value: "", placeholder: "192.168.1.0/24", spellcheck: "false", autocomplete: "off" }), err = h("p.err", { role: "alert" }), out = h("div.result", { "aria-live": "polite" });
  const b = h("button", { type: "submit" }), stop = h("button", { type: "button", hidden: true, onclick: () => api("scan", { stop: true }).then(look, bad) }, L("Arrêter", "Stop"));
  const bad = x => text(err, x.field === "net" ? L("Indiquez un réseau privé, de 1024 adresses au plus. Exemple : 192.168.1.0/24", "Enter a private network of at most 1024 addresses. Example: 192.168.1.0/24") : fault(x.code));
  let timer, last;
  const look = async () => {
    clearTimeout(timer);
    try {
      const r = await api("scan"); if (!net.value && r.net) net.value = r.net;
      fill(b, icon("search"), L("Chercher", "Search")); b.disabled = r.on; stop.hidden = !r.on;
      const k = JSON.stringify(r); if (k !== last && (r.on || r.done || r.found.length)) { last = k; show(r); }
      if (r.on) timer = setTimeout(() => el.isConnected && look(), 1000);
    } catch (x) { bad(x); }
  };
  const show = r => fill(out, h("p" + (r.on ? ".wait" : ""), r.on ? L(`${num(r.done)} adresses essayées sur ${num(r.total)}`, `${num(r.done)} of ${num(r.total)} addresses tried`) : L(`Recherche finie : ${num(r.found.length)} équipement(s) trouvé(s).`, `Search finished: ${num(r.found.length)} device(s) found.`)),
    r.skipped?.length > 0 && h("p.about", L("Adresses pièges laissées de côté : ", "Decoy addresses left alone: ") + r.skipped.join(", ")),
    h("ul.scanl", r.found.map(x => h("li", h("b", x.ip), h("span", [x.brand, x.snmp && L("SNMP répond", "SNMP answers"), x.ports?.length > 0 && L("ports ouverts : ", "open ports: ") + x.ports.join(", ")].filter(Boolean).join(", ") || L("Répond, sans autre information", "Answers, no other information")),
      x.known ? h("small", L("Déjà connu", "Already known")) : h("button", { type: "button", onclick: () => sheet(null, { host: x.ip, brand: x.brand }) }, L("Ajouter", "Add"))))));
  const go = async force => { await api("scan", { net: net.value.trim(), ...(force && { force: true }) }); last = ""; look(); };
  const el = h("form.set", { onsubmit: async e => { e.preventDefault(); text(err, ""); try { await go(); } catch (x) {
    if (x.code !== "honeypot") return bad(x);
    ask(L("Adresses pièges inconnues", "Decoy addresses unknown"), L("La passerelle n'a pas donné la liste de ses adresses pièges (honeypots). La recherche peut en toucher une et déclencher une alerte de sécurité dans UniFi.", "The gateway did not give the list of its decoy addresses (honeypots). The search may touch one and raise a security alert in UniFi."), L("Chercher quand même", "Search anyway"), () => go(true));
  } } },
    h("h3", L("Chercher sur le réseau", "Search the network")),
    h("p.about", L("Facultatif. Un essai par adresse, 40 par seconde au plus, sur le réseau que vous indiquez. Aucun mot de passe ni aucune communauté n'est essayé.", "Optional. One attempt per address, at most 40 per second, on the network you enter. No password or community is ever tried.")),
    h("label.fld", h("span", L("Réseau", "Network")), net), out, err, h("div.acts", b, stop));
  look();
  return el;
}

export function switches() {
  const box = h("div.swl");
  let last;
  const draw = () => {
    const list = Object.entries(S.conf.switches || {}), st = S.status?.switches || {}, k = JSON.stringify([list, Object.values(st).map(x => [x.on, x.error, x.last && Math.round(x.last / 6e4)])]);
    if (k === last) return; last = k;
    fill(box, list.length ? list.map(([id, c]) => {
      const x = st[id] || {}, [cls, txt] = !c.enabled ? ["", L("En pause", "Paused")] : x.error ? ["bad", fault(x.error)] : x.last ? ["good", L("Lu régulièrement", "Read regularly")] : ["warn", L("Première lecture en cours", "First reading under way")];
      return h("button", { type: "button", onclick: () => sheet(id) }, icon("d-network"), h("span", h("b", c.name || c.host), h("small", `${c.host}, ${c.version === "web" ? L("page web", "web page") : "SNMP v" + c.version}. ${txt}`)), cls && h("i.dot." + cls));
    }) : h("p.about", L("Aucun switch ajouté. Les switchs UniFi sont déjà lus par la passerelle, ils n'ont rien à faire ici.", "No switch added. UniFi switches are already read through the gateway and do not belong here.")));
  };
  const el = h("div",
    h("div.set", h("p.about", L("Pour les switchs d'autres marques : Netgear, Cisco, HPE Aruba, TP-Link Omada, MikroTik, Zyxel, D-Link, QNAP… NetStat Ubi les lit en SNMP, ou par leur page web pour les Netgear Plus et TP-Link Easy Smart, et ne modifie jamais rien.", "For switches of other brands: Netgear, Cisco, HPE Aruba, TP-Link Omada, MikroTik, Zyxel, D-Link, QNAP… NetStat Ubi reads them over SNMP and never changes anything.")),
      box, h("div.acts", h("button.pri", { type: "button", onclick: () => sheet() }, icon("plus"), L("Ajouter un switch", "Add a switch"))),
      h("details", h("summary", L("Préparer le switch", "Prepare the switch")), steps())),
    search());
  return { el, draw };
}
