// Réglages des commutateurs lus par SNMP, et recherche facultative sur le réseau.
import { h, icon, fill, text, toast, dialog } from "./dom.js";
import { S, api, save } from "./state.js";
import { L, num, ago, fault } from "./i18n.js";
import { field, patch, blame, ask } from "./pages/settings.js";

const BLANK = { enabled: true, name: "", host: "", port: 161, version: "3", community: "", user: "", auth: "sha", password: "" };

/** Fiche d'un commutateur : l'essai de connexion passe avant l'enregistrement. */
function sheet(id, preset = {}) {
  const old = id && S.conf.switches[id], key = id || "s" + Date.now().toString(36), v = { ...BLANK, ...old, ...preset };
  const f = (k, label, o) => field(`switches.${key}.${k}`, label, { ...o, value: v[k] });
  const F = {
    host: f("host", L("Adresse IP du switch", "Switch IP address"), { ph: "192.168.1.10" }),
    name: f("name", L("Nom affiché", "Displayed name"), { max: 60, help: L("Facultatif : sinon, le nom donné par le switch.", "Optional: otherwise the name given by the switch.") }),
    version: f("version", L("Version de SNMP", "SNMP version"), { opts: [["3", L("v3, avec mot de passe", "v3, with a password")], ["2c", L("v2c, avec communauté", "v2c, with a community")]] }),
    user: f("user", L("Utilisateur SNMP", "SNMP user")),
    auth: f("auth", L("Protocole d'authentification", "Authentication protocol"), { opts: [["sha", "SHA-1"], ["sha256", "SHA-256"], ["sha512", "SHA-512"], ["md5", "MD5"]] }),
    password: f("password", L("Mot de passe d'authentification", "Authentication password"), { type: "secret", help: L("8 caractères au minimum. Il ne circule jamais sur le réseau.", "At least 8 characters. It never travels over the network.") }),
    community: f("community", L("Communauté de lecture", "Read community"), { type: "secret" }),
    port: f("port", L("Port", "Port"), { type: "number", min: 1, max: 65535 }),
    enabled: f("enabled", L("Lire ce switch", "Read this switch"), { type: "switch" }),
  };
  const all = Object.values(F), v3 = ["user", "auth", "password"], note = h("p.hint"), res = h("div.result", { "aria-live": "polite" }), err = h("p.err", { role: "alert" });
  const used = () => Object.entries(F).filter(([k]) => F.version.get() === "3" ? k !== "community" : !v3.includes(k)).map(x => x[1]);
  const mode = () => {
    const on3 = F.version.get() === "3";
    for (const k of v3) F[k].el.hidden = !on3;
    F.community.el.hidden = on3;
    text(note, on3 ? L("Sur le switch, choisissez le niveau « authentification sans chiffrement » (authNoPriv). Les mesures lues circulent donc en clair, mais pas le mot de passe.", "On the switch, choose the “authentication, no privacy” level (authNoPriv). Readings therefore travel in clear, but not the password.")
      : L("En v2c, la communauté circule en clair sur le réseau. Préférez la v3 si le switch la propose, et une communauté en lecture seule.", "With v2c, the community travels in clear over the network. Prefer v3 if the switch offers it, and a read-only community."));
  };
  F.version.e.addEventListener("change", mode); mode();
  const store = async () => { await save(patch(used())); toast(L("Switch enregistré", "Switch saved")); d.close(); };
  const test = h("button.pri", { type: "submit" }, icon("link"), L("Tester et enregistrer", "Test and save"));
  const el = h("form.set.tform", { onsubmit: async e => {
    e.preventDefault(); test.disabled = true; blame(all, {}, err); fill(res, h("p.wait", L("Lecture en cours…", "Reading…")));
    try {
      const r = await api("test", { src: "switch", ...(old && { id }), ...Object.fromEntries(used().map(x => [x.path.split(".")[2], x.get()])) });
      if (r.ok) { await store(); found(r.info); }
      else fill(res, h("p.bad", icon("warn"), fault(r.error)), !["missing", "secret"].includes(r.error) && h("button", { type: "button", onclick: () => store().catch(oops) }, L("Enregistrer quand même", "Save anyway")));
    } catch (x) { oops(x); }
    test.disabled = false;
  } }, all.map(x => x.el), note, res, err, h("div.acts", test, old && h("button.danger", { type: "button", onclick: () => { d.close(); ask(L("Retirer ce switch ?", "Remove this switch?"), L("Ses réglages et ses identifiants sont effacés de NetStat Ubi. Rien ne change sur le switch.", "Its settings and credentials are erased from NetStat Ubi. Nothing changes on the switch."), L("Retirer", "Remove"), () => save({ switches: { [id]: null } })); } }, L("Retirer", "Remove"))));
  // L'essai nomme le champ sans la fiche (« switches.host »), l'enregistrement avec.
  const oops = x => { fill(res); blame(all, x.field ? { code: x.code, field: `switches.${key}.${x.field.split(".").pop()}` } : x, err); };
  const d = dialog(old ? L("Modifier le switch", "Edit the switch") : L("Ajouter un switch", "Add a switch"), el);
}

function found(i) {
  const has = (n, yes) => h("li", icon(n ? "check" : "warn"), h("span", yes));
  dialog(L("Ce que ce switch fournit", "What this switch provides"), h("div", h("p", h("b", [i.brand, i.model || i.name].filter(Boolean).join(" ") || "SNMP")), h("ul.gives",
    has(i.ports, L(`${num(i.ports)} ports, avec leur vitesse et leur débit`, `${num(i.ports)} ports, with speed and throughput`)),
    has(i.fdb, i.fdb ? L(`${num(i.fdb)} appareils situés sur leur port`, `${num(i.fdb)} devices located on their port`) : L("Position des appareils non fournie", "Device location not provided")),
    has(i.neigh, i.neigh ? L(`Voisins annoncés par LLDP : ${num(i.neigh)}`, `Neighbours announced by LLDP: ${num(i.neigh)}`) : L("Aucun voisin LLDP : les liaisons entre switchs seront déduites", "No LLDP neighbour: links between switches will be deduced")),
    has(i.poe, i.poe ? L("Puissance PoE par port", "PoE power per port") : L("Puissance PoE non fournie", "PoE power not provided")))));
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
    h("ul.scanl", r.found.map(x => h("li", h("b", x.ip), h("span", [x.brand, x.snmp && L("SNMP répond", "SNMP answers"), x.ports?.length > 0 && L("ports ouverts : ", "open ports: ") + x.ports.join(", ")].filter(Boolean).join(", ") || L("Répond, sans autre information", "Answers, no other information")),
      x.known ? h("small", L("Déjà connu", "Already known")) : h("button", { type: "button", onclick: () => sheet(null, { host: x.ip }) }, L("Ajouter", "Add"))))));
  const el = h("form.set", { onsubmit: async e => { e.preventDefault(); text(err, ""); try { await api("scan", { net: net.value.trim() }); last = ""; look(); } catch (x) { bad(x); } } },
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
      return h("button", { type: "button", onclick: () => sheet(id) }, icon("d-network"), h("span", h("b", c.name || c.host), h("small", `${c.host}, SNMP v${c.version}. ${txt}`)), cls && h("i.dot." + cls));
    }) : h("p.about", L("Aucun switch ajouté. Les switchs UniFi sont déjà lus par la passerelle, ils n'ont rien à faire ici.", "No switch added. UniFi switches are already read through the gateway and do not belong here.")));
  };
  const el = h("div",
    h("div.set", h("p.about", L("Pour les switchs d'autres marques : Netgear, Cisco, HPE Aruba, TP-Link Omada, MikroTik, Zyxel, D-Link, QNAP… NetStat Ubi les lit en SNMP et ne modifie jamais rien.", "For switches of other brands: Netgear, Cisco, HPE Aruba, TP-Link Omada, MikroTik, Zyxel, D-Link, QNAP… NetStat Ubi reads them over SNMP and never changes anything.")),
      box, h("div.acts", h("button.pri", { type: "button", onclick: () => sheet() }, icon("plus"), L("Ajouter un switch", "Add a switch"))),
      h("details", h("summary", L("Préparer le switch", "Prepare the switch")), h("ol.steps",
        h("li", L("Dans la page d'administration du switch, ouvrez SNMP, souvent sous System ou Management.", "In the switch administration page, open SNMP, often under System or Management.")),
        h("li", L("Activez SNMPv3, créez un utilisateur en lecture seule, authentification SHA, sans chiffrement.", "Enable SNMPv3, create a read-only user, SHA authentication, no encryption.")),
        h("li", L("Sinon, créez une communauté v2c en lecture seule, et limitez-la à l'adresse de NetStat Ubi si le switch le permet.", "Otherwise create a read-only v2c community, limited to the NetStat Ubi address if the switch allows it.")),
        h("li", L("Activez aussi LLDP : les liaisons entre switchs seront alors lues au lieu d'être déduites.", "Enable LLDP as well: links between switches are then read instead of deduced."))))),
    search());
  return { el, draw };
}
