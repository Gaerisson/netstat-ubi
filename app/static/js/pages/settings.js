import { h, icon, fill, text, toast, dialog } from "../dom.js";
import { S, on, api, save, connect, loadConf, nameOf, wanColor } from "../state.js";
import { extras } from "../detect.js";
import { L, num, cur, fault, ruleName, pick, time } from "../i18n.js";
import { editView } from "./live.js";
import { describe } from "./view.js";
import { switches } from "../switches.js";
import { outages } from "../outages.js";
import { intel } from "../intel.js";
import { seg } from "../panels.js";
import { sample } from "../wall.js";

const PC = { enabled: true, name: "", url: "" };
const PVE = { enabled: true, name: "", url: "", token: "" };

const get = (o, path) => path.split(".").reduce((x, k) => x?.[k], o);
const nest = (path, v) => path.split(".").reduceRight((x, k) => ({ [k]: x }), v);
const merge = (a, b) => { for (const k in b) a[k] = b[k] && typeof b[k] === "object" && !Array.isArray(b[k]) ? merge(a[k] || {}, b[k]) : b[k]; return a; };
const list = v => v.split(/[\s,;]+/).filter(Boolean);

/** Champ relié à un réglage : `path` dit où il se range, `get()` donne la valeur à enregistrer. */
export function field(path, label, o = {}) {
  const v = o.value ?? get(S.conf, path), note = h("small.err", { role: "alert" });
  let e, read;
  if (o.type === "switch") {
    e = h("input", { type: "checkbox", role: "switch", checked: !!v });
    return { path, e, note, get: () => e.checked, el: h("label.sw", e, h("span", h("b", label), o.help && h("small", o.help), note)) };
  }
  if (o.opts) { e = h("select", o.opts.map(([k, n]) => h("option", { value: k }, n))); e.value = v ?? ""; read = () => e.value; }
  else if (o.type === "secret") {
    e = h("input", { type: "password", autocomplete: "new-password", spellcheck: "false", placeholder: v ? L("Enregistré, laisser vide pour le garder", "Saved, leave blank to keep it") : "" });
    read = () => e.value.trim();
  } else if (o.type === "number") { e = h("input", { type: "number", min: o.min, max: o.max, step: o.step || 1, required: true, inputmode: "numeric", value: v ?? "" }); read = () => +e.value; }
  else if (o.type === "list") { e = h("input", { value: (v || []).join(", "), placeholder: o.ph || "", spellcheck: "false" }); read = () => list(e.value); }
  else { e = h("input", { type: "text", value: v ?? "", placeholder: o.ph || "", maxlength: o.max || 300, spellcheck: "false", autocomplete: "off", ...(o.url && { inputmode: "url" }) }); read = () => { const x = e.value.trim(); return o.url && x && !/^https?:\/\//i.test(x) ? o.url + x : x; }; }
  return { path, e, note, get: read, el: h("label.fld", h("span", label), o.unit ? h("span.unit", e, h("i", o.unit)) : e, o.help && h("small", o.help), note) };
}
export const patch = fields => fields.reduce((a, f) => merge(a, nest(f.path, f.get())), {});
export const blame = (fields, x, err) => {
  for (const f of fields) { text(f.note, ""); f.e.removeAttribute("aria-invalid"); }
  const f = x.field && fields.find(f => f.path === x.field || f.path.startsWith(x.field + ".") || x.field.startsWith(f.path + "."));
  if (f) { text(f.note, fault(x.code)); f.e.setAttribute("aria-invalid", "true"); f.e.focus(); text(err, ""); } else text(err, x ? fault(x.code) : "");
};
/** Formulaire d'une section : un bouton, une confirmation, l'erreur au bon endroit. */
export function form(fields, after, extra) {
  const err = h("p.err", { role: "alert" }), b = h("button.pri", { type: "submit" }, icon("save"), L("Enregistrer", "Save"));
  return h("form.set", { onsubmit: async e => {
    e.preventDefault(); b.disabled = true;
    try {
      try { await save(patch(fields)); } catch (x) {
        if (x.code !== "locked") throw x;
        if (!await (await import("../actions.js")).unlocked()) { b.disabled = false; return; }
        await save(patch(fields));
      }
      blame(fields, {}, err); toast(L("Réglages enregistrés", "Settings saved")); after?.(); } catch (x) { blame(fields, x, err); }
    b.disabled = false;
  } }, fields.map(f => f.el), extra, err, h("div.acts", b));
}

export const SRC = {
  unifi: { name: "UniFi", site: "https://192.168.1.1", scheme: "https://", secret: "key",
    about: () => L("La passerelle donne directement les appareils, les accès Internet, les bornes, les switchs et leurs débits. Rien d'autre n'est nécessaire.", "The gateway gives devices, Internet connections, access points, switches and their traffic directly. Nothing else is needed."),
    help: () => h("ol.steps", h("li", L("Ouvrez UniFi Network, puis Integrations.", "Open UniFi Network, then Integrations.")), h("li", L("Choisissez Create New API Key et donnez-lui un nom, par exemple NetStat Ubi.", "Choose Create New API Key and name it, for example NetStat Ubi.")), h("li", L("Copiez la clé : UniFi ne la montre qu'une fois.", "Copy the key: UniFi shows it only once.")), h("li", L("La clé a les droits du compte qui la crée. Un administrateur en lecture seule suffit.", "The key has the rights of the account that creates it. A view-only administrator is enough."))),
    fields: () => [field("unifi.url", L("Adresse de la passerelle", "Gateway address"), { ph: "https://192.168.1.1", url: "https://" }), field("unifi.key", L("Clé d'API", "API key"), { type: "secret" }), field("unifi.site", L("Site", "Site"), { ph: "default", help: L("« default », sauf si vous gérez plusieurs sites.", "“default” unless you manage several sites.") }),
      field("unifi.images", L("Images des appareils et logo de l'opérateur", "Device pictures and provider logo"), { type: "switch", help: L("NetStat les demande à Ubiquiti par numéro de modèle, puis les garde. Rien d'autre ne sort.", "NetStat asks Ubiquiti for them by model number, then keeps them. Nothing else goes out.") })],
    info: i => L(`${i.model || i.name || "UniFi"} répond : ${num(i.clients)} appareils, ${num(i.wans)} accès Internet, ${num(i.aps)} borne(s).`, `${i.model || i.name || "UniFi"} answers: ${num(i.clients)} devices, ${num(i.wans)} Internet connection(s), ${num(i.aps)} access point(s).`) },
  adguard: { name: "AdGuard Home",
    about: () => L("Facultatif. Ajoute les requêtes DNS de chaque appareil, et celles que vos listes refusent.", "Optional. Adds the DNS queries of each device, and those your lists refuse."),
    fields: () => [field("adguard.url", L("Adresse d'AdGuard Home", "AdGuard Home address"), { ph: "http://192.168.1.2", url: "http://" }), field("adguard.user", L("Utilisateur", "User")), field("adguard.password", L("Mot de passe", "Password"), { type: "secret" })],
    info: i => `AdGuard Home ${i.version} ` + (i.running ? L("répond, la protection est active.", "answers, protection is on.") : L("répond, mais sa protection est coupée.", "answers, but its protection is off.")) },
  ha: { name: "Home Assistant",
    about: () => L("Facultatif. Sert de secours si vous ne pouvez pas créer de clé UniFi. Moins complet que la liaison directe, et ignoré quand elle fonctionne.", "Optional. A fallback if you cannot create a UniFi key. Less complete than the direct link, and ignored while that works."),
    fields: () => [field("ha.url", L("Adresse de Home Assistant", "Home Assistant address"), { ph: "http://192.168.1.3:8123", url: "http://" }), field("ha.token", L("Jeton d'accès longue durée", "Long-lived access token"), { type: "secret", help: L("Dans Home Assistant : votre profil, Sécurité.", "In Home Assistant: your profile, Security.") }), field("ha.gateway", L("Nom d'entité de la passerelle", "Gateway entity name"), { ph: "cloud_gateway_fiber", help: L("Le début commun de ses capteurs, sans « sensor. ».", "The common start of its sensors, without “sensor.”.") }), field("ha.aps", L("Noms d'entité des bornes", "Access point entity names"), { type: "list", help: L("Vide : recherche automatique.", "Blank: found automatically.") }), field("ha.wifi", L("Noms d'entité des réseaux Wi-Fi", "Wi-Fi network entity names"), { type: "list" })],
    info: i => L(`Home Assistant répond : ${num(i.clients)} appareils.`, `Home Assistant answers: ${num(i.clients)} devices.`) },
  mqtt: { name: "Home Assistant (MQTT)",
    about: () => L("Facultatif. Publie un appareil « NetStat Ubi » dans Home Assistant : note de sécurité, menaces, Internet, débits, DNS, dernière alerte. Les entités apparaissent seules. Home Assistant ne peut rien commander ici.", "Optional. Publishes a “NetStat Ubi” device in Home Assistant: security score, threats, Internet, rates, DNS, last alert. Entities appear by themselves. Home Assistant cannot control anything here."),
    help: () => [h("ol.steps", h("li", L("Il faut le courtier Mosquitto et l'intégration MQTT dans Home Assistant.", "You need the Mosquitto broker and the MQTT integration in Home Assistant.")),
      h("li", L("Créez un compte réservé à NetStat Ubi : un utilisateur Home Assistant sans droit d'administration, ou un accès dans la configuration de Mosquitto.", "Create an account only for NetStat Ubi: a Home Assistant user without administrator rights, or a login in the Mosquitto configuration.")),
      h("li", L("Reportez ici l'adresse et ce compte, puis testez. Le test se connecte sans rien publier.", "Enter the address and this account here, then test. The test connects without publishing anything."))),
      h("p.hint", L("La présence d'un appareil se publie au choix, depuis sa fiche. Une règle d'alerte éteinte n'envoie pas d'événement. Les noms suivent la langue des alertes. Tout compte autorisé à lire le courtier peut voir ces valeurs.", "A device's presence is published only if you choose so, from its details. An alert rule that is off sends no event. Names follow the alert language. Any account allowed to read the broker can see these values.")),
      h("p.hint", L("« Ne plus utiliser » retire les entités de Home Assistant.", "“Stop using” removes the entities from Home Assistant."))],
    fields: () => [field("mqtt.host", L("Adresse du courtier", "Broker address"), { ph: "192.168.1.3", max: 120, help: L("Sans http:// ni port.", "Without http:// or port.") }), field("mqtt.port", "Port", { type: "number", min: 1, max: 65535, help: L("1883 en général, 8883 avec le chiffrement.", "Usually 1883, or 8883 with encryption.") }),
      field("mqtt.tls", L("Connexion chiffrée (TLS)", "Encrypted connection (TLS)"), { type: "switch", help: L("Sans elle, le mot de passe circule en clair sur votre réseau.", "Without it, the password travels unencrypted on your network.") }),
      field("mqtt.user", L("Identifiant", "User name"), { type: "secret" }), field("mqtt.password", L("Mot de passe", "Password"), { type: "secret" })],
    info: () => L("Le courtier accepte la connexion.", "The broker accepts the connection.") },
  proxmox: { name: "Proxmox",
    about: () => L("Facultatif. Montre vos nœuds, machines virtuelles, conteneurs, stockages et sauvegardes, et les rattache à vos appareils. Rien n'est modifié dans Proxmox.", "Optional. Shows your nodes, virtual machines, containers, storage and backups, and links them to your devices. Nothing is changed in Proxmox."),
    help: () => h("ol.steps", h("li", L("Dans Proxmox : Centre de données, Permissions, Jetons d'API, Ajouter.", "In Proxmox: Datacenter, Permissions, API Tokens, Add.")), h("li", L("Dans Permissions, Ajouter, Permission de jeton : chemin /, rôle PVEAuditor (lecture seule).", "In Permissions, Add, API Token Permission: path /, role PVEAuditor (read only).")), h("li", L("Collez ici l'identifiant et le secret, sous la forme utilisateur@pam!nom=secret.", "Paste the identifier and the secret here, as user@pam!name=secret."))),
    info: i => L(`Proxmox répond : ${num(i.nodes)} nœud(s), ${num(i.guests)} machine(s).`, `Proxmox answers: ${num(i.nodes)} node(s), ${num(i.guests)} guest(s).`) },
  npm: { name: "Nginx Proxy Manager",
    about: () => L("Facultatif. Montre vos domaines, leur destination et leurs certificats. Fonctionne avec NPM et NPMplus, reconnus automatiquement. Vous pouvez aussi suspendre et réactiver un domaine depuis la page Services.", "Optional. Shows your hosts, where they lead and their certificates. Works with NPM and NPMplus, detected automatically. You can also suspend and resume a host from the Services page."),
    help: () => h("p.hint", L("Conseil : créez un utilisateur dédié, sans double authentification, avec le droit Voir seulement sur les hôtes proxy et les certificats, et la visibilité sur tous les éléments. Pour suspendre un domaine depuis NetStat Ubi, il lui faut le droit Gérer sur les hôtes.", "Tip: create a dedicated user, without two-factor sign-in, with View only rights on proxy hosts and certificates, and visibility on all items. To suspend a host from NetStat Ubi, it needs Manage rights on hosts.")),
    fields: () => [field("npm.url", L("Adresse de l'administration", "Admin address"), { ph: "http://192.168.1.6:81", url: "http://" }), field("npm.user", L("Adresse e-mail du compte", "Account email")), field("npm.password", L("Mot de passe", "Password"), { type: "secret" })],
    info: i => L(`${i.plus ? "NPMplus" : "NPM"} répond : ${num(i.hosts)} domaine(s).`, `${i.plus ? "NPMplus" : "NPM"} answers: ${num(i.hosts)} host(s).`) },
  frp: { name: "FRP",
    about: () => L("Facultatif. Montre vos tunnels FRP, leur état et leur trafic, depuis le tableau de bord du serveur (frps) ou du client (frpc). Rien n'est modifié.", "Optional. Shows your FRP tunnels, their state and traffic, from the dashboard of the server (frps) or the client (frpc). Nothing is changed."),
    help: () => h("p.hint", L("Le tableau de bord s'active dans le fichier de configuration de FRP avec webServer.addr, webServer.port, webServer.user et webServer.password.", "The dashboard is enabled in the FRP configuration file with webServer.addr, webServer.port, webServer.user and webServer.password.")),
    fields: () => [field("frp.url", L("Adresse du tableau de bord", "Dashboard address"), { ph: "http://192.168.1.7:7500", url: "http://" }), field("frp.user", L("Utilisateur", "User")), field("frp.password", L("Mot de passe", "Password"), { type: "secret" })],
    info: i => L(`FRP répond : ${num(i.proxies)} tunnel(s).`, `FRP answers: ${num(i.proxies)} tunnel(s).`) },
  portainer: { name: "Portainer",
    about: () => L("Facultatif. Montre vos conteneurs Docker, leur état et leurs ports publiés, avec un lien pour les ouvrir, les mises à jour d'images et les journaux. Démarrer, arrêter ou redémarrer se fait sur votre clic, avec le code des actions.", "Optional. Shows your Docker containers, their state and published ports, with a link to open them, image updates and logs. Starting, stopping or restarting happens on your click, with the actions code."),
    help: () => h("p.hint", L("Dans Portainer, ouvrez Mon compte puis Jetons d'accès pour créer un jeton. Un jeton a les droits de son compte : un utilisateur dédié, limité aux environnements à montrer, est préférable.", "In Portainer, open My account then Access tokens to create a token. A token has the rights of its account: a dedicated user, limited to the environments to show, is preferable.")),
    fields: () => [field("portainer.url", L("Adresse de Portainer", "Portainer address"), { ph: "https://192.168.1.8:9443", url: "https://" }), field("portainer.key", L("Jeton d'accès", "Access token"), { type: "secret" }),
      field("portainer.updates", L("Chercher les mises à jour d'images", "Look for image updates"), { type: "switch", help: L("Portainer demande aux registres, deux fois par jour au plus par image.", "Portainer asks the registries, at most twice a day per image.") })],
    info: i => L(`Portainer répond : ${num(i.envs)} environnement(s), ${num(i.containers)} conteneur(s).`, `Portainer answers: ${num(i.envs)} environment(s), ${num(i.containers)} container(s).`) },
  kuma: { name: "Uptime Kuma",
    about: () => L("Facultatif. Affiche l'état de vos sondes Uptime Kuma dans la page Surveillance. Les sondes se créent toujours dans Uptime Kuma ; la surveillance intégrée fonctionne sans lui.", "Optional. Shows your Uptime Kuma monitors in the Monitoring page. Monitors are still created in Uptime Kuma; built-in monitoring works without it."),
    help: () => h("p.hint", L("La clé se crée dans Uptime Kuma 1.21 ou plus récent : Paramètres, Clés API. Attention : dès la première clé, Uptime Kuma n'accepte plus l'identifiant et le mot de passe sur sa page /metrics.", "The key is created in Uptime Kuma 1.21 or later: Settings, API Keys. Note: from the first key on, Uptime Kuma no longer accepts the username and password on its /metrics page.")),
    fields: () => [field("kuma.url", L("Adresse d'Uptime Kuma", "Uptime Kuma address"), { ph: "http://192.168.1.7:3001", url: "http://" }), field("kuma.key", L("Clé API", "API key"), { type: "secret" }),
      field("kuma.page", L("Page de statut (facultatif)", "Status page (optional)"), { ph: "http://192.168.1.7:3001/status/maison", help: L("Collez l'adresse d'une page de statut publiée : les groupes, les barres et la disponibilité seront les mêmes que sur le site. Elle suffit, même sans clé ; la clé ajoute l'adresse et le certificat de chaque sonde.", "Paste the address of a published status page: groups, bars and uptime will match the site. It is enough even without a key; the key adds each monitor's address and certificate.") })],
    info: i => L(`Uptime Kuma répond : ${num(i.monitors)} sonde(s).`, `Uptime Kuma answers: ${num(i.monitors)} monitor(s).`) + (i.page ? " " + L("Page de statut : ", "Status page: ") + fault(i.page) : i.groups != null ? " " + L(`Page de statut lue : ${num(i.groups)} groupe(s).`, `Status page read: ${num(i.groups)} group(s).`) : "") },
};
/** Réglage d'une source, partagé avec l'assistant : essaie d'abord, enregistre si la source répond. */
export function source(name, done, url) {
  const X = SRC[name], fields = X.fields(), suggest = u => { if (u && !fields[0].e.value) fields[0].e.value = u; }, res = h("div.result", { "aria-live": "polite" }), state = h("p.state"), err = h("p.err", { role: "alert" });
  const go = h("button.pri", { type: "submit" }, icon("link"), L("Tester et relier", "Test and connect"));
  const write = async () => { await save(patch([...fields, { path: name + ".enabled", get: () => true }])); toast(L(`${X.name} est relié`, `${X.name} is connected`)); done?.(true); };
  const off = h("button", { type: "button", onclick: async () => { try { await save({ [name]: { enabled: false } }); toast(L(`${X.name} n'est plus interrogé`, `${X.name} is no longer queried`)); } catch (x) { toast(fault(x.code), "bad"); } } }, icon("close"), L("Ne plus utiliser", "Stop using"));
  const trust = h("button", { type: "button", onclick: async () => { try { await api("trust", { src: name }); toast(L("Nouveau certificat accepté", "New certificate trusted")); } catch (x) { toast(fault(x.code), "bad"); } } }, icon("lock"), L("Valider le nouveau certificat", "Trust the new certificate"));
  const el = h("form.set", { onsubmit: async e => {
    e.preventDefault(); go.disabled = true; blame(fields, {}, err);
    fill(res, h("p.wait", L("Essai en cours…", "Testing…")));
    try {
      const b = { src: name }; for (const f of fields) { const v = f.get(); if (typeof v === "string" || name === "mqtt") b[f.path.split(".")[1]] = v; }
      const r = await api("test", b);
      if (r.ok) { fill(res, h("p.good", icon("check"), X.info(r.info))); await write(); }
      else fill(res, h("p.bad", icon("warn"), fault(r.error)), !["missing", "secret"].includes(r.error) && h("button", { type: "button", onclick: () => write().catch(x => blame(fields, x, err)) }, L("Enregistrer quand même", "Save anyway")));
    } catch (x) { fill(res); blame(fields, x, err); }
    go.disabled = false;
  } }, h("p.about", X.about()), state, X.help?.(), fields.map(f => f.el), res, err, h("div.acts", go, trust, off));
  const draw = () => {
    const s = S.status?.sources[name] || S.status?.modules?.[name], used = S.conf[name].enabled;
    off.hidden = !used; trust.hidden = !used || s?.error !== "cert";
    state.className = "state " + (!used ? "" : s?.error ? "bad" : "good");
    fill(state, icon(!used ? "info" : s?.error ? "warn" : "check"), !used ? L("Non relié", "Not connected") : s?.error ? fault(s.error) : L("Relié et à jour", "Connected and up to date"));
  };
  draw(); suggest(url);
  return { el, draw, suggest };
}

export function pveSheet(id, url) {
  const old = id && S.conf.proxmox[id], key = id || "p" + Date.now().toString(36), v = { ...PVE, ...(url && { url }), ...old };
  const f = (k, label, o) => field(`proxmox.${key}.${k}`, label, { ...o, value: v[k] });
  const F = {
    url: f("url", L("Adresse de Proxmox", "Proxmox address"), { ph: "https://192.168.1.5:8006", url: "https://" }),
    name: f("name", L("Nom affiché", "Displayed name"), { max: 60, help: L("Facultatif : sinon, l'adresse.", "Optional: otherwise the address.") }),
    token: f("token", L("Jeton d'API", "API token"), { type: "secret" }),
    enabled: f("enabled", L("Lire ce serveur", "Read this server"), { type: "switch" }),
  };
  const all = Object.values(F), res = h("div.result", { "aria-live": "polite" }), err = h("p.err", { role: "alert" });
  const store = async () => { await save(patch(all)); toast(L("Serveur enregistré", "Server saved")); d.close(); };
  const oops = x => { fill(res); blame(all, x.field ? { code: x.code, field: `proxmox.${key}.${x.field.split(".").pop()}` } : x, err); };
  const test = h("button.pri", { type: "submit" }, icon("link"), L("Tester et enregistrer", "Test and save"));
  const el = h("form.set.tform", { onsubmit: async e => {
    e.preventDefault(); test.disabled = true; blame(all, {}, err); fill(res, h("p.wait", L("Essai en cours…", "Testing…")));
    try {
      const r = await api("test", { src: "proxmox", ...(old && { id }), url: F.url.get(), token: F.token.get() });
      if (r.ok) await store();
      else fill(res, h("p.bad", icon("warn"), fault(r.error)), !["missing", "secret"].includes(r.error) && h("button", { type: "button", onclick: () => store().catch(oops) }, L("Enregistrer quand même", "Save anyway")));
    } catch (x) { oops(x); }
    test.disabled = false;
  } }, SRC.proxmox.help(), all.map(x => x.el), res, err, h("div.acts", test, old && h("button.danger", { type: "button", onclick: () => { d.close(); ask(L("Retirer ce serveur ?", "Remove this server?"), L("Ses réglages sont effacés de NetStat Ubi. Rien ne change dans Proxmox.", "Its settings are erased from NetStat Ubi. Nothing changes in Proxmox."), L("Retirer", "Remove"), () => save({ proxmox: { [id]: null } })); } }, L("Retirer", "Remove"))));
  const d = dialog(old ? L("Modifier le serveur Proxmox", "Edit the Proxmox server") : L("Ajouter un serveur Proxmox", "Add a Proxmox server"), el);
}

/** Plusieurs serveurs Proxmox, chacun testé avant d'être enregistré. */
export function proxmoxes() {
  const box = h("div.swl");
  let last;
  const draw = () => {
    const list = Object.entries(S.conf.proxmox || {}), st = S.status?.modules?.proxmox || {}, k = JSON.stringify([list, Object.entries(st).map(([i, x]) => [i, x.error])]);
    if (k === last) return; last = k;
    fill(box, list.length ? list.map(([id, c]) => {
      const x = st[id] || {}, [cls, txt] = !c.enabled ? ["", L("En pause", "Paused")] : x.error ? ["bad", fault(x.error)] : ["good", L("Relié et à jour", "Connected and up to date")];
      return h("button", { type: "button", onclick: () => pveSheet(id) }, icon("d-server"), h("span", h("b", c.name || c.url), h("small", `${c.url}. ${txt}`)), cls && h("i.dot." + cls));
    }) : h("p.about", SRC.proxmox.about()));
  };
  const el = h("div", h("div.set",
    h("p.about", SRC.proxmox.about()), box,
    h("div.acts", h("button.pri", { type: "button", onclick: () => pveSheet() }, icon("plus"), L("Ajouter un serveur", "Add a server"))),
    h("details", h("summary", L("Créer le jeton d'API", "Create the API token")), SRC.proxmox.help())));
  draw();
  return { el, draw };
}

/** Le lecteur à installer : le programme officiel de Prometheus, ouvert seulement à NetStat Ubi. */
const reader = () => h("div.steps2",
  h("p", h("b", "Windows. "), L("Installez windows_exporter, qui répond sur le port 9182. Dans un terminal ouvert en administrateur :", "Install windows_exporter, which answers on port 9182. In a terminal opened as administrator:")),
  h("pre", "winget install Prometheus.WindowsExporter"),
  h("p.hint", L("Puis autorisez le port dans le pare-feu de Windows, pour NetStat Ubi seulement :", "Then open the port in the Windows firewall, for NetStat Ubi only:")),
  h("pre", `New-NetFirewallRule -DisplayName "windows_exporter" -Direction Inbound -Protocol TCP -LocalPort 9182 -RemoteAddress ${/^[\d.]+$/.test(location.hostname) ? location.hostname : L("ADRESSE_DE_NETSTAT", "NETSTAT_ADDRESS")} -Action Allow`),
  h("p", h("b", "Linux. "), L("Installez node_exporter, qui répond sur le port 9100. Sur Debian et Ubuntu :", "Install node_exporter, which answers on port 9100. On Debian and Ubuntu:")),
  h("pre", "sudo apt install prometheus-node-exporter"),
  h("p.hint", L("Ces lecteurs ne demandent pas de mot de passe : ne les ouvrez jamais sur Internet.", "These readers ask for no password: never open them to the Internet.")));

const PCS = () => L("Facultatif. Montre le système, le processeur, la mémoire et les disques de vos PC et serveurs, dans la fiche de chaque appareil. NetStat Ubi ne fait que lire.", "Optional. Shows the system, CPU, memory and disks of your PCs and servers, in each device's sheet. NetStat Ubi only reads.");

export function pcSheet(id, url, name) {
  const old = id && S.conf.machines?.[id], key = id || "m" + Date.now().toString(36), v = { ...PC, ...(url && { url }), ...(name && { name }), ...old };
  const f = (k, label, o) => field(`machines.${key}.${k}`, label, { ...o, value: v[k] });
  const F = {
    url: f("url", L("Adresse du lecteur", "Reader address"), { ph: "http://192.168.1.20:9182", url: "http://", help: L("9182 pour Windows, 9100 pour Linux.", "9182 for Windows, 9100 for Linux.") }),
    name: f("name", L("Nom affiché", "Displayed name"), { max: 60, help: L("Facultatif : sinon, le nom donné par la machine.", "Optional: otherwise the name the machine gives.") }),
    enabled: f("enabled", L("Lire cette machine", "Read this machine"), { type: "switch" }),
  };
  const all = Object.values(F), res = h("div.result", { "aria-live": "polite" }), err = h("p.err", { role: "alert" });
  const store = async () => { await save(patch(all)); toast(L("Machine enregistrée", "Machine saved")); d.close(); };
  const oops = x => { fill(res); blame(all, x.field ? { code: x.code, field: `machines.${key}.${x.field.split(".").pop()}` } : x, err); };
  const test = h("button.pri", { type: "submit" }, icon("link"), L("Tester et enregistrer", "Test and save"));
  const el = h("form.set.tform", { onsubmit: async e => {
    e.preventDefault(); test.disabled = true; blame(all, {}, err); fill(res, h("p.wait", L("Essai en cours…", "Testing…")));
    try {
      const r = await api("test", { src: "machines", ...(old && { id }), url: F.url.get() });
      if (r.ok) await store();
      else fill(res, h("p.bad", icon("warn"), fault(r.error)), r.error !== "missing" && h("button", { type: "button", onclick: () => store().catch(oops) }, L("Enregistrer quand même", "Save anyway")));
    } catch (x) { oops(x); }
    test.disabled = false;
  } }, all.map(x => x.el), h("details", { open: !old }, h("summary", L("Installer le lecteur sur la machine", "Install the reader on the machine")), reader()), res, err,
    h("div.acts", test, old && h("button.danger", { type: "button", onclick: () => { d.close(); ask(L("Retirer cette machine ?", "Remove this machine?"), L("Ses réglages sont effacés de NetStat Ubi. Le lecteur installé dessus reste en place.", "Its settings are erased from NetStat Ubi. The reader installed on it stays in place."), L("Retirer", "Remove"), () => save({ machines: { [id]: null } })); } }, L("Retirer", "Remove"))));
  const d = dialog(old ? L("Modifier la machine", "Edit the machine") : L("Ajouter un PC ou un serveur", "Add a PC or server"), el);
}

function machines() {
  const box = h("div.swl");
  let last;
  const draw = () => {
    const list = Object.entries(S.conf.machines || {}), st = S.status?.modules?.machines || {}, k = JSON.stringify([list, Object.entries(st).map(([i, x]) => [i, x.error])]);
    if (k === last) return; last = k;
    fill(box, list.map(([id, c]) => {
      const x = st[id] || {}, away = ["timeout", "refused", "unreachable", "down"].includes(x.error);
      const [cls, txt] = !c.enabled ? ["", L("En pause", "Paused")] : away ? ["none", L("Éteinte ou injoignable", "Off or unreachable")] : x.error ? ["bad", fault(x.error)] : ["good", L("Lue et à jour", "Read and up to date")];
      return h("button", { type: "button", onclick: () => pcSheet(id) }, icon("d-server"), h("span", h("b", c.name || c.url), h("small", `${c.url}. ${txt}`)), cls && h("i.dot." + cls));
    }));
  };
  const el = h("div", h("div.set", h("p.about", PCS()), box,
    h("div.acts", h("button.pri", { type: "button", onclick: () => pcSheet() }, icon("plus"), L("Ajouter un PC ou un serveur", "Add a PC or server"))),
    h("details", h("summary", L("Installer le lecteur sur la machine", "Install the reader on the machine")), reader())));
  draw();
  return { el, draw };
}

/** Entrée pour un autre outil (pare-feu, IDS, SIEM) : un jeton, montré une seule fois, et un exemple prêt à coller. */
function events() {
  const box = h("div"), live = h("div.result", { "aria-live": "polite" }), url = location.origin + "/api/events";
  let last;
  const copy = async (a, done) => { try { await navigator.clipboard.writeText(a.value); } catch { a.select(); if (!document.execCommand("copy")) return; } toast(done); };
  const set = async (e, on) => {
    e.currentTarget.disabled = true;
    try { const r = await api("events/key", { on }); await loadConf(); show(r.token); } catch (x) { toast(fault(x.code), "bad"); show(); }
  };
  const area = (t, value, rows, done) => { const a = h("textarea", { readonly: true, rows, value, spellcheck: "false", "aria-label": t }); return h("div.fld", h("span", t), a, h("div.acts", h("button", { type: "button", onclick: () => copy(a, done) }, L("Copier", "Copy")))); };
  const show = tok => {
    const on = S.conf.events.key;
    fill(box, tok && h("div", h("p.warn", icon("warn"), L("Copiez ce jeton maintenant : il ne sera plus affiché.", "Copy this token now: it will not be shown again.")),
      area(L("Jeton", "Token"), tok, 1, L("Jeton copié", "Token copied")),
      area(L("Essai depuis un terminal Linux ou macOS", "Try it from a Linux or macOS terminal"), `curl -X POST ${url} -H "Authorization: Bearer ${tok}" -d '{"src":"192.0.2.10","dst":"203.0.113.5","port":443,"proto":"tcp","action":"block"}'`, 4, L("Commande copiée", "Command copied"))),
      h("div.acts", h(on ? "button" : "button.pri", { type: "button", onclick: e => { if (!on || confirm(L("L'ancien jeton cessera aussitôt de fonctionner. Continuer ?", "The old token will stop working at once. Continue?"))) set(e, true); } }, on ? L("Changer le jeton", "Change the token") : L("Créer un jeton", "Create a token")),
        on && h("button.danger", { type: "button", onclick: e => { if (confirm(L("Les outils qui utilisent ce jeton ne pourront plus rien envoyer. Continuer ?", "Tools using this token will no longer be able to send. Continue?"))) set(e, false); } }, L("Couper la réception", "Turn input off"))));
  };
  const draw = () => {
    const y = S.status?.events, k = JSON.stringify([S.conf.events.key, y]); if (k === last) return; last = k;
    fill(live, !S.conf.events.key || !y ? null : y.last ? h("p.good", icon("check"), L(`${num(y.n)} événement(s) reçu(s) depuis le démarrage, le dernier à ${time(y.last)}.`, `${num(y.n)} event(s) received since startup, the last at ${time(y.last)}.`)) : h("p.hint", L("Rien reçu depuis le démarrage.", "Nothing received since startup.")),
      S.conf.events.key && y?.refused > 0 && h("p.warn", icon("warn"), L(`${num(y.refused)} entrée(s) illisible(s) : il faut au moins une adresse source et une adresse de destination.`, `${num(y.refused)} unreadable entry(ies): a source and a destination address are required.`)));
  };
  show(); draw();
  return { draw, el: h("div", h("p.about", L("Un autre outil (pare-feu, IDS, SIEM) peut envoyer ses connexions et ses alertes ici. Elles rejoignent le direct, la carte et les menaces. Le jeton permet d'envoyer, jamais de lire.", "Another tool (firewall, IDS, SIEM) can send its connections and alerts here. They join the live feed, the map and the threats. The token can send, never read.")),
    h("dl.addr", h("dt", L("Adresse", "Address")), h("dd", "POST " + url)), live, box,
    h("p.hint", L("Formats acceptés : JSON (un objet, une liste ou un objet par ligne), lignes de journal UniFi ou CEF. 1 Mo au plus par envoi.", "Accepted formats: JSON (one object, a list, or one object per line), UniFi or CEF log lines. 1 MB at most per request."))) };
}

/** Journal du pare-feu : où l'envoyer dans UniFi, et ce qui arrive vraiment. */
/** Ce que la passerelle journalise, vérifié à la demande ; `to` : destination du journal s'il n'est envoyé nulle part. */
function audit(to) {
  const out = h("div.result", { "aria-live": "polite" }), WHAT = {
    syslog: () => L("Envoi du journal", "Log sending"), default: () => L("Connexions refusées par défaut, entrantes comprises", "Connections refused by default, inbound included"), forward: n => n ? L(`Ouverture de port « ${n} »`, `Port opening “${n}”`) : L("Ouvertures de ports", "Port openings"),
    rule: n => L(`Règle « ${n} »`, `Rule “${n}”`), pair: n => L(`Trafic autorisé ${n}`, `Allowed traffic ${n}`), zones: () => L("Règles du pare-feu", "Firewall rules") };
  const STATE = { ok: ["good", "check", () => L("journalisé", "logged")], off: ["warn", "warn", () => L("non journalisé", "not logged")], missing: ["warn", "warn", () => L("aucune règle ne le journalise", "no rule logs it")], manual: ["hint", "info", () => L("à régler dans UniFi", "to be set in UniFi")],
    denied: ["warn", "warn", () => L("lecture refusée par la passerelle", "reading refused by the gateway")] };
  const DENIED = { part: () => L("La clé est acceptée, mais son compte UniFi n'a pas le droit de lire tout ce qui est marqué « refusée ». Créez la clé depuis un compte administrateur de la passerelle, puis relancez la vérification.", "The key is accepted, but its UniFi account may not read everything marked “refused”. Create the key from an administrator account on the gateway, then check again."),
    readonly: () => L("La clé vient d'un compte en lecture seule : NetStat peut vérifier, pas créer. Utilisez la clé d'un compte administrateur.", "The key belongs to a read-only account: NetStat can check, not create. Use an administrator account's key.") };
  const WHY = { nozones: () => L("pare-feu par zones absent", "no zone-based firewall"), paused: () => L("la règle de NetStat est suspendue", "NetStat's rule is paused"), locked: () => L("la passerelle refuse à NetStat de journaliser sa règle intégrée : cochez « Syslog Logging » dessus", "the gateway does not let NetStat log its built-in rule: tick “Syslog Logging” on it"), behind: () => L("des blocages y passent après toute règle ajoutée, NetStat n'en crée donc pas pour ne pas les contourner", "some blocks there come after any added rule, so NetStat adds none to avoid bypassing them") };
  const line = x => { const [cl, ic, t] = STATE[x.state]; return h("p." + cl, icon(ic), h("span", WHAT[x.k](x.name), L(" : ", ": "), WHY[x.why]?.() || t())); };
  const check = async () => {
    see.disabled = true; fill(out, h("p.wait", icon("info"), L("Lecture des règles de la passerelle…", "Reading the gateway's rules…")));
    try {
      const a = await api("logs");
      if (a.error) return fill(out, h("p.warn", icon("warn"), fault(a.error)));
      const bad = a.list.filter(x => x.state !== "ok"), good = a.list.filter(x => x.state === "ok");
      const make = h("button.pri", { type: "button", onclick: async () => {
        const args = a.server ? {} : to();
        if (!args) return;
        make.disabled = true;
        try { await (await import("../actions.js")).run("logs.set", args); } catch (x) { toast(fault(x.code), "bad"); }
        check();                                         // même refusée ou incomplète, l'action a pu en faire une partie
      } }, icon("in"), L("Activer et créer ce qui manque", "Turn on and create what is missing"));
      fill(out, a.server && h("p.hint", L(`Journal envoyé à ${a.server}`, `Log sent to ${a.server}`)), bad.length ? bad.map(line) : h("p.good", icon("check"), L("Tout est journalisé, en entrée comme en sortie.", "Everything is logged, inbound and outbound.")),
        good.length > 0 && h("details", h("summary", L(`${num(good.length)} déjà journalisés`, `${num(good.length)} already logged`)), good.map(line)),
        DENIED[a.denied] && h("p.warn", icon("warn"), h("span", DENIED[a.denied]())), a.last && h("p.hint", icon("info"), h("span", L("Réponse de la passerelle au dernier essai : ", "Gateway's answer to the last attempt: "), a.last)),
        a.n > 0 && !a.denied && h("div.acts", make));
    } catch (x) { fill(out, h("p.warn", icon("warn"), fault(x.code))); }
    finally { see.disabled = false; }
  };
  const see = h("button", { type: "button", onclick: check }, icon("check"), L("Vérifier les journaux", "Check the logging"));
  return h("section.set", h("h3", L("Tout est-il journalisé ?", "Is everything logged?")), h("p.about", L("NetStat lit vos règles et ouvertures de ports, sans rien changer, et signale celles dont le trafic n'arrive pas ici.", "NetStat reads your rules and port openings, without changing anything, and points out those whose traffic does not reach it.")),
    h("div.acts", see), out, h("p.hint", L("NetStat coche « Syslog Logging » sur vos règles et sur celles intégrées à UniFi, sans changer ce qui passe. Ce que la passerelle envoie elle-même est laissé de côté : son propre journal en fait partie, il se journaliserait sans fin.", "NetStat ticks “Syslog Logging” on your rules and on UniFi's built-in ones, without changing what gets through. What the gateway itself sends is left out: its own log is part of it and would log itself endlessly.")));
}
export function journal() {
  const live = h("div.result", { "aria-live": "polite" }), host = location.hostname;
  const f = [field("syslog.senders", L("Adresses autorisées à envoyer leur journal", "Addresses allowed to send their log"), { type: "list", ph: L("Vide : celle de la passerelle UniFi", "Blank: the UniFi gateway's address") })];
  const ip = h("input", { value: /^[\d.]+$/.test(host) ? host : "", placeholder: "192.168.1.10", required: true, spellcheck: "false", autocomplete: "off" }), port = h("input", { type: "number", min: 1, max: 65535, required: true, inputmode: "numeric", value: S.sysport }), go = h("button.pri", { type: "submit" }, icon("in"), L("Envoyer le journal à NetStat", "Send the log to NetStat"));
  const send = h("form.set", { onsubmit: async e => {
    e.preventDefault(); go.disabled = true;
    try { await (await import("../actions.js")).run("syslog.set", { ip: ip.value.trim(), port: +port.value }); } catch (x) { toast(fault(x.code), "bad"); }
    go.disabled = false;
  } }, h("div.two", h("label.fld", h("span", L("Adresse de NetStat", "NetStat address")), ip, h("small", L("Celle de la machine qui héberge cette page, vue depuis la passerelle.", "The address of the machine hosting this page, as the gateway sees it."))), h("label.fld", h("span", L("Port UDP publié", "Published UDP port")), port)),
    h("div.acts", go), h("p.hint", L("Vous verrez l'ancien et le nouveau réglage avant de confirmer, et pourrez revenir en arrière.", "You will see the old and new settings before confirming, and can go back.")));
  let last;
  const draw = () => {
    const y = S.status?.syslog, k = JSON.stringify([y?.on, y?.heard, y?.firewall, y?.rejected, y?.skew, y?.dropped]); if (k === last) return; last = k;
    fill(live, !y ? null : y.firewall ? h("p.good", icon("check"), L("Les connexions du pare-feu arrivent.", "Firewall connections are coming in.")) : y.heard ? h("p.warn", icon("warn"), L("Le journal arrive, mais sans connexion du pare-feu. Activez Syslog Logging sur vos règles.", "The log is coming in, but with no firewall connection. Turn on Syslog Logging on your rules.")) : h("p.wait", icon("info"), y.on ? L("En attente du premier message…", "Waiting for the first message…") : L("Reliez d'abord la passerelle, ou indiquez l'adresse qui envoie le journal.", "Connect the gateway first, or give the address that sends the log.")),
      y?.rejected && h("p.warn", icon("warn"), L(`${y.rejected} envoie un journal qui est refusé.`, `${y.rejected} sends a log that is refused.`), h("button", { type: "button", onclick: async () => { try { await save({ syslog: { senders: [...new Set([...S.conf.syslog.senders, y.rejected])] } }); f[0].e.value = S.conf.syslog.senders.join(", "); toast(L("Expéditeur accepté", "Sender accepted")); } catch (x) { toast(fault(x.code), "bad"); } } }, L("Accepter cet expéditeur", "Accept this sender"))),
      y?.skew && h("p.warn", icon("warn"), L("L'horloge de la passerelle est décalée : l'heure de réception est utilisée.", "The gateway clock is off: the time of reception is used.")),
      y?.dropped > 0 && h("p.warn", icon("warn"), L(`${num(y.dropped)} messages perdus : le journal arrive trop vite.`, `${num(y.dropped)} messages lost: the log comes in too fast.`)));
  };
  draw();
  const past = h("div");
  import("../actions.js").then(m => {
    const l = m.log(["syslog", "logs"]), un = m.watch(() => { if (!past.isConnected) { l.off(); un(); } });
    fill(past, h("h3", L("Changements faits d'ici", "Changes made from here")), l.el);
    return m.load();
  }).catch(() => {});                                   // passerelle pas encore reliée : l'historique reste vide
  return { draw, el: h("div", h("p.about", L("UniFi envoie chaque connexion autorisée ou bloquée à cette adresse, au moment où elle a lieu.", "UniFi sends each allowed or blocked connection to this address, as it happens.")),
    send, live, audit(() => ip.reportValidity() && port.reportValidity() && { ip: ip.value.trim(), port: +port.value }), past, h("details", h("summary", L("Le régler à la main dans UniFi", "Set it by hand in UniFi")), h("dl.addr", h("dt", L("Serveur", "Server")), h("dd", host), h("dt", "Port"), h("dd", S.sysport + " UDP")),
    h("ol.steps", h("li", L("Dans UniFi Network : Settings, CyberSecure, Traffic Logging. Pour Activity Logging, choisissez SIEM Server.", "In UniFi Network: Settings, CyberSecure, Traffic Logging. For Activity Logging, choose SIEM Server.")), h("li", L("Indiquez l'adresse et le port ci-dessus. Dans Contents, gardez Gateway, Security Detections et Firewall Default Policy.", "Enter the address and port above. In Contents, keep Gateway, Security Detections and Firewall Default Policy.")),
      h("li", L("Pour voir aussi les connexions autorisées, créez dans Policy Engine une règle Internal vers External, Allow, état New seulement, avec Syslog Logging coché.", "To see allowed connections too, create in Policy Engine an Internal to External rule, Allow, New state only, with Syslog Logging ticked.")), h("li", L("Cochez Syslog Logging sur chaque règle de blocage à suivre.", "Tick Syslog Logging on each blocking rule you want to follow.")),
      h("li.n2", L("Les noms de menus changent selon la version d'UniFi.", "Menu names vary with the UniFi version.")))), form(f)) };
}
export const langs = () => h("div.seg", { role: "group", "aria-label": L("Langue", "Language") }, [["fr", "Français"], ["en", "English"]].map(([k, n]) => h("button", { type: "button", lang: k, "aria-pressed": String(cur() === k), onclick: () => { localStorage.lang = k; pick(); dispatchEvent(new Event("lang")); } }, n)));
export const NAMES = { abysse: () => L("Abysse", "Abyss"), aurore: () => L("Aurore", "Aurora"), neon: () => L("Néon", "Neon"), braise: () => L("Braise", "Ember"), givre: () => L("Givre", "Frost"), prairie: () => L("Prairie", "Meadow") };
export const themes = (val, fn) => {
  const box = h("div.themes", { role: "group", "aria-label": L("Thème", "Theme") });
  const draw = v => fill(box, h("button.auto", { type: "button", "aria-pressed": String(!v), onclick: () => { fn(""); draw(""); } }, h("span.sw1"), L("Automatique", "Automatic")), theme.list.map(t => h("button", { type: "button", "data-theme": t, "aria-pressed": String(v === t), onclick: () => { fn(t); draw(t); } }, h("span.sw1", h("i.a"), h("i.b"), h("i.c"), h("i.d")), NAMES[t]())));
  draw(val); return box;
};
const shapes = () => seg([["", L("Automatique", "Automatic")], ["smooth", L("Lissée", "Smooth")], ["line", L("Droite", "Straight")], ["steps", L("Escalier", "Steps")], ["bars", L("Barres", "Bars")]], localStorage.shape || "", v => { v ? localStorage.shape = v : delete localStorage.shape; dispatchEvent(new Event("theme")); });
const row = (t, ...k) => h("div.row", h("div.rtx", t), k);

const SECTIONS = {
  look: [() => L("Apparence", "Appearance"), "star", () => ({ el: h("div.set", h("h3", L("Sur cet appareil", "On this device")), h("div.fld", h("span", L("Langue", "Language")), langs()), h("div.fld", h("span", L("Thème", "Theme")), themes(theme.own, t => theme.set(t))), h("div.fld", h("span", L("Forme des courbes", "Chart shape")), shapes(), h("p.hint", L("En automatique, chaque thème a la sienne. Les barres servent aux débits ; les courbes superposées restent des lignes.", "On automatic, each theme has its own. Bars are used for traffic; overlapping series stay as lines."))),
    h("h3", L("Pour tous les nouveaux écrans", "For every new screen")), form([field("lang", L("Langue", "Language"), { opts: [["auto", L("Celle du navigateur", "The browser's")], ["fr", "Français"], ["en", "English"]] }), field("theme", L("Thème", "Theme"), { opts: [["auto", L("Clair ou sombre selon l'appareil", "Light or dark, following the device")], ...theme.list.map(t => [t, NAMES[t]()])] })], () => theme.base(S.conf.theme))) })],
  unifi: [() => L("Passerelle UniFi", "UniFi gateway"), "network", () => source("unifi")],
  actions: [() => L("Actions UniFi", "UniFi actions"), "lock", () => actions()],
  switches: [() => L("Commutateurs", "Switches"), "d-network", () => switches()],
  log: [() => L("Journal du pare-feu", "Firewall log"), "wall", journal],
  events: [() => L("Réception par API", "API input"), "in", events],
  find: [() => L("Chercher des compléments", "Find extras"), "search", () => extras()],
  adguard: [() => "AdGuard Home", "dns", () => source("adguard")],
  ha: [() => "Home Assistant", "overview", () => source("ha")],
  mqtt: [() => "Home Assistant (MQTT)", "overview", () => source("mqtt")],
  proxmox: [() => "Proxmox", "d-server", () => proxmoxes()],
  machines: [() => L("PC et serveurs", "PCs and servers"), "d-server", machines],
  npm: [() => "Nginx Proxy Manager", "globe", () => source("npm")],
  portainer: [() => "Portainer", "d-server", () => source("portainer")],
  frp: [() => "FRP", "link", () => source("frp")],
  kuma: [() => "Uptime Kuma", "pulse", () => source("kuma")],
  outages: [() => L("Services en ligne", "Online services"), "globe", () => outages()],
  intel: [() => L("Listes de réputation", "Reputation lists"), "lock", () => intel()],
  packets: [() => L("Paquets", "Packets"), "packets", () => packets()],
  internet: [() => L("Accès Internet", "Internet connections"), "cable", () => {
    const w = S.net?.wans?.length ? S.net.wans : Object.keys(S.conf.wans).map(id => ({ id }));
    if (!w.length) return { el: h("p.empty", L("Les accès Internet apparaissent ici dès que la passerelle répond.", "Internet connections appear here as soon as the gateway answers.")) };
    const fs = w.map(x => [x, ["name", "down", "up", "iface"].map((k, i) => field(`wans.${x.id}.${k}`, [L("Nom", "Name"), L("Débit descendant", "Download speed"), L("Débit montant", "Upload speed"), L("Interface du journal", "Log interface")][i], i === 1 || i === 2 ? { type: "number", min: 0, max: 100000, unit: "Mbit/s", value: S.conf.wans[x.id]?.[k] ?? 0 } : { value: S.conf.wans[x.id]?.[k] ?? "", max: i ? 15 : 40, ph: i ? (x.ifaces || []).join(", ") || "eth0" : x.name || x.id }))]);
    return { el: h("div", h("p.about", L("Le débit de votre abonnement sert à situer le trafic. Laissez 0 si vous ne le connaissez pas. L'interface est trouvée toute seule ; ne la changez que si les connexions sont attribuées au mauvais accès.", "Your plan's speed puts traffic in context. Leave 0 if you don't know it. The interface is found automatically; change it only if connections are assigned to the wrong connection.")),
      form(fs.flatMap(x => x[1]).map((f, i) => i % 4 ? f : { ...f, el: h("div.wset", h("h3", { css: { "--c": wanColor(w[i / 4].id) } }, [w[i / 4].name || w[i / 4].id, w[i / 4].isp && w[i / 4].isp !== w[i / 4].name && ` (${w[i / 4].isp})`]), fs[i / 4][1].map(y => y.el)) }).map((f, i) => i % 4 ? { ...f, el: null } : f))) };
  }],
  alerts: [() => L("Alertes", "Alerts"), "alerts", () => {
    const fs = [], c = S.conf.alerts;
    const rules = Object.entries(S.rules).map(([k, r]) => {
      const [label, unit] = ruleName(k), o = { ...r, ...c.rules[k] }, sw = field(`alerts.rules.${k}.on`, label, { type: "switch", value: o.on }); fs.push(sw);
      const on = field(`alerts.rules.${k}.wall`, L("Plein écran", "Full screen"), { value: o.wall || "", opts: [["", L("Selon la gravité", "By severity")], ["yes", L("Toujours", "Always")], ["no", L("Jamais", "Never")]] }); fs.push(on);
      const cover = h("details.opicks.wsel", { open: !!o.wall }, h("summary", L("Sur les écrans d'affichage", "On display screens")), on.el);
      if (!unit) return h("div.rule", sw.el, cover);
      const n = field(`alerts.rules.${k}.value`, L("À partir de", "From"), { type: "number", min: 0, value: o.value, unit }); fs.push(n);
      return h("div.rule", sw.el, n.el, cover);
    });
    const cool = field("alerts.cooldown", L("Délai avant de répéter la même alerte", "Delay before repeating the same alert"), { type: "number", min: 1, max: 1440, unit: "min" }), snd = field("alerts.sound", L("Son dans la page", "Sound in the page"), { type: "switch", help: L("Un signal court quand une alerte s'ouvre et que la page est affichée.", "A short tone when an alert opens while the page is shown.") });
    const least = k => field(`alerts.channels.${k}.min`, L("À partir de la gravité", "From severity"), { opts: [["info", L("Toutes les alertes", "Every alert")], ["warn", L("Attention", "Warning")], ["bad", L("Grave", "Critical")]] });
    const trial = (k, ready, r) => { const t = h("button", { type: "button", hidden: !ready, onclick: async () => { t.disabled = true; try { const x = await api("test", { src: k }); text(r, x.ok ? L("Message envoyé", "Message sent") : fault(x.error)); } catch (x) { text(r, fault(x.code)); } t.disabled = false; } }, L("Envoyer un essai", "Send a test")); return t; };
    const said = () => h("span.n2", { "aria-live": "polite" });
    const tg = (() => {
      const o = c.channels.telegram, a = field("alerts.channels.telegram.on", "Telegram", { type: "switch" }), r = said(), l = h("div.acts");
      const tok = field("alerts.channels.telegram.token", L("Jeton du bot", "Bot token"), { type: "secret", help: L("Dans Telegram, écrivez /newbot à @BotFather : il donne le jeton. Enregistrez-le ici, puis envoyez un premier message à votre bot.", "In Telegram, send /newbot to @BotFather: it gives you the token. Save it here, then send a first message to your bot.") });
      const chat = field("alerts.channels.telegram.chat", L("Numéro de discussion", "Chat number"), { max: 40 }), m = least("telegram");
      const look = h("button", { type: "button", hidden: !o.token, onclick: async () => {
        look.disabled = true; l.replaceChildren(); text(r, "");
        try {
          const x = await api("chats", {});
          if (!x.ok) text(r, fault(x.error));
          else if (!x.chats.length) text(r, L("Aucun message reçu. Écrivez à votre bot dans Telegram, puis recommencez.", "No message received. Write to your bot in Telegram, then try again."));
          else {
            text(r, L("Choisissez votre discussion :", "Pick your chat:"));
            l.append(...x.chats.map(y => h("button", { type: "button", onclick: () => { chat.e.value = y.id; l.replaceChildren(); text(r, L(`${y.name} : enregistrez pour terminer.`, `${y.name}: save to finish.`)); } }, y.name)));
          }
        } catch (x) { text(r, fault(x.code)); }
        look.disabled = false;
      } }, L("Trouver ma discussion", "Find my chat"));
      fs.push(a, tok, chat, m); return h("div.rule", a.el, tok.el, chat.el, m.el, h("div.acts", look, trial("telegram", o.token && o.chat, r), r), l);
    })();
    const ch = [["ntfy", "ntfy", "https://ntfy.sh/mon-sujet"], ["discord", "Discord", "https://discord.com/api/webhooks/…"], ["webhook", L("Autre service (webhook)", "Other service (webhook)"), "https://…"]].map(([k, n, ph]) => {
      const a = field(`alerts.channels.${k}.on`, n, { type: "switch" }), u = field(`alerts.channels.${k}.url`, L("Adresse", "Address"), { type: "secret" }), m = least(k), r = said();
      if (!c.channels[k].url) u.e.placeholder = ph;
      fs.push(a, u, m); return h("div.rule", a.el, u.el, m.el, h("div.acts", trial(k, c.channels[k].url, r), r));
    });
    const hour = (p, l) => field(p, l, { type: "number", min: 0, max: 23, unit: "h" });
    const noise = field("alerts.noise", L("Scans bloqués venus d'Internet, page Menaces", "Blocked Internet scans, Threats page"), { opts: [["group", L("Regroupés", "Grouped")], ["list", L("Détaillés", "Detailed")], ["hide", L("Masqués", "Hidden")]], help: L("Les scans courants arrêtés par le pare-feu, ou limités aux ports que vous avez ouverts, ne sont jamais comptés comme des menaces.", "Common scans stopped by the firewall, or limited to the ports you opened, never count as threats.") });
    const group = field("alerts.group", L("Regrouper les alertes rapprochées", "Group alerts that come close together"), { type: "number", min: 0, max: 300, unit: "s", help: L("Attend ce délai pour réunir plusieurs alertes en un message. 0 : envoi immédiat. Le webhook reçoit toujours une alerte par envoi.", "Waits this long to put several alerts in one message. 0: send at once. The webhook always gets one alert per call.") });
    const calm = field("alerts.quiet.on", L("Heures calmes", "Quiet hours"), { type: "switch", help: L("Les alertes graves passent toujours. Les autres attendent la fin et arrivent ensemble ; un redémarrage de NetStat Ubi pendant ce temps les efface de l'envoi, pas de la page.", "Critical alerts always get through. The others wait until the end and arrive together; a restart of NetStat Ubi in the meantime drops the message, not the alerts in the page.") });
    const from = hour("alerts.quiet.from", L("De", "From")), to = hour("alerts.quiet.to", L("À", "To"));
    const week = field("alerts.weekly.on", L("Résumé de la semaine", "Weekly summary"), { type: "switch", help: L("Un message par semaine : alertes, note de sécurité, problèmes à traiter et menaces.", "One message a week: alerts, security score, issues to fix and threats.") });
    const days = [L("Lundi", "Monday"), L("Mardi", "Tuesday"), L("Mercredi", "Wednesday"), L("Jeudi", "Thursday"), L("Vendredi", "Friday"), L("Samedi", "Saturday"), L("Dimanche", "Sunday")];
    const day = field("alerts.weekly.day", L("Jour", "Day"), { opts: days.map((n, i) => [i, n]) }), at = hour("alerts.weekly.hour", L("Heure", "Time")), pick = day.get;
    day.get = () => +pick();
    const tongue = field("lang", L("Langue des messages", "Message language"), { value: S.conf.lang === "auto" ? cur() : S.conf.lang, opts: [["fr", "Français"], ["en", "English"]], help: L("Sert aussi de langue de départ aux appareils qui n'en ont pas choisi une.", "Also the starting language on devices that have not picked one.") });
    fs.push(noise, tongue, cool, snd, group, calm, from, to, week, day, at);
    const won = field("alerts.wall.on", L("Alerte plein écran", "Full-screen alert"), { type: "switch", help: L("Couvre les vues en mode écran mural. « J'ai vu » la retire de tous les écrans, l'alerte reste dans la liste.", "Covers the views in wall screen mode. “Acknowledge” removes it from every screen, the alert stays in the list.") });
    const wmin = field("alerts.wall.min", L("À partir de la gravité", "From severity"), { opts: [["bad", L("Grave", "Critical")], ["warn", L("Attention", "Warning")], ["info", L("Toutes les alertes", "Every alert")]] });
    const wsec = field("alerts.wall.secs", L("Durée d'affichage", "Time on screen"), { type: "number", min: 0, max: 3600, unit: "s", help: L("0 : jusqu'à la fin de l'alerte ou un appui sur « J'ai vu ».", "0: until the alert ends or someone presses “Acknowledge”.") });
    const wtry = h("button", { type: "button", onclick: () => sample(wmin.get()) }, icon("full"), L("Voir un essai ici", "Preview it here"));
    fs.push(won, wmin, wsec);
    const all = fs.map(f => ({ ...f, el: null }));
    all[0].el = [h("h3", L("Quand prévenir", "When to alert")), rules, h("h3", L("Comment prévenir", "How to alert")), h("p.about", L("Les alertes s'affichent toujours dans la page. Pour être prévenu ailleurs, reliez un service.", "Alerts always show in the page. To be told elsewhere, connect a service.")), snd.el, tg, ch, h("h3", L("Rythme des messages", "Message timing")), tongue.el, cool.el, group.el, noise.el, h("div.rule", calm.el, from.el, to.el), h("div.rule", week.el, day.el, at.el), h("h3", L("Écrans d'affichage", "Display screens")), won.el, wmin.el, wsec.el, h("div.acts", wtry)];
    return { el: form(all, () => go("alerts")) };
  }],
  data: [() => L("Rythme et historique", "Refresh and history"), "pulse" , () => {
    const used = h("p.state"), n = (p, l, min, max, unit, help) => field(p, l, { type: "number", min, max, unit, help });
    const geo = h("span.st"), get = h("button", { type: "button", onclick: async () => { get.disabled = true; try { const r = await api("geo", {}); r.ok ? toast(L("Pays installés", "Countries installed")) : toast(L("Téléchargement impossible. Vérifiez l'accès à Internet du serveur.", "Download failed. Check the server's Internet access."), "bad"); } catch (e) { toast(fault(e.code), "bad"); } get.disabled = false; } }, icon("globe"), L("Télécharger les pays", "Download countries"));
    const country = h("div.fld", h("h3", L("Pays des adresses", "Address countries")), geo, h("p.about", L("Fichier gratuit de db-ip.com, environ 4 Mo compressé. Il reste sur votre serveur : aucune adresse n'est envoyée.", "Free file from db-ip.com, about 4 MB compressed. It stays on your server: no address is sent out.")), h("div.acts", get), h("small", h("a", { href: "https://db-ip.com", target: "_blank", rel: "noreferrer" }, "IP Geolocation by DB-IP"), " (CC BY 4.0)"));
    return { draw: () => { const g = S.status?.geo; geo.className = "st " + (g ? "ok" : "idle"); text(geo, g ? L("Pays affichés", "Countries shown") : L("Pas encore installés", "Not installed yet")); text(used, S.slow?.used != null ? L(`Place utilisée : ${num(S.slow.used)} Mo`, `Space used: ${num(S.slow.used)} MB`) : ""); }, el: h("div", used, form([
      n("refresh.isp", L("Mesure des accès Internet", "Internet connection reading"), 1, 30, "s", L("Débit, ping et état, relevés à part et plus souvent.", "Traffic, ping and state, read separately and more often.")),
      n("refresh.ui", L("Mise à jour de la page", "Page update"), 1, 60, "s", L("1 s : les connexions défilent en direct.", "1 s: connections scroll live.")), n("refresh.unifi", L("Relevé de la passerelle", "Gateway reading"), 5, 300, "s", L("Un intervalle court charge davantage la passerelle.", "A short interval loads the gateway more.")), n("refresh.adguard", L("Relevé d'AdGuard Home", "AdGuard Home reading"), 2, 60, "s"),
      n("keep.hours", L("Garder les connexions pendant", "Keep connections for"), 1, 720, "h"), n("keep.mb", L("Place maximale sur le disque", "Maximum disk space"), 50, 20480, L("Mo", "MB"), L("Les plus anciennes sont effacées en premier.", "The oldest are erased first."))], connect), country) };
  }],
  views: [() => L("Vues enregistrées", "Saved views"), "live", () => {
    const box = h("div"), draw = () => fill(box, S.conf.views.length ? S.conf.views.map(v => row([h("a", { href: "/v/" + v.id }, v.name), h("small", describe(v.f), v.kiosk && L(", écran mural", ", wall screen"))], h("button.icon", { "aria-label": L("Modifier", "Edit") + " " + v.name, onclick: () => editView(v, draw) }, icon("edit")), h("button.icon", { "aria-label": L("Supprimer", "Delete") + " " + v.name, onclick: () => ask(L(`Supprimer la vue « ${v.name} » ?`, `Delete the view “${v.name}”?`), L("Son lien ne fonctionnera plus. L'historique n'est pas touché.", "Its link will stop working. The history is not affected."), L("Supprimer", "Delete"), async () => { await save({ views: S.conf.views.filter(x => x.id !== v.id) }); draw(); }) }, icon("trash")))) : h("p.empty", L("Aucune vue. Dans Direct, choisissez un filtre puis Enregistrer la vue : elle aura son propre lien.", "No view yet. In Live, choose a filter then Save view: it gets its own link.")));
    draw(); return { el: h("div", h("p.about", L("Chaque vue est un tableau de bord avec ses widgets, son filtre et son thème. Elle s'ouvre par son lien, sur un écran mural par exemple. Ouvrez-la puis « Personnaliser » pour déplacer et redimensionner les widgets.", "Each view is a dashboard with its own widgets, filter and theme. It opens from its link, on a wall screen for example. Open it, then “Customize” to move and resize widgets.")), box, h("div.acts", h("button.pri", { onclick: () => editView({ f: {} }, draw) }, icon("plus"), L("Nouvelle vue", "New view")))) };
  }],
  hidden: [() => L("Appareils masqués ou muets", "Hidden or muted devices"), "hide", () => {
    const box = h("div"), draw = () => { const l = Object.entries(S.conf.devices).filter(([, d]) => d.hidden || d.quiet); fill(box, l.length ? l.map(([id, d]) => row([d.name || S.net?.clients.find(c => c.id === id)?.name || nameOf(id) || id, h("small", d.hidden ? L("Masqué", "Hidden") : L("Muet dans le direct", "Muted in live"), ", ", id)], h("button", { onclick: async () => { try { await save({ devices: { [id]: { hidden: false, quiet: false } } }); draw(); } catch (x) { toast(fault(x.code), "bad"); } } }, icon("eye"), L("Afficher", "Show")))) : h("p.empty", L("Aucun appareil masqué. Pour en masquer un, ouvrez sa fiche dans Appareils.", "No hidden device. To hide one, open it in Devices."))); };
    draw(); return { el: h("div", h("p.about", L("Un appareil masqué disparaît des listes et du direct. Un appareil muet reste dans les listes, seules ses connexions quittent le direct. Tout reste enregistré.", "A hidden device leaves the lists and the live page. A muted device stays in the lists, only its connections leave the live page. Everything is still recorded.")), box) };
  }],
  access: [() => L("Accès à la page", "Page access"), "lock", () => {
    const pw = S.conf.auth.mode === "password", err = h("p.err", { role: "alert" }), P = (l, ac) => { const e = h("input", { type: "password", autocomplete: ac, required: true }); return [e, h("label.fld", h("span", l), e)]; };
    const [c, cl] = P(L("Mot de passe actuel", "Current password"), "current-password"), [n, nl] = P(L("Nouveau mot de passe (10 caractères au moins)", "New password (at least 10 characters)"), "new-password"); n.minLength = 10;
    const send = async b => { try { await api("access", b); toast(L("Accès modifié", "Access changed")); location.reload(); } catch (x) { text(err, fault(x.code)); } };
    return { el: h("div", h("p.state." + (pw ? "good" : "warn"), icon(pw ? "lock" : "warn"), pw ? L("Protégée par un mot de passe", "Protected by a password") : L("Ouverte à toute personne connectée à votre réseau", "Open to anyone connected to your network")),
      h("form.set", { onsubmit: e => { e.preventDefault(); send({ mode: "password", password: n.value, current: c.value }); } }, pw && cl, nl, err, h("div.acts", h("button.pri", { type: "submit" }, icon("lock"), pw ? L("Changer le mot de passe", "Change the password") : L("Protéger la page", "Protect the page")),
        pw && h("button", { type: "button", onclick: () => c.reportValidity() && ask(L("Ouvrir la page sans mot de passe ?", "Open the page without a password?"), L("Toute personne sur votre réseau pourra voir les connexions et changer les réglages.", "Anyone on your network will be able to see connections and change settings."), L("Retirer le mot de passe", "Remove the password"), () => send({ mode: "open", current: c.value })) }, L("Retirer le mot de passe", "Remove the password")),
        pw && h("button", { type: "button", onclick: () => api("logout", {}).then(() => location.reload()) }, L("Se déconnecter", "Sign out")))),
      h("h3", L("Noms d'hôte", "Host names")), h("p.about", L("La page s'ouvre toujours par son adresse IP. Ajoutez ici le nom utilisé derrière un proxy ou un DNS local.", "The page always opens by its IP address. Add here the name used behind a proxy or a local DNS.")), form([field("hosts", L("Noms autorisés", "Allowed names"), { type: "list", ph: "netstat.maison.lan" })])) };
  }],
  about: [() => L("À propos", "About"), "info", () => ({ el: h("div.aboutbox", h("img", { src: "/icon.svg", width: 72, height: 72, alt: "" }), h("div", h("h3", "NetStat Ubi " + S.boot.version), h("p", L("Vos données restent sur cette machine. La page n'appelle aucun service extérieur, sauf les alertes que vous reliez vous-même.", "Your data stays on this machine. The page calls no outside service, except the alerts you connect yourself.")), h("p.n2", L("Projet indépendant, sans lien avec Ubiquiti.", "Independent project, not affiliated with Ubiquiti.")))) })],
};
SECTIONS.data[1] = "settings";
/** Actions sur la passerelle : clé d'écriture, code, interrupteur. */
function actions() {
  const el = h("div"), draw = () => {
    const rights = h("p.state"), a = S.conf.actions, err = h("p.err", { role: "alert" }), c = h("input", { type: "password", autocomplete: "new-password", required: true, minlength: 6, maxlength: 64 });
    fill(el, h("p.about", L("Réserver une adresse, ouvrir un port, bloquer ou renommer un appareil, redémarrer un port alimenté, sans passer par UniFi. Tout le monde peut consulter ; agir demande le code.", "Reserve an address, open a port, block or rename a device, restart a powered port, without going through UniFi. Anyone can view; acting needs the code.")),
      h("h3", L("Code d'action", "Action code")), h("form.set", { onsubmit: async e => {
        e.preventDefault(); text(err, "");
        try { if (a.code && !await (await import("../actions.js")).unlocked()) return; await api("act/code", { code: c.value }); await loadConf(); toast(L("Code enregistré", "Code saved")); draw(); } catch (x) { text(err, x.code === "code" || x.code === "invalid" ? L("Code refusé : 6 à 64 caractères", "Code refused: 6 to 64 characters") : fault(x.code)); }
      } }, h("label.fld", h("span", a.code ? L("Nouveau code", "New code") : L("Choisir un code", "Choose a code")), c, h("small", L("Au moins 6 caractères. Il débloque les actions pendant 10 minutes, sur l'appareil où il est saisi.", "At least 6 characters. It unlocks actions for 10 minutes, on the device where it is entered."))), err,
        h("div.acts", h("button", { type: "submit" }, icon("lock"), a.code ? L("Changer le code", "Change the code") : L("Enregistrer le code", "Save the code")), a.code && h("button", { type: "button", onclick: () => ask(L("Code oublié ?", "Forgotten code?"), L("Le code et la clé réservée aux actions seront effacés. Pour agir de nouveau, il faudra ressaisir la clé UniFi et choisir un code.", "The code and the action key will be erased. To act again, the UniFi key must be entered again and a code chosen."), L("Effacer", "Erase"), async () => { await api("act/forget", {}); await loadConf(); draw(); }) }, L("Code oublié", "Forgotten code")))),
      h("h3", L("Autorisation", "Permission")), rights,
      form([field("actions.enabled", L("Autoriser les actions", "Allow actions"), { type: "switch", help: L("Éteint, NetStat Ubi ne fait que lire.", "Off, NetStat Ubi only reads.") })], draw),
      h("details", { open: a.key }, h("summary", L("Utiliser une autre clé pour agir (facultatif)", "Use another key to act (optional)")),
        h("p.about", L("Par défaut, la clé de la passerelle sert aussi à agir, si son compte en a le droit. Une clé à part permet de garder la première en lecture seule.", "By default, the gateway key is also used to act, if its account may. A separate key lets you keep the first one read-only.")),
        h("ol.steps", h("li", L("Dans UniFi, créez un administrateur local réservé à NetStat Ubi, avec le droit de modifier Network.", "In UniFi, create a local administrator just for NetStat Ubi, allowed to change Network.")), h("li", L("Avec ce compte, ouvrez Integrations et créez une clé d'API.", "With that account, open Integrations and create an API key.")), h("li", L("Collez-la ici. Elle reste sur le serveur et n'est jamais renvoyée au navigateur.", "Paste it here. It stays on the server and is never sent back to the browser."))),
        form([field("actions.key", L("Clé d'API d'écriture", "Write API key"), { type: "secret" })], draw)),
      location.protocol === "http:" && h("p.state.warn", icon("warn"), h("span", L("Cette page est en HTTP : le code circule en clair sur votre réseau local. Un accès HTTPS, par exemple derrière un reverse proxy, l'évite.", "This page uses HTTP: the code travels unencrypted on your local network. HTTPS access, for example behind a reverse proxy, avoids that."))),
      h("p.hint", L("Certaines actions passent par l'interface interne d'UniFi, qui peut changer lors d'une mise à jour. Une réponse inattendue bloque l'action, et un succès n'est affiché qu'après relecture de la passerelle.", "Some actions use UniFi's internal interface, which may change with an update. An unexpected answer blocks the action, and success is shown only after reading the gateway again.")));
    import("../actions.js").then(m => m.load()).then(({ act: { key, rights: r } }) => {
      rights.className = "state " + (!key || r === "no" ? "warn" : r === "yes" ? "good" : "");
      fill(rights, icon(!key || r === "no" ? "warn" : r === "yes" ? "check" : "info"), h("span", !key ? L("Aucune clé utilisable : saisissez celle de la passerelle dans « Passerelle UniFi ».", "No usable key: enter the gateway's in “UniFi gateway”.") : r === "no" ? L("D'après la passerelle, le compte de cette clé ne peut que lire. Donnez-lui le droit de modifier Network, ou utilisez une autre clé.", "According to the gateway, this key's account can only read. Allow it to change Network, or use another key.") : r === "yes" ? L("La clé actuelle peut agir : rien d'autre à créer.", "The current key can act: nothing else to create.") : L("La passerelle ne dit pas si cette clé peut agir. La première action le montrera, sans risque : un refus ne change rien.", "The gateway does not say whether this key can act. The first action will show it, safely: a refusal changes nothing.")));
    }).catch(() => { rights.hidden = true; });
  };
  draw();
  return { el };
}
/** Lecture des captures réseau : un interrupteur, et ce que le module montre. */
function packets() {
  const el = h("div"), draw = () => fill(el,
    h("p.about", L("Ouvrez un fichier Wireshark ou tcpdump, ou recevez une capture en direct d'un équipement : chaque paquet détaillé, les conversations et les points à regarder. L'analyse se fait ici, rien n'est envoyé ailleurs.", "Open a Wireshark or tcpdump file, or receive a live capture from a device: every packet in detail, the conversations and what to look at. The analysis stays here, nothing is sent elsewhere.")),
    form([field("packets.enabled", L("Activer le module Paquets", "Turn on the Packets module"), { type: "switch", help: L("Éteint, la page disparaît du menu et la capture ouverte est effacée.", "Off, the page leaves the menu and the open capture is erased.") })], draw),
    h("p.about", L("Une capture montre ce qui circule en clair, parfois des mots de passe. La page demande donc toujours le code d'action.", "A capture shows whatever travels unencrypted, sometimes passwords. The page therefore always asks for the action code.")),
    h("div.acts", !S.conf.actions?.code && h("a.btn", { href: "#/settings/actions" }, icon("lock"), L("Choisir le code d'action", "Choose the action code")), S.conf.packets?.enabled && h("a.btn", { href: "#/packets" }, icon("packets"), L("Ouvrir la page Paquets", "Open the Packets page"))));
  draw();
  return { el };
}
export function ask(title, body, yes, fn) {
  const err = h("p.err", { role: "alert" }), d = dialog(title, h("div", h("p", body), err, h("div.acts", h("button.danger", { onclick: async () => { try { await fn(); d.close(); } catch (x) { text(err, fault(x.code)); } } }, yes), h("button", { onclick: () => d.close() }, L("Annuler", "Cancel")))));
}
const go = id => { location.hash = "#/settings/" + id; dispatchEvent(new Event("hashchange")); };

export default function (root, _, id) {
  const cur = SECTIONS[id] ? id : "", X = SECTIONS[cur || "look"], sec = X[2](), nav = h("nav.subnav", { "aria-label": L("Réglages", "Settings") });
  const readers = () => Object.values(S.status?.switches || {}).filter(x => x.on);
  const dot = k => k === "machines" ? (Object.values(S.conf.machines || {}).some(p => p.enabled) ? "good" : "") : k === "proxmox" ? (!Object.values(S.conf.proxmox || {}).some(p => p.enabled) ? "" : Object.values(S.status?.modules?.proxmox || {}).some(x => x.error) ? "bad" : "good") : k === "switches" ? readers().some(x => x.error) ? "bad" : readers().length ? "good" : "" : k === "events" ? (S.conf.events.key ? "good" : "") : k === "log" ? S.status?.syslog.firewall ? "good" : S.status ? "warn" : "" : S.conf[k]?.enabled ? (S.status?.sources[k] || S.status?.modules?.[k])?.error ? "bad" : "good" : "";
  let last;
  const draw = () => {
    sec.draw?.();
    const k = Object.keys(SECTIONS).map(dot).join(); if (k === last) return; last = k;
    fill(nav, Object.entries(SECTIONS).map(([k, [n, i]]) => h("a", { href: "#/settings/" + k, "aria-current": (cur || "look") === k && "page" }, icon(i), h("span", n()), dot(k) && h("i.dot." + dot(k)))), h("a", { href: "#/logs" }, icon("logs"), h("span", "Logs")));
  };
  fill(root, h("header.head", h("h1", L("Réglages", "Settings"))), h("div.settings" + (cur ? ".deep" : ""), nav, h("section.panel", h("a.back", { href: "#/settings" }, L("Tous les réglages", "All settings")), h("h2", X[0]()), S.errors?.length > 0 && h("p.warn", icon("warn"), L("Certains réglages illisibles ont été remis à leur valeur d'origine.", "Some unreadable settings were reset to their defaults.")), sec.el)));
  draw();
  return on("status slow net conf", draw);
}
