import { h, icon, fill, text, toast, dialog } from "../dom.js";
import { S, on, api, save, connect, loadConf, nameOf, wanColor } from "../state.js";
import { L, num, ago, cur, fault, ruleName, pick } from "../i18n.js";
import { editView } from "./live.js";
import { describe } from "./view.js";
import { switches } from "../switches.js";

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
function form(fields, after, extra) {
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

const SRC = {
  unifi: { name: "UniFi", site: "https://192.168.1.1", scheme: "https://", secret: "key",
    about: () => L("La passerelle donne directement les appareils, les accès Internet, les bornes, les switchs et leurs débits. Rien d'autre n'est nécessaire.", "The gateway gives devices, Internet connections, access points, switches and their traffic directly. Nothing else is needed."),
    help: () => h("ol.steps", h("li", L("Ouvrez UniFi Network, puis Integrations.", "Open UniFi Network, then Integrations.")), h("li", L("Choisissez Create New API Key et donnez-lui un nom, par exemple NetStat Ubi.", "Choose Create New API Key and name it, for example NetStat Ubi.")), h("li", L("Copiez la clé : UniFi ne la montre qu'une fois.", "Copy the key: UniFi shows it only once.")), h("li", L("La clé a les droits du compte qui la crée. Un administrateur en lecture seule suffit.", "The key has the rights of the account that creates it. A view-only administrator is enough."))),
    fields: () => [field("unifi.url", L("Adresse de la passerelle", "Gateway address"), { ph: "https://192.168.1.1", url: "https://" }), field("unifi.key", L("Clé d'API", "API key"), { type: "secret" }), field("unifi.site", L("Site", "Site"), { ph: "default", help: L("« default », sauf si vous gérez plusieurs sites.", "“default” unless you manage several sites.") })],
    info: i => L(`${i.model || i.name || "UniFi"} répond : ${num(i.clients)} appareils, ${num(i.wans)} accès Internet, ${num(i.aps)} borne(s).`, `${i.model || i.name || "UniFi"} answers: ${num(i.clients)} devices, ${num(i.wans)} Internet connection(s), ${num(i.aps)} access point(s).`) },
  adguard: { name: "AdGuard Home",
    about: () => L("Facultatif. Ajoute les requêtes DNS de chaque appareil, et celles que vos listes refusent.", "Optional. Adds the DNS queries of each device, and those your lists refuse."),
    fields: () => [field("adguard.url", L("Adresse d'AdGuard Home", "AdGuard Home address"), { ph: "http://192.168.1.2", url: "http://" }), field("adguard.user", L("Utilisateur", "User")), field("adguard.password", L("Mot de passe", "Password"), { type: "secret" })],
    info: i => `AdGuard Home ${i.version} ` + (i.running ? L("répond, la protection est active.", "answers, protection is on.") : L("répond, mais sa protection est coupée.", "answers, but its protection is off.")) },
  ha: { name: "Home Assistant",
    about: () => L("Facultatif. Sert de secours si vous ne pouvez pas créer de clé UniFi. Moins complet que la liaison directe, et ignoré quand elle fonctionne.", "Optional. A fallback if you cannot create a UniFi key. Less complete than the direct link, and ignored while that works."),
    fields: () => [field("ha.url", L("Adresse de Home Assistant", "Home Assistant address"), { ph: "http://192.168.1.3:8123", url: "http://" }), field("ha.token", L("Jeton d'accès longue durée", "Long-lived access token"), { type: "secret", help: L("Dans Home Assistant : votre profil, Sécurité.", "In Home Assistant: your profile, Security.") }), field("ha.gateway", L("Nom d'entité de la passerelle", "Gateway entity name"), { ph: "cloud_gateway_fiber", help: L("Le début commun de ses capteurs, sans « sensor. ».", "The common start of its sensors, without “sensor.”.") }), field("ha.aps", L("Noms d'entité des bornes", "Access point entity names"), { type: "list", help: L("Vide : recherche automatique.", "Blank: found automatically.") }), field("ha.wifi", L("Noms d'entité des réseaux Wi-Fi", "Wi-Fi network entity names"), { type: "list" })],
    info: i => L(`Home Assistant répond : ${num(i.clients)} appareils.`, `Home Assistant answers: ${num(i.clients)} devices.`) },
  proxmox: { name: "Proxmox",
    about: () => L("Facultatif. Montre vos nœuds, machines virtuelles, conteneurs, stockages et sauvegardes, et les rattache à vos appareils. Rien n'est modifié dans Proxmox.", "Optional. Shows your nodes, virtual machines, containers, storage and backups, and links them to your devices. Nothing is changed in Proxmox."),
    help: () => h("ol.steps", h("li", L("Dans Proxmox : Centre de données, Permissions, Jetons d'API, Ajouter.", "In Proxmox: Datacenter, Permissions, API Tokens, Add.")), h("li", L("Dans Permissions, Ajouter, Permission de jeton : chemin /, rôle PVEAuditor (lecture seule).", "In Permissions, Add, API Token Permission: path /, role PVEAuditor (read only).")), h("li", L("Collez ici l'identifiant et le secret, sous la forme utilisateur@pam!nom=secret.", "Paste the identifier and the secret here, as user@pam!name=secret."))),
    fields: () => [field("proxmox.url", L("Adresse de Proxmox", "Proxmox address"), { ph: "https://192.168.1.5:8006", url: "https://" }), field("proxmox.token", L("Jeton d'API", "API token"), { type: "secret" })],
    info: i => L(`Proxmox répond : ${num(i.nodes)} nœud(s), ${num(i.guests)} machine(s).`, `Proxmox answers: ${num(i.nodes)} node(s), ${num(i.guests)} guest(s).`) },
  npm: { name: "Nginx Proxy Manager",
    about: () => L("Facultatif. Montre vos domaines, leur destination et leurs certificats. Fonctionne avec NPM et NPMplus, reconnus automatiquement. Rien n'est modifié.", "Optional. Shows your hosts, where they lead and their certificates. Works with NPM and NPMplus, detected automatically. Nothing is changed."),
    help: () => h("p.hint", L("Conseil : créez un utilisateur dédié, sans double authentification, avec le droit Voir seulement sur les hôtes proxy et les certificats, et la visibilité sur tous les éléments.", "Tip: create a dedicated user, without two-factor sign-in, with View only rights on proxy hosts and certificates, and visibility on all items.")),
    fields: () => [field("npm.url", L("Adresse de l'administration", "Admin address"), { ph: "http://192.168.1.6:81", url: "http://" }), field("npm.user", L("Adresse e-mail du compte", "Account email")), field("npm.password", L("Mot de passe", "Password"), { type: "secret" })],
    info: i => L(`${i.plus ? "NPMplus" : "NPM"} répond : ${num(i.hosts)} domaine(s).`, `${i.plus ? "NPMplus" : "NPM"} answers: ${num(i.hosts)} host(s).`) },
  kuma: { name: "Uptime Kuma",
    about: () => L("Facultatif. Affiche l'état de vos sondes Uptime Kuma dans la page Surveillance. Les sondes se créent toujours dans Uptime Kuma ; la surveillance intégrée fonctionne sans lui.", "Optional. Shows your Uptime Kuma monitors in the Monitoring page. Monitors are still created in Uptime Kuma; built-in monitoring works without it."),
    help: () => h("p.hint", L("La clé se crée dans Uptime Kuma 1.21 ou plus récent : Paramètres, Clés API. Attention : dès la première clé, Uptime Kuma n'accepte plus l'identifiant et le mot de passe sur sa page /metrics.", "The key is created in Uptime Kuma 1.21 or later: Settings, API Keys. Note: from the first key on, Uptime Kuma no longer accepts the username and password on its /metrics page.")),
    fields: () => [field("kuma.url", L("Adresse d'Uptime Kuma", "Uptime Kuma address"), { ph: "http://192.168.1.7:3001", url: "http://" }), field("kuma.key", L("Clé API", "API key"), { type: "secret" })],
    info: i => L(`Uptime Kuma répond : ${num(i.monitors)} sonde(s).`, `Uptime Kuma answers: ${num(i.monitors)} monitor(s).`) },
};
/** Réglage d'une source, partagé avec l'assistant : essaie d'abord, enregistre si la source répond. */
export function source(name, done) {
  const X = SRC[name], fields = X.fields(), res = h("div.result", { "aria-live": "polite" }), state = h("p.state"), err = h("p.err", { role: "alert" });
  const go = h("button.pri", { type: "submit" }, icon("link"), L("Tester et relier", "Test and connect"));
  const write = async () => { await save(patch([...fields, { path: name + ".enabled", get: () => true }])); toast(L(`${X.name} est relié`, `${X.name} is connected`)); done?.(true); };
  const off = h("button", { type: "button", onclick: async () => { try { await save({ [name]: { enabled: false } }); toast(L(`${X.name} n'est plus interrogé`, `${X.name} is no longer queried`)); } catch (x) { toast(fault(x.code), "bad"); } } }, icon("close"), L("Ne plus utiliser", "Stop using"));
  const trust = h("button", { type: "button", onclick: async () => { try { await api("trust", { src: name }); toast(L("Nouveau certificat accepté", "New certificate trusted")); } catch (x) { toast(fault(x.code), "bad"); } } }, icon("lock"), L("Valider le nouveau certificat", "Trust the new certificate"));
  const el = h("form.set", { onsubmit: async e => {
    e.preventDefault(); go.disabled = true; blame(fields, {}, err);
    fill(res, h("p.wait", L("Essai en cours…", "Testing…")));
    try {
      const b = { src: name }; for (const f of fields) { const v = f.get(); if (typeof v === "string") b[f.path.split(".")[1]] = v; }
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
  draw();
  return { el, draw };
}

/** Journal du pare-feu : où l'envoyer dans UniFi, et ce qui arrive vraiment. */
export function journal() {
  const live = h("div.result", { "aria-live": "polite" }), host = location.hostname;
  const f = [field("syslog.senders", L("Adresses autorisées à envoyer leur journal", "Addresses allowed to send their log"), { type: "list", ph: L("Vide : celle de la passerelle UniFi", "Blank: the UniFi gateway's address") })];
  let last;
  const draw = () => {
    const y = S.status?.syslog, k = JSON.stringify([y?.on, y?.heard, y?.firewall, y?.rejected, y?.skew, y?.dropped]); if (k === last) return; last = k;
    fill(live, !y ? null : y.firewall ? h("p.good", icon("check"), L("Les connexions du pare-feu arrivent.", "Firewall connections are coming in.")) : y.heard ? h("p.warn", icon("warn"), L("Le journal arrive, mais sans connexion du pare-feu. Activez Syslog Logging sur vos règles.", "The log is coming in, but with no firewall connection. Turn on Syslog Logging on your rules.")) : h("p.wait", icon("info"), y.on ? L("En attente du premier message…", "Waiting for the first message…") : L("Reliez d'abord la passerelle, ou indiquez l'adresse qui envoie le journal.", "Connect the gateway first, or give the address that sends the log.")),
      y?.rejected && h("p.warn", icon("warn"), L(`${y.rejected} envoie un journal qui est refusé.`, `${y.rejected} sends a log that is refused.`), h("button", { type: "button", onclick: async () => { try { await save({ syslog: { senders: [...new Set([...S.conf.syslog.senders, y.rejected])] } }); f[0].e.value = S.conf.syslog.senders.join(", "); toast(L("Expéditeur accepté", "Sender accepted")); } catch (x) { toast(fault(x.code), "bad"); } } }, L("Accepter cet expéditeur", "Accept this sender"))),
      y?.skew && h("p.warn", icon("warn"), L("L'horloge de la passerelle est décalée : l'heure de réception est utilisée.", "The gateway clock is off: the time of reception is used.")),
      y?.dropped > 0 && h("p.warn", icon("warn"), L(`${num(y.dropped)} messages perdus : le journal arrive trop vite.`, `${num(y.dropped)} messages lost: the log comes in too fast.`)));
  };
  draw();
  return { draw, el: h("div", h("p.about", L("UniFi envoie chaque connexion autorisée ou bloquée à cette adresse, au moment où elle a lieu.", "UniFi sends each allowed or blocked connection to this address, as it happens.")),
    h("dl.addr", h("dt", L("Serveur", "Server")), h("dd", host), h("dt", "Port"), h("dd", S.sysport + " UDP")),
    h("ol.steps", h("li", L("Dans UniFi Network : Settings, CyberSecure, Traffic Logging. Pour Activity Logging, choisissez SIEM Server.", "In UniFi Network: Settings, CyberSecure, Traffic Logging. For Activity Logging, choose SIEM Server.")), h("li", L("Indiquez l'adresse et le port ci-dessus. Dans Contents, gardez Gateway, Security Detections et Firewall Default Policy.", "Enter the address and port above. In Contents, keep Gateway, Security Detections and Firewall Default Policy.")),
      h("li", L("Pour voir aussi les connexions autorisées, créez dans Policy Engine une règle Internal vers External, Allow, état New seulement, avec Syslog Logging coché.", "To see allowed connections too, create in Policy Engine an Internal to External rule, Allow, New state only, with Syslog Logging ticked.")), h("li", L("Cochez Syslog Logging sur chaque règle de blocage à suivre.", "Tick Syslog Logging on each blocking rule you want to follow.")),
      h("li.n2", L("Les noms de menus changent selon la version d'UniFi.", "Menu names vary with the UniFi version."))), live, form(f)) };
}
export const langs = () => h("div.seg", { role: "group", "aria-label": L("Langue", "Language") }, [["fr", "Français"], ["en", "English"]].map(([k, n]) => h("button", { type: "button", lang: k, "aria-pressed": String(cur() === k), onclick: () => { localStorage.lang = k; pick(); dispatchEvent(new Event("lang")); } }, n)));
export const NAMES = { abysse: () => L("Abysse", "Abyss"), aurore: () => L("Aurore", "Aurora"), neon: () => L("Néon", "Neon"), braise: () => L("Braise", "Ember"), givre: () => L("Givre", "Frost"), prairie: () => L("Prairie", "Meadow") };
export const themes = (val, fn) => {
  const box = h("div.themes", { role: "group", "aria-label": L("Thème", "Theme") });
  const draw = v => fill(box, h("button.auto", { type: "button", "aria-pressed": String(!v), onclick: () => { fn(""); draw(""); } }, h("span.sw1"), L("Automatique", "Automatic")), theme.list.map(t => h("button", { type: "button", "data-theme": t, "aria-pressed": String(v === t), onclick: () => { fn(t); draw(t); } }, h("span.sw1", h("i.a"), h("i.b"), h("i.c"), h("i.d")), NAMES[t]())));
  draw(val); return box;
};
const row = (t, ...k) => h("div.row", h("div.rt", t), k);

const SECTIONS = {
  look: [() => L("Apparence", "Appearance"), "star", () => ({ el: h("div.set", h("h3", L("Sur cet appareil", "On this device")), h("div.fld", h("span", L("Langue", "Language")), langs()), h("div.fld", h("span", L("Thème", "Theme")), themes(theme.own, t => theme.set(t))),
    h("h3", L("Pour tous les nouveaux écrans", "For every new screen")), form([field("lang", L("Langue", "Language"), { opts: [["auto", L("Celle du navigateur", "The browser's")], ["fr", "Français"], ["en", "English"]] }), field("theme", L("Thème", "Theme"), { opts: [["auto", L("Clair ou sombre selon l'appareil", "Light or dark, following the device")], ...theme.list.map(t => [t, NAMES[t]()])] })], () => theme.base(S.conf.theme))) })],
  unifi: [() => L("Passerelle UniFi", "UniFi gateway"), "network", () => source("unifi")],
  actions: [() => L("Actions UniFi", "UniFi actions"), "lock", () => actions()],
  switches: [() => L("Commutateurs", "Switches"), "d-network", () => switches()],
  log: [() => L("Journal du pare-feu", "Firewall log"), "wall", journal],
  adguard: [() => "AdGuard Home", "dns", () => source("adguard")],
  ha: [() => "Home Assistant", "overview", () => source("ha")],
  proxmox: [() => "Proxmox", "d-server", () => source("proxmox")],
  npm: [() => "Nginx Proxy Manager", "globe", () => source("npm")],
  kuma: [() => "Uptime Kuma", "pulse", () => source("kuma")],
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
      if (!unit) return h("div.rule", sw.el);
      const n = field(`alerts.rules.${k}.value`, L("À partir de", "From"), { type: "number", min: 0, value: o.value, unit }); fs.push(n);
      return h("div.rule", sw.el, n.el);
    });
    const cool = field("alerts.cooldown", L("Délai avant de répéter la même alerte", "Delay before repeating the same alert"), { type: "number", min: 1, max: 1440, unit: "min" }), snd = field("alerts.sound", L("Son dans la page", "Sound in the page"), { type: "switch", help: L("Un signal court quand une alerte s'ouvre et que la page est affichée.", "A short tone when an alert opens while the page is shown.") });
    const ch = [["ntfy", "ntfy", "https://ntfy.sh/mon-sujet"], ["discord", "Discord", "https://discord.com/api/webhooks/…"], ["webhook", L("Autre service (webhook)", "Other service (webhook)"), "https://…"]].map(([k, n, ph]) => {
      const a = field(`alerts.channels.${k}.on`, n, { type: "switch" }), u = field(`alerts.channels.${k}.url`, L("Adresse", "Address"), { type: "secret" }), r = h("span.n2", { "aria-live": "polite" });
      if (!c.channels[k].url) u.e.placeholder = ph;
      const t = h("button", { type: "button", hidden: !c.channels[k].url, onclick: async () => { t.disabled = true; try { const x = await api("test", { src: k }); text(r, x.ok ? L("Message envoyé", "Message sent") : fault(x.error)); } catch (x) { text(r, fault(x.code)); } t.disabled = false; } }, L("Envoyer un essai", "Send a test"));
      fs.push(a, u); return h("div.rule", a.el, u.el, h("div.acts", t, r));
    });
    fs.push(cool, snd);
    const all = fs.map(f => ({ ...f, el: null }));
    all[0].el = [h("h3", L("Quand prévenir", "When to alert")), rules, h("h3", L("Comment prévenir", "How to alert")), h("p.about", L("Les alertes s'affichent toujours dans la page. Pour être prévenu ailleurs, reliez un service.", "Alerts always show in the page. To be told elsewhere, connect a service.")), snd.el, ch, cool.el];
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
  hidden: [() => L("Appareils masqués", "Hidden devices"), "hide", () => {
    const box = h("div"), draw = () => { const l = Object.entries(S.conf.devices).filter(([, d]) => d.hidden); fill(box, l.length ? l.map(([id, d]) => row([d.name || S.net?.clients.find(c => c.id === id)?.name || nameOf(id) || id, h("small", id)], h("button", { onclick: async () => { try { await save({ devices: { [id]: { hidden: false } } }); draw(); } catch (x) { toast(fault(x.code), "bad"); } } }, icon("eye"), L("Afficher", "Show")))) : h("p.empty", L("Aucun appareil masqué. Pour en masquer un, ouvrez sa fiche dans Appareils.", "No hidden device. To hide one, open it in Devices."))); };
    draw(); return { el: h("div", h("p.about", L("Un appareil masqué disparaît des listes et du direct. Ses connexions restent enregistrées.", "A hidden device leaves the lists and the live page. Its connections are still recorded.")), box) };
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
    const a = S.conf.actions, err = h("p.err", { role: "alert" }), c = h("input", { type: "password", autocomplete: "new-password", required: true, minlength: 6, maxlength: 64 });
    fill(el, h("p.about", L("Réserver une adresse, ouvrir un port, bloquer ou renommer un appareil, redémarrer un port alimenté, sans passer par UniFi. Tout le monde peut consulter ; agir demande le code.", "Reserve an address, open a port, block or rename a device, restart a powered port, without going through UniFi. Anyone can view; acting needs the code.")),
      h("h3", L("Code d'action", "Action code")), h("form.set", { onsubmit: async e => {
        e.preventDefault(); text(err, "");
        try { if (a.code && !await (await import("../actions.js")).unlocked()) return; await api("act/code", { code: c.value }); await loadConf(); toast(L("Code enregistré", "Code saved")); draw(); } catch (x) { text(err, x.code === "code" || x.code === "invalid" ? L("Code refusé : 6 à 64 caractères", "Code refused: 6 to 64 characters") : fault(x.code)); }
      } }, h("label.fld", h("span", a.code ? L("Nouveau code", "New code") : L("Choisir un code", "Choose a code")), c, h("small", L("Au moins 6 caractères. Il débloque les actions pendant 10 minutes, sur l'appareil où il est saisi.", "At least 6 characters. It unlocks actions for 10 minutes, on the device where it is entered."))), err,
        h("div.acts", h("button", { type: "submit" }, icon("lock"), a.code ? L("Changer le code", "Change the code") : L("Enregistrer le code", "Save the code")), a.code && h("button", { type: "button", onclick: () => ask(L("Code oublié ?", "Forgotten code?"), L("Le code et la clé d'écriture seront effacés. Il faudra saisir les deux à nouveau.", "The code and the write key will be erased. Both will have to be entered again."), L("Tout effacer", "Erase both"), async () => { await api("act/forget", {}); await loadConf(); draw(); }) }, L("Code oublié", "Forgotten code")))),
      h("h3", L("Clé d'écriture", "Write key")), h("ol.steps", h("li", L("Dans UniFi, créez un administrateur local réservé à NetStat Ubi, avec le droit de modifier Network.", "In UniFi, create a local administrator just for NetStat Ubi, allowed to change Network.")), h("li", L("Avec ce compte, ouvrez Integrations et créez une clé d'API.", "With that account, open Integrations and create an API key.")), h("li", L("Collez-la ici. Elle reste sur le serveur et n'est jamais renvoyée au navigateur.", "Paste it here. It stays on the server and is never sent back to the browser."))),
      form([field("actions.key", L("Clé d'API d'écriture", "Write API key"), { type: "secret" }), field("actions.enabled", L("Autoriser les actions", "Allow actions"), { type: "switch", help: L("Éteint, NetStat Ubi ne fait que lire.", "Off, NetStat Ubi only reads.") })], draw),
      location.protocol === "http:" && h("p.state.warn", icon("warn"), h("span", L("Cette page est en HTTP : le code circule en clair sur votre réseau local. Un accès HTTPS, par exemple derrière un reverse proxy, l'évite.", "This page uses HTTP: the code travels unencrypted on your local network. HTTPS access, for example behind a reverse proxy, avoids that."))),
      h("p.hint", L("Certaines actions passent par l'interface interne d'UniFi, qui peut changer lors d'une mise à jour. Une réponse inattendue bloque l'action, et un succès n'est affiché qu'après relecture de la passerelle.", "Some actions use UniFi's internal interface, which may change with an update. An unexpected answer blocks the action, and success is shown only after reading the gateway again.")));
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
  const dot = k => k === "switches" ? readers().some(x => x.error) ? "bad" : readers().length ? "good" : "" : k === "log" ? S.status?.syslog.firewall ? "good" : S.status ? "warn" : "" : S.conf[k]?.enabled ? (S.status?.sources[k] || S.status?.modules?.[k])?.error ? "bad" : "good" : "";
  let last;
  const draw = () => {
    sec.draw?.();
    const k = Object.keys(SECTIONS).map(dot).join(); if (k === last) return; last = k;
    fill(nav, Object.entries(SECTIONS).map(([k, [n, i]]) => h("a", { href: "#/settings/" + k, "aria-current": (cur || "look") === k && "page" }, icon(i), h("span", n()), dot(k) && h("i.dot." + dot(k)))));
  };
  fill(root, h("header.head", h("h1", L("Réglages", "Settings"))), h("div.settings" + (cur ? ".deep" : ""), nav, h("section.panel", h("a.back", { href: "#/settings" }, L("Tous les réglages", "All settings")), h("h2", X[0]()), S.errors?.length > 0 && h("p.warn", icon("warn"), L("Certains réglages illisibles ont été remis à leur valeur d'origine.", "Some unreadable settings were reset to their defaults.")), sec.el)));
  draw();
  return on("status slow net conf", draw);
}
