// Pannes des services : ce que disent leurs pages d'état officielles, et le choix des pages à lire.
import { h, icon, fill, toast } from "./dom.js";
import { S, api } from "./state.js";
import { L, num, ago, fault } from "./i18n.js";
import { appIcon, appName } from "./marks.js";
import { down } from "./look.js";
import { field, form } from "./pages/settings.js";

const SAY = () => ({ ok: [L("Tout fonctionne", "All working"), "ok"], maintenance: [L("Maintenance en cours", "Maintenance in progress"), "none"], minor: [L("Perturbation légère", "Minor disruption"), "warn"], major: [L("Panne importante", "Major outage"), "no"], critical: [L("Panne générale", "Critical outage"), "no"] });
const out = (url, ...k) => h("a", { href: url, target: "_blank", rel: "noopener noreferrer" }, ...k);
const mark = r => r.id.startsWith("page:") ? h("span.ai", icon("globe")) : appIcon(r.id, true);
const spot = r => h("i.dot." + ({ ok: "on", no: "bad" }[SAY()[r.state]?.[1]] || SAY()[r.state]?.[1] || "none"));
const from = r => r.devices ? L(`${num(r.devices)} appareil(s) sur 24 h`, `${num(r.devices)} device(s) over 24 h`) : L("Toujours affiché", "Always shown");

const bad = r => h("li.outage", mark(r), h("div",
  h("p.ohead", spot(r), h("b", r.name), h("span.ostate." + (SAY()[r.state]?.[1] || "none"), SAY()[r.state]?.[0]), h("small", from(r))),
  r.incidents.map(i => h("p.oinc", i.link ? out(i.link, i.name) : i.name, i.since && h("small", L("depuis ", "since ") + new Date(i.since).toLocaleString(L("fr-FR", "en-GB"), { dateStyle: "short", timeStyle: "short" })))),
  !r.incidents.length && r.text && h("p.oinc", r.text),
  r.parts.length > 0 && h("p.oparts", L("Touché : ", "Affected: "), r.parts.join(", "), r.more > 0 && L(` et ${num(r.more)} autre(s)`, ` and ${num(r.more)} more`)),
  r.err && h("p.oparts", L("Dernière lecture impossible : ", "Last reading failed: ") + fault(r.err)),
  h("p.olinks", out(r.url, L("Page d'état", "Status page")), out("https://downdetector.com/search/?q=" + encodeURIComponent(r.name), L("Chercher sur Downdetector", "Search on Downdetector")))));

/** Seulement les pannes : un service qui marche ou une simple perturbation n'apprend rien ici. */
export function outagesPanel(o) {
  const rows = o.net?.rows, hot = (rows || []).filter(down), blind = (rows || []).filter(r => !r.state).length, seen = (rows || []).length - blind;
  return h("section.panel", h("div.shead", h("h2", L("Services en ligne", "Online services")), hot.length > 0 && h("span.pill.obad", L(`${num(hot.length)} en panne`, `${num(hot.length)} down`)), h("span.grow"), h("a.btn", { href: "#/settings/outages" }, icon("settings"), L("Choisir les services", "Choose services"))),
    o.error && h("p.warn", icon("warn"), h("span", fault(o.error))),
    !rows ? !o.error && h("p.empty", L("Première lecture…", "First reading…")) : !rows.length ? h("p.empty", L("Aucun des services connus n'a été vu sur le réseau depuis 24 h. Vous pouvez en forcer l'affichage dans les réglages.", "None of the known services was seen on the network over 24 h. You can force one to show in the settings."))
      : hot.length ? h("ul.outages", hot.map(bad)) : seen > 0 && h("p.muted", L(`Aucune panne importante parmi ${num(seen)} service(s) suivi(s).`, `No major outage among ${num(seen)} service(s) followed.`)),
    blind > 0 && h("p.muted", L(`${num(blind)} page(s) d'état illisible(s) pour l'instant.`, `${num(blind)} status page(s) unreadable for now.`)));
}

/** Réglages : marche ou arrêt, choix service par service, pages d'état ajoutées à la main. */
export function outages() {
  const c = S.conf.outages, apps = Object.keys(S.boot.status).sort((a, b) => appName(a).localeCompare(appName(b)));
  const on = field("outages.enabled", L("Lire les pages d'état", "Read the status pages"), { type: "switch", help: L("Toutes les 5 minutes, depuis votre serveur. Les sites consultés voient votre adresse Internet, et rien d'autre de votre réseau.", "Every 5 minutes, from your server. The sites contacted see your Internet address, and nothing else of your network.") });
  const picks = apps.map(id => {
    const f = field("outages.apps." + id, appName(id), { opts: [["", L("S'il est vu", "When seen")], ["always", L("Toujours", "Always")], ["never", L("Jamais", "Never")]], value: c.apps[id]?.show || "" }), read = f.get;
    return { ...f, get: () => read() ? { show: read() } : null };
  });
  const box = h("div.opages"), rows = new Map(), gone = {};
  const line = (id, p = {}) => {
    const name = h("input", { type: "text", maxlength: 60, value: p.name || "", placeholder: L("Mon hébergeur", "My host"), "aria-label": L("Nom", "Name") }), url = h("input", { type: "text", inputmode: "url", maxlength: 300, spellcheck: "false", value: p.url || "", placeholder: "https://status.example.com", "aria-label": L("Adresse de la page d'état", "Status page address") });
    const el = h("div.opage", name, url, h("button.icon", { type: "button", title: L("Retirer", "Remove"), "aria-label": L("Retirer", "Remove"), onclick: () => { rows.delete(id); if (c.pages[id]) gone[id] = null; el.remove(); } }, icon("close")));
    rows.set(id, () => { const u = url.value.trim(); return u ? { name: name.value.trim(), url: /^https?:\/\//i.test(u) ? u : "https://" + u } : null; }); box.append(el); return url;
  };
  Object.entries(c.pages).forEach(([id, p]) => line(id, p));
  const add = h("button", { type: "button", onclick: () => line("p" + Date.now().toString(36)).previousSibling.focus() }, icon("plus"), L("Ajouter une page", "Add a page"));
  const pages = { path: "outages.pages", e: add, note: h("small.err", { role: "alert" }), get: () => ({ ...gone, ...Object.fromEntries([...rows].map(([id, f]) => [id, f()])) }) };
  const fields = [on, { ...picks[0], el: h("details.opicks", { open: Object.keys(c.apps).length > 0 }, h("summary", L("Choisir service par service", "Choose service by service")), h("div.ogrid", picks.map(f => f.el))) }, ...picks.slice(1).map(f => ({ ...f, el: null })),
    { ...pages, el: h("div", h("h3", L("Autres pages d'état", "Other status pages")), h("p.about", L("Pour un service absent de la liste, s'il utilise une page Statuspage ou compatible.", "For a service missing from the list, if it uses a Statuspage or compatible page.")), box, pages.note, h("div.acts", add)) }];
  return { el: h("div", h("p.about", L("Facultatif. Montre dans Surveillance les pannes que signalent elles-mêmes les plateformes que vos appareils utilisent : Discord, Cloudflare, GitHub… Downdetector réserve ses données à son offre payante : seul un lien vers son site est proposé.", "Optional. Shows in Monitoring the outages reported by the platforms your devices use: Discord, Cloudflare, GitHub… Downdetector keeps its data for its paid plan: only a link to its site is offered.")), form(fields)) };
}
