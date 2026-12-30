import { h, icon, fill, text, dialog, toast } from "../dom.js";
import { S, on, save, nameOf } from "../state.js";
import { L, num, fault, country } from "../i18n.js";
import { appName, TALKS } from "../marks.js";
import { COUNTRIES } from "../world.js";
import { events, ownCols, RISKS } from "../table.js";
import { WIDGETS } from "../widgets.js";
import { arrange } from "../board.js";
import { funny } from "../flowset.js";

export const presets = () => [
  [L("Tout", "Everything"), {}], [L("Bloqué", "Blocked"), { b: 1 }], [L("Pare-feu", "Firewall"), { s: "fw" }], [L("Entrant", "Inbound"), { s: "in" }], [L("Entrant non bloqué", "Inbound not blocked"), { s: "in", b: 0 }], [L("DNS refusé", "DNS refused"), { s: "dns", b: 1 }], [L("Entre appareils", "Between devices"), { s: "lan" }],
  ...(S.net?.wans.length > 1 ? S.net.wans.map(w => [w.name, { wan: w.id }]) : []),
];
const KEYS = ["q", "b", "s", "dev", "wan", "app", "type", "cc", "pr", "port", "since", "risk", "src", "dst", "rule"], byName = (a, b) => a[1].localeCompare(b[1]);
const same = (a, b) => JSON.stringify(Object.entries(a).filter(([, v]) => v !== "" && v != null).map(([k, v]) => [k, String(v)]).sort()) === JSON.stringify(Object.entries(b).map(([k, v]) => [k, String(v)]).sort());

export default function (root, p) {
  const f = {};
  for (const k of KEYS) if (p.get(k)) f[k] = p.get(k);
  if (p.get("hidden") === "1") f.hidden = 1;
  const box = h("section.panel.evbox"), count = h("p.count", { "aria-live": "polite" }), chips = h("div.chips"), q = h("input.search", { type: "search", id: "q", value: f.q || "", placeholder: L("Nom, adresse, règle, port, country:FR", "Name, address, rule, port, country:FR"), "aria-label": L("Rechercher", "Search") });
  const sel = (k, label, opts) => { const e = h("select", opts.map(([v, n]) => h("option", { value: v }, n))); e.value = f[k] ?? ""; e.addEventListener("change", () => put(k, e.value)); e._k = k; e._l = label; return e; };
  const devs = [...(S.net?.clients || [])].filter(c => c.ip && !c.hidden).sort((a, b) => (a.name || a.ip).localeCompare(b.name || b.ip)).map(c => [c.ip, c.name || c.ip]);
  if (f.dev && !devs.some(d => d[0] === f.dev)) devs.unshift([f.dev, nameOf(f.dev) || f.dev]);
  const sels = [sel("b", L("Décision", "Decision"), [["", L("Toutes décisions", "Any decision")], ["0", L("Autorisé", "Allowed")], ["1", L("Bloqué", "Blocked")]]),
    sel("s", "Type", [["", L("Tous types", "Any type")], ["fw", L("Pare-feu", "Firewall")], ["out", L("Sortant", "Outbound")], ["in", L("Entrant", "Inbound")], ["lan", L("Entre appareils", "Between devices")], ["dns", "DNS"]]), sel("dev", L("Appareil", "Device"), [["", L("Tous les appareils", "All devices")], ...devs]),
    sel("app", L("Application", "App"), [["", L("Toutes les applications", "All apps")], ...Object.keys(S.boot?.apps || {}).map(k => [k, appName(k)]).sort(byName)]),
    sel("type", L("Type de communication", "Kind of traffic"), [["", L("Tous", "All")], ...Object.entries(TALKS())]),
    sel("cc", L("Pays", "Country"), [["", L("Tous les pays", "All countries")], ...COUNTRIES.map(c => [c, country(c) || c]).sort(byName)]),
    sel("pr", L("Protocole", "Protocol"), [["", L("Tous", "All")], ["TCP", "TCP"], ["UDP", "UDP"], ["ICMP", "ICMP"]]),
    S.net?.wans.length > 1 && sel("wan", "Internet", [["", L("Tous les accès", "All connections")], ...S.net.wans.map(w => [w.id, w.name])])].filter(Boolean);
  sels.push(sel("risk", L("Risque", "Risk"), [["", L("Tous", "Any")], ["23", L("Moyen et élevé", "Medium and high")], ...Object.entries(RISKS())]));
  for (const [k, l] of [["src", L("De", "From")], ["dst", L("Vers", "To")], ["rule", L("Règle", "Rule")]]) {
    const e = h("input", { type: "search", maxlength: 100, placeholder: L("Nom ou adresse", "Name or address") }); if (k === "rule") e.placeholder = L("Nom de la règle", "Rule name");
    e._k = k; e._l = l; e.addEventListener("change", () => put(k, e.value.trim())); sels.push(e);
  }
  sels.unshift(sel("since", L("Période", "Period"), [["", L("Tout l'historique", "Whole history")], ["3600", L("Dernière heure", "Last hour")], ["21600", L("6 dernières heures", "Last 6 hours")], ["86400", L("24 dernières heures", "Last 24 hours")], ["604800", L("7 derniers jours", "Last 7 days")]]));
  const prt = h("input", { type: "number", min: 1, max: 65535, inputmode: "numeric", placeholder: "443" }); prt._k = "port"; prt._l = "Port"; prt.value = f.port || "";
  prt.addEventListener("change", () => put("port", prt.checkValidity() ? prt.value : "")); sels.push(prt);
  const hid = h("input", { type: "checkbox", checked: !!f.hidden, onchange: () => put("hidden", hid.checked ? 1 : "") });
  const fun = funny();
  const pause = h("button", { "aria-pressed": "false", onclick: () => { S.frozen = !S.frozen; pause.setAttribute("aria-pressed", S.frozen); fill(pause, icon(S.frozen ? "play" : "pause"), S.frozen ? L("Reprendre", "Resume") : L("Figer", "Freeze")); t.pause(S.frozen); } }, icon("pause"), L("Figer", "Freeze"));
  const csv = h("a.btn", { download: "netstat-ubi.csv" }, icon("table"), "CSV");
  const t = events(box, { filter: () => f, cols: ownCols, onfilter: (k, v) => put(k, v) });
  const cnt = h("span"), clear = h("button", { type: "button", onclick: () => all({}) }, icon("close"), L("Effacer les filtres", "Clear filters"));
  const side = h("aside.filters", { id: "filters", "aria-label": L("Filtres", "Filters") }, h("h2", L("Filtres", "Filters")), sels.map(e => h("label", e._l, e)), h("label.ck", hid, L("Masqués et muets", "Hidden and muted")), clear);
  const grid = h("div.fgrid", side, box), tog = h("button", { type: "button", "aria-controls": "filters", onclick: () => { const o = !grid.classList.contains("open"); localStorage.filters = o ? 1 : 0; shut(o); } }, icon("filter"), L("Filtres", "Filters"), cnt);
  const shut = o => { grid.classList.toggle("open", o); tog.setAttribute("aria-expanded", o); };
  shut(innerWidth > 1000 && localStorage.filters !== "0");
  const draw = () => {
    fill(chips, presets().map(([n, x]) => h("button.chip", { "aria-pressed": String(same(f, x)), onclick: () => all(x) }, n)), (S.conf?.views || []).map(v => h("a.chip.saved", { href: "/v/" + v.id }, icon("star"), v.name)));
    const s = new URLSearchParams(f).toString();
    history.replaceState(null, "", "#/live" + (s ? "?" + s : ""));
    csv.href = "/api/export.csv" + (s ? "?" + s : "");
    for (const e of sels) {
      const v = String(f[e._k] ?? "");
      if (e.tagName === "SELECT" && v && ![...e.options].some(o => o.value === v)) e.append(h("option", { value: v }, v));
      e.value = v; e.classList.toggle("set", !!v);
    }
    const n = sels.filter(e => e.value).length + (f.hidden ? 1 : 0); text(cnt, n ? ` (${n})` : ""); clear.hidden = !Object.keys(f).length; t.refill();
  };
  const load = async () => { draw(); const d = await t.load(); if (d) text(count, d.total == null ? L("Très nombreux résultats, les plus récents sont affichés", "Very many results, showing the latest") : L(`${num(d.total)} lignes dans l'historique, pour ${num(d.n)} connexions`, `${num(d.total)} lines in the history, for ${num(d.n)} connections`)); };
  const put = (k, v) => { if (v === "" || v == null) delete f[k]; else f[k] = v; load(); };
  const all = x => { for (const k in f) delete f[k]; Object.assign(f, x); q.value = f.q || ""; hid.checked = !!f.hidden; load(); };
  let timer;
  q.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(() => put("q", q.value.trim()), 300); });
  fill(root, h("header.head", h("h1", L("Direct", "Live")), count),
    chips, h("div.tools", tog, q, h("span.grow"), fun.el, pause, h("button", { type: "button", onclick: () => t.choose() }, icon("cols"), L("Colonnes", "Columns")), csv, h("button.pri", { onclick: () => editView({ f: { ...f }, cols: ownCols.get() }) }, icon("star"), L("Enregistrer la vue", "Save view"))), grid);
  load();
  const a = on("rows", t.draw), b = on("conf", draw);
  return () => { a(); b(); fun.stop(); clearTimeout(timer); S.frozen = false; };
}

/** Création ou modification d'une vue : filtre, panneaux, thème et mode plein écran, ouverts par un lien. */
export function editView(v, done) {
  const views = S.conf.views, old = v.id && views.find(x => x.id === v.id), now = (v.panels || (old ? [] : ["pulse", "table"])).map(p => p.id ? p : { id: p }), chosen = new Set(now.map(p => p.id));
  const name = h("input", { value: v.name || "", maxlength: 60, required: true, placeholder: L("Ex. Bureau, Attaques, Écran du salon", "E.g. Office, Attacks, Living room screen") }), kiosk = h("input", { type: "checkbox", checked: !!v.kiosk });
  const themeSel = h("select", [["", L("Celui de l'appareil", "The device's own")], ...window.theme.list.map(t => [t, t === "neon" ? L("Néon", "Neon") : t[0].toUpperCase() + t.slice(1)])].map(([k, n]) => h("option", { value: k }, n)));
  themeSel.value = v.theme || "";
  const err = h("p.err", { role: "alert" });
  const d = dialog(old ? L("Modifier la vue", "Edit view") : L("Enregistrer la vue", "Save view"), h("form", { onsubmit: async e => {
    e.preventDefault();
    let id = v.id || name.value.normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 30) || "vue";
    if (!old) { const b = id; let i = 2; while (views.some(x => x.id === id)) id = b + "-" + i++; }
    const kept = new Set(old ? now.map(p => p.id) : []);
    const n = { id, name: name.value.trim(), f: v.f || {}, panels: [...now.filter(p => chosen.has(p.id) && kept.has(p.id)), ...arrange(Object.keys(WIDGETS).filter(k => chosen.has(k) && !kept.has(k)))], theme: themeSel.value, kiosk: kiosk.checked, cols: v.cols || "" };
    try { await save({ views: old ? views.map(x => x.id === id ? n : x) : [...views, n] }); d.close(); toast(L(`Vue « ${n.name} » enregistrée : /v/${id}`, `View “${n.name}” saved: /v/${id}`)); done?.(); } catch (x) { text(err, fault(x.code)); }
  } },
    h("label", L("Nom", "Name"), name),
    h("fieldset", h("legend", L("Widgets affichés", "Widgets shown")), h("div.cks", Object.entries(WIDGETS).map(([k, x]) => h("label.ck", h("input", { type: "checkbox", checked: chosen.has(k), onchange: e => e.target.checked ? chosen.add(k) : chosen.delete(k) }), x.name()))), h("small", L("Taille et place se règlent ensuite sur la vue, avec Personnaliser.", "Size and position are then set on the view, with Customize."))),
    h("label", L("Thème", "Theme"), themeSel),
    h("label.sw", kiosk, h("span", h("b", L("Mode écran mural", "Wall screen mode")), h("small", L("Sans menu ni barre, pour une tablette ou un téléviseur.", "No menu or bar, for a tablet or a TV.")))), err,
    h("div.acts", h("button.pri", { type: "submit" }, icon("save"), L("Enregistrer la vue", "Save view")))));
}
