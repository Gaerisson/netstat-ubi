import { h, icon, fill, toast } from "../dom.js";
import { S, on } from "../state.js";
import { L, rule, way, country, fault } from "../i18n.js";
import { appName, talkName } from "../marks.js";
import { board } from "../board.js";
import { events, RISKS } from "../table.js";
import { nameOf, wanName, save } from "../state.js";
import { editView } from "./live.js";
import { funny } from "../flowset.js";
import { wall } from "../wall.js";

export const describe = f => [f.b === "" || f.b == null ? "" : +f.b ? L("bloqué", "blocked") : L("autorisé", "allowed"), f.s === "fw" ? L("pare-feu", "firewall") : f.s && way(f.s).toLowerCase(), f.dev && (nameOf(f.dev) || f.dev), f.wan && wanName(f.wan), f.app && appName(f.app), f.type && talkName(f.type), f.cc && (country(f.cc) || f.cc), f.pr, f.port && "port " + f.port, f.risk && L("risque ", "risk ") + [...String(f.risk)].map(x => RISKS()[x]?.toLowerCase()).filter(Boolean).join(L(" ou ", " or ")), f.src && L("de ", "from ") + f.src, f.dst && L("vers ", "to ") + f.dst, f.rule && L("règle ", "rule ") + f.rule, f.since && (f.since >= 172800 ? L(`${Math.round(f.since / 86400)} derniers jours`, `last ${Math.round(f.since / 86400)} days`) : L(`${Math.round(f.since / 3600)} dernières heures`, `last ${Math.round(f.since / 3600)} hours`)), f.q && `« ${rule(f.q)} »`].filter(Boolean).join(", ") || L("toutes les connexions", "all connections");
export default function (root, _, id) {
  const v = S.conf.views.find(x => x.id === id);
  if (!v) { fill(root, h("header.head", h("h1", L("Cette vue n'existe plus", "This view no longer exists"))), h("p", h("a", { href: "/#/live" }, L("Ouvrir le direct", "Open live")))); return; }
  document.body.classList.toggle("kiosk", !!v.kiosk);
  if (v.theme) theme.show(v.theme);
  const box = h("section.panel.evbox"), panels = v.panels || [], table = !panels.some(p => (p.id || p) === "table") && !(v.kiosk && panels.some(p => p.w));
  const fun = funny();
  const cust = h("button", { type: "button", onclick: () => b.edit() }, icon("move"), L("Personnaliser", "Customize"));
  fill(root, h("header.head", h("h1", v.name), h("p.count", describe(v.f)), h("span.grow"),
    h("button", { onclick: () => navigator.clipboard ? navigator.clipboard.writeText(location.origin + "/v/" + id).then(() => toast(L("Lien copié", "Link copied")), () => prompt("", location.origin + "/v/" + id)) : prompt(L("Lien de la vue", "View link"), location.origin + "/v/" + id) }, icon("link"), L("Copier le lien", "Copy link")),
    document.fullscreenEnabled && h("button", { onclick: () => document.fullscreenElement ? document.exitFullscreen() : document.documentElement.requestFullscreen() }, icon("full"), L("Plein écran", "Full screen")),
    fun.el, cust, h("button", { onclick: () => editView(v, () => location.reload()) }, icon("edit"), L("Modifier", "Edit")), v.kiosk && h("a.btn", { href: "/" }, L("Quitter", "Exit"))));
  // les colonnes appartiennent à la vue : le tableau de la page Direct garde les siennes
  const cols = { get: () => S.conf.views.find(x => x.id === id)?.cols || "", set: c => save({ views: S.conf.views.map(x => x.id === id ? { ...x, cols: c } : x) }).catch(e => toast(fault(e.code), "bad")) };
  S.cols = cols;
  const b = board(root, { items: panels, def: [], f: v.f, on, save: list => save({ views: S.conf.views.map(x => x.id === id ? { ...x, panels: list } : x) }) });
  b.onmode = m => { cust.hidden = m; };
  const calm = v.kiosk ? wall() : () => {};
  if (!table) return () => { calm(); fun.stop(); S.cols = null; b.stop(); document.body.classList.remove("kiosk"); if (v.theme) theme.show(localStorage.theme || ""); };
  root.append(box);
  const t = events(box, { filter: () => v.f, limit: v.kiosk ? 60 : 250, cols, menu: !v.kiosk });
  t.load();
  const a = on("rows", t.draw);
  return () => { calm(); fun.stop(); S.cols = null; a(); b.stop(); document.body.classList.remove("kiosk"); if (v.theme) theme.show(localStorage.theme || ""); };
}
