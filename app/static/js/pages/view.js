import { h, icon, fill, toast } from "../dom.js";
import { S, on } from "../state.js";
import { L, rule, way } from "../i18n.js";
import { board } from "../panels.js";
import { events } from "../table.js";
import { nameOf, wanName } from "../state.js";
import { editView } from "./live.js";

export const describe = f => [f.b === "" || f.b == null ? "" : +f.b ? L("bloqué", "blocked") : L("autorisé", "allowed"), f.s === "fw" ? L("pare-feu", "firewall") : f.s && way(f.s).toLowerCase(), f.dev && (nameOf(f.dev) || f.dev), f.wan && wanName(f.wan), f.q && `« ${rule(f.q)} »`].filter(Boolean).join(", ") || L("toutes les connexions", "all connections");
export default function (root, _, id) {
  const v = S.conf.views.find(x => x.id === id);
  if (!v) { fill(root, h("header.head", h("h1", L("Cette vue n'existe plus", "This view no longer exists"))), h("p", h("a", { href: "/#/live" }, L("Ouvrir le direct", "Open live")))); return; }
  document.body.classList.toggle("kiosk", !!v.kiosk);
  if (v.theme) theme.show(v.theme);
  const box = h("section.panel.evbox");
  fill(root, h("header.head", h("h1", v.name), h("p.count", describe(v.f)), h("span.grow"),
    h("button", { onclick: () => navigator.clipboard ? navigator.clipboard.writeText(location.origin + "/v/" + id).then(() => toast(L("Lien copié", "Link copied")), () => prompt("", location.origin + "/v/" + id)) : prompt(L("Lien de la vue", "View link"), location.origin + "/v/" + id) }, icon("link"), L("Copier le lien", "Copy link")),
    document.fullscreenEnabled && h("button", { onclick: () => document.fullscreenElement ? document.exitFullscreen() : document.documentElement.requestFullscreen() }, icon("full"), L("Plein écran", "Full screen")),
    h("button", { onclick: () => editView(v, () => location.reload()) }, icon("edit"), L("Modifier", "Edit")), v.kiosk && h("a.btn", { href: "/" }, L("Quitter", "Exit"))));
  const b = v.panels?.length ? board(root, v.panels, v.f, on) : null;
  root.append(box);
  const t = events(box, { filter: () => v.f, limit: v.kiosk ? 60 : 250 });
  t.load();
  const a = on("rows", t.draw);
  return () => { a(); b?.(); document.body.classList.remove("kiosk"); if (v.theme) theme.show(localStorage.theme || ""); };
}
