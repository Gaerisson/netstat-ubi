/* Ports ouverts en pastilles colorées par famille, avec leur légende. */
import { h, icon } from "./dom.js";
import { L } from "./i18n.js";
import { KINDS, NAMES, family, order, site } from "./doors.js";

export const kinds = () => ({ web: "Web", admin: L("administration", "administration"), files: L("fichiers", "files"), base: L("base de données", "database"), media: L("média", "media"), other: L("autre", "other") });
/** Une pastille. Le nom est l'usage habituel du port : le contrôle constate seulement qu'il répond. */
const badge = (p, ip, fresh) => {
  const url = site(ip, p), k = family(p);
  return h((url ? "a" : "span") + ".ptb.k-" + k + (fresh ? ".new" : ""), { title: `${NAMES[p] || "Port"} ${p}, ${kinds()[k]}${fresh ? L(", ouvert depuis peu", ", opened recently") : ""}${url ? L(". Ouvrir la page dans un nouvel onglet", ". Open the page in a new tab") : ""}`,
    ...url && { href: url, target: "_blank", rel: "noreferrer noopener", onclick: e => e.stopPropagation(), onkeydown: e => e.stopPropagation() } }, h("span", NAMES[p] || "Port"), h("b", p));
};
/** `fresh` : ports ouverts depuis peu ; `max` : au-delà, le reste est compté. */
export function badges(list, { ip, fresh = [], max = 99 } = {}) {
  const l = order(list), shown = l.length > max ? l.slice(0, max - 1) : l, rest = l.slice(shown.length);
  return h("span.pbs", shown.map(p => badge(p, ip, fresh.includes(p))), rest.length > 0 && h("span.ptb.more", { title: rest.map(p => `${NAMES[p] || "Port"} ${p}`).join(", ") }, "+" + rest.length));
}
/** Légende des seules familles présentes. */
export const legend = lists => {
  const on = new Set(lists.flat().map(family)), n = kinds();
  return on.size > 0 && h("p.pbl", icon("lock"), L("Ports ouverts :", "Open ports:"), KINDS.filter(k => on.has(k)).map(k => h("span.pbk.k-" + k, h("i"), n[k])));
};
