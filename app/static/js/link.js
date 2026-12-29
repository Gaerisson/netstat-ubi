// Ouvre le site d'un nom de domaine dans un nouvel onglet. Un nom bloqué demande d'abord confirmation : il l'a peut-être été pour une bonne raison.
import { h, icon, P } from "./dom.js";
import { L } from "./i18n.js";
import { site } from "./site.js";

P.open = "M14 4h6v6M20 4l-9 9M18 14v6H4V6h6";

const attrs = (name, url, blocked) => ({
  href: url, target: "_blank", rel: "noopener noreferrer", title: L("Ouvrir ", "Open ") + url,
  onclick: e => { e.stopPropagation(); if (blocked && !confirm(L(`${name} a été bloqué sur votre réseau. L'ouvrir quand même ?`, `${name} was blocked on your network. Open it anyway?`))) e.preventDefault(); },
  onkeydown: e => e.stopPropagation(),         // Entrée suit le lien au lieu d'ouvrir le détail de la ligne
});

/** Le nom lui-même, cliquable s'il désigne un site. */
export const link = (name, { b = 0, scheme } = {}) => { const u = site(name, scheme); return u ? h("a.ext", attrs(name, u, b), name) : name; };

/** Petit bouton à côté d'une ligne dont le clic sert déjà à filtrer. */
export const opener = (name, blocked) => { const u = site(name); return u && h("a.icon.go", { ...attrs(name, u, blocked), "aria-label": L("Ouvrir ", "Open ") + name }, icon("open")); };
