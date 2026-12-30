// Réglages et légende de la carte en direct.
import { h, icon, dialog } from "./dom.js";
import { L } from "./i18n.js";
import { seg } from "./panels.js";
import { read } from "./look.js";

const KEY = "flow";
let own = null;
export const look = () => own ||= read((() => { try { return localStorage.getItem(KEY); } catch { return null; } })());
const set = (k, v) => {
  own = { ...look(), [k]: v };
  try { localStorage.setItem(KEY, JSON.stringify(own)); } catch { /* navigation privée : valable jusqu'au rechargement */ }
  dispatchEvent(new Event("look"));
};
export const legend = () => h("p.legend.flowkey", (look().hue === "way"
  ? [["out", L("sortant", "outbound")], ["in", L("entrant", "inbound")], ["lan", L("entre appareils", "between devices")], ["dns", "DNS"], ["warn", L("reçu, décision inconnue", "received, decision unknown")], ["no", L("bloqué", "blocked")]]
  : [["ok", L("autorisé", "allowed")], ["dns", "DNS"], ["warn", L("reçu, décision inconnue", "received, decision unknown")], ["no", L("bloqué", "blocked")]]).map(([k, n]) => h("span.lg", h("i", { css: { background: `var(--${k})` } }), n)), h("span.lg", { title: L("Temps moyen mis par AdGuard pour répondre, réponses en mémoire et blocages compris. Ce n'est pas un ping.", "Average time AdGuard takes to answer, cached and blocked answers included. This is not a ping.") }, L("ms du DNS : temps de réponse moyen d'AdGuard, mémoire comprise", "DNS ms: AdGuard's average answer time, cache included")));

/** Le bouton du mode Fun : il garde sa place et le focus, et suit les autres cartes de la page. */
export const funny = () => {
  const off = matchMedia("(prefers-reduced-motion: reduce)").matches, about = off ? L("Votre appareil demande moins d'animations", "Your device asks for fewer animations") : L("Explosions, éclats et compteur de blocages, sur les cartes et les tableaux", "Explosions, shards and a block counter, on maps and tables");
  const b = h("button.fun", { type: "button", disabled: off, title: about, onclick: () => set("fun", !look().fun) }, icon("burst"), L("Fun", "Fun"));
  const show = () => b.setAttribute("aria-pressed", String(look().fun && !off));
  show(); addEventListener("look", show);
  return { el: b, stop: () => removeEventListener("look", show) };
};

export const settings = () => {
  const row = (name, k, list, hint) => h("div.fld", h("span", name), seg(list, look()[k], v => set(k, v)), hint && h("small", hint));
  dialog(L("Aspect de la carte en direct", "Live map appearance"), h("div.set",
    row(L("Place du DNS", "DNS position"), "dns", [["right", L("À droite", "On the right")], ["mid", L("Au milieu", "In the middle")]]),
    row(L("Couleur des connexions", "Connection colour"), "hue", [["way", L("Par sens", "By direction")], ["verdict", L("Autorisé ou bloqué", "Allowed or blocked")]]),
    row(L("Taille des appareils", "Device size"), "size", [["rate", L("Débit", "Rate")], ["count", L("Connexions", "Connections")], ["same", L("Identique", "Same")]]),
    row(L("Épaisseur des lignes", "Line width"), "link", [[true, L("Vitesse du lien", "Link speed")], [false, L("Identique", "Same")]], L("De 100 Mb/s à 10 Gb/s. Ligne fine : Wi-Fi ou vitesse inconnue.", "From 100 Mb/s to 10 Gb/s. Thin line: Wi-Fi or unknown speed.")),
    row(L("Vitesse de l'animation", "Animation speed"), "pace", [[.5, L("Lente", "Slow")], [1, L("Normale", "Normal")], [2, L("Rapide", "Fast")]]),
    row(L("Mode Fun", "Fun mode"), "fun", [[false, L("Non", "Off")], [true, L("Oui", "On")]], L("Explosions, traînées et compteur quand une connexion est bloquée. Vaut aussi pour la carte du monde et les tableaux.", "Explosions, trails and a counter when a connection is blocked. Also applies to the world map and tables.")),
    h("p.hint", L("Ces choix restent dans ce navigateur, sauf le mode Fun, à relancer à chaque visite.", "These choices stay in this browser, except Fun mode, to turn on at each visit."))));
};
export const gear = () => h("button.icon", { type: "button", "aria-label": L("Aspect de la carte", "Map appearance"), title: L("Aspect de la carte", "Map appearance"), onclick: settings }, icon("settings"));
