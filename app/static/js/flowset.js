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
  ? [["out", L("sortant", "outbound")], ["in", L("entrant", "inbound")], ["lan", L("entre appareils", "between devices")], ["dns", "DNS"], ["no", L("bloqué", "blocked")]]
  : [["ok", L("autorisé", "allowed")], ["dns", "DNS"], ["no", L("bloqué", "blocked")]]).map(([k, n]) => h("span.lg", h("i", { css: { background: `var(--${k})` } }), n)));

export const settings = () => {
  const row = (name, k, list, hint) => h("div.fld", h("span", name), seg(list, look()[k], v => set(k, v)), hint && h("small", hint));
  dialog(L("Aspect de la carte en direct", "Live map appearance"), h("div.set",
    row(L("Place du DNS", "DNS position"), "dns", [["right", L("À droite", "On the right")], ["mid", L("Au milieu", "In the middle")]]),
    row(L("Couleur des connexions", "Connection colour"), "hue", [["way", L("Par sens", "By direction")], ["verdict", L("Autorisé ou bloqué", "Allowed or blocked")]]),
    row(L("Taille des appareils", "Device size"), "size", [["rate", L("Débit", "Rate")], ["count", L("Connexions", "Connections")], ["same", L("Identique", "Same")]]),
    row(L("Épaisseur des lignes", "Line width"), "link", [[true, L("Vitesse du lien", "Link speed")], [false, L("Identique", "Same")]], L("De 100 Mb/s à 10 Gb/s. Ligne fine : Wi-Fi ou vitesse inconnue.", "From 100 Mb/s to 10 Gb/s. Thin line: Wi-Fi or unknown speed.")),
    row(L("Vitesse de l'animation", "Animation speed"), "pace", [[.5, L("Lente", "Slow")], [1, L("Normale", "Normal")], [2, L("Rapide", "Fast")]]),
    h("p.hint", L("Ces choix restent dans ce navigateur.", "These choices stay in this browser."))));
};
export const gear = () => h("button.icon", { type: "button", "aria-label": L("Aspect de la carte", "Map appearance"), title: L("Aspect de la carte", "Map appearance"), onclick: settings }, icon("settings"));
