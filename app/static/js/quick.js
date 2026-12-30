/* Actions rapides d'un appareil, les mêmes dans Appareils et dans DHCP. */
import { h, icon, toast } from "./dom.js";
import { S } from "./state.js";
import { L } from "./i18n.js";

const MAC = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i;
/** `c` : { id, ip, on } ; `after` : appelé quand un contrôle des ports est lancé ; `net` : proposer le blocage par la passerelle. */
export function quick(c, after) {
  const b = (i, t, f) => h("button.ib", { type: "button", title: t, "aria-label": t, onclick: e => { e.stopPropagation(); f(e.currentTarget); }, onkeydown: e => e.stopPropagation() }, icon(i));
  const tool = k => () => { sessionStorage.setItem("tool", "go"); location.hash = `#/tools?kind=${k}&target=${c.ip}`; };
  return h("span.qa", c.ip && c.on !== false && b("live", L("Suivre en direct", "Follow live"), async () => (await import("./table.js")).go({ dev: c.ip })),
    c.ip && (c.on === false ? b("play", L("Réveiller", "Wake up"), tool("wake")) : b("pulse", "Ping", tool("ping"))),
    c.on !== false && c.id && b("security", L("Vérifier ses ports", "Check its ports"), async e => { e.disabled = true; await (await import("./checks.js")).launch({ id: c.id }, () => { toast(L("Vérification lancée", "Check started")); after?.(); }, m => toast(m, "bad")); e.disabled = false; }),
    S.conf?.actions?.enabled && MAC.test(c.id || "") && b("stop", c.blocked ? L("Débloquer", "Unblock") : L("Bloquer ou débloquer", "Block or unblock"), async () => (await import("./actions.js")).block(c.id)));
}
