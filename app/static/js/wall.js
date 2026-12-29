import { h, icon, fill, toast } from "./dom.js";
import { S, on, api, now, alertData } from "./state.js";
import { L, ago, date, alertText, fault } from "./i18n.js";

const word = s => ({ bad: L("Grave", "Critical"), warn: L("Attention", "Warning"), info: L("Information", "Information") })[s];

/** Panneau qui couvre l'écran. Le serveur choisit les alertes, ce fichier les montre. */
function cover(list, seen) {
  const a = list[0], since = h("p.wsince"), rest = list.slice(1);
  const b = h("button.pri", { type: "button", onclick: () => seen(b) }, icon("check"), list.length > 1 ? L("J'ai tout vu", "Acknowledge all") : L("J'ai vu", "Acknowledge"));
  const e = h("section.wall." + a.sev, { role: "alertdialog", "aria-modal": "true", "aria-labelledby": "wall-t" },
    h("p.wsev", icon("warn"), word(a.sev)), h("h2", { id: "wall-t" }, alertText(a.kind, alertData(a))), since,
    rest.length ? h("ul", rest.slice(0, 4).map(x => h("li." + x.sev, icon("warn"), alertText(x.kind, alertData(x)))), rest.length > 4 && h("li", L(`et ${rest.length - 4} de plus`, `and ${rest.length - 4} more`))) : null, b);
  e.tick = () => fill(since, date(a.t), " (", L("il y a ", ""), ago(Math.max(0, (now() - a.t) / 1000)), L("", " ago"), ")");
  e.tick();
  return e;
}

/** Sur un écran d'affichage : suit l'état du serveur jusqu'à l'appel de la fonction rendue. */
export function wall() {
  let el, key = "";
  const drop = () => { el?.remove(); el = null; key = ""; };
  const draw = () => {
    const l = S.status?.wall || [], k = JSON.stringify(l);
    if (k === key) return;
    const held = el?.contains(document.activeElement);
    drop();
    if (!l.length) return;
    key = k;
    document.body.append(el = cover(l, async b => {
      b.disabled = true;
      try { S.status.wall = (await api("seen", { items: l.map(({ kind, dev, t }) => ({ kind, dev, t })) })).wall; draw(); }
      catch (x) { b.disabled = false; toast(fault(x.code), "bad"); }
    }));
    if (held || document.activeElement === document.body) el.querySelector("button").focus();
  };
  const off = on("status", draw), t = setInterval(() => el?.tick(), 10000);
  draw();
  return () => { off(); clearInterval(t); drop(); };
}

/** Essai depuis les réglages : rien n'est envoyé au serveur ni aux autres écrans. */
export function sample(sev) {
  const e = cover([{ kind: "test", dev: "", sev, data: {}, t: now() }], () => e.remove());
  e.addEventListener("keydown", x => x.key === "Escape" && e.remove());
  document.body.append(e);
  e.querySelector("button").focus();
}
