// Appareils dont le type n'est pas certain : un seul endroit pour confirmer ou corriger, en un clic.
import { h, icon, fill, toast } from "./dom.js";
import { S, save } from "./state.js";
import { L } from "./i18n.js";
import { TYPES, typeName, devIcon } from "./marks.js";

export const unsure = () => (S.net?.clients || []).filter(c => c.ask && !c.hidden);
export const why = c => ({
  none: () => L("Rien ne permet de reconnaître cet appareil.", "Nothing identifies this device."),
  brand: () => L(`Deviné d'après la marque seule${c.oui ? " (" + c.oui + ")" : ""}.`, `Guessed from the brand alone${c.oui ? " (" + c.oui + ")" : ""}.`),
  vague: () => L(`UniFi ne donne qu'une empreinte vague (« ${c.model || c.family} »), souvent fausse.`, `UniFi only gives a vague fingerprint (“${c.model || c.family}”), often wrong.`),
  clash: () => L(`UniFi le reconnaît comme « ${c.model || c.family} », son nom dit autre chose.`, `UniFi recognises it as “${c.model || c.family}”, its name says otherwise.`),
})[c.ask]?.() || "";

export function review(open) {
  const title = h("h2"), list = h("ul.asks"), box = h("section.panel.ask", { hidden: true }, title, h("p.hint", L("Votre choix est gardé et passe avant la détection.", "Your choice is kept and comes before detection.")), list), done = new Set();
  const set = async (c, type, e) => {
    e.disabled = true;
    try { await save({ devices: { [c.id]: { type } } }); done.add(c.id); draw(); toast(L("Enregistré : ", "Saved: ") + typeName(type)); }
    catch (x) { e.disabled = false; toast(L("Non enregistré : ", "Not saved: ") + x.code, "bad"); }
  };
  const pick = (c, t, main) => h("button" + (main ? ".pri" : ""), { type: "button", onclick: e => set(c, t, e.currentTarget) }, typeName(t));
  const line = c => {
    const other = h("select", { "aria-label": L("Type de ", "Type of ") + (c.name || c.ip || c.id), onchange: () => other.value && set(c, other.value, other) }, h("option", { value: "" }, L("Choisir le type", "Choose the type")), Object.entries(TYPES()).map(([k, n]) => h("option", { value: k }, n)));
    return h("li", devIcon(c), h("button.who.bare", { type: "button", onclick: () => open(c.ip || c.id) }, h("span.n1", c.name || c.ip || c.id), h("span.n2", [c.name && c.ip, why(c)].filter(Boolean).join(" – "))),
      h("span.acts", c.type && pick(c, c.type, c.ask === "brand"), c.also && pick(c, c.also), other));
  };
  let seen;
  const draw = () => {
    for (const c of S.net?.clients || []) if (!c.ask) done.delete(c.id);      // remis plus tard en automatique : il pourra revenir
    const l = unsure().filter(c => !done.has(c.id)), s = JSON.stringify(l.map(c => [c.id, c.name, c.ip, c.type, c.ask, c.also]));
    if (s === seen) return;
    if (l.length && document.activeElement?.matches("select") && list.contains(document.activeElement) && !document.activeElement.disabled) return;      // une liste ouverte ne se referme pas toute seule
    seen = s; box.hidden = !l.length;
    fill(title, icon("warn"), l.length > 1 ? L(`${l.length} types à confirmer`, `${l.length} types to confirm`) : L("Un type à confirmer", "One type to confirm"));
    fill(list, l.map(line));
  };
  return { box, draw };
}
