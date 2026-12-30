// Plan d'adressage : plages nommées d'un réseau, état de chaque appareil et corrections proposées.
import { h, icon, text, toast, dialog } from "./dom.js";
import { S, save } from "./state.js";
import { L, num, fault } from "./i18n.js";
import { TYPES, typeName } from "./marks.js";
import { load } from "./actions.js";
import { ask } from "./pages/settings.js";

const put = async (p, said) => { await save({ plan: p }); toast(said); await load().catch(() => {}); };
const quick = (p, said) => put(p, said).catch(x => toast(fault(x.code), "bad", 9000));
const id = mac => String(mac).toLowerCase();

/** Fiche d'une plage. */
function edit(n, r) {
  const base = n.subnet.split("/")[0].split(".").slice(0, 3).join(".") + ".", key = r?.id || "r" + Date.now().toString(36), on = new Set(r?.types), err = h("p.err", { role: "alert" });
  const box = (v, ph, max = 15) => h("input", { value: v, placeholder: ph, required: true, maxlength: max, spellcheck: "false", autocomplete: "off" });
  const name = box(r?.name || "", L("Serveurs", "Servers"), 40), from = box(r?.from || base, base + "10"), to = box(r?.to || base, base + "49");
  const kinds = h("div.chips", { role: "group", "aria-label": L("Types attendus", "Expected types") }, Object.entries(TYPES()).map(([k, t]) => h("button.chip", { type: "button", "aria-pressed": String(on.has(k)), onclick: e => { on.has(k) ? on.delete(k) : on.add(k); e.currentTarget.setAttribute("aria-pressed", String(on.has(k))); } }, t)));
  const d = dialog(r ? L("Modifier la plage", "Edit the range") : L("Nouvelle plage", "New range"), h("form.set", { onsubmit: async e => {
    e.preventDefault(); text(err, "");
    try { await put({ ranges: { [key]: { name: name.value.trim(), from: from.value.trim(), to: to.value.trim(), types: [...on] } } }, L("Plage enregistrée", "Range saved")); d.close(); } catch (x) { text(err, fault(x.code)); }
  } }, h("p.about", `${n.name}, ${n.subnet}`), h("label.fld", h("span", L("Nom", "Name")), name),
    h("div.two", h("label.fld", h("span", L("Première adresse", "First address")), from), h("label.fld", h("span", L("Dernière adresse", "Last address")), to)),
    h("div.fld", h("span", L("Types attendus", "Expected types")), kinds, h("small", L("Sans choix, tout appareil est accepté dans cette plage.", "With none selected, any device is accepted in this range."))), err,
    h("div.acts", h("button.pri", { type: "submit" }, L("Enregistrer", "Save")), r && h("button.danger", { type: "button", onclick: () => { d.close(); ask(L("Retirer cette plage ?", "Remove this range?"), L("Seul le plan change : aucun appareil ne change d'adresse.", "Only the plan changes: no device changes address."), L("Retirer", "Remove"), () => put({ ranges: { [key]: null } }, L("Plage retirée", "Range removed"))); } }, L("Retirer", "Remove")))));
}

/** Plages d'un réseau, avec leur occupation. */
/** Une plage survolée ressort dans la grille des adresses du même réseau. */
function light(e, i) {
  for (const c of e.currentTarget.closest(".panel")?.querySelectorAll(".agrid > *") || []) c.classList.toggle("dim", i !== null && +c.dataset.z !== i);
}

export const ranges = n => h("section.plan",
  h("header.nhead", h("h3", L("Plan d'adressage", "Address plan")), h("button", { type: "button", onclick: () => edit(n) }, icon("plus"), L("Ajouter une plage", "Add a range"))),
  n.ranges.length ? h("ul", n.ranges.map((r, i) => h("li" + (i < 8 ? ".z" + i : ".zx"), { onpointerenter: e => light(e, i), onpointerleave: e => light(e, null) }, h("button", { type: "button", onclick: () => edit(n, r) },
    h("b.zd", r.name), h("span.num", `${r.from} – ${r.to}`), h("small", r.types.length ? r.types.map(typeName).join(", ") : L("Tous les types", "All types")),
    h("small" + (r.left ? "" : ".full"), r.left ? L(`${num(r.dev)} appareil(s), ${num(r.left)} adresse(s) libre(s)`, `${num(r.dev)} device(s), ${num(r.left)} free address(es)`) : L("Plage pleine", "Range full")),
    r.free.length > 0 && h("small.num", L("Prochaines libres : ", "Next free: ") + r.free.slice(0, 3).join(", "))))))
    : h("p.about", L("Donnez un nom à des plages (serveurs, caméras…) pour voir les appareils qui ne sont pas à leur place.", "Name ranges (servers, cameras…) to see which devices are out of place.")));

const nameOf = (n, k) => n.ranges.find(r => r.id === k)?.name || "";

/** État d'un appareil dans le plan, et ce qu'on peut y faire. `move` ouvre la réservation avec l'adresse proposée. */
export function state(r, n, move) {
  const p = r.plan; if (!p) return "–";
  const at = nameOf(n, p.in), want = nameOf(n, p.to), valid = v => ({ ok: { [id(r.mac)]: v } });
  if (p.st === "ok") return h("div.pst", h("span.pill.in", icon("check"), L("Conforme", "As planned")), h("small", at || L("Validé hors plage", "Accepted outside any range")),
    p.hand && h("button.lk", { type: "button", onclick: () => quick(valid(null), L("Validation retirée", "Acceptance removed")) }, L("Retirer la validation", "Remove acceptance")));
  const out = p.st === "out";
  return h("div.pst", h("span.pill" + (out ? ".no" : ""), icon("warn"), out ? L("Hors plan", "Out of plan") : L("À confirmer", "To confirm")),
    h("small", out ? L(`Attendu dans ${want}`, `Expected in ${want}`) + (p.free ? "" : L(", mais la plage est pleine", ", but the range is full")) : [at, L("type inconnu ou non prévu", "unknown or unplanned type")].filter(Boolean).join(", ")),
    h("button.lk", { type: "button", onclick: () => quick(valid({ in: p.in || "-" }), L("Emplacement validé", "Placement accepted")) }, L("Valider ici", "Accept here")),
    out && p.free && n.on && h("button.lk", { type: "button", onclick: () => move(p.free) }, L(`Réserver ${p.free}`, `Reserve ${p.free}`)));
}
