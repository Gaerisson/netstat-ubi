// Rangement et ordres de la page Services : nom, icône, ordre, masquage, repli, démarrage, arrêt et journaux.
import { h, icon, fill, dialog, toast } from "./dom.js";
import { S, api, save } from "./state.js";
import { L, num, hm, date, fault } from "./i18n.js";
import { unlocked } from "./actions.js";

/** État de l'affichage : recherche, filtre, mode « Personnaliser », comptes et ordres en cours. */
export const V = { q: "", only: "", edit: false, hits: 0, count: {}, busy: new Set(), draw: () => {}, load: async () => {} };
const clean = k => String(k).replace(/[^\w.:/-]/g, "_").slice(0, 160);
const prefs = () => S.conf?.services || {};
const mine = key => prefs().items?.[clean(key)] || {};
export const named = (key, name) => mine(key).name || name;
export const picking = () => !!(V.q || V.only);

/** Une ligne passe-t-elle le filtre ? Compte au passage, même quand la section est repliée. */
export function shows(key, words, { bad, off, news } = {}) {
  const p = mine(key);
  if (p.hidden) { V.count.hidden = (V.count.hidden || 0) + 1; if (!V.edit) return false; }
  else for (const [k, v] of Object.entries({ bad, off, news })) if (v) V.count[k] = (V.count[k] || 0) + 1;
  const ok = (!V.only || { bad, off, news }[V.only]) && (!V.q || [p.name, ...words].some(w => String(w ?? "").toLowerCase().includes(V.q)));
  if (ok) V.hits++;
  return !!ok;
}
export const veiled = key => mine(key).hidden ? ".veiled" : "";

/** Nom d'une ligne : icône et nom choisis, avec le vrai nom dessous quand il a été changé. */
export function who(key, dot, name, sub) {
  const p = mine(key);
  return h("span.gname", dot, p.icon && icon(p.icon), h("span.two", h("b", p.name || name), (p.name || sub) && h("small", p.name ? name : null, p.name && sub ? " " : null, sub)));
}

const PICK = "globe services devices monitors live play star bolt map wifi cable network dns wall lock security search table save in out speed settings tools alerts".split(" ");
export function customise(key, name) {
  const p = mine(key), field = h("input", { type: "text", maxlength: 60, value: p.name || "", placeholder: name }), hide = h("input", { type: "checkbox", checked: !!p.hidden });
  let pick = p.icon || "";
  const grid = h("div.picks", { role: "group", "aria-label": L("Icône", "Icon") }), draw = () => fill(grid, ["", ...PICK].map(k => h("button", { type: "button", "aria-pressed": String(k === pick), "aria-label": k || L("Aucune", "None"), onclick: () => { pick = k; draw(); } }, k ? icon(k) : L("Aucune", "None"))));
  draw();
  const send = async v => { try { await save({ services: { items: { [clean(key)]: v } } }); d.close(); } catch (x) { toast(fault(x.code), "bad", 9000); } };
  const d = dialog(name, h("form.set", { onsubmit: e => { e.preventDefault(); const n = field.value.trim(); send(n || pick || hide.checked ? { name: n, icon: pick, hidden: hide.checked } : null); } },
    h("label.fld", h("span", L("Nom affiché", "Displayed name")), field), h("div.fld", h("span", L("Icône", "Icon")), grid),
    h("label.check", hide, h("span", L("Masquer de la page Services", "Hide from the Services page"))),
    h("div.acts", h("button.pri", { type: "submit" }, L("Enregistrer", "Save")), (p.name || p.icon || p.hidden) && h("button", { type: "button", onclick: () => send(null) }, L("Tout remettre d'origine", "Restore the original")))));
}
export const pencil = (key, name) => h("button.icon", { type: "button", title: L("Personnaliser", "Customise"), "aria-label": L("Personnaliser ", "Customise ") + name, onclick: () => customise(key, name) }, icon("edit"));

/* ---- sections ---- */
export const shut = (key, closed = false) => !picking() && (prefs().folded || []).includes(clean(key)) !== closed;
const flip = async key => { const k = clean(key), l = prefs().folded || []; try { await save({ services: { folded: l.includes(k) ? l.filter(x => x !== k) : [...l, k].slice(-60) } }); } catch (x) { toast(fault(x.code), "bad", 9000); } };
/** Titre qui replie son contenu ; `closed` : replié tant qu'on ne l'a pas ouvert. */
export function fold(tag, key, title, note, tools, body, closed) {
  const off = shut(key, closed);
  return [h("div.shead.fold", h("button.foldb", { type: "button", "aria-expanded": String(!off), disabled: picking(), onclick: () => flip(key) }, icon("down"), h(tag, title)), note && h("span.sfacts", note), h("span.grow"), tools), !off && body];
}
export const fact = (label, v, bad) => h("span" + (bad ? ".warnt" : ""), h("b", v), " " + label);

export const arrange = keys => { const o = prefs().order || []; return [...keys].sort((a, b) => (o.includes(a) ? o.indexOf(a) : 99) - (o.includes(b) ? o.indexOf(b) : 99)); };
export function mover(key, keys) {
  const i = keys.indexOf(key), go = async n => { const l = [...keys]; l.splice(i, 1); l.splice(i + n, 0, key); try { await save({ services: { order: l } }); } catch (x) { toast(fault(x.code), "bad", 9000); } };
  return [h("button.icon", { type: "button", disabled: !i, "aria-label": L("Monter", "Move up"), title: L("Monter", "Move up"), onclick: () => go(-1) }, icon("up")), h("button.icon", { type: "button", disabled: i === keys.length - 1, "aria-label": L("Descendre", "Move down"), title: L("Descendre", "Move down"), onclick: () => go(1) }, icon("down"))];
}

/* ---- ordres ---- */
export const VERB = npm => ({ start: npm ? L("Réactiver", "Enable") : L("Démarrer", "Start"), stop: npm ? L("Suspendre", "Suspend") : L("Arrêter", "Stop"), restart: L("Redémarrer", "Restart") });
const sure = (title, why, label) => new Promise(ok => {
  let yes = false;
  const d = dialog(title, [h("p", why), h("div.acts", h("button.pri", { type: "button", onclick: () => { yes = true; d.close(); } }, label), h("button", { type: "button", onclick: () => d.close() }, L("Annuler", "Cancel")))]);
  d.done = () => ok(yes);
});
/** Demande confirmation sauf pour un démarrage, puis le code d'action, puis envoie l'ordre. */
async function order(key, body, verb, name, why) {
  const label = VERB(body.src === "npm")[verb];
  if (verb !== "start" && !await sure(`${label} ${name} ?`, why, label) || !await unlocked()) return;
  V.busy.add(key); V.draw();
  try { await api("host/do", { ...body, verb, name }); toast(L(`${label} : fait pour ${name}`, `${label}: done for ${name}`)); }
  catch (x) { toast(`${name} : ${x.code === "auth" ? L("refusé, la clé ou le compte n'a que le droit de lecture", "refused, the key or account is read-only") : fault(x.code)}`, "bad", 9000); }
  V.busy.delete(key); await V.load(); V.draw();
}
const small = (ic, label, name, fn, off) => h("button.icon", { type: "button", title: label, "aria-label": `${label} ${name}`, disabled: !!off, onclick: fn }, icon(ic));

export function boxActions(key, env, c) {
  if (V.busy.has(key)) return h("small.hint", L("En cours…", "Working…"));
  const o = { src: "portainer", env, id: c.id }, T = VERB(), run = c.state === "running" || c.state === "restarting", held = c.own && L("Bloqué : cet arrêt couperait l'outil ou Portainer.", "Locked: stopping it would cut the tool or Portainer off.");
  return [small("table", L("Journaux", "Logs"), c.name, () => logs(env, c)),
    run && small("undo", held || T.restart, c.name, () => order(key, o, "restart", c.name, L("Le conteneur s'arrête puis repart. Il ne répond plus pendant ce temps.", "The container stops then starts again. It does not answer meanwhile.")), held),
    run ? small("halt", held || T.stop, c.name, () => order(key, o, "stop", c.name, L("Le conteneur reste arrêté jusqu'à ce que vous le relanciez.", "The container stays stopped until you start it again.")), held)
      : small("play", T.start, c.name, () => order(key, o, "start", c.name))];
}
export function hostActions(key, kind, x, name) {
  if (V.busy.has(key)) return h("small.hint", L("En cours…", "Working…"));
  const T = VERB(true), o = { src: "npm", kind, id: x.id }, here = x.domains?.includes(location.hostname);
  return x.on ? small("pause", T.stop, name, () => order(key, o, "stop", name, (here ? L("Vous consultez NetStat Ubi par ce nom : la page va cesser de répondre. ", "You are viewing NetStat Ubi through this name: the page will stop answering. ") : "") + L("Nginx Proxy Manager cesse de servir cette adresse. Sa configuration est gardée.", "Nginx Proxy Manager stops serving this address. Its configuration is kept."))) : small("play", T.start, name, () => order(key, o, "start", name));
}

/** Lecteur du journal d'un conteneur, derrière le code d'action. */
export async function logs(env, c) {
  if (!await unlocked()) return;
  const find = h("input", { type: "search", placeholder: L("Chercher dans le journal", "Search the log"), "aria-label": L("Chercher dans le journal", "Search the log"), oninput: () => draw() }), pre = h("div.slog", { tabindex: 0 }), info = h("small.hint");
  let list = [];
  const draw = () => {
    const q = find.value.trim().toLowerCase(), l = q ? list.filter(x => x.text.toLowerCase().includes(q)) : list;
    fill(info, L(`${num(l.length)} ligne${l.length > 1 ? "s" : ""}`, `${num(l.length)} line${l.length === 1 ? "" : "s"}`));
    fill(pre, l.length ? l.map(x => h("p" + (x.err ? ".err" : ""), x.at ? h("time", { title: date(x.at * 1000) }, hm(x.at * 1000)) : null, h("span", x.text))) : h("p.empty", L("Rien à afficher.", "Nothing to show.")));
    pre.scrollTop = pre.scrollHeight;
  };
  const read = async () => { fill(info, L("Lecture…", "Reading…")); try { list = (await api("host/logs", { env, id: c.id })).lines; draw(); } catch (x) { fill(info); fill(pre, h("p.warn", icon("warn"), h("span", fault(x.code)))); } };
  dialog(L("Journal de ", "Log of ") + c.name, [h("div.tools", h("label.search", icon("search"), find), h("button", { type: "button", onclick: read }, icon("undo"), L("Relire", "Reload")), info), pre], "wide");
  read();
}

/** Un ordre passé depuis l'outil, en clair. */
export const deedText = e => `${VERB(e.src === "npm")[e.verb] || e.verb} ${e.name}`;
/** Ordres passés depuis l'outil, le plus récent en premier. */
export const deeds = l => h("ul.deeds", l.map(e => h("li", h("time", date(e.at * 1000)), h("span", `${VERB(e.src === "npm")[e.verb] || e.verb} `, h("b", e.name)), h("small" + (e.ok ? ".goodt" : ".warnt"), e.ok ? L("fait", "done") : fault(e.why)), h("small.hint", e.who || ""))));
