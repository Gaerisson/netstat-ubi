// Grille de widgets : ordre, taille et options appartiennent à l'utilisateur. La même grille sert à la vue d'ensemble et aux adresses d'affichage.
import { h, icon, fill, toast, dialog } from "./dom.js";
import { L } from "./i18n.js";
import { WIDGETS } from "./widgets.js";
import { calm } from "./canvas.js";

const clamp = (v, a, b) => Math.min(b, Math.max(a, v));
/** Accepte un nom seul (anciennes vues) ou { id, w, h, o }. Un widget inconnu est ignoré, jamais une erreur. */
export const place = list => (list || []).map(x => typeof x === "string" ? { id: x } : x).filter(x => x && WIDGETS[x.id]).map(x => ({ id: x.id, w: clamp(x.w || WIDGETS[x.id].w, 2, 12), h: clamp(x.h || WIDGETS[x.id].h, 2, 12), o: { ...x.o } }));
const pack = items => items.map(({ id, w, h, o }) => Object.keys(o).length ? { id, w, h, o } : { id, w, h });

/** Déplace en douceur les widgets de leur ancienne à leur nouvelle place. */
function glide(grid, change, skip) {
  const all = [...grid.children], was = new Map(all.map(e => [e, e.getBoundingClientRect()]));
  change();
  if (calm.matches) return;
  for (const e of grid.children) {
    const a = was.get(e), b = e.getBoundingClientRect();
    if (!a || e === skip || (a.left === b.left && a.top === b.top)) continue;
    e.animate([{ transform: `translate(${a.left - b.left}px,${a.top - b.top}px)` }, { transform: "none" }], { duration: 320, easing: "cubic-bezier(.2,.8,.2,1)" });
  }
}

/** Place des widgets les uns après les autres : chaque ligne remplit les 12 colonnes, à la même hauteur. */
export function arrange(ids) {
  const rows = [];
  for (const id of ids) {
    const { w, h } = place([id])[0], r = rows.at(-1);
    if (r && r.reduce((s, x) => s + x.w, 0) + w <= 12) r.push({ id, w, h }); else rows.push([{ id, w, h }]);
  }
  for (const r of rows) {
    const total = r.reduce((s, x) => s + x.w, 0), high = Math.max(...r.map(x => x.h));
    let left = 12;
    r.forEach((x, i) => { x.w = i === r.length - 1 ? left : Math.round(x.w * 12 / total); left -= x.w; x.h = high; });
  }
  return rows.flat();
}

export function board(root, { items, def = [], f = null, on, save, enter = true }) {
  let list = place(items), editing = false, before, cells = [];
  const grid = h("div.grid"), bar = h("div.editbar", { hidden: true, role: "toolbar", "aria-label": L("Personnaliser", "Customize") }), say = h("p.sr", { role: "status", "aria-live": "polite" });
  root.append(bar, grid, say);

  const size = c => { const { w, h: t } = c.it; c.e.style.setProperty("--w", w); c.e.style.setProperty("--m", w <= 3 ? 3 : w <= 6 ? 6 : 12); c.e.style.setProperty("--h", t); };
  function cell(it, n) {
    const p = WIDGETS[it.id], e = h("section.wg.panel.p-" + it.id, { tabindex: -1 }), c = { it, e };
    c.mount = () => {
      c.off?.();
      const body = h("div.pb"), t = it.o.title || p.name();
      const move = h("button.mv", { type: "button", title: L("Déplacer : glisser, ou flèches du clavier", "Move: drag, or arrow keys"), "aria-label": L(`Déplacer ${t}`, `Move ${t}`), onpointerdown: ev => drag(ev, c), onkeydown: ev => {
        const d = { ArrowLeft: -1, ArrowUp: -1, ArrowRight: 1, ArrowDown: 1 }[ev.key];
        if (!d) return;
        ev.preventDefault(); shift(c, list.indexOf(it) + d); move.focus();
      } }, icon("move"));
      const hold = h("button.rz", { type: "button", title: L("Redimensionner : glisser, ou flèches du clavier", "Resize: drag, or arrow keys"), "aria-label": L(`Redimensionner ${t}`, `Resize ${t}`), onpointerdown: ev => stretch(ev, c), onkeydown: ev => {
        const d = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] }[ev.key];
        if (!d) return;
        ev.preventDefault(); glide(grid, () => { it.w = clamp(it.w + d[0], 2, 12); it.h = clamp(it.h + d[1], 2, 12); size(c); }); told(c);
      } });
      fill(e, h("h2", move, h("span", t), h("span.ed", h("button", { type: "button", "aria-label": L(`Réglages de ${t}`, `Settings for ${t}`), title: L("Réglages", "Settings"), onclick: () => tune(c) }, icon("settings")), h("button", { type: "button", "aria-label": L(`Retirer ${t}`, `Remove ${t}`), title: L("Retirer", "Remove"), onclick: () => drop(c) }, icon("close")))), body, hold);
      const x = p.make(body, f, it.o), a = x.on ? on(x.on, x.draw) : null;
      x.draw?.();
      c.off = () => { a?.(); x.stop?.(); c.off = null; };
    };
    size(c);
    if (enter && n != null && !calm.matches) e.animate([{ opacity: 0, transform: "translateY(14px) scale(.985)" }, { opacity: 1, transform: "none" }], { duration: 460, delay: Math.min(n, 10) * 45, easing: "cubic-bezier(.2,.8,.2,1)", fill: "backwards" });
    return c;
  }
  // Le widget doit être dans la page avant d'être construit : sa taille décide du dessin.
  const build = n => { cells.forEach(c => c.off?.()); cells = list.map((it, i) => cell(it, n ? i : null)); fill(grid, cells.map(c => c.e)); cells.forEach(c => c.mount()); empty(); };
  const empty = () => { grid.querySelector(".none")?.remove(); if (!list.length) grid.append(h("p.empty.none", L("Aucun widget ici. ", "No widget here. "), editing ? L("Ajoutez-en un avec le bouton ci-dessus.", "Add one with the button above.") : "")); };
  const told = c => { say.textContent = L(`${WIDGETS[c.it.id].name()} : largeur ${c.it.w} sur 12, hauteur ${c.it.h}, position ${list.indexOf(c.it) + 1} sur ${list.length}`, `${WIDGETS[c.it.id].name()}: width ${c.it.w} of 12, height ${c.it.h}, position ${list.indexOf(c.it) + 1} of ${list.length}`); };

  function shift(c, to, skip) {
    const from = list.indexOf(c.it);
    to = clamp(to, 0, list.length - 1);
    if (to === from) return;
    glide(grid, () => {
      list.splice(to, 0, ...list.splice(from, 1)); cells.splice(to, 0, ...cells.splice(from, 1));
      // Les voisins bougent, jamais le widget tenu : le déplacer dans la page lui ferait perdre le pointeur.
      cells.slice(0, to).filter(x => x.e.compareDocumentPosition(c.e) & 2).forEach(x => c.e.before(x.e));
      let last = c.e;
      for (const x of cells.slice(to + 1)) { last.after(x.e); last = x.e; }
    }, skip);
    told(c);
  }
  function hold(ev, el, step, end) {
    ev.preventDefault(); el.setPointerCapture(ev.pointerId);
    const stop = () => { el.removeEventListener("pointermove", step); el.removeEventListener("pointerup", stop); el.removeEventListener("pointercancel", stop); end(); };
    el.addEventListener("pointermove", step); el.addEventListener("pointerup", stop); el.addEventListener("pointercancel", stop);
  }
  function drag(ev, c) {
    const { clientX: x0, clientY: y0 } = ev, start = c.e.getBoundingClientRect(), dx = x0 - start.left, dy = y0 - start.top;
    let last = 0;
    c.e.classList.add("held");
    hold(ev, ev.currentTarget, m => {
      const put = () => { c.e.style.transform = ""; const r = c.e.getBoundingClientRect(); c.e.style.transform = `translate(${m.clientX - dx - r.left}px,${m.clientY - dy - r.top}px)`; };
      put();
      if (m.clientY < 70) scrollBy(0, -14); else if (m.clientY > innerHeight - 70) scrollBy(0, 14);
      if (performance.now() - last < 160) return;
      const over = cells.find(o => { if (o === c) return false; const r = o.e.getBoundingClientRect(); return m.clientX > r.left && m.clientX < r.right && m.clientY > r.top && m.clientY < r.bottom; });
      if (over) { last = performance.now(); shift(c, cells.indexOf(over), c.e); put(); }
    }, () => { const r = c.e.getBoundingClientRect(); c.e.style.transform = ""; c.e.classList.remove("held"); const b = c.e.getBoundingClientRect(); if (!calm.matches) c.e.animate([{ transform: `translate(${r.left - b.left}px,${r.top - b.top}px)` }, { transform: "none" }], { duration: 260, easing: "cubic-bezier(.2,.8,.2,1)" }); });
  }
  function stretch(ev, c) {
    const gs = getComputedStyle(grid), gap = parseFloat(gs.columnGap) || 0, cols = gs.gridTemplateColumns.split(" ").length, cw = (grid.clientWidth + gap) / cols, rh = parseFloat(gs.gridAutoRows) + (parseFloat(gs.rowGap) || 0), { clientX: x0, clientY: y0 } = ev, w0 = c.it.w, h0 = c.it.h;
    c.e.classList.add("sizing");
    hold(ev, ev.currentTarget, m => {
      // Sous 12 colonnes (petit écran) la largeur est imposée par l'écran : seule la hauteur se règle.
      const w = cols === 12 ? clamp(w0 + Math.round((m.clientX - x0) / cw), 2, 12) : w0, t = clamp(h0 + Math.round((m.clientY - y0) / rh), 2, 12);
      if (w === c.it.w && t === c.it.h) return;
      glide(grid, () => { c.it.w = w; c.it.h = t; size(c); }, c.e); told(c);
    }, () => c.e.classList.remove("sizing"));
  }
  function drop(c) { const i = list.indexOf(c.it); glide(grid, () => { c.off?.(); c.e.remove(); list.splice(i, 1); cells.splice(i, 1); }); empty(); (cells[i] || cells[i - 1])?.e.focus(); }
  function add(id) {
    const it = place([id])[0], c = cell(it);
    list.push(it); cells.push(c); grid.append(c.e); c.mount(); empty();
    c.e.scrollIntoView({ block: "center", behavior: calm.matches ? "auto" : "smooth" });
    if (!calm.matches) c.e.animate([{ opacity: 0, transform: "scale(.9)" }, { opacity: 1, transform: "none" }], { duration: 380, easing: "cubic-bezier(.2,1.4,.4,1)" });
  }
  function catalogue() {
    const d = dialog(L("Ajouter un widget", "Add a widget"), h("div.cat", Object.entries(WIDGETS).map(([id, p]) => { const n = list.filter(x => x.id === id).length; return h("button", { type: "button", onclick: () => { d.close(); add(id); } }, icon(p.icon || "overview"), h("b", p.name()), h("small", p.about?.() || ""), n > 0 && h("span.tag", icon("check"), L("Déjà affiché", "Already shown"))); })), "wide");
  }
  function tune(c) {
    const p = WIDGETS[c.it.id], o = { ...c.it.o }, title = h("input", { value: o.title || "", maxlength: 60, placeholder: p.name() });
    const set = (k, v, dflt) => { if (v === dflt || v === "") delete o[k]; else o[k] = v; };
    const fields = (p.opts?.() || []).map(q => {
      const v = o[q.k] ?? q.d;
      if (q.type === "check") return h("label.ck", h("input", { type: "checkbox", checked: v, onchange: e => set(q.k, e.target.checked, q.d) }), q.name);
      if (q.pick) { const s = h("select", { onchange: () => set(q.k, typeof q.d === "number" ? +s.value : s.value, q.d) }, q.pick.map(([k, n]) => h("option", { value: k }, n))); s.value = v ?? ""; return h("label", q.name, s); }
      return h("label", q.name, h("input", { value: v ?? "", maxlength: 80, onchange: e => set(q.k, e.target.value.trim(), q.d) }));
    });
    const num = (k, n) => { const i = h("input", { type: "number", min: 2, max: 12, value: c.it[k], required: true }); return { i, l: h("label", n, i) }; }, w = num("w", L("Largeur (2 à 12)", "Width (2 to 12)")), t = num("h", L("Hauteur (2 à 12)", "Height (2 to 12)"));
    const checks = fields.filter(x => x.matches("label.ck")), rest = fields.filter(x => !x.matches("label.ck"));
    const d = dialog(p.name(), h("form", { onsubmit: e => {
      e.preventDefault(); set("title", title.value.trim());
      glide(grid, () => { c.it.o = o; c.it.w = clamp(+w.i.value, 2, 12); c.it.h = clamp(+t.i.value, 2, 12); size(c); c.mount(); }); d.close();
    } }, h("label", L("Titre", "Title"), title), rest, checks.length > 0 && h("fieldset", h("legend", L("Afficher", "Show")), h("div.cks", checks)), h("div.duo", w.l, t.l), h("div.acts", h("button.pri", { type: "submit" }, icon("check"), L("Appliquer", "Apply")))));
  }
  const mode = v => { editing = v; grid.classList.toggle("editing", v); bar.hidden = !v; empty(); api.onmode?.(v); };
  const done = h("button.pri", { type: "button", onclick: async () => { done.disabled = true; try { await save(pack(list)); mode(false); toast(L("Disposition enregistrée", "Layout saved")); } catch (e) { toast(e.message, "bad"); } finally { done.disabled = false; } } }, icon("save"), L("Enregistrer", "Save"));
  fill(bar, h("p", h("b", L("Personnalisation", "Customizing")), h("span", L("Glissez un widget par sa poignée, tirez son coin pour le redimensionner.", "Drag a widget by its handle, pull its corner to resize it."))), h("span.grow"),
    h("button", { type: "button", onclick: catalogue }, icon("plus"), L("Ajouter un widget", "Add a widget")),
    h("button", { type: "button", onclick: () => { list = place(def); build(true); } }, L("Disposition d'origine", "Default layout")),
    h("button", { type: "button", onclick: () => { list = place(before); build(); mode(false); } }, L("Annuler", "Cancel")), done);
  const api = { edit() { before = pack(list).map(x => ({ ...x, o: { ...x.o } })); mode(true); bar.scrollIntoView({ block: "nearest" }); }, stop() { cells.forEach(c => c.off?.()); }, onmode: null };
  build(true);
  return api;
}
