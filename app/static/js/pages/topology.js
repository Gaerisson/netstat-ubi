import { h, s, icon, fill, text, toast, dialog, sync } from "../dom.js";
import { S, on, save } from "../state.js";
import { L, num, rate, speed, ago, fault } from "../i18n.js";
import { TYPES, typeName } from "../marks.js";
import { layout, path } from "../tree.js";
import { thick, band, record, file } from "../cable.js";
import { drift } from "../drift.js";
import { LOOKS } from "../particles.js";
import { seg } from "../panels.js";
import { unsure, why } from "../unsure.js";
import { toSvg, toPng, give } from "../export.js";

const FIXED = ["net", "wan", "gw"], KEY = "topo-closed", MODE = "topo-view", WIDE = [250, 38];
const KIND = { net: () => "Internet", wan: () => L("Accès Internet", "Internet access"), gw: () => L("Passerelle", "Gateway"), sw: () => L("Commutateur", "Switch"), ap: () => L("Borne Wi-Fi", "Access point"), guess: () => L("Déduit", "Inferred"), dev: () => L("Appareil", "Device"), grp: () => L("Groupe", "Group") };
const FLOOR = { net: () => "Internet", wan: () => L("Accès", "Access"), gw: () => L("Passerelle", "Gateway"), sw: () => L("Switchs", "Switches"), ap: () => L("Bornes Wi-Fi", "Access points"), dev: () => L("Appareils", "Devices") };
const HOW = { unifi: () => L("lu dans UniFi", "read from UniFi"), lldp: () => L("annoncé par l'équipement (LLDP)", "announced by the equipment (LLDP)"), fdb: () => L("déduit de la table d'adresses d'un commutateur", "inferred from a switch address table"), port: () => L("déduit : plusieurs appareils partagent ce port", "inferred: several devices share this port"), manual: () => L("choisi par vous", "chosen by you"), none: () => L("emplacement inconnu : aucune source ne le donne", "unknown place: no source provides it") };
const GLYPH = { net: "globe", wan: "globe", gw: "wall", sw: "d-network", ap: "wifi", guess: "d-network", grp: "table" };
const client = id => S.net?.clients.find(c => c.id === id);
const glyph = n => n.icon ? "d-" + n.icon : GLYPH[n.k] || "d-" + (client(n.id)?.type || "");
const title = n => n.name || (n.k === "guess" ? L("Boîtier non identifié", "Unidentified box") : n.id);
const cut = (t, n) => t.length > n ? t.slice(0, n - 1).trimEnd() + "…" : t;
const slug = () => Math.random().toString(36).slice(2, 10);
const LOOK = "topo-look", FLOW = { fine: () => L("Points fins", "Fine dots"), comet: () => L("Comètes", "Comets"), flow: () => L("Traits", "Dashes"), off: () => L("Aucun", "None") };
const memory = () => { try { const v = JSON.parse(localStorage.getItem(KEY)); return Array.isArray(v) ? new Set(v) : null; } catch { return null; } };

export default function (root, query) {
  let closed = memory(), rich = false, edit = false, all = false, picked = null, view = null, free = false, lay = { nodes: [], by: new Map(), stages: [] }, flows = new Map(), found = "", drawn = "", area = null;
  let look = "fine";
  try { rich = localStorage.getItem(MODE) === "advanced"; const v = localStorage.getItem(LOOK); if (LOOKS.includes(v)) look = v; } catch { /* navigation privée : vue simple */ }
  const moved = new Map();                             // places choisies ici, le temps que le serveur les confirme
  const count = h("span.count"), stage = s("g"), floors = s("g.tf"), lines = s("g.tl"), extra = s("g.tx"), boxes = s("g.tb");
  stage.append(floors, lines, extra, boxes);
  const svg = s("svg.topo", { role: "group", "aria-label": L("Plan du réseau", "Network map") }, stage), none = h("p.empty"), side = h("section.panel.tside", { "aria-live": "off" }), lost = h("div.tlost");
  const find = h("input", { type: "search", placeholder: L("Nom, adresse, modèle…", "Name, address, model…"), "aria-label": L("Chercher sur le plan", "Search the map"), oninput: () => { found = find.value.trim().toLowerCase(); mark(); }, onkeydown: e => e.key === "Enter" && reach() });
  const toggle = (label, ic, get, fn) => { const b = h("button", { "aria-pressed": String(get()), onclick: () => { fn(); b.setAttribute("aria-pressed", String(get())); } }, icon(ic), label); return b; };
  const small = (label, ic, fn) => h("button.icon", { "aria-label": label, title: label, onclick: fn }, ic.length > 1 ? icon(ic) : ic);
  const grid = h("div.tgrid"), hint = h("p.hint"), fly = h("canvas.fly", { "aria-hidden": "true" });
  const flying = drift(fly, { view: () => view, look: () => look, links: () => [...lines.children].filter(e => e._f).map(e => ({ id: e._n.id, el: e.firstChild, down: e._f[0], up: e._f[1], dim: !!found && !hit(e._n) && !e._n.kids.some(hit) })) });

  /* Débits : ce que le lien mesure, sinon la somme de ce qui se trouve derrière. */
  function measure(nodes) {
    const kids = new Map(), out = new Map();
    for (const n of nodes) kids.set(n.p, [...kids.get(n.p) || [], n]);
    const go = (n, seen) => {
      if (seen.has(n.id)) return [0, 0]; seen.add(n.id);
      const c = client(n.id), w = n.k === "wan" && S.net?.wans.find(x => "wan:" + x.id === n.id), sum = [0, 0];
      for (const k of kids.get(n.id) || []) { const v = go(k, seen); sum[0] += v[0]; sum[1] += v[1]; }
      const own = w ? [w.down, w.upl] : c && c.on !== false ? [c.down, c.upl] : n.link.down != null || n.link.upl != null ? [n.link.down, n.link.upl] : null;
      const v = own ? [own[0] || 0, own[1] || 0] : sum;
      out.set(n.id, v); return v;
    };
    for (const n of nodes) if (!out.has(n.id) && !nodes.some(p => p.id === n.p)) go(n, new Set());
    return out;
  }
  const flow = n => n.k === "grp" ? n.kids.reduce((a, c) => { const v = flow(c); return [a[0] + v[0], a[1] + v[1]]; }, [0, 0]) : flows.get(n.id) || [0, 0];

  function draw() {
    const T = S.topo, nodes = T?.nodes || [];
    for (const [id, p] of moved) { const n = nodes.find(x => x.id === id); if (!n || n.x === p.x && n.y === p.y) moved.delete(id); }
    none.hidden = nodes.length > 0; box.hidden = !nodes.length;
    if (!nodes.length) {
      const text = T ? [L("Aucun équipement connu. ", "No known equipment. "), h("a", { href: "#/settings/unifi" }, L("Brancher la passerelle UniFi", "Connect the UniFi gateway")), L(" ou ", " or "), h("a", { href: "#/settings/switches" }, L("ajouter un commutateur", "add a switch")), "."] : L("Lecture du réseau…", "Reading the network…");
      if (drawn !== "none" + !!T) { drawn = "none" + !!T; fill(none, text); }
      return;
    }
    flows = measure(nodes);
    if (!closed) {                                     // première visite : les branches chargées restent repliées pour garder un plan lisible
      closed = new Set();
      if (nodes.length > 45) for (const n of nodes) if (!FIXED.includes(n.k) && nodes.filter(c => c.p === n.id && c.k === "dev").length > 6) closed.add(n.id);
    }
    lay = layout(nodes.map(n => moved.has(n.id) ? { ...n, ...moved.get(n.id) } : n), closed, all, rich ? WIDE : undefined);
    area = extent();
    sync(floors, lay.stages, f => f.k, () => s("g", null, s("rect"), s("text")), (e, f) => {
      const [q, t] = e.children; for (const [k, v] of Object.entries({ x: area.x1, y: f.y, width: area.x2 - area.x1, height: f.h })) q.setAttribute(k, v);
      text(t, FLOOR[f.k]()); t.setAttribute("x", area.x1 + 14); t.setAttribute("y", f.y + f.h / 2 + 4);
    });
    sync(lines, lay.nodes.filter(n => lay.by.has(n.up1)), n => n.id, () => s("g", null, s("path.w"), s("text")), wire);
    sync(extra, (T.links || []).filter(l => lay.by.has(l.a) && lay.by.has(l.b)), l => l.id, l => s("g.tm." + l.how, null, s("path.w"), s("text")), tie);
    sync(boxes, lay.nodes, n => n.id, make, paint);
    const inf = nodes.filter(n => !["net", "wan", "dev"].includes(n.k)).length, dev = nodes.filter(n => n.k === "dev").length;
    text(count, L(`${inf} équipements, ${dev} appareils`, `${inf} infrastructure, ${dev} devices`));
    const gone = nodes.filter(n => n.hidden), sig = gone.map(n => n.id + n.name).join();
    if (lost._s !== sig) { lost._s = sig; fill(lost, gone.length > 0 && [h("h3", L("Masqués", "Hidden")), h("div.tools", gone.map(n => h("button", { onclick: () => store({ nodes: { [n.id]: { hidden: false } } }, L("Affiché", "Shown")) }, icon("eye"), title(n))))]); }
    if (!view) fit();
    mark(); inspect(); flying.wake();
  }
  const facts = n => { const l = n.link || {}; return [n.port != null && "port " + n.port, speed(l.speed), l.wifi && "Wi-Fi", l.wifi && l.sig != null && num(l.sig) + " dBm", l.vlan && "VLAN " + l.vlan, l.poe > 0 && "PoE " + num(l.poe, 1) + " W"].filter(Boolean).join(", "); };
  function wire(e, n) {
    const p = lay.by.get(n.up1), d = path(p, n), [a, b] = flow(n), [w, t] = e.children;
    if (w.getAttribute("d") !== d) w.setAttribute("d", d);
    e._n = n; e._f = [a, b];
    const cls = "tk" + (n.sure ? "" : " maybe") + (n.up ? "" : " down") + (n.link.wifi ? " air" : "") + (n.link.err > 0 ? " err" : "");
    if (e.getAttribute("class") !== cls) e.setAttribute("class", cls);
    const size = rich && n.k !== "grp" && n.k !== "wan" ? thick(n.link.speed) : n.leaf ? 1.6 : Math.min(5, 1.8 + Math.log10(1 + a + b));
    if (w._t !== size) { w._t = size; w.style.strokeWidth = size; }
    const l = n.link, q = !rich || n.leaf || n.k === "grp" ? "" : facts(n);
    text(t, q); t.setAttribute("x", n.x + 8); t.setAttribute("y", n.y - 8);
  }
  function tie(e, l) {
    const a = lay.by.get(l.a), b = lay.by.get(l.b), [w, t] = e.children;
    w.setAttribute("d", path(a, b)); text(t, l.label);
    t.setAttribute("x", (a.x + b.x) / 2); t.setAttribute("y", (a.y + b.y + b.h) / 2 - 6);
  }
  function make(n) {
    const e = s("g", { tabindex: 0, role: "button", onclick: x => { if (dragged) return; pick(n.id); if (x.detail === 2 && e._n.total) fold(n.id); }, onkeydown: keys }, s("rect.bx", { rx: 10 }), s("g.gl"), s("text.t1"), s("text.t2"), s("text.t3"), s("circle.dot", { r: 4 }), s("g.fo", { onclick: x => { x.stopPropagation(); if (!dragged) fold(n.id); } }, s("rect", { rx: 10, height: 20 }), s("text")));
    return e;
  }
  function paint(e, n) {
    const [bx, gl, t1, t2, t3, dot, fo] = e.children, [a, b] = flow(n), leaf = n.leaf, x0 = -n.w / 2;
    e._n = n;
    const cls = `tn k-${n.k}${leaf ? " leaf" : ""}${n.up ? "" : " down"}${n.sure || n.k === "net" ? "" : " maybe"}${n.hidden ? " ghost" : ""}${client(n.id)?.ask ? " ask" : ""}${n.id === picked ? " on" : ""}`;
    if (e._c !== cls) e.setAttribute("class", e._c = cls);
    const at = `translate(${n.x} ${n.y})`; if (e._a !== at) e.setAttribute("transform", e._a = at);
    const g = glyph(n), size = leaf ? 20 : 26;
    if (gl._g !== g + n.w) { gl._g = g + n.w; const i = icon(g); i.setAttribute("width", size); i.setAttribute("height", size); i.setAttribute("x", x0 + 11); i.setAttribute("y", (n.h - size) / 2); gl.replaceChildren(i); }
    const put = (t, x, y, v) => { text(t, v); if (t._p !== x + "," + y) { t._p = x + "," + y; t.setAttribute("x", x); t.setAttribute("y", y); } };
    if (e._w !== n.w) { e._w = n.w; bx.setAttribute("x", x0); bx.setAttribute("width", n.w); bx.setAttribute("height", n.h); }
    const c = client(n.id), up = a + b >= .02, tot = up ? rate(a + b) : "", px = x0 + (leaf ? 39 : 48);
    const sub = leaf ? n.k === "grp" ? L(`${n.inside} appareils`, `${n.inside} devices`) : rich ? facts(n) : [n.ip || c?.ip, n.link.net].filter(Boolean).join(", ")
      : n.k === "guess" ? L("Switch ou hôte de VM", "Switch or VM host") : n.k === "wan" ? n.up ? n.id.slice(4) : L("Hors ligne", "Offline") : n.model || n.brand || KIND[n.k]();
    put(t1, px, leaf ? 16 : 23, cut(title(n), leaf ? (up ? 13 : 21) + (rich ? 10 : 0) : 19));
    put(t2, px, leaf ? 30 : 39, cut(sub, leaf ? rich ? 40 : 24 : 25));
    leaf ? put(t3, n.w / 2 - 10, 16, tot) : put(t3, px, 53, n.k === "net" ? "" : up ? `↓ ${rate(a)}  ↑ ${rate(b)}` : n.ip || c?.ip || "");
    dot.setAttribute("cx", n.w / 2 - 10); dot.setAttribute("cy", leaf ? 28 : 11);
    dot.setAttribute("class", "dot " + (!n.up ? "no" : n.link.err > 0 || n.err ? "warn" : leaf ? "off" : "ok"));
    const can = n.total > 0 && n.k !== "net", shut = closed.has(n.id);
    fo.style.display = can ? "" : "none";
    if (can) {
      const v = shut ? "+ " + n.inside : "−", fw = shut ? 18 + 7 * String(n.inside).length + 12 : 24, [r, ft] = fo.children, cx = leaf ? n.w / 2 - fw / 2 - 26 : 0;
      text(ft, v); r.setAttribute("x", cx - fw / 2); r.setAttribute("width", fw); r.setAttribute("y", n.h - (leaf ? 14 : 2)); ft.setAttribute("x", cx); ft.setAttribute("y", n.h + (leaf ? 0 : 12));
    }
    const name = [title(n), KIND[n.k](), sub, tot, !n.up && L("hors ligne", "offline"), !n.sure && n.k !== "net" && L("déduit", "inferred"), can && shut && L(`${n.inside} repliés`, `${n.inside} folded`)].filter(Boolean).join(", ");
    if (e._l !== name) e.setAttribute("aria-label", e._l = name);
  }
  const hit = n => [title(n), n.model, n.ip, client(n.id)?.ip, n.id, n.brand, n.group].some(v => v && String(v).toLowerCase().includes(found));
  function mark() { for (const e of boxes.children) e.classList.toggle("dim", !!found && !hit(e._n) && !e._n.kids.some(hit)); flying.wake(); svg.classList.toggle("edit", edit); }

  /* Vue : déplacer, agrandir. */
  const place = () => { stage.setAttribute("transform", `translate(${view.x} ${view.y}) scale(${view.k})`); flying.wake(); };
  /** Place prise par le plan, avec à gauche la marge où chaque étage porte son nom. */
  function extent() {
    const N = lay.nodes, x = Math.min(...N.map(n => n.x - n.w / 2)), y = Math.min(...N.map(n => n.y), ...lay.stages.map(f => f.y)), low = lay.stages.at(-1);
    return { x1: x - 118, y1: y, x2: Math.max(...N.map(n => n.x + n.w / 2)) + 26, y2: Math.max(...N.map(n => n.y + n.h), low.y + low.h) };
  }
  function fit() {
    const W = svg.clientWidth; if (!W || !lay.nodes.length) return;
    const { x1, y1, x2, y2 } = area;
    svg.style.setProperty("--tall", Math.ceil((y2 - y1) * Math.min(1.15, W / (x2 - x1))) + "px");      // cadre aux proportions du plan : pas de vide autour
    const H = svg.clientHeight, k = Math.min(1.15, Math.max(.3, Math.min(W / (x2 - x1), H / (y2 - y1))));
    view = { k, x: (W - (x1 + x2) * k) / 2, y: (H - (y1 + y2) * k) / 2 }; free = false; place();
  }
  function zoom(f, cx = svg.clientWidth / 2, cy = svg.clientHeight / 2) {
    if (!view) return;
    const k = Math.min(2.5, Math.max(.15, view.k * f)), r = k / view.k;
    view = { k, x: cx - (cx - view.x) * r, y: cy - (cy - view.y) * r }; free = true; place();
  }
  function show(id) { const n = lay.by.get(id); if (!n) return; const k = Math.max(view.k, .8); view = { k, x: svg.clientWidth / 2 - n.x * k, y: svg.clientHeight / 2 - (n.y + n.h / 2) * k }; free = true; place(); }
  function reach() {
    const n = found && (S.topo?.nodes || []).find(hit); if (!n) return toast(L("Rien de ce nom sur le plan", "Nothing by that name on the map"), "warn");
    if (n.hidden) all = true;
    for (let p = n, i = 0; p && i < 60; i++) { closed.delete(p.p); if (p.group) closed.delete(`g:${p.p || ""}:${p.group}`); p = S.topo.nodes.find(x => x.id === p.p); }
    keep(); draw(); pick(n.id); show(n.id);
  }
  const keep = () => { try { localStorage.setItem(KEY, JSON.stringify([...closed])); } catch { /* navigation privée : le repli n'est pas retenu */ } };
  function fold(id) { closed.has(id) ? closed.delete(id) : closed.add(id); keep(); draw(); if (!free) fit(); }
  const pts = new Map(); let grab = null, dragged = false, pinch = 0;
  const spot = e => { const r = svg.getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top]; };
  svg.addEventListener("wheel", e => { e.preventDefault(); zoom(Math.exp(-e.deltaY * (e.deltaMode ? .05 : .0015)), ...spot(e)); }, { passive: false });
  svg.addEventListener("pointerdown", e => {
    if (e.button || !view) return;
    pts.set(e.pointerId, spot(e)); dragged = false;
    const n = e.target.closest?.(".tn")?._n;
    grab = pts.size > 1 ? null : { at: spot(e), view: { ...view }, node: edit && n && n.k !== "grp" ? { id: n.id, x: n.x, y: n.y } : null };
    if (pts.size === 2) { const [a, b] = [...pts.values()]; pinch = Math.hypot(a[0] - b[0], a[1] - b[1]); }
  });
  svg.addEventListener("pointermove", e => {
    if (!pts.has(e.pointerId)) return;
    const p = spot(e); pts.set(e.pointerId, p);
    if (pts.size === 2) { const [a, b] = [...pts.values()], d = Math.hypot(a[0] - b[0], a[1] - b[1]); if (pinch && d) zoom(d / pinch, (a[0] + b[0]) / 2, (a[1] + b[1]) / 2); pinch = d; dragged = true; return; }
    if (!grab) return;
    const dx = p[0] - grab.at[0], dy = p[1] - grab.at[1];
    if (!dragged && Math.hypot(dx, dy) < 5) return;
    if (!dragged) { dragged = true; svg.setPointerCapture(e.pointerId); svg.classList.add("grab"); }
    if (grab.node) { moved.set(grab.node.id, { x: Math.round(grab.node.x + dx / view.k), y: Math.round(grab.node.y + dy / view.k) }); draw(); }
    else { view = { ...view, x: grab.view.x + dx, y: grab.view.y + dy }; free = true; place(); }
  });
  const drop = e => {
    if (!pts.delete(e.pointerId)) return;
    const n = dragged && grab?.node; grab = null; pinch = 0; svg.classList.remove("grab");
    if (n) commit(n.id);
    setTimeout(() => { dragged = false; }, 0);
  };
  svg.addEventListener("pointerup", drop); svg.addEventListener("pointercancel", drop);
  svg.addEventListener("click", e => { if (!dragged && !e.target.closest(".tn")) pick(null); });
  let later;
  const commit = id => { const p = moved.get(id); if (p) store({ nodes: { [id]: p } }).then(ok => { if (!ok) { moved.delete(id); draw(); } }); };
  function keys(e) {
    const n = e.currentTarget._n, d = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] }[e.key];
    if (e.key === "Enter") { e.preventDefault(); pick(n.id); }
    else if (e.key === " " && n.total) { e.preventDefault(); fold(n.id); }
    else if (e.key === "Escape") pick(null);
    else if (d && edit && n.k !== "grp") { e.preventDefault(); const q = e.shiftKey ? 50 : 10; moved.set(n.id, { x: n.x + d[0] * q, y: n.y + d[1] * q }); draw(); clearTimeout(later); later = setTimeout(() => commit(n.id), 700); }
  }

  /* Enregistrement : `topo` pour le plan, `devices` pour le nom et le type d'un client. */
  async function store(topo, said, devices) {
    try { await save({ ...(topo ? { topo } : {}), ...(devices ? { devices } : {}) }); if (said) toast(said); return true; }
    catch (x) { toast(L("Non enregistré : ", "Not saved: ") + fault(x.code), "bad"); return false; }
  }

  function pick(id) { if (picked === id) return; picked = id; side._s = null; for (const e of boxes.children) e.classList.toggle("on", e._n.id === id); inspect(); }
  const opt = (v, t, cur) => h("option", { value: v, selected: v === cur }, t);
  const below = id => { const out = new Set([id]); for (let grew = true; grew;) { grew = false; for (const n of S.topo.nodes) if (out.has(n.p) && !out.has(n.id)) { out.add(n.id); grew = true; } } return out; };
  const byName = l => [...l].sort((a, b) => (a.k === "dev") - (b.k === "dev") || title(a).localeCompare(title(b)));
  const fld = (t, e, help) => h("label.fld", h("span", t), e, help && h("small", help));

  let pen = null;
  const editing = v => { edit = v; pen?.setAttribute("aria-pressed", String(v)); more.hidden = !v; side._s = null; mark(); inspect(); };
  /* Ouvre la fiche d'un élément, prête à modifier : l'appareil que rien ne situe se place en un geste. */
  const settle = id => { if (picked !== id) pick(id); editing(true); side.scrollIntoView({ block: "nearest" }); side.querySelector("#tparent")?.focus(); };
  function inspect() {
    const n = lay.by.get(picked) || S.topo?.nodes.find(x => x.id === picked);
    grid.classList.toggle("picked", !!n);
    if (!n) { if (side._s !== "") { side._s = ""; fill(side, h("h2", L("Lecture du plan", "Reading the map")), legend()); } return; }
    const sig = n.id + edit + JSON.stringify([n.name, n.icon, n.p, n.port, n.group, n.hidden, n.how, n.edited, n.x != null, closed.has(n.id), (S.topo.links || []).filter(l => l.a === n.id || l.b === n.id)]);
    if (side._s !== sig && !(side._id === n.id && side.contains(document.activeElement) && side._dirty)) {
      side._s = sig; side._id = n.id; side._dirty = false; side._live = h("dl");
      fill(side, h("header.thead", h("span.tglyph", icon(glyph(n))), h("div", h("h2", title(n)), h("p.n2", KIND[n.k]())), h("button.icon", { "aria-label": L("Fermer", "Close"), onclick: () => pick(null) }, icon("close"))), side._live, n.how === "none" && !edit && h("div.acts", h("button.pri", { onclick: () => settle(n.id) }, icon("edit"), L("Indiquer où il est branché", "Say where it is plugged in"))), acts(n), edit && n.k !== "grp" ? form(n) : n.k !== "grp" && h("p.hint", L("Passez en mode Modifier pour renommer, déplacer ou rattacher cet élément.", "Switch to Edit mode to rename, move or reattach this item.")), ports(n));
    }
    live(n);
  }
  function live(n) {
    const c = client(n.id), up = S.topo.nodes.find(x => x.id === n.p), [a, b] = flow(n), l = n.link || {}, no = () => h("span.off", L("non fournie", "not provided"));
    const rows = [
      [L("État", "State"), n.up ? L("En ligne", "Online") : L("Hors ligne", "Offline")],
      n.k !== "net" && [L("Débit", "Traffic"), `↓ ${rate(a)}  ↑ ${rate(b)}`],
      up && n.k !== "wan" && [L("Relié à", "Connected to"), title(up) + (n.port != null ? ", port " + n.port : "")],
      !FIXED.includes(n.k) && n.k !== "grp" && [L("Lien connu par", "Link known from"), HOW[n.how]?.()],
      !["net", "wan", "grp"].includes(n.k) && [L("Vitesse du lien", "Link speed"), speed(l.speed) || no()],
      (l.net || l.vlan) && [L("Réseau", "Network"), [l.net, l.vlan && "VLAN " + l.vlan].filter(Boolean).join(", ")],
      l.wifi && (l.sig ?? c?.sig) != null && [L("Signal", "Signal"), num(l.sig ?? c.sig) + " dBm"], l.poe != null && [L("PoE fourni", "PoE supplied"), num(l.poe, 1) + " W"], l.err != null && [L("Erreurs du port", "Port errors"), num(l.err)],
      n.model && [L("Modèle", "Model"), n.model], n.brand && [L("Marque", "Brand"), n.brand], (n.ip || c?.ip) && [L("Adresse IP", "IP address"), n.ip || c.ip],
      c?.oui && [L("Fabricant", "Maker"), c.oui], c?.uptime && [L("Connecté depuis", "Connected for"), ago(c.uptime)], n.err && [L("Lecture SNMP", "SNMP reading"), fault(n.err)],
    ].filter(Boolean), sig = JSON.stringify(rows.map(r => [r[0], r[1]?.textContent ?? r[1]]));
    if (side._live._s !== sig) { side._live._s = sig; fill(side._live, rows.map(([k, v]) => [h("dt", k), h("dd", v)])); }
  }
  function acts(n) {
    return h("div.acts",
      client(n.id) && h("button", { onclick: async () => (await import("../table.js")).device(n.id) }, icon("devices"), L("Ouvrir la fiche", "Open details")),
      n.total > 0 && n.k !== "net" && h("button", { onclick: () => fold(n.id) }, icon(closed.has(n.id) ? "down" : "up"), closed.has(n.id) ? L("Déplier", "Unfold") : L("Replier", "Fold")));
  }
  function form(n) {
    const known = client(n.id), conf = S.conf?.topo?.nodes?.[n.id] || {}, own = (known ? S.conf?.devices?.[n.id] : conf) || {}, kind = known ? "type" : "icon", free = !FIXED.includes(n.k), away = below(n.id);
    const name = h("input", { maxlength: 60, value: own.name || "", placeholder: title(n) }), type = h("select", opt("", L("Automatique", "Automatic"), own[kind] || ""), Object.entries(TYPES()).map(([k, t]) => opt(k, t, own[kind] || "")));
    const par = h("select", { id: "tparent" }, opt("", L("Automatique", "Automatic"), conf.parent || ""), byName(S.topo.nodes.filter(x => !away.has(x.id) && x.k !== "net" && x.k !== "wan")).map(x => opt(x.id, title(x), conf.parent || "")));
    const port = h("input", { type: "number", min: 0, max: 9999, value: conf.port ?? "" }), groups = [...new Set(S.topo.nodes.map(x => x.group).filter(Boolean))], grp = h("input", { maxlength: 40, value: conf.group || "", list: "tgroups" }), hid = h("input", { type: "checkbox", role: "switch", checked: !!conf.hidden });
    const links = (S.topo.links || []).filter(l => l.how === "manual" && (l.a === n.id || l.b === n.id));
    const send = async e => {
      e.preventDefault(); side._dirty = false;
      const node = { hidden: hid.checked, group: grp.value.trim() }, dev = {};
      if (free) Object.assign(node, { parent: par.value, port: par.value && port.value !== "" ? +port.value : null });
      Object.assign(known ? dev : node, { name: name.value.trim(), [kind]: type.value });
      side._s = null;
      if (!await store({ nodes: { [n.id]: node } }, L("Enregistré", "Saved"), known && { [n.id]: dev })) side._dirty = true;
    };
    return h("form.tform", { onsubmit: send, oninput: () => { side._dirty = true; } },
      fld(L("Nom", "Name"), name), fld(L("Icône", "Icon"), type),
      free && [fld(L("Relié à", "Connected to"), par, L("Votre choix prime sur la détection.", "Your choice overrides detection.")), fld(L("Port de l'équipement au-dessus", "Port on the equipment above"), port),
        fld(L("Groupe", "Group"), grp, L("Les éléments du même groupe et du même parent sont réunis.", "Items with the same group and parent are gathered.")), h("datalist", { id: "tgroups" }, groups.map(g => h("option", { value: g }))),
        h("label.sw", hid, h("span", h("b", L("Masquer sur le plan", "Hide on the map"))))],
      h("div.acts", h("button.pri", { type: "submit" }, L("Enregistrer", "Save")),
        n.man || conf.added ? h("button.danger", { type: "button", onclick: () => { side._dirty = false; store({ nodes: { [n.id]: null } }, L("Équipement retiré", "Equipment removed")).then(ok => ok && pick(null)); } }, icon("trash"), L("Retirer", "Remove"))
          : Object.keys(conf).length > 0 && h("button", { type: "button", onclick: () => { side._dirty = false; side._s = null; moved.delete(n.id); store({ nodes: { [n.id]: null } }, L("Position et rattachement automatiques", "Automatic place and link")); } }, L("Revenir à l'automatique", "Back to automatic"))),
      links.length > 0 && [h("h3", L("Liens ajoutés", "Added links")), h("ul.plain", links.map(l => h("li.tlink", h("span", title(S.topo.nodes.find(x => x.id === (l.a === n.id ? l.b : l.a)) || { id: "" }), l.label && " : " + l.label), h("button.icon", { type: "button", "aria-label": L("Retirer ce lien", "Remove this link"), onclick: () => store({ links: { [l.id]: null } }, L("Lien retiré", "Link removed")) }, icon("trash")))))]);
  }
  function ports(n) {
    if (!n.ports?.length) return n.k === "sw" && h("p.hint", L("Ports : non fournis par cet équipement.", "Ports: not provided by this equipment."));
    return h("div", h("h3", "Ports"), h("ul.tports", n.ports.map(p => {
      const at = S.topo.nodes.filter(x => x.p === n.id && x.port === p.i), say = [p.name || "Port " + p.i, p.up ? speed(p.speed) || L("actif", "up") : L("libre", "down"), p.poe > 0 && "PoE " + num(p.poe, 1) + " W", p.errors > 0 && L(`${num(p.errors)} erreurs`, `${num(p.errors)} errors`), at.map(title).join(", ")].filter(Boolean).join(", ");
      return h("li" + (p.up ? ".up" : "") + (p.errors > 0 ? ".err" : ""), { title: say }, h("b", p.i), h("span", p.up ? at.map(title).join(", ") || L("actif", "up") : L("libre", "down")), h("small", p.up ? speed(p.speed) : ""), n.k === "sw" && p.poe > 0 && S.conf?.actions?.enabled && h("button.icon", { type: "button", title: L("Redémarrer l'alimentation", "Restart the power"), "aria-label": L(`Redémarrer l'alimentation du port ${p.i}`, `Restart the power of port ${p.i}`), onclick: async () => (await import("../actions.js")).run("poe", { mac: n.id, port: p.i }) }, icon("bolt")));
    })));
  }
  const legend = () => [rich && h("ul.tleg", [[100, L("Moins de 1 Gb/s ou vitesse inconnue", "Below 1 Gb/s or unknown speed")], [1000, "1 Gb/s"], [2500, L("2,5 ou 5 Gb/s", "2.5 or 5 Gb/s")], [10000, L("10 Gb/s et plus", "10 Gb/s and above")]].map(([v, t]) => h("li", h("i.b" + band(v)), t))), h("ul.tleg",
    [["sure", L("Trait plein : liaison lue dans un équipement", "Solid line: link read from equipment")], ["maybe", L("Pointillé : liaison déduite ou inconnue", "Dotted line: inferred or unknown link")], ...(look === "off" ? [] : [["fd", L("Vers le bas : données reçues", "Going down: data received")], ["fu", L("Vers le haut : données envoyées. Plus il y a de trafic, plus c'est serré et rapide", "Going up: data sent. More traffic means closer and faster")]]), ["man", L("Trait violet : lien que vous avez ajouté", "Purple line: link you added")]].map(([k, t]) => h("li", h("i." + k), t))),
    unsure().length > 0 && h("p.hint.askp", h("i"), h("a", { href: "#/devices" }, L(`Cadre orange : ${unsure().length} type(s) à confirmer`, `Orange frame: ${unsure().length} type(s) to confirm`))),
    h("p.hint", L("Cliquez sur un élément pour ses détails. La molette agrandit, glisser déplace le plan, le bouton sous un équipement replie sa branche.", "Click an item for its details. The wheel zooms, dragging moves the map, the button under an equipment folds its branch.")),
    h("p.hint", L("« Boîtier non identifié » : plusieurs appareils sont vus sur un même port, il y a donc un switch ou un hôte de machines virtuelles entre les deux.", "“Unidentified box”: several devices are seen on one port, so a switch or a virtual machine host sits in between."), " ", h("a", { href: "#/settings/switches" }, L("Lire vos commutateurs en SNMP", "Read your switches over SNMP")))];

  function addNode() {
    const name = h("input", { maxlength: 60, required: true }), kind = h("select", opt("sw", KIND.sw()), opt("ap", KIND.ap()), opt("dev", KIND.dev())), par = h("select", byName(S.topo?.nodes.filter(x => x.k !== "net" && x.k !== "wan") || []).map(x => opt(x.id, title(x), S.topo.nodes.find(g => g.k === "gw")?.id))), port = h("input", { type: "number", min: 0, max: 9999 });
    const d = dialog(L("Ajouter un équipement", "Add equipment"), h("form.tform", { onsubmit: async e => { e.preventDefault(); const id = "m:" + slug(); if (await store({ nodes: { [id]: { added: kind.value, name: name.value.trim(), parent: par.value, port: port.value === "" ? null : +port.value } } }, L("Équipement ajouté", "Equipment added"))) d.close(); } },
      h("p", L("Pour un équipement que rien ne détecte. Son état ne sera pas surveillé.", "For equipment nothing detects. Its state will not be monitored.")), fld(L("Nom", "Name"), name), fld(L("Type", "Type"), kind), fld(L("Relié à", "Connected to"), par), fld(L("Port de l'équipement au-dessus", "Port on the equipment above"), port), h("div.acts", h("button.pri", { type: "submit" }, L("Ajouter", "Add")))));
  }
  function addLink() {
    const list = () => byName(S.topo?.nodes || []).map(x => opt(x.id, title(x), picked)), a = h("select", list()), b = h("select", list()), label = h("input", { maxlength: 60, placeholder: L("Fibre, secours, agrégat…", "Fibre, backup, bond…") }), err = h("p.err", { role: "alert" });
    const d = dialog(L("Ajouter un lien", "Add a link"), h("form.tform", { onsubmit: async e => { e.preventDefault(); if (a.value === b.value) return text(err, L("Choisissez deux éléments différents.", "Choose two different items.")); if (await store({ links: { [slug()]: { a: a.value, b: b.value, label: label.value.trim() } } }, L("Lien ajouté", "Link added"))) d.close(); } },
      h("p", L("Un lien en plus de l'arbre : secours, second câble, liaison directe.", "A link on top of the tree: backup, second cable, direct link.")), fld(L("De", "From"), a), fld(L("À", "To"), b), fld(L("Étiquette", "Label"), label), err, h("div.acts", h("button.pri", { type: "submit" }, L("Ajouter", "Add")))));
  }
  const tidy = () => {
    const at = Object.entries(S.conf?.topo?.nodes || {}).filter(([, c]) => c.x != null);
    if (!at.length) return toast(L("Aucun élément déplacé", "Nothing was moved"), "warn");
    moved.clear(); store({ nodes: Object.fromEntries(at.map(([id]) => [id, { x: null, y: null }])) }, L("Disposition automatique rétablie", "Automatic layout restored")).then(ok => { if (ok) free = false; });
  };
  async function send(kind) {
    const N = lay.nodes, when = Date.now(); if (!N.length) return toast(L("Rien à exporter", "Nothing to export"), "warn");
    try {
      if (kind === "json") {
        const real = new Set((S.topo?.nodes || []).filter(n => all || !n.hidden).map(n => n.id));
        return give(JSON.stringify(record(S.topo.nodes.filter(n => real.has(n.id)), (S.topo.links || []).filter(l => real.has(l.a) && real.has(l.b)), client, when), null, 2), file(kind, when), "application/json");
      }
      const { x1, y1, x2, y2 } = area;
      const pic = toSvg(stage, [x1, y1, x2 - x1, y2 - y1], L("Plan du réseau", "Network map"));
      give(kind === "svg" ? pic.text : await toPng(pic), file(kind, when), "image/svg+xml");
    } catch { toast(L("Le navigateur n'a pas pu créer le fichier", "The browser could not create the file"), "bad"); }
  }
  const more = h("div.tools.tedit", { hidden: true }, h("button", { onclick: addNode }, icon("plus"), L("Équipement", "Equipment")), h("button", { onclick: addLink }, icon("link"), L("Lien", "Link")), h("button", { onclick: tidy }, L("Ranger automatiquement", "Tidy automatically")), h("span.hint", L("Glissez un élément pour le déplacer, ou flèches du clavier. Sa branche le suit.", "Drag an item to move it, or use the arrow keys. Its branch follows.")));
  const box = h("div.tmap", svg, fly, h("div.tzoom", small(L("Agrandir", "Zoom in"), "+", () => zoom(1.25)), small(L("Réduire", "Zoom out"), "−", () => zoom(.8)), small(L("Tout voir", "Fit"), "full", fit)));
  grid.append(box, side);
  fill(root, h("header.head", h("h1", L("Topologie", "Topology")), count),
    h("div.tools", h("label.search", find), pen = toggle(L("Modifier", "Edit"), "edit", () => edit, () => editing(!edit)),
      toggle(L("Vue avancée", "Advanced view"), "link", () => rich, () => { rich = !rich; try { localStorage.setItem(MODE, rich ? "advanced" : "simple"); } catch { /* navigation privée */ } side._s = null; draw(); fit(); }),
      toggle(L("Voir les masqués", "Show hidden"), "eye", () => all, () => { all = !all; draw(); }),
      h("button", { onclick: () => { closed = new Set(lay.nodes.some(n => n.total && !FIXED.includes(n.k) && !closed.has(n.id)) ? lay.nodes.filter(n => n.total && !FIXED.includes(n.k)).map(n => n.id) : []); keep(); draw(); fit(); } }, icon("table"), L("Tout replier ou déplier", "Fold or unfold all")),
      h("span.tlook", h("span.n2", L("Trafic", "Traffic")), seg(LOOKS.map(k => [k, FLOW[k]()]), look, k => { look = k; try { localStorage.setItem(LOOK, k); } catch { /* navigation privée */ } side._s = null; inspect(); flying.wake(); })),
      h("span.texp", { role: "group", "aria-label": L("Exporter le plan", "Export the map") }, h("span.n2", L("Exporter", "Export")), ["svg", "png", "json"].map(k => h("button", { onclick: () => send(k) }, k.toUpperCase())))),
    more, none, h("div.twrap", grid), lost);
  const size = new ResizeObserver(() => { if (view && !free) fit(); else if (!view) draw(); });
  size.observe(svg); draw();
  let want = query?.get("at"); const seek = () => { if (want && S.topo?.nodes.some(n => n.id === want)) { const id = want; want = null; settle(id); } }; seek();
  const off = on("topo net conf", () => { if (!grab?.node || !dragged) draw(); seek(); });
  return () => { off(); flying.stop(); size.disconnect(); clearTimeout(later); };
}
