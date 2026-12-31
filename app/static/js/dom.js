// Petites briques d'interface. Tout texte passe par textContent : rien de ce qui vient du réseau n'est lu comme du HTML.
const NS = "http://www.w3.org/2000/svg";
const put = (e, kids) => { for (const k of kids.flat(9)) if (k != null && k !== false && k !== "") e.append(k.nodeType ? k : String(k)); return e; };
const set = (e, p) => {
  for (const [k, v] of Object.entries(p || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "css") for (const [n, x] of Object.entries(v)) e.style.setProperty(n, x);
    else if (k === "value" || k === "checked") e[k] = v;
    else e.setAttribute(k, v === true ? "" : v);
  }
  return e;
};
/** h("div.classe", {attributs}, enfants…) */
export function h(tag, p, ...kids) {
  const [name, ...cls] = tag.split("."), e = document.createElement(name || "div");
  if (cls.length) e.className = cls.join(" ");
  if (p && (p.nodeType || Array.isArray(p) || typeof p !== "object")) { kids.unshift(p); p = null; }
  return put(set(e, p), kids);
}
export function s(tag, p, ...kids) {
  const [name, ...cls] = tag.split("."), e = document.createElementNS(NS, name);
  if (cls.length) e.setAttribute("class", cls.join(" "));
  return put(set(e, p), kids);
}
export const fill = (e, ...kids) => { e.replaceChildren(); return put(e, kids); };
export const text = (e, v) => { v = String(v ?? ""); if (e.textContent !== v) e.textContent = v; };

/** Met une liste à jour sans recréer les lignes qui n'ont pas changé. */
export function sync(box, items, key, make, update) {
  const old = new Map([...box.children].map(e => [e._k, e]));
  let at = box.firstChild;
  for (const it of items) {
    const k = key(it);
    let e = old.get(k);
    if (e) old.delete(k); else { e = make(it); e._k = k; }
    if (update) update(e, it);
    if (e === at) at = at.nextSibling; else box.insertBefore(e, at);
  }
  for (const e of old.values()) e.remove();
}

export const P = {
  tools: "M14.5 6.500a4 4 0 0 1 5-3.300l-2.700 2.700 1.300 2 2.300.300 0 0a4 4 0 0 1-5.600 3.100L8 19.200a2.200 2.200 0 0 1-3.200-3.200l7.900-6.800a4 4 0 0 1 1.800-2.700z",
  security: "M12 3l8 3v6c0 4.500-3.300 7.800-8 9-4.700-1.200-8-4.500-8-9V6zM8.500 12l2.500 2.500 4.500-5",
  threats: "M12 3l8 3v6c0 4.500-3.300 7.800-8 9-4.700-1.200-8-4.500-8-9V6zM12 8v5M12 16h.01",
  cols: "M4 5h16v14H4zM9.3 5v14M14.6 5v14", undo: "M4 9h10a5 5 0 0 1 0 10H8M4 9l4-4M4 9l4 4",
  machines: "M3 5h13v9H3zM7 18h5M9.500 14v4M18 5h3v13h-3zM19.500 8v.01",
  monitors: "M3 12h4l2.5-6 5 12 2.5-6h4", pulse: "M3 12h4l2.5-6 5 12 2.5-6h4", services: "M12 3l8 4.5-8 4.5-8-4.5zM4 12l8 4.5 8-4.5M4 16.5l8 4.5 8-4.5",
  dhcp: "M4 5h16v14H4zM8 9h3M8 12h8M8 15h5M14 9h2", packets: "M4 5h16v5H4zM4 14h9v5H4zM17 14h3v5h-3zM8 5v5M8 14v5", ports: "M3 12h10M9 8l4 4-4 4M14 4h6v16h-6",
  to: "M4 12h16M14 6l6 6-6 6", move: "M12 3v18M3 12h18M9 6l3-3 3 3M9 18l3 3 3-3M6 9l-3 3 3 3M18 9l3 3-3 3", map: "M9 4 3 6v14l6-2 6 2 6-2V4l-6 2zM9 4v14M15 6v14", globe: "M12 3a9 9 0 1 0 .01 0M3 12h18M12 3c5 5 5 13 0 18M12 3c-5 5-5 13 0 18", speed: "M4 18a9 9 0 1 1 16 0M12 14l4-5M12 14h.01",
  overview: "M3 12h4l3-8 4 16 3-8h4", topology: "M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM12 8v4M6 16v-4h12v4", live: "M4 6h16M4 12h10M4 18h13", devices: "M3 5h13v9H3zM7 18h5M18 9h3v10h-5v-3", network: "M4 14h16v6H4zM8 17h.01M12 17h.01M12 14V9M7 7a7 7 0 0 1 10 0M9.5 9.5a3.5 3.5 0 0 1 5 0",
 logs: "M4 5h2M9 5h11M4 12h2M9 12h11M4 19h2M9 19h7",
  alerts: "M6 16V11a6 6 0 0 1 12 0v5l2 2H4zM10 21h4", settings: "M4 7h9M17 7h3M4 17h3M11 17h9M13 4v6M7 14v6", check: "M4 12.5l5 5L20 6.5", stop: "M5.5 5.5l13 13M12 3a9 9 0 1 0 .01 0", deny: "M4 6h16M4 12h8M4 18h7M15 15l5 5M20 15l-5 5", dns: "M10.5 4a6.5 6.5 0 1 0 .01 0M15.5 15.5L21 21",
  wall: "M3 5h18v14H3zM3 9.7h18M3 14.3h18M9 5v4.7M15 9.7v4.6M9 14.3V19", in: "M12 4v12M7 11l5 5 5-5M4 20h16", out: "M12 20V8M7 13l5-5 5 5M4 4h16", lan: "M4 12h16M8 8l-4 4 4 4M16 8l4 4-4 4", close: "M5 5l14 14M19 5L5 19", pause: "M8 5v14M16 5v14", halt: "M7 7h10v10H7z", play: "M7 4l13 8-13 8z",
  burst: "M12 2.500l1.900 5.600 5.300-2.700-2.700 5.300 5 1.300-5 1.300 2.700 5.300-5.300-2.700L12 21.500l-1.900-5.600-5.300 2.700 2.700-5.300-5-1.300 5-1.300-2.700-5.300 5.300 2.700z", star: "M12 3l2.8 5.8 6.2.9-4.5 4.4 1.1 6.3L12 17.4 6.4 20.4l1.1-6.3L3 9.700l6.200-.9z", table: "M3 5h18v14H3zM3 10h18M3 14.500h18M10 5v14", down: "M12 4v14M6 12l6 6 6-6", up: "M12 20V6M6 12l6-6 6 6", hide: "M3 3l18 18M10 6a10 10 0 0 1 11 6 13 13 0 0 1-2.500 3.500M6.500 8A13 13 0 0 0 3 12a10 10 0 0 0 12 5.500", eye: "M3 12a10 10 0 0 1 18 0 10 10 0 0 1-18 0M12 9.500a2.500 2.500 0 1 0 .01 0",
  menu: "M4 6h16M4 12h16M4 18h16", search: "M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM21 21l-4.3-4.3", lock: "M5 11h14v9H5zM8 11V8a4 4 0 0 1 8 0v3", link: "M10 14a4 4 0 0 0 6 0l3-3a4 4 0 0 0-6-6l-1 1M14 10a4 4 0 0 0-6 0l-3 3a4 4 0 0 0 6 6l1-1", save: "M5 4h11l4 4v12H5zM8 4v5h7M8 20v-6h8v6", full: "M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5", trash: "M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13", edit: "M4 20l1-4L16 5l3 3L8 19zM14 7l3 3", wifi: "M4 9.500a12 12 0 0 1 16 0M7 13a7.500 7.500 0 0 1 10 0M12 18h.01", cable: "M8 3v5M16 3v5M5 8h14v4a7 7 0 0 1-14 0zM12 19v3", bolt: "M13 3L5 14h6l-1 7 8-11h-6z", warn: "M12 4l9 16H3zM12 10v4M12 17h.01", info: "M12 3a9 9 0 1 0 .01 0M12 11v5M12 8h.01", plus: "M12 5v14M5 12h14",
};
export const icon = (n, label) => s("svg.ic", { viewBox: "0 0 24 24", ...(label ? { role: "img", "aria-label": label } : { "aria-hidden": "true" }) }, s("path", { d: P[n] || P.info }));

export function toast(msg, kind = "ok", ms = 5000) {
  let box = document.getElementById("toasts");
  if (!box) document.body.append(box = h("div", { id: "toasts", "aria-live": "polite" }));
  const e = h("div.toast." + kind, icon({ ok: "check", bad: "warn", warn: "warn" }[kind] || "info"), h("span", msg), h("button.icon", { "aria-label": "×", onclick: () => e.remove() }, icon("close")));
  box.append(e);
  setTimeout(() => { e.classList.add("bye"); setTimeout(() => e.remove(), 300); }, ms);
}
/** Fenêtre de dialogue native : focus, Échap et lecture d'écran gérés par le navigateur. */
export function dialog(title, body, cls = "") {
  const d = h("dialog" + (cls && "." + cls), { "aria-label": title, onclose: () => { d.remove(); d.done?.(); }, onclick: e => e.target === d && d.close() },
    h("header", h("h2", title), h("button.icon", { "aria-label": "×", onclick: () => d.close() }, icon("close"))), h("div.dbody", body));
  document.body.append(d);
  d.showModal();
  return d;
}
