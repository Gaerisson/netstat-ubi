import { h, icon, fill, text } from "./dom.js";
import { S, on, client, fresh } from "./state.js";
import { L, rate } from "./i18n.js";
import { device, go } from "./table.js";
import { devIcon } from "./marks.js";
import { find } from "./finder.js";

/** La barre du haut : recherche, débit en direct, alertes et état de la liaison. */
export function topbar(pages, link) {
  let list = [], at = 0;
  const box = h("ul.tbar-list", { id: "found", role: "listbox", hidden: true, "aria-label": L("Résultats", "Results") });
  const input = h("input", { type: "search", role: "combobox", "aria-expanded": "false", "aria-controls": "found", "aria-autocomplete": "list", "aria-label": L("Chercher une page, un appareil, une adresse", "Find a page, a device, an address"), placeholder: L("Page, appareil, adresse…", "Page, device, address…"), autocomplete: "off", spellcheck: "false", autocapitalize: "off", oninput: () => { at = 0; draw(); }, onfocus: () => { if (input.value) draw(); }, onkeydown: keys });
  const close = () => { box.hidden = true; input.setAttribute("aria-expanded", "false"); input.removeAttribute("aria-activedescendant"); };
  const pick = x => {
    input.value = ""; close(); input.blur();
    if (x.kind === "page") location.href = x.href;
    else if (x.kind === "device") device(x.dev.ip || x.dev.id, x.dev);
    else if (x.go) go(x.go);
    else { sessionStorage.tool = "go"; const to = "#/tools?" + new URLSearchParams(x.tool); if (location.pathname !== "/") location.href = "/" + to; else location.hash = to; }
  };
  function draw() {
    if (!input.value.trim()) return close();
    list = find(input.value, pages(), S.net?.clients || [], L); at = Math.min(at, Math.max(0, list.length - 1));
    fill(box, list.length ? list.map((x, i) => h("li", { id: "found" + i, role: "option", "aria-selected": String(i === at), onpointerdown: e => e.preventDefault(), onclick: () => pick(x) },
      x.kind === "device" ? devIcon(x.dev) : icon(x.icon), h("span", x.name), x.note && h("small", x.note), x.kind === "device" && !x.dev.on && h("small.off", L("hors ligne", "offline")))) : h("li.none", L("Rien à ce nom.", "Nothing by that name.")));
    box.hidden = false; input.setAttribute("aria-expanded", "true"); mark();
  }
  function mark() { if (!list.length) return input.removeAttribute("aria-activedescendant"); [...box.children].forEach((e, i) => e.setAttribute("aria-selected", String(i === at))); input.setAttribute("aria-activedescendant", "found" + at); box.children[at].scrollIntoView({ block: "nearest" }); }
  function keys(e) {
    if (e.key === "Escape") { if (input.value) { e.preventDefault(); input.value = ""; close(); } else input.blur(); }
    else if (box.hidden || !list.length) return;
    else if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); at = (at + (e.key === "ArrowDown" ? 1 : list.length - 1)) % list.length; mark(); }
    else if (e.key === "Enter") { e.preventDefault(); pick(list[at]); }
  }
  const down = h("b"), up = h("b"), flow = h("a.tbar-flow", { href: "/#/usage", title: L("Débit Internet en ce moment", "Internet throughput right now") }, h("span", icon("down", L("Réception", "Download")), down), h("span", icon("up", L("Envoi", "Upload")), up));
  const count = h("i.badge", { hidden: true }), bell = h("a.tbar-bell", { href: "/#/alerts" }, icon("alerts"), count);
  const speed = () => { const w = S.net?.wans || []; flow.hidden = !w.length; const sum = k => w.reduce((n, x) => n + (x[k] || 0), 0); text(down, rate(sum("down"))); text(up, rate(sum("upl"))); };
  const alerts = () => { const n = fresh().filter(a => a.sev !== "info").length; count.hidden = !n; text(count, n); const t = n ? L(n > 1 ? n + " alertes à voir" : "1 alerte à voir", n > 1 ? n + " alerts to check" : "1 alert to check") : L("Aucune alerte à voir", "No alert to check"); bell.setAttribute("aria-label", t); bell.title = t; };
  const mac = /Mac|iPhone|iPad/.test(navigator.platform);
  const el = h("header.tbar", h("div.tbar-find", { role: "search" }, icon("search"), input, h("kbd", { "aria-hidden": "true" }, mac ? "⌘ K" : "Ctrl K"), box), h("span.grow"), flow, bell, link);
  const global = e => {
    if (document.querySelector("dialog[open]") || document.body.classList.contains("kiosk")) return;
    const typing = /^(INPUT|SELECT|TEXTAREA)$/.test(document.activeElement?.tagName);
    if ((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === "k" || e.key === "/" && !typing && !e.ctrlKey && !e.metaKey) { e.preventDefault(); input.focus(); input.select(); }
  };
  const away = e => { if (!el.contains(e.target)) close(); };
  addEventListener("keydown", global); addEventListener("pointerdown", away);
  speed(); alerts();
  const subs = [on("net", speed), on("status", alerts)];
  return { el, off: () => { subs.forEach(f => f()); removeEventListener("keydown", global); removeEventListener("pointerdown", away); } };
}
