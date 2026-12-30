// Carte plein cadre, en trois visuels : le monde (et, au clic, tout ce qui a été enregistré avec un pays), les flux en direct, le réseau.
import { h, fill, icon, text } from "../dom.js";
import { on, api, nameOf, client } from "../state.js";
import { L, num, date, country, fault, way } from "../i18n.js";
import { port } from "../doors.js";
import { WIDGETS } from "../widgets.js";
import { RANGES, seg } from "../panels.js";
import { bars } from "../charts.js";
import { device } from "../table.js";
import { appIcon, appName, devIcon } from "../marks.js";
import { flag } from "../flags.js";
import topology from "./topology.js";

const go = f => { location.hash = "#/live?" + new URLSearchParams(f); };

const VISUALS = ["world", "flow", "net"];

export default function map(root, q) {
  let cc = /^[A-Z]{2}$/.test(q.get("cc") || "") ? q.get("cc") : "", span = +(RANGES().find(r => r[0] === +q.get("s"))?.[0] || 86400), asked = 0, timer, from = null, leave = null, vis = VISUALS.includes(q.get("v")) ? q.get("v") : "world";
  const stage = h("section.panel.mapstage"), side = h("aside.panel.mapside", { "aria-live": "polite", hidden: true }), page = h("div.mapgrid"), say = h("p.muted");
  // l'adresse suit le pays ouvert sans reconstruire la page : elle peut être partagée ou rechargée
  const keep = () => history.replaceState(null, "", "#/map" + (vis !== "world" ? "?v=" + vis : cc ? "?" + new URLSearchParams({ cc, s: span }) : ""));
  const pick = k => { from = document.activeElement; cc = k; keep(); open(); side.querySelector("button.close")?.focus({ preventScroll: true }); if (matchMedia("(max-width: 1100px)").matches) side.scrollIntoView({ block: "start" }); };
  const close = () => { cc = ""; asked++; clearTimeout(timer); keep(); side.hidden = true; page.classList.remove("open"); from?.isConnected && from.focus(); };

  const open = () => {
    clearTimeout(timer);
    if (!cc) return;
    const body = h("div.mapbody", h("p.muted", L("Lecture…", "Reading…"))), k = cc;
    side.hidden = false; page.classList.add("open");
    fill(side, h("div.head", h("h2", flag(k), " ", country(k)), h("button.icon.close", { type: "button", "aria-label": L("Fermer le détail", "Close details"), onclick: close }, icon("close"))),
      seg(RANGES(), span, v => { span = v; keep(); load(); }), body,
      h("p.hint", L("La passerelle ne donne pas de volume par pays : ce sont des nombres de connexions.", "The gateway gives no volume per country: these are connection counts.")),
      h("a.btn", { href: "#/live?" + new URLSearchParams({ cc: k }) }, icon("live"), L("Voir les connexions", "See the connections")));
    const load = async () => {
      clearTimeout(timer); const n = ++asked;
      try {
        const d = await api(`country?cc=${k}&s=${span}`);
        if (n !== asked) return;
        show(body, d, k);
      } catch (x) {
        if (n !== asked) return;
        fill(body, h("p.empty", x.code === "slow" ? L("Trop de connexions à compter sur cette période. Choisissez une période plus courte.", "Too many connections to count over this period. Choose a shorter one.") : fault(x.code)));
        if (x.code === "slow") return;
      }
      timer = setTimeout(load, 30e3);
    };
    load();
  };

  const show = (el, d, k) => {
    if (d.last == null) return fill(el, h("p.empty", L("Aucune connexion avec ce pays sur cette période.", "No connection with this country over this period.")));
    const since = { cc: k, since: span }, at = el.scrollTop;
    const line = (s, [a, b]) => h("tr", h("th", { scope: "row" }, icon(s), " ", way(s)), h("td.r", num(a)), h("td.r", num(b)));
    const part = (name, rows, o) => { if (!rows?.length) return null; const box = h("div"); bars(box, rows, o); return h("section", h("h3", name), box); };
    fill(el,
      h("table.mapsum", h("thead", h("tr", h("th", L("Sens", "Direction")), h("th.r", L("Autorisées", "Allowed")), h("th.r", L("Bloquées", "Blocked")))), h("tbody", line("out", d.out), line("in", d.in))),
      d.seen > 0 && h("p.muted", L(`${num(d.seen)} essai(s) sur un port ouvert, notés avant la décision du pare-feu : non comptés comme autorisés.`, `${num(d.seen)} attempt(s) on an open port, logged before the firewall decides: not counted as allowed.`)),
      h("p.muted", L("Dernière connexion : ", "Last connection: "), date(d.last)),
      part(L("Appareils", "Devices"), d.devices, { icon: i => devIcon(client(i), true), label: i => nameOf(i) || i, title: i => i, onpick: device }),
      part(L("Applications", "Apps"), d.apps, { icon: appIcon, label: appName, onpick: app => go({ ...since, app }) }),
      part(L("Destinations", "Destinations"), d.dst, { out: true, onpick: dst => go({ ...since, dst }) }),
      part(L("Adresses qui frappent à la porte", "Addresses knocking at the door"), d.src, { onpick: src => go({ ...since, src }) }),
      part(L("Ports demandés", "Requested ports"), d.port, { label: p => { const [n, pr] = p.split("/"); return port(+n) + " " + pr.toUpperCase(); }, onpick: p => { const [n, pr] = p.split("/"); go({ ...since, port: n, pr }); } }));
    el.scrollTop = at;
  };

  const widget = (name, o) => { fill(page, stage, side); fill(stage); stage.className = "panel mapstage"; const w = WIDGETS[name].make(stage, null, o), off = on(w.on, w.draw); w.draw(); return () => { off(); w.stop?.(); }; };
  const SHOW = {
    world: [() => L("Les connexions des 15 dernières minutes, en direct. Choisissez un pays pour voir son détail.", "Connections of the last 15 minutes, live. Pick a country to see its details."), () => { const stop = widget("world", { pick }); open(); return stop; }],
    flow: [() => L("Chaque point est une connexion, de l'appareil vers Internet ou vers un autre appareil.", "Each dot is a connection, from the device to the Internet or to another device."), () => widget("flow", {})],
    net: [() => L("Ce qui est branché sur quoi. Déplacez un appareil ou choisissez son branchement avec « Modifier ».", "What is plugged into what. Move a device or choose what it is plugged into with “Edit”."), () => { const box = h("div.mapnet"); fill(page, box); return topology(box); }],
  };
  const change = v => { leave?.(); clearTimeout(timer); asked++; cc = vis === v ? cc : ""; vis = v; side.hidden = true; page.classList.remove("open"); keep(); text(say, SHOW[v][0]()); leave = SHOW[v][1](); };
  root.append(h("header.head", h("h1", L("Carte", "Map")), say, seg([["world", [icon("globe"), L("Monde", "World")]], ["flow", [icon("live"), L("Flux en direct", "Live flow")]], ["net", [icon("network"), L("Réseau", "Network")]]], vis, change)), page);
  change(vis);
  const esc = e => { if (e.key === "Escape" && cc && !document.querySelector("dialog[open]")) close(); };
  addEventListener("keydown", esc);
  return () => { leave?.(); clearTimeout(timer); asked++; removeEventListener("keydown", esc); };
}
