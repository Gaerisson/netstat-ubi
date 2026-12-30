import { h, icon, fill, text, toast } from "./dom.js";
import { S, on, api, loadConf, connect, stop, alertData, fresh } from "./state.js";
import { L, pick, alertText, fault } from "./i18n.js";
import { login, setup } from "./pages/setup.js";
import overview from "./pages/overview.js";
import live from "./pages/live.js";
import usage from "./pages/usage.js";
import devices from "./pages/devices.js";
import network from "./pages/network.js";
import wifi from "./pages/wifi.js";
import topology from "./pages/topology.js";
import map from "./pages/map.js";
import dhcp from "./pages/dhcp.js";
import ports from "./pages/ports.js";
import monitors from "./pages/monitors.js";
import services from "./pages/services.js";
import packets from "./pages/packets.js";
import tools from "./pages/tools.js";
import threats from "./pages/threats.js";
import alerts from "./pages/alerts.js";
import logs from "./pages/logs.js";
import settings from "./pages/settings.js";
import security from "./pages/security.js";
import view from "./pages/view.js";

const app = document.getElementById("app"), PAGES = { overview, live, map, usage, devices, topology, network, wifi, dhcp, ports, monitors, services, packets, tools, security, threats, alerts, logs, settings };
/** Nom court pour la barre du bas, sur téléphone. */
const brief = k => ({ overview: L("Accueil", "Home"), usage: L("Conso", "Usage"), map: L("Carte", "World"), topology: L("Plan", "Map"), dhcp: "DHCP", ports: "Ports", monitors: L("Sondes", "Checks"), settings: L("Réglages", "Setup") })[k] || label(k);
const label = k => ({ security: L("Sécurité", "Security"), threats: L("Menaces", "Threats"), overview: L("Vue d'ensemble", "Overview"), live: L("Direct", "Live"), map: L("Carte", "Map"), usage: L("Consommation", "Usage"), devices: L("Appareils", "Devices"), topology: L("Topologie", "Topology"), network: L("Réseau", "Network"), wifi: "Wi-Fi", dhcp: L("Adresses DHCP", "DHCP addresses"), ports: L("Ouvertures de ports", "Port openings"), monitors: L("Surveillance", "Monitoring"), services: "Services", packets: L("Paquets", "Packets"), tools: L("Outils", "Tools"), alerts: L("Alertes", "Alerts"), logs: "Logs", settings: L("Réglages", "Settings") })[k];
let leave, gate, shell, seen, known;

function frame() {
  const nav = h("nav.rail", { "aria-label": L("Pages", "Pages") }), link = h("p.link", { role: "status" }), views = h("div.railviews"), main = h("main", { id: "main", tabindex: "-1" }), lost = h("p.lost", { role: "alert", hidden: true }, icon("warn"), L("Liaison perdue avec le serveur, nouvel essai en cours. Les chiffres affichés datent d'avant la coupure.", "Connection to the server lost, retrying. The figures shown date from before that."));
  const badge = h("i.badge", { hidden: true }), danger = h("i.badge", { hidden: true });
  fill(nav, h("a.brand", { href: "/#/overview" }, h("img", { src: "/icon.svg", alt: "", width: 34, height: 34 }), h("b", "NetStat Ubi")), Object.keys(PAGES).map(k => h("a", { href: "/#/" + k, "data-p": k }, icon(k), h("span", { "data-s": brief(k) }, label(k)), k === "alerts" && badge, k === "threats" && danger)), views, link);
  fill(app, h("a.skip", { href: "#main", onclick: e => { e.preventDefault(); main.focus(); } }, L("Aller au contenu", "Skip to content")), nav, h("div.body", lost, main));
  const marks = () => fill(views, S.conf.views.slice(0, 6).map(v => h("a", { href: "/v/" + v.id, "aria-current": location.pathname === "/v/" + v.id && "page" }, icon("star"), h("span", v.name))));
  const mods = () => { const a = nav.querySelector("[data-p=services]"); a.hidden = !Object.values(S.conf.proxmox || {}).some(p => p.enabled) && !["npm", "frp", "portainer"].some(k => S.conf[k]?.enabled); nav.querySelector("[data-p=packets]").hidden = !S.conf.packets?.enabled; };
  const state = () => { link.className = "link " + S.link; fill(link, h("i"), h("span", S.link === "on" ? L("En direct", "Live") : S.link === "off" ? L("Hors ligne", "Offline") : L("Connexion…", "Connecting…"))); lost.hidden = S.link !== "off"; };
  const n = () => { const x = fresh().filter(a => a.sev !== "info").length; badge.hidden = !x; text(badge, x); const m = S.status?.threats || 0; danger.hidden = !m; text(danger, m); document.title = (x ? `(${x}) ` : "") + "NetStat Ubi"; };
  marks(); mods(); state(); n();
  const subs = [on("conf", marks), on("conf", mods), on("link", state), on("status", n)];
  return { main, nav, marks, off: () => subs.forEach(f => f()) };
}

function route() {
  if (gate || !shell) return;
  const v = /^\/v\/([\w-]+)$/.exec(location.pathname)?.[1], [path, query] = location.hash.replace(/^#\/?/, "").split("?"), [p, sub] = path.split("/");
  if (v && PAGES[p]) return location.replace("/" + location.hash);
  const k = v ? "" : PAGES[p] ? p : "overview", key = v || k + "/" + (sub || "");
  leave?.(); leave = null;
  if (seen !== undefined && seen !== key) { scrollTo(0, 0); document.querySelectorAll("dialog[open]").forEach(d => d.close()); }
  seen = key;
  shell.main.replaceChildren();
  shell.main.className = "page-" + (k || "view");
  for (const a of shell.nav.querySelectorAll("[data-p]")) a.dataset.p === k ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current");
  const cur = shell.nav.querySelector("[data-p][aria-current]");
  if (cur) shell.nav.scrollLeft = cur.offsetLeft - (shell.nav.clientWidth - cur.offsetWidth) / 2;
  leave = v ? view(shell.main, null, v) : PAGES[k](shell.main, new URLSearchParams(query), sub);
}

let audio, bare = false;
addEventListener("pointerdown", () => { audio ||= new AudioContext(); }, { once: true });
function beep() {
  if (!S.conf.alerts.sound || !audio) return;
  const o = audio.createOscillator(), g = audio.createGain(), t = audio.currentTime;
  o.connect(g).connect(audio.destination); o.frequency.setValueAtTime(660, t); o.frequency.setValueAtTime(880, t + .12);
  g.gain.setValueAtTime(.0001, t); g.gain.exponentialRampToValueAtTime(.12, t + .02); g.gain.exponentialRampToValueAtTime(.0001, t + .4); o.start(t); o.stop(t + .42);
}
/** Seules les alertes ouvertes depuis l'arrivée sur la page s'annoncent. */
function watch() {
  const now = new Map((S.status?.alerts || []).map(a => [a.kind + (a.dev || "") + a.t, a])), told = new Set(fresh());
  if (known) { const l = [...now].filter(([k, a]) => !known.has(k) && told.has(a)).map(x => x[1]); for (const a of l.slice(0, 3)) toast(alertText(a.kind, alertData(a)), a.sev === "bad" ? "bad" : "warn", 9000); if (l.length) beep(); }
  known = new Set(now.keys());
}

function open() {
  gate?.stop?.(); gate = null; leave?.(); leave = null; shell?.off(); shell = frame(); seen = undefined; route();
}
async function start() {
  let b;
  try { b = S.boot = await api("boot"); } catch (e) {
    fill(app, h("main.gate", h("div.card", h("h1", L("Le serveur ne répond pas", "The server is not answering")), h("p", fault(e.code)), h("div.acts", h("button.pri", { onclick: start }, L("Réessayer", "Try again"))))));
    return;
  }
  pick(b.lang); theme.base(b.theme || "auto");
  if (b.need === "login") { stop(); gate = {}; login(app, start); return; }
  if (b.need === "setup") { delete sessionStorage.step; gate = setup(app, open); return; }
  await loadConf(); connect();
  if (sessionStorage.step) { gate = setup(app, open); return; }
  // Les pages choisissent colonnes et filtres selon les accès Internet : on attend le premier envoi du serveur, sans bloquer longtemps.
  if (!S.net) await new Promise(r => { const off = on("bins", go), t = setTimeout(go, 2000); function go() { off(); clearTimeout(t); r(); } });
  bare = !S.net; open();
}
/** Réseau connu après coup : la page est refaite une fois, sauf pendant une saisie. */
on("net", () => {
  if (!bare || gate || !shell || !S.net) return;
  bare = false;
  if (!document.querySelector("dialog[open]") && !/^(INPUT|SELECT|TEXTAREA)$/.test(document.activeElement?.tagName) && !/^#\/?settings/.test(location.hash)) { seen = undefined; route(); }
});
on("status", watch);
addEventListener("hashchange", route);
addEventListener("login", () => { if (!gate) start(); });
addEventListener("lang", () => { if (gate?.draw) gate.draw(); else if (gate) login(app, start); else open(); });
start().catch(e => { console.error(e); toast(String(e.message || e), "bad", 60e3); });
