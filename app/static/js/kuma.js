// Uptime Kuma : les groupes, les barres et la disponibilité de sa page de statut ; à défaut, la simple liste des états.
import { h, icon } from "./dom.js";
import { S } from "./state.js";
import { L, num, fault } from "./i18n.js";
import { beats, pct, STATE, tone } from "./monitor.js";

const ORDER = ["down", "pending", "up", "pause", "wait"], worst = l => [...l].sort((a, b) => ORDER.indexOf(a.state) - ORDER.indexOf(b.state) || a.name.localeCompare(b.name));
const dot = m => h("i.dot." + (tone(m.state) || "none")), ms = m => m.state === "up" && m.ms != null ? num(m.ms) + " ms" : STATE()[m.state] || m.state;
const plain = l => h("ul.klist", worst(l).map(m => h("li", dot(m), h("span", h("b", m.name), h("small", m.target || m.type)), h("span.r", ms(m)))));

export function kumaPanel(k) {
  const M = k.net?.monitors, P = k.net?.page, url = S.conf.kuma?.url, full = P?.groups.length;
  const info = Object.fromEntries((M || []).map(m => [m.id, m])), seen = new Set(full ? P.groups.flatMap(g => g.monitors.map(m => m.id)) : []), rest = (M || []).filter(m => !seen.has(m.id));
  const line = m => h("li." + m.state, dot(m), h("span.kn", h("b", m.name), h("small", info[m.id]?.target || m.type)), beats(m.beats.slice(-50)),
    h("span.mfig", h("b", pct(m.up24)), h("small", L("sur 24 h", "over 24 h"))), h("span.mfig", h("b", ms(m)), info[m.id]?.cert != null && h("small", L(`Certificat : ${num(info[m.id].cert)} j`, `Certificate: ${num(info[m.id].cert)} d`))));
  const count = g => { const bad = g.monitors.filter(m => m.state === "down").length; return bad ? h("span.bad", L(`${bad} en panne`, `${bad} down`)) : h("span", L(`${g.monitors.length} sonde(s)`, `${g.monitors.length} monitor(s)`)); };
  return h("section.panel", h("div.shead", h("h2", full && P.title || "Uptime Kuma"), h("span.grow"), url && h("a.btn", { href: url + (P?.slug ? "/status/" + P.slug : ""), target: "_blank", rel: "noopener noreferrer" }, icon("link"), L("Ouvrir", "Open"))),
    k.error && h("p.warn", icon("warn"), h("span", fault(k.error))),
    P?.error && h("p.warn", icon("warn"), h("span", L("Page de statut : ", "Status page: ") + fault(P.error))),
    P?.incidents.map(n => h("p.warn", icon("info"), h("span", h("b", n.title), n.text && " " + n.text))),
    full ? [P.groups.map(g => h("details.kgroup", { open: true }, h("summary", h("b", g.name || L("Sans nom", "Unnamed")), count(g)), g.monitors.length ? h("ul.kbars", g.monitors.map(line)) : h("p.empty", L("Aucune sonde dans ce groupe.", "No monitor in this group.")))),
      rest.length > 0 && h("details.kgroup", h("summary", h("b", L("Hors de la page de statut", "Not on the status page")), h("span", num(rest.length))), plain(rest))]
      : M ? M.length ? [plain(M), !P && S.conf.kuma && !S.conf.kuma.page && h("p.hint", L("Pour retrouver les groupes et l'historique, indiquez une page de statut Uptime Kuma dans les réglages.", "To get the groups and history, set an Uptime Kuma status page in the settings."))]
        : h("p.empty", L("Uptime Kuma répond, mais n'a aucune sonde active.", "Uptime Kuma answers, but has no active monitor.")) : !k.error && h("p.empty", L("Première lecture…", "First reading…")));
}
