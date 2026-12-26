import { h, icon, fill } from "../dom.js";
import { S, on, api, alertData } from "../state.js";
import { L, date, ago, alertText } from "../i18n.js";
import { PANELS } from "../panels.js";

export default function (root) {
  const now = h("div"), past = h("div"), P = PANELS.alerts.make(now);
  fill(root, h("header.head", h("h1", L("Alertes", "Alerts")), h("span.grow"), h("a.btn", { href: "#/settings/alerts" }, icon("settings"), L("Régler les alertes", "Set up alerts"))),
    h("div.board", h("section.panel.z-x", h("h2", L("En cours", "Active")), now), h("section.panel.z-x", h("h2", L("Historique", "History")), past)));
  let n = -1;
  const load = async () => {
    P.draw();
    const k = JSON.stringify(S.status?.alerts); if (k === n) return; n = k;
    try {
      const { rows } = await api("alerts");
      fill(past, rows.length ? h("ul.alist", rows.map(a => h("li." + a.sev, icon(a.sev === "info" ? "info" : "warn"), h("span", alertText(a.kind, alertData(a))), h("span.n2", a.end ? L("pendant ", "for ") + ago((a.end - a.t) / 1000) : ""), h("time", date(a.t))))) : h("p.empty", L("Aucune alerte jusqu'ici. Elles s'inscriront ici, avec leur durée.", "No alert so far. They will be listed here with their duration.")));
    } catch { n = -1; fill(past, h("p.empty", L("Historique indisponible pour l'instant.", "History unavailable right now."))); }
  };
  load();
  return on("status", load);
}
