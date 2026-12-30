// Alertes : un souci par ligne, même s'il est revenu dix fois ; ce qu'on a vu ou mis en veille se range à part.
import { h, icon, fill, sync, toast } from "../dom.js";
import { S, on, api, now, alertData, client } from "../state.js";
import { L, num, hm, date, ago, alertText, ruleName, fault } from "../i18n.js";
import { seg } from "../panels.js";
import { device } from "../table.js";

const RANK = { bad: 2, warn: 1, info: 0 }, SEV = () => ({ bad: L("Grave", "Serious"), warn: L("À surveiller", "Worth watching"), info: L("Information", "Information") });
const PAGE = { mon_down: "monitors", mon_cert: "monitors", outage: "monitors", scan: "threats", sweep: "threats", inner: "threats", flood: "threats", risky: "threats", c2: "threats", malware: "threats", beacon: "threats", spam: "threats", dga: "threats", audit: "security", wan_down: "network", wan_lat: "network", wan_switch: "network", ap_down: "topology" };
const day = t => { const d = new Date(t), k = x => new Date(x).toDateString(), n = now(); return k(d) === k(n) ? L("Aujourd'hui", "Today") : k(d) === k(n - 864e5) ? L("Hier", "Yesterday") : d.toLocaleDateString(L("fr-FR", "en-GB"), { weekday: "long", day: "numeric", month: "long" }); };

export default function (root) {
  let rows = null, sev = "", find = "", last = null, gone = false;
  const live = h("div"), quiet = h("details.panel.aquiet"), past = h("div"), sum = h("div"), busy = new Set();
  const send = async (x, body, said) => {
    if (busy.has(x.i)) return; busy.add(x.i);
    try { const r = await api("alert", body); if (gone) return; rows = r.rows; if (S.status) S.status.alerts = r.active; toast(said); draw(); }
    catch (e) { toast(fault(e.code), "bad"); } finally { busy.delete(x.i); }
  };
  const seen = (x, on) => send(x, { ids: x.ids, seen: on }, on ? L("Marquée comme vue", "Marked as seen") : L("Remise dans la liste", "Back in the list"));
  const rest = (x, hours) => send(x, { kind: x.kind, dev: x.dev, hours }, hours ? L("En veille : plus de notification d'ici là", "Snoozed: no notification until then") : L("Veille levée", "Snooze lifted"));

  const name = x => alertText(x.kind, alertData(x));
  const face = x => {
    const open = !x.end, c = x.dev && client(x.dev), go = PAGE[x.kind], many = x.runs.length > 1 || x.with.length > 0;
    const nap = h("select", { "aria-label": L("Mettre en veille : ", "Snooze: ") + name(x), onchange: e => { const v = +e.target.value; e.target.value = ""; if (v) rest(x, v); } }, h("option", { value: "" }, L("Mettre en veille…", "Snooze…")), [[1, L("1 heure", "1 hour")], [24, L("24 heures", "24 hours")], [168, L("7 jours", "7 days")]].map(([v, l]) => h("option", { value: v }, l)));
    return [h("span.asev", { title: SEV()[x.sev] }, icon(x.sev === "info" ? "info" : "warn")),
      h("div.abody", h("p.aname", h("b", name(x)), x.n > 1 && h("span.pill", L(`${num(x.n)} fois`, `${num(x.n)} times`))),
        h("p.ameta", h("span", SEV()[x.sev]), h("span", open ? L("en cours depuis ", "ongoing for ") + ago(Math.max(0, now() - x.last) / 1000) : x.n > 1 ? L(`de ${date(x.t)} à ${date(x.end)}`, `from ${date(x.t)} to ${date(x.end)}`) : `${hm(x.t)}, ` + L("pendant ", "for ") + ago((x.end - x.t) / 1000)),
          x.until > now() && h("span", L("en veille jusqu'au ", "snoozed until ") + date(x.until)), x.ack && open && h("span", L("déjà vue", "already seen"))),
        many && h("details.amore", h("summary", x.with.length ? x.with.length === 1 ? L("1 autre alerte en même temps", "1 other alert at the same time") : L(`${num(x.with.length)} autres alertes en même temps`, `${num(x.with.length)} other alerts at the same time`) : L("Voir chaque fois", "See each time")),
          x.with.length > 0 && h("ul", x.with.map(w => h("li." + w.sev, h("i.dot." + ({ bad: "bad", warn: "warn" }[w.sev] || "none")), h("span", name(w)), h("time", w.end ? ago((w.end - w.t) / 1000) : L("en cours", "ongoing"))))),
          x.runs.length > 1 && h("ul.aruns", x.runs.slice(0, 12).map(r => h("li", h("span", date(r.t)), h("time", r.end ? ago((r.end - r.t) / 1000) : L("en cours", "ongoing")))), x.n > 12 && h("li", h("span", L(`et ${num(x.n - 12)} de plus`, `and ${num(x.n - 12)} more`)))))),
      h("div.acts", c?.ip ? h("button", { type: "button", onclick: () => device(c.ip) }, icon("devices"), L("Voir l'appareil", "See the device")) : go && h("a.btn", { href: "#/" + go }, icon(go), L("Voir la page", "See the page")),
        open && h("button", { type: "button", onclick: () => seen(x, !x.ack) }, icon(x.ack ? "undo" : "check"), x.ack ? L("Remettre", "Put back") : L("J'ai vu", "Seen")),
        x.until > now() ? h("button", { type: "button", onclick: () => rest(x, 0) }, icon("play"), L("Lever la veille", "Lift the snooze")) : open && nap)];
  };
  const list = (box, l) => {
    if (!box._ul) fill(box, box._ul = h("ul.alerts"));
    const min = Math.floor(now() / 60000);
    sync(box._ul, l, x => x.kind + "|" + x.dev + "|" + x.t, () => h("li"), (e, x) => {
      const k = JSON.stringify(x) + (x.end ? "" : min); if (e._s === k || e._s && e.contains(document.activeElement) && document.activeElement.tagName === "SELECT") return;
      const was = e.querySelector("details")?.open; e._s = k; e.className = x.sev; fill(e, face(x)); if (was) { const d = e.querySelector("details"); if (d) d.open = true; }
    });
  };
  const ok = x => (!sev || x.sev === sev) && (!find || (name(x) + " " + ruleName(x.kind)[0] + " " + x.with.map(name).join(" ")).toLowerCase().includes(find));
  const box = { live: h("div"), quiet: h("div") }, count = h("span");
  fill(quiet, h("summary", count), box.quiet);
  const draw = () => {
    if (!rows || gone) return;
    const on = rows.filter(x => !x.end), calm = x => x.ack || x.until > now(), hot = on.filter(x => !calm(x)), put = on.filter(calm), old = rows.filter(x => x.end && ok(x)).sort((a, b) => b.end - a.end), worst = hot.reduce((a, x) => RANK[x.sev] > RANK[a] ? x.sev : a, "info");
    fill(sum, h("section.panel.mhead." + (hot.length ? worst : "good"), h("div.mstat", h("span.halo", icon(hot.length ? "warn" : "check")), h("div", h("h2", hot.length ? L(`${num(hot.length)} alerte${hot.length > 1 ? "s" : ""} à regarder`, `${num(hot.length)} alert${hot.length > 1 ? "s" : ""} to look at`) : L("Rien à signaler", "Nothing to report")),
      h("p", Object.entries(SEV()).map(([k, v]) => [hot.filter(x => x.sev === k).length, v]).filter(x => x[0]).map(([n, v]) => `${num(n)} ${v.toLowerCase()}`).join(", ") || (put.length ? L(`${num(put.length)} en cours, déjà vue(s) ou en veille`, `${num(put.length)} ongoing, already seen or snoozed`) : L("Aucune alerte en cours", "No ongoing alert")), ".")))));
    const l = hot.filter(ok); live.hidden = !hot.length; list(box.live, l); none.hidden = l.length > 0;
    quiet.hidden = !put.length; fill(count, L(`Déjà vues ou en veille (${num(put.length)})`, `Already seen or snoozed (${num(put.length)})`)); list(box.quiet, put.filter(ok));
    const by = new Map(); for (const x of old) { const d = day(x.end); (by.get(d) || by.set(d, []).get(d)).push(x); }
    empty.hidden = old.length > 0;
    sync(hist, [...by], g => g[0], g => h("div", h("h3", g[0]), h("div")), (e, g) => list(e.lastChild, g[1]));
  };
  const none = h("p.empty", L("Aucune alerte en cours avec ces filtres.", "No ongoing alert with these filters.")), empty = h("p.empty", L("Rien dans l'historique avec ces filtres.", "Nothing in the history with these filters.")), hist = h("div.adays");
  fill(live, h("section.panel", h("h2", L("En cours", "Ongoing")), box.live, none));
  fill(past, h("section.panel", h("h2", L("Historique", "History")), hist, empty));
  const load = async () => {
    const k = JSON.stringify(S.status?.alerts); if (k === last) return; last = k;
    try { rows = (await api("alerts")).rows; draw(); } catch (e) { last = null; if (!rows && !gone) fill(sum, h("p.warn", icon("warn"), h("span", fault(e.code)))); }
  };
  fill(root, h("header.head", h("h1", L("Alertes", "Alerts")), h("span.grow"), h("a.btn", { href: "#/settings/alerts" }, icon("settings"), L("Régler les alertes", "Set up alerts"))), sum,
    h("div.tools", seg([["", L("Toutes", "All")], ...Object.entries(SEV())], "", k => { sev = k; draw(); }), h("input.search", { type: "search", placeholder: L("Chercher une alerte", "Search alerts"), "aria-label": L("Chercher une alerte", "Search alerts"), oninput: e => { find = e.target.value.trim().toLowerCase(); draw(); } })),
    live, quiet, past);
  fill(sum, h("p.empty", L("Lecture des alertes…", "Reading the alerts…"))); live.hidden = quiet.hidden = true;
  load();
  const off = on("status", load), t = setInterval(() => document.hidden || draw(), 60000);
  return () => { gone = true; off(); clearInterval(t); };
}
