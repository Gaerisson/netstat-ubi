// Surveillance : ce qui ne répond plus en tête, puis chaque sonde avec sa courbe des dernières 24 h.
import { kumaPanel } from "../kuma.js";
import { outagesPanel } from "../outages.js";
import { down } from "../look.js";
import { h, icon, fill, sync } from "../dom.js";
import { S, on, api, now, client } from "../state.js";
import { L, num, ago, hm, fault } from "../i18n.js";
import { seg } from "../panels.js";
import { tip } from "../charts.js";
import { KIND, STATE, ending, tone, pct, curve, why, open, edit } from "../monitor.js";

const ORDER = ["down", "pending", "unknown", "wait", "up", "pause", "off"], ms = v => num(v, v < 10 ? 1 : 0) + " ms";
const title = r => r.name || client(r.dev)?.name || r.target;

export default function (root) {
  let stop = false, only = "", rows = null, troubles = [], mods = {}, extra = "";
  const top = h("div"), grid = h("ul.mgrid"), none = h("p.empty", L("Lecture des sondes…", "Reading the checks…")), past = h("div"), side = h("div"), err = h("p.warn", { hidden: true }), pick = h("span");
  const see = id => { const r = rows.find(x => x.id === id); if (r) open(r, load); };
  const face = r => [
    h("span.mtop", h("i.dot." + (tone(r.state) || "none")), h("span.mname", h("b", title(r)), h("small", KIND()[r.kind], title(r) !== r.target && " " + r.target, r.port ? ` : ${r.port}` : "")),
      h("span.mnow", h("b", r.state === "up" && r.ms != null ? ms(r.ms) : STATE()[r.state]), h("small", r.state === "up" ? r.usual != null ? L("d'habitude ", "usually ") + ms(r.usual) : L("réponse", "response") : r.since ? L("depuis ", "for ") + ago(Math.max(0, now() / 1000 - r.since)) : ""))),
    curve(r),
    h("span.maxis", h("small", L("il y a 24 h", "24 h ago")), h("small", L("maintenant", "now"))),
    h("span.mfoot", h("span", h("b", pct(r.up["24"])), " 24 h"), h("span", h("b", pct(r.up["720"])), L(" 30 jours", " 30 days")), h("span.grow"),
      r.slow && h("span.pill.late", icon("warn"), L("Plus lent que d'habitude", "Slower than usual")),
      r.days != null && h("span.pill" + (ending(r.days, r.life) ? ".no" : ""), { title: L("Durée restante du certificat", "Time left on the certificate") }, icon("lock"), L(`${num(r.days)} j`, `${num(r.days)} d`)))];
  const put = (box, key, make) => { if (box._k === key) return; box._k = key; fill(box, make()); };

  const head = () => {
    const n = l => rows.filter(r => l.includes(r.state)).length, dead = rows.filter(r => r.state === "down").sort((a, b) => a.since - b.since), slow = rows.filter(r => r.slow), hot = (mods.outages?.net?.rows || []).filter(down);
    const doubt = n(["pending", "unknown"]), up24 = rows.map(r => r.up["24"]).filter(x => x != null), calm = !dead.length && !doubt;
    return h("section.panel.mhead." + (dead.length ? "bad" : calm ? "good" : "warn"),
      h("div.mstat", h("span.halo", icon(dead.length ? "warn" : calm ? "check" : "pulse")), h("div", h("h2", dead.length ? L(`${num(dead.length)} service${dead.length > 1 ? "s" : ""} ne répond${dead.length > 1 ? "ent" : ""} plus`, `${num(dead.length)} service${dead.length > 1 ? "s are" : " is"} not answering`)
        : calm ? L("Tout répond", "Everything answers") : L("Une réponse manque, vérification en cours", "An answer is missing, checking")),
        h("p", [L(`${num(n(["up"]))} en ligne sur ${num(rows.length - n(["pause", "off"]))}`, `${num(n(["up"]))} up out of ${num(rows.length - n(["pause", "off"]))}`), n(["pause", "off"]) && L(`${num(n(["pause", "off"]))} en pause`, `${num(n(["pause", "off"]))} paused`), slow.length && L(`${num(slow.length)} plus lent${slow.length > 1 ? "s" : ""} que d'habitude`, `${num(slow.length)} slower than usual`),
          up24.length && L(`disponibilité ${pct(up24.reduce((a, b) => a + b, 0) / up24.length)} sur 24 h`, `${pct(up24.reduce((a, b) => a + b, 0) / up24.length)} available over 24 h`)].filter(Boolean).join(", ") + "."))),
      dead.length > 0 && h("ul.mdead", dead.map(r => h("li", h("button", { type: "button", onclick: () => see(r.id) }, h("b", title(r)), h("span", why(r.why) || L("Sans réponse", "No answer")), h("time", L("depuis ", "for ") + ago(Math.max(0, now() / 1000 - r.since))))))),
      hot.length > 0 && h("p.mhot", icon("globe"), L("Panne signalée ailleurs : ", "Outage reported elsewhere: "), h("b", hot.map(x => x.name).join(", "))));
  };
  /** Les coupures finies, une ligne par service : dix coupures d'une minute ne font pas dix lignes. */
  const history = () => {
    const by = new Map();
    for (const t of troubles) if (t.end) (by.get(t.id) || by.set(t.id, []).get(t.id)).push(t);
    const l = [...by].map(([id, x]) => ({ r: rows.find(r => r.id === id), x: x.sort((a, b) => b.t - a.t) })).filter(g => g.r).sort((a, b) => b.x[0].t - a.x[0].t);
    return h("section.panel", h("h2", L("Coupures des dernières 24 h", "Outages in the last 24 h")), l.length ? h("ul.mpast", l.map(({ r, x }) => h("li", h("button", { type: "button", onclick: () => see(r.id) }, h("b", title(r)),
      h("span", x.length > 1 ? L(`${num(x.length)} coupures, la dernière à ${hm(x[0].t * 1000)}`, `${num(x.length)} outages, the last at ${hm(x[0].t * 1000)}`) : L("à ", "at ") + hm(x[0].t * 1000), x[0].why && " · " + why(x[0].why)),
      h("time", ago(x.reduce((a, i) => a + i.end - i.t, 0)))))))
      : h("p.calm", icon("check"), L("Aucune coupure terminée sur la période.", "No finished outage over the period.")));
  };
  const draw = () => {
    if (!rows) return;
    const min = Math.floor(Date.now() / 60000), any = rows.length > 0;
    top.hidden = past.hidden = !any; pick.hidden = !any;
    if (any) { put(top, JSON.stringify([rows.map(r => [r.id, r.state, r.slow, r.up["24"], r.name, r.why]), mods.outages?.net?.rows?.filter(down).length, min]), head); put(past, JSON.stringify([troubles, rows.map(r => r.name)]), history); }
    const list = rows.filter(r => !only || (only === "bad" ? ["down", "pending", "unknown"].includes(r.state) || r.slow : ["pause", "off"].includes(r.state))).sort((a, b) => ORDER.indexOf(a.state) - ORDER.indexOf(b.state) || title(a).localeCompare(title(b)));
    sync(grid, list, r => r.id, r => h("li", h("button.mcard", { type: "button", onclick: () => see(r.id) })), (e, r) => { const b = e.firstChild; put(b, JSON.stringify(r) + (r.state === "up" ? "" : min), () => face(r)); b.className = "mcard " + r.state; });
    none.hidden = list.length > 0;
    if (!any) put(none, "start", () => h("span", h("b", L("Rien n'est encore surveillé. ", "Nothing is monitored yet. ")), L("Ajoutez une sonde pour savoir quand un appareil, un service ou un site cesse de répondre.", "Add a check to know when a device, a service or a website stops answering.")));
    else put(none, "none", () => only === "bad" ? L("Aucune sonde en défaut.", "No failing check.") : L("Aucune sonde en pause.", "No paused check."));
    const k = JSON.stringify(mods); if (k !== extra) { extra = k; fill(side, mods.outages && outagesPanel(mods.outages), mods.kuma && kumaPanel(mods.kuma)); }
  };
  const load = async () => {
    try {
      const [a, b] = await Promise.all([api("monitors"), S.conf.kuma?.enabled || S.conf.outages?.enabled ? api("modules") : null]); if (stop) return;
      rows = a.rows; troubles = a.troubles || []; mods = { kuma: b?.kuma, outages: b?.outages }; err.hidden = true; draw();
    } catch (x) { if (!stop) { err.hidden = false; fill(err, icon("warn"), h("span", fault(x.code))); } }
  };
  fill(pick, seg([["", L("Toutes", "All")], ["bad", L("À regarder", "To look at")], ["pause", L("En pause", "Paused")]], "", k => { only = k; draw(); }));
  fill(root, h("header.head", h("h1", L("Surveillance", "Monitoring")), h("span.grow"), pick, h("button.pri", { type: "button", onclick: () => edit(null, null, load) }, icon("plus"), L("Ajouter une sonde", "Add a check"))), err, top, grid, none, past, side);
  load();
  const t = setInterval(() => document.hidden || load(), 5000), off = on("conf", load);
  return () => { stop = true; clearInterval(t); off(); tip.hide(); };
}
