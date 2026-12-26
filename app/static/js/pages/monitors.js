// Surveillance : ce qui répond, ce qui ne répond plus, et depuis quand.
import { h, icon, fill, text } from "../dom.js";
import { S, on, api, now, client } from "../state.js";
import { L, num, ago, fault } from "../i18n.js";
import { seg } from "../panels.js";
import { tip } from "../charts.js";
import { KIND, STATE, ending, tone, pct, beats, open, edit } from "../monitor.js";

const ORDER = ["down", "pending", "unknown", "wait", "up", "pause", "off"];

export default function (root) {
  let stop = false, last = "", only = "", rows = null, kuma = null;
  const box = h("div"), side = h("div"), sums = h("dl.nfacts"), err = h("p.warn", { hidden: true }), pick = h("span");
  const card = r => h("li", h("button.mcard." + r.state, { type: "button", onclick: () => open(r, load) },
    h("span.mname", h("i.dot." + (tone(r.state) || "none")), h("span", h("b", r.name || r.target), h("small", KIND()[r.kind], " ", r.name && r.target, r.port ? ` : ${r.port}` : "", r.dev && client(r.dev) && !r.name ? ` ${client(r.dev).name}` : ""))),
    beats(r.beats),
    h("span.mfig", h("b", r.state === "up" ? r.ms == null ? STATE().up : num(r.ms, r.ms < 10 ? 1 : 0) + " ms" : STATE()[r.state]), h("small", { title: r.state !== "up" && r.why ? fault(r.why) : null }, r.state === "up" ? L("réponse", "response") : r.why ? fault(r.why) : r.since ? ago(now() / 1000 - r.since) : "")),
    h("span.mfig", h("b", pct(r.up["24"])), h("small", "24 h")), h("span.mfig.m30", h("b", pct(r.up["720"])), h("small", L("30 jours", "30 days"))),
    r.days != null && h("span.pill" + (ending(r.days, r.life) ? ".no" : ""), icon("lock"), L(`${num(r.days)} j`, `${num(r.days)} d`))));
  const draw = () => {
    if (!rows) return;
    const sig = JSON.stringify([rows, kuma, only]) + Math.floor(Date.now() / 60000); if (sig === last) return; last = sig;
    const n = s => rows.filter(r => s.includes(r.state)).length, up24 = rows.map(r => r.up["24"]).filter(x => x != null);
    sums.hidden = !rows.length;
    fill(sums, [[L("En ligne", "Up"), n(["up"]), "good"], [L("Hors ligne", "Down"), n(["down"]), n(["down"]) ? "bad" : ""], [L("À confirmer", "Checking"), n(["pending", "unknown", "wait"]), ""], [L("En pause", "Paused"), n(["pause", "off"]), ""], [L("Disponibilité sur 24 h", "Availability over 24 h"), up24.length ? pct(up24.reduce((a, b) => a + b, 0) / up24.length) : "–", ""]].map(([k, v, c]) => h("div", h("dt", k), h("dd" + (c && "." + c), typeof v === "number" ? num(v) : v))));
    const list = rows.filter(r => !only || (only === "bad" ? ["down", "pending", "unknown"].includes(r.state) : r.state === only)).sort((a, b) => ORDER.indexOf(a.state) - ORDER.indexOf(b.state) || (a.name || a.target).localeCompare(b.name || b.target));
    fill(box, !rows.length ? h("section.panel.start", h("h2", L("Rien n'est encore surveillé", "Nothing is monitored yet")), h("p", L("Ajoutez une sonde pour savoir quand un appareil, un service ou un site cesse de répondre. Depuis la fiche d'un appareil, un seul bouton suffit.", "Add a check to know when a device, service or website stops answering. From a device's panel, one button is enough.")), h("div.acts", h("button.pri", { type: "button", onclick: () => edit(null, null, load) }, icon("plus"), L("Ajouter une sonde", "Add a check"))))
      : h("section.panel", list.length ? h("ul.mlist", list.map(card)) : h("p.empty", L("Aucune sonde dans cet état.", "No check in this state."))));
    const M = kuma?.net?.monitors;
    fill(side, kuma && h("section.panel", h("div.shead", h("h2", "Uptime Kuma"), h("span.grow"), S.conf.kuma?.url && h("a.btn", { href: S.conf.kuma.url, target: "_blank", rel: "noopener noreferrer" }, icon("link"), L("Ouvrir", "Open"))),
      kuma.error && h("p.warn", icon("warn"), h("span", fault(kuma.error))),
      M ? M.length ? h("ul.klist", [...M].sort((a, b) => ORDER.indexOf(a.state) - ORDER.indexOf(b.state) || a.name.localeCompare(b.name)).map(m => h("li", h("i.dot." + (tone(m.state) || "none")), h("span", h("b", m.name), h("small", m.target || m.type)), h("span.r", m.state === "up" && m.ms != null ? num(m.ms) + " ms" : STATE()[m.state] || m.state)))) : h("p.empty", L("Uptime Kuma répond, mais n'a aucune sonde active.", "Uptime Kuma answers, but has no active monitor.")) : !kuma.error && h("p.empty", L("Première lecture…", "First reading…"))));
  };
  const load = async () => {
    try {
      const [a, b] = await Promise.all([api("monitors"), S.conf.kuma?.enabled ? api("modules") : null]); if (stop) return;
      rows = a.rows; kuma = b?.kuma || null; err.hidden = true; draw();
    } catch (x) { if (!stop) { err.hidden = false; fill(err, icon("warn"), h("span", fault(x.code))); } }
  };
  fill(pick, seg([["", L("Toutes", "All")], ["bad", L("En défaut", "Failing")], ["pause", "Maintenance"]], "", k => { only = k; draw(); }));
  fill(box, h("p.empty", L("Lecture des sondes…", "Reading the checks…")));
  fill(root, h("header.head", h("h1", L("Surveillance", "Monitoring")), h("span.grow"), pick, h("button.pri", { type: "button", onclick: () => edit(null, null, load) }, icon("plus"), L("Ajouter une sonde", "Add a check"))), err, h("section.panel.flat", sums), box, side);
  load();
  const t = setInterval(() => document.hidden || load(), 5000), off = on("conf", load);
  return () => { stop = true; clearInterval(t); off(); tip.hide(); };
}
