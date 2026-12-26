import { h, icon, fill } from "../dom.js";
import { S, on } from "../state.js";
import { L, num, alertText } from "../i18n.js";
import { board } from "../board.js";
import { LAYOUT } from "../widgets.js";
import { alertData, save } from "../state.js";

/** Une phrase qui dit l'essentiel, au lieu d'une rangée de compteurs. */
export function sentence() {
  const bad = S.status?.alerts || [], w = S.net?.wans.find(x => x.active && x.up), n = (S.panels?.why || []).reduce((a, r) => a + r[2], 0), c = S.net?.clients.filter(x => x.on !== false && !x.hidden).length, src = S.status?.sources;
  if (!S.status) return [L("Lecture du réseau…", "Reading the network…"), ""];
  const head = bad.length ? alertText(bad[0].kind, alertData(bad[0])) + (bad.length > 1 ? L(` (et ${bad.length - 1} autre${bad.length > 2 ? "s" : ""})`, ` (and ${bad.length - 1} more)`) : "") : !src.unifi.on && !S.status.syslog.on ? L("Aucune source reliée pour l'instant", "No source connected yet") : w ? L("Le réseau va bien", "The network is fine") : S.net?.wans.length ? L("Internet est coupé", "Internet is down") : L("Le journal arrive", "The log is coming in");
  const rest = [w && (S.net.wans.length > 1 ? L(`Internet passe par ${w.name}`, `Internet goes through ${w.name}`) : L("Internet fonctionne", "Internet works")) + (w.lat != null ? L(`, ${num(w.lat)} ms de latence`, `, ${num(w.lat)} ms latency`) : "") + ".", c && L(`${num(c)} appareils connectés.`, `${num(c)} devices connected.`), L(`${n ? num(n) : "Aucun"} blocage${n > 1 ? "s" : ""} en ${S.panels?.min || 15} minute${(S.panels?.min || 15) > 1 ? "s" : ""}.`, `${n ? num(n) : "Nothing"} blocked in ${S.panels?.min || 15} minute${(S.panels?.min || 15) > 1 ? "s" : ""}.`)].filter(Boolean).join(" ");
  return [head, rest, bad.length ? bad[0].sev : "ok"];
}
export default function (root) {
  const say = h("div.say"), edit = h("button.cust", { type: "button", onclick: () => b.edit() }, icon("edit"), L("Personnaliser", "Customize"));
  const draw = () => { const [a, b, s] = sentence(), t = a + b + s; if (say._t === t) return; say._t = t; say.className = "say " + (s || ""); fill(say, h("h1", a), h("p", b)); };
  root.append(h("header.top", say, edit)); draw();
  const mine = S.conf.overview || [];
  const a = on("status net panels", draw), b = board(root, { items: mine.length ? mine : LAYOUT, def: LAYOUT, on, save: list => save({ overview: list }) });
  b.onmode = m => { edit.hidden = m; };
  return () => { a(); b.stop(); };
}
