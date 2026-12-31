import { h, icon, fill, text, toast } from "./dom.js";
import { api, nameOf } from "./state.js";
import { L, num, fault } from "./i18n.js";
import { spark } from "./charts.js";
import { summary } from "./finder.js";

const NAMES = () => ({ ping: "Ping", trace: L("Itinéraire", "Route"), dns: "DNS", ports: "Ports", speed: L("Débit", "Throughput"), wake: L("Réveil", "Wake-up") });

/** L'outil lancé reste sous les yeux quand on change de page. `page(k)` dit où l'on est. */
export function running() {
  let timer, off = false, here = "", seen = "", shut = "", turn = 0;
  const name = h("b"), who = h("span.runner-who"), value = h("strong"), note = h("small"), curve = h("div.pingline"), bad = h("p.err", { hidden: true });
  const see = h("a.btn", { onclick: () => { shut = ""; } }, icon("eye"), L("Voir", "View"));
  const halt = h("button", { type: "button", onclick: () => api("tool", { stop: true }).then(poll, e => toast(fault(e.code), "bad")) }, icon("stop"), L("Arrêter", "Stop"));
  const el = h("aside.runner", { hidden: true, "aria-label": L("Outil en cours", "Running tool") },
    h("div.runner-top", h("i.runner-dot"), name, who, h("button.runner-x", { type: "button", "aria-label": L("Masquer", "Hide"), title: L("Masquer sans arrêter", "Hide without stopping"), onclick: () => { shut = seen; el.hidden = true; } }, icon("close"))),
    h("div.runner-mid", value, note), curve, bad, h("div.runner-acts", see, halt));
  function draw(r) {
    const key = r.kind + r.target + r.at;
    // Un outil déjà fini à l'arrivée n'a pas été suivi : il ne s'affiche pas.
    if (r.on) seen = key;
    el.hidden = !r.kind || key !== seen || shut === key || here === "tools";
    if (el.hidden) return;
    const last = r.rows?.at(-1), ping = r.kind === "ping";
    el.classList.toggle("on", !!r.on);
    text(name, NAMES()[r.kind] || r.kind); text(who, nameOf(r.target) || r.target); who.title = r.target;
    value.hidden = !ping || !last;
    const avg = r.sum?.avg;
    text(value, r.on || avg == null ? last?.ms == null ? L("Sans réponse", "No answer") : num(last.ms, last.ms < 10 ? 1 : 0) + " ms" : "~ " + num(avg, avg < 10 ? 1 : 0) + " ms");
    value.className = ping && last && last.ms == null && r.on ? "lostone" : "";
    text(note, summary(r, L)); bad.hidden = !r.error; text(bad, r.error ? fault(r.error) : "");
    const ms = ping ? r.rows.slice(-60).map(x => x.ms).filter(x => x != null) : [];
    curve.hidden = ms.length < 2; if (!curve.hidden) spark(curve, ms);
    halt.hidden = !r.on; see.href = "/#/tools?" + new URLSearchParams({ kind: r.kind, target: r.target });
  }
  async function poll() {
    clearTimeout(timer); const mine = ++turn;
    try { const r = await api("tool"); if (off || mine !== turn) return; draw(r); if (r.on && here !== "tools") timer = setTimeout(poll, document.hidden ? 5000 : 1000); }
    catch { if (!off && mine === turn && !el.hidden) timer = setTimeout(poll, 5000); }
  }
  return { el, page(k) { const was = here; here = k; if (k === "tools") { clearTimeout(timer); turn++; el.hidden = true; } else if (!was || was === "tools") poll(); }, off() { off = true; clearTimeout(timer); } };
}
