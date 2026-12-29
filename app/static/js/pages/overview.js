import { h, icon, fill, dialog, toast } from "../dom.js";
import { S, on } from "../state.js";
import { L, num, alertText, fault } from "../i18n.js";
import { board, arrange } from "../board.js";
import { LAYOUT, WIDGETS } from "../widgets.js";
import { RANGES } from "../panels.js";
import { alertData, save } from "../state.js";

/** Une phrase qui dit l'essentiel, au lieu d'une rangée de compteurs. */
export function sentence() {
  const bad = S.status?.alerts || [], w = S.net?.wans.find(x => x.active && x.up), n = (S.panels?.why || []).reduce((a, r) => a + r[2], 0), c = S.net?.clients.filter(x => x.on !== false && !x.hidden).length, src = S.status?.sources;
  if (!S.status) return [L("Lecture du réseau…", "Reading the network…"), ""];
  const head = bad.length ? alertText(bad[0].kind, alertData(bad[0])) + (bad.length > 1 ? L(` (et ${bad.length - 1} autre${bad.length > 2 ? "s" : ""})`, ` (and ${bad.length - 1} more)`) : "") : !src.unifi.on && !S.status.syslog.on ? L("Aucune source reliée pour l'instant", "No source connected yet") : w ? L("Le réseau va bien", "The network is fine") : S.net?.wans.length ? L("Internet est coupé", "Internet is down") : L("Le journal arrive", "The log is coming in");
  const rest = [w && (S.net.wans.length > 1 ? L(`Internet passe par ${w.name}`, `Internet goes through ${w.name}`) : L("Internet fonctionne", "Internet works")) + (w.lat != null ? L(`, ${num(w.lat)} ms de latence`, `, ${num(w.lat)} ms latency`) : "") + ".", c && L(`${num(c)} appareils connectés.`, `${num(c)} devices connected.`), L(`${n ? num(n) : "Aucun"} blocage${n > 1 ? "s" : ""} en ${S.panels?.min || 15} minute${(S.panels?.min || 15) > 1 ? "s" : ""}.`, `${n ? num(n) : "Nothing"} blocked in ${S.panels?.min || 15} minute${(S.panels?.min || 15) > 1 ? "s" : ""}.`)].filter(Boolean).join(" ");
  return [head, rest, bad.length ? bad[0].sev : "ok"];
}

/** Dispositions toutes faites. `wall` crée une vue à part, sans menu, au lieu de remplacer cette page. */
const MODELS = () => [
  [L("Vue générale", "General view"), L("Un peu de tout, pour commencer la journée", "A bit of everything, to start the day"), LAYOUT],
  [L("Consommation", "Usage"), L("Qui télécharge, avec quelles applications, vers où", "Who downloads, with which apps, to where"), arrange(["kpi", "top", "apps", "talks", "dests", "lands", "volume", "traffic", "clients"])],
  [L("Sécurité", "Security"), L("Ce qui frappe à la porte et ce qui est bloqué", "What knocks at the door and what gets blocked"), arrange(["inbound", "world", "alerts", "att", "port", "why", "opened", "heat", "table"])],
  [L("Wi-Fi", "Wi-Fi"), L("Bornes, canaux et appareils sans fil", "Access points, channels and wireless devices"), arrange(["aps", "clients", "wifi", "top", "volume"])],
  [L("Accès Internet", "Internet access"), L("Débit, latence et état de chaque accès", "Speed, latency and state of each connection"), arrange(["isp", "wans", "traffic", "pulse", "volume", "dests"])],
  [L("Écran mural", "Wall screen"), L("Ajoute une vue plein écran avec sa propre adresse", "Adds a full-screen view with its own address"), arrange(["kpi", "flow", "isp", "world", "top"]), true],
];

export default function (root) {
  const say = h("div.say"), edit = h("button.cust", { type: "button", onclick: () => b.edit() }, icon("edit"), L("Personnaliser", "Customize")),
    model = h("button.cust", { type: "button", onclick: () => models() }, icon("grid"), L("Modèles", "Templates")), hold = h("div");
  // une seule période pour tous les blocs qui en ont une ; les blocs « en direct » gardent leurs 15 minutes
  S.span = +localStorage.span || 0;
  const per = h("select", { "aria-label": L("Période de tous les blocs", "Period for all blocks"), title: L("S'applique aux blocs qui ont une période. Les blocs en direct restent sur les 15 dernières minutes.", "Applies to blocks that have a period. Live blocks stay on the last 15 minutes."), onchange: e => { S.span = localStorage.span = +e.target.value; show(); } },
    h("option", { value: 0 }, L("Période de chaque bloc", "Each block's period")), RANGES().map(([v, n]) => h("option", { value: v }, n)));
  per.value = S.span;
  let b;
  const draw = () => { const [a, b, s] = sentence(), t = a + b + s; if (say._t === t) return; say._t = t; say.className = "say " + (s || ""); fill(say, h("h1", a), h("p", b)); };
  root.append(h("header.top", say, h("div.acts", per, model, edit)), hold); draw();
  const show = () => {
    b?.stop(); fill(hold);
    const mine = S.conf.overview || [];
    b = board(hold, { items: mine.length ? mine : LAYOUT, def: LAYOUT, on, save: list => save({ overview: list }) });
    b.onmode = m => { edit.hidden = model.hidden = per.hidden = m; };
  };
  const models = () => {
    const mini = items => h("span.pmini", { "aria-hidden": "true" }, items.map(p => { const i = h("i"); i.style.gridColumn = "span " + p.w; i.style.gridRow = "span " + Math.max(2, Math.round(p.h / 2)); return i; }));
    const old = (() => { try { return JSON.parse(localStorage.layout || "null"); } catch { return null; } })();
    const list = [...MODELS(), ...(old?.length ? [[L("Ma disposition précédente", "My previous layout"), L("Celle d'avant le dernier modèle choisi", "The one before the last template"), old.filter(p => WIDGETS[p.id])]] : [])];
    const err = h("p.err", { role: "alert" });
    const d = dialog(L("Choisir un modèle", "Choose a template"), [h("p.muted", L("La disposition actuelle est gardée : vous pourrez la reprendre ici.", "Your current layout is kept: you can bring it back from here.")), h("div.presets", list.map(([name, about, items, wall]) =>
      h("button", { type: "button", onclick: async () => {
        try {
          if (wall) {
            const views = S.conf.views || []; let id = "mural", i = 2; while (views.some(v => v.id === id)) id = "mural-" + i++;
            await save({ views: [...views, { id, name, f: {}, panels: items, theme: "", kiosk: true }] }); location.href = "/v/" + id; return;
          }
          localStorage.layout = JSON.stringify(S.conf.overview?.length ? S.conf.overview : LAYOUT);
          await save({ overview: items === LAYOUT ? [] : items }); d.close(); show(); toast(L(`Modèle « ${name} » appliqué`, `“${name}” template applied`));
        } catch (x) { err.textContent = fault(x.code); }
      } }, mini(items), h("b", name), h("small", about)))), err], "wide");
  };
  const a = on("status net panels", draw);
  show();
  return () => { a(); b.stop(); S.span = 0; };
}
