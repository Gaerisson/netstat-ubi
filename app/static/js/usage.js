// Consommation : classement des appareils, applications, types de communication et pays. Sert à la page, aux widgets et à la fiche.
import { h, icon, fill, sync, text } from "./dom.js";
import { S, api, now } from "./state.js";
import { L, num, rate, bytes, date, country, way } from "./i18n.js";
import { bars, lines, key } from "./charts.js";
import { roll, calm } from "./canvas.js";
import { flag } from "./flags.js";
import { appIcon, appName, appByName, talkIcon, talkName, devIcon } from "./marks.js";

export const RX = "var(--w1)", TX = "var(--dns)";
const MAINS = () => ({ 3600: "1 h", 86400: "24 h", 604800: L("7 jours", "7 days") });
const got = new Map();
/** Une seule requête pour tous les blocs affichés, gardée 25 secondes. */
export function usage(span) {
  const o = got.get(span);
  if (o && Date.now() - o.t < 25e3) return o.p;
  const p = api("usage?s=" + span); got.set(span, { t: Date.now(), p }); p.catch(() => got.delete(span));
  return p;
}
export const legend = () => h("div.legend", key(RX, L("Reçu", "Received")), key(TX, L("Envoyé", "Sent")));
export const from = (t, span) => !t ? L("Les volumes se remplissent minute après minute dès que la passerelle UniFi répond.", "Volumes fill in minute by minute once the UniFi gateway answers.")
  : now() - t < (span || 604800) * 1000 ? L(`Mesuré depuis le ${date(t)} : la période n'est pas encore complète.`, `Measured since ${date(t)}: the period is not complete yet.`) : L(`Depuis le ${date(now() - (span || 604800) * 1000)}.`, `Since ${date(now() - (span || 604800) * 1000)}.`);
/** Début réel de ce qu'un classement montre. `k` : v volumes, a applications, y types, c pays, d destinations. */
export const begun = (d, span, k) => k === "a" && (Array.isArray(d.traffic) ? d.traffic : d.traffic?.apps)?.length ? from(1, span)
  : k === "v" ? from(d.since, span) : d.counted?.[k] ? from(d.counted[k], span) : L("Rien n'a encore été compté.", "Nothing counted yet.");
export const curve = box => { const g = lines(box, 180); return { stop: g.stop, set: s => g.set([{ name: L("Reçu", "Received"), color: RX, points: s.points.map(p => [p[0], p[1]]), step: s.step, area: true }, { name: L("Envoyé", "Sent"), color: TX, points: s.points.map(p => [p[0], p[2]]), step: s.step, area: true, neg: true }], bytes, { label: L("Volumes reçus et envoyés", "Received and sent volumes") }) }; };

/** Applications : volumes donnés par UniFi, sinon nombre de connexions et de requêtes reconnues par leur nom de domaine. */
export function apps(box, note, x, { limit = 12, go } = {}) {
  const t = Array.isArray(x.traffic) ? x.traffic : x.traffic?.apps, names = {};
  if (t?.length) {
    const by = new Map();
    for (const [a, n, v] of t) { const id = a || appByName(n) || "=" + n; names[id] ||= n === "Unknown" ? L("Non reconnu", "Not recognised") : n; by.set(id, (by.get(id) || 0) + v); }
    text(note, L("Comptés par la passerelle UniFi sur toute la période choisie. Les volumes par appareil ne commencent qu'avec NetStat Ubi : les deux totaux peuvent différer.", "Counted by the UniFi gateway over the whole period. Volumes per device only start with NetStat Ubi, so the two totals can differ."));
    return bars(box, [...by].map(([k, v]) => [k, v, 0]).sort((a, b) => b[1] - a[1]).slice(0, limit), { only: true, fmt: bytes, label: k => k[0] === "=" ? names[k] : appName(k), icon: k => appIcon(k, true), onpick: go && (k => k[0] !== "=" && go(k)) });
  }
  text(note, x.apps?.length ? L("En nombre de connexions et de requêtes DNS, d'après les noms de domaine. Volume par application : non fourni par la passerelle.", "Counted in connections and DNS queries, from domain names. Volume per app: not provided by the gateway.") : "");
  bars(box, x.apps?.slice(0, limit), { label: appName, icon: k => appIcon(k, true), onpick: go, empty: L("Aucune application reconnue sur cette période.", "No app recognised over this period.") });
}
export const talks = (box, rows, { limit = 13, go } = {}) => bars(box, rows?.slice(0, limit), { label: talkName, icon: talkIcon, onpick: go, empty: L("Aucune communication sur cette période.", "No traffic over this period.") });
/** Destinations contactées : le nom de domaine quand il est connu, sinon l'adresse. */
export const dests = (box, rows, { limit = 12, go } = {}) => {
  const by = new Map(rows?.map(r => [r[0], r])), app = k => by.get(k)?.[4];
  return bars(box, rows?.slice(0, limit), { icon: k => app(k) ? appIcon(app(k)) : h("span.kd.s-out", icon("globe")), sub: k => { const n = by.get(k)?.[3]; return n > 1 ? L(`· ${num(n)} appareils`, `· ${num(n)} devices`) : ""; }, onpick: go, out: true, empty: L("Aucune destination comptée sur cette période.", "No destination counted over this period.") });
};
export const countries = (box, rows, { limit = 12, go } = {}) => bars(box, rows?.slice(0, limit), {
  label: k => country(k.slice(1)), icon: k => { const s = k[0] === "i" ? "in" : "out"; return h("span.kd.s-" + s, { title: way(s) }, icon(s, way(s)), flag(k.slice(1), true)); }, title: k => way(k[0] === "i" ? "in" : "out"),
  onpick: go && (k => go(k.slice(1), k[0] === "i" ? "in" : "out")), empty: S.status?.geo ? L("Aucun pays sur cette période.", "No country over this period.") : L("Activez les pays dans Réglages, Pays des adresses.", "Turn on countries in Settings.") });

/** Volumes d'un seul appareil, sur les trois périodes. */
export function volumes(box, graph, note, x) {
  if (!x.vol) return fill(box, h("p.empty", L("La passerelle UniFi ne fournit pas de volume pour cet appareil.", "The UniFi gateway provides no volume for this device.")));
  fill(box, Object.entries(x.vol).map(([s, [rx, tx]]) => h("div.volc", h("span", MAINS()[s]), h("b", bytes(rx + tx)), h("small", h("i", { css: { background: RX } }), bytes(rx), h("i", { css: { background: TX } }), bytes(tx)))));
  text(note, from(x.since, 604800)); curve(graph).set(x.series);
}

/** Classement animé. Les lignes glissent quand l'ordre change ; le débit vient du direct. */
export function ranking(box, { limit = 25, open } = {}) {
  let d = null;
  const ol = h("ol.rank"), more = h("p.hint"); fill(box, ol, more);
  const live = () => { for (const e of ol.children) if (e.r) { const c = S.net?.clients.find(c => c.id === e.d.id); text(e.r, c && c.on !== false ? rate((c.down || 0) + (c.upl || 0)) : L("hors ligne", "offline")); e.classList.toggle("busy", !!c && (c.down || 0) + (c.upl || 0) >= 1); } };
  return { live, set(x) {
    d = x;
    const rows = d.devices.slice(0, limit), max = Math.max(1, ...rows.map(r => r.rx + r.tx)), all = d.total[0] + d.total[1] || 1;
    if (!rows.length) { fill(ol); return text(more, d.since ? L("Aucun volume mesuré sur cette période.", "No volume measured over this period.") : from(0)); }
    const was = new Map([...ol.children].map(e => [e, e.offsetTop]));
    sync(ol, rows, r => r.id, r => {
      const e = h("li"), c = S.net?.clients.find(c => c.id === r.id);
      e.k = h("span.rk"); e.n = h("span.n1"); e.o = h("span.n2"); e.v = h("b.rv"); e.p = h("span.n2"); e.r = h("span.rl8"); e.a = h("i", { css: { background: RX } }); e.b = h("i", { css: { background: TX } }); e.m = h("span.rapps"); e.i = h("span");
      e.append(h("button.rrow", { type: "button", onclick: () => open(e.d.ip || e.d.id) }, e.k, e.i, h("span.who", e.n, e.o), e.m, h("span.rt", e.a, e.b), h("span.rn", e.v, e.p), e.r));
      return e;
    }, (e, r) => {
      const c = S.net?.clients.find(c => c.id === r.id), n = r.rx + r.tx, i = rows.indexOf(r), t = c?.type || "", m = r.apps.slice(0, 4).join();
      e.d = r; text(e.k, i + 1); text(e.n, r.name || r.ip || r.id); text(e.o, L(`${bytes(r.rx)} reçus, ${bytes(r.tx)} envoyés`, `${bytes(r.rx)} received, ${bytes(r.tx)} sent`)); roll(e.v, n, bytes); text(e.p, num(n / all * 100, n / all < .1 ? 1 : 0) + " %");
      if (e._t !== t) { e._t = t; fill(e.i, devIcon({ type: t })); }
      if (e._m !== m) { e._m = m; fill(e.m, m && m.split(",").map(a => appIcon(a))); }
      e.a.style.width = r.rx / max * 100 + "%"; e.b.style.width = r.tx / max * 100 + "%";
    });
    if (!calm.matches) for (const [e, y] of was) { const dy = y - e.offsetTop; if (dy && e.isConnected) e.animate([{ transform: `translateY(${dy}px)` }, { transform: "none" }], { duration: 520, easing: "cubic-bezier(.2,.8,.2,1)" }); }
    text(more, d.devices.length > limit ? L(`Et ${num(d.devices.length - limit)} appareils plus discrets.`, `And ${num(d.devices.length - limit)} quieter devices.`) : ""); live();
  } };
}
