// Une sonde : ses mots, sa barre de disponibilité, sa fiche et ses réglages.
import { h, s, icon, fill, text, dialog, toast } from "./dom.js";
import { S, api, save, now } from "./state.js";
import { L, num, date, hm, ago, fault } from "./i18n.js";
import { field, patch, blame, ask } from "./pages/settings.js";
import { lines, tip } from "./charts.js";
import { seg } from "./panels.js";

/** Motif d'un échec de sonde ; « cert » y veut dire « rien à lire », pas « certificat changé ». */
export const why = c => c ? fault(c === "cert" ? "_cert" : c) : "";

export const KIND = () => ({ ping: "Ping", tcp: L("Port TCP", "TCP port"), http: L("Page web", "Web page"), dns: L("Serveur DNS", "DNS server"), cert: L("Certificat", "Certificate") });
export const STATE = () => ({ up: L("En ligne", "Up"), down: L("Hors ligne", "Down"), pending: L("À confirmer", "Checking"), pause: "Maintenance", unknown: L("Impossible à mesurer", "Cannot be measured"), off: L("Arrêtée", "Stopped"), wait: L("Première mesure…", "First check…") });
export const ending = (days, life) => days != null && (days < 0 || days <= Math.min(14, life ? life / 4 : 14));   // même règle que l'alerte : le dernier quart d'un certificat court
export const tone = s => ({ up: "good", down: "bad", pending: "warn", unknown: "warn" })[s] || "";
export const pct = v => v == null ? "–" : num(v, v >= 99.995 || v < 10 ? 0 : 2) + " %";
const BEAT = ["no", "ok", "wa", "ma"], BLANK = { name: "", kind: "ping", target: "", port: 0, every: 60, timeout: 5, retries: 2, on: true, pause: false, dev: "", expect: "" };

/** Les 50 dernières mesures, la plus récente à droite. */
export function beats(list) {
  const word = [L("Sans réponse", "No answer"), L("Réponse", "Answer"), L("À confirmer", "Checking"), "Maintenance"], n = list.filter(b => b[0] === 1).length;
  return h("div.beats", { role: "img", "aria-label": L(`${n} réponses sur les ${list.length} dernières mesures`, `${n} answers in the last ${list.length} checks`), onpointerleave: () => tip.hide() },
    Array.from({ length: Math.max(0, 50 - list.length) }, () => h("i")),
    list.map(([c, ms, t]) => h("i." + (BEAT[c] || ""), { onpointermove: e => tip.show(e, h("strong", date(t * 1000)), h("div", word[c] || "", ms != null && ` ${num(ms, ms < 10 ? 1 : 0)} ms`)) })));
}

/** Les dernières 24 h par demi-heure : la courbe de réponse, le seuil inhabituel en pointillés, les coupures en rouge. */
export function curve(r) {
  const day = r.day, N = day.length, vals = day.map(d => d[0]).filter(v => v != null), top = Math.max(1, ...vals, Math.min(r.limit || 0, 3 * Math.max(1, ...vals))) * 1.15;
  const y = v => +(100 - 96 * Math.min(v, top) / top).toFixed(2), runs = [];
  day.forEach(([ms], i) => { if (ms == null) return; const l = runs.at(-1); l && l.at(-1)[0] === i - .5 ? l.push([i + .5, y(ms)]) : runs.push([[i + .5, y(ms)]]); });
  const way = l => "M" + (l.length > 1 ? l : [[l[0][0] - .3, l[0][1]], [l[0][0] + .3, l[0][1]]]).map(p => p.join(" ")).join("L"), first = now() - N * 1800e3;
  const ends = runs.map(l => l.length > 1 ? [l[0][0], l.at(-1)[0]] : [l[0][0] - .3, l[0][0] + .3]);
  const show = e => {
    const b = e.currentTarget.getBoundingClientRect(), i = Math.max(0, Math.min(N - 1, Math.floor((e.clientX - b.left) / b.width * N))), [ms, up] = day[i], t = Math.floor(first / 1800e3 + 1) * 1800e3 + i * 1800e3;
    tip.show(e, h("strong", `${hm(t)} – ${hm(t + 1800e3)}`), h("div", up == null ? L("Aucune mesure", "No check") : up >= 100 ? L("Toujours joignable", "Always reachable") : up <= 0 ? L("Injoignable", "Unreachable") : L(`Joignable ${num(up, 1)} % du temps`, `Reachable ${num(up, 1)}% of the time`)),
      ms != null && h("div", num(ms, ms < 10 ? 1 : 0) + " ms", r.usual != null && h("small", L(` (d'habitude ${num(r.usual, r.usual < 10 ? 1 : 0)} ms)`, ` (usually ${num(r.usual, r.usual < 10 ? 1 : 0)} ms)`))));
  };
  const fails = day.filter(d => d[1] != null && d[1] < 100).length;
  return h("span.curve", { role: "img", "aria-label": fails ? L(`Dernières 24 h : des coupures sur ${fails} demi-heure(s)`, `Last 24 h: failures in ${fails} half-hour(s)`) : L("Dernières 24 h : aucune coupure", "Last 24 h: no failure"), onpointermove: show, onpointerleave: () => tip.hide() },
    s("svg", { viewBox: `0 0 ${N} 100`, preserveAspectRatio: "none", "aria-hidden": "true" },
      day.map(([, up], i) => up != null && up < 100 && s("rect.cut", { x: i, y: 0, width: 1.02, height: 100, opacity: (.25 + .65 * (100 - up) / 100).toFixed(2) })),
      runs.map((l, i) => s("path.area", { d: `${way(l)}L${ends[i][1]} 100L${ends[i][0]} 100Z` })),
      r.limit != null && r.limit <= top && s("path.limit", { d: `M0 ${y(r.limit)}H${N}` }),
      runs.map(l => s("path.trace", { d: way(l) }))));
}

/** Fiche d'une sonde : disponibilité, courbe de réponse, incidents. */
export function open(r, after = () => {}) {
  let hours = 24, gone = false;
  const plot = h("div.plot"), inc = h("div"), err = h("p.err", { role: "alert" }), C = lines(plot, 200);
  const load = async () => {
    try {
      const x = await api(`monitor?id=${encodeURIComponent(r.id)}&h=${hours}`); if (gone) return;
      text(err, "");
      C.set([{ name: L("Temps de réponse", "Response time"), color: "var(--ac)", area: true, step: x.size * 1000, points: x.series.filter(p => p[1] != null).map(p => [p[0] * 1000, p[1]]) }], v => num(v, v < 10 ? 1 : 0) + " ms", { from: x.from * 1000, to: x.to * 1000, label: L("Temps de réponse", "Response time") });
      fill(inc, x.incidents.length ? h("ul.inc", x.incidents.map(i => h("li", h("i.dot." + (i.end ? "warn" : "bad")), h("div", h("b", why(i.why) || L("Sans réponse", "No answer")), h("span", date(i.t * 1000))), h("span.r", i.end ? L("Durée ", "Lasted ") + ago(i.end - i.t) : L("En cours", "Ongoing")))))
        : h("p.hint", L("Aucun incident sur cette période.", "No incident over this period.")));
    } catch (x) { text(err, fault(x.code)); }
  };
  const set = p => save({ monitors: { [r.id]: p } }).then(() => { d.close(); after(); }, x => text(err, fault(x.code)));
  const d = dialog(r.name || r.target, h("div.mon",
    h("p.mstate", h("i.dot." + (tone(r.state) || "none")), h("b", STATE()[r.state]), r.since > 0 && h("span", L("depuis ", "for ") + ago(Math.max(0, now() / 1000 - r.since))), r.why && h("span.warnt", why(r.why))),
    h("dl.nfacts", [[L("24 heures", "24 hours"), pct(r.up["24"])], [L("7 jours", "7 days"), pct(r.up["168"])], [L("30 jours", "30 days"), pct(r.up["720"])], [L("Réponse moyenne", "Average response"), r.avg == null ? "–" : num(r.avg, r.avg < 10 ? 1 : 0) + " ms"], r.days != null && [L("Certificat", "Certificate"), L(`${num(r.days)} jours`, `${num(r.days)} days`)]].filter(Boolean).map(([k, v]) => h("div", h("dt", k), h("dd", v)))),
    h("section", h("div.shead", h("h3", L("Temps de réponse", "Response time")), h("span.grow"), seg([[24, "24 h"], [168, L("7 jours", "7 days")], [720, L("30 jours", "30 days")]], hours, k => { hours = k; load(); })), plot),
    h("section", h("h3", "Incidents"), inc), err,
    h("div.acts", h("button", { type: "button", onclick: () => { d.close(); edit(r.id, null, after); } }, icon("edit"), L("Modifier", "Edit")),
      r.on && h("button", { type: "button", onclick: () => set({ pause: !r.pause }) }, icon(r.pause ? "play" : "pause"), r.pause ? L("Finir la maintenance", "End maintenance") : L("Mettre en maintenance", "Start maintenance")),
      h("button", { type: "button", onclick: () => set({ on: !r.on }) }, icon(r.on ? "stop" : "play"), r.on ? L("Arrêter la sonde", "Stop this check") : L("Relancer la sonde", "Restart this check")))), "wide");
  d.addEventListener("close", () => { gone = true; C.stop(); tip.hide(); });
  load();
}

/** Ajout ou modification : la sonde est essayée avant d'être enregistrée. */
export function edit(id, preset, after = () => {}) {
  const old = id && S.conf.monitors[id], key = id || "m" + Date.now().toString(36), v = { ...BLANK, ...old, ...preset };
  const f = (k, label, o) => field(`monitors.${key}.${k}`, label, { ...o, value: v[k] });
  const F = {
    kind: f("kind", L("Que vérifier ?", "What to check?"), { opts: Object.entries(KIND()) }),
    target: f("target", L("Adresse", "Address"), { ph: "192.168.1.20" }),
    name: f("name", L("Nom affiché", "Displayed name"), { max: 60, help: L("Facultatif.", "Optional.") }),
    port: f("port", "Port", { type: "number", min: 0, max: 65535 }),
    expect: f("expect", L("Texte attendu", "Expected text"), { max: 100 }),
    every: f("every", L("Vérifier toutes les", "Check every"), { type: "number", min: 20, max: 3600, unit: "s" }),
    timeout: f("timeout", L("Sans réponse au bout de", "No answer after"), { type: "number", min: 1, max: 30, unit: "s" }),
    retries: f("retries", L("Nouveaux essais avant l'alerte", "Retries before alerting"), { type: "number", min: 0, max: 10 }),
  };
  const all = Object.values(F), used = () => Object.entries(F).filter(([k]) => !(k === "port" && ["ping"].includes(F.kind.get())) && !(k === "expect" && !["http", "dns"].includes(F.kind.get()))).map(x => x[1]);
  const about = h("p.hint"), extra = h("p.hint"), res = h("div.result", { "aria-live": "polite" }), err = h("p.err", { role: "alert" });
  const mode = () => {
    const k = F.kind.get();
    F.port.el.hidden = k === "ping"; F.expect.el.hidden = !["http", "dns"].includes(k);
    F.target.e.placeholder = { http: "https://exemple.fr", dns: "192.168.1.1", cert: "exemple.fr" }[k] || "192.168.1.20";
    text(about, { ping: L("L'appareil répond-il sur le réseau ? Certains appareils ignorent le ping : essayez alors un port TCP.", "Does the device answer on the network? Some devices ignore ping: try a TCP port instead."), tcp: L("Un service écoute-t-il sur ce port ? Exemple : 22, 445 ou 8123.", "Is a service listening on this port? Examples: 22, 445 or 8123."),
      http: L("La page répond-elle sans erreur ? L'expiration du certificat est relevée au passage.", "Does the page answer without error? Certificate expiry is recorded as well."), dns: L("Ce serveur DNS sait-il trouver un nom ?", "Can this DNS server resolve a name?"), cert: L("Combien de jours reste-t-il au certificat ?", "How many days are left on the certificate?") }[k]);
    text(extra, k === "http" ? L("Texte attendu : facultatif, la page doit le contenir. Port 0 : celui de l'adresse.", "Expected text: optional, the page must contain it. Port 0: the one in the address.") : k === "dns" ? L("Texte attendu : le nom à chercher, example.com sinon. Port 0 : 53.", "Expected text: the name to look up, example.com otherwise. Port 0: 53.") : k === "cert" ? L("Port 0 : 443.", "Port 0: 443.") : "");
    extra.hidden = !extra.textContent;
  };
  F.kind.e.addEventListener("change", mode); mode();
  const oops = x => { fill(res); blame(all, x.field ? { code: x.code, field: `monitors.${key}.${x.field.split(".").pop()}` } : x, err); };
  const store = async () => { await save({ monitors: { [key]: { ...patch(used()).monitors[key], ...(!old && { dev: v.dev }) } } }); toast(old ? L("Sonde modifiée", "Check updated") : L("Sonde ajoutée", "Check added")); d.close(); after(); };
  const test = h("button.pri", { type: "submit" }, icon("pulse"), L("Tester et enregistrer", "Test and save"));
  const el = h("form.set.tform", { onsubmit: async e => {
    e.preventDefault(); test.disabled = true; blame(all, {}, err); fill(res, h("p.wait", L("Essai en cours…", "Checking…")));
    try {
      const r = await api("test", { src: "monitor", ...Object.fromEntries(["kind", "target", "port", "timeout", "expect"].map(k => [k, F[k].get()])) });
      if (r.ok) await store();
      else fill(res, h("p.bad", icon("warn"), why(r.error)), r.error !== "missing" && h("button", { type: "button", onclick: () => store().catch(oops) }, L("Enregistrer quand même", "Save anyway")));
    } catch (x) { oops(x); }
    test.disabled = false;
  } }, F.kind.el, about, F.target.el, F.port.el, F.expect.el, extra, F.name.el, h("div.trio", F.every.el, F.timeout.el, F.retries.el), res, err, h("div.acts", test,
    old && h("button.danger", { type: "button", onclick: () => { d.close(); ask(L("Supprimer cette sonde ?", "Delete this check?"), L("Son historique et ses incidents sont effacés aussi.", "Its history and incidents are deleted too."), L("Supprimer", "Delete"), async () => { await save({ monitors: { [id]: null } }); after(); }); } }, icon("trash"), L("Supprimer", "Delete"))));
  const d = dialog(old ? L("Modifier la sonde", "Edit the check") : L("Nouvelle sonde", "New check"), el);
}
