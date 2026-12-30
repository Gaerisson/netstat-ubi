// Les panneaux que l'on peut assembler dans une vue. Chacun rend { on, draw, stop }.
import { h, icon, fill, sync, text } from "./dom.js";
import { S, api, nameOf, wanColor, alertData, fresh, match } from "./state.js";
import { L, num, rate, date, country, rule, alertText } from "./i18n.js";
import { port } from "./doors.js";
import { pulse, lines, heat, bars, gauge, spark, key } from "./charts.js";
import { flow } from "./flow.js";
import { legend, gear, funny } from "./flowset.js";
import { device } from "./table.js";
import { photo } from "./marks.js";
import { sortable } from "./sortable.js";

const go = f => { location.hash = "#/live?" + new URLSearchParams(f); };
const list = (part, opt) => el => ({ on: "panels net conf", draw: () => bars(el, S.panels?.[part]?.slice(0, 8), typeof opt === "function" ? opt() : opt) });
export const seg = (opts, val, fn) => { const b = h("div.seg", { role: "group" }); const draw = v => fill(b, opts.map(([k, n]) => h("button", { type: "button", "aria-pressed": String(k === v), onclick: () => { draw(k); fn(k); } }, n))); draw(val); return b; };
export const RANGES = () => [[3600, "1 h"], [86400, "24 h"], [604800, L("7 jours", "7 days")]];

export function traffic(el, wans, H) {
  const all = !document.body.classList.contains("kiosk") && S.span; // période commune de la vue d'ensemble
  let s = all || +(localStorage.range || 86400), timer;
  const plots = h("div.plots");
  const boxes = wans.map(w => { const b = h("div.plot"), c = lines(b, H); return { w, b, c }; });
  fill(plots, boxes.map(x => h("figure", h("figcaption", key(wanColor(x.w.id), x.w.name), h("span.n2", L("réception au-dessus, envoi en dessous", "download above, upload below"))), x.b)));
  const load = async () => {
    clearTimeout(timer); timer = setTimeout(load, 60e3);
    try {
      const d = await api(`series?k=${wans.flatMap(w => ["down:" + w.id, "up:" + w.id]).join()}&s=${s}&n=${Math.min(300, Math.max(60, plots.clientWidth / 3 | 0))}`), to = Date.now() + S.skew;
      for (const { w, c } of boxes) { const a = d["down:" + w.id], b = d["up:" + w.id]; c.set([{ name: L("Réception", "Download"), color: wanColor(w.id), points: a.points, step: a.step, area: true }, { name: L("Envoi", "Upload"), color: wanColor(w.id), points: b.points, step: b.step, area: true, neg: true }], rate, { from: to - s * 1000, to, label: L("Débit ", "Traffic ") + w.name }); }
    } catch { /* le prochain passage réessaie ; l'état du serveur est affiché en haut de page */ }
  };
  fill(el, all ? h("div.phead", h("span.n2", RANGES().find(r => r[0] === all)?.[1])) : h("div.phead", seg(RANGES(), s, v => { localStorage.range = s = v; load(); })), plots);
  load();
  return { stop() { clearTimeout(timer); boxes.forEach(x => x.c.stop()); } };
}

export function wanCard(w) {
  const cap = w.cap_down || w.test?.down || w.speed, pc = w.up && cap ? Math.min(100, w.down / cap * 100) : 0;
  return h("article.wan" + (w.up ? "" : ".off") + (w.active ? ".act" : ""), { css: { "--c": wanColor(w.id) } },
    h("header", h("h3", w.name), h("span.st." + (w.up ? w.active ? "ok" : "idle" : "bad"), icon(w.up ? w.active ? "check" : "info" : "warn"), w.up ? w.active ? L("En service", "In use") : L("En secours", "Standby") : w.ever === false ? L("Jamais branché", "Never connected") : L("Coupé", "Down"))),
    (w.isp || w.org) && h("p.n2", photo("asn", w.asn, ".olog", () => null), w.isp || w.org),
    w.up && [h("div.rates", h("span", icon("down"), h("b", rate(w.down))), h("span", icon("up"), h("b", rate(w.upl)))), h("span.gt", h("i", { css: { width: pc + "%" } })),
      h("p.facts", w.lat != null && h("span", L("latence ", "latency ") + num(w.lat, 0) + " ms"), w.avail != null && h("span", L("disponible ", "available ") + num(w.avail, 1) + " %"))]);
}

export const PANELS = {
  flow: { name: () => L("Carte en direct", "Live map"), w: 8, h: 8, icon: "network", make: (el, f) => {
    el.classList.add("flowwrap");
    const box = h("div.flowbox"), lg = h("div.fkey"), fun = funny(), key = h("div.phead", lg, fun.el, gear()), top = () => fill(lg, legend());
    top(); fill(el, key, box); addEventListener("look", top);
    const x = flow(box, { filter: f && Object.keys(f).length ? r => match(r, f) : null, onpick: device });
    return { on: "rows net panels status topo", draw: () => { x.net(); x.rows(); }, stop: () => { removeEventListener("look", top); fun.stop(); x.stop(); } };
  } },
  wans: { name: () => L("Accès Internet", "Internet connections"), w: 4, h: 8, icon: "network", make: el => ({ on: "net", draw: () => S.net?.wans.length ? fill(el, h("div.wans", S.net.wans.map(wanCard)), S.net.gateway && h("div.gw", h("h3", S.net.gateway.model || S.net.gateway.name), h("div.gauges", gauge(L("Processeur", "Processor"), S.net.gateway.cpu, "%", 90), gauge(L("Mémoire", "Memory"), S.net.gateway.mem, "%", 92), S.net.gateway.temp != null && gauge(L("Température", "Temperature"), S.net.gateway.temp, "°C", 85, 110)))) : fill(el, h("p.empty", L("Reliez votre passerelle UniFi dans les réglages pour voir vos accès Internet.", "Connect your UniFi gateway in settings to see your Internet connections."), h("a", { href: "#/settings/unifi" }, L("Relier la passerelle", "Connect the gateway")))) }) },
  pulse: { name: () => L("Pouls du réseau", "Network pulse"), w: 12, h: 4, icon: "live", make: el => {
    let mode = localStorage.pulse || "fw";
    const box = h("div.pulse");
    const p = pulse(box, () => Object.entries(S.bins).map(([k, v]) => { let a = 0, b = 0; for (const d in v) if (mode === "dns" ? d === "dns" : d !== "dns") { a += v[d][0]; b += v[d][1]; } return { k: +k, a, b }; }));
    box.classList.toggle("dns", mode === "dns");
    fill(el, h("div.phead", seg([["fw", L("Pare-feu", "Firewall")], ["dns", "DNS"]], mode, v => { localStorage.pulse = mode = v; box.classList.toggle("dns", v === "dns"); p.update(); }), h("span.legend", h("span.lg.a", h("i"), L("autorisées", "allowed")), h("span.lg.b", h("i"), L("bloquées", "blocked")))), box);
    return { on: "bins", draw: p.update, stop: p.stop };
  } },
  traffic: { name: () => L("Débit Internet", "Internet traffic"), w: 12, h: 5, icon: "live", make: el => {
    let x, ids = "";
    return { on: "net", draw: () => { const w = (S.net?.wans || []).filter(w => w.up || w.ever), n = w.map(i => i.id + i.name).join(); if (n === ids && x) return; ids = n; x?.stop(); x = w.length ? traffic(el, w, 180) : (fill(el, h("p.empty", L("Aucune mesure de débit pour l'instant.", "No traffic reading yet."))), { stop() {} }); }, stop: () => x?.stop() };
  } },
  dst: { name: () => L("Destinations les plus contactées", "Most contacted destinations"), w: 3, h: 5, icon: "out", make: list("dst", { cc: k => S.panels?.cc?.[k], label: k => nameOf(k) || k, onpick: k => go({ q: k }), out: true }) },
  dev: { name: () => L("Appareils les plus actifs", "Most active devices"), w: 3, h: 5, icon: "devices", make: list("dev", { label: k => nameOf(k) || k, title: k => k, onpick: device }) },
  why: { name: () => L("Ce qui bloque", "What blocks"), w: 3, h: 5, icon: "stop", make: list("why", () => ({ label: rule, only: true, onpick: k => go({ q: k, b: 1 }), empty: L("Rien n'a été bloqué ces 15 dernières minutes.", "Nothing was blocked in the last 15 minutes.") })) },
  ads: { name: () => L("Noms refusés par le DNS", "Names refused by DNS"), w: 3, h: 5, icon: "dns", make: list("ads", () => ({ only: true, out: true, onpick: k => go({ q: k, s: "dns" }), empty: S.status?.sources.adguard.on ? L("Aucun nom refusé ces 15 dernières minutes.", "No name refused in the last 15 minutes.") : L("Ce panneau se remplit quand AdGuard Home est relié. C'est facultatif.", "This panel fills in once AdGuard Home is connected. It is optional.") })) },
  att: { name: () => L("Tentatives venues d'Internet", "Attempts from the Internet"), w: 3, h: 5, icon: "in", make: list("att", () => ({ cc: k => S.panels?.cc?.[k], onpick: k => go({ q: k, s: "in" }), empty: L("Aucune tentative ces 15 dernières minutes.", "No attempt in the last 15 minutes.") })) },
  geo: { name: () => L("Pays contactés ou bloqués", "Countries reached or blocked"), w: 3, h: 5, icon: "out", make: list("geo", () => ({ cc: k => k, label: country, onpick: k => go({ q: "country:" + k }), empty: S.status?.geo ? undefined : L("Ajoutez le fichier des pays pour remplir ce panneau : la marche à suivre est dans la documentation.", "Add the country file to fill this panel: the documentation explains how.") })) },
  port: { name: () => L("Services utilisés", "Services used"), w: 3, h: 5, icon: "lan", make: list("port", { label: k => { const [p, x] = k.split("/"); return port(+p) + " " + (x || ""); } }) },
  heat: { name: () => L("Blocages heure par heure", "Blocked hour by hour"), w: 6, h: 6, icon: "table", make: el => ({ on: "slow", draw: () => heat(el, S.slow?.hours || []) }) },
  alerts: { name: () => L("Alertes en cours", "Active alerts"), w: 4, h: 4, icon: "alerts", make: el => ({ on: "status", draw: () => { const a = fresh(), put = (S.status?.alerts || []).length - a.length, more = put > 0 && h("p.muted", L(`${num(put)} déjà vue(s) ou en veille`, `${num(put)} already seen or snoozed`)); fill(el, a.length ? h("ul.alist", a.map(x => h("li." + x.sev, icon("warn"), h("span", alertText(x.kind, alertData(x))), h("time", date(x.t))))) : h("p.calm", icon("check"), L("Rien à signaler.", "Nothing to report.")), more); } }) },
  opened: { name: () => L("Portes ouvertes depuis Internet", "Doors open from the Internet"), w: 6, h: 5, icon: "in", make: el => ({ on: "slow", draw: () => { const o = S.slow?.opened || []; fill(el, o.length ? sortable("opened", h("table.plain", h("thead", h("tr", h("th", L("Règle", "Rule")), h("th", "Service"), h("th.r", L("Connexions", "Connections")), h("th.r", L("Adresses", "Addresses")))), h("tbody", o.map(x => h("tr", h("td", x.rule || "–"), h("td", port(x.p)), h("td.r", { "data-v": x.n }, num(x.n)), h("td.r", { "data-v": x.ips }, num(x.ips))))))) : h("p.empty", L("Aucune connexion entrante autorisée dans l'historique.", "No allowed inbound connection in the history."))); } }) },
  local: { name: () => L("Appareils réservés au local", "Local-only devices"), w: 4, h: 4, icon: "lan", make: el => ({ on: "slow net conf", draw: () => {
    const c = (S.net?.clients || []).filter(x => x.lan), out = S.slow?.outgoing || [];
    fill(el, c.length ? h("ul.alist", c.map(x => { const ok = out.find(o => o.ip === x.ip && !o.b), no = out.find(o => o.ip === x.ip && o.b); return h("li." + (ok ? "bad" : "good"), icon(ok ? "warn" : "lock"), h("button.lk", { onclick: () => device(x.ip || x.id) }, x.name || x.ip), h("span.n2", ok ? L(`${num(ok.n)} sorties vers Internet`, `${num(ok.n)} exits to the Internet`) : no ? L(`${num(no.n)} tentatives, toutes bloquées`, `${num(no.n)} attempts, all blocked`) : L("aucune tentative", "no attempt"))); })) : h("p.empty", L("Marquez un appareil « Doit rester en local » dans sa fiche : ses sorties seront surveillées ici.", "Mark a device as “Must stay local” in its details: its exits will be watched here.")));
  } }) },
  wifi: { name: () => L("Appareils au débit le plus élevé", "Devices using the most bandwidth"), w: 4, h: 6, icon: "up", make: el => {
    const ul = h("ul.top"); fill(el, ul);
    return { on: "net", draw: () => { const c = [...(S.net?.clients || [])].filter(x => !x.hidden && x.on !== false).sort((a, b) => (b.down || 0) + (b.upl || 0) - (a.down || 0) - (a.upl || 0)).slice(0, 7); sync(ul, c, x => x.id, x => { const e = h("li"); e.n = h("button.lk", { onclick: () => device(x.ip || x.id) }); e.p = h("span.sp"); e.r = h("b"); e.append(e.n, e.p, e.r); return e; }, (e, x) => { text(e.n, x.name || x.ip); text(e.r, rate((x.down || 0) + (x.upl || 0))); spark(e.p, S.hist.get(x.id) || []); }); } };
  } },
};
