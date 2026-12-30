// Tous les widgets que l'on peut poser sur la vue d'ensemble ou sur une adresse d'affichage.
// Une entrée : { name(), about?(), icon, w, h, make(el, filtre, options) → { on, draw, stop }, opts?() }.
import { h, icon, fill, sync, text } from "./dom.js";
import { S, isp, nameOf, wanColor, client, api } from "./state.js";
import { L, num, rate, bytes, date, ago, country, rule, hm, fault, way } from "./i18n.js";
import { port } from "./doors.js";
import { PANELS, seg } from "./panels.js";
import { events, ownCols, device, received } from "./table.js";
import { counted, traced } from "./look.js";
import { boom } from "./boom.js";
import { roll, stream } from "./canvas.js";
import { world } from "./world.js";
import { funny } from "./flowset.js";
import { tip, key } from "./charts.js";
import { flag } from "./flags.js";
import { appName } from "./marks.js";
import * as U from "./usage.js";
import { sortable } from "./sortable.js";

const go = f => { location.hash = "#/live?" + new URLSearchParams(f); };
const unifi = () => h("p.empty", L("Reliez votre passerelle UniFi pour voir ces mesures en direct.", "Connect your UniFi gateway to see these readings live."), " ", h("a", { href: "#/settings/unifi" }, L("Relier la passerelle", "Connect the gateway")));
const pct = v => v == null ? "–" : num(v, v % 1 && v < 99.95 ? 1 : 0) + " %";
const ms = v => v == null ? "–" : num(v, 0) + " ms";
/** Qualité sur 100 : vert, orange ou rouge, toujours accompagné du nombre. */
const mood = v => v == null ? "" : v >= 80 ? "ok" : v >= 55 ? "warn" : "bad";
/** Anneau de progression ; la valeur est écrite au centre. */
function ring(size = 64) {
  const NS = "http://www.w3.org/2000/svg", r = 26, c = 2 * Math.PI * r, v = document.createElementNS(NS, "svg"), b = h("b"), box = h("span.ringv", v, b);
  v.setAttribute("viewBox", "0 0 64 64"); v.setAttribute("width", size); v.setAttribute("height", size); v.setAttribute("aria-hidden", "true");
  const arc = k => { const e = document.createElementNS(NS, "circle"); for (const [n, x] of [["cx", 32], ["cy", 32], ["r", r], ["class", k]]) e.setAttribute(n, x); v.append(e); return e; };
  arc("t"); const a = arc("v"); a.style.strokeDasharray = c; a.style.strokeDashoffset = c;
  return { box, set(x) { box.className = "ringv " + mood(x); a.style.strokeDashoffset = c * (1 - (x || 0) / 100); roll(b, x ?? null, q => q == null ? "–" : num(q, 0)); } };
}

// ── Accès Internet en direct ────────────────────────────────────────────────
function ispCard(id) {
  const col = wanColor(id), name = h("h3"), who = h("span.n2"), st = h("span.st");
  const nums = { down: h("b"), upl: h("b"), lat: h("b"), avail: h("b") }, plot = h("div.stream"), ping = h("div.stream.ping");
  const last = h("p.n2.tested");
  const cell = (k, ic, t) => h("div.big." + k, h("span", ic && icon(ic), t), nums[k]);
  const e = h("article.isp", { css: { "--c": col } }, h("header", h("div", name, who), st),
    h("div.bigs", cell("down", "down", L("Réception", "Download")), cell("upl", "up", L("Envoi", "Upload")), cell("lat", "", "Ping"), cell("avail", "", L("Disponibilité", "Availability"))), plot, ping, last);
  const get = () => S.isph?.get(id) || [], color = id === "WAN" ? "w1" : "w2";
  let a, b;
  return { e, draw() {
    const w = isp(id); if (!w) return;
    a ??= stream(plot, get, [{ i: 1, color, name: L("Réception", "Download") }, { i: 2, color: "dns", neg: true, name: L("Envoi", "Upload") }], { fmt: rate, label: L("Débit en direct", "Live traffic") });
    b ??= stream(ping, get, [{ i: 3, color: "ac", name: "Ping" }], { fmt: v => num(v, 0) + " ms", floor: 20, label: L("Ping en direct", "Live ping") });
    text(name, w.name); text(who, w.isp || "");
    const s = w.up ? w.active ? "ok" : "idle" : "bad";
    if (st._s !== s) { st._s = s; st.className = "st " + s; fill(st, w.up ? h("i.beat") : icon("warn"), w.up ? w.active ? L("En service", "In use") : L("En secours", "Standby") : w.ever === false ? L("Jamais branché", "Never connected") : L("Coupé", "Down")); }
    e.classList.toggle("off", !w.up);
    roll(nums.down, w.up ? w.down ?? null : null, v => v == null ? "–" : rate(v)); roll(nums.upl, w.up ? w.upl ?? null : null, v => v == null ? "–" : rate(v));
    roll(nums.lat, w.up ? w.lat ?? null : null, ms); text(nums.avail, pct(w.avail));
    const t = S.net?.wans?.find(x => x.id === id)?.test;
    text(last, t ? L("Dernier test de débit : ", "Last speed test: ") + L(`réception ${rate(t.down)}, envoi ${rate(t.up)}`, `download ${rate(t.down)}, upload ${rate(t.up)}`) + (t.ping ? ", ping " + ms(t.ping) : "") + (t.t ? `, ${date(t.t * 1000)}` : "")
      : w.up ? L("Aucun test de débit connu pour cet accès. Il se lance ou se programme dans UniFi.", "No known speed test for this connection. Run or schedule one in UniFi.") : "");
    last.hidden = !last.textContent;
    a.kick(); b.kick();
  }, stop() { a?.stop(); b?.stop(); } };
}
const ispWidget = {
  name: () => L("Internet en direct", "Live Internet"), about: () => L("État, débit et ping de chaque accès, en continu", "State, traffic and ping of each connection, continuously"), icon: "speed", w: 6, h: 9,
  opts: () => [{ k: "wan", name: L("Accès affiché", "Connection shown"), d: "", pick: [["", L("Tous", "All")], ...(S.net?.wans || []).map(w => [w.id, w.name])] }],
  make(el, f, o) {
    let ids = "", cards = [];
    const clear = () => { cards.forEach(c => c.stop()); cards = []; };
    return { on: "isp isph net", stop: clear, draw() {
      const w = (S.net?.wans || []).filter(w => o.wan ? w.id === o.wan : w.up || w.ever !== false), n = w.map(x => x.id).join();
      if (!w.length) { if (ids !== "-") { ids = "-"; clear(); fill(el, unifi()); } return; }
      if (n !== ids) { ids = n; clear(); cards = w.map(x => ispCard(x.id)); fill(el, h("div.isps", cards.map(c => c.e))); }
      cards.forEach(c => c.draw());
    } };
  },
};

// ── Connexions en direct ────────────────────────────────────────────────────
const table = {
  name: () => L("Connexions en direct", "Live connections"), about: () => L("Le tableau des connexions, filtré comme vous voulez", "The connection table, filtered as you like"), icon: "live", w: 12, h: 7,
  opts: () => [
    { k: "s", name: L("Afficher", "Show"), d: "", pick: [["", L("Tout", "Everything")], ["fw", L("Pare-feu seulement", "Firewall only")], ["dns", L("DNS seulement", "DNS only")], ["in", L("Entrantes", "Inbound")], ["out", L("Sortantes", "Outbound")], ["lan", L("Réseau local", "Local network")]] },
    { k: "b", name: L("Résultat", "Result"), d: "", pick: [["", L("Tous", "All")], ["1", L("Bloquées", "Blocked")], ["0", L("Autorisées", "Allowed")]] },
    { k: "q", name: L("Contient", "Contains"), d: "" },
    { k: "n", name: L("Lignes", "Rows"), d: "60", pick: [["30", "30"], ["60", "60"], ["120", "120"]] },
  ],
  make(el, f, o) {
    const own = Object.fromEntries(["s", "b", "q"].filter(k => o[k]).map(k => [k, o[k]])), box = h("div");
    const x = { ...f, ...own }; if (f?.q && own.q) x.q = own.q;
    const t = events(box, { filter: () => x, limit: +(o.n || 60), cols: S.cols || ownCols, menu: !document.body.classList.contains("kiosk") });
    fill(el, box); t.load();
    return { on: "rows", draw: t.draw };
  },
};

// ── Pays ────────────────────────────────────────────────────────────────────
const worldWidget = {
  name: () => L("Carte du monde", "World map"), about: () => L("Les pays qui vous parlent, en direct", "The countries talking to you, live"), icon: "globe", w: 8, h: 7,
  opts: () => [{ k: "top", name: L("Afficher le classement des pays", "Show the country ranking"), d: true, type: "check" }, { k: "bar", name: L("Afficher les filtres de la carte", "Show the map filters"), d: true, type: "check" }],
  make(el, f, o) {
    const box = h("div.world"), top = h("ol.wtop"), say = h("small.muted"), by = { s: "", dev: "", app: "" }, fun = funny();
    const pick = o.pick || (cc => go({ cc, ...Object.fromEntries(Object.entries(by).filter(e => e[1])) }));
    let seen = [], some = null, asked = 0, stopped = false;
    const all = () => some || S.panels?.world || [];
    // avec un appareil ou une application, les pays sont recomptés sur les mêmes 15 minutes
    const count = async () => {
      const n = ++asked; if (!by.dev && !by.app) { some = null; text(say, ""); return list(); }
      try {
        const d = await api("search?" + new URLSearchParams({ since: 900, limit: 1000, ...(by.dev && { dev: by.dev }), ...(by.app && { app: by.app }) })), sum = {};
        if (stopped || n !== asked) return;
        for (const r of d.rows) if (r.cc && (r.s === "in" || r.s === "out") && counted(r, S.slow?.geo)) (sum[r.cc] ||= [r.cc, 0, 0, 0, 0])[(r.s === "in" ? 1 : 3) + (r.b ? 1 : 0)] += r.n || 1;
        some = Object.values(sum); text(say, !some.length ? L("Aucun pays sur les 15 dernières minutes", "No country in the last 15 minutes") : d.total > d.rows.length ? L("Calculé sur les 1 000 connexions les plus récentes", "Based on the 1,000 most recent connections") : ""); list();
      } catch (x) { if (n === asked) text(say, fault(x.code)); }
    };
    const only = () => m.only(by.s, r => (!by.dev || r.id === by.dev || r.src === by.dev || r.dst === by.dev) && (!by.app || r.a === by.app), by.dev);
    const choose = (k, name) => h("select", { "aria-label": name, onchange: e => { by[k] = e.target.value; only(); count(); } });
    // les listes suivent le réseau : un appareil arrivé après l'ouverture de la page y figure aussi
    const offer = (el, k, first, opts) => { const sig = JSON.stringify(opts); if (el.sig === sig) return; el.sig = sig; fill(el, h("option", { value: "" }, first), opts.map(([v, n]) => h("option", { value: v }, n))); el.value = by[k]; if (el.selectedIndex < 0) { by[k] = ""; el.value = ""; only(); count(); } };
    const abc = (a, b) => a[1].localeCompare(b[1]);
    const devs = choose("dev", L("Appareil", "Device")), apps = choose("app", L("Application", "App"));
    const lists = () => {
      offer(devs, "dev", L("Tous les appareils", "All devices"), (S.net?.clients || []).filter(c => !c.hidden && c.ip).map(c => [c.ip, nameOf(c.ip) || c.ip]).sort(abc));
      offer(apps, "app", L("Toutes les applications", "All apps"), Object.keys(S.boot?.apps || {}).map(k => [k, appName(k)]).sort(abc));
    };
    const bar = o.bar !== false && h("div.wbar", seg([["", L("Tout", "All")], ["out", [icon("out"), way("out")]], ["in", [icon("in"), way("in")]]], "", v => { by.s = v; only(); list(); }),
      devs, apps, say,
      fun.el, h("span.wkey", h("i.a"), L("autorisé", "allowed"), h("i.b"), L("bloqué", "blocked")));
    fill(el, h("div.worldc", bar, h("div.worldw", box, o.top !== false && top)));
    const m = world(box, { onpick: pick });
    const timer = setInterval(() => some && !document.hidden && count(), 30000);
    const list = () => {
      m.draw(all());
      const r = all().map(c => [c[0], (by.s !== "out" ? c[1] : 0) + (by.s !== "in" ? c[3] : 0), (by.s !== "out" ? c[2] : 0) + (by.s !== "in" ? c[4] : 0)]).filter(c => c[1] + c[2]).sort((a, b) => b[1] + b[2] - a[1] - a[2]).slice(0, 12), max = r.length ? r[0][1] + r[0][2] : 1;
      top.hidden = !r.length;
      sync(top, r, c => c[0], c => { const e = h("li"); e.n = h("b"); e.x = h("span.bx"); e.a = h("i.a"); e.b = h("i.b"); e.append(h("button.bar", { type: "button", onclick: () => pick(c[0]) }, h("span.bn", flag(c[0], true), " ", country(c[0])), e.n, h("span.bt", e.a, e.b), e.x)); return e; },
        (e, c) => { text(e.n, num(c[1] + c[2])); text(e.x, c[2] ? L(`${num(c[2])} bloqué${c[2] > 1 ? "s" : ""}`, `${num(c[2])} blocked`) : ""); e.a.style.width = c[1] / max * 100 + "%"; e.b.style.width = c[2] / max * 100 + "%"; });
    };
    return { on: "panels status rows net", stop() { stopped = true; clearInterval(timer); fun.stop(); m.stop(); }, draw() {
      if (bar && seen[2] !== S.net) { seen[2] = S.net; lists(); }
      if (seen[0] !== S.panels || seen[1] !== S.status) { seen = [S.panels, S.status, S.net, seen[3]]; list(); }
      // totaux et nouvelles connexions arrivent dans le même message : les tirs partent dans tous les cas, une seule fois
      if (seen[3] !== S.fresh) { seen[3] = S.fresh; m.rows(); }
    } };
  },
};

// ── Connexions entrantes ────────────────────────────────────────────────────
const inbound = {
  name: () => L("Connexions entrantes", "Inbound connections"), about: () => L("Qui frappe à la porte, d'où, vers quel appareil (24 h)", "Who is knocking, from where, to which device (24 h)"), icon: "in", w: 12, h: 7,
  opts: () => [{ k: "b", name: L("Résultat", "Result"), d: "", pick: [["", L("Toutes", "All")], ["0", L("Autorisées", "Allowed")], ["1", L("Bloquées", "Blocked")]] }],
  make(el, f, o) {
    const sum = h("div.sums"), body = h("tbody"), none = h("p.empty");
    const th = (c, t) => h("th." + c, { scope: "col" }, t);
    let grid; const tw = h("div.tw", grid = sortable("inbound", h("table.inb", h("thead", h("tr", th("c-v", L("Résultat", "Result")), th("c-src", L("Origine", "Origin")), th("c-svc", "Service"), th("c-dst", L("Vers", "To")), th("c-why", L("Règle", "Rule")), th("c-n", L("Tentatives", "Attempts")), th("c-t", L("Dernière", "Last")))), body)));
    fill(el, sum, none, tw);
    const tile = (n, t, c) => h("div.sum" + (c || ""), h("b", num(n)), h("span", t));
    return { on: "slow", draw() {
      const all = S.slow?.inbound, r = (all || []).filter(x => !o.b || String(+!!x.b) === o.b && !traced(x));
      none.hidden = !!r.length; tw.hidden = sum.hidden = !r.length;
      text(none, all ? L("Aucune connexion entrante sur les dernières 24 heures.", "No inbound connection in the last 24 hours.") : L("Lecture des connexions entrantes…", "Reading inbound connections…"));
      if (!r.length) return;
      const n = q => r.filter(q).reduce((a, x) => a + x.n, 0), u = k => new Set(r.map(x => x[k]).filter(Boolean)).size;
      fill(sum, tile(n(x => x.b), L("bloquées", "blocked"), ".no"), n(traced) > 0 && tile(n(traced), L("reçues, décision inconnue", "received, decision unknown")), tile(n(x => !x.b && !traced(x)), L("autorisées", "allowed"), ".ok"), tile(u("src"), L("adresses", "addresses")), u("cc") > 0 && tile(u("cc"), L("pays", "countries")), tile(u("p"), L("services visés", "services targeted")));
      const max = Math.max(...r.map(x => x.n));
      sync(body, r.slice(0, 80), x => [x.src, x.pr, x.p, x.dst, x.b, x.redir, traced(x) && received(x)[0]].join("|"), x => {
        const e = h("tr" + (x.b ? ".b" : traced(x) ? ".tr" : ".a")); e.n = h("b"); e.g = h("i"); e.t = h("td.c-t");
        e.append(h("td.c-v", h("span.tag" + (x.b ? ".no" : traced(x) ? "" : ".ok"), { title: traced(x) ? received(x)[1] : "" }, icon(x.b ? "stop" : traced(x) ? "in" : "check"), x.b ? L("Bloquée", "Blocked") : traced(x) ? received(x)[0] : L("Autorisée", "Allowed"))),
          h("td.c-src", x.cc && flag(x.cc, true), x.cc && " ", h("button.lk", { type: "button", onclick: () => go({ q: x.src }) }, x.src), x.cc && h("span.n2", " " + country(x.cc))),
          h("td.c-svc", port(x.p, x.pr) || "–"), h("td.c-dst", client(x.dst) ? h("button.lk", { type: "button", onclick: () => device(x.dst) }, nameOf(x.dst) || x.dst) : nameOf(x.dst) || x.dst),
          h("td.c-why", rule(x.rule) || "–"), h("td.c-n", h("span.meter", e.g), e.n), e.t);
        return e;
      }, (e, x) => { if (e.was && x.n > e.was) e.hot = x.b ? "no" : traced(x) ? "warn" : "in"; e.was = x.n; text(e.n, num(x.n)); e.n.parentElement.dataset.v = x.n; e.t.dataset.v = x.t; e.g.style.width = Math.max(3, x.n / max * 100) + "%"; text(e.t, hm(x.t)); e.t.title = L("Première : ", "First: ") + date(x.t0) + L(", dernière : ", ", last: ") + date(x.t); });
      grid.resort(); boom(body);
    } };
  },
};

// ── Bornes Wi-Fi ────────────────────────────────────────────────────────────
function apCard() {
  const r = ring(), name = h("h3"), sub = h("span.n2"), nb = h("b"), dn = h("b"), up = h("b"), rad = h("div.radios"), ss = h("p.facts"), ft = h("p.facts");
  const e = h("article.ap", h("header", r.box, h("div", name, sub)), h("div.apn", h("span", icon("devices"), nb), h("span", icon("down"), dn), h("span", icon("up"), up)), rad, ss, ft);
  const bar = (t, v, lim) => v != null && h("span.air" + (v >= lim ? ".hot" : ""), h("span", t), h("span.gt", h("i", { css: { width: Math.min(100, v) + "%" } })), h("b", num(v, 0) + " %"));
  return { e, draw(a) {
    e.classList.toggle("off", !a.up);
    r.set(a.up ? a.sat ?? null : null); r.box.title = L("Expérience Wi-Fi sur 100", "Wi-Fi experience out of 100");
    text(name, a.name); text(sub, a.up ? [a.model, a.uptime && L("en marche depuis ", "up for ") + ago(a.uptime)].filter(Boolean).join(", ") : L("Hors ligne", "Offline"));
    text(nb, num(a.n || 0)); text(dn, rate(a.down || 0)); text(up, rate(a.upl || 0));
    fill(rad, (a.radios || []).map(x => h("div.radio", h("div.rh", h("b", x.band + " GHz"), h("span", L("canal ", "channel ") + (x.ch ?? "–") + (x.bw ? ", " + x.bw + " MHz" : "")), h("span", L(`${x.n || 0} appareil${x.n > 1 ? "s" : ""}`, `${x.n || 0} device${x.n === 1 ? "" : "s"}`)), x.sat != null && h("span.q." + mood(x.sat), num(x.sat, 0) + "/100")), bar(L("Occupation", "Airtime"), x.util, 60), bar(L("Interférences", "Interference"), x.interf, 30), bar(L("Renvois", "Retries"), x.retry, 20))));
    fill(ss, (a.ssids || []).map(x => h("span.tag", icon("wifi"), x.name, " ", x.band && x.band + " GHz", ", ", num(x.n || 0))));
    const u = a.uplink;
    fill(ft, u && h("span", icon(u.type === "wireless" ? "wifi" : "cable"), " ", u.type === "wireless" ? L("Relié sans fil à ", "Wireless uplink to ") : L("Câblé sur ", "Wired to "), u.name || "?", u.port ? L(", port ", ", port ") + u.port : "", u.speed ? ", " + rate(u.speed) : "", u.signal ? ", " + u.signal + " dBm" : ""), a.ip && h("span", a.ip), a.guests > 0 && h("span", L(`${a.guests} invités`, `${a.guests} guests`)), a.update && h("span.q.warn", L("Mise à jour disponible", "Update available")));
  } };
}
const aps = {
  name: () => L("Bornes Wi-Fi", "Wi-Fi access points"), about: () => L("Qualité, canaux, occupation et débit de chaque borne", "Quality, channels, airtime and traffic of each access point"), icon: "wifi", w: 6, h: 8,
  make(el) {
    const box = h("div.aps"); let was;
    return { on: "net", draw() {
      const a = S.net?.aps || [], k = a.length ? 1 : S.net?.gateway ? 2 : 3;
      if (k !== was) { was = k; fill(el, k === 1 ? box : k === 2 ? h("p.empty", L("Aucune borne Wi-Fi UniFi sur ce réseau.", "No UniFi access point on this network.")) : unifi()); }
      sync(box, a, x => x.name, () => { const c = apCard(); c.e.c = c; return c.e; }, (e, x) => e.c.draw(x));
    } };
  },
};

// ── Indicateurs ─────────────────────────────────────────────────────────────
const avg = a => { const b = a.filter(v => v != null); return b.length ? b.reduce((x, y) => x + y, 0) / b.length : null; };
const main = () => S.net?.wans?.find(w => w.active) || S.net?.wans?.find(w => w.up);
const KPI = {
  exp: [() => L("Expérience Wi-Fi", "Wi-Fi experience"), () => { const a = S.net?.aps?.filter(x => x.up) || []; const n = a.reduce((s, x) => s + (x.sat != null ? x.n || 0 : 0), 0); return n ? a.reduce((s, x) => s + (x.sat || 0) * (x.sat != null ? x.n || 0 : 0), 0) / n : avg(a.map(x => x.sat)); }, v => num(v, 0) + "/100", v => mood(v), "wifi"],
  avail: [() => L("Disponibilité Internet", "Internet uptime"), () => main()?.avail, pct, v => v >= 99.9 ? "ok" : v >= 98 ? "warn" : "bad", "check"],
  ping: ["Ping", () => { const w = main(); return w && (isp(w.id)?.lat ?? w.lat); }, ms, v => v < 40 ? "ok" : v < 100 ? "warn" : "bad", "speed"],
  dev: [() => L("Appareils connectés", "Devices online"), () => S.net?.clients?.length ? S.net.clients.filter(c => c.on !== false).length : null, v => num(v, 0), null, "devices", () => { const c = (S.net?.clients || []).filter(c => c.on !== false), w = c.filter(x => x.wired).length; return L(`${c.length - w} en Wi-Fi, ${w} câblés`, `${c.length - w} on Wi-Fi, ${w} wired`); }],
  vol: [() => L("Volume du jour", "Volume today"), () => { const d = S.slow?.volume?.at(-1); return d ? d[1] + d[2] : null; }, v => bytes(v * 1e6), null, "down", () => L("estimation", "estimate")],
  bl: [() => L("Part bloquée", "Share blocked"), () => { let a = 0, b = 0; for (const k in S.bins || {}) for (const d in S.bins[k]) { a += S.bins[k][d][0]; b += S.bins[k][d][1]; } return a + b ? b / (a + b) * 100 : null; }, pct, null, "stop"],
  cpu: [() => L("Processeur passerelle", "Gateway CPU"), () => S.net?.gateway?.cpu, pct, v => v < 75 ? "ok" : v < 90 ? "warn" : "bad", "network"],
  mem: [() => L("Mémoire passerelle", "Gateway memory"), () => S.net?.gateway?.mem, pct, v => v < 88 ? "ok" : v < 95 ? "warn" : "bad", "network"],
  temp: [() => L("Température passerelle", "Gateway temperature"), () => S.net?.gateway?.temp, v => num(v, 0) + " °C", v => v < 80 ? "ok" : v < 95 ? "warn" : "bad", "network"],
  up: [() => L("Passerelle en marche", "Gateway uptime"), () => S.net?.gateway?.uptime, v => ago(v), null, "overview", () => S.net?.gateway?.model],
  vpn: [() => L("Clients VPN", "VPN clients"), () => S.net?.vpn, v => num(v, 0), null, "lock"],
  test: [() => L("Dernier test de débit", "Last speed test"), () => main()?.test?.down, v => rate(v), null, "speed", () => { const t = main()?.test; return t ? L("envoi ", "upload ") + rate(t.up) + (t.ping ? ", " + ms(t.ping) : "") : ""; }],
  maj: [() => L("Mises à jour", "Updates"), () => S.net?.gateway ? [S.net.gateway, ...(S.net.aps || [])].filter(x => x.update).length : null, v => v ? num(v, 0) : L("À jour", "Up to date"), v => v ? "warn" : "ok", "save"],
};
const kn = k => typeof KPI[k][0] === "function" ? KPI[k][0]() : KPI[k][0];
const kpi = {
  name: () => L("Indicateurs", "Key figures"), about: () => L("Les chiffres clés, à cocher selon vos besoins", "The key figures, tick the ones you want"), icon: "table", w: 12, h: 5,
  opts: () => Object.keys(KPI).map(k => ({ k, name: kn(k), d: !["mem", "up", "maj"].includes(k), type: "check" })),
  make(el, f, o) {
    const box = h("div.kpis");
    return { on: "net isp slow bins", draw() {
      const on = Object.keys(KPI).filter(k => o[k] ?? !["mem", "up", "maj"].includes(k)).map(k => [k, KPI[k][1]()]).filter(x => x[1] != null);
      if (!on.length) { box._e = 1; return fill(el, unifi()); }
      if (!box.isConnected || box._e) { box._e = 0; fill(el, box); }
      el.closest(".wg")?.style.setProperty("--k", Math.ceil((Math.ceil(on.length / 2) * 95 + 82) / 56));   // hauteur utile sur téléphone, deux par ligne
      sync(box, on, x => x[0], ([k]) => { const e = h("div.kpi", h("span.kn", icon(KPI[k][4]), kn(k))); e.v = h("b"); e.s = h("span.n2"); e.append(e.v, e.s); return e; },
        (e, [k, v]) => { const d = KPI[k]; roll(e.v, v, d[2]); text(e.s, d[5]?.() || ""); e.className = "kpi " + (d[3]?.(v) || ""); });
    } };
  },
};

// ── Appareils en direct ─────────────────────────────────────────────────────
const clients = {
  name: () => L("Qui utilise Internet", "Who is using the network"), about: () => L("Réception et envoi de chaque appareil, en direct", "Download and upload of each device, live"), icon: "devices", w: 6, h: 6,
  opts: () => [{ k: "n", name: L("Appareils", "Devices"), d: "10", pick: [["5", "5"], ["10", "10"], ["20", "20"]] }],
  make(el, f, o) {
    const ul = h("ol.cls"); let was;
    return { on: "net", draw() {
      const c = [...(S.net?.clients || [])].filter(x => !x.hidden && x.on !== false).sort((a, b) => (b.down || 0) + (b.upl || 0) - (a.down || 0) - (a.upl || 0)).slice(0, +(o.n || 10)), k = c.length ? 1 : 2;
      if (k !== was) { was = k; fill(el, k === 1 ? ul : unifi()); }
      const max = Math.max(1, ...c.map(x => Math.max(x.down || 0, x.upl || 0)));
      sync(ul, c, x => x.id, x => { const e = h("li"); Object.assign(e, { n: h("button.lk", { type: "button", onclick: () => device(x.ip || x.id) }), w: h("span.n2"), d: h("b"), u: h("b"), a: h("i.a"), b: h("i.b") }); e.append(h("div.cn", e.n, e.w), h("span.cd", icon("down"), e.d), h("span.cu", icon("up"), e.u), h("span.duo2", h("span", e.a), h("span", e.b))); return e; },
        (e, x) => { text(e.n, x.name || x.ip); text(e.w, x.wired ? [x.sw, x.port && "port " + x.port].filter(Boolean).join(", ") : [x.ap, x.sig && x.sig + " dBm"].filter(Boolean).join(", ")); roll(e.d, x.down || 0, rate); roll(e.u, x.upl || 0, rate); e.a.style.width = Math.sqrt((x.down || 0) / max) * 100 + "%"; e.b.style.width = Math.sqrt((x.upl || 0) / max) * 100 + "%"; });
    } };
  },
};

// ── Volume par jour ─────────────────────────────────────────────────────────
const volume = {
  name: () => L("Volume par jour", "Volume per day"), about: () => L("Estimé à partir des débits relevés", "Estimated from the readings"), icon: "table", w: 6, h: 5,
  make(el) {
    const box = h("div.vol");
    fill(el, h("div.legend", h("span.lg.kw1", L("Réception", "Download")), h("span.lg.kdns", L("Envoi", "Upload")), h("span", L("Estimation d'après les débits relevés", "Estimated from the readings"))), box);
    return { on: "slow", draw() {
      const v = (S.slow?.volume || []).slice(-14), max = Math.max(1, ...v.map(d => d[1] + d[2]));
      if (!v.length) return fill(box, h("p.empty", L("Le premier jour de mesure apparaîtra ici.", "The first day of readings will appear here.")));
      if (box.firstElementChild?.matches(".empty")) fill(box);
      const day = d => new Date(d + "T12:00").toLocaleDateString(L("fr", "en"), { weekday: "short", day: "numeric" });
      sync(box, v, d => d[0], d => { const e = h("div.vd", { tabindex: 0 }); e.t = h("b"); e.a = h("i.a"); e.b = h("i.b"); e.append(e.t, h("span.vb", e.b, e.a), h("span.n2", day(d[0]))); const show = q => tip.show(q, h("strong", day(d[0])), key("var(--w1)", L("Réception", "Download"), bytes(e.d[1] * 1e6)), key("var(--dns)", L("Envoi", "Upload"), bytes(e.d[2] * 1e6))); e.addEventListener("pointermove", show); e.addEventListener("pointerleave", tip.hide); return e; },
        (e, d) => { e.d = d; text(e.t, bytes((d[1] + d[2]) * 1e6)); e.a.style.height = d[1] / max * 100 + "%"; e.b.style.height = d[2] / max * 100 + "%"; });
    } };
  },
};

/* Blocs de consommation : ils partagent une même requête et se relisent toutes les 30 secondes. */
const SPAN = [{ k: "s", name: () => L("Période", "Period"), d: "86400", pick: () => [["3600", "1 h"], ["86400", "24 h"], ["604800", L("7 jours", "7 days")]] }];
const period = () => SPAN.map(o => ({ ...o, name: o.name(), pick: o.pick() }));
/** `S.span` : période commune choisie en tête de la vue d'ensemble ; elle passe avant celle du bloc. */
const used = (build, k, live) => (el, f, o = {}) => {
  const span = S.span || +(o.s || 86400), b = build(el, f, span), since = h("p.hint"); let dead = false; el.append(since);
  const load = async () => { try { const d = await U.usage(span); if (!dead) { b.set(d); text(since, U.begun(d, span, k)); } } catch (e) { if (!dead) { console.error(e); text(since, L("Mesures indisponibles pour l'instant. Nouvel essai dans 30 secondes.", "Readings unavailable right now. Trying again in 30 seconds.")); } } };
  load(); const t = setInterval(load, 30e3);
  return { on: live ? "net" : "", draw() { b.live?.(); }, stop() { dead = true; clearInterval(t); } };
};
const top = {
  name: () => L("Gros consommateurs", "Top devices"), about: () => L("Volumes reçus et envoyés par appareil", "Data received and sent by device"), icon: "usage", w: 6, h: 9, opts: period,
  make: used(el => { const box = h("div"); fill(el, U.legend(), box); return U.ranking(box, { limit: 12, open: device }); }, "v", true),
};
const appsWidget = {
  name: () => L("Applications", "Apps"), about: () => L("Les services les plus utilisés", "The most used services"), icon: "apps", w: 4, h: 7, opts: period,
  make: used((el, f, span) => { const box = h("div"), note = h("p.hint"); fill(el, box, note); return { set: d => U.apps(box, note, d, { limit: 10, go: app => go({ app, since: span }) }) }; }, "a"),
};
const talksWidget = {
  name: () => L("Types de communication", "Kinds of traffic"), about: () => L("Web, visio, jeu, courrier, objets connectés", "Web, calls, games, mail, smart home"), icon: "filter", w: 4, h: 7, opts: period,
  make: used((el, f, span) => { const box = h("div"); fill(el, box); return { set: d => U.talks(box, d.types, { limit: 10, go: type => go({ type, since: span }) }) }; }, "y"),
};
const lands = {
  name: () => L("Pays, sortant et entrant", "Countries, out and in"), about: () => L("Où vont et d'où viennent les connexions", "Where connections go and come from"), icon: "world", w: 4, h: 7, opts: period,
  make: used((el, f, span) => { const box = h("div"); fill(el, box); return { set: d => U.countries(box, d.countries, { limit: 10, go: (cc, s) => go({ cc, s, since: span }) }) }; }, "c"),
};
const dests = {
  name: () => L("Destinations", "Destinations"), about: () => L("Les sites et serveurs les plus contactés sur la période", "The most contacted sites and servers over the period"), icon: "out", w: 4, h: 7, opts: period,
  make: used((el, f, span) => { const box = h("div"); fill(el, box); return { set: d => U.dests(box, d.dests, { limit: 10, go: dst => go({ dst, since: span }) }) }; }, "d"),
};

export const WIDGETS = { isp: ispWidget, kpi, table, world: worldWidget, inbound, aps, clients, volume, top, apps: appsWidget, talks: talksWidget, lands, dests, ...PANELS };
/** Disposition de départ, celle que « Remettre d'origine » rétablit. */
export const LAYOUT = [
  { id: "kpi", w: 12, h: 5 }, { id: "flow", w: 6, h: 9 }, { id: "isp", w: 6, h: 9 }, { id: "table", w: 12, h: 7 },
  { id: "top", w: 7, h: 9 }, { id: "apps", w: 5, h: 9 }, { id: "world", w: 7, h: 9 }, { id: "clients", w: 5, h: 9 }, { id: "inbound", w: 12, h: 7 }, { id: "pulse", w: 12, h: 4 },
  { id: "aps", w: 7, h: 11 }, { id: "volume", w: 5, h: 6 }, { id: "alerts", w: 5, h: 5 }, { id: "dests", w: 3, h: 6 }, { id: "att", w: 3, h: 6 }, { id: "why", w: 3, h: 6 }, { id: "ads", w: 3, h: 6 },
];
