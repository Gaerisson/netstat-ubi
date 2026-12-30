// Tableau des connexions et des requêtes DNS, utilisé par le direct, les vues et la fiche d'un appareil.
import { why as unsureWhy } from "./unsure.js";
import { h, icon, fill, sync, text, dialog, toast } from "./dom.js";
import { S, client, nameOf, wanOf, wanName, wanColor, save, api, match, veiled, alertData } from "./state.js";
import { dir, appIcon, appName, appCat, talkIcon, talkName, devIcon, typeName, TYPES } from "./marks.js";
import { flag } from "./flags.js";
import { link } from "./link.js";
import { parse, dump, move, step, show, size } from "./columns.js";
import { L, num, speed, time, date, rule, country } from "./i18n.js";
import { port } from "./doors.js";
import { targets } from "./target.js";
import { traced, abroad, hue } from "./look.js";
import { boom } from "./boom.js";

const canRule = () => S.conf?.actions?.enabled, aims = r => canRule() && !!targets(r).values;

/** Actions UniFi sur un appareil ; le module n'est chargé qu'au premier clic. */
function deviceActs(c, close) {
  if (!S.conf?.actions?.enabled || !/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(c?.id || "")) return false;
  const act = f => async () => { const m = await import("./actions.js"); if (await f(m)) close(); };
  const b = (i, t, f) => h("button", { type: "button", onclick: act(f) }, icon(i), t);
  const vpn = h("button", { type: "button", hidden: true });
  import("./rule.js").then(m => m.vpnButton(vpn, c.id));
  return h("div.dacts", b("lock", L("Réserver l'adresse", "Reserve address"), async () => (await import("./pages/dhcp.js")).reserve(c.id, c.name, c.ip)),
    b("edit", L("Renommer dans UniFi", "Rename in UniFi"), m => m.rename(c.id, c.name)), b("stop", L("Bloquer ou débloquer", "Block or unblock"), m => m.block(c.id)), vpn);
}

const CUT = () => [L("Probablement bloquée (pays)", "Probably blocked (country)"), L("Reçue sur une ouverture de port, depuis un pays que la passerelle n'accepte pas en entrée. La ligne est écrite avant la décision : le blocage par pays l'arrête normalement juste après, sans l'écrire.", "Received on a port opening, from a country the gateway does not accept inbound. The line is written before the decision: country blocking normally stops it right after, without writing it.")];
const shot = new WeakSet(); // lignes déjà animées : changer de filtre ne les rejoue pas
const RECEIVED = () => [L("Reçue", "Received"), L("Reçue sur une ouverture de port. La passerelle l'écrit avant de décider : elle a pu être bloquée juste après, par exemple par le blocage par pays.", "Received on a port opening. The gateway writes it before deciding: it may have been blocked right after, for example by country blocking.")];
/** Libellé et explication d'une trace d'ouverture de port, selon les pays acceptés par la passerelle. */
export const received = r => abroad(r, S.slow?.geo) ? CUT() : RECEIVED();
export const verdict = r => {
  if (traced(r)) { const [n, about] = received(r); return h("span.vd.tr", { title: about }, icon("in"), h("span", n)); }
  return h("span.vd." + (r.b ? "no" : "ok"), icon(r.b ? "stop" : "check"), h("span", r.b ? L("Bloqué", "Blocked") : L("Autorisé", "Allowed")));
};
const who = (ip, extra, out) => { const n = nameOf(ip); return h("span.who", h("span.n1", n || out && extra && link(extra, out) || extra || ip || "–"), (n || extra) && ip && h("span.n2", ip)); };
const cols = () => [["t", L("Heure", "Time")], ["v", L("Décision", "Decision")], ["k", L("Type", "Type")], ["src", L("De", "From")], ["dst", L("Vers", "To")], ["svc", L("Service", "Service")], ["why", L("Règle", "Rule")], ["x", L("Risque", "Risk")], ["wan", "Internet"]];
const KEYS = ["t", "v", "k", "src", "dst", "svc", "why", "x", "wan"];

/** Niveaux de risque : la passerelle n'en donne pas, NetStat Ubi les calcule d'après le sens, le port et la décision. */
export const RISKS = () => ({ 1: L("Faible", "Low"), 2: L("Moyen", "Medium"), 3: L("Élevé", "High") });
const WHY = () => ({
  stop: L("la connexion a été bloquée", "the connection was blocked"), "": L("rien de particulier à signaler", "nothing particular to report"),
  admin: L("un service d'administration ou une base de données est joignable depuis Internet", "an admin service or a database can be reached from the Internet"),
  in: L("connexion venue d'Internet et acceptée", "connection from the Internet that was accepted"),
  clear: L("protocole sans chiffrement, le mot de passe circule en clair", "unencrypted protocol, the password travels in clear text"),
  share: L("partage de fichiers Windows envoyé vers Internet", "Windows file sharing sent to the Internet"),
  remote: L("prise de contrôle à distance vers Internet", "remote control towards the Internet"),
});
export const why = x => x ? WHY()[x.slice(1)] ?? "" : "";
export const riskTag = x => x ? h("span.rsk.r" + x[0], { title: why(x) }, h("i"), RISKS()[x[0]]) : h("span.off", { title: L("Ligne enregistrée avant le calcul du risque", "Stored before risk was computed") }, "–");

/** Colonnes de la page Direct, retenues dans ce navigateur. */
export const ownCols = { get: () => { try { return localStorage.evCols || ""; } catch { return ""; } }, set: v => { try { localStorage.evCols = v; } catch { /* navigation privée : non retenu */ } } };

/** `cols` : { get, set } pour des colonnes modifiables. `onfilter(clé, valeur)` : filtres sous les titres. */
export function events(box, { filter = () => ({}), limit = 250, wan = true, cols: keep, onfilter, menu } = {}) {
  let base = [], shown = [], paused = false;
  const two = wan && S.net?.wans.length > 1, body = h("tbody"), foot = h("p.more"), veil = h("p.warn.veil", { hidden: true }), cg = h("colgroup"), head = h("tr"), ask4 = h("tr.fr");
  let set = parse(keep ? keep.get() : "-x", KEYS);
  const names = Object.fromEntries(cols()), seen = () => set.filter(c => !c.off && (c.k !== "wan" || two));
  const tbl = h("table.ev" + (two ? "" : ".onewan"), cg, h("thead", head, onfilter && ask4), body);
  fill(box, veil, h("div.tw", tbl), foot, menu && h("button.colb", { type: "button", onclick: () => choose() }, icon("cols"), L("Colonnes", "Columns")));
  const make = r => {
    const c = (k, ...x) => h("td.c-" + k, x), cc = r.cc && flag(r.cc);
    const w = wanOf(r), n = h("b.xn");
    const td = {
      t: () => c("t", time(r.t)), v: () => c("v", verdict(r), n), k: () => c("k", dir(r)), src: () => c("src", h("span.dstw", r.s === "in" && cc, who(r.src, r.cc && r.s === "in" ? country(r.cc) : ""))), dst: () => c("dst", h("span.dstw", r.a && appIcon(r.a), who(r.dst, r.dom, r), r.s !== "in" && cc)),
      svc: () => c("svc", r.k === "dns" ? r.pr || "" : [port(r.p), " ", h("span.n2", r.pr)]), why: () => c("why", h("span.rl", { title: rule(r.rule) }, rule(r.rule))), x: () => c("x", riskTag(r.x)),
      wan: () => c("wan", w && h("span.wn", h("i", { css: { background: wanColor(w) } }), wanName(w)))
    };
    const e = h("tr" + (r.b ? ".b" : traced(r) ? ".tr" : "") + "." + r.k, { tabindex: 0, onclick: () => detail(r), onkeydown: e => (e.key === "Enter" || e.key === " ") && (e.preventDefault(), detail(r)), oncontextmenu: e => { if (!aims(r) || e.target.closest("a")) return; e.preventDefault(); const at = { clientX: e.clientX, clientY: e.clientY, currentTarget: e.currentTarget }; import("./rule.js").then(m => m.menu(r, at, () => detail(r))); } },
      seen().map(x => td[x.k]()));
    e.n = n;
    if (S.fresh.includes(r)) { e.classList.add("new"); if (!shot.has(r)) { shot.add(r); e.hot = hue(r, "way"); } }
    return e;
  };
  const draw = () => {
    if (paused) return;
    const f = filter(), all = new Map(base.map(r => [r.i, r]));
    for (const r of S.rows.values()) if (match(r, f)) all.set(r.i, r);
    shown = [...all.values()].sort((a, b) => b.t - a.t || b.i - a.i).slice(0, limit);
    sync(body, shown, r => r.i, make, (e, r) => text(e.n, r.n > 1 ? "×" + num(r.n) : ""));
    boom(body);
    const [n, b] = onfilter ? veiled(S.rows.values(), f) : [0, 0];
    veil.hidden = !n;
    if (n) {
      if (!veil.firstChild) fill(veil, icon("info"), h("span"), h("button", { type: "button", onclick: () => onfilter("hidden", 1) }, L("Afficher", "Show")));
      text(veil.children[1], b ? L(`${num(n)} connexions récentes d'appareils masqués ou muets ne sont pas listées, dont ${num(b)} bloquées.`, `${num(n)} recent connections from hidden or muted devices are not listed, ${num(b)} of them blocked.`) : L(`${num(n)} connexions récentes d'appareils masqués ou muets ne sont pas listées.`, `${num(n)} recent connections from hidden or muted devices are not listed.`));
    }
    text(foot, shown.length ? S.omitted ? L(`${num(S.omitted)} connexions de plus à cet instant : elles sont comptées et enregistrées, seule leur ligne n'est pas affichée ici.`, `${num(S.omitted)} more connections right now: counted and stored, just not listed here.`) : "" : L("Aucune ligne ne correspond. Les nouvelles s'afficheront ici.", "Nothing matches. New lines will show up here."));
  };
  // ── colonnes : ordre, largeur, visibilité ──
  const FILTERS = {
    t: ["since", [["", "–"], ["3600", "1 h"], ["21600", "6 h"], ["86400", L("24 h", "24 h")], ["604800", L("7 j", "7 d")]]], v: ["b", [["", "–"], ["0", L("Autorisé", "Allowed")], ["1", L("Bloqué", "Blocked")]]],
    k: ["s", [["", "–"], ["fw", L("Pare-feu", "Firewall")], ["out", L("Sortant", "Outbound")], ["in", L("Entrant", "Inbound")], ["lan", L("Entre appareils", "Between devices")], ["dns", "DNS"]]],
    src: ["src"], dst: ["dst"], svc: ["port", null, "number"], why: ["rule"], x: ["risk", [["", "–"], ["23", L("Moyen et élevé", "Medium and high")], ...Object.entries(RISKS())]], wan: ["wan", [["", "–"], ...(S.net?.wans || []).map(w => [w.id, w.name])]],
  };
  const field = k => {
    const [key, opts, type] = FILTERS[k], label = L("Filtrer : ", "Filter: ") + names[k];
    const e = opts ? h("select", { "aria-label": label, onchange: () => onfilter(key, e.value) }, opts.map(([v, n]) => h("option", { value: v }, n)))
      : h("input", { type: type || "search", min: type && 1, max: type && 65535, maxlength: 100, "aria-label": label, placeholder: type ? "443" : L("contient", "contains"), onchange: () => e.checkValidity() && onfilter(key, e.value.trim()) });
    e._f = key;
    return e;
  };
  const refill = () => { const f = filter(); for (const e of ask4.querySelectorAll("input, select")) { if (e !== document.activeElement) e.value = f[e._f] ?? ""; e.classList.toggle("set", !!(f[e._f] ?? "")); } };
  const layout = () => {
    const l = seen(), fixed = l.some(c => c.w);
    // la décision garde la place de son compteur « ×12 », même avec une largeur réglée plus courte
    const wide = c => c.w && Math.max(c.w, c.k === "v" ? 130 : 0);
    fill(cg, l.map(c => h("col", { css: { width: c.w ? wide(c) + "px" : "" } })));
    tbl.classList.toggle("fixed", fixed); tbl.style.width = fixed ? l.reduce((n, c) => n + (wide(c) || 140), 0) + "px" : "";
  };
  const store = l => { set = l; keep.set(dump(l, KEYS)); heads(); };
  const heads = () => {
    fill(head, seen().map(c => {
      const th = h("th.c-" + c.k, names[c.k]);
      if (keep) { th._k = c.k; th.classList.add("cmv"); th.title = L("Glisser pour déplacer, tirer le bord pour élargir", "Drag to move, pull the edge to resize"); th.append(h("i.crz", { onpointerdown: e => pull(e, c.k), ondblclick: () => store(set.map(x => ({ ...x, w: 0 }))) })); th.addEventListener("pointerdown", e => grab(e, th)); }
      return th;
    }));
    if (onfilter) { fill(ask4, seen().map(c => h("td", field(c.k)))); refill(); }
    layout(); fill(body); draw();
  };
  const track = (e, onmove, onend) => {
    const to = e.currentTarget, off = new AbortController(), o = { signal: off.signal };
    e.preventDefault(); e.stopPropagation(); to.setPointerCapture(e.pointerId);
    to.addEventListener("pointermove", onmove, o);
    for (const n of ["pointerup", "pointercancel"]) to.addEventListener(n, x => { off.abort(); onend(x, n === "pointerup"); }, o);
  };
  const pull = (e, k) => {
    if (e.button) return;
    // toutes les largeurs sont figées à leur valeur visible : seule la colonne tirée bouge
    const now = Object.fromEntries([...head.children].map(t => [t._k, Math.round(t.getBoundingClientRect().width)])), x0 = e.clientX, before = set;
    set = set.map(c => now[c.k] ? { ...c, w: now[c.k] } : c); layout();
    track(e, m => { set = size(set, k, now[k] + m.clientX - x0); layout(); }, (_, ok) => { if (ok) store(set); else { set = before; layout(); } });
  };
  const grab = (e, th) => {
    if (e.button) return;
    const x0 = e.clientX; let over = null, after = false;
    const mark = () => { for (const t of head.children) { t.classList.toggle("into", t === over && !after); t.classList.toggle("outo", t === over && after); } };
    track(e, m => {
      if (Math.abs(m.clientX - x0) < 6 && !over) return;
      th.classList.add("held");
      over = [...head.children].find(t => { const b = t.getBoundingClientRect(); return m.clientX >= b.left && m.clientX < b.right; }) || over;
      if (over) { const b = over.getBoundingClientRect(); after = m.clientX > b.left + b.width / 2; }
      mark();
    }, (_, ok) => {
      const t = over; over = null; mark(); th.classList.remove("held");
      if (!ok || !t || t === th) return;
      const rest = set.filter(c => c.k !== th._k);
      store(move(set, th._k, rest.findIndex(c => c.k === t._k) + (after ? 1 : 0)));
    });
  };
  /** Réglage au clavier ou au doigt : afficher, masquer, monter, descendre. */
  const choose = () => {
    const list = h("ul.colset"), d = dialog(L("Colonnes du tableau", "Table columns"), [h("p.hint", L("Avec une souris, vous pouvez aussi faire glisser les titres et tirer leur bord.", "With a mouse you can also drag the titles and pull their edges.")), list,
      h("div.acts", h("button", { type: "button", onclick: () => { store(parse("", KEYS)); paint(); } }, icon("undo"), L("Remettre d'origine", "Reset")))]);
    const paint = focus => {
      const l = set.filter(c => c.k !== "wan" || two);
      fill(list, l.map((c, i) => {
        const go = (by, n, off, ic) => h("button.icon", { type: "button", "aria-label": n + " : " + names[c.k], disabled: off, "data-k": c.k + by, onclick: () => { store(step(set, c.k, by)); paint(c.k + by); } }, icon(ic));
        const vis = l.filter(x => !x.off), at = vis.indexOf(c);
        return h("li", h("label.ck", h("input", { type: "checkbox", checked: !c.off, disabled: !c.off && vis.length === 1, "data-k": c.k, onchange: e => { store(show(set, c.k, e.target.checked)); paint(c.k); } }), names[c.k]),
          go(-1, L("Plus à gauche", "Further left"), at < 1, "up"), go(1, L("Plus à droite", "Further right"), at < 0 || at === vis.length - 1, "down"));
      }));
      if (focus) list.querySelector(`[data-k="${focus}"]:not(:disabled)`)?.focus();
    };
    paint();
    return d;
  };
  let ask = 0;
  heads();
  return {
    draw, choose, refill, get rows() { return shown; },
    pause(v) { paused = v; draw(); },
    async load() {
      const me = ++ask, f = filter(), q = new URLSearchParams(Object.entries(f).filter(([, v]) => v !== "" && v != null && v !== false).map(([k, v]) => [k, v === true ? 1 : v]));
      q.set("limit", limit);
      box.classList.add("busy");
      try { const d = await api("search?" + q); if (me !== ask) return; base = d.rows; draw(); return d; }
      catch (e) { if (me === ask) { base = []; fill(body); text(foot, L("La recherche a échoué. Réessayez dans un instant.", "The search failed. Try again in a moment.")); } }
      finally { if (me === ask) box.classList.remove("busy"); }
    },
  };
}

export const go = f => { location.hash = "#/live?" + new URLSearchParams(f); };
export function detail(r) {
  const d = dialog(r.k === "dns" ? L("Requête DNS", "DNS query") : L("Connexion", "Connection"), []), row = (k, v) => v != null && v !== "" && [h("dt", k), h("dd", v)];
  const known = [r.src, r.dst].filter(ip => client(ip));
  fill(d.querySelector(".dbody"), h("div.dv", verdict(r), dir(r)), traced(r) && h("p.hint", icon("info"), h("span", verdict(r).title)),
    h("dl", row(L("Heure", "Time"), date(r.t) + ", " + time(r.t)), row(L("De", "From"), [who(r.src), r.sp ? h("span.n2", L(" port ", " port ") + r.sp) : ""]), row(L("Vers", "To"), who(r.dst, r.dom, r)), row(L("Nom demandé", "Name"), r.dom && [link(r.dom, r), r.k === "fw" && !r.sure && L(" (déduit de la dernière requête DNS)", " (inferred from the latest DNS query)")]),
      row(L("Service", "Service"), [port(r.p), r.pr].filter(Boolean).join(" ")), row(L("Règle", "Rule"), rule(r.rule)), row(L("Risque", "Risk"), r.x && [riskTag(r.x), " ", why(r.x), ". ", h("span.n2", L("Calculé par NetStat Ubi, la passerelle ne donne pas de niveau.", "Computed by NetStat Ubi, the gateway gives no level."))]), row(L("Zones", "Zones"), r.z), row(L("Pays", "Country"), r.cc && h("span.inl", flag(r.cc, true), country(r.cc))), row(L("Application", "App"), r.a && h("span.inl", appIcon(r.a, true), [appName(r.a), appCat(r.a)].filter(Boolean).join(", "))), row(L("Type de communication", "Kind of traffic"), r.y && h("span.inl", talkIcon(r.y), talkName(r.y))), row("Internet", wanOf(r) && wanName(wanOf(r))), row(L("Temps de réponse", "Response time"), r.ms != null && r.ms !== "" ? num(r.ms, 1) + " ms" : null), row(L("Redirigée", "Redirected"), r.redir ? r.k === "dns" ? L("oui, par une règle DNS de la passerelle", "yes, by a gateway DNS rule") : L("oui, par une ouverture de port", "yes, by a port opening") : null), row(L("Répétitions", "Repeats"), r.n > 1 ? num(r.n) : null)),
    h("div.acts", known.map(ip => h("button", { onclick: () => { d.close(); device(ip); } }, icon("devices"), nameOf(ip))),
      h("button", { onclick: () => { d.close(); go({ q: r.dom || (client(r.dst) ? r.src : r.dst) }); } }, icon("dns"), L("Tout voir vers ce site", "Everything about this site")),
      r.rule && r.k === "fw" && h("button", { onclick: () => { d.close(); go({ q: r.rule }); } }, icon("wall"), L("Tout voir pour cette règle", "Everything for this rule")),
      aims(r) && h("button", { onclick: async () => { const m = await import("./rule.js"); d.close(); m.ask(m.target(r)); } }, icon("stop"), L("Bloquer ou autoriser…", "Block or allow…"))));
}

export const sig = v => { const n = v == null ? 0 : v > -55 ? 4 : v > -65 ? 3 : v > -73 ? 2 : 1; return h("span.sig.s" + n, { title: v == null ? "" : v + " dBm" }, [1, 2, 3, 4].map(i => h("i" + (i <= n ? ".on" : "")))); };

/** Fiche d'un appareil : identité, volumes, applications, réglages et dernières connexions. `known` : ce que l'appelant en sait, quand il n'est pas connecté. */
export async function device(ip, known) {
  const { bars } = await import("./charts.js"), { rate, bytes, ago } = await import("./i18n.js");
  const live = client(ip) || S.net?.clients.find(x => x.id === ip), c = live || known, id = c?.id || ip, own = S.conf?.devices[id.toLowerCase()] || S.conf?.devices[id] || {};
  const name = h("input", { value: own.name || "", placeholder: c?.name || ip, maxlength: 60 }), hid = h("input", { type: "checkbox", checked: !!own.hidden }), mute = h("input", { type: "checkbox", checked: !!own.quiet }), lan = h("input", { type: "checkbox", checked: !!own.lan }), skip = h("input", { type: "checkbox", checked: !!own.nocheck }), safe = h("section");
  const track = h("input", { type: "checkbox", checked: !!own.track });
  const memo = h("textarea", { maxlength: 500, rows: 3, placeholder: L("Emplacement, usage, date d'achat…", "Location, use, purchase date…") }); memo.value = c?.note || "";
  const origin = { own: L("choisi par vous", "chosen by you"), ucg: "UniFi", dns: "DNS", ha: "Home Assistant" }[c?.from];
  const dst = h("div"), ports = h("div"), evb = h("div.mini"), vol = h("div.vols"), volg = h("div.plot"), since = h("p.hint"), apps = h("div"), appn = h("p.hint"), talks = h("div"), lands = h("div"), al = h("div");
  const no = v => v || h("span.off", L("non fournie", "not provided"));
  const src = { manual: L("choisi par vous", "chosen by you"), unifi: L("reconnu par UniFi", "recognised by UniFi"), guess: L("déduit du nom et de la marque", "inferred from name and brand") }[c?.kind] || "";
  const typ = h("select", { onchange: () => set({ type: typ.value }) }, h("option", { value: "" }, c?.kind !== "manual" && c?.type ? L("Automatique : ", "Automatic: ") + typeName(c.type) : L("Automatique", "Automatic")), Object.entries(TYPES()).map(([k, n]) => h("option", { value: k, selected: own.type === k }, n)));
  const set = async p => { try { await save({ devices: { [id]: p } }); toast(L("Enregistré", "Saved")); } catch (e) { toast(L("Non enregistré : ", "Not saved: ") + e.code, "bad"); } };
  const row = (k, v) => v != null && v !== "" && v !== false && [h("dt", k), h("dd", v)];
  const t = events(evb, { filter: () => ({ dev: c?.ip || ip, hidden: true }), limit: 40, wan: false });
  const linked = h("section", { hidden: true }), sys = h("section", { hidden: true }), top = h("section.dports", { hidden: true }), lost = S.topo?.nodes.some(n => n.id === id && n.how === "none");
  const d = dialog(c?.name || nameOf(ip) || ip, [
    h("div.dhead", devIcon(c, true), h("div", h("b", typeName(c?.type)), h("span.n2", [src, c ? c.on === false ? L("hors ligne", "offline") : L("connecté", "online") : L("inconnu d'UniFi", "not known to UniFi")].filter(Boolean).join(", ")))),
    h("div.dbar",
        h("button", { type: "button", onclick: () => { d.close(); go({ dev: c?.ip || ip }); } }, icon("live"), L("Suivre en direct", "Follow live")),
        S.conf?.packets?.enabled && h("button", { type: "button", onclick: () => { d.close(); location.hash = "#/packets?dev=" + (c?.ip || ip); } }, icon("packets"), L("Capturer son trafic", "Capture its traffic")),
        (c?.ip || ip) && [["ping", "pulse", "Ping"], ["ports", "lock", L("Tester des ports", "Test ports")], c?.on === false && ["wake", "play", L("Réveiller", "Wake up")]].filter(Boolean).map(([k, i, n]) => h("button", { type: "button", onclick: () => { d.close(); sessionStorage.setItem("tool", "go"); location.hash = `#/tools?kind=${k}&target=${c?.ip || ip}`; } }, icon(i), n)),
        h("button", { type: "button", onclick: async () => { const m = await import("./monitor.js"); d.close(); m.edit(null, { kind: "ping", target: c?.ip || ip, name: c?.name || "", dev: id }); } }, icon("pulse"), L("Surveiller", "Monitor")), deviceActs(c, () => d.close())),
    top,
    h("dl.dfacts",
      row("IP", c?.ip || ip), row("MAC", c?.id), row(L("Marque", "Brand"), no(c?.brand || c?.oui)), row(L("Modèle", "Model"), no(c?.model)), row(L("Système", "System"), no(c?.os)), row(L("Nom annoncé", "Host name"), c?.host), row(L("Origine du nom", "Name comes from"), origin), row(L("Adresse réservée", "Fixed address"), c && (c.fixed ? L("oui", "yes") : L("non", "no"))), row(L("Réseau", "Network"), c?.net),
      row(L("Raccordement", "Connected to"), live && (c.wired ? [c.sw, c.port && L("port ", "port ") + c.port].filter(Boolean).join(", ") : [c.ssid, c.ap].filter(Boolean).join(", "))),
      lost && row(L("Emplacement", "Place"), h("a", { href: "#/topology?at=" + encodeURIComponent(id) }, L("Inconnu : le placer sur le plan", "Unknown: place it on the map"))),
      row("Wi-Fi", live && !c.wired && [sig(c.sig), ` ${c.sig ?? "–"} dBm, ${c.band || "–"} GHz, ${L("canal", "channel")} ${c.ch ?? "–"}`]), row(L("Lien", "Link"), speed(c?.link)), row(L("Réémissions", "Retries"), c?.retry != null && num(c.retry, 1) + " %"),
      row(L("Débit actuel", "Current rate"), live && L(`${rate(c.down)} reçus, ${rate(c.upl)} envoyés`, `${rate(c.down)} down, ${rate(c.upl)} up`)), row(L("Depuis la connexion", "Since connecting"), live && L(`${bytes(c.rx)} reçus, ${bytes(c.tx)} envoyés`, `${bytes(c.rx)} received, ${bytes(c.tx)} sent`)), row(L("Connecté depuis", "Connected for"), c?.uptime && ago(c.uptime))),
    sys,
    h("details.dset", { open: !!c?.ask }, h("summary", icon("settings"), L("Réglages de l'appareil", "Device settings")),
      h("form.devset", { onsubmit: e => { e.preventDefault(); set({ name: name.value.trim() }); } },
        h("label", L("Nom affiché", "Display name"), h("span.inl", name, h("button", { type: "submit" }, L("Enregistrer", "Save")))),
        h("label", L("Type d'appareil", "Device type"), typ), c?.ask && h("p.hint.askp", h("i"), unsureWhy(c)),
        h("div.dnote", h("label", "Note", memo), h("div.acts", h("button", { type: "button", onclick: () => set({ note: memo.value.trim() }) }, L("Enregistrer la note", "Save the note")),
          live && S.conf?.actions?.enabled && h("button", { type: "button", onclick: async () => { if (await (await import("./actions.js")).annotate(id, memo.value.trim())) d.close(); } }, L("Écrire dans UniFi", "Write to UniFi")))),
        h("label.sw", mute, h("span", h("b", L("Taire ses connexions", "Mute its connections")), h("small", L("Utile pour une caméra bloquée qui insiste : l'appareil reste dans les listes, ses lignes quittent le direct et l'accueil. Elles restent enregistrées.", "Useful for a blocked camera that keeps trying: the device stays in the lists, its lines leave the live and home pages. They are still stored.")))),
        h("label.sw", skip, h("span", h("b", L("Ne pas vérifier sa sécurité", "Do not check its security")), h("small", L("Les contrôles automatiques et à la demande ne le sollicitent plus.", "Automatic and on-demand checks no longer contact it.")))),
        S.conf?.mqtt?.enabled && h("label.sw", track, h("span", h("b", L("Publier sa présence dans Home Assistant", "Publish its presence in Home Assistant")), h("small", L("Home Assistant saura quand cet appareil est connecté au réseau. Il est dit absent après 3 minutes.", "Home Assistant will know when this device is on the network. It is shown as away after 3 minutes.")))),
        h("label.sw", hid, h("span", h("b", L("Masquer cet appareil", "Hide this device")), h("small", L("Il disparaît des listes et du direct. Ses connexions restent enregistrées.", "It leaves the lists and the live view. Its connections are still stored.")))),
        h("label.sw", lan, h("span", h("b", L("Doit rester en local", "Must stay local")), h("small", L("Vous êtes alerté s'il atteint Internet. NetStat Ubi observe, il ne bloque rien lui-même.", "You get an alert if it reaches the Internet. NetStat Ubi observes, it does not block anything itself.")))))),
    h("section", h("h3", L("Volumes", "Volumes")), vol, volg, since),
    h("div.duo", h("section", h("h3", L("Applications", "Apps")), apps, appn), h("section", h("h3", L("Types de communication", "Kinds of traffic")), talks)),
    h("div.duo", h("section", h("h3", L("Pays", "Countries")), lands), h("section", h("h3", L("Alertes", "Alerts")), al)),
    h("div.duo", h("section", h("h3", L("Destinations", "Destinations")), dst), h("section", h("h3", "Services"), ports)),
    safe, linked, h("section", h("h3", L("Dernières connexions", "Latest connections")), evb)], "wide");
  hid.addEventListener("change", () => set({ hidden: hid.checked }));
  mute.addEventListener("change", () => set({ quiet: mute.checked }));
  skip.addEventListener("change", () => set({ nocheck: skip.checked }));
  track.addEventListener("change", () => set({ track: track.checked }));
  lan.addEventListener("change", () => set({ lan: lan.checked }));
  t.load();
  const where = c?.ip || ip;
  if (c?.id) import("./checks.js").then(m => m.section(safe, id, top, c.ip || ip)).catch(() => {});
  const who = { ip: where, id, name: c?.name || "", host: c?.host, type: c?.type }, shut = () => d.close();
  import("./system.js").then(m => m.system(sys, who, shut)).catch(() => {});
  import("./linked.js").then(m => m.linked(linked, who, shut)).catch(() => {});
  try {
    const x = await api("device?ip=" + encodeURIComponent(where)), none = { empty: L("Aucune connexion enregistrée pour cet appareil.", "No stored connection for this device.") };
    bars(dst, x.dst.slice(0, 8), { ...none, label: k => nameOf(k) || k, out: true }); bars(ports, x.port.slice(0, 8), { ...none, label: k => { const [p, pr] = String(k).split("/"); return port(+p) + " " + (pr || ""); } });
    const u = await import("./usage.js");
    u.volumes(vol, volg, since, x); u.apps(apps, appn, x, { limit: 8, go: a => { d.close(); go({ dev: where, app: a }); } }); u.talks(talks, x.types, { limit: 8, go: y => { d.close(); go({ dev: where, type: y }); } }); u.countries(lands, x.countries, { limit: 8, go: k => { d.close(); go({ dev: where, cc: k }); } });
    const { alertText } = await import("./i18n.js"), mine = (await api("alerts")).rows.filter(a => [a.dev, ...Object.values(a.data || {})].some(v => v && (v === where || v === id))).slice(0, 5);
    fill(al, mine.length ? h("ul.plain", mine.map(a => h("li", alertText(a.kind, alertData(a)), h("span.n2", date(a.t))))) : h("p.empty", L("Aucune alerte récente pour cet appareil.", "No recent alert for this device.")));
  } catch { fill(dst, h("p.empty", L("Détail indisponible pour cet appareil.", "No details for this device."))); }
}
