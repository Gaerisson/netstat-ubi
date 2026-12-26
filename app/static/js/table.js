// Tableau des connexions et des requêtes DNS, utilisé par le direct, les vues et la fiche d'un appareil.
import { h, icon, fill, sync, text, dialog, toast } from "./dom.js";
import { S, client, nameOf, wanOf, wanName, wanColor, save, api, match, alertData } from "./state.js";
import { dir, appIcon, appName, appCat, talkIcon, talkName, devIcon, typeName, TYPES } from "./marks.js";
import { flag } from "./flags.js";
import { L, num, time, date, rule, port, country } from "./i18n.js";

/** Actions UniFi sur un appareil ; le module n'est chargé qu'au premier clic. */
function deviceActs(c, close) {
  if (!S.conf?.actions?.enabled || !/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(c?.id || "")) return false;
  const act = f => async () => { const m = await import("./actions.js"); if (await f(m)) close(); };
  const b = (i, t, f) => h("button", { type: "button", onclick: act(f) }, icon(i), t);
  return h("div.dacts", b("lock", L("Réserver l'adresse", "Reserve address"), async () => (await import("./pages/dhcp.js")).reserve(c.id, c.name, c.ip)),
    b("edit", L("Renommer dans UniFi", "Rename in UniFi"), m => m.rename(c.id, c.name)), b("stop", L("Bloquer ou débloquer", "Block or unblock"), m => m.block(c.id)));
}

export const verdict = r => h("span.vd." + (r.b ? "no" : "ok"), icon(r.b ? "stop" : "check"), h("span", r.b ? L("Bloqué", "Blocked") : L("Autorisé", "Allowed")));
const who = (ip, extra) => { const n = nameOf(ip); return h("span.who", h("span.n1", n || extra || ip || "–"), (n || extra) && ip && h("span.n2", ip)); };
const cols = () => [["t", L("Heure", "Time")], ["v", L("Décision", "Decision")], ["k", L("Type", "Type")], ["src", L("De", "From")], ["dst", L("Vers", "To")], ["svc", L("Service", "Service")], ["why", L("Règle", "Rule")], ["wan", "Internet"]];

export function events(box, { filter = () => ({}), limit = 250, wan = true } = {}) {
  let base = [], shown = [], paused = false;
  const two = wan && S.net?.wans.length > 1, body = h("tbody"), foot = h("p.more");
  const tbl = h("table.ev" + (two ? "" : ".onewan"), h("thead", h("tr", cols().map(([k, n]) => (k !== "wan" || two) && h("th.c-" + k, n)))), body);
  fill(box, h("div.tw", tbl), foot);
  const make = r => {
    const c = (k, ...x) => h("td.c-" + k, x), cc = r.cc && flag(r.cc);
    const w = wanOf(r), n = h("b.xn");
    const e = h("tr" + (r.b ? ".b" : "") + "." + r.k, { tabindex: 0, onclick: () => detail(r), onkeydown: e => (e.key === "Enter" || e.key === " ") && (e.preventDefault(), detail(r)) },
      c("t", time(r.t)), c("v", verdict(r), n), c("k", dir(r)), c("src", h("span.dstw", r.s === "in" && cc, who(r.src, r.cc && r.s === "in" ? country(r.cc) : ""))), c("dst", h("span.dstw", r.a && appIcon(r.a), who(r.dst, r.dom), r.s !== "in" && cc)),
      c("svc", r.k === "dns" ? r.pr || "" : [port(r.p), " ", h("span.n2", r.pr)]), c("why", h("span.rl", { title: rule(r.rule) }, rule(r.rule))), two && c("wan", w && h("span.wn", h("i", { css: { background: wanColor(w) } }), wanName(w))));
    e.n = n;
    if (S.fresh.includes(r)) e.classList.add("new");
    return e;
  };
  const draw = () => {
    if (paused) return;
    const f = filter(), all = new Map(base.map(r => [r.i, r]));
    for (const r of S.rows.values()) if (match(r, f)) all.set(r.i, r);
    shown = [...all.values()].sort((a, b) => b.t - a.t || b.i - a.i).slice(0, limit);
    sync(body, shown, r => r.i, make, (e, r) => text(e.n, r.n > 1 ? "×" + num(r.n) : ""));
    text(foot, shown.length ? S.omitted ? L(`${num(S.omitted)} connexions de plus à cet instant : elles sont comptées et enregistrées, seule leur ligne n'est pas affichée ici.`, `${num(S.omitted)} more connections right now: counted and stored, just not listed here.`) : "" : L("Aucune ligne ne correspond. Les nouvelles s'afficheront ici.", "Nothing matches. New lines will show up here."));
  };
  let ask = 0;
  return {
    draw, get rows() { return shown; },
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

const go = f => { location.hash = "#/live?" + new URLSearchParams(f); };
export function detail(r) {
  const d = dialog(r.k === "dns" ? L("Requête DNS", "DNS query") : L("Connexion", "Connection"), []), row = (k, v) => v != null && v !== "" && [h("dt", k), h("dd", v)];
  const known = [r.src, r.dst].filter(ip => client(ip));
  fill(d.querySelector(".dbody"), h("div.dv", verdict(r), dir(r)),
    h("dl", row(L("Heure", "Time"), date(r.t) + ", " + time(r.t)), row(L("De", "From"), [who(r.src), r.sp ? h("span.n2", L(" port ", " port ") + r.sp) : ""]), row(L("Vers", "To"), who(r.dst, r.dom)), row(L("Nom demandé", "Name"), r.dom && (r.dom + (r.k === "fw" && !r.sure ? L(" (déduit de la dernière requête DNS)", " (inferred from the latest DNS query)") : ""))),
      row(L("Service", "Service"), [port(r.p), r.pr].filter(Boolean).join(" ")), row(L("Règle", "Rule"), rule(r.rule)), row(L("Zones", "Zones"), r.z), row(L("Pays", "Country"), r.cc && h("span.inl", flag(r.cc, true), country(r.cc))), row(L("Application", "App"), r.a && h("span.inl", appIcon(r.a, true), [appName(r.a), appCat(r.a)].filter(Boolean).join(", "))), row(L("Type de communication", "Kind of traffic"), r.y && h("span.inl", talkIcon(r.y), talkName(r.y))), row("Internet", wanOf(r) && wanName(wanOf(r))), row(L("Temps de réponse", "Response time"), r.ms != null && r.ms !== "" ? num(r.ms, 1) + " ms" : null), row(L("Redirigée", "Redirected"), r.redir ? L("oui, par une règle DNS de la passerelle", "yes, by a gateway DNS rule") : null), row(L("Répétitions", "Repeats"), r.n > 1 ? num(r.n) : null)),
    h("div.acts", known.map(ip => h("button", { onclick: () => { d.close(); device(ip); } }, icon("devices"), nameOf(ip))),
      h("button", { onclick: () => { d.close(); go({ q: r.dom || (client(r.dst) ? r.src : r.dst) }); } }, icon("dns"), L("Tout voir vers ce site", "Everything about this site")),
      r.rule && r.k === "fw" && h("button", { onclick: () => { d.close(); go({ q: r.rule }); } }, icon("wall"), L("Tout voir pour cette règle", "Everything for this rule"))));
}

export const sig = v => { const n = v == null ? 0 : v > -55 ? 4 : v > -65 ? 3 : v > -73 ? 2 : 1; return h("span.sig.s" + n, { title: v == null ? "" : v + " dBm" }, [1, 2, 3, 4].map(i => h("i" + (i <= n ? ".on" : "")))); };

/** Fiche d'un appareil : identité, volumes, applications, réglages et dernières connexions. */
/** Fiche d'un appareil. `known` : ce que l'appelant en sait, quand il n'est pas connecté. */
export async function device(ip, known) {
  const { bars } = await import("./charts.js"), { rate, bytes, ago } = await import("./i18n.js");
  const live = client(ip) || S.net?.clients.find(x => x.id === ip), c = live || known, id = c?.id || ip, own = S.conf?.devices[id.toLowerCase()] || S.conf?.devices[id] || {};
  const name = h("input", { value: own.name || "", placeholder: c?.name || ip, maxlength: 60 }), hid = h("input", { type: "checkbox", checked: !!own.hidden }), lan = h("input", { type: "checkbox", checked: !!own.lan });
  const dst = h("div"), ports = h("div"), evb = h("div.mini"), vol = h("div.vols"), volg = h("div.plot"), since = h("p.hint"), apps = h("div"), appn = h("p.hint"), talks = h("div"), lands = h("div"), al = h("div");
  const no = v => v || h("span.off", L("non fournie", "not provided"));
  const src = { manual: L("choisi par vous", "chosen by you"), unifi: L("reconnu par UniFi", "recognised by UniFi"), guess: L("déduit du nom et de la marque", "inferred from name and brand") }[c?.kind] || "";
  const typ = h("select", { onchange: () => set({ type: typ.value }) }, h("option", { value: "" }, c?.kind !== "manual" && c?.type ? L("Automatique : ", "Automatic: ") + typeName(c.type) : L("Automatique", "Automatic")), Object.entries(TYPES()).map(([k, n]) => h("option", { value: k, selected: own.type === k }, n)));
  const set = async p => { try { await save({ devices: { [id]: p } }); toast(L("Enregistré", "Saved")); } catch (e) { toast(L("Non enregistré : ", "Not saved: ") + e.code, "bad"); } };
  const row = (k, v) => v != null && v !== "" && v !== false && [h("dt", k), h("dd", v)];
  const t = events(evb, { filter: () => ({ dev: c?.ip || ip, hidden: true }), limit: 40, wan: false });
  const linked = h("section", { hidden: true });
  const d = dialog(c?.name || nameOf(ip) || ip, [
    h("div.dhead", devIcon(c, true), h("div", h("b", typeName(c?.type)), h("span.n2", [src, c ? c.on === false ? L("hors ligne", "offline") : L("connecté", "online") : L("inconnu d'UniFi", "not known to UniFi")].filter(Boolean).join(", ")))),
    h("section", h("h3", L("Volumes", "Volumes")), vol, volg, since),
    h("div.dgrid", h("dl",
      row("IP", c?.ip || ip), row("MAC", c?.id), row(L("Marque", "Brand"), no(c?.brand || c?.oui)), row(L("Modèle", "Model"), no(c?.model)), row(L("Système", "System"), no(c?.os)), row(L("Nom annoncé", "Host name"), c?.host), row(L("Adresse réservée", "Fixed address"), c && (c.fixed ? L("oui", "yes") : L("non", "no"))), row(L("Réseau", "Network"), c?.net),
      row(L("Raccordement", "Connected to"), live && (c.wired ? [c.sw, c.port && L("port ", "port ") + c.port].filter(Boolean).join(", ") : [c.ssid, c.ap].filter(Boolean).join(", "))),
      row("Wi-Fi", live && !c.wired && [sig(c.sig), ` ${c.sig ?? "–"} dBm, ${c.band || "–"} GHz, ${L("canal", "channel")} ${c.ch ?? "–"}`]), row(L("Lien", "Link"), c?.link && num(c.link) + " Mbit/s"), row(L("Réémissions", "Retries"), c?.retry != null && num(c.retry, 1) + " %"),
      row(L("Débit actuel", "Current rate"), live && L(`${rate(c.down)} reçus, ${rate(c.upl)} envoyés`, `${rate(c.down)} down, ${rate(c.upl)} up`)), row(L("Depuis la connexion", "Since connecting"), live && L(`${bytes(c.rx)} reçus, ${bytes(c.tx)} envoyés`, `${bytes(c.rx)} received, ${bytes(c.tx)} sent`)), row(L("Connecté depuis", "Connected for"), c?.uptime && ago(c.uptime))),
      h("form.devset", { onsubmit: e => { e.preventDefault(); set({ name: name.value.trim() }); } },
        h("label", L("Nom affiché", "Display name"), h("span.inl", name, h("button", { type: "submit" }, L("Enregistrer", "Save")))),
        h("label", L("Type d'appareil", "Device type"), typ),
        h("label.sw", hid, h("span", h("b", L("Masquer cet appareil", "Hide this device")), h("small", L("Il disparaît des listes et du direct. Ses connexions restent enregistrées.", "It leaves the lists and the live view. Its connections are still stored.")))),
        h("label.sw", lan, h("span", h("b", L("Doit rester en local", "Must stay local")), h("small", L("Vous êtes alerté s'il atteint Internet. NetStat Ubi observe, il ne bloque rien lui-même.", "You get an alert if it reaches the Internet. NetStat Ubi observes, it does not block anything itself.")))),
        h("button", { type: "button", onclick: () => { d.close(); go({ dev: c?.ip || ip }); } }, icon("live"), L("Suivre en direct", "Follow live")),
        S.conf?.packets?.enabled && h("button", { type: "button", onclick: () => { d.close(); location.hash = "#/packets?dev=" + (c?.ip || ip); } }, icon("packets"), L("Capturer son trafic", "Capture its traffic")),
        h("button", { type: "button", onclick: async () => { const m = await import("./monitor.js"); d.close(); m.edit(null, { kind: "ping", target: c?.ip || ip, name: c?.name || "", dev: id }); } }, icon("pulse"), L("Surveiller", "Monitor")), deviceActs(c, () => d.close()))),
    h("div.duo", h("section", h("h3", L("Applications", "Apps")), apps, appn), h("section", h("h3", L("Types de communication", "Kinds of traffic")), talks)),
    h("div.duo", h("section", h("h3", L("Pays", "Countries")), lands), h("section", h("h3", L("Alertes", "Alerts")), al)),
    h("div.duo", h("section", h("h3", L("Destinations", "Destinations")), dst), h("section", h("h3", "Services"), ports)),
    linked, h("section", h("h3", L("Dernières connexions", "Latest connections")), evb)], "wide");
  hid.addEventListener("change", () => set({ hidden: hid.checked }));
  lan.addEventListener("change", () => set({ lan: lan.checked }));
  t.load();
  const where = c?.ip || ip;
  import("./linked.js").then(m => m.linked(linked, { ip: where, id, name: c?.name || "", host: c?.host }, () => d.close())).catch(() => {});
  try {
    const x = await api("device?ip=" + encodeURIComponent(where)), none = { empty: L("Aucune connexion enregistrée pour cet appareil.", "No stored connection for this device.") };
    bars(dst, x.dst.slice(0, 8), { ...none, label: k => nameOf(k) || k }); bars(ports, x.port.slice(0, 8), { ...none, label: k => { const [p, pr] = String(k).split("/"); return port(+p) + " " + (pr || ""); } });
    const u = await import("./usage.js");
    u.volumes(vol, volg, since, x); u.apps(apps, appn, x, { limit: 8, go: a => { d.close(); go({ dev: where, app: a }); } }); u.talks(talks, x.types, { limit: 8, go: y => { d.close(); go({ dev: where, type: y }); } }); u.countries(lands, x.countries, { limit: 8, go: k => { d.close(); go({ dev: where, cc: k }); } });
    const { alertText } = await import("./i18n.js"), mine = (await api("alerts")).rows.filter(a => [a.dev, ...Object.values(a.data || {})].some(v => v && (v === where || v === id))).slice(0, 5);
    fill(al, mine.length ? h("ul.plain", mine.map(a => h("li", alertText(a.kind, alertData(a)), h("span.n2", date(a.t))))) : h("p.empty", L("Aucune alerte récente pour cet appareil.", "No recent alert for this device.")));
  } catch { fill(dst, h("p.empty", L("Détail indisponible pour cet appareil.", "No details for this device."))); }
}
