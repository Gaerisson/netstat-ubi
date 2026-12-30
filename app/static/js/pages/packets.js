/** Page Paquets : ouvrir une capture ou la recevoir en direct, puis la lire, la filtrer et suivre un échange. */
import { h, s, fill, text, sync, icon, toast, dialog } from "../dom.js";
import { S, api, client } from "../state.js";
import { L, num, bytes, time, fault } from "../i18n.js";
import { port as portName } from "../doors.js";
import { appIcon, appName } from "../marks.js";
import { tip } from "../charts.js";
import { family, proto, protoName, home, way, wayName, who, layerName, fieldName, stateName, point, GEAR, wrong, command, hexView } from "../packets.js";
import { sortable } from "../sortable.js";

const PAGE = 200, small = matchMedia("(max-width: 860px)");
const span = us => { const x = us / 1e6; return x < 1 ? num(us / 1000, us < 10000 ? 1 : 0) + " ms" : x < 90 ? num(x, x < 10 ? 1 : 0) + " s" : `${Math.floor(x / 60)} min ${String(Math.round(x % 60)).padStart(2, "0")}`; };
const clock = t => { const x = Math.max(0, Math.round(t)); return `${Math.floor(x / 60)}:${String(x % 60).padStart(2, "0")}`; };
const why = k => ({ open: "", end: L("L'envoi s'est terminé", "The sender finished"), lost: L("L'expéditeur a disparu ; ce qui était reçu est gardé", "The sender vanished; what was received is kept"), stop: L("Arrêtée à votre demande", "Stopped at your request"), time: L("Durée choisie atteinte", "Chosen duration reached"),
  full: L("Taille maximale atteinte", "Maximum size reached"), space: L("Plus assez d'espace disque", "Not enough disk space"), format: L("Ce qui est arrivé n'est pas une capture. Regardez le message affiché dans votre terminal", "What arrived is not a capture. Check the message in your terminal"),
  nothing: L("Rien n'est arrivé. Regardez le message affiché dans votre terminal", "Nothing arrived. Check the message in your terminal"), late: L("Personne ne s'est connecté dans les deux minutes. Préparez une nouvelle commande", "Nobody connected within two minutes. Prepare a new command"), hour: L("Capture effacée après une heure", "Capture erased after one hour") })[k] || "";
const cut = k => ({ broken: L("Le fichier s'interrompt au milieu d'un paquet : la fin manque.", "The file stops in the middle of a packet: the end is missing."), size: L("Capture coupée à la taille maximale : la suite n'est pas affichée.", "Capture cut at the maximum size: the rest is not shown."), packets: L("Capture coupée au nombre maximal de paquets : la suite n'est pas affichée.", "Capture cut at the maximum number of packets: the rest is not shown.") })[k];

function closed(root, title, body, ...acts) {
  fill(root, h("header.head", h("h1", L("Paquets", "Packets"))), h("section.panel.start", h("h2", title), h("p.about", body), h("div.acts", acts)));
  return () => {};
}

export default function page(root, query) {
  const go = to => { location.hash = to; };
  if (!S.conf.packets?.enabled) return closed(root, L("Le module Paquets est éteint", "The Packets module is off"), L("Il ouvre un fichier Wireshark ou reçoit une capture en direct, puis montre chaque paquet, les échanges et les anomalies. Tout reste sur votre serveur.", "It opens a Wireshark file or receives a live capture, then shows every packet, the conversations and the anomalies. Everything stays on your server."),
    h("button.pri", { type: "button", onclick: () => go("#/settings/packets") }, L("Ouvrir les réglages", "Open settings")));

  let off = false, stopView = () => {};
  const again = () => { if (!off) { stopView(); start(); } };
  const start = async () => {
    try { const st = await api("capture"); if (!off) stopView = view(root, query, st, again); }
    catch (e) {
      if (off) return;
      if (e.code === "locked" && !S.conf.actions?.code) return closed(root, L("Choisissez d'abord un code d'action", "First choose an action code"), L("Une capture contient tout ce qui circule en clair. La page demande donc le code d'action, même si les actions UniFi sont éteintes.", "A capture contains everything that travels unencrypted. The page therefore asks for the action code, even when UniFi actions are off."), h("button.pri", { type: "button", onclick: () => go("#/settings/actions") }, icon("lock"), L("Choisir un code", "Choose a code")));
      if (e.code === "locked") return closed(root, L("Capture protégée", "Protected capture"), L("Une capture contient tout ce qui circule en clair : elle n'est visible qu'avec le code d'action.", "A capture contains everything that travels unencrypted: it is only visible with the action code."), h("button.pri", { type: "button", onclick: async () => { if (await (await import("../actions.js")).unlocked()) again(); } }, icon("lock"), L("Déverrouiller", "Unlock")));
      closed(root, L("Page indisponible", "Page unavailable"), fault(e.code), h("button", { type: "button", onclick: again }, L("Réessayer", "Try again")));
    }
  };
  fill(root, h("header.head", h("h1", L("Paquets", "Packets"))), h("p.calm", L("Chargement…", "Loading…")));
  start();
  return () => { off = true; stopView(); };
}

function view(root, query, st, again) {
  let off = false, tab = "list", q = query.get("q") || "", flow = null, timer, seen = "", sending = false;
  const locked = e => { if (off) return; if (e.code === "locked" || e.code === "off") again(); else toast(fault(e.code), "bad"); };
  const get = path => api("capture/" + path);

  /* ---------- barre ---------- */
  const file = h("input", { type: "file", hidden: true, accept: ".pcap,.pcapng,.cap,.dmp", onchange: () => { const f = file.files[0]; file.value = ""; if (f) send(f); } });
  const open = h("button", { type: "button", onclick: () => file.click() }, icon("up"), L("Ouvrir un fichier", "Open a file"));
  const live = h("button.pri", { type: "button", onclick: () => prepare(query.get("dev") || "") }, icon("live"), L("Capture en direct", "Live capture"));
  const save = h("button", { type: "button", onclick: () => { const a = h("a", { href: "/api/capture/file", download: "" }); document.body.append(a); a.click(); a.remove(); } }, icon("save"), L("Exporter", "Export"));
  const wipe = h("button", { type: "button", onclick: async () => { try { st = await api("capture/clear", {}); reset(); draw(); } catch (e) { locked(e); } } }, icon("trash"), L("Effacer", "Erase"));
  const banner = h("section.panel.plive", { hidden: true, "aria-live": "polite" }), sum = h("section.panel.psum"), work = h("section.panel.pwork"), none = h("section.panel.start.pnone");

  async function send(f) {
    if (sending) return;
    sending = true; draw();
    try {
      const max = st.room || f.size, r = await fetch("/api/capture/open", { method: "POST", headers: { "X-NetStat": "1", "X-Name": encodeURIComponent(f.name).slice(0, 400), ...(f.size > max ? { "X-Cut": "1" } : {}) }, body: f.slice(0, max) });
      const d = await r.json().catch(() => ({}));
      if (!r.ok) throw Object.assign(new Error(d.error), { code: d.error });
      st = d; reset();
    } catch (e) { locked(e.code ? e : { code: "unreachable" }); }
    sending = false; draw(); poll();
  }
  const reset = () => { q = search.value = ""; flow = null; tab = "list"; list.clear(); detail.close(); };

  /* ---------- résumé ---------- */
  const facts = h("dl.pfacts"), curve = h("div.pcurve"), split = h("div.psplit"), notes = h("div.pnotes"), title = h("h2");
  fill(sum, h("div.shead", title), notes, h("div.ptop", facts, curve), split);
  const fact = (k, v) => h("div", h("dt", k), h("dd", v));
  function summary() {
    text(title, st.name || (st.live ? L("Capture en direct", "Live capture") : L("Capture", "Capture")));
    const at = st.t0 ? new Date(st.t0 / 1000) : null;
    fill(facts, fact(L("Paquets", "Packets"), num(st.n)), fact(L("Volume", "Volume"), bytes(st.vol)), fact(L("Durée", "Duration"), span((st.t1 || 0) - (st.t0 || 0))), fact(L("Échanges", "Conversations"), num(st.flows)), at && fact(L("Début", "Start"), at.toLocaleDateString() + " " + time(at.getTime())));
    fill(notes, st.cut && h("p.warn", icon("warn"), cut(st.cut)), st.full && h("p.calm", L("Le détail des échanges s'arrête aux premiers ; les paquets restent tous affichés.", "Conversation details stop at the first ones; every packet is still shown.")));
    const c = st.curve, bins = c?.bins || [], top = Math.max(1, ...bins.map(b => b[0])), W = 1000 / Math.max(1, bins.length);
    if (bins.length > 1) {
      const rate = b => bytes(b[0] / (c.step / 1e6)) + "/s", when = i => span(c.from + i * c.step);
      fill(curve, s("svg", { viewBox: "0 0 1000 70", preserveAspectRatio: "none", role: "img", "aria-label": L(`Débit pendant la capture, maximum ${rate([top])}`, `Rate during the capture, peak ${rate([top])}`) },
        bins.map((b, i) => { const y = b[0] ? Math.max(1.5, b[0] / top * 66) : 0; return s("g", { onclick: () => jump(c.from + i * c.step), onpointermove: e => tip.show(e, h("b", when(i)), h("span", rate(b)), h("span", num(b[1]) + " " + L("paquets", "packets"))), onpointerleave: () => tip.hide() }, s("rect.hit", { x: i * W, y: 0, width: W, height: 70 }), s("rect.bin", { x: i * W + W * .1, y: 70 - y, width: W * .8, height: y })); })),
        h("div.pscale", h("span", "0"), h("span", L("maximum ", "peak ") + rate([top])), h("span", span(c.from + bins.length * c.step))));
    } else fill(curve);
    const P = (st.protos || []).slice(0, 10), all = Math.max(1, ...P.map(p => p.vol));
    sync(split, P, p => p.proto, p => h("button", { type: "button", title: L("Filtrer sur ce protocole", "Filter on this protocol"), onclick: () => toggle("proto:" + p.proto) }, proto(p.proto), h("i.track", h("i.fillbar", { "data-f": family(p.proto) })), h("small")), (e, p) => {
      e.querySelector(".fillbar").style.width = Math.max(1, p.vol / all * 100) + "%"; text(e.querySelector("small"), `${num(p.n)} · ${bytes(p.vol)}`); e.setAttribute("aria-pressed", String(terms().includes("proto:" + p.proto)));
    });
  }

  /* ---------- filtre ---------- */
  const terms = () => q.match(/-?(?:[a-z]+:)?"[^"]*"?|\S+/g) || [];
  const setq = v => { q = v.trim().slice(0, 500); if (search.value.trim() !== q) search.value = q; list.clear(); refresh(); };
  const toggle = t => { const a = terms(); setq((a.includes(t) ? a.filter(x => x !== t) : [...a, t]).join(" ")); if (tab === "points") show("list"); };
  let wait;
  const search = h("input", { type: "search", value: q, maxlength: 500, spellcheck: false, autocapitalize: "off", placeholder: L("ip:192.168.1.20  port:443  proto:dns", "ip:192.168.1.20  port:443  proto:dns"), "aria-label": L("Filtrer les paquets", "Filter packets"), oninput: () => { clearTimeout(wait); wait = setTimeout(() => setq(search.value), 300); } });
  const QUICK = [["proto:dns", "DNS"], ["proto:tls", "TLS"], ["proto:http", "HTTP"], ["is:retrans", L("Retransmis", "Retransmitted")], ["is:rst", L("Coupés", "Reset")]];
  const chips = h("div.chips"), help = h("button.icon", { type: "button", "aria-label": L("Aide du filtre", "Filter help"), onclick: () => dialog(L("Écrire un filtre", "Writing a filter"), h("div", h("p", L("Les mots se cumulent. Un tiret devant exclut.", "Words add up. A leading dash excludes.")), h("dl.nfacts",
    [["ip:192.168.1.20", L("une adresse, un début d'adresse ou un réseau comme 10.0.0.0/8", "an address, the start of one, or a network such as 10.0.0.0/8")], ["port:443", L("un port, d'un côté ou de l'autre", "a port, on either side")], ["proto:dns", L("un protocole", "a protocol")], ["app:youtube", L("une application reconnue", "a recognised app")], ["name:exemple.fr", L("un site ou un appareil", "a site or a device")], ["is:retrans", L("paquets retransmis ou dans le désordre", "packets retransmitted or out of order")], ["-proto:tls", L("tout sauf TLS", "everything but TLS")]].map(([k, v]) => [h("dt", h("code", k)), h("dd", v)])))) }, icon("info"));
  const seg = h("div.seg", { role: "group", "aria-label": L("Vue", "View") }), pane = h("div.ppane"), tools = h("div.tools", h("label.search.pfind", icon("search"), search), help, chips);
  fill(work, h("div.shead.ptabs", seg, h("span.grow")), tools, pane);
  function controls() {
    sync(seg, [["list", L("Paquets", "Packets")], ["flows", L("Conversations", "Conversations")], ["points", L("À regarder", "To check")]], x => x[0], x => h("button", { type: "button", onclick: () => show(x[0]) }, x[1], h("span.count")), (e, x) => { e.setAttribute("aria-pressed", String(tab === x[0])); const c = e.querySelector(".count"); c.hidden = x[0] !== "points" || !points.length; text(c, points.length); });
    const on = terms();
    fill(chips, flow && h("button.chip", { type: "button", "aria-pressed": "true", title: L("Retirer", "Remove"), onclick: () => pick(null) }, flow.name || `${flow.a} ⇄ ${flow.b}`, icon("close")), QUICK.map(([t, n]) => h("button.chip", { type: "button", "aria-pressed": String(on.includes(t)), onclick: () => toggle(t) }, n)));
    tools.hidden = tab === "points";
  }
  const pick = f => { flow = f; list.clear(); show("list"); };
  const show = t => { tab = t; fill(pane, t === "list" ? list.el : t === "flows" ? flows : checks); if (t !== "list") detail.close(); refresh(); };

  /* ---------- liste ---------- */
  const detail = side(get, locked, () => list.unpick(), f => follow(f));
  const list = rows();
  function rows() {
    const inner = h("div.pinner"), box = h("div.pbox", { tabindex: "0", role: "listbox", "aria-label": L("Paquets", "Packets") }, inner), empty = h("p.empty", { hidden: true });
    const head = h("div.prow.pcols", { "aria-hidden": "true" }, ["N°", L("Temps", "Time"), "Source", "Destination", L("Protocole", "Protocol"), L("Taille", "Size"), L("Contenu", "Content")].map(x => h("span", x)));
    const el = h("div.plist", h("div.pleft", head, box, empty), detail.el);
    let pages = new Map(), asking = new Set(), hosts = {}, total = 0, sel = -1, at = -1, gen = 0, raf = 0, know = false;
    const H = () => small.matches ? 52 : 30, end = () => box.scrollTop + box.clientHeight >= inner.offsetHeight - 40;
    const load = async p => {
      const g = gen, key = g + ":" + p;
      if (asking.has(key)) return;
      asking.add(key);
      try {
        const r = await get("list?" + new URLSearchParams({ q, start: p * PAGE, n: PAGE, ...(flow ? { flow: flow.id } : {}) }));
        if (g !== gen || off) return;
        Object.assign(hosts, r.hosts); pages.set(p, r.rows); size(r.total); paint();
      } catch (e) { if (g === gen) locked(e); } finally { asking.delete(key); }
    };
    const size = n => { const stick = st.live && st.state === "live" && total && end(); total = n; know = true; inner.style.height = n * H() + "px"; if (stick) box.scrollTop = inner.offsetHeight; empty.hidden = n > 0; box.hidden = head.hidden = !n; text(empty, st.state === "live" && !q ? L("Les paquets s'afficheront ici dès leur arrivée.", "Packets will appear here as they arrive.") : L("Aucun paquet ne correspond à ce filtre.", "No packet matches this filter.")); };
    const make = i => h("div.prow", { role: "option", id: "p" + i, onclick: () => choose(i, true) });
    const update = (e, i) => {
      const r = pages.get(Math.floor(i / PAGE))?.[i % PAGE], k = r ? r.n + ":" + gen : "";
      e.style.top = i * H() + "px"; e.setAttribute("aria-selected", String(i === at)); e.setAttribute("aria-posinset", i + 1); e.setAttribute("aria-setsize", total);
      if (e._r === k) return;
      e._r = k;
      if (!r) return fill(e, h("span.pwait"));
      const w = way(r.src, r.dst);
      e.classList.toggle("bad", !!(r.again || r.rst));
      fill(e, h("span.n", num(r.n + 1)), h("span.t", num(r.t / 1e6, 3)), h("span.a", who(r.src, hosts, r.sp)), h("span.b", h("i.way", { "data-w": w, title: wayName(w) }, icon(w)), who(r.dst, hosts, r.dp)), h("span.p", proto(r.proto)), h("span.z", num(r.size)), h("span.i", { title: r.info }, r.again && h("b.mark", L("Retransmis", "Retransmitted")), r.rst && h("b.mark", L("Coupure", "Reset")), r.info));
    };
    const paint = () => {
      raf = 0;
      if (!total || !el.isConnected) return;
      const y = box.scrollTop, a = Math.max(0, Math.floor(y / H()) - 8), b = Math.min(total, Math.ceil((y + box.clientHeight) / H()) + 8);
      for (let p = Math.floor(a / PAGE); p <= Math.floor((b - 1) / PAGE); p++) { const x = pages.get(p); if (!x || x.length < Math.min(PAGE, total - p * PAGE)) load(p); }
      if (pages.size > 30) for (const p of pages.keys()) if (Math.abs(p - a / PAGE) > 10) pages.delete(p);
      sync(inner, Array.from({ length: b - a }, (_, i) => a + i), i => i, make, update);
      if (at >= a && at < b) box.setAttribute("aria-activedescendant", "p" + at); else box.removeAttribute("aria-activedescendant");
    };
    const later = () => { raf ||= requestAnimationFrame(paint); };
    let slow;
    const choose = (i, now) => {
      at = Math.max(0, Math.min(total - 1, i));
      const y = at * H(); if (y < box.scrollTop) box.scrollTop = y; else if (y + H() > box.scrollTop + box.clientHeight) box.scrollTop = y + H() - box.clientHeight;
      paint(); clearTimeout(slow);
      slow = setTimeout(async () => { const p = Math.floor(at / PAGE); if (!pages.get(p)?.[at % PAGE]) await load(p); const r = pages.get(p)?.[at % PAGE]; if (r && r.n !== sel) { sel = r.n; detail.show(r.n, hosts); } }, now ? 0 : 120);
    };
    box.addEventListener("scroll", later, { passive: true });
    box.addEventListener("keydown", e => {
      const step = Math.max(1, Math.floor(box.clientHeight / H()) - 1), to = { ArrowDown: at + 1, ArrowUp: at - 1, PageDown: at + step, PageUp: at - step, Home: 0, End: total - 1 }[e.key];
      if (to != null && total) { e.preventDefault(); choose(to); }
    });
    const seeSize = new ResizeObserver(later); seeSize.observe(box);
    return {
      el, clear() { gen++; pages = new Map(); total = 0; at = sel = -1; know = false; box.scrollTop = 0; fill(inner); },
      refresh() { if (!know || st.state === "live") load(know ? Math.max(0, Math.floor(Math.max(0, total - 1) / PAGE)) : 0); else { size(total); later(); } },
      unpick() { sel = -1; if (at >= 0) { at = -1; paint(); box.focus({ preventScroll: true }); } },
      goto(i) { requestAnimationFrame(() => { box.scrollTop = Math.max(0, i * H() - 60); choose(i, !small.matches); }); }, again: later, end: () => seeSize.disconnect(),
    };
  }
  async function jump(at) {
    tip.hide(); if (tab !== "list") show("list");
    try { const r = await get("list?" + new URLSearchParams({ q, at: Math.floor(at), n: 1, ...(flow ? { flow: flow.id } : {}) })); if (r.total) list.goto(r.start); } catch (e) { locked(e); }
  }

  /* ---------- conversations et points ---------- */
  const flows = h("div"), checks = h("div");
  let points = [], book = null, asked = 0;
  async function talk() {
    const g = ++asked;
    try { const r = await get("flows?" + new URLSearchParams({ q: tab === "flows" ? q : "" })); if (off || g !== asked) return; points = r.points; book = r; if (tab !== "list") paintTalk(); controls(); } catch (e) { locked(e); }
  }
  const side2 = (ip, p, hosts) => h("td", who(ip, hosts, p));
  function paintTalk() {
    if (!book) return;
    const x = book.hosts;
    if (tab === "flows") fill(flows, book.rows.length ? [h("div.tw", sortable("pflows", h("table.pflows", h("thead", h("tr", [L("Origine", "From"), L("Vers", "To"), L("Usage", "Use"), L("Envoyé", "Sent"), L("Reçu", "Received"), L("Durée", "Duration"), L("Réponse", "Reply"), ""].map(t => h("th", { scope: "col" }, t)))), h("tbody", book.rows.map(f => h("tr",
      side2(f.a, f.sp, x), side2(f.b, f.dp, x), h("td", h("div.puse", f.app ? appIcon(f.app, true) : null, h("div", h("b", f.app ? appName(f.app) : f.name || protoName(f.proto)), h("small", f.app && f.name ? f.name : f.dp && portName(f.dp) !== String(f.dp) ? portName(f.dp) : ""))), f.state && h("span.pill.bad", stateName(f.state)), f.clear && h("span.pill.warn", L("Mot de passe en clair", "Clear-text password"))),
      h("td.num", { "data-v": f.v }, bytes(f.v)), h("td.num", { "data-v": f.v2 }, bytes(f.v2)), h("td.num", { "data-v": f.t1 - f.t0 }, span(f.t1 - f.t0)), h("td.num", { "data-v": f.rtt ?? "" }, f.rtt == null ? "–" : num(f.rtt, 1) + " ms"),
      h("td.pacts", h("button", { type: "button", onclick: () => pick(f) }, L("Paquets", "Packets")), h("button", { type: "button", onclick: () => follow(f.id) }, L("Suivre", "Follow"))))))))), book.total > book.rows.length && h("p.calm", L(`Les ${num(book.rows.length)} plus gros échanges sur ${num(book.total)}. Affinez avec le filtre.`, `The ${num(book.rows.length)} largest conversations of ${num(book.total)}. Narrow with the filter.`))] : h("p.empty", L("Aucune conversation ne correspond.", "No conversation matches.")));
    if (tab === "points") fill(checks, points.length ? h("ul.ppoints", points.map(p => { const [t, d, n] = point(p); return h("li", { "data-k": p.kind }, icon(p.kind === "clear" ? "lock" : p.kind.startsWith("dns") ? "dns" : p.kind === "lost" ? "pulse" : "stop"),
      h("div", h("b", t), n && h("small", n), h("p", d), h("div.pwhere", p.a ? who(p.a, x) : h("span", L("Plusieurs appareils", "Several devices")), p.b && [icon("to"), who(p.b, x, p.port)], (p.text || p.name) && h("code", p.text || p.name))),
      p.flow != null && h("button", { type: "button", onclick: () => pick({ id: p.flow, a: p.a, b: p.b, name: p.text || p.name }) }, L("Voir les paquets", "See packets"))); })) : h("p.empty", st.state === "live" ? L("Rien d'anormal pour l'instant.", "Nothing unusual so far.") : L("Rien d'anormal dans cette capture.", "Nothing unusual in this capture.")));
  }

  /* ---------- suivre un échange ---------- */
  async function follow(id) {
    try {
      const r = await get("follow?id=" + id), f = r.flow, crypt = ["tls", "quic", "wireguard"].includes(f.proto) || f.tls;
      const name = ip => client(ip)?.name || r.hosts?.[ip]?.name || ip;
      dialog(L("Échange suivi", "Followed conversation"), h("div.pfollow", h("div.pwhere", who(f.a, r.hosts, f.sp), icon("to"), who(f.b, r.hosts, f.dp), proto(f.proto)),
        crypt && h("p.calm", icon("lock"), L("Cet échange est chiffré : son contenu n'est pas lisible.", "This conversation is encrypted: its content cannot be read.")),
        r.parts.length ? h("div.pparts", r.parts.map(p => p.gap ? h("p.gap", L(`${bytes(p.gap)} absents de la capture`, `${bytes(p.gap)} missing from the capture`)) : h("div" + (p.back ? ".reply" : ""), h("small", name(p.back ? f.b : f.a)), h("pre", p.text)))) : h("p.empty", L("Aucun contenu échangé.", "No content exchanged.")),
        r.cut && h("p.calm", L("Affichage limité au début de l'échange.", "Only the beginning is shown."))), "wide");
    } catch (e) { locked(e); }
  }

  /* ---------- direct ---------- */
  function prepare(dev) {
    const gear = GEAR(), form = Object.assign({ gear: "unifi", at: "", user: "root", iface: "br0", seconds: 60, shell: /win/i.test(navigator.userAgentData?.platform || navigator.platform) ? "windows" : "unix" }, JSON.parse(sessionStorage.getItem("cap") || "{}"), { dev });
    if (!gear[form.gear]) form.gear = "unifi";
    const err = h("p.err", { role: "alert" }), out = h("div"), body = h("div.pprep"), d = dialog(L("Capture en direct", "Live capture"), body, "wide");
    const field = (k, label, hint, list) => h("label.fld", h("span", label), h("input", { value: form[k], spellcheck: false, autocapitalize: "off", list, "data-k": k, oninput: e => { form[k] = e.target.value.trim(); } }), hint && h("small", hint));
    const known = h("datalist", { id: "capdev" }, (S.net?.clients || []).filter(c => c.ip).map(c => h("option", { value: c.ip }, c.name || c.ip)));
    const paint = () => { const g = gear[form.gear]; fill(body,
      h("p.about", L("Votre équipement écoute, votre terminal transmet, cette page affiche. NetStat Ubi ne se connecte à rien et ne voit aucun mot de passe.", "Your equipment listens, your terminal relays, this page displays. NetStat Ubi connects to nothing and sees no password.")),
      h("div.chips.pgear", Object.entries(gear).map(([k, x]) => h("button.chip", { type: "button", "aria-pressed": String(k === form.gear), onclick: () => { form.gear = k; form.user = x.user; form.iface = x.iface; if (k === "windows") form.shell = "windows"; fill(out); paint(); } }, icon(x.icon), x.name))),
      h("p.calm", g.help),
      h("form.set.pform", { onsubmit: e => { e.preventDefault(); make(); } },
        form.gear !== "windows" && [field("at", L("Adresse de l'équipement", "Equipment address"), L("Celle que vous utilisez en SSH", "The one you use with SSH")), field("user", L("Utilisateur SSH", "SSH user"))],
        field("iface", "Interface"), field("dev", L("Appareil à suivre", "Device to follow"), L("Vide : tout le trafic de l'interface", "Empty: all traffic on the interface"), "capdev"), known,
        h("label.fld", h("span", L("Durée", "Duration")), h("select", { onchange: e => { form.seconds = +e.target.value; } }, [10, 30, 60, 120, 300, 600].map(n => h("option", { value: n, selected: n === form.seconds }, n < 60 ? n + " s" : n / 60 + " min"))), h("small", L("Comptée dès les premières données", "Counted from the first data"))),
        form.gear !== "windows" && h("label.fld", h("span", L("Coller dans", "Paste into")), h("select", { onchange: e => { form.shell = e.target.value; } }, [["windows", "PowerShell (Windows)"], ["unix", L("Terminal (Mac, Linux)", "Terminal (Mac, Linux)")]].map(([v, t]) => h("option", { value: v, selected: v === form.shell }, t)))),
        h("div.acts", h("button.pri", { type: "submit" }, L("Préparer la commande", "Prepare the command")))), err, out); };
    async function make() {
      text(err, ""); fill(out);
      const bad = wrong(form);
      if (bad) { text(err, ({ at: L("Indiquez l'adresse de l'équipement, sans espace.", "Enter the equipment address, without spaces."), user: L("Nom d'utilisateur refusé : lettres, chiffres, point et tiret.", "User refused: letters, digits, dot and dash."), iface: L("Nom d'interface refusé.", "Interface name refused."), dev: L("Indiquez l'adresse IP de l'appareil, ou laissez vide.", "Enter the device IP address, or leave empty.") })[bad]); body.querySelector(`[data-k=${bad}]`)?.focus(); return; }
      try {
        const { token } = await api("capture/arm", { seconds: form.seconds, name: L("Direct ", "Live ") + (client(form.dev)?.name || form.dev || form.iface) });
        const { dev: _, ...keep } = form; sessionStorage.setItem("cap", JSON.stringify(keep));
        const line = command({ ...form, token, mac: client(form.dev)?.mac }), area = h("textarea.pcmd", { readonly: true, rows: 5, spellcheck: false, "aria-label": L("Commande à coller", "Command to paste") }, line);
        fill(out, h("ol.steps", h("li", L("Copiez cette commande et collez-la dans votre terminal, dans les deux minutes.", "Copy this command and paste it into your terminal within two minutes.")), form.gear !== "windows" && h("li", L("Tapez votre mot de passe SSH dans le terminal, si demandé.", "Type your SSH password in the terminal, if asked.")), h("li", L("Les paquets s'affichent ici.", "Packets appear here."))), area,
          h("div.acts", h("button.pri", { type: "button", onclick: async () => { let ok = false; try { await navigator.clipboard.writeText(line); ok = true; } catch { area.select(); ok = document.execCommand("copy"); } toast(ok ? L("Commande copiée", "Command copied") : L("Copie refusée : sélectionnez le texte", "Copy refused: select the text"), ok ? "ok" : "bad"); } }, icon("save"), L("Copier la commande", "Copy the command"))),
          location.protocol === "http:" && h("p.calm", L("La capture traverse votre réseau local en HTTP, non chiffrée. La commande ne sert qu'une fois.", "The capture crosses your local network over HTTP, unencrypted. The command works only once.")));
        out.scrollIntoView({ block: "nearest" }); waiting = d; reset(); await poll();
      } catch (e) { text(err, fault(e.code)); if (e.code === "locked") { d.close(); again(); } }
    }
    paint();
  }
  let waiting = null;
  function status() {
    const on = ["waiting", "live", "reading"].includes(st.state);
    banner.hidden = !on && !sending;
    if (sending || st.state === "reading") return fill(banner, h("i.pbeat"), h("div.grow", h("b", L("Lecture du fichier…", "Reading the file…")), h("p", st.state === "reading" ? L(`${num(st.n)} paquets`, `${num(st.n)} packets`) : "")));
    if (!on) return;
    const w = st.state === "waiting", got = st.size > 0;
    fill(banner, h("i.pbeat"), h("div.grow", h("b", w ? L("En attente de votre commande", "Waiting for your command") : got ? L("Capture en cours", "Capturing") : L("Connecté, en attente des données", "Connected, waiting for data")), h("p", w ? L(`Expire dans ${clock(st.left)}`, `Expires in ${clock(st.left)}`) : got ? L(`Encore ${clock(st.left)}, ${num(st.n)} paquets, ${bytes(st.vol)}`, `${clock(st.left)} left, ${num(st.n)} packets, ${bytes(st.vol)}`) : L("Tapez votre mot de passe SSH dans le terminal, si demandé.", "Type your SSH password in the terminal, if asked."))),
      h("button", { type: "button", onclick: async () => { try { st = await api("capture/stop", {}); draw(); poll(); } catch (e) { locked(e); } } }, icon("stop"), w ? L("Annuler", "Cancel") : L("Arrêter", "Stop")));
  }

  /* ---------- ensemble ---------- */
  function refresh() { controls(); if (tab === "list") list.refresh(); else paintTalk(); if (st.n) talk(); }
  function draw() {
    if (off) return;
    const has = st.n > 0 || st.state === "live" && st.size > 0, busy = sending || ["waiting", "live", "reading"].includes(st.state);
    status(); sum.hidden = !has; work.hidden = !has; none.hidden = has || busy; save.hidden = wipe.hidden = !has || busy; open.disabled = live.disabled = busy;
    if (has) { summary(); refresh(); }
    else if (!busy) fill(none, icon("packets"), h("h2", why(st.why) || L("Aucune capture ouverte", "No capture open")), h("p.about", L("Déposez ici un fichier Wireshark ou tcpdump (.pcap, .pcapng), ou lancez une capture en direct depuis votre passerelle.", "Drop a Wireshark or tcpdump file here (.pcap, .pcapng), or start a live capture from your gateway.")), h("p.calm", L(`Jusqu'à ${bytes(st.room)} et ${num(st.top)} paquets. La capture reste sur votre serveur et s'efface au bout d'une heure.`, `Up to ${bytes(st.room)} and ${num(st.top)} packets. The capture stays on your server and is erased after an hour.`)));
  }
  async function poll() {
    clearTimeout(timer);
    if (off) return;
    try {
      const was = st.state, x = await api("capture");
      if (off) return;
      st = x;
      if (waiting && ["live", "done"].includes(st.state) && (st.size || st.state === "done")) { waiting.close(); waiting = null; }
      if (was !== st.state && ["waiting", "live"].includes(was) && ["done", "none"].includes(st.state) && why(st.why)) toast(why(st.why), ["end", "time", "stop"].includes(st.why) ? "ok" : "bad", 8000);
      const k = JSON.stringify([st.state, st.n, st.size, st.why, st.left]);
      if (k !== seen) { seen = k; draw(); }
    } catch (e) { if (e.code === "locked" || e.code === "off") return again(); }
    timer = setTimeout(poll, ["waiting", "live", "reading"].includes(st.state) ? 1000 : 30000);
  }
  const drop = e => { if (!e.dataTransfer?.types.includes("Files")) return; e.preventDefault(); root.classList.toggle("over", e.type === "dragover"); if (e.type === "drop" && e.dataTransfer.files[0] && !open.disabled) send(e.dataTransfer.files[0]); };
  for (const k of ["dragover", "dragleave", "drop"]) root.addEventListener(k, drop);
  const flip = () => { list.clear(); list.refresh(); }; small.addEventListener("change", flip);
  fill(root, h("header.head", h("h1", L("Paquets", "Packets")), h("span.grow"), h("div.acts", save, wipe, open, live, file)), banner, none, sum, work);
  fill(pane, list.el); draw(); poll();
  if (query.get("dev") && !["waiting", "live", "reading"].includes(st.state)) prepare(query.get("dev"));
  return () => { off = true; clearTimeout(timer); clearTimeout(wait); list.end(); tip.hide(); waiting?.close(); root.classList.remove("over"); small.removeEventListener("change", flip); for (const k of ["dragover", "dragleave", "drop"]) root.removeEventListener(k, drop); };
}

/** Détail d'un paquet : couches repliables et octets, liés dans les deux sens. */
function side(get, failed, onclose, follow) {
  const body = h("div.pdbody"), title = h("b"), next = h("button", { type: "button" }, L("Suivre l'échange", "Follow conversation")), folded = new Set();
  const el = h("aside.pdetail", { hidden: true, "aria-label": L("Détail du paquet", "Packet detail"), onkeydown: e => { if (e.key === "Escape") { close(); onclose(); } } }, h("div.shead", title, h("span.grow"), next, h("button.icon", { type: "button", "aria-label": L("Fermer", "Close"), onclick: () => { close(); onclose(); } }, icon("close"))), body);
  let ask = 0;
  const close = () => { ask++; el.hidden = true; };
  async function show(n) {
    const me = ++ask;
    let p;
    try { p = await get("packet?n=" + n); } catch (e) { return failed(e); }
    if (me !== ask) return;
    const fields = [], hex = hexView(p.hex, o => { const f = fields.filter(x => x.a <= o && o < x.b).sort((x, y) => (x.b - x.a) - (y.b - y.a))[0]; if (f) { f.box.open = true; mark(f, false); f.el.scrollIntoView({ block: "nearest" }); } });
    const mark = (f, see = true) => { for (const x of fields) x.el.classList.toggle("on", x === f); hex.mark(f.a, f.b, see); };
    const layers = p.layers.map(l => {
      const box = h("details", { open: !folded.has(l.name) }, h("summary", { onclick: () => { if (box.open) folded.add(l.name); else folded.delete(l.name); } }, layerName(l.name), h("small", l.cut ? L("incomplet", "incomplete") : bytes(l.end - l.start))));
      box.append(h("div.pfields", l.fields.map(([k, v, a, b]) => { const f = { a, b, box }, has = b > a; f.el = h(has ? "button.pf" : "div.pf", has ? { type: "button", onclick: () => mark(f) } : {}, h("span", fieldName(k)), h("span", String(v))); if (has) fields.push(f); return f.el; })));
      return box;
    });
    text(title, L("Paquet ", "Packet ") + num(p.n + 1)); next.hidden = p.flow < 0 || p.flow == null; next.onclick = () => follow(p.flow);
    fill(body, h("p.calm", `${new Date(p.ts / 1000).toLocaleString()}, ${bytes(p.size)}`, p.cap < p.size && L(` (dont ${bytes(p.cap)} capturés)`, ` (${bytes(p.cap)} captured)`)), layers, hex);
    el.hidden = false; body.scrollTop = 0;
    if (small.matches) el.querySelector("button.icon").focus();
  }
  return { el, show, close };
}
