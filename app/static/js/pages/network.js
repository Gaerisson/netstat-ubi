import { h, icon, fill } from "../dom.js";
import { S, on, api, wanColor } from "../state.js";
import { L, num, rate, bytes, ago, date, country } from "../i18n.js";
import { gauge, lines, key, tip } from "../charts.js";
import { wanCard, seg, RANGES, PANELS, traffic } from "../panels.js";
import { WIDGETS } from "../widgets.js";

const gear = d => h("div.gearline", h("h3", d.name), h("span.st." + (d.up ? "ok" : "bad"), icon(d.up ? "check" : "warn"), d.up ? L("En ligne", "Online") : L("Hors ligne", "Offline")), h("p.n2", [d.model, d.ver && "v" + d.ver, d.uptime && L("allumé depuis ", "up for ") + ago(d.uptime)].filter(Boolean).join(", ")), d.update && h("span.tag", icon("up"), L("mise à jour disponible", "update available")));
const dl = rows => h("dl", rows.filter(r => r && r[1] != null && r[1] !== "").map(([k, v]) => [h("dt", k), h("dd", v)]));
const wan = w => h("div.wanx", wanCard(w), dl([[L("Opérateur", "Provider"), [w.org, w.asn && "AS" + w.asn].filter(Boolean).join(", ")], [L("Sortie estimée", "Estimated exit"), [w.city, w.country?.length === 2 ? country(w.country) : w.country].filter(Boolean).join(", ")], [L("Adresse publique", "Public address"), w.ip && h("details.ip", h("summary", L("Afficher", "Show")), w.ip)], [L("Prise", "Port"), [w.ifaces?.join(", "), w.media, w.speed && num(w.speed) + " Mbit/s"].filter(Boolean).join(", ")], w.mon?.length && [L("Sondes", "Probes"), h("ul.mon", w.mon.map(m => h("li", h("span", m.target), h("b", m.lat != null ? num(m.lat) + " ms" : "–"), m.avail != null && h("span.n2", num(m.avail, 1) + " %"))))], w.downtime > 0 && [L("Temps de coupure", "Downtime"), ago(w.downtime)], [L("Reçu", "Received"), bytes(w.rx)], [L("Envoyé", "Sent"), bytes(w.tx)], [L("Erreurs, paquets perdus", "Errors, dropped packets"), `${num(w.errors)}, ${num(w.dropped)}`], w.test && [L("Dernier test de débit", "Last speed test"), L(`${rate(w.test.down)} reçus, ${rate(w.test.up)} envoyés, ${num(w.test.ping)} ms, le ${date(w.test.t)}`, `${rate(w.test.down)} down, ${rate(w.test.up)} up, ${num(w.test.ping)} ms, on ${date(w.test.t)}`)]]));
const face = s => {
  const by = new Map(S.net.clients.filter(c => c.wired && c.sw === s.name).map(c => [c.port, c]));
  return h("article.gear" + (s.up ? "" : ".off"), gear(s), h("div.face", s.ports.map(p => { const c = by.get(p.i), sp = p.up ? p.speed >= 10000 ? "x10" : p.speed >= 2500 ? "x2" : p.speed >= 1000 ? "x1" : "x0" : "down"; return h("button.port." + sp + (p.errors > 100 ? ".err" : ""), { type: "button", "aria-label": `port ${p.i}`, onpointerenter: e => show(e, p, c), onpointerleave: tip.hide, onfocus: e => { const r = e.target.getBoundingClientRect(); show({ clientX: r.x, clientY: r.y }, p, c); }, onblur: tip.hide }, p.i, p.poe > 0 && icon("bolt")); })), h("p.facts.portkey", [["x10", "10 Gbit/s"], ["x2", "2,5 Gbit/s"], ["x1", "1 Gbit/s"], ["x0", "100 Mbit/s"], ["down", L("libre", "free")]].map(([k, n]) => h("span", h("i.port." + k), n))));
};
const show = (e, p, c) => tip.show(e, h("strong", p.name || "Port " + p.i), c && h("div", c.name || c.ip), h("div", p.up ? num(p.speed) + " Mbit/s" : L("Rien de branché", "Nothing plugged in")), p.up && h("div", L(`${rate(p.down)} reçus, ${rate(p.upl)} envoyés`, `${rate(p.down)} down, ${rate(p.upl)} up`)), p.poe > 0 && h("div", "PoE " + num(p.poe, 1) + " W"), p.errors > 0 && h("div", L("Erreurs : ", "Errors: ") + num(p.errors)));

export default function (root) {
  const wans = h("div.wanrow"), aps = h("div.pb"), apw = WIDGETS.aps.make(aps, null, {}), sws = h("div.gears"), gw = h("div"), lat = h("div.plot"), load = h("div.plot"), op = h("div.pb"), tr = h("div.pb"), sub = h("p.count");
  const c1 = lines(lat, 170), c2 = lines(load, 170), O = PANELS.opened.make(op);
  let s = 86400, timer, T, ids = "";
  const sec = (t, ...k) => h("section.panel.z-x", h("h2", t), k);
  const empty = h("p.empty", L("Ces informations viennent directement de votre passerelle UniFi. ", "This information comes straight from your UniFi gateway. "), h("a", { href: "#/settings/unifi" }, L("Relier la passerelle", "Connect the gateway"))), full = h("div.board");
  fill(full, sec(L("Accès Internet", "Internet connections"), wans), sec(L("Débit", "Traffic"), tr), h("section.panel.z-m", h("h2", L("Latence", "Latency")), h("div.phead", seg(RANGES(), s, v => { s = v; more(); })), lat), h("section.panel.z-m", h("h2", L("Passerelle", "Gateway")), gw, load), sec(L("Bornes Wi-Fi", "Wi-Fi access points"), aps), sec(L("Switchs", "Switches"), sws), h("section.panel.z-x", h("h2", PANELS.opened.name()), op));
  fill(root, h("header.head", h("h1", L("Réseau", "Network")), sub), empty, full);
  const draw = () => {
    const n = S.net, ok = !!(n?.gateway || n?.wans.length);
    empty.hidden = ok; full.hidden = !ok;
    if (!ok) return;
    const open = [...wans.querySelectorAll("details")].map(d => d.open);
    fill(sub, n.gateway && [n.gateway.model, n.gateway.ver && "v" + n.gateway.ver, n.gateway.uptime && L("allumée depuis ", "up for ") + ago(n.gateway.uptime)].filter(Boolean).join(", "));
    fill(wans, n.wans.map(wan)); wans.querySelectorAll("details").forEach((d, i) => { d.open = open[i]; });
    apw.draw();
    if (!sws.matches(":hover") && !sws.contains(document.activeElement)) fill(sws, n.switches.length ? n.switches.map(face) : h("p.empty", L("Aucun switch UniFi. Les autres marques se lisent en SNMP et apparaissent sur la page Topologie. ", "No UniFi switch. Other brands are read over SNMP and appear on the Topology page. "), h("a", { href: "#/settings/switches" }, L("Ajouter un commutateur", "Add a switch"))));
    if (n.gateway) fill(gw, h("div.gauges", gauge(L("Processeur", "Processor"), n.gateway.cpu, "%", 90), gauge(L("Mémoire", "Memory"), n.gateway.mem, "%", 92), n.gateway.temp != null && gauge(L("Température", "Temperature"), n.gateway.temp, "°C", 85, 110)), dl([[L("Mémoire installée", "Installed memory"), n.gateway.ram && bytes(n.gateway.ram)],
      [L("Charge sur 1, 5 et 15 min", "Load over 1, 5 and 15 min"), n.gateway.load?.map(v => num(v, 2)).join(" / ")], n.gateway.temps?.length > 1 && [L("Sondes de température", "Temperature probes"), n.gateway.temps.map(x => `${x.name} ${num(x.v)} °C`).join(", ")],
      ...(n.gateway.disks || []).map(x => [x.name || L("Stockage", "Storage"), L(`${bytes(x.used)} utilisés sur ${bytes(x.size)}`, `${bytes(x.used)} used of ${bytes(x.size)}`)])]));
    const w = n.wans.filter(x => x.up || x.ever), k = w.map(x => x.id + x.name).join();
    if (k !== ids) { ids = k; T?.stop(); T = traffic(tr, w, 200); more(); }
  };
  async function more() {
    clearTimeout(timer); timer = setTimeout(more, 60e3);
    const w = (S.net?.wans || []).filter(x => x.up || x.ever), to = Date.now() + S.skew;
    try {
      const d = await api(`series?k=${[...w.map(x => "lat:" + x.id), "cpu", "mem"].join()}&s=${s}&n=160`), at = { from: to - s * 1000, to };
      c1.set(w.map(x => ({ name: x.name, color: wanColor(x.id), ...d["lat:" + x.id] })), v => num(v) + " ms", { ...at, label: L("Latence", "Latency") });
      c2.set([{ name: L("Processeur", "Processor"), color: "var(--ac)", ...d.cpu }, { name: L("Mémoire", "Memory"), color: "var(--ink2)", dash: true, ...d.mem }], v => num(v) + " %", { ...at, label: L("Charge de la passerelle", "Gateway load") });
      if (!lat._k) { lat._k = 1; lat.after(h("p.legend", w.map(x => key(wanColor(x.id), x.name)))); load.after(h("p.legend", key("var(--ac)", L("Processeur", "Processor")), key("var(--ink2)", L("Mémoire (pointillés)", "Memory (dashed)")))); }
    } catch { /* nouvel essai dans une minute */ }
  }
  draw(); O.draw();
  const a = on("net conf", draw), b = on("slow", O.draw);
  return () => { a(); b(); clearTimeout(timer); T?.stop(); c1.stop(); c2.stop(); tip.hide(); };
}
