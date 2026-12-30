import { h, icon, fill, sync, text } from "../dom.js";
import { S, on } from "../state.js";
import { L, num, rate, speed, bytes, ago } from "../i18n.js";
import { device, sig } from "../table.js";
import { spark } from "../charts.js";
import { devIcon, typeName } from "../marks.js";
import { seg } from "../panels.js";
import { review } from "../unsure.js";
import { has } from "../doors.js";
import { badges, legend } from "../badges.js";
import { doors, state, watch } from "../opened.js";
import { rhythm, settings } from "../checks.js";
import { quick } from "../quick.js";

const ipn = ip => (ip || "").split(".").reduce((a, b) => a * 256 + +b, 0);
export default function (root) {
  let sort = localStorage.devSort || "rate", dir = +(localStorage.devDir || -1), kind = "all", q = "";
  const val = { name: c => (c.name || c.ip || "").toLowerCase(), ip: c => ipn(c.ip), link: c => c.wired ? "0" + c.sw + String(c.port).padStart(3, 0) : "1" + c.ap + c.ssid, sig: c => c.wired ? -200 : c.sig ?? -199, rate: c => (c.down || 0) + (c.upl || 0), rx: c => (c.rx || 0) + (c.tx || 0), up: c => c.uptime || 0, ports: c => doors(c.id)?.open.length ?? -1 };
  const cols = [["name", L("Appareil", "Device")], ["ip", "IP"], ["ports", L("Ports ouverts", "Open ports")], ["link", L("Raccordement", "Connection")], ["sig", L("Signal", "Signal")], ["rate", L("Débit", "Traffic")], ["rx", L("Reçu, envoyé", "Received, sent")], ["up", L("Depuis", "For")]];
  const hr = h("tr"), body = h("tbody"), count = h("p.count"), none = h("p.empty");
  const heads = () => fill(hr, [...cols.map(([k, n]) => h("th.d-" + k, { "aria-sort": k === sort ? dir > 0 ? "ascending" : "descending" : null }, h("button", { onclick: () => { dir = k === sort ? -dir : k === "name" || k === "ip" || k === "link" ? 1 : -1; sort = localStorage.devSort = k; localStorage.devDir = dir; heads(); draw(); } }, n))), h("th.d-act", h("span.sr", "Actions"))]);
  const make = c => {
    const e = h("tr", { tabindex: 0, onclick: () => device(c.ip || c.id), onkeydown: x => x.key === "Enter" && device(c.ip || c.id) }), td = k => { const t = h("td.d-" + k); e.append(t); return t; };
    const n = td("name"); e.n = h("span.n1"); e.o = h("span.n2"); e.f = h("span.flags"); e.i = h("span.di"); n.append(e.i, h("span.who", e.n, e.o), e.f);
    e.ip = td("ip"); e.po = td("ports"); e.l = td("link"); e.s = td("sig"); const r = td("rate"); e.sp = h("span.sp"); e.r = h("b"); r.append(e.r, e.sp); e.x = td("rx"); e.u = td("up"); e.a = td("act");
    return e;
  };
  const up = (e, c) => {
    if (e._ty !== c.type + c.on + c.dev + S.conf?.unifi?.images) { e._ty = c.type + c.on + c.dev + S.conf?.unifi?.images; fill(e.i, devIcon(c)); }
    text(e.n, c.name || c.ip || c.id); text(e.o, c.oui || ""); text(e.ip, c.ip || "–"); e.classList.toggle("off", c.on === false); e.classList.toggle("ask", !!c.ask);
    const f = `${c.hidden}${c.lan}${c.guest}${c.blocked}`; if (e._f !== f) { e._f = f; fill(e.f, c.lan && h("span.tag", icon("lock"), L("local", "local")), c.hidden && h("span.tag", icon("hide"), L("masqué", "hidden")), c.guest && h("span.tag", L("invité", "guest")), c.blocked && h("span.tag.bad", icon("stop"), L("bloqué", "blocked"))); }
    const l = c.wired ? `${c.sw || L("câble", "wired")}|${c.port ? "port " + c.port : ""}${c.link ? ", " + speed(c.link) : ""}` : `${c.ssid || "Wi-Fi"}|${[c.ap, c.band && c.band + " GHz", c.ch && L("canal ", "ch. ") + c.ch].filter(Boolean).join(", ")}`; if (e._l !== l) { e._l = l; const [a, b] = l.split("|"); fill(e.l, icon(c.wired ? "cable" : "wifi"), h("span.who", h("span.n1", a), h("span.n2", b))); }
    if (e._s !== c.sig) { e._s = c.sig; fill(e.s, !c.wired && [sig(c.sig), h("span.n2", (c.sig ?? "–") + " dBm")]); }
    const o = doors(c.id), k = o ? [c.ip, o.open, "n", o.new].join() : "";
    if (e._o !== k) { e._o = k; fill(e.po, !o ? h("span.n2", { title: L("Pas encore vérifié", "Not checked yet") }, "–") : o.open.length ? badges(o.open, { ip: c.ip, fresh: o.new, max: 6 }) : h("span.n2", L("aucun", "none"))); }
    const a = `${c.ip}${c.on}${c.blocked}${S.conf?.actions?.enabled}`; if (e._a !== a) { e._a = a; fill(e.a, quick(c, () => seen.now())); }
    spark(e.sp, S.hist.get(c.id) || []); text(e.r, rate(c.down)); text(e.x, `${bytes(c.rx)}, ${bytes(c.tx)}`); text(e.u, c.on === false ? L("absent", "away") : ago(c.uptime));
  };
  const doubts = review(device);
  const draw = () => {
    doubts.draw();
    const all = S.net?.clients || [], vis = all.filter(c => !c.hidden), l = all.filter(c => (kind === "hidden" ? c.hidden : !c.hidden) && (kind !== "wifi" || !c.wired) && (kind !== "wired" || c.wired) && (kind !== "lan" || c.lan) && (kind !== "ask" || c.ask) && (!q || [c.name, c.ip, c.id, c.oui, c.ssid, c.ap, c.sw, c.net].join(" ").toLowerCase().includes(q) || has(doors(c.id)?.open, q)));
    l.sort((a, b) => { const x = val[sort](a), y = val[sort](b); return (x < y ? -1 : x > y ? 1 : 0) * dir || (a.id < b.id ? -1 : 1); });
    text(count, L(`${num(vis.length)} appareils, ${num(vis.filter(c => !c.wired).length)} en Wi-Fi, ${num(vis.filter(c => c.wired).length)} par câble`, `${num(vis.length)} devices, ${num(vis.filter(c => !c.wired).length)} on Wi-Fi, ${num(vis.filter(c => c.wired).length)} wired`));
    const key = l.flatMap(c => doors(c.id)?.open || []); if (box._k !== String(key)) { box._k = String(key); fill(box, legend(key)); }
    const r = state(); text(auto.lastChild, r?.on ? r.total ? L(`Vérification : ${r.done} sur ${r.total}`, `Checking: ${r.done} of ${r.total}`) : L("Vérification…", "Checking…") : L("Vérification des ports", "Port checks")); auto.title = r?.nets.length ? rhythm(r) : L("Aucun réseau choisi", "No network chosen");
    sync(body, l, c => c.id, make, up);
    none.hidden = !!l.length;
    if (!l.length) fill(none, all.length ? L("Aucun appareil ici.", "No device here.") : [L("La liste vient de votre passerelle UniFi. ", "The list comes from your UniFi gateway. "), h("a", { href: "#/settings/unifi" }, L("Relier la passerelle", "Connect the gateway"))]);
  };
  const s = h("input.search", { type: "search", id: "q", placeholder: L("Nom, adresse, fabricant, borne, port", "Name, address, vendor, access point, port"), "aria-label": L("Rechercher", "Search"), oninput: () => { q = s.value.trim().toLowerCase(); draw(); } });
  const box = h("div"), auto = h("button", { type: "button", onclick: () => settings(() => seen.now()) }, icon("security"), h("span"));
  heads();
  fill(root, h("header.head", h("h1", L("Appareils", "Devices")), count), h("div.tools", s, seg([["all", L("Tous", "All")], ["wifi", "Wi-Fi"], ["wired", L("Câble", "Wired")], ["lan", L("Local seulement", "Local only")], ["ask", L("Type à confirmer", "Type to confirm")], ["hidden", L("Masqués", "Hidden")]], kind, v => { kind = v; draw(); }), auto), doubts.box, h("section.panel.evbox", box, h("div.tw", h("table.dv", h("thead", hr), body)), none));
  const seen = watch(draw), drop = on("net conf", draw);
  draw();
  return () => { drop(); seen.stop(); };
}
