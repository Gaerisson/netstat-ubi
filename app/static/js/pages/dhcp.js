import { h, icon, fill, text, dialog } from "../dom.js";
import { S } from "../state.js";
import { L, num, fault } from "../i18n.js";
import { devIcon } from "../marks.js";
import { device } from "../table.js";
import { A, page, plan, run, guard } from "../actions.js";
import { ranges, state } from "../addressing.js";
import { grid } from "../cells.js";
import { badges, legend } from "../badges.js";
import { doors, watch } from "../opened.js";
import { quick } from "../quick.js";
import { sortable } from "../sortable.js";

const low = v => String(v || "").toLowerCase(), whole = ip => String(ip || "").split(".").reduce((n, x) => n * 256 + +x, 0);
const client = mac => S.net?.clients.find(c => low(c.id) === low(mac));

/** Fenêtre de réservation, aussi ouverte depuis la fiche d'un appareil. */
export async function reserve(mac, name, ip, free = [], want = "") {
  if (!await guard()) return false;
  if (!free.length) free = (A.d?.dhcp?.nets || []).filter(n => n.rows.some(r => low(r.mac) === low(mac))).flatMap(n => n.free);
  const now = (A.d?.dhcp?.nets || []).flatMap(n => n.rows).find(r => low(r.mac) === low(mac)), had = now?.fixed || "";
  return new Promise(ok => {
    let won = false;
    const e = h("input", { value: want || had || ip || free[0] || "", required: true, inputmode: "decimal", maxlength: 15, spellcheck: "false", autocomplete: "off" }), err = h("p.err", { role: "alert" });
    const d = dialog(L("Adresse réservée", "Reserved address"), h("form.set", { onsubmit: async ev => { ev.preventDefault(); text(err, ""); try { won = await plan("dhcp.set", { mac, ip: e.value.trim() }); if (won) d.close(); } catch (x) { text(err, fault(x.code, x.by)); e.focus(); } } },
      h("p", h("b", name || mac), h("br"), L("L'appareil recevra toujours cette adresse.", "The device will always get this address.")), h("label.fld", h("span", L("Adresse IP", "IP address")), e),
      free.length > 0 && h("div.fld", h("span", L("Adresses libres", "Free addresses")), h("div.chips", free.slice(0, 8).map(x => h("button", { type: "button", onclick: () => { e.value = x; e.focus(); } }, x)))), err,
      h("div.acts", h("button.pri", { type: "submit" }, L("Voir l'aperçu", "Preview")), had && h("button", { type: "button", onclick: async () => { won = await run("dhcp.free", { mac }); if (won) d.close(); } }, L("Libérer la réservation", "Release the reservation")))));
    d.done = () => ok(won); e.select();
  });
}

const STATE = { net: () => L("Adresse du réseau, non attribuable", "Network address, cannot be assigned"), gw: () => L("Passerelle", "Gateway"), fixed: () => L("Réservée", "Reserved"), lease: () => L("Automatique", "Automatic"), free: () => L("Libre", "Free") };

/** Une case par adresse : la teinte dit la zone du plan, le remplissage ce que porte l'adresse. */
function map(n) {
  const g = grid(n); if (!g.blocks.length) return false;
  const say = c => [c.ip, c.who.map(r => r.name || r.mac).join(", "), STATE[c.st](), c.who.length > 0 && !c.on && L("hors ligne", "offline"), c.out && L("hors plan", "off plan"), n.ranges[c.zone]?.name, c.st === "free" && c.auto && L("distribuée par le DHCP", "handed out by DHCP")].filter(Boolean).join(", ");
  const cell = c => { const r = c.who[0], cls = "." + c.st + (c.on ? ".on" : "") + (c.out ? ".out" : "") + (c.zone >= 0 ? c.zone < 8 ? ".z" + c.zone : ".zx" : "") + (c.auto ? ".au" : ""), last = c.ip.split(".")[3];
    return r ? h("button" + cls, { type: "button", title: say(c), "aria-label": say(c), "data-z": c.zone, onclick: () => device(r.ip || r.mac, { id: r.mac, name: r.name, ip: c.ip, fixed: !!r.fixed, on: r.online, net: n.name }) }, last) : h("i" + cls, { title: say(c), "data-z": c.zone }, last); };
  return h("div.amap", g.blocks.map(b => h("div", g.blocks.length > 1 && h("p.num", b.from.replace(/\d+$/, "x")), h("div.agrid", { role: "group", "aria-label": L("Adresses de ", "Addresses of ") + n.name }, b.cells.map(cell)))),
    h("ul.alg", h("li.on", L("Connecté", "Connected")), h("li.of", L("Hors ligne", "Offline")), h("li.fx", L("Réservée", "Reserved")), h("li.ou", L("Hors plan", "Off plan")), n.on && h("li.au", L("Distribuée par le DHCP", "Handed out by DHCP")), h("li.fr", L("Libre", "Free"))),
    g.more > 0 && h("p.about", L(`${num(g.more)} bloc(s) de 256 adresses sans rien à montrer.`, `${num(g.more)} block(s) of 256 addresses with nothing to show.`)),
    g.off.length > 0 && h("p.about", L("Hors de ce réseau : ", "Outside this network: ") + g.off.map(r => `${r.name || r.mac} (${r.ip || r.fixed})`).join(", ")));
}

export default function (root, q) {
  let find = q.get("q") || "", only = "all", was = "", cut = new Set(), eye = null, seen = false;
  const nets = h("div.dnets"), warn = h("div"), shut = h("div"), search = h("input", { type: "search", value: find, placeholder: L("Nom, adresse ou MAC", "Name, address or MAC"), "aria-label": L("Chercher un appareil", "Find a device"), oninput: () => { find = search.value; was = ""; draw(A.d); } });
  const kind = h("select", { "aria-label": L("Afficher", "Show"), onchange: () => { only = kind.value; was = ""; draw(A.d); } }, [["all", L("Tous les appareils", "All devices")], ["fixed", L("Réservations", "Reservations")], ["auto", L("Baux automatiques", "Automatic leases")], ["off", L("Hors ligne", "Offline")], ["out", L("Hors plan", "Out of plan")], ["ask", L("À confirmer dans le plan", "To confirm in the plan")]].map(([k, t]) => h("option", { value: k }, t)));
  const keep = r => (only === "all" || (only === "out" || only === "ask" ? r.plan?.st === only : only === "fixed" ? r.fixed : only === "auto" ? !r.fixed : !r.online)) && (!find || low([r.name, r.ip, r.fixed, r.mac].join(" ")).includes(low(find.trim())));
  const opened = r => { const o = doors(r.mac); return !o ? h("span.n2", { title: L("Pas encore vérifié", "Not checked yet") }, "–") : o.open.length ? badges(o.open, { ip: r.ip, fresh: o.new, max: 4 }) : h("span.n2", L("aucun", "none")); };
  const line = (r, n) => { const c = client(r.mac), ip = r.fixed || r.ip, moved = r.fixed && r.ip && r.fixed !== r.ip; return h("tr" + (r.online ? "" : ".offl"),
    h("td", h("button.lk.dwho", { type: "button", onclick: () => device(r.ip || r.mac, { id: r.mac, name: r.name, ip, fixed: !!r.fixed, on: r.online, net: n.name }) }, devIcon(c, true), h("span", h("b", r.name || r.mac), h("small", r.mac)))),
    h("td", { "data-v": ip || "" }, h("b.num", ip || "–"), moved && h("small", L("actuellement ", "currently ") + r.ip)), h("td", h("span.pill" + (r.fixed ? ".fx" : ".us"), r.fixed ? L("Réservée", "Reserved") : L("Automatique", "Automatic"))), h("td", cut.has(r.mac) ? h("span.pill.no", L("Bloqué", "Blocked")) : r.online ? L("Connecté", "Online") : L("Hors ligne", "Offline")), n.ranges.length > 0 && h("td", state(r, n, to => reserve(r.mac, r.name, ip, n.ranges.find(x => x.id === r.plan.to)?.free, to))),
    seen && h("td.d-ports", { "data-v": doors(r.mac)?.open.length ?? -1 }, opened(r)),
    h("td.do", quick({ id: r.mac, ip: r.ip || ip, on: r.online, blocked: cut.has(r.mac) }, () => eye?.now()), h("button", { type: "button", onclick: () => reserve(r.mac, r.name, ip, n.free) }, r.fixed ? L("Modifier", "Edit") : L("Réserver", "Reserve")))); };
  function draw(d) {
    const x = d?.dhcp, known = (x?.nets || []).flatMap(n => n.rows).map(r => doors(r.mac)), sig = JSON.stringify([x, known]); if (!x) { if (d) fill(nets); else fill(nets, h("p.empty", L("Lecture de la passerelle…", "Reading the gateway…"))); was = ""; return; } if (sig === was) return; was = sig; seen = known.some(Boolean); cut = new Set(x.blocked.map(b => b.mac));
    fill(warn, x.conflicts.length > 0 && h("div.panel.clash", h("h2", icon("warn"), L("Conflits d'adresses", "Address conflicts")), h("ul", x.conflicts.map(c => h("li", h("b.num", c.ip), h("span", c.why === "twice" ? L("utilisée en même temps par plusieurs appareils : ", "used by several devices at once: ") : c.why === "both" ? L("réservée à plusieurs appareils : ", "reserved for several devices: ") : c.why === "gear" ? L("celle d'un équipement UniFi, prise ou réservée par un autre appareil : ", "that of a UniFi device, taken or reserved by another device: ") : c.why === "gateway" ? L("celle de la passerelle, prise ou réservée par : ", "the gateway's own, taken or reserved by: ") : L("réservée à un appareil, utilisée par un autre : ", "reserved for one device, used by another: "), c.macs.map(m => client(m)?.name || m).join(", ")))))));
    fill(shut, x.blocked.length > 0 && h("section.panel.shut", h("h2", icon("stop"), L("Appareils bloqués", "Blocked devices")), h("p.about", L("Ils n'ont plus accès au réseau.", "They no longer have network access.")),
      h("ul", x.blocked.map(b => h("li", h("span", h("b", b.name || b.mac), h("small.num", b.mac)), h("button", { type: "button", onclick: () => run("unblock", { mac: b.mac }) }, L("Débloquer", "Unblock")))))));
    const top = scrollY;
    fill(nets, legend(known.flatMap(o => o?.open || [])), x.nets.map(n => { const rows = n.rows.filter(keep).sort((a, b) => whole(a.fixed || a.ip) - whole(b.fixed || b.ip)), pct = n.size ? n.used / n.size * 100 : 0; return h("section.panel",
      h("header.nhead", h("h2", n.name), h("span.count", [n.subnet, n.vlan && "VLAN " + n.vlan, L("passerelle ", "gateway ") + n.gw].filter(Boolean).join(", "))),
      n.on ? h("dl.nfacts", [[L("Adresses de la plage", "Addresses in the range"), num(n.size)], [L("Utilisées", "In use"), `${num(n.used)} (${num(pct)} %)`], [L("Réservées", "Reserved"), num(n.fixed)], [L("Libres", "Free"), num(n.left)], [L("Durée du bail", "Lease time"), n.lease ? num(n.lease / 3600, n.lease % 3600 ? 1 : 0) + " h" : "–"]].map(([k, v]) => h("div" + (pct > 90 && k === L("Libres", "Free") ? ".low" : ""), h("dt", k), h("dd", v))))
        : h("p.about", L("Le service DHCP de la passerelle est éteint sur ce réseau.", "The gateway's DHCP service is off on this network.")),
      map(n), ranges(n), rows.length ? h("div.tw", sortable("dhcp" + n.id, h("table.dh", h("thead", h("tr", [L("Appareil", "Device"), L("Adresse", "Address"), L("Attribution", "Assignment"), L("État", "State"), n.ranges.length > 0 && L("Plan", "Plan"), seen && L("Ports ouverts", "Open ports"), ""].filter(t => t !== false).map(t => h("th", t)))), h("tbody", rows.map(r => line(r, n)))))) : h("p.empty", n.rows.length ? L("Aucun appareil ne correspond.", "No matching device.") : L("Aucun appareil sur ce réseau.", "No device on this network."))); }));
    if (scrollY !== top) scrollTo(0, top);
  }
  eye = watch(() => draw(A.d));
  const end = page(root, L("Adresses et DHCP", "Addresses and DHCP"), h("div.afilt", search, kind), h("div.dnets", warn, shut, nets), draw, ["dhcp", "name", "block", "unblock"]);
  return () => { eye.stop(); end(); };
}
