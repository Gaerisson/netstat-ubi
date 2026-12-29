import { h, icon, fill } from "../dom.js";
import { S, on, api } from "../state.js";
import { L, num } from "../i18n.js";
import { lines, key, tip } from "../charts.js";
import { seg, RANGES } from "../panels.js";
import { WIDGETS } from "../widgets.js";
import { device } from "../table.js";
import { audit } from "../wifi-audit.js";
import { share } from "../wifi-qr.js";

const COLOR = { "2.4": "var(--w2)", "5": "var(--w1)", "6": "var(--ink2)" };
const many = l => l.length < 2 ? l.join("") : l.slice(0, -1).join(", ") + L(" et ", " and ") + l.at(-1);
/** Constat, puis ce qu'il y a à faire : deux phrases, sans renvoyer à une notice. */
const SAY = {
  down: f => [L(`${f.ap} ne répond plus`, `${f.ap} no longer answers`), L("Vérifiez son câble et l'alimentation du port, puis redémarrez-la depuis UniFi.", "Check its cable and the port's power, then restart it from UniFi.")],
  channel: f => [L(`${f.ap} émet sur le canal ${f.ch} en 2,4 GHz`, `${f.ap} uses channel ${f.ch} on 2.4 GHz`), L("Seuls les canaux 1, 6 et 11 ne se recouvrent pas. Choisissez l'un des trois.", "Only channels 1, 6 and 11 do not overlap. Pick one of the three.")],
  width: f => [L(`${f.ap} occupe ${f.v} MHz en 2,4 GHz`, `${f.ap} takes ${f.v} MHz on 2.4 GHz`), L("Cette bande est trop étroite pour cela. Repassez à 20 MHz pour moins gêner et être moins gêné.", "The band is too narrow for that. Go back to 20 MHz to cause and suffer less interference.")],
  power: f => [L(`${f.ap} émet fort en 2,4 GHz (${f.v} dBm)`, `${f.ap} transmits loudly on 2.4 GHz (${f.v} dBm)`), L("Avec plusieurs bornes, une puissance moyenne aide les appareils à passer sur la plus proche.", "With several access points, medium power helps devices move to the nearest one.")],
  busy: f => [L(`Canal occupé à ${num(f.v)} % sur ${f.ap} (${f.band} GHz)`, `Channel ${num(f.v)}% busy on ${f.ap} (${f.band} GHz)`), L("Déplacez les appareils compatibles vers une bande plus haute, ou changez de canal.", "Move compatible devices to a higher band, or change channel.")],
  interf: f => [L(`${num(f.v)} % d'interférences sur ${f.ap} (${f.band} GHz)`, `${num(f.v)}% interference on ${f.ap} (${f.band} GHz)`), L("Des émetteurs voisins utilisent ce canal. Un autre canal devrait être plus calme.", "Neighbouring transmitters use this channel. Another one should be quieter.")],
  retry: f => [L(`${num(f.v)} % de réémissions sur ${f.ap} (${f.band} GHz)`, `${num(f.v)}% retries on ${f.ap} (${f.band} GHz)`), L("Le signal passe mal : obstacles, distance ou canal encombré.", "The signal gets through poorly: obstacles, distance or a crowded channel.")],
  cable: f => [L(`${f.ap} est reliée à ${num(f.v)} Mbit/s seulement`, `${f.ap} is linked at only ${num(f.v)} Mbit/s`), L("Le câble ou la prise limite tout son Wi-Fi. Essayez un autre câble, puis un autre port.", "The cable or socket limits all its Wi-Fi. Try another cable, then another port.")],
  update: f => [L(`Mise à jour disponible pour ${f.ap}`, `Update available for ${f.ap}`), L("Installez-la depuis UniFi à un moment calme : la borne redémarre.", "Install it from UniFi at a quiet time: the access point restarts.")],
  same: f => [L(`${many(f.with)} partagent le canal ${f.ch} en ${f.band} GHz`, `${many(f.with)} share channel ${f.ch} on ${f.band} GHz`), L("Elles parlent chacune leur tour. Donnez-leur des canaux différents si elles s'entendent.", "They take turns to speak. Give them different channels if they can hear each other.")],
  weak: f => [L(`${f.dev} capte mal ${f.ap} (${f.v} dBm)`, `${f.dev} has a poor signal from ${f.ap} (${f.v} dBm)`), L("Rapprochez l'appareil ou la borne. Un appareil faible ralentit aussi les autres.", "Bring the device or the access point closer. A weak device also slows down the others.")],
};
const SEV = { bad: () => L("À corriger", "Fix"), warn: () => L("À surveiller", "Watch"), info: () => L("Conseil", "Advice") };
const METRICS = () => [["apu", L("Occupation", "Airtime use")], ["api", L("Interférences", "Interference")], ["apr", L("Réémissions", "Retries")], ["apn", L("Appareils", "Devices")]];

export default function (root) {
  const sub = h("p.count"), list = h("ul.wfind"), cards = h("div.pb"), apw = WIDGETS.aps.make(cards, null, {}), plots = h("div.wplots"), charts = new Map();
  let s = 86400, m = "apu", timer, ids = "", sig = "", dead = false;
  const sec = (t, ...k) => h("section.panel.z-x", h("h2", t), k);
  const graphs = sec(L("Dans le temps", "Over time"), h("div.phead", seg(METRICS(), m, v => { m = v; more(); }), seg(RANGES(), s, v => { s = v; more(); })), plots, h("p.legend", Object.entries(COLOR).map(([b, c]) => key(c, b + " GHz" + (b === "6" ? L(" (pointillés)", " (dashed)") : "")))));
  fill(root, h("header.head", h("h1", "Wi-Fi"), sub), h("div.board", sec(L("Audit", "Audit"), list), sec(L("Bornes", "Access points"), cards), graphs, share()));
  const draw = () => {
    const aps = S.net?.aps || [], found = audit(aps, S.net?.clients || []), k = JSON.stringify(found);
    apw.draw(); graphs.hidden = !aps.some(a => a.radios.length);
    const n = aps.reduce((a, x) => a + (x.n || 0), 0);
    fill(sub, aps.length ? L(`${num(aps.length)} borne(s), ${num(n)} appareil(s) en Wi-Fi`, `${num(aps.length)} access point(s), ${num(n)} device(s) on Wi-Fi`) : "");
    if (k !== sig || !list.firstChild) {
      sig = k;
      fill(list, !aps.length ? h("li.none", L("Rien à examiner tant qu'aucune borne n'est connue.", "Nothing to check until an access point is known.")) : !found.length ? h("li.none", icon("check"), L("Aucun défaut relevé sur les canaux, les liens et les signaux.", "No fault found in channels, links and signals."))
        : found.map(f => { const [t, todo] = SAY[f.k](f); return h("li." + f.sev, h("span.st." + (f.sev === "info" ? "idle" : f.sev), icon(f.sev === "info" ? "info" : "warn"), SEV[f.sev]()), h("div", f.ip ? h("button.lk", { type: "button", onclick: () => device(f.ip) }, t) : h("b", t), h("p", todo))); }));
    }
    const w = aps.map(a => a.id + a.name + a.radios.map(r => r.band)).join();
    if (w !== ids) { ids = w; build(aps.filter(a => a.radios.length)); more(); }
  };
  function build(aps) {
    charts.forEach(c => c.stop()); charts.clear();
    fill(plots, aps.map(a => { const p = h("div.plot"); charts.set(a.id, lines(p, 150)); return h("figure", h("figcaption", a.name), p); }));
  }
  async function more() {
    clearTimeout(timer); if (dead) return;
    timer = setTimeout(more, 60e3);
    const aps = (S.net?.aps || []).filter(a => charts.has(a.id)), want = m, span = s;
    if (!aps.length) return;
    const keys = aps.flatMap(a => want === "apn" ? ["apn:" + a.id] : a.radios.map(r => `${want}:${a.id}:${r.band}`)), got = {};
    try {
      // Le serveur rend seize courbes au plus par demande.
      for (let i = 0; i < keys.length; i += 16) Object.assign(got, await api(`series?k=${keys.slice(i, i + 16).join()}&s=${span}&n=160`));
      if (dead || want !== m || span !== s) return;
      const to = Date.now() + S.skew, name = METRICS().find(x => x[0] === want)[1];
      for (const a of aps) charts.get(a.id)?.set(want === "apn" ? [{ name, color: "var(--ac)", ...got["apn:" + a.id] }] : a.radios.map(r => ({ name: r.band + " GHz", color: COLOR[r.band] || "var(--ink3)", dash: r.band === "6", ...got[`${want}:${a.id}:${r.band}`] })), v => want === "apn" ? num(v) : num(v) + " %", { from: to - span * 1000, to, label: a.name + ", " + name });
    } catch { /* nouvel essai dans une minute */ }
  }
  draw();
  const off = on("net conf", draw);
  return () => { dead = true; off(); clearTimeout(timer); charts.forEach(c => c.stop()); tip.hide(); };
}
