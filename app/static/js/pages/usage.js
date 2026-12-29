import { h, icon, fill, text } from "../dom.js";
import { on } from "../state.js";
import { L, bytes } from "../i18n.js";
import { seg, RANGES } from "../panels.js";
import { roll } from "../canvas.js";
import { device } from "../table.js";
import * as U from "../usage.js";

export default function (root) {
  let span = +(localStorage.useSpan || 86400), stop = false;
  const go = f => { location.hash = "#/live?" + new URLSearchParams({ ...f, since: span }); };
  const down = h("b"), up = h("b"), sum = h("b"), note = h("p.hint"), rank = h("div"), plot = h("div.plot"), apps = h("div"), an = h("p.hint"), talk = h("div"), land = h("div"), dest = h("div"), dn = h("p.hint"), tn = h("p.hint"), ln = h("p.hint");
  const R = U.ranking(rank, { open: device }), G = U.curve(plot), P = (z, name, ...k) => h("section.panel." + z, h("h2", name), k);
  const load = async () => {
    const s = span;
    try {
      const d = await U.usage(s); if (stop || s !== span) return;
      roll(down, d.total[0], bytes); roll(up, d.total[1], bytes); roll(sum, d.total[0] + d.total[1], bytes); text(note, U.from(d.since, s));
      R.set(d); G.set(d.series); U.apps(apps, an, d, { go: app => go({ app }) }); U.talks(talk, d.types, { go: type => go({ type }) }); U.countries(land, d.countries, { go: (cc, s) => go({ cc, s }) }); U.dests(dest, d.dests, { go: dst => go({ dst }) });
      an.append(" " + U.begun(d, s, "a")); text(tn, U.begun(d, s, "y")); text(ln, U.begun(d, s, "c")); text(dn, U.begun(d, s, "d"));
    } catch (e) { if (!stop) { console.error(e); text(note, L("Consommation indisponible pour l'instant. Nouvel essai dans 30 secondes.", "Usage unavailable right now. Trying again in 30 seconds.")); } }
  };
  fill(root, h("header.head", h("h1", L("Consommation", "Usage")), h("span.grow"), seg(RANGES(), span, v => { span = localStorage.useSpan = +v; load(); })),
    h("div.sums", h("div", h("span", L("Total", "Total")), sum), h("div", h("i", { css: { background: U.RX } }), h("span", L("Reçu", "Received")), down), h("div", h("i", { css: { background: U.TX } }), h("span", L("Envoyé", "Sent")), up), note),
    h("p.hint", L("Ces volumes comptent aussi les échanges à l'intérieur du réseau : ils dépassent donc le chiffre Internet affiché par UniFi.", "These volumes also count traffic inside the network, so they exceed the Internet figure shown by UniFi.")),
    h("div.board", P("z-x", L("Gros consommateurs", "Top devices"), rank), P("z-x", L("Volumes dans le temps", "Volumes over time"), U.legend(), plot),
      P("z-m", L("Applications", "Apps"), apps, an), P("z-m", L("Types de communication", "Kinds of traffic"), talk, tn), P("z-x.pair", L("Destinations les plus contactées", "Most contacted destinations"), dest, dn), P("z-x.pair", L("Pays contactés et entrants", "Countries, out and in"), land, ln)));
  load();
  const t = setInterval(load, 30e3), off = on("net", R.live);
  return () => { stop = true; clearInterval(t); off(); G.stop(); };
}
