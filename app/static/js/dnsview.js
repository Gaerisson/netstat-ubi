// Temps de réponse DNS : le calcul de la valeur affichée sur la carte, étape par étape, avec les vrais chiffres.
import { h, icon, fill } from "./dom.js";
import { S } from "./state.js";
import { L, num, hm } from "./i18n.js";

const ms = v => v == null ? "–" : num(v, v < 1 ? 2 : v < 10 ? 1 : 0) + " ms";
const pct = (a, b) => num(100 * a / b, a && a / b < .1 ? 1 : 0) + " %";
const COLOR = { cache: "var(--ok)", block: "var(--no)", own: "var(--w2)", up: "var(--dns)", any: "var(--ink3)" };
const KIND = () => ({
  cache: [L("Déjà en mémoire", "Already in memory"), L("AdGuard connaît la réponse et la redonne aussitôt.", "AdGuard knows the answer and gives it straight back.")],
  block: [L("Bloquées", "Blocked"), L("Refusées sur place, sans rien demander dehors.", "Refused on the spot, without asking outside.")],
  own: [L("Répondues par AdGuard", "Answered by AdGuard"), L("Noms locaux et réécritures.", "Local names and rewrites.")],
  up: [L("Demandées à un serveur extérieur", "Asked to an outside server"), L("AdGuard attend la réponse : c'est ici que le temps se perd.", "AdGuard waits for the reply: this is where time goes.")],
  any: [L("Origine non précisée", "Origin not given"), L("Cette version d'AdGuard ne dit pas d'où vient la réponse.", "This AdGuard version does not say where the answer came from.")],
});
const MODE = () => ({ load_balance: L("répartition entre les serveurs", "load balancing"), parallel: L("tous en même temps, le premier gagne", "all at once, first one wins"), fastest_addr: L("adresse la plus rapide (plus lent à répondre)", "fastest address (slower to answer)") });
const yes = v => v == null ? "–" : v ? L("oui", "yes") : L("non", "no");

/** Phrases tirées des chiffres eux-mêmes, de la plus utile à la moins utile. */
export function verdict(d) {
  const out = [], k = d.kinds, up = k.up, near = (k.cache?.[0] || 0) + (k.block?.[0] || 0) + (k.own?.[0] || 0), a = d.about;
  if (up && d.sum > 0) {
    const share = up[0] / d.n, part = up[1] / d.sum, mean = up[1] / up[0];
    if (part > .5) out.push(L(`Les demandes envoyées à un serveur extérieur font ${pct(up[1], d.sum)} du temps total, pour ${pct(up[0], d.n)} des demandes. Elles prennent ${ms(mean)} en moyenne.`, `Queries sent to an outside server make up ${pct(up[1], d.sum)} of the total time, for ${pct(up[0], d.n)} of the queries. They take ${ms(mean)} on average.`));
    if (share < .1 && near) out.push(L(`${pct(near, d.n)} des réponses sont données sur place : c'est ce qui rend la moyenne si basse.`, `${pct(near, d.n)} of the answers are given on the spot: that is what keeps the average so low.`));
    else if (share > .4 && a.cache) out.push(L("Peu de réponses viennent de la mémoire. Une mémoire plus grande ou une durée de vie minimale plus longue dans AdGuard ferait baisser la moyenne.", "Few answers come from memory. A larger cache or a longer minimum TTL in AdGuard would lower the average."));
    if (mean > 60) out.push(L("Le serveur extérieur répond lentement. Un autre serveur, plus proche, peut faire baisser ce temps.", "The outside server answers slowly. Another one, closer to you, may lower this time."));
  }
  if (a.cache === false) out.push(L("La mémoire d'AdGuard est coupée : chaque demande repart vers le serveur extérieur.", "AdGuard's cache is off: every query goes to the outside server."));
  if (d.ms > 3 * Math.max(d.med, .1)) out.push(L(`La moitié des réponses arrive en moins de ${ms(d.med)}. Quelques réponses lentes tirent la moyenne vers le haut.`, `Half of the answers come in under ${ms(d.med)}. A few slow ones pull the average up.`));
  if (d.reach != null && d.ms > d.reach * 2) out.push(L(`Le réseau n'est pas en cause : joindre AdGuard prend ${ms(d.reach)}.`, `The network is not the cause: reaching AdGuard takes ${ms(d.reach)}.`));
  return out;
}

const table = (heads, rows) => h("div.tw", h("table.dnst", h("thead", h("tr", heads.map((t, i) => h("th" + (i ? ".r" : ""), { scope: "col" }, t)))), h("tbody", rows.map(r => h("tr", r.map((c, i) => h("td" + (i ? ".r" : ""), c)))))));
const block = (t, hint, ...kids) => h("section.dnsb", h("h3", t), hint && h("p.hint", hint), kids);
const stat = (v, t, sub) => h("div", h("b", v), h("span", t), sub && h("small", sub));

export function dnsview(box, d) {
  if (!d.on) return fill(box, h("p.empty", L("Reliez AdGuard Home dans les réglages pour voir ce calcul.", "Connect AdGuard Home in the settings to see this calculation.")));
  const intro = h("p.dnsi", L("Ce n'est pas un ping. C'est le temps qu'AdGuard met à traiter une demande, attente du serveur extérieur comprise, en moyenne sur les 15 dernières minutes.", "This is not a ping. It is the time AdGuard takes to handle a query, including the wait for the outside server, averaged over the last 15 minutes."));
  if (!d.n) return fill(box, intro, h("p.empty", L("Aucune demande DNS lue depuis le démarrage. Revenez dans une minute.", "No DNS query read since start. Come back in a minute.")));
  const K = KIND(), a = d.about, name = ip => S.net?.clients?.find(c => c.ip === ip)?.name || ip, order = ["cache", "block", "own", "up", "any"].filter(k => d.kinds[k]), top = Math.max(...d.hist.map(x => x[1])), tips = verdict(d);
  const range = i => { const lo = i ? d.hist[i - 1][0] : 0, hi = d.hist[i][0]; return hi == null ? L(`${lo} ms et plus`, `${lo} ms and over`) : i ? L(`${lo} à ${hi} ms`, `${lo} to ${hi} ms`) : L(`moins de ${hi} ms`, `under ${hi} ms`); };
  const bar = k => h("i", { css: { "--w": d.kinds[k][1] / (d.sum || 1) * 100 + "%", "--c": COLOR[k] }, title: K[k][0] });
  fill(box, intro,
    h("div.dnsk", stat(ms(d.ms), L("moyenne, affichée sur la carte", "average, shown on the map")), stat(ms(d.med), L("médiane", "median"), L("la moitié des réponses est plus rapide", "half of the answers are faster")),
      stat(ms(d.reach), L("aller-retour réseau vers AdGuard", "network round trip to AdGuard"), L("l'équivalent de votre ping", "what your ping measures"))),
    h("p.dnsf", L("Le calcul : ", "The calculation: "), h("b", `${num(d.sum, 0)} ms`), L(" au total, divisés par ", " in total, divided by "), h("b", num(d.n)), L(" demandes, donnent ", " queries, make "), h("b", ms(d.ms)), "."),
    tips.length && block(L("Pourquoi cette valeur", "Why this value"), null, h("ul.dnsv", tips.map(t => h("li", icon("info"), h("span", t))))),
    block(L("Où part le temps", "Where the time goes"), L("Part de chaque type de réponse dans le temps total.", "Share of each kind of answer in the total time."), h("div.dnsm", { "aria-hidden": "true" }, order.map(bar)),
      table([L("Réponses", "Answers"), L("Demandes", "Queries"), L("Moyenne", "Average"), L("Temps total", "Total time")], order.map(k => { const [n, t] = d.kinds[k]; return [h("span.dnsn", h("i", { css: { "--c": COLOR[k] } }), h("span", h("b", K[k][0]), h("small", K[k][1]))), [num(n), h("small", pct(n, d.n))], ms(t / n), d.sum ? pct(t, d.sum) : "–"]; }))),
    d.ups.length > 0 && block(L("Serveurs extérieurs", "Outside servers"), L("Ceux qu'AdGuard interroge quand il ne connaît pas la réponse.", "The ones AdGuard asks when it does not know the answer."), table([L("Serveur", "Server"), L("Demandes", "Queries"), L("Moyenne", "Average"), L("Pire", "Worst")], d.ups.map(([u, n, m, x]) => [h("span.dnsu", u), num(n), ms(m), ms(x)]))),
    block(L("Répartition des durées", "Spread of durations"), L(`95 % des réponses arrivent en moins de ${ms(d.p95)}.`, `95% of the answers come in under ${ms(d.p95)}.`), h("ol.dnsh", d.hist.map(([, n], i) => h("li", h("span", range(i)), h("i", { css: { "--w": n / top * 100 + "%" } }), h("b", num(n)))))),
    block(L("Les plus lentes", "The slowest"), null, table([L("Nom demandé", "Name asked"), L("Appareil", "Device"), L("Heure", "Time"), L("Durée", "Duration")], d.slow.map(x => [[h("b.dnsu", x.dom || "–"), h("small", K[x.kind][0], x.up && x.kind === "up" ? ` (${x.up})` : "")], name(x.client), hm(x.t), ms(x.ms)]))),
    block(L("Réglages d'AdGuard Home", "AdGuard Home settings"), null, h("dl.facts",
      h("dt", a.hours ? L(`Sa propre moyenne, sur ${a.hours >= 48 ? a.hours / 24 + " jours" : a.hours + " h"}`, `Its own average, over ${a.hours >= 48 ? a.hours / 24 + " days" : a.hours + " h"}`) : L("Sa propre moyenne", "Its own average")), h("dd", ms(a.avg)),
      h("dt", L("Mémoire des réponses", "Answer cache")), h("dd", yes(a.cache), a.cache && a.size ? ` (${num(a.size / 1048576, a.size < 1048576 ? 1 : 0)} ${L("Mo", "MB")})` : ""),
      h("dt", L("Réponses périmées servies en attendant", "Stale answers served meanwhile")), h("dd", yes(a.optimistic)),
      h("dt", L("Choix du serveur extérieur", "Outside server choice")), h("dd", MODE()[a.mode] || a.mode || "–"))));
}
