// Listes de réputation : adresses et domaines signalés malveillants, comparés ici au trafic du réseau.
import { h, icon, fill } from "./dom.js";
import { S, api } from "./state.js";
import { L, num, ago, fault } from "./i18n.js";
import { field, form } from "./pages/settings.js";

const out = (url, ...k) => h("a", { href: url, target: "_blank", rel: "noopener noreferrer" }, ...k);
const NAME = () => ({ feodo: ["Feodo Tracker", L("serveurs de commande de logiciels malveillants", "malware command servers")], drop4: ["Spamhaus DROP (IPv4)", L("réseaux tenus par des criminels", "networks run by criminals")], drop6: ["Spamhaus DROP (IPv6)", L("réseaux tenus par des criminels", "networks run by criminals")],
  urlhaus: ["URLhaus", L("sites qui diffusent des logiciels malveillants", "sites spreading malware")], threatfox: ["ThreatFox", L("serveurs et domaines de logiciels malveillants", "malware servers and domains")] });
const since = x => ago(Math.max(0, Date.now() / 1000 - x.ok)), many = x => num(x.n) + (x.n > 1 ? L(" entrées", " entries") : L(" entrée", " entry"));
const state = x => x.off ? L("Demande une clé", "Needs a key") : x.ok ? L(`${many(x)}, lue il y a ${since(x)}`, `${many(x)}, read ${since(x)} ago`) : L("Pas encore lue", "Not read yet");
const line = x => h("li", h("i.dot." + (x.off ? "none" : x.err || x.old ? "warn" : x.ok ? "on" : "none")), h("span", h("b", NAME()[x.id]?.[0] || x.id), h("small", NAME()[x.id]?.[1])), h("span.r", state(x), x.err && !x.off && h("small", fault(x.err))));

export function intel() {
  const box = h("div");
  if (S.conf.intel.enabled) api("modules").then(m => {
    const l = m.intel?.net?.lists;
    fill(box, h("h3", L("État des listes", "List status")), l ? h("ul.klist", l.map(line)) : h("p.empty", m.intel?.error ? fault(m.intel.error) : L("Première lecture…", "First reading…")));
  }).catch(() => fill(box, h("p.empty", L("État des listes indisponible pour l'instant.", "List status unavailable right now."))));
  return { el: h("div",
    h("p.about", L("NetStat compare les destinations de vos appareils à des listes publiques d'adresses et de domaines signalés malveillants. La comparaison se fait sur votre serveur : rien de votre réseau n'est envoyé, les listes sont seulement téléchargées.", "NetStat compares where your devices connect with public lists of addresses and domains reported as malicious. The comparison runs on your server: nothing about your network is sent, the lists are only downloaded.")),
    form([field("intel.enabled", L("Utiliser les listes de réputation", "Use reputation lists"), { type: "switch", help: L("Aucun blocage n'est automatique : les constats arrivent dans Menaces.", "Nothing is blocked automatically: findings appear in Threats.") }),
      field("intel.key", L("Clé abuse.ch (facultative)", "abuse.ch key (optional)"), { type: "secret", help: h("span", L("Elle ajoute URLhaus et ThreatFox. Elle est gratuite et se crée sur ", "It adds URLhaus and ThreatFox. It is free and created on "), out("https://auth.abuse.ch/", "auth.abuse.ch"), ".") })]),
    box,
    h("p.hint", L("Sources : ", "Sources: "), out("https://www.spamhaus.org/drop/terms/", "© The Spamhaus Project, DROP"), ", ", out("https://feodotracker.abuse.ch/", "Feodo Tracker"), ", ", out("https://urlhaus.abuse.ch/", "URLhaus"), L(" et ", " and "), out("https://threatfox.abuse.ch/", "ThreatFox"), L(" d'abuse.ch.", " by abuse.ch.")),
    h("p", h("a.btn", { href: "#/threats" }, icon("threats"), L("Voir les menaces", "See threats")))) };
}
