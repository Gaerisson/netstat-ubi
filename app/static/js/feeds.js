// Listes publiques d'adresses signalées, et les onglets de la page Sécurité.
import { h } from "./dom.js";
import { L } from "./i18n.js";

export const FEED = () => ({ feodo: ["Feodo Tracker", L("serveurs de commande de logiciels malveillants", "malware command servers")], drop4: ["Spamhaus DROP (IPv4)", L("réseaux tenus par des criminels", "networks run by criminals")], drop6: ["Spamhaus DROP (IPv6)", L("réseaux tenus par des criminels", "networks run by criminals")],
  urlhaus: ["URLhaus", L("sites qui diffusent des logiciels malveillants", "sites spreading malware")], threatfox: ["ThreatFox", L("serveurs et domaines de logiciels malveillants", "malware servers and domains")] });
export const feedName = id => FEED()[id]?.[0] || id;

export const tabs = now => h("nav.seg.duotabs", { "aria-label": L("Sécurité", "Security") },
  [["security", L("Audit", "Audit")], ["threats", L("Menaces", "Threats")], ["deny", L("Liste noire", "Blocklist")]].map(([k, t]) => h("a", { href: "#/" + k, "aria-current": k === now && "page" }, t)));
