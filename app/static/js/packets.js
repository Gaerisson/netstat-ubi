/** Capture de paquets : mots, couleurs, commande du direct et vue des octets. */
import { h, icon } from "./dom.js";
import { client } from "./state.js";
import { L, num, country } from "./i18n.js";
import { devIcon } from "./marks.js";
import { flag } from "./flags.js";

/** Famille d'un protocole : une couleur et un dessin par famille, pour lire la liste d'un coup d'œil. */
const FAMILY = { tls: "web", http: "web", quic: "web", dns: "dns", mdns: "dns", llmnr: "dns", tcp: "flow", udp: "flow", wireguard: "flow", stun: "flow", arp: "base", dhcp: "base", dhcpv6: "base", icmp: "base", ntp: "base", ssdp: "base", netbios: "base", snmp: "base", syslog: "base" };
const MARK = { web: "globe", dns: "dns", flow: "move", base: "network", rest: "table" };
export const family = p => FAMILY[p] || "rest";
const NAMES = { tls: "TLS", quic: "QUIC", wireguard: "WireGuard", netbios: "NetBIOS", mdns: "mDNS", dhcpv6: "DHCPv6", syslog: "Syslog" };
export const protoName = p => p === "frag" ? L("Fragment", "Fragment") : p === "other" ? L("Autre", "Other") : NAMES[p] || p.toUpperCase();
export const proto = p => h("span.pk", { "data-f": family(p) }, icon(MARK[family(p)]), protoName(p));

const HOME = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|127\.|0\.0\.0\.0$|255\.255\.255\.255$|2(2[4-9]|3\d)\.|::1?$|fe[89ab]|f[cdf])/i;
export const home = ip => !!client(ip) || !ip.includes(".") && !ip.includes(":") || HOME.test(ip) || /^([\da-f]{2}:){5}[\da-f]{2}$/i.test(ip);
/** Sens d'un paquet vu depuis la maison. */
export const way = (a, b) => home(a) ? home(b) ? "lan" : "out" : home(b) ? "in" : "lan";
export const wayName = k => ({ out: L("Sortant", "Outbound"), in: L("Entrant", "Inbound"), lan: "Local" })[k];

/** Une adresse, avec ce qu'on en sait : appareil, nom, pays. */
export function who(ip, hosts, port) {
  const x = hosts?.[ip] || {}, c = client(ip), name = c?.name || x.name || "";
  return h("span.pwho", { title: [name, ip + (port ? (ip.includes(":") ? " · " : ":") + port : ""), x.cc && country(x.cc)].filter(Boolean).join("\n") }, c ? devIcon(c, true) : x.cc && !home(ip) ? flag(x.cc, true) : null,
    h("span", name || ip), port ? h("small", ":" + port) : null);
}

export const layerName = n => ({ Data: L("Données", "Data"), "TLS Application Data": L("TLS, données chiffrées", "TLS, encrypted data"), "TLS Handshake": L("TLS, ouverture de session", "TLS, handshake"), Loopback: L("Boucle locale", "Loopback") })[n] || n;
const FIELDS = () => ({
  dst: L("Destination", "Destination"), src: "Source", type: "Type", vlan: "VLAN", prio: L("Priorité", "Priority"), iface: "Interface", op: L("Opération", "Operation"), smac: L("MAC source", "Source MAC"), dmac: L("MAC demandée", "Target MAC"), size: L("Taille", "Size"),
  version: "Version", hlen: L("Longueur d'en-tête", "Header length"), dscp: L("Classe de service", "Service class"), len: L("Longueur annoncée", "Announced length"), id: L("Identifiant", "Identifier"), frag: L("Fragmentation", "Fragmentation"), ttl: L("Durée de vie (TTL)", "Time to live"),
  proto: L("Protocole", "Protocol"), sum: L("Somme de contrôle", "Checksum"), sport: L("Port source", "Source port"), dport: L("Port destination", "Destination port"), seq: L("N° de séquence", "Sequence number"), ack: L("Accusé de réception", "Acknowledgement"), flags: L("Drapeaux", "Flags"),
  win: L("Fenêtre", "Window"), mss: L("Segment maximal (MSS)", "Maximum segment (MSS)"), wscale: L("Échelle de fenêtre", "Window scale"), sackok: L("Accusés sélectifs acceptés", "Selective acks allowed"), sack: L("Accusés sélectifs", "Selective acks"), tstamp: L("Horodatage", "Timestamp"),
  option: "Option", code: "Code", target: L("Cible", "Target"), kind: "Type", rcode: L("Résultat", "Result"), question: "Question", answer: L("Réponse", "Answer"), message: "Message", sni: L("Site demandé (SNI)", "Requested site (SNI)"), versions: L("Versions proposées", "Offered versions"),
  alpn: L("Protocoles proposés", "Offered protocols"), chosen: L("Choix retenu", "Chosen"), start: L("Première ligne", "First line"), ciaddr: L("Adresse actuelle", "Current address"), yiaddr: L("Adresse attribuée", "Assigned address"), hostname: L("Nom de l'appareil", "Device name"),
  vendor: L("Fabricant annoncé", "Announced vendor"), domain: L("Domaine", "Domain"), wanted: L("Adresse souhaitée", "Requested address"), server: L("Serveur", "Server"), mask: L("Masque", "Mask"), router: L("Passerelle", "Gateway"), dns: L("Serveurs DNS", "DNS servers"),
  lease: L("Durée du bail", "Lease time"), mode: "Mode", stratum: L("Strate", "Stratum"), clock: L("Heure", "Clock"), mapped: L("Adresse vue de l'extérieur", "Address seen from outside"),
});
export const fieldName = k => k[0] === "=" ? k.slice(1) : FIELDS()[k] || k;

export const stateName = k => ({ refused: L("Refusée", "Refused"), unanswered: L("Sans réponse", "No answer"), reset: L("Coupée net", "Reset") })[k] || k;
/** Une phrase par point à regarder. */
export function point(p) {
  const n = p.count, many = n > 1;
  return {
    refused: [L("Connexion refusée", "Connection refused"), L("Rien n'écoute sur ce port, ou l'accès est interdit.", "Nothing listens on this port, or access is denied."), many && L(`${num(n)} essais`, `${num(n)} attempts`)],
    unanswered: [L("Connexion sans réponse", "Connection without answer"), L("L'appareil est éteint, ou un pare-feu ignore la demande.", "The device is off, or a firewall ignores the request."), many && L(`${num(n)} essais`, `${num(n)} attempts`)],
    lost: [L("Retransmis ou dans le désordre", "Retransmitted or out of order"), L("Souvent un Wi-Fi faible ou un lien saturé.", "Often weak Wi-Fi or a saturated link."), L(`${num(n)} paquets`, `${num(n)} packets`)],
    clear: [L("Mot de passe envoyé en clair", "Password sent unencrypted") + (p.why ? ` (${p.why})` : ""), L("Toute personne sur le trajet peut le lire. Passez à la version chiffrée du service.", "Anyone on the path can read it. Switch to the encrypted version of the service."), many && L(`${num(n)} fois`, `${num(n)} times`)],
    dnserr: [L("Nom introuvable", "Name not resolved") + (p.why ? ` (${p.why})` : ""), L("Le serveur DNS a répondu par une erreur.", "The DNS server answered with an error."), many && L(`${num(n)} fois`, `${num(n)} times`)],
    dnsmute: [L("Demande DNS sans réponse", "DNS request without answer"), L("Le serveur DNS n'a pas répondu pendant la capture.", "The DNS server did not answer during the capture."), many && L(`${num(n)} fois`, `${num(n)} times`)],
  }[p.kind] || [p.kind, "", ""];
}

/* ---------- commande du direct ---------- */
export const GEAR = () => ({
  unifi: { name: "UniFi", user: "root", iface: "br0", icon: "network", help: L("br0 est le réseau principal ; un VLAN s'appelle br suivi de son numéro, par exemple br20. L'accès SSH s'active dans UniFi, dans les réglages de la console.", "br0 is the main network; a VLAN is br followed by its number, such as br20. SSH access is enabled in UniFi, in the console settings.") },
  openwrt: { name: "OpenWrt", user: "root", iface: "br-lan", icon: "wifi", help: L("tcpdump doit être installé sur le routeur : paquet « tcpdump » dans le gestionnaire de logiciels.", "tcpdump must be installed on the router: package \"tcpdump\" in the software manager.") },
  pfsense: { name: "pfSense, OPNsense", user: "root", iface: "igb1", icon: "wall", help: L("Le nom de l'interface LAN est affiché dans la page des interfaces (igb1, vtnet1, em1…).", "The LAN interface name is shown on the interfaces page (igb1, vtnet1, em1…).") },
  linux: { name: "Linux", user: "root", iface: "any", icon: "d-server", help: L("« any » écoute toutes les interfaces. tcpdump demande les droits d'administration.", "\"any\" listens on every interface. tcpdump needs administrator rights.") },
  windows: { name: L("Windows avec Wireshark", "Windows with Wireshark"), user: "", iface: "Ethernet", icon: "d-desktop", help: L("À lancer sur le PC à observer. L'interface porte le nom affiché dans Wireshark, par exemple Ethernet ou Wi-Fi.", "Run it on the PC to watch. The interface has the name shown in Wireshark, such as Ethernet or Wi-Fi.") },
});
const SAFE = { host: /^[\w.:-]+$/, user: /^[\w.-]+$/, iface: /^[\w.@:-]+$/, name: /^[\p{L}\p{N} _.()*#-]+$/u };
/** Champ à revoir, ou rien : ces valeurs finissent dans un terminal, seuls les caractères sans effet passent. */
export const wrong = o => !SAFE[o.gear === "windows" ? "name" : "iface"].test(o.iface) || o.iface[0] === "-" ? "iface" : o.gear !== "windows" && (!SAFE.host.test(o.at) || o.at[0] === "-") ? "at" : o.gear !== "windows" && (!SAFE.user.test(o.user) || o.user[0] === "-") ? "user" : o.dev && (!SAFE.host.test(o.dev) || o.dev[0] === "-") ? "dev" : "";
/** o : { gear, at, user, iface, dev, mac, shell, token }. Rend la ligne à coller. */
export function command(o, at = location) {
  const port = at.port || (at.protocol === "https:" ? "443" : "80"), here = at.hostname.replace(/^\[|\]$/g, "");
  const mac = /^([\da-f]{2}:){5}[\da-f]{2}$/i.test(o.mac || "") && o.gear !== "linux" ? o.mac : "";
  const dev = o.dev && (mac ? `(host ${o.dev} or (ip6 and ether host ${mac}))` : `host ${o.dev}`), filter = (dev ? dev + " and " : "") + `not (host ${here} and port ${port})`;
  const send = `curl -sS -T . -H "X-Capture: ${o.token}" ${at.origin}/api/capture/in`;
  if (o.gear === "windows") return `cmd /c '"%ProgramFiles%\\Wireshark\\dumpcap.exe" -q -i "${o.iface}" -w - -f "${filter}" | ${send}'`;
  const line = q => `ssh ${o.user}@${o.at} "tcpdump -i ${o.iface} -U -s 0 -w - ${q}${filter}${q}" | ${send}`;
  // PowerShell 5.1 abîme un flux d'octets entre deux programmes : cmd s'en charge
  return o.shell === "windows" ? `cmd /c '${line("''")}'` : line("'");
}

/* ---------- octets ---------- */
/** Vue hexadécimale. onpick(position) au clic ; .mark(début, fin) souligne un champ. */
export function hexView(hex, onpick) {
  const n = hex.length / 2, el = h("div.hex", { role: "group", "aria-label": L("Octets du paquet", "Packet bytes") }), cells = [], FIRST = 512;
  const row = i => {
    const a = [], b = [];
    for (let j = i; j < Math.min(n, i + 16); j++) {
      const v = parseInt(hex.substr(j * 2, 2), 16), x = h("i", { "data-o": j }, hex.substr(j * 2, 2)), y = h("i", { "data-o": j }, v > 31 && v < 127 ? String.fromCharCode(v) : "·");
      cells[j] = [x, y]; a.push(x); b.push(y);
    }
    return h("div.hrow", h("span.off", i.toString(16).padStart(4, "0")), h("span.hx", a), h("span.asc", b));
  };
  let shown = 0, on = [];
  const more = h("button.plain", { type: "button", onclick: () => grow(n) }, L("Afficher tous les octets", "Show every byte"));
  const grow = to => { const kids = []; for (; shown < Math.min(n, to); shown += 16) kids.push(row(shown)); more.before(...kids); more.hidden = shown >= n; };
  el.append(more); grow(FIRST);
  el.addEventListener("click", e => { const o = e.target.dataset?.o; if (o != null) onpick?.(+o); });
  el.mark = (from, to, see = true) => {
    for (const c of on) c.forEach(x => x.classList.remove("on"));
    if (from >= shown) grow(to);
    on = cells.slice(from, to); for (const c of on) c.forEach(x => x.classList.add("on"));
    if (see && on[0]) { const y = on[0][0].closest(".hrow"), t = y.getBoundingClientRect().top - el.getBoundingClientRect().top + el.scrollTop; if (t < el.scrollTop || t > el.scrollTop + el.clientHeight - 24) el.scrollTop = Math.max(0, t - 40); }
  };
  return el;
}
