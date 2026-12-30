/* Ports ouverts d'un appareil : nom usuel, famille de couleur, ordre, recherche. Le nom dit l'usage habituel du port, pas ce qui y répond vraiment. */
export const NAMES = {
  20: "FTP", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 81: "HTTP", 110: "POP3", 111: "RPC", 123: "NTP", 135: "RPC", 139: "NetBIOS", 143: "IMAP", 161: "SNMP",
  389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 548: "AFP", 554: "RTSP", 587: "SMTP", 636: "LDAPS", 853: "DNS TLS", 873: "rsync", 990: "FTPS", 993: "IMAPS", 995: "POP3S",
  500: "IPsec", 1194: "OpenVPN", 1400: "Sonos", 1433: "SQL Server", 1880: "Node-RED", 1883: "MQTT", 1900: "UPnP", 1984: "go2rtc", 2049: "NFS", 2222: "SSH", 2323: "Telnet", 2375: "Docker", 2456: "Valheim",
  3000: "Web", 3001: "Web", 3260: "iSCSI", 3306: "MySQL", 3389: "RDP", 3478: "STUN", 3493: "NUT", 4500: "IPsec", 5000: "Web", 5001: "Web", 5060: "SIP", 5201: "iPerf", 5223: "Apple Push", 5228: "Google Push",
  5353: "mDNS", 5357: "WSD", 5432: "PostgreSQL", 5672: "AMQP", 5900: "VNC", 5901: "VNC", 5984: "CouchDB", 5985: "WinRM", 6379: "Redis", 6443: "Kubernetes", 6789: "UniFi", 6881: "BitTorrent",
  7000: "AirPlay", 7547: "TR-069", 7878: "Radarr", 8000: "HTTP", 8006: "Proxmox", 8007: "Proxmox Backup", 8009: "Cast", 8080: "HTTP", 8081: "HTTP", 8086: "InfluxDB", 8096: "Jellyfin", 8112: "Deluge",
  8123: "Home Assistant", 8181: "HTTP", 8211: "Palworld", 8291: "Winbox", 8443: "HTTPS", 8554: "RTSP", 8728: "MikroTik", 8883: "MQTT TLS", 8888: "HTTP", 8920: "Jellyfin", 8989: "Sonarr", 9000: "Portainer", 9090: "Web",
  9091: "Transmission", 9200: "Elasticsearch", 9443: "Portainer", 9987: "TeamSpeak", 10000: "Webmin", 11211: "Memcached", 15672: "RabbitMQ", 19132: "Minecraft Bedrock", 25565: "Minecraft", 27015: "Steam", 27017: "MongoDB", 32400: "Plex", 51413: "BitTorrent", 51820: "WireGuard",
};
/** Nom et numéro, comme « HTTPS 443 ». */
export const port = p => p ? NAMES[p] ? `${NAMES[p]} ${p}` : String(p) : "";
const KIN = {
  web: [80, 81, 443, 1880, 3000, 3001, 5000, 5001, 8000, 8080, 8081, 8123, 8181, 8443, 8888, 9090],
  admin: [22, 23, 135, 389, 636, 2222, 2323, 2375, 3389, 5900, 5901, 5985, 6443, 8006, 8007, 8291, 8728, 9000, 9443, 10000, 15672],
  files: [20, 21, 111, 139, 445, 548, 873, 990, 2049, 3260],
  base: [1433, 3306, 5432, 5984, 6379, 8086, 9200, 11211, 27017],
  media: [554, 1400, 1984, 7000, 7878, 8009, 8096, 8112, 8554, 8920, 8989, 9091, 32400, 51413],
};
export const KINDS = [...Object.keys(KIN), "other"];
const OF = new Map(Object.entries(KIN).flatMap(([k, l]) => l.map(p => [p, k])));
export const family = p => OF.get(+p) || "other";

export const order = l => [...new Set((l || []).filter(p => Number.isInteger(p) && p > 0 && p < 65536))].sort((a, b) => KINDS.indexOf(family(a)) - KINDS.indexOf(family(b)) || a - b);
/* Protocole d'usage : celui à choisir pour une ouverture, "" quand le port n'est pas connu. */
const UDP = new Set([123, 161, 500, 1194, 1900, 2456, 3478, 4500, 5353, 8211, 9987, 19132, 51820]), BOTH = new Set([53, 6881, 27015, 51413]);
export const proto = p => UDP.has(+p) ? "udp" : BOTH.has(+p) ? "tcp_udp" : NAMES[p] ? "tcp" : "";
/** Nom et protocole proposés pour les ports tapés (« 443 », « 80,443 », « 27015-27020 »), sinon null. */
export const guess = t => {
  const l = String(t || "").split(",").map(x => /^\s*(\d{1,5})\s*(-\s*\d{1,5}\s*)?$/.exec(x)?.[1]);
  if (l.some(p => !NAMES[p])) return null;
  const k = new Set(l.map(proto));
  return { name: [...new Set(l.map(p => NAMES[p]))].join(", "), proto: k.size > 1 ? "tcp_udp" : [...k][0] };
};
/** Appareils réunis par port, les ports les plus répandus d'abord. */
export const group = rows => {
  const m = new Map();
  for (const r of rows) for (const p of order(r.open)) {
    if (!m.has(p)) m.set(p, { p, ids: [], fresh: [] });
    m.get(p).ids.push(r.id); if (r.fresh?.includes(p)) m.get(p).fresh.push(r.id);
  }
  return [...m.values()].sort((a, b) => b.ids.length - a.ids.length || a.p - b.p);
};
/* Un nombre vise le port exact ; un mot, le nom du service. */
export const has = (l, q) => !!q && (l || []).some(p => /^\d+$/.test(q) ? p === +q : (NAMES[p] || "").toLowerCase().includes(q.toLowerCase()));

const TLS = new Set([443, 5001, 8006, 8007, 8443, 8920, 9443]), PLAIN = new Set([80, 81, 1880, 1984, 3000, 3001, 5000, 7878, 8000, 8080, 8081, 8096, 8112, 8123, 8181, 8888, 8989, 9000, 9090, 9091, 15672]);
/* L'adresse à ouvrir dans le navigateur, seulement pour un port où une page est d'usage. */
export const site = (ip, p) => {
  if (!ip || !TLS.has(p) && !PLAIN.has(p)) return null;
  return `http${TLS.has(p) ? "s" : ""}://${ip.includes(":") ? `[${ip}]` : ip}${p === 80 || p === 443 ? "" : ":" + p}/`;
};
