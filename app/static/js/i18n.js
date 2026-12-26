// Les deux langues côte à côte : un texte ne peut pas exister dans une seule.
let lang = "fr";
export const pick = base => {
  const own = localStorage.lang || base;
  lang = own === "fr" || own === "en" ? own : (navigator.language || "fr").toLowerCase().startsWith("fr") ? "fr" : "en";
  document.documentElement.lang = lang;
  countries = null;
};
export const cur = () => lang;
export const L = (fr, en) => lang === "fr" ? fr : en;

const nf = (n, d) => n.toLocaleString(lang, { maximumFractionDigits: d });
export const num = (n, d = 0) => n == null || !isFinite(n) ? "–" : nf(n, d);
export const rate = m => m == null ? "–" : m >= 1000 ? nf(m / 1000, 1) + " Gbit/s" : m >= 1 ? nf(m, m < 10 ? 1 : 0) + " Mbit/s" : nf(m * 1000, 0) + " kbit/s";
export const bytes = b => { if (b == null) return "–"; const u = lang === "fr" ? ["o", "ko", "Mo", "Go", "To"] : ["B", "kB", "MB", "GB", "TB"]; let i = 0; while (b >= 999.5 && i < 4) { b /= 1000; i++; } return nf(b, b < 10 && i ? 1 : 0) + " " + u[i]; };
export const time = t => new Date(t).toLocaleTimeString(lang, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
export const hm = t => new Date(t).toLocaleTimeString(lang, { hour: "2-digit", minute: "2-digit" });
export const date = t => new Date(t).toLocaleString(lang, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
export const ago = sec => sec == null ? "–" : sec < 60 ? nf(sec, 0) + " s" : sec < 3600 ? nf(sec / 60, 0) + " min" : sec < 86400 ? Math.floor(sec / 3600) + " h " + String(Math.floor(sec % 3600 / 60)).padStart(2, "0") : nf(Math.floor(sec / 86400), 0) + L(" j ", " d ") + Math.floor(sec % 86400 / 3600) + " h";
let countries;
export const country = cc => { try { countries ||= new Intl.DisplayNames([lang], { type: "region" }); return countries.of(cc) || cc; } catch { return cc; } };

const PORTS = { 20: "FTP", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 123: "NTP", 143: "IMAP", 161: "SNMP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 587: "SMTP", 853: "DNS TLS", 993: "IMAPS", 995: "POP3S", 1194: "OpenVPN", 1433: "SQL Server", 1883: "MQTT", 1900: "UPnP", 3306: "MySQL", 3389: "RDP", 3478: "STUN", 5060: "SIP", 5228: "Google Push", 5223: "Apple Push", 5353: "mDNS", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 6881: "BitTorrent", 7547: "TR-069", 8080: "HTTP", 8443: "HTTPS", 8883: "MQTT TLS", 27015: "Steam", 51820: "WireGuard" };
export const port = p => p ? PORTS[p] ? `${PORTS[p]} ${p}` : String(p) : "";
export const rule = r => ({ "dns:list": L("Liste de blocage", "Blocklist"), "dns:service": L("Service bloqué", "Blocked service"), "dns:parental": L("Contrôle parental", "Parental control"), "dns:danger": L("Site dangereux", "Dangerous site"), "dns:invalid": L("Requête invalide", "Invalid query"), "dns:ok": L("Résolu", "Resolved") })[r] || r;
export const way = k => ({ out: L("Sortant", "Outbound"), in: L("Entrant", "Inbound"), lan: L("Interne", "Internal"), dns: "DNS" })[k] || k;
export const fault = c => !c ? "" : ({
  auth: L("Accès refusé : clé ou mot de passe à vérifier", "Access denied: check the key or password"), unreachable: L("Adresse injoignable", "Address unreachable"), parse: L("Réponse incompréhensible : est-ce la bonne adresse ?", "Unexpected answer: is this the right address?"),
  cert: L("Le certificat a changé. Validez-le s'il s'agit bien de votre équipement", "The certificate changed. Trust it if this is really your equipment"), missing: L("Adresse à renseigner", "Address needed"), secret: L("Clé ou mot de passe à saisir de nouveau pour cette adresse", "Enter the key or password again for this address"),
  password: L("Mot de passe refusé", "Wrong password"), attempts: L("Trop d'essais. Attendez quelques minutes", "Too many attempts. Wait a few minutes"), invalid: L("Valeur refusée", "Value not accepted"), disk: L("Écriture impossible sur le disque", "Cannot write to the disk"), login: L("Session terminée", "Session ended"),
  host: L("Nom d'hôte non autorisé", "Host name not allowed"), done: L("L'accès est déjà réglé", "Access is already set"), busy: L("Serveur occupé, réessayez", "Server busy, try again"), size: L("Trop de données", "Too much data"), streams: L("Trop d'écrans ouverts", "Too many open screens"), silent: L("Aucune réponse. SNMP est-il activé, avec cette adresse et ces identifiants ?", "No answer. Is SNMP enabled, with this address and these credentials?"), offline: L("Serveur injoignable", "Server unreachable"),
})[c] || (String(c).startsWith("http:") ? L("Réponse HTTP ", "HTTP response ") + c.slice(5) : c);
export const alertText = (k, d = {}) => ({
  wan_down: L(`Connexion Internet coupée : ${d.name}`, `Internet connection down: ${d.name}`), wan_switch: L(`Internet passe maintenant par ${d.name}`, `Internet now goes through ${d.name}`), wan_lat: L(`Latence élevée sur ${d.name} : ${d.value} ms`, `High latency on ${d.name}: ${d.value} ms`),
  gw_cpu: L(`Processeur de la passerelle à ${d.value} %`, `Gateway processor at ${d.value}%`), gw_temp: L(`Passerelle à ${d.value} °C`, `Gateway at ${d.value} °C`), ap_down: L(`Équipement hors ligne : ${d.name}`, `Equipment offline: ${d.name}`), new_dev: L(`Nouvel appareil : ${d.name || ""} ${d.ip || ""}`, `New device: ${d.name || ""} ${d.ip || ""}`),
  lan_out: L(`${d.name} a atteint Internet alors qu'il doit rester en local`, `${d.name} reached the Internet although it must stay local`), burst: L(`${d.value} connexions bloquées en une minute`, `${d.value} blocked connections within a minute`), silent: L(`Aucun journal du pare-feu depuis ${d.value} min`, `No firewall log for ${d.value} min`),
  source: L(`Source injoignable : ${d.name}`, `Source unreachable: ${d.name}`), disk: L("Écriture impossible sur le disque", "Cannot write to the disk"),
})[k] || k;
export const ruleName = k => ({
  wan_down: [L("Connexion Internet coupée", "Internet connection down")], wan_switch: [L("Bascule d'un accès Internet à l'autre", "Failover between Internet connections")], wan_lat: [L("Latence élevée", "High latency"), "ms"], gw_cpu: [L("Processeur de la passerelle chargé", "Gateway processor busy"), "%"], gw_temp: [L("Passerelle trop chaude", "Gateway too hot"), "°C"],
  ap_down: [L("Borne ou switch hors ligne", "Access point or switch offline")], new_dev: [L("Nouvel appareil sur le réseau", "New device on the network")], lan_out: [L("Un appareil réservé au réseau local atteint Internet", "A local-only device reaches the Internet")], burst: [L("Rafale de connexions bloquées", "Burst of blocked connections"), L("par minute", "per minute")],
  silent: [L("Journal du pare-feu muet", "Firewall log silent"), "min"], source: [L("Source injoignable", "Source unreachable")], disk: [L("Disque plein ou en panne", "Disk full or failing")],
})[k] || [k];
