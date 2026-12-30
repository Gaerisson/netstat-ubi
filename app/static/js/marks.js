// Repères visuels partagés : type d'appareil, application, genre de communication, sens.
import { h, s, icon, P } from "./dom.js";
import { L, way } from "./i18n.js";
import { S } from "./state.js";

Object.assign(P, {
  usage: "M4 20V10h4v10zM10 20V4h4v16zM16 20v-7h4v7z", filter: "M3 5h18l-7 8v6l-4 2v-8z", plus: "M12 5v14M5 12h14", minus: "M5 12h14", grid: "M4 4h9v7H4zM16 4h4v7h-4zM4 14h4v6H4zM11 14h9v6h-9z", home: "M4 11l8-7 8 7v9h-5v-6H9v6H4z", apps: "M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h6v6h-6z",
  "d-phone": "M7 2.5h10v19H7zM11 18.5h2", "d-tablet": "M5 3h14v18H5zM11 18h2", "d-laptop": "M5 5h14v10H5zM2 19h20l-3-4H5z", "d-desktop": "M3 4h18v12H3zM9 20h6M12 16v4", "d-tv": "M2.5 5h19v12h-19zM7 20.5h10", "d-box": "M3 9h18v7H3zM6 12.5h.01M9 12.5h5M8 5l4 4 4-4",
  "d-speaker": "M7 3h10v18H7zM12 11a3 3 0 1 0 .01 0M12 6.5h.01", "d-camera": "M12 3a7 7 0 1 0 .01 0M12 7.5a2.5 2.5 0 1 0 .01 0M8 21h8M12 17v4", "d-printer": "M7 8V3h10v5M4 8h16v8h-3v5H7v-5H4zM7 14h10", "d-console": "M7 7h10a5 5 0 0 1 5 6l-1 4-4-3H7l-4 3-1-4a5 5 0 0 1 5-6zM7 9v3M5.5 10.5h3M16 10.5h.01",
  "d-nas": "M5 3h14v18H5zM5 9h14M5 15h14M8 6h.01M8 12h.01M8 18h.01", "d-dns": "M4 4h16v7H4zM7 7.5h.01M11 7.5h6M12 11v3M12 14a3.5 3.5 0 1 0 .01 0M8.5 17.5h7", "d-proxy": "M12 3l7 3v5.5c0 4.5-3 7.8-7 9.5-4-1.7-7-5-7-9.5V6zM8 10h7M13 8l2 2-2 2M16 14.5H9M11 12.5l-2 2 2 2", "d-server": "M3 5h18v6H3zM3 13h18v6H3zM6.5 8h.01M6.5 16h.01M11 8h6M11 16h6", "d-vm": "M12 3l8 4.5v9L12 21l-8-4.5v-9zM4 7.5l8 4.5 8-4.5M12 12v9", "d-hypervisor": "M3 15h18v6H3zM6.5 18h.01M11 18h6M4 4h6v7H4zM14 4h6v7h-6z", "d-router": "M3 13h18v6H3zM7 16h.01M11 16h.01M12 13V9M8.5 7.5a5 5 0 0 1 7 0M6 5a8.5 8.5 0 0 1 12 0", "d-hub": "M3 11l9-8 9 8v10H3zM12 11a3 3 0 1 0 .01 0M12 17v4", "d-network": "M3 13h18v6H3zM7 16h.01M11 16h.01M8 13V7M16 13V7M5.5 7h5M13.5 7h5", "d-iot": "M7 7h10v10H7zM10 3v4M14 3v4M10 17v4M14 17v4M3 10h4M3 14h4M17 10h4M17 14h4",
  "d-light": "M9 18h6M10 21h4M12 3a6 6 0 0 0-3.5 11V15h7v-1A6 6 0 0 0 12 3", "d-plug": "M8 3v5M16 3v5M6 8h12v3a6 6 0 0 1-12 0zM12 17v4", "d-appliance": "M5 3h14v18H5zM5 8h14M8 5.5h.01M12 11a3.5 3.5 0 1 0 .01 0", "d-watch": "M8 7h8v10H8zM9 7l1-4h4l1 4M9 17l1 4h4l1-4", "d-vacuum": "M12 3a9 9 0 1 0 .01 0M12 9a3 3 0 1 0 .01 0M5 8h3M16 8h3",
  "d-car": "M3 12l2-6h14l2 6v6h-3v-2H6v2H3zM3 12h18M7 14.5h.01M17 14.5h.01", "d-voip": "M5 3h4l2 5-2.5 1.5a12 12 0 0 0 6 6L16 13l5 2v4a2 2 0 0 1-2 2A16 16 0 0 1 3 5a2 2 0 0 1 2-2", "d-": "M4 5h16v11H4zM10 20h4M10 9a2 2 0 1 1 2.5 2v.5M12 13.5h.01",
  "c-video": "M3 5h18v14H3zM10 9l5 3-5 3z", "c-music": "M9 18V5l11-2v13M6.5 15.5a2.5 2.5 0 1 0 .01 0M17.5 13.5a2.5 2.5 0 1 0 .01 0", "c-call": "M3 7h12v10H3zM15 11l6-4v10l-6-4z", "c-social": "M4 5h16v11h-9l-5 4v-4H4zM8 9h8M8 12h5", "c-mail": "M3 5h18v14H3zM3 6l9 7 9-7", "c-cloud": "M7 18a4.5 4.5 0 0 1 0-9 6 6 0 0 1 11.5 1.5A4 4 0 0 1 18 18z",
  "c-dev": "M8 7l-5 5 5 5M16 7l5 5-5 5M14 4l-4 16", "c-ai": "M12 3l2 6 6 3-6 3-2 6-2-6-6-3 6-3z", "c-system": "M12 9a3 3 0 1 0 .01 0M12 3v3M12 18v3M3 12h3M18 12h3M5.5 5.5l2 2M16.5 16.5l2 2M5.5 18.5l2-2M16.5 7.5l2-2", "c-security": "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6zM9 12l2 2 4-4", "c-vpn": "M8 14.5a3.5 3.5 0 1 1 3-5.2h10v3h-2v3h-3v-3h-5a3.5 3.5 0 0 1-3 2.2",
  "c-shop": "M5 8h14l-1 12H6zM9 8V6a3 3 0 0 1 6 0v2", "c-web": "M12 3a9 9 0 1 0 .01 0M3 12h18M12 3c5 5 5 13 0 18M12 3c-5 5-5 13 0 18", "c-ads": "M4 10v4h4l8 4V6l-8 4zM19 9v6", "c-file": "M6 3h8l4 4v14H6zM14 3v4h4", "c-time": "M12 3a9 9 0 1 0 .01 0M12 7v5l3 2", "c-remote": "M3 4h18v12H3zM7 8l3 2-3 2M12 12h4M9 20h6", "c-other": "M5 12h.01M12 12h.01M19 12h.01",
});
for (const [k, v] of Object.entries({ "c-game": "d-console", "c-iot": "d-iot", "c-media": "c-video", "c-dns": "dns", "c-admin": "c-system" })) P[k] = P[v];

export const TYPES = () => ({ phone: L("Téléphone", "Phone"), tablet: L("Tablette", "Tablet"), laptop: L("Portable", "Laptop"), desktop: L("Ordinateur", "Computer"), tv: L("Télévision", "TV"), box: L("Boîtier multimédia", "Media box"), speaker: L("Enceinte", "Speaker"), camera: L("Caméra", "Camera"), printer: L("Imprimante", "Printer"), console: L("Console de jeu", "Game console"), nas: "NAS", dns: L("Serveur DNS", "DNS server"), proxy: L("Proxy", "Proxy"), server: L("Serveur", "Server"), vm: L("Machine virtuelle ou conteneur", "Virtual machine or container"), hypervisor: L("Hyperviseur", "Hypervisor"), network: L("Switch, borne ou réseau", "Switch, access point or network"), router: L("Routeur ou box Internet", "Router or Internet box"), hub: L("Domotique", "Home automation"), iot: L("Objet connecté", "Smart device"), light: L("Éclairage", "Light"), plug: L("Prise", "Plug"), appliance: L("Électroménager", "Appliance"), watch: L("Montre", "Watch"), vacuum: L("Aspirateur", "Vacuum"), car: L("Véhicule", "Vehicle"), voip: L("Téléphone fixe", "Desk phone") });
export const typeName = t => TYPES()[t] || L("Type inconnu", "Unknown type");
const lost = new Set();
/** Image d'Ubiquiti servie par NetStat ; si elle manque, `other()` prend sa place et on ne la redemande plus. */
export const photo = (kind, n, sel, other, alt = "") => {
  const id = kind + "/" + n;
  if (!n || S.conf?.unifi?.images === false || lost.has(id)) return other();
  const e = h("img" + sel, { src: `/api/img/${id}.png`, alt, loading: "lazy" });
  e.addEventListener("error", () => { lost.add(id); const o = other(); o ? e.replaceWith(o) : e.remove(); });
  return e;
};
export const devIcon = (c, mute) => h("span.dev" + (c?.on === false ? ".off" : ""), mute ? null : { title: typeName(c?.type) }, photo("dev", c?.dev, "", () => symbol(c, mute), mute ? "" : typeName(c?.type)));
const symbol = (c, mute) => icon(P["d-" + (c?.type || "")] ? "d-" + (c?.type || "") : "d-", mute ? "" : typeName(c?.type));

const CATS = () => ({ video: L("Vidéo", "Video"), music: L("Musique", "Music"), call: L("Appels et visio", "Calls and meetings"), social: L("Réseaux sociaux", "Social"), game: L("Jeux", "Games"), mail: L("Courrier", "Mail"), cloud: L("Stockage en ligne", "Cloud storage"), dev: L("Développement", "Development"), ai: L("IA", "AI"), system: L("Système", "System"), security: L("Sécurité", "Security"), vpn: "VPN", iot: L("Objets connectés", "Smart home"), shop: L("Achats", "Shopping"), web: "Web", ads: L("Publicité et mesure", "Ads and analytics"), file: L("Fichiers", "Files") });
export const appName = id => S.boot?.apps?.[id]?.[0] || id;
export const appCat = id => CATS()[S.boot?.apps?.[id]?.[1]] || "";
/** Pastille aux couleurs de l'application, avec le pictogramme de sa famille : aucun logo de marque n'est repris. */
export const appIcon = (id, mute) => { const a = S.boot?.apps?.[id] || ["", "other", ""], n = appName(id), hex = "#" + (a[2] || "68798a"), [r, g, b] = [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16)); return h("span.app" + (r * .3 + g * .59 + b * .11 > 150 ? ".dk" : ""), { css: { "--c": hex }, ...(mute ? {} : { title: [n, CATS()[a[1]]].filter(Boolean).join(", ") }) }, icon("c-" + a[1], mute ? "" : n)); };
/** Une application nommée par la passerelle n'a pas d'identifiant connu : on tente son nom, sinon le pictogramme neutre. */
export const appByName = n => { const k = String(n).toLowerCase(), l = Object.entries(S.boot?.apps || {}); return (l.find(([, a]) => a[0].toLowerCase() === k) || l.find(([, a]) => a[0].length > 4 && k.startsWith(a[0].toLowerCase())) || [""])[0]; };

export const TALKS = () => ({ web: "Web", media: L("Audio et vidéo", "Audio and video"), call: L("Appels et visio", "Calls and meetings"), game: L("Jeux", "Games"), mail: L("Courrier", "Mail"), file: L("Partage de fichiers", "File sharing"), vpn: "VPN", remote: L("Accès à distance", "Remote access"), iot: L("Objets connectés", "Smart home"), dns: "DNS", time: L("Heure (NTP)", "Time (NTP)"), admin: L("Administration réseau", "Network management"), other: L("Autre", "Other") });
export const talkName = t => TALKS()[t] || t;
export const talkIcon = t => h("span.talk", icon("c-" + t));

/** Sens d'une connexion : couleur, flèche et mot, jamais la couleur seule. */
export const dir = r => { const k = r.k === "dns" ? "dns" : r.s; return h("span.kd.s-" + k, icon(k === "dns" ? "dns" : k === "in" ? "in" : k === "lan" ? "lan" : "out"), h("span", way(k))); };
