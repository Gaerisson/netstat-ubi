/* Ports des appareils : ce que la vérification a trouvé ouvert, réuni par port, avec l'usage habituel de chacun. */
import { h, fill, icon, text } from "./dom.js";
import { S, on } from "./state.js";
import { L, num } from "./i18n.js";
import { NAMES, KINDS, family, group, has, proto, site } from "./doors.js";
import { kinds } from "./badges.js";
import { doors, state, watch } from "./opened.js";
import { rhythm, settings } from "./checks.js";
import { devIcon } from "./marks.js";
import { device } from "./table.js";
import { PROTO } from "./actions.js";

/* À quoi sert le port, en une phrase ; la famille répond pour les autres. */
const ABOUT = () => ({
  FTP: L("Transfert de fichiers non chiffré.", "Unencrypted file transfer."), SSH: L("Commandes à distance, chiffrées.", "Encrypted remote commands."), Telnet: L("Commandes à distance non chiffrées : à éteindre si possible.", "Unencrypted remote commands: turn it off if you can."),
  SMTP: L("Envoi de courriels.", "Sending email."), DNS: L("Traduit les noms de sites en adresses.", "Turns site names into addresses."), "DNS TLS": L("DNS chiffré.", "Encrypted DNS."), HTTP: L("Page web non chiffrée.", "Unencrypted web page."), HTTPS: L("Page web chiffrée.", "Encrypted web page."),
  RPC: L("Services internes de Windows ou du partage NFS.", "Internal services of Windows or NFS sharing."), NetBIOS: L("Ancien partage de fichiers Windows.", "Old Windows file sharing."), SMB: L("Partage de fichiers Windows.", "Windows file sharing."), AFP: L("Ancien partage de fichiers Apple.", "Old Apple file sharing."), NFS: L("Partage de fichiers Linux.", "Linux file sharing."),
  SNMP: L("Relevé d'état d'un équipement réseau.", "Status readings of network gear."), RTSP: L("Flux vidéo d'une caméra.", "Video stream of a camera."), MQTT: L("Messages entre objets connectés.", "Messages between smart devices."), RDP: L("Bureau à distance de Windows.", "Windows remote desktop."), VNC: L("Écran à distance.", "Remote screen."), WinRM: L("Administration à distance de Windows.", "Windows remote administration."),
  Docker: L("Commande de Docker : ne doit pas être ouvert sans protection.", "Docker control: must not be open without protection."), Portainer: L("Page de gestion des conteneurs.", "Container management page."), Proxmox: L("Page de gestion des machines virtuelles.", "Virtual machine management page."), "Home Assistant": L("Page de la domotique.", "Home automation page."), Plex: L("Films et séries.", "Films and series."),
  iPerf: L("Mesure de débit.", "Speed measurement."), WSD: L("Découverte d'appareils par Windows.", "Device discovery by Windows."), NUT: L("État d'un onduleur.", "Status of a UPS."), WireGuard: L("Accès distant chiffré (VPN).", "Encrypted remote access (VPN)."), OpenVPN: L("Accès distant chiffré (VPN).", "Encrypted remote access (VPN).")
});
const USE = () => ({ web: L("Page web d'un appareil ou d'une application.", "Web page of a device or an app."), admin: L("Sert à administrer l'appareil.", "Used to manage the device."), files: L("Partage de fichiers.", "File sharing."), base: L("Base de données : réservée en principe aux applications qui s'en servent.", "Database: normally kept for the apps that use it."), media: L("Son, image ou diffusion.", "Sound, picture or streaming."), other: L("Usage à identifier.", "Use to be identified.") });

export function portlist(box) {
  let q = "", fam = "", was = "";
  const field = h("input", { type: "search", placeholder: L("Port, service ou appareil", "Port, service or device"), "aria-label": L("Rechercher", "Search"), oninput: () => { q = field.value.trim(); draw(); } });
  const auto = h("button", { type: "button", onclick: () => settings(() => seen.now()) }, icon("security"), h("span")), chips = h("div.chips"), info = h("p.hint"), list = h("ul.dpl");
  fill(box, h("section.panel", h("div.tools.svc", h("label.search", icon("search"), field), h("span.grow"), auto), chips, info, list));
  const cap = t => t.charAt(0).toUpperCase() + t.slice(1);
  const line = (g, who, about, use) => {
    const k = family(g.p), name = NAMES[g.p], p = proto(g.p);
    return h("li.dpr.k-" + k, h("div.dpn", h("b.num", g.p), h("span", name || L("Inconnu", "Unknown"))),
      h("div.dpa", h("p", about[name] || use[k]), h("small", cap(kinds()[k]), p && ", " + L("en général ", "usually ") + PROTO[p])),
      h("ul.dpd", g.ids.map(id => { const c = who.get(id), url = site(c.ip, g.p); return h("li" + (g.fresh.includes(id) ? ".new" : ""),
        h("button.plain", { type: "button", onclick: () => device(c.ip || c.id) }, devIcon(c, true), h("span", c.name || c.ip), h("small.num", c.ip)), g.fresh.includes(id) && h("span.pill.us", L("Nouveau", "New")),
        url && h("a.btn", { href: url, target: "_blank", rel: "noreferrer noopener", title: url }, icon("globe"), L("Ouvrir", "Open"))); })));
  };
  function draw() {
    const r = state(); text(auto.lastChild, r?.on ? r.total ? L(`Vérification : ${r.done} sur ${r.total}`, `Checking: ${r.done} of ${r.total}`) : L("Vérification…", "Checking…") : L("Vérification des ports", "Port checks")); auto.title = r?.nets.length ? rhythm(r) : L("Aucun réseau choisi", "No network chosen");
    const rows = (S.net?.clients || []).filter(c => !c.hidden && doors(c.id)).map(c => ({ c, id: c.id, open: doors(c.id).open, fresh: doors(c.id).new })), who = new Map(rows.map(x => [x.id, x.c]));
    const sig = JSON.stringify([q, fam, !!r, rows.map(x => [x.id, x.c.name, x.c.ip, x.c.on, x.c.type, x.open, x.fresh])]); if (sig === was) return; was = sig;
    const l = q.toLowerCase(), all = group(rows).map(g => {
      if (!q || has([g.p], q)) return g;
      const ids = /^\d+$/.test(q) ? [] : g.ids.filter(id => [who.get(id).name, who.get(id).ip].some(v => String(v || "").toLowerCase().includes(l)));
      return ids.length ? { ...g, ids } : null;
    }).filter(Boolean), n = {}; for (const g of all) n[family(g.p)] = (n[family(g.p)] || 0) + 1;
    const shown = all.filter(g => !fam || family(g.p) === fam), nk = kinds();
    fill(chips, all.length > 0 && [["", L("Tous", "All"), all.length], ...KINDS.filter(k => n[k] || k === fam).map(k => [k, cap(nk[k]), n[k] || 0])].map(([k, t, c]) => h("button.chip", { type: "button", "aria-pressed": String(k === fam), onclick: () => { fam = k; draw(); } }, t, " ", h("small", num(c)))));
    text(info, !r ? L("Lecture du relevé…", "Reading the results…") : shown.length ? L("Ports qui ont répondu à la dernière vérification, depuis votre réseau. Le service indiqué est l'usage habituel du port.", "Ports that answered the last check, from your network. The service shown is the usual one for the port.")
      : rows.some(x => x.open.length) ? L("Aucun port ne correspond.", "No matching port.") : r.nets.length ? L("Aucun port ouvert trouvé pour l'instant.", "No open port found so far.") : L("Aucune vérification faite : choisissez le réseau à vérifier avec le bouton « Vérification des ports ».", "Nothing checked yet: choose the network to check with the “Port checks” button."));
    const about = ABOUT(), use = USE(); fill(list, shown.map(g => line(g, who, about, use)));
  }
  const seen = watch(draw), drop = on("net conf", draw); draw();
  return () => { drop(); seen.stop(); };
}
