// Fiche d'un appareil : ses sondes, sa machine Proxmox et ses domaines, s'il y en a.
import { h, fill } from "./dom.js";
import { S, api, now } from "./state.js";
import { L, num, bytes, ago } from "./i18n.js";
import { STATE, tone, pct, beats, open } from "./monitor.js";
import { behind, same, lastBackup, certPill, meter } from "./pages/services.js";

export async function linked(box, c, close) {
  const some = ["proxmox", "npm"].some(k => S.conf[k]?.enabled), mine = Object.values(S.conf.monitors || {}).length > 0;
  const [m, x] = await Promise.all([mine ? api("monitors").catch(() => null) : null, some ? api("modules").catch(() => null) : null]);
  const rows = (m?.rows || []).filter(r => r.dev === c.id || r.target === c.ip);
  const guest = x?.proxmox?.net?.guests.find(g => g.macs.includes(c.id) || behind(g)?.id === c.id), hosts = (x?.npm?.net?.hosts || []).filter(n => n.host === c.ip || same(n.host, c));
  const last = guest && lastBackup(x.proxmox.net.backups, guest.id);
  const parts = [
    rows.map(r => h("div", h("i.dot." + (tone(r.state) || "none")), h("b", r.name || r.target), h("span", STATE()[r.state]), h("small", pct(r.up["24"]) + L(" sur 24 h", " over 24 h")), h("span.grow"), h("button.plain", { type: "button", onclick: () => { close(); open(r); } }, L("Voir la sonde", "View check")), beats(r.beats))),
    guest && h("div", h("i.dot." + (guest.on ? "good" : "none")), h("b", (guest.kind === "lxc" ? L("Conteneur Proxmox ", "Proxmox container ") : L("Machine Proxmox ", "Proxmox machine ")) + guest.id), h("span", L("sur ", "on ") + guest.node), last && h("small", last.ok ? L("sauvegardé il y a ", "backed up ") + ago(now() / 1000 - last.t) + L("", " ago") : L("dernière sauvegarde en échec", "last backup failed"))),
    guest?.on && [meter(L("Processeur", "CPU"), guest.cpu == null ? null : guest.cpu * 100), meter(L("Mémoire", "Memory"), guest.maxmem ? guest.mem / guest.maxmem * 100 : null, guest.maxmem && `${bytes(guest.mem)} / ${bytes(guest.maxmem)}`)],
    hosts.map(n => h("div", h("i.dot." + (!n.on ? "none" : n.ok === false ? "bad" : "good")), h("b", n.domains.join(", ")), h("small", L("vers le port ", "to port ") + num(n.port).replace(/\D/g, "")), certPill(n.cert))),
  ].flat(3).filter(Boolean);
  if (!parts.length || !box.isConnected) return;
  box.hidden = false; box.classList.add("linked"); fill(box, h("h3", L("Surveillance et services", "Monitoring and services")), parts);
}
