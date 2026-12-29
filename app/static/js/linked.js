// Fiche d'un appareil : ses sondes, sa machine Proxmox et ses domaines, s'il y en a.
import { h, fill } from "./dom.js";
import { link } from "./link.js";
import { S, api, now } from "./state.js";
import { L, num, bytes, ago } from "./i18n.js";
import { STATE, tone, pct, beats, open } from "./monitor.js";
import { tunnelHost, portPill, boxDot, sick } from "./hosting.js";
import { behind, same, lastBackup, certPill, meter } from "./pages/services.js";

export async function linked(box, c, close) {
  const some = Object.values(S.conf.proxmox || {}).some(p => p.enabled) || ["npm", "frp", "portainer"].some(k => S.conf[k]?.enabled), mine = Object.values(S.conf.monitors || {}).length > 0;
  const [m, x] = await Promise.all([mine ? api("monitors").catch(() => null) : null, some ? api("modules").catch(() => null) : null]);
  const rows = (m?.rows || []).filter(r => r.dev === c.id || r.target === c.ip);
  let guest, pve;
  for (const m of Object.values(x?.proxmox || {})) { const g = m.net?.guests.find(g => g.macs.includes(c.id) || behind(g)?.id === c.id); if (g) { guest = g; pve = m; break; } }
  const hosts = (x?.npm?.net?.hosts || []).filter(n => n.host === c.ip || same(n.host, c));
  const tunnels = (x?.frp?.net?.proxies || []).filter(t => t.local && (tunnelHost(t) === c.ip || same(tunnelHost(t), c)));
  const envs = (x?.portainer?.net?.envs || []).filter(e => e.containers.length && (e.host === c.ip || same(e.host, c)));
  const last = guest && lastBackup(pve.net.backups, guest.id);
  const parts = [
    rows.map(r => h("div", h("i.dot." + (tone(r.state) || "none")), h("b", r.name || r.target), h("span", STATE()[r.state]), h("small", pct(r.up["24"]) + L(" sur 24 h", " over 24 h")), h("span.grow"), h("button.plain", { type: "button", onclick: () => { close(); open(r); } }, L("Voir la sonde", "View check")), beats(r.beats))),
    guest && h("div", h("i.dot." + (guest.on ? "good" : "none")), h("b", (guest.kind === "lxc" ? L("Conteneur Proxmox ", "Proxmox container ") : L("Machine Proxmox ", "Proxmox machine ")) + guest.id), h("span", L("sur ", "on ") + guest.node), last && h("small", last.ok ? L("sauvegardé il y a ", "backed up ") + ago(now() / 1000 - last.t) + L("", " ago") : L("dernière sauvegarde en échec", "last backup failed"))),
    guest?.on && [meter(L("Processeur", "CPU"), guest.cpu == null ? null : guest.cpu * 100), meter(L("Mémoire", "Memory"), guest.maxmem ? guest.mem / guest.maxmem * 100 : null, guest.maxmem && `${bytes(guest.mem)} / ${bytes(guest.maxmem)}`)],
    hosts.map(n => h("div", h("i.dot." + (!n.on ? "none" : n.ok === false ? "bad" : "good")), h("b", n.domains.flatMap((d, i) => [i > 0 && ", ", link(d, { scheme: n.ssl ? "https" : "http" })])), h("small", L("vers le port ", "to port ") + num(n.port).replace(/\D/g, "")), certPill(n.cert))),
    tunnels.map(t => h("div", h("i.dot." + (t.on ? "good" : "none")), h("b", L("Tunnel FRP ", "FRP tunnel ") + t.name), h("small", `${t.type.toUpperCase()} ${t.local}`))),
    envs.map(e => h("details", h("summary", h("b", L(`Docker : ${num(e.containers.filter(b => b.state === "running").length)} conteneur(s) en marche`, `Docker: ${num(e.containers.filter(b => b.state === "running").length)} container(s) running`)), e.containers.some(sick) && h("span.warnt", L(" dont un en mauvaise santé", " with one unhealthy"))),
      h("ul.plain", e.containers.map(b => h("li.inl", boxDot(b), h("span", b.name), b.ports.map(p => portPill(e.host, p))))))),
  ].flat(3).filter(Boolean);
  if (!parts.length || !box.isConnected) return;
  box.hidden = false; box.classList.add("linked"); fill(box, h("h3", L("Surveillance et services", "Monitoring and services")), parts);
}
