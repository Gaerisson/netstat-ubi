// Le système d'un PC, d'un serveur ou d'une machine virtuelle : ce qu'en disent son lecteur, Proxmox et Portainer, réuni en un seul bloc.
import { h, icon, fill } from "./dom.js";
import { S, api, now } from "./state.js";
import { L, num, bytes, ago } from "./i18n.js";
import { behind, same, meter } from "./pages/services.js";

export const PC = new Set(["laptop", "desktop", "nas", "server", "dns", "proxy", "vm", "hypervisor"]);
const any = o => Object.values(o || {}).some(x => x.enabled);
const host = u => { try { return new URL(u).hostname; } catch { return ""; } };
const clean = o => Object.fromEntries(Object.entries(o).filter(([, v]) => v != null && v !== ""));

/** Appareil dont parle une machine suivie : par son adresse, puis par son nom. */
export const mine = (m, c) => !!c.ip && m.host === c.ip || [m.name, m.net?.host].some(n => n && same(n, c));
/** Un PC éteint n'est pas une panne : seul son silence est dit, avec ses derniers réglages connus. */
export const live = m => !m.error && !!m.net;

export function ofMachine(m) {
  const n = m.net || {}, on = live(m), tux = n.kind === "linux";
  return { from: tux ? "node_exporter" : "windows_exporter", quiet: !on, ...clean({ os: n.os === "Linux" ? "" : n.os, [tux ? "kernel" : "build"]: n.build, model: n.model, cores: n.cores }),
    ...on && clean({ boot: n.boot, load: n.load, procs: n.procs, cpu: n.cpu, mem: n.mem, maxmem: n.maxmem }), ...on && clean({ rx: n.rx, tx: n.tx, temp: n.temp, swap: n.swap, maxswap: n.maxswap, failed: n.failed, hist: n.hist }), ...on && { disks: n.disks || [], reboot: n.reboot } };
}
const ofProxmox = (g, more) => ({ from: "Proxmox", ...clean({ cores: g.maxcpu || null, ...more }), quiet: !g.on,
  ...g.on && { cpu: g.cpu, mem: g.mem, maxmem: g.maxmem, boot: g.uptime ? now() / 1000 - g.uptime : null, disks: g.disk && g.maxdisk ? [{ name: "", used: g.disk, total: g.maxdisk }] : [] } });

/** Toutes les sources d'un appareil, la plus précise d'abord. */
export function sources(c, x) {
  const out = [], pve = Object.entries(x?.proxmox || {}), m = Object.values(x?.machines || {}).find(m => mine(m, c));
  if (m) out.push(ofMachine(m));
  for (const [id, p] of pve) {
    const nodes = p.net?.nodes || [], n = nodes.find(n => same(n.name, c)) || (nodes.length === 1 && c.ip && host(S.conf.proxmox?.[id]?.url) === c.ip ? nodes[0] : null);
    if (n) out.push(ofProxmox(n, { os: n.sys?.os, model: n.sys?.model, kernel: n.sys?.kernel, load: n.sys?.load }));
    const g = (p.net?.guests || []).find(g => g.macs.includes(c.id) || c.id && behind(g)?.id === c.id);
    if (g) out.push(ofProxmox(g, { os: g.os, asleep: g.on ? null : true }));
  }
  const e = (x?.portainer?.net?.envs || []).find(e => e.sys && (e.host === c.ip || same(e.host, c)));
  if (e) out.push({ from: "Portainer", ...clean({ os: e.sys.os, kernel: e.sys.kernel, arch: e.sys.arch, cores: e.sys.cores, maxmem: e.sys.maxmem, docker: e.sys.docker }) });
  return out;
}
export function merge(l) {
  const known = l.filter(x => x.quiet != null);       // Portainer ne dit pas si la machine est allumée
  return l.length ? { ...Object.assign({}, ...[...l].reverse()), from: [...new Set(l.map(x => x.from))], quiet: known.length > 0 && known.every(x => x.quiet) } : null;
}

export const facts = o => [[L("Système", "System"), o.os ? o.os + (o.build ? ` (${o.build})` : "") : o.kernel && "Linux"], [L("Processeur", "Processor"), [o.model, o.cores && L(`${num(o.cores)} cœur(s)`, `${num(o.cores)} core(s)`)].filter(Boolean).join(", ")],
  [L("Noyau", "Kernel"), [o.kernel, o.arch].filter(Boolean).join(", ")], [L("Démarré depuis", "Up for"), o.boot && ago(Math.max(1, now() / 1000 - o.boot))], [L("Charge moyenne", "Load average"), o.load != null && num(o.load, 2)],
  [L("Processus", "Processes"), o.procs && num(o.procs)], ["Docker", o.docker], [L("Mémoire", "Memory"), o.mem == null && o.maxmem && bytes(o.maxmem)]].filter(([, v]) => v);

export const gauges = o => [o.cpu !== undefined && meter(L("Processeur", "CPU"), o.cpu == null ? null : o.cpu * 100), o.mem != null && o.maxmem && meter(L("Mémoire", "Memory"), o.mem / o.maxmem * 100, `${bytes(o.mem)} / ${bytes(o.maxmem)}`),
  ...(o.disks || []).map(d => meter(L("Disque ", "Disk ") + (d.name || ""), d.total ? d.used / d.total * 100 : null, d.total && L(`${bytes(d.total - d.used)} libres sur ${bytes(d.total)}`, `${bytes(d.total - d.used)} free of ${bytes(d.total)}`)))].filter(Boolean);

export const restart = () => h("span.pill", icon("undo"), L("Redémarrage attendu", "Restart pending"));

/** Bloc « Système » de la fiche d'un appareil, relu tant qu'elle est ouverte. */
export async function system(box, c, close) {
  const add = async linux => { close(); (await import("./pages/settings.js")).pcSheet(null, `http://${c.ip}:${linux ? 9100 : 9182}`, c.name); };
  const read = any(S.conf.proxmox) || any(S.conf.machines) || S.conf.portainer?.enabled;
  for (let first = true; first || box.isConnected; first = false) {
    const x = read ? await api("modules").catch(() => null) : null, o = merge(sources(c, x)), pc = PC.has(c.type) && !!c.ip;
    const offer = pc && !o?.from.some(f => f.endsWith("exporter")) && o?.cpu === undefined;
    if (!box.isConnected || (!o && !offer)) return;
    box.hidden = false; box.classList.add("sysbox");
    fill(box, h("h3", L("Système", "System"), o?.reboot && restart()),
      o?.quiet && h("p.hint", L("Éteint ou injoignable : les mesures reviendront avec lui.", "Off or unreachable: readings will come back with it.")),
      o && h("div.sysg", h("dl", facts(o).map(([k, v]) => h("div", h("dt", k), h("dd", v)))), h("div", gauges(o))),
      o && h("p.hint", L("Lu par ", "Read from ") + o.from.join(", ") + "."),
      offer && h("div.sysadd", h("p.hint", L("Processeur, mémoire et disques peuvent s'afficher ici, avec un petit lecteur gratuit installé sur cette machine.", "CPU, memory and disks can show here, with a small free reader installed on this machine.")),
        h("div.acts", h("button", { type: "button", onclick: () => add(false) }, icon("plus"), L("C'est un Windows", "It runs Windows")), h("button", { type: "button", onclick: () => add(true) }, icon("plus"), L("C'est un Linux", "It runs Linux")))));
    if (!read) return;
    await new Promise(ok => setTimeout(ok, 15000));
  }
}
