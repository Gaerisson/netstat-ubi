// Recherche de la passerelle et des compléments : on propose des adresses, on n'enregistre rien et on n'essaie aucun identifiant.
import { h, icon, fill, text } from "./dom.js";
import { S, api } from "./state.js";
import { L, fault, num } from "./i18n.js";
import { sheet } from "./switches.js";
import { source, pveSheet, ask, SRC } from "./pages/settings.js";

/** Réseau /24 de l'adresse par laquelle cette page est ouverte, s'il s'agit d'une adresse IPv4 privée. */
export const here = (host = location.hostname) => /^(10|192\.168|172\.(1[6-9]|2\d|3[01]))(\.\d{1,3}){2,3}$/.test(host) && host.split(".").length === 4 ? host.replace(/\d+$/, "0/24") : "";

/** Formulaire commun : un réseau, un bouton, un résultat. `run` reçoit le réseau et l'accord éventuel. */
function finder(label, about, run) {
  const net = h("input", { value: here(), placeholder: "192.168.1.0/24", required: true, autocomplete: "off", spellcheck: false }), out = h("div.result", { "aria-live": "polite" }), err = h("p.err", { role: "alert" });
  const b = h("button", { type: "submit" }, icon("search"), label);
  const go = async force => {
    text(err, ""); b.disabled = true;
    try { await run(net.value.trim(), force, out); } catch (x) {
      fill(out);
      if (x.code !== "honeypot") text(err, x.code === "invalid" ? L("Indiquez un réseau privé, par exemple 192.168.1.0/24.", "Enter a private network, for example 192.168.1.0/24.") : fault(x.code));
      else ask(L("Adresses pièges inconnues", "Decoy addresses unknown"), L("La passerelle n'a pas donné la liste de ses adresses pièges (honeypots). La recherche peut en toucher une et déclencher une alerte de sécurité dans UniFi.", "The gateway did not give the list of its decoy addresses (honeypots). The search may touch one and raise a security alert in UniFi."), L("Chercher quand même", "Search anyway"), () => go(true));
    }
    b.disabled = false;
  };
  const el = h("form.set.find", { onsubmit: e => { e.preventDefault(); go(); } }, h("p.about", about), h("label.fld", h("span", L("Réseau", "Network")), net), out, err, h("div.acts", b));
  return { el, go, net };
}

/** Passerelle : deux adresses essayées, sans attendre un clic quand le réseau est connu. */
export function gateway(found) {
  const f = finder(L("Chercher ma passerelle", "Find my gateway"), L("Deux adresses sont essayées, celles qui finissent par .1 et .254. Aucune clé n'est envoyée.", "Two addresses are tried, those ending in .1 and .254. No key is sent."), async (net, force, out) => {
    fill(out, h("p.wait", L("Recherche en cours…", "Searching…")));
    const r = await api("detect", { net, gateway: true, ...(force && { force }) }), x = r.found[0];
    fill(out, x ? h("p.good", icon("check"), L(`Passerelle trouvée : ${x.name || x.url}. Son adresse est inscrite plus bas.`, `Gateway found: ${x.name || x.url}. Its address is filled in below.`)) : h("p.bad", icon("warn"), L("Aucune passerelle UniFi à ces adresses. Saisissez la sienne plus bas.", "No UniFi gateway at these addresses. Enter its address below.")));
    if (x) found(x.url);
  });
  if (f.net.value && !S.conf.unifi.enabled) f.go();
  return f.el;
}

/** Compléments : tout le réseau, à la demande. Chaque service trouvé ouvre son formulaire déjà rempli. */
export function extras() {
  const list = h("div.swl"), seen = new Set(), draws = [];
  let el, tied = 0;
  const add = x => {
    if (x.src === "unifi" || seen.has(x.url)) return;
    seen.add(x.url);
    const linked = x.src === "webswitch" ? Object.values(S.conf.switches || {}).some(s => s.host === new URL(x.url).hostname) : x.src === "proxmox" ? Object.values(S.conf.proxmox || {}).some(p => p.url === x.url) : S.conf[x.src]?.enabled;
    if (linked) { tied++; return; }
    if (x.src === "webswitch") {
      const u = new URL(x.url), host = u.hostname;
      list.append(h("button", { type: "button", onclick: () => sheet(null, { host, port: +u.port || 80, version: "web", brand: x.name }) }, icon("d-network"), h("span", h("b", x.name || L("Switch sans SNMP", "Switch without SNMP")), h("small", x.url))));
      return;
    }
    const name = SRC[x.src].name;
    if (x.src === "proxmox") {
      list.append(h("button", { type: "button", onclick: () => pveSheet(null, x.url) }, icon("d-server"), h("span", h("b", name), h("small", x.url))));
      return;
    }
    const s = source(x.src, null, x.url); draws.push(s.draw);
    list.append(h("details", h("summary", `${name}, ${x.url}`), s.el));
  };
  const f = finder(L("Chercher les compléments", "Find extras"), L("Facultatif. AdGuard Home, Proxmox, Nginx Proxy Manager, Portainer, Uptime Kuma et Home Assistant sont reconnus à leur page d'accueil, sans aucun identifiant. Les adresses pièges de la passerelle sont évitées si elle est reliée.", "Optional. AdGuard Home, Proxmox, Nginx Proxy Manager, Portainer, Uptime Kuma and Home Assistant are recognised by their home page, without any credential. The gateway's decoy addresses are avoided if it is connected."), async (net, force, out) => {
    await api("detect", { net, ...(force && { force }) });
    for (;;) {
      const r = await api("detect");
      r.found.forEach(add);
      const n = r.found.filter(x => x.src !== "unifi").length;
      fill(out, h("p" + (r.on ? ".wait" : ""), r.on ? L(`${num(r.done)} adresses essayées sur ${num(r.total)}`, `${num(r.done)} of ${num(r.total)} addresses tried`) : n && tied >= n ? L(`Recherche finie : tout ce qui a été trouvé est déjà relié (${num(n)}).`, `Search finished: everything found is already connected (${num(n)}).`) : n ? L(`Recherche finie : ${num(n)} service(s) trouvé(s). Ouvrez-en un pour le relier.`, `Search finished: ${num(n)} service(s) found. Open one to connect it.`) : L("Recherche finie : aucun service reconnu. Vous pourrez les ajouter à la main dans Réglages.", "Search finished: no service recognised. You can add them by hand in Settings.")));
      if (!r.on) return;
      await new Promise(ok => setTimeout(ok, 700));
      if (!el.isConnected) { api("detect", { stop: true }).catch(() => {}); return; }
    }
  });
  el = h("div", f.el, list);
  return { el, draw: () => draws.forEach(d => d()) };
}
