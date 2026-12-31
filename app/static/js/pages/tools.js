import { h, icon, fill, text, toast } from "../dom.js";
import { S, api, client, nameOf } from "../state.js";
import { L, num, rate, bytes, fault } from "../i18n.js";
import { port } from "../doors.js";
import { seg } from "../panels.js";
import { spark } from "../charts.js";
import { netem, card } from "../netem.js";
import { sortable } from "../sortable.js";

const KINDS = () => ({
  ping: ["pulse", "Ping", L("L'appareil répond-il, en combien de temps, et perd-on des paquets ?", "Does the device answer, how fast, and are packets lost?")],
  trace: ["network", L("Itinéraire", "Route"), L("Les routeurs traversés jusqu'à la destination, un par un.", "The routers crossed to the destination, one by one.")],
  dns: ["dns", "DNS", L("La même question posée à plusieurs serveurs, pour comparer réponses et délais.", "The same question asked to several servers, to compare answers and delays.")],
  ports: ["lock", L("Ports ouverts", "Open ports"), L("Les services qui répondent sur un appareil de votre réseau. Les adresses pièges de la passerelle ne sont jamais sollicitées.", "The services answering on a device of your network. Gateway decoy addresses are never contacted.")],
  wake: ["play", L("Réveil", "Wake up"), L("Allume un appareil éteint par le réseau. Le réveil doit être permis dans son BIOS et son système.", "Turns on a sleeping device over the network. It must be allowed in its BIOS and system.")],
  speed: ["usage", L("Débit", "Throughput"), L("Le débit réel entre deux points de votre réseau.", "The real throughput between two points of your network.")],
  loss: ["filter", L("Perte et latence", "Loss and delay"), L("Dégrade volontairement, pour un temps limité, la liaison d'une de vos machines Linux ou Proxmox.", "Deliberately degrades, for a limited time, the link of one of your Linux or Proxmox machines.")],
});
const fld = (t, e, note) => h("label.fld", h("span", t), e, note && h("small", note));
const ms = x => x == null ? "" : num(x, x < 10 ? 1 : 0) + " ms";
const facts = (...l) => h("dl.nfacts", l.filter(Boolean).map(([t, d, cls]) => [h("dt", t), h("dd" + (cls ? "." + cls : ""), d)]));
const table = (head, rows) => h("div.tw", sortable("tool-" + head.join("|"), h("table", h("thead", h("tr", head.map(t => h("th", t)))), h("tbody", rows))));
const who = ip => { const n = nameOf(ip); return n ? [n, " ", h("small", ip)] : ip; };

/** Résultat de chaque outil : lignes au fil de l'eau, puis bilan. */
const SHOW = {
  ping(r) {
    const ok = r.rows.filter(x => x.ms != null), sp = h("div.pingline"), s = r.sum;
    if (ok.length > 1) spark(sp, ok.map(x => x.ms));
    return [s && facts([L("Réponses", "Answers"), `${s.got} / ${s.sent}`, s.got === s.sent ? "good" : "bad"], [L("Perte", "Loss"), num(s.loss || 0, 1) + " %", s.loss ? "bad" : "good"],
      s.avg != null && [L("Délai moyen", "Average delay"), ms(s.avg)], s.min != null && [L("Du plus court au plus long", "Shortest to longest"), ms(s.min) + L(" à ", " to ") + ms(s.max)], s.jitter != null && [L("Variation", "Jitter"), ms(s.jitter)]),
      ok.length > 1 && sp, table([L("Essai", "Try"), L("Délai", "Delay")], r.rows.map(x => h("tr", h("td", x.n), h("td", { "data-v": x.ms ?? "" }, x.ms != null ? ms(x.ms) : h("span.st.bad", fault(x.error) || L("Sans réponse", "No answer"))))))];
  },
  trace: r => [r.sum && h("p", r.sum.end ? L(`Destination atteinte en ${r.sum.hops} étapes.`, `Destination reached in ${r.sum.hops} hops.`) : L("La destination n'a pas répondu. Elle peut fonctionner et ignorer ce type de test.", "The destination did not answer. It may work and ignore this kind of test.")),
    table([L("Étape", "Hop"), L("Routeur", "Router"), L("Délai", "Delay")], r.rows.map(x => h("tr", h("td", x.ttl), h("td", x.ip ? who(x.ip) : h("span.st.idle", L("Muet", "Silent"))), h("td", { "data-v": x.ms ?? "" }, ms(x.ms)))))],
  dns: r => [r.sum && r.rows.length > 1 && h("p", r.sum.same ? L("Tous les serveurs donnent la même réponse.", "All servers give the same answer.") : L("Les réponses diffèrent. C'est normal pour un site réparti dans le monde ou un nom que votre filtre bloque ; sinon, vérifiez le serveur isolé.", "The answers differ. That is normal for a site spread over the world or a name your filter blocks; otherwise check the odd server.")),
    table([L("Serveur", "Server"), L("Délai", "Delay"), L("Réponse", "Answer")], r.rows.map(x => h("tr", h("td", who(x.server)), h("td", { "data-v": x.ms ?? "" }, ms(x.ms)),
      h("td.wrap", x.error ? h("span.st.bad", fault(x.error)) : x.records.length ? x.records.map(d => h("div", h("span.tag", d.type), " ", d.data)) : L("Aucun enregistrement", "No record")))))],
  ports: r => [r.sum && h("p", r.sum.open ? L(`${r.sum.open} port${r.sum.open > 1 ? "s" : ""} ouvert${r.sum.open > 1 ? "s" : ""} sur ${r.sum.tried} essayés.`, `${r.sum.open} open port${r.sum.open > 1 ? "s" : ""} out of ${r.sum.tried} tried.`) : L(`Aucun port ouvert parmi les ${r.sum.tried} essayés.`, `No open port among the ${r.sum.tried} tried.`)),
    r.rows.length > 0 && table([L("Port", "Port"), "Service", L("Ce qu'il annonce", "What it says"), ""], r.rows.map(x => h("tr", h("td", x.port), h("td", port(x.port).replace(/ ?\d+$/, "") || (x.kind || "—").toUpperCase()), h("td.wrap", [x.title, x.server, x.text].filter(Boolean).join(", ") || "—"),
      h("td", x.kind && h("a.btn", { href: `${x.kind}://${r.ip}:${x.port}/`, target: "_blank", rel: "noreferrer noopener" }, icon("open"), L("Ouvrir", "Open"))))))],
  wake: r => [h("p", !r.sum ? L("Signal envoyé. On attend que l'appareil réponde…", "Signal sent. Waiting for the device to answer…") : r.sum.before ? L("Cet appareil était déjà allumé.", "This device was already on.") : r.sum.awake ? L("L'appareil répond : il est réveillé.", "The device answers: it is awake.") :
    L("Aucune réponse. L'appareil est peut-être long à démarrer, ou le signal ne sort pas du conteneur Docker : en réseau « bridge », il reste souvent bloqué. Mettez alors le conteneur en réseau « host ».", "No answer. The device may be slow to start, or the signal does not leave the Docker container: in “bridge” networking it often stays inside. In that case use “host” networking."))],
  speed: r => { const sp = h("div.pingline"); if (r.rows.length > 1) spark(sp, r.rows.map(x => x.bps));
    const last = r.rows.at(-1);
    return [r.sum ? facts([L("Débit moyen", "Average throughput"), rate(r.sum.bps / 1e6)], [L("Échangé", "Transferred"), bytes(r.sum.bytes) + L(" en ", " in ") + num(r.sum.secs, 1) + " s"], [L("Sens", "Direction"), r.sum.reverse ? L("du serveur vers NetStat", "from the server to NetStat") : L("de NetStat vers le serveur", "from NetStat to the server")], r.sum.again != null && [L("Paquets renvoyés", "Resent packets"), num(r.sum.again)]) : last && h("p", h("b", rate(last.bps / 1e6))), r.rows.length > 1 && sp]; },
};

/** Débit entre ce navigateur et NetStat. */
function browser() {
  const out = h("div", { role: "status" }), go = h("button.pri", { type: "button" }, icon("play"), L("Mesurer depuis ce navigateur", "Measure from this browser")), res = {};
  const show = t => fill(out, t && h("p.hint", t), (res.down || res.up) && facts(res.down && [L("Réception", "Download"), rate(res.down)], res.up && [L("Envoi", "Upload"), rate(res.up)]));
  let ctl;
  go.onclick = async () => {
    go.disabled = true; ctl = new AbortController(); res.down = res.up = 0;
    try {
      const r = await fetch("/api/speed", { signal: ctl.signal, cache: "no-store" });
      if (!r.ok) throw Object.assign(new Error(), { code: (await r.json().catch(() => ({}))).error || "http:" + r.status });
      const rd = r.body.getReader(), t0 = performance.now(); let n = 0, seen = 0;
      for (;;) { const { done, value } = await rd.read(); if (done) break; n += value.length; const t = performance.now(); if (t - seen > 250) { seen = t; res.down = n * 0.008 / Math.max(t - t0, 1); show(L("Réception en cours…", "Downloading…")); } }
      res.down = n * 0.008 / Math.max(performance.now() - t0, 1); show(L("Envoi en cours…", "Uploading…"));
      const blob = new Blob(Array.from({ length: 16 }, () => new Uint8Array(1 << 20))); let sent = 0; const t1 = performance.now();
      while (performance.now() - t1 < 5000) {
        const u = await fetch("/api/speed", { method: "POST", headers: { "X-NetStat": "1" }, body: blob, signal: ctl.signal }), d = await u.json();
        if (!u.ok) throw Object.assign(new Error(), { code: d.error });
        sent += d.bytes; res.up = sent * 0.008 / (performance.now() - t1); show(L("Envoi en cours…", "Uploading…"));
      }
      show("");
    } catch (e) { if (e.name !== "AbortError") fill(out, h("p.err", { role: "alert" }, fault(e.code) || L("La mesure s'est interrompue.", "The measure stopped."))); }
    go.disabled = false;
  };
  return { el: h("section", h("h3", L("De ce navigateur à NetStat", "From this browser to NetStat")), h("p.hint", L("Mesure le Wi-Fi ou le câble de l'appareil que vous tenez. Le résultat est aussi limité par la puissance donnée au conteneur NetStat.", "Measures the Wi-Fi or cable of the device you are holding. The power given to the NetStat container also limits the result.")), h("div.acts", go), out), stop: () => ctl?.abort() };
}

/** Commandes de dégradation : NetStat les écrit, vous les lancez. */
function loss() {
  const I = (v, max, step = 1) => h("input", { type: "number", min: 0, max, step, value: v }), dev = h("input", { value: "eth0", maxlength: 15, spellcheck: "false" }), sel = h("select"),
    delay = I(100, 5000), jitter = I(20, 5000), drop = I(2, 100, .1), cap = I(0, 10000), secs = I(120, 3600), ok = h("input", { type: "checkbox" }), out = h("div");
  const WHY = () => ({ dev: L("Nom d'interface refusé.", "Interface name refused."), delay: L("Latence : de 0 à 5000 ms.", "Delay: 0 to 5000 ms."), jitter: L("La variation ne peut pas dépasser la latence.", "The variation cannot exceed the delay."), loss: L("Perte : de 0 à 100 %.", "Loss: 0 to 100%."), rate: L("Débit : de 0 à 10000 Mbit/s.", "Rate: 0 to 10000 Mbit/s."), secs: L("Durée : de 5 à 3600 secondes.", "Duration: 5 to 3600 seconds."), empty: L("Indiquez au moins une latence, une perte ou un débit.", "Give at least a delay, a loss or a rate.") });
  const line = (t, cmd) => { const a = h("textarea", { readonly: true, rows: 3, value: cmd, "aria-label": t }); return h("div.fld", h("span", t), a, h("div.acts", h("button", { type: "button", onclick: async () => { try { await navigator.clipboard.writeText(cmd); toast(L("Commande copiée", "Command copied")); } catch { a.select(); document.execCommand("copy") && toast(L("Commande copiée", "Command copied")); } } }, L("Copier", "Copy")))); };
  const draw = () => {
    const r = netem({ dev: dev.value.trim(), delay: delay.value, jitter: jitter.value, loss: drop.value, rate: cap.value, secs: secs.value });
    fill(out, r.error ? h("p.err", { role: "alert" }, WHY()[r.error]) : !ok.checked ? h("p.hint", L("Cochez la confirmation pour afficher les commandes.", "Tick the confirmation to show the commands.")) : [line(L("Lancer le test, en root sur la machine ou l'hôte Proxmox", "Start the test, as root on the machine or Proxmox host"), r.start), line(L("Arrêter avant la fin", "Stop early"), r.stop)]);
  };
  for (const e of [dev, delay, jitter, drop, cap, secs, ok]) e.oninput = draw;
  sel.onchange = () => { if (sel.value) { dev.value = sel.value; draw(); } };
  const pick = fld(L("Machine Proxmox", "Proxmox machine"), sel, L("Remplit l'interface de sa première carte réseau. Si le pare-feu Proxmox est actif sur cette carte, le nom reste valable.", "Fills the interface of its first network card. The name stays valid when the Proxmox firewall is on for that card."));
  pick.hidden = true;
  api("modules").then(m => { const g = Object.values(m.proxmox || {}).flatMap(p => p.net?.guests || []); pick.hidden = !g.length; fill(sel, h("option", { value: "" }, L("Choisir…", "Choose…")), g.map(x => h("option", { value: card(x) }, `${x.name} (${x.id})`))); }, () => {});
  draw();
  return h("div.pb", h("p.warn", L("La machine visée sera vraiment ralentie pendant le test, avec tous ses services. Ne choisissez que vos propres machines, jamais l'interface par laquelle vous pilotez l'hôte.", "The targeted machine really slows down during the test, with all its services. Only pick your own machines, never the interface you manage the host through.")),
    h("p.hint", L("NetStat n'a aucun accès à vos machines : il prépare la commande, vous la lancez. Elle programme sa propre fin avant de commencer, et n'agit que sur ce qui sort par l'interface.", "NetStat has no access to your machines: it prepares the command, you run it. It schedules its own end before starting, and only affects what leaves through the interface.")),
    pick, h("div.two", fld(L("Interface", "Interface"), dev), fld(L("Durée (secondes)", "Duration (seconds)"), secs)), h("div.two", fld(L("Latence ajoutée (ms)", "Added delay (ms)"), delay), fld(L("Variation (ms)", "Variation (ms)"), jitter)),
    h("div.two", fld(L("Paquets perdus (%)", "Lost packets (%)"), drop), fld(L("Débit maximal (Mbit/s, 0 : sans limite)", "Maximum rate (Mbit/s, 0: no limit)"), cap)),
    h("label.sw", ok, h("span", h("b", L("Cette machine est à moi et peut être ralentie", "This machine is mine and may be slowed down")))), out);
}

export default function (root, query) {
  const all = KINDS(), body = h("div"), out = h("div.toolout", { role: "status" }), about = h("p.hint"), t0 = query.get("target") || "";
  let kind = all[query.get("kind")] ? query.get("kind") : "ping", timer, off = false, quit, target = t0, launch;

  const draw = r => {
    if (off || !r.kind || r.kind !== kind) return fill(out);
    fill(out, h("div.shead", h("h2", r.target), r.ip && r.ip !== r.target && h("small", r.ip), r.on && h("span.st.idle", L("En cours…", "Running…")), r.stopped && h("span.st.warn", L("Arrêté", "Stopped"))),
      r.error && h("p.err", { role: "alert" }, fault(r.error)), SHOW[r.kind](r));
  };
  const poll = async () => {
    clearTimeout(timer);
    try { const r = await api("tool"); if (off) return; draw(r); buttons(r.on); if (r.on) timer = setTimeout(poll, 500); } catch (e) { if (!off) { buttons(false); timer = setTimeout(poll, 4000); } }
  };
  const run = h("button.pri", { type: "submit" }, icon("play"), L("Lancer", "Start")), halt = h("button", { type: "button", hidden: true, onclick: () => api("tool", { stop: true }).then(poll, e => toast(fault(e.code))) }, icon("stop"), L("Arrêter", "Stop"));
  const buttons = b => { run.disabled = b; halt.hidden = !b; };

  function form() {
    quit?.(); quit = null; launch = null; fill(out); text(about, all[kind][2]);
    if (kind === "loss") return fill(body, loss());
    const err = h("p.err", { role: "alert", hidden: true }), people = (S.net?.clients || []).filter(c => c.ip), known = h("datalist", { id: "toolwho" }, people.map(c => h("option", { value: c.ip }, c.name || c.ip)));
    const to = h("input", { value: target, required: true, maxlength: 253, spellcheck: "false", autocapitalize: "off", list: kind === "dns" ? false : "toolwho", placeholder: kind === "dns" ? "example.com" : "192.168.1.20", oninput: () => { target = to.value.trim(); } });
    const N = (v, min, max) => h("input", { type: "number", min, max, value: v }), box = {}, parts = []; let more;
    if (kind === "ping") parts.push(fld(L("Nombre d'essais", "Number of tries"), box.count = N(10, 1, 100)), h("label.sw", more = h("input", { type: "checkbox", onchange: () => { box.count.disabled = more.checked; } }), h("span", h("b", L("En continu", "Until stopped")), h("small", L("Jusqu'à ce que vous l'arrêtiez, une heure au plus. Vous pouvez changer de page : le ping vous suit.", "Until you stop it, one hour at most. You can change page: the ping follows you.")))));
    if (kind === "dns") {
      let own = ""; try { own = new URL(S.conf?.adguard?.url).hostname; } catch { /* aucun filtre local */ }
      parts.push(fld("Type", box.type = h("select", ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA", "PTR", "SRV"].map(t => h("option", t)))),
        fld(L("Serveurs à comparer", "Servers to compare"), box.servers = h("input", { value: [/^[\d.]+$/.test(own) && own, "1.1.1.1", "9.9.9.9"].filter(Boolean).join(", ") }), L("Des adresses IP, six au plus.", "IP addresses, six at most.")));
    }
    if (kind === "ports") parts.push(fld(L("Ports à essayer", "Ports to try"), box.ports = h("input", { placeholder: "22, 80, 8000-8100" }), L("Vide : les ports les plus courants.", "Empty: the most common ports.")));
    if (kind === "wake") { box.mac = h("input", { value: client(target)?.id || "", placeholder: "00:00:5E:00:53:01", spellcheck: "false" }); to.addEventListener("input", () => { const c = client(target); if (c) box.mac.value = c.id; }); parts.push(fld(L("Adresse MAC", "MAC address"), box.mac)); }
    if (kind === "speed") {
      box.port = N(5201, 1, 65535); box.secs = N(10, 1, 30); box.streams = N(1, 1, 8); box.reverse = h("input", { type: "checkbox" });
      parts.push(h("div.two", fld("Port", box.port), fld(L("Durée (secondes)", "Duration (seconds)"), box.secs)), fld(L("Connexions en parallèle", "Parallel connections"), box.streams), h("label.sw", box.reverse, h("span", h("b", L("Mesurer dans l'autre sens", "Measure the other way")))));
    }
    launch = async force => {
      const o = { kind, target: to.value.trim() };
      for (const [k, e] of Object.entries(box)) o[k] = e.type === "checkbox" ? e.checked : e.type === "number" ? Number(e.value) : k === "servers" ? e.value.split(/[\s,;]+/).filter(Boolean) : e.value.trim();
      if (more?.checked) o.count = 0;
      err.hidden = true; if (force === true) o.force = true; buttons(true);
      try { await api("tool", o); poll(); } catch (e) {
        buttons(false); if (off) return;
        err.hidden = false;
        fill(err, WHY()[e.field] || fault(e.code) || L("Demande refusée", "Request refused"), e.code === "honeypot_unknown" && [" ", h("button", { type: "button", onclick: () => launch(true) }, L("Lancer quand même", "Start anyway"))]);
        (e.field === "target" || e.field === "private" ? to : box[e.field])?.focus();
      }
    };
    const f = h("form.set", { onsubmit: e => { e.preventDefault(); launch(); } }, fld(kind === "dns" ? L("Nom à chercher", "Name to look up") : kind === "ping" || kind === "trace" ? L("Appareil, adresse ou site", "Device, address or site") : L("Appareil", "Device"), to), known, parts, err, h("div.acts", run, halt));
    if (kind !== "speed") return fill(body, f);
    const b = browser(); quit = b.stop;
    fill(body, h("div.duo", b.el, h("section", h("h3", L("De NetStat à un serveur iperf3", "From NetStat to an iperf3 server")), h("p.hint", L("Sur la machine visée, lancez « iperf3 -s », puis indiquez son adresse.", "On the target machine, run “iperf3 -s”, then give its address.")), f)));
  }
  const WHY = () => ({ target: L("Cette adresse ou ce nom n'est pas valable.", "This address or name is not valid."), private: L("Cet outil ne vise que les appareils de votre réseau local.", "This tool only targets devices of your local network."), count: L("De 1 à 100 essais.", "1 to 100 tries."), type: L("Type non géré.", "Type not handled."), servers: L("Indiquez de une à six adresses IP.", "Give one to six IP addresses."), ports: L("Ports refusés. Exemple : 22, 80, 8000-8100.", "Ports refused. Example: 22, 80, 8000-8100."), mac: L("Adresse MAC refusée. Exemple : 00:00:5E:00:53:01.", "MAC address refused. Example: 00:00:5E:00:53:01."), port: L("Port de 1 à 65535.", "Port from 1 to 65535."), secs: L("De 1 à 30 secondes.", "1 to 30 seconds."), streams: L("De 1 à 8 connexions.", "1 to 8 connections.") });

  const tabs = h("div.chips", { role: "group", "aria-label": L("Outil", "Tool") }, Object.entries(all).map(([k, [i, n]]) => h("button.chip", { type: "button", "data-k": k, onclick: () => { kind = k; mark(); form(); if (k !== "loss") poll(); } }, icon(i), n)));
  const mark = () => tabs.querySelectorAll("button").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.k === kind)));
  fill(root, h("header.head", h("h1", L("Outils", "Tools"))), tabs, h("section.panel.z-x", h("div.pb", about, body, out)));
  // seul un bouton de NetStat lance un test d'office : un simple lien reçu ne fait que remplir le formulaire
  const now = sessionStorage.getItem("tool"); sessionStorage.removeItem("tool");
  mark(); form();
  // Sans demande précise, la page s'ouvre sur l'outil en cours.
  if (!query.get("kind")) api("tool").then(r => { if (!off && r.on && r.kind !== kind && !target) { kind = r.kind; mark(); form(); poll(); } }, () => {});
  if (kind !== "loss") poll().then(() => { if (!off && t0 && now && !run.disabled) launch?.(); });
  return () => { off = true; clearTimeout(timer); quit?.(); };
}
