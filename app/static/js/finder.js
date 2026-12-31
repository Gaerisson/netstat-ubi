const plain = t => String(t ?? "").normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase();
const ADDRESS = /^\d{1,3}(\.\d{1,3}){3}$/, SITE = /^(?=.*[a-z])[\w-]+(\.[\w-]+)+$/i;

/** Ce que la recherche propose : pages, appareils, puis ce qu'on peut faire de l'adresse ou du nom tapé. */
export function find(q, pages, devices, L = (fr, en) => en) {
  const w = plain(q).trim().split(/\s+/).filter(Boolean), hit = t => w.every(x => plain(t).includes(x)), out = [];
  if (!w.length) return out;
  const raw = q.trim(), start = p => plain(p).startsWith(w[0]) ? 0 : 1;
  out.push(...pages.filter(p => hit(p.name + " " + (p.also || ""))).sort((a, b) => start(a.name) - start(b.name)).slice(0, 6).map(p => ({ ...p, kind: "page" })));
  out.push(...devices.filter(d => hit([d.name, d.ip, d.id, d.vendor].join(" "))).sort((a, b) => (b.ip === raw) - (a.ip === raw) || start(a.name) - start(b.name) || !!b.on - !!a.on).slice(0, 8).map(d => ({ kind: "device", name: d.name || d.ip || d.id, note: d.name ? d.ip || d.id : "", dev: d })));
  if (ADDRESS.test(raw) || SITE.test(raw)) out.push(
    { kind: "act", icon: "live", name: L("Voir ses connexions", "See its connections"), note: raw, go: { q: raw } },
    { kind: "act", icon: "pulse", name: "Ping", note: raw, tool: { kind: "ping", target: raw } },
    { kind: "act", icon: "tools", name: L("Itinéraire", "Route"), note: raw, tool: { kind: "trace", target: raw } });
  return out;
}

/** Une ligne pour dire où en est l'outil. */
export function summary(r, L) {
  if (r.error) return "";
  const last = r.rows?.at(-1);
  if (r.kind !== "ping") return r.on ? L("En cours…", "Running…") : r.stopped ? L("Arrêté", "Stopped") : L("Terminé", "Finished");
  if (!last) return L("En attente de la première réponse", "Waiting for the first answer");
  const sent = r.on ? last.n : r.sum?.sent ?? last.n, lost = r.on ? last.lost || 0 : r.sum ? r.sum.sent - r.sum.got : last.lost || 0;
  return L(`${sent} essais, ${lost} sans réponse`, `${sent} tries, ${lost} unanswered`);
}
