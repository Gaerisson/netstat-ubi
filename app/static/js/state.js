import { cur } from "./i18n.js";
import { keeper } from "./keeper.js";
/** État partagé, alimenté par le flux du serveur. */
export const S = { boot: null, conf: null, rules: {}, sysport: 5514, net: null, panels: null, status: null, slow: null, bins: {}, rows: new Map(), fresh: [], omitted: 0, skew: 0, hist: new Map(), isp: null, isph: new Map(), link: "wait", frozen: false };
const subs = new Set();
export const on = (parts, fn) => { const x = { parts: parts.split(" "), fn }; subs.add(x); return () => subs.delete(x); };
export const emit = (...parts) => { for (const x of [...subs]) if (x.parts.some(p => parts.includes(p))) try { x.fn(); } catch (e) { console.error(e); } };
export const now = () => Date.now() + S.skew;

export async function api(path, body) {
  let r;
  try {
    r = await fetch("/api/" + path, body === undefined ? {} : { method: "POST", headers: { "Content-Type": "application/json", "X-NetStat": "1" }, body: JSON.stringify(body) });
  } catch { throw Object.assign(new Error("offline"), { code: "offline" }); }
  const d = await r.json().catch(() => ({ error: "http:" + r.status }));
  if (!r.ok) {
    if (r.status === 401 && d.error === "login") dispatchEvent(new Event("login"));
    throw Object.assign(new Error(d.error), { code: d.error, field: d.field, by: d.by });
  }
  return d;
}
export async function loadConf() {
  const d = await api("settings");
  S.conf = d.conf; S.rules = d.rules; S.errors = d.errors; S.sysport = d.syslog_port;
}
export async function save(patch) {
  S.conf = (await api("settings", patch)).conf;
  emit("conf");
}

let es, retry = 0, timer;
const link = keeper({ dial: () => { retry = 0; connect(); }, say: s => { S.link = s; emit("link"); }, hidden: () => document.hidden, later: (f, d) => setTimeout(f, d), drop: clearTimeout, clock: Date.now });
document.addEventListener("visibilitychange", link.back);
addEventListener("online", link.back);
addEventListener("pageshow", e => { if (e.persisted) link.back(); });
export function connect() {
  clearTimeout(timer);
  es?.close();
  link.start();
  es = new EventSource("/api/stream?every=" + (S.conf?.refresh.ui || 1));
  es.onmessage = e => { retry = 0; link.up(); take(JSON.parse(e.data)); };
  es.onerror = () => {
    link.down();
    if (es.readyState === 2) { timer = setTimeout(() => api("boot").then(b => b.need ? location.reload() : connect(), connect), Math.min(30, 2 ** retry++) * 1000); }
  };
}
export const stop = () => { link.stop(); clearTimeout(timer); es?.close(); };
const past = (id, t, v) => {
  let l = S.isph.get(id);
  if (!l) S.isph.set(id, l = []);
  if (l.length && l.at(-1)[0] >= t) return;
  l.push([t, ...v]); if (l.length > 180) l.shift();
};
function take(m) {
  const did = [];
  if (m.reset) { S.rows.clear(); S.bins = {}; }
  if (m.now) S.skew = m.now - Date.now();
  if (S.link !== "on") { S.link = "on"; did.push("link"); }
  S.fresh = [];
  if (m.rows) {
    if (!m.reset) S.fresh = m.rows.filter(r => !S.rows.has(r.i));
    for (const r of m.rows) S.rows.set(r.i, r);
    if (S.rows.size > 1500) S.rows = new Map([...S.rows].sort((a, b) => b[1].t - a[1].t).slice(0, 1000));
    did.push("rows");
  }
  S.omitted = m.omitted || 0;
  if (m.bins) {
    Object.assign(S.bins, m.bins);
    const min = now() / 5000 - 190;
    for (const k in S.bins) if (+k < min) delete S.bins[k];
  }
  did.push("bins");
  if (m.isph) { S.isph = new Map(); for (const [t, v] of m.isph) for (const id in v) past(id, t, v[id]); }
  if (m.isp) { S.isp = m.isp; if (!m.isph) for (const w of m.isp.w) past(w.id, m.isp.t, [w.down, w.upl, w.lat]); did.push("isp"); }
  for (const k of ["net", "panels", "status", "slow", "topo"]) if (m[k]) { S[k] = m[k]; did.push(k); }
  if (m.net) for (const c of m.net.clients) {
    let l = S.hist.get(c.id);
    if (!l) S.hist.set(c.id, l = []);
    l.push(c.down || 0); if (l.length > 40) l.shift();
  }
  S.byIp = m.net ? new Map(m.net.clients.filter(c => c.ip).map(c => [c.ip, c])) : S.byIp || new Map();
  emit(...did);
}
export const client = ip => S.byIp?.get(ip);
export const nameOf = ip => client(ip)?.name || S.net?.names?.[ip] || "";
export const wanOf = r => S.net?.ifaces?.[r.w] || "";
export const wanName = id => S.net?.wans.find(w => w.id === id)?.name || id;
/** La mesure rapide d'un accès Internet, complétée par la dernière mesure lente ; null si rien de récent. */
export const isp = id => {
  const w = S.net?.wans.find(x => x.id === id), q = S.isp && now() - S.isp.t < 30e3 ? S.isp.w.find(x => x.id === id) : null;
  return w || q ? { ...w, ...Object.fromEntries(Object.entries(q || {}).filter(([, v]) => v != null)) } : null;
};
export const wanColor = id => id === "WAN" ? "var(--w1)" : "var(--w2)";
/** Les alertes qui demandent encore un regard : ni déjà vues, ni en veille. */
const GRAVE = { bad: 0, warn: 1 };
export const fresh = () => (S.status?.alerts || []).filter(a => !a.ack && !(a.until > now())).sort((a, b) => (GRAVE[a.sev] ?? 2) - (GRAVE[b.sev] ?? 2));
export const alertData = a => { const d = { ...a.data }; if (typeof d.value === "number") d.value = d.value.toLocaleString(cur()); return d; };

/** Connexion d'un appareil masqué ou muet : absente du tableau et des cartes, sauf si on regarde cet appareil. */
export const muted = (r, dev) => [r.src, r.dst].some(ip => ip !== dev && (client(ip)?.hidden || client(ip)?.quiet));
/** Ce que ce tri retient de `rows` et que seul le masquage cache : [connexions, dont bloquées]. */
export const veiled = (rows, f) => {
  let n = 0, b = 0;
  if (!f.hidden) for (const r of rows) if (muted(r, f.dev) && match(r, { ...f, hidden: 1 })) { n++; if (r.b) b++; }
  return [n, b];
};
/** Même tri que la recherche du serveur, pour les lignes qui arrivent en direct. */
export function match(r, f) {
  if (f.b != null && f.b !== "" && +f.b !== r.b) return false;
  if (f.s && (f.s === "fw" ? r.s === "dns" : r.s !== f.s)) return false;
  if (f.wan && wanOf(r) !== f.wan) return false;
  if (f.dev && r.src !== f.dev && r.dst !== f.dev) return false;
  if (!f.hidden && muted(r, f.dev)) return false;
  if (f.app && r.a !== f.app) return false;
  if (f.type && r.y !== f.type) return false;
  if (f.cc && String(r.cc || "").toUpperCase() !== String(f.cc).toUpperCase()) return false;
  if (f.pr && String(r.pr || "").toUpperCase() !== String(f.pr).toUpperCase()) return false;
  if (f.port && +r.p !== +f.port) return false;
  if (f.risk && !String(f.risk).includes(r.x?.[0] || "-")) return false;
  const has = (v, ...in_) => in_.some(x => String(x || "").toLowerCase().includes(String(v).trim().toLowerCase()));
  if (f.src && !has(f.src, r.src, nameOf(r.src))) return false;
  if (f.dst && !has(f.dst, r.dst, r.dom, nameOf(r.dst))) return false;
  if (f.rule && !has(f.rule, r.rule)) return false;
  if (f.since && r.t < now() - f.since * 1000) return false;
  if (f.q) {
    const m = /^(?:pays|country):([a-z]{2})$/i.exec(f.q.trim());
    if (m) return (r.cc || "").toUpperCase() === m[1].toUpperCase();
    const hay = [r.src, r.dst, r.dom, r.rule, r.pr, r.p, nameOf(r.src), nameOf(r.dst)].join(" ").toLowerCase();
    return hay.includes(f.q.trim().toLowerCase());
  }
  return true;
}
