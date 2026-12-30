// Vérification de la sécurité des appareils : indicateurs, lancement, réglages, constats acceptés et section de la fiche d'un appareil.
import { h, icon, fill, text, toast, dialog } from "./dom.js";
import { S, api, save } from "./state.js";
import { L, num, date, ago, fault } from "./i18n.js";
import { port } from "./doors.js";
import { badges } from "./badges.js";
import { spark } from "./charts.js";
import { trend } from "./look.js";

const since = s => ago(Math.max(0, Date.now() / 1000 - s)), s = n => n > 1 ? "s" : "";
const none = () => L("pas encore mesuré", "not measured yet");
const said = x => x.code === "busy" ? L("Une vérification est déjà en cours", "A check is already running") : fault(x.code);
const span = t => t < 86400 ? ago(t) : L(`${num(t / 86400)} jour${s(Math.round(t / 86400))}`, `${num(t / 86400)} day${s(Math.round(t / 86400))}`);

/** Demande une vérification ; si les adresses pièges sont inconnues, l'accord est demandé d'abord. */
export async function launch(body, done, failed) {
  try { await api("check", body); done(); } catch (x) {
    if (x.code !== "honeypot_unknown") return failed(said(x));
    const { ask } = await import("./pages/settings.js");
    ask(L("Adresses pièges inconnues", "Decoy addresses unknown"), fault(x.code) + ".", L("Vérifier quand même", "Check anyway"), async () => { await api("check", { ...body, force: true }); done(); });
  }
}

/** Rangée d'indicateurs. Sans donnée, on le dit : un zéro laisserait croire que tout va bien. */
export function kpis(box, d) {
  const k = d.kpi, pts = k.trend.points, line = h("span");
  const tile = (ico, name, v, sub, tone, more) => h("div.kpi" + (tone ? "." + tone : ""), h("span.kn", icon(ico), name), h("b", v ?? "–"), h("span.n2", v == null ? none() : sub), more);
  const gap = pts.length > 1 ? Math.round(pts.at(-1)[1] - pts[0][1]) : null, open = k.open.bad + k.open.warn + k.open.info;
  const curve = trend(pts.map(p => p[1]));
  if (curve) spark(line, pts.map(p => p[1]));
  fill(box, h("h2", L("Indicateurs", "Indicators")), h("div.kpis",
    tile("security", L("Évolution de la note", "Score trend"), gap == null ? null : (gap > 0 ? "+" : "") + num(gap), L("depuis 30 jours au plus", "over up to 30 days"), gap < 0 ? "warn" : "", curve && line),
    tile("warn", L("Constats ouverts", "Open findings"), num(open), L(`${num(k.open.bad)} grave${s(k.open.bad)}, ${num(k.open.warn)} à corriger`, `${num(k.open.bad)} serious, ${num(k.open.warn)} to fix`), k.open.bad ? "bad" : k.open.warn ? "warn" : "ok"),
    tile("check", L("Délai de correction", "Time to fix"), k.fix == null ? null : span(k.fix), L("en moyenne, sur 30 jours", "on average, over 30 days")),
    tile("devices", L("Appareils vérifiés", "Devices checked"), k.checked == null ? null : `${num(k.checked)} / ${num(k.known)}`, L("depuis une semaine", "in the past week")),
    tile("ports", L("Nouveaux ports", "New ports"), k.ports == null ? null : num(k.ports), L("depuis une semaine", "in the past week"), k.ports ? "warn" : ""),
    tile("dns", L("Noms bloqués", "Names blocked"), k.dns == null ? null : num(k.dns * 100, 1) + " %", L("des demandes DNS, sur 24 heures", "of DNS queries, over 24 hours")),
    tile("threats", L("Menaces repérées", "Threats spotted"), num(k.threats), L("sur 7 jours", "over 7 days"), k.threats ? "warn" : "")));
}

/** Réglage : quels réseaux, chaque nuit ou non, à quelle heure. */
const EVERY = () => ({ 6: L("Toutes les 6 heures", "Every 6 hours"), 12: L("Toutes les 12 heures", "Every 12 hours"), 24: L("Chaque jour", "Every day"), 168: L("Chaque semaine", "Every week") });
export const rhythm = r => !r.night ? L("Seulement à la demande.", "On demand only.") : `${EVERY()[r.every] || EVERY()[24]}${r.every < 24 ? L(`, à partir de ${r.hour} h.`, `, from ${r.hour}:00.`) : L(` à ${r.hour} h.`, ` at ${r.hour}:00.`)}`;
/** Réglages du contrôle automatique : réseaux, fréquence, heure et ports essayés. */
export async function settings(done) {
  const { here } = await import("./detect.js"), c = S.conf.audit;
  const nets = h("textarea", { rows: 3, spellcheck: false, placeholder: "192.168.1.0/24" }), night = h("input", { type: "checkbox", checked: c.on }), err = h("p.err", { role: "alert" });
  const hour = h("select", Array.from({ length: 24 }, (_, i) => h("option", { value: i, selected: i === c.hour }, `${i} h`)));
  const every = h("select", Object.entries(EVERY()).map(([k, n]) => h("option", { value: k, selected: +k === c.every }, n)));
  const wide = h("select", [["usual", L("Les plus courants (rapide)", "The most common (fast)")], ["wide", L("Une liste élargie (plus long)", "A wider list (slower)")]].map(([k, n]) => h("option", { value: k, selected: k === c.ports }, n)));
  const when = h("div.when", h("label", L("Fréquence", "How often"), every), h("label", L("Heure de départ", "Start time"), hour)), dim = () => { when.hidden = !night.checked; };
  night.addEventListener("change", dim); dim();
  nets.value = (c.nets.length ? c.nets : [here()].filter(Boolean)).join("\n");
  const d = dialog(L("Vérification des appareils", "Device checks"), h("form.devset", { onsubmit: async e => {
    e.preventDefault(); text(err, "");
    try { await save({ audit: { on: night.checked, hour: +hour.value, every: +every.value, ports: wide.value, nets: nets.value.split(/[\s,;]+/).filter(Boolean) } }); } catch (x) {
      return text(err, x.code === "invalid" ? L("Indiquez des réseaux privés, par exemple 192.168.1.0/24.", "Enter private networks, for example 192.168.1.0/24.") : fault(x.code));
    }
    d.close(); toast(L("Enregistré", "Saved")); done();
  } },
  h("p.about", L("NetStat regarde quels services répondent sur chaque appareil présent, si leurs pages de connexion sont chiffrées et si leurs certificats sont valables. Il n'essaie aucun mot de passe et ne touche pas aux adresses pièges.", "NetStat looks at which services answer on each connected device, whether sign-in pages are encrypted and whether certificates are valid. It tries no password and leaves decoy addresses alone.")),
  h("label", L("Réseaux à vérifier, un par ligne", "Networks to check, one per line"), nets),
  h("label", L("Ports essayés", "Ports tried"), wide),
  h("label.sw", night, h("span", h("b", L("Vérifier automatiquement", "Check automatically")), h("small", L("Les appareils sont contrôlés l'un après l'autre, à un rythme limité.", "Devices are checked one after another, at a limited pace.")))), when,
  h("p.hint", L("Pour laisser un appareil de côté, ouvrez sa fiche et cochez « Ne pas vérifier sa sécurité ».", "To leave a device out, open its sheet and tick “Do not check its security”.")),
  err, h("div.acts", h("button", { type: "submit" }, L("Enregistrer", "Save")))));
}

/** Panneau de lancement. Tant qu'une vérification tourne, l'avancement est relu toutes les deux secondes. */
export function runner(box, reload) {
  let timer = 0, r = null, off = false;
  const err = h("p.err", { role: "alert" });
  const poll = () => { clearTimeout(timer); if (!off) timer = setTimeout(async () => {
    try { const x = (await api("check")).run; if (off) return; if (x.on) { r = { ...r, ...x }; draw(); return poll(); } } catch { if (!off) poll(); return; }
    reload();
  }, 2000); };
  const go = () => { text(err, ""); launch({}, () => { r = { ...r, on: true, done: 0, total: 0 }; draw(); poll(); }, m => text(err, m)); };
  const halt = async () => { try { await api("check", { stop: true }); } catch (x) { text(err, said(x)); } };
  const draw = () => {
    const set = h("button", { type: "button", onclick: () => settings(reload) }, icon("settings"), r.nets.length ? L("Régler", "Set up") : L("Choisir le réseau", "Choose the network"));
    fill(box, h("h2", L("Vérification des appareils", "Device checks")),
      !r.nets.length ? h("p", L("Aucun réseau n'est choisi : vos appareils ne sont pas vérifiés.", "No network is chosen: your devices are not checked."))
        : r.on ? h("p.wait", { role: "status" }, r.total ? L(`${num(r.done)} appareil${s(r.done)} sur ${num(r.total)}`, `${num(r.done)} of ${num(r.total)} devices`) : L("Démarrage…", "Starting…"))
          : h("p", r.last ? L(`Dernière vérification complète il y a ${since(r.last)}.`, `Last full check ${since(r.last)} ago.`) : L("Pas encore de vérification complète.", "No full check yet.")),
      r.nets.length > 0 && h("p.hint", r.nets.join(", ") + ". " + rhythm(r)), err,
      h("div.acts", r.nets.length > 0 && (r.on ? h("button", { type: "button", onclick: halt }, icon("stop"), L("Arrêter", "Stop")) : h("button", { type: "button", onclick: go }, icon("security"), L("Vérifier maintenant", "Check now"))), set));
  };
  return { show(x) { r = x; draw(); if (r.on) poll(); }, stop() { off = true; clearTimeout(timer); } };
}

const LOCAL = ["telnet", "web", "tls", "late", "desk", "base", "newport"], FIXED = ["nolog", "wait", "threat"];

/** Ancienneté d'un constat tiré d'une vérification. */
export const local = x => LOCAL.includes(x.k) && h("p.hint", x.stale ? L(`Constaté il y a ${since(x.t)}, non vérifié depuis : l'appareil n'a pas répondu, ou pas entièrement.`, `Seen ${since(x.t)} ago, not verified since: the device did not answer, or not fully.`) : L(`Constaté il y a ${since(x.t)}.`, `Seen ${since(x.t)} ago.`));

const WHY = () => ({ changed: L("Mot de passe changé", "Password changed"), na: L("Pas concerné", "Not concerned") });

/** Boutons pour accepter un constat, avec une raison ; pour un mot de passe d'usine, les deux réponses suffisent. */
export function choices(x, title, done) {
  if (FIXED.includes(x.k)) return null;
  const put = async why => { await api("finding", { key: x.key, why }); done(); };
  if (x.k === "factory") return [["changed", "check"], ["na", "close"]].map(([k, i]) => h("button", { type: "button", onclick: () => put(k).catch(e => toast(said(e), "bad")) }, icon(i), k === "changed" ? L("C'est changé", "It is changed") : WHY().na));
  return h("button", { type: "button", onclick: () => {
    const why = h("input", { required: true, maxlength: 200, placeholder: L("Par exemple : réseau isolé", "For example: isolated network") }), err = h("p.err", { role: "alert" });
    const d = dialog(L("Accepter ce constat", "Accept this finding"), h("form.devset", { onsubmit: async e => { e.preventDefault(); try { await put(why.value.trim()); d.close(); } catch (e) { text(err, e.code === "invalid" ? L("Donnez une raison. Si le constat vient de changer, rechargez la page.", "Give a reason. If the finding has just changed, reload the page.") : said(e)); } } },
      h("p", h("b", title)), h("p.about", L("Il quitte la liste et ne compte plus dans la note. S'il s'aggrave, il revient.", "It leaves the list and no longer counts in the score. If it gets worse, it comes back.")),
      h("label", L("Raison", "Reason"), why), err, h("div.acts", h("button", { type: "submit" }, L("Accepter", "Accept")))));
    why.focus();
  } }, icon("check"), L("Accepter…", "Accept…"));
}

/** Constats acceptés, repliés, chacun avec sa raison et un retour en arrière. */
export const accepted = (l, title, done) => l.length > 0 && h("details.okd", h("summary", L(`${num(l.length)} constat${s(l.length)} accepté${s(l.length)}`, `${num(l.length)} accepted finding${s(l.length)}`)), h("ul.norm", l.map(x => h("li",
  h("span", h("b", x.k === "factory" ? x.name : title(x)), h("br"), h("span.n2", `${WHY()[x.ok.why] || x.ok.why}, ${date(x.ok.t * 1000)}`)),
  h("button", { type: "button", onclick: async () => { try { await api("finding", { key: x.key, undo: true }); done(); } catch (e) { toast(said(e), "bad"); } } }, icon("undo"), L("Remettre", "Put back"))))));

/** Section « Sécurité » de la fiche d'un appareil : dernier résultat, et ce qui a changé depuis le précédent. */
export async function section(box, id, top, ip) {
  const err = h("p.err", { role: "alert" }), q = "check?id=" + encodeURIComponent(id);
  const names = (l, o) => l.length ? badges(l, { ip, ...o }) : L("aucun", "none");
  const draw = ({ check: c, run }, wait) => {
    const row = (k, v) => [h("dt", k), h("dd", v)], known = c?.seen, was = c?.prev && new Set(c.prev.open), plus = was ? c.open.filter(p => !was.has(p)) : [], less = was ? c.prev.open.filter(p => !c.open.includes(p)) : [];
    if (top) top.hidden = false, fill(top, h("h3", L("Ports ouverts", "Open ports")), !known ? h("span.n2", wait ? L("Vérification…", "Checking…") : L("pas encore vérifiés", "not checked yet")) : c.open.length ? names(c.open, { fresh: plus }) : h("span.n2", L("aucun parmi ceux essayés", "none among those tried")),
      h("button", { type: "button", disabled: wait, onclick: go }, icon("security"), wait ? L("Vérification…", "Checking…") : L("Vérifier", "Check")));
    fill(box, h("h3", L("Sécurité", "Security")),
      !known ? h("p.empty", c?.tried ? L("L'appareil n'a pas répondu à la vérification.", "The device did not answer the check.") : L("Cet appareil n'a pas encore été vérifié.", "This device has not been checked yet.")) : [
        h("p.hint", L(`Vérifié il y a ${since(c.seen)}.`, `Checked ${since(c.seen)} ago.`), !c.up ? L(" Il n'a pas répondu depuis.", " It has not answered since.") : c.fail.length > 0 && L(" Une partie du contrôle n'a pas abouti.", " Part of the check did not finish.")),
        h("dl.facts", row(L("Ports ouverts", "Open ports"), names(c.open, { fresh: plus })),
          c.login.length > 0 && row(L("Page de connexion", "Sign-in page"), c.secure ? L("chiffrée", "encrypted") : L("sans chiffrement", "not encrypted")),
          Object.keys(c.old).length > 0 && row(L("Chiffrement dépassé", "Outdated encryption"), Object.entries(c.old).map(([p, v]) => `TLS ${v.join(", ")} (${p})`).join(", ")),
          Object.keys(c.expired).length > 0 && row(L("Certificat expiré", "Expired certificate"), names(Object.keys(c.expired).map(Number))),
          was && row(L(`Depuis le ${date(c.prev.t * 1000)}`, `Since ${date(c.prev.t * 1000)}`), plus.length || less.length ? [plus.length > 0 && [L("ouverts : ", "opened: "), names(plus)], plus.length && less.length ? " ; " : "", less.length > 0 && L("fermés : ", "closed: "), less.length > 0 && names(less, { ip: null })] : L("aucun changement", "no change")))],
      err, h("div.acts", h("button", { type: "button", disabled: wait, onclick: go }, icon("security"), wait ? L("Vérification…", "Checking…") : L("Vérifier cet appareil", "Check this device"))));
  };
  let last = await api(q);
  const watch = async () => { while (box.isConnected) { await new Promise(r => setTimeout(r, 1200)); try { last = await api(q); } catch { continue; } if (!last.run.on) break; } if (box.isConnected) draw(last, false); };
  const go = () => { text(err, ""); launch({ id }, () => { draw(last, true); watch(); }, m => text(err, m)); };
  draw(last, false);
}
