// Liste noire : adresses bloquées dans les deux sens par la passerelle, saisies à la main ou prises dans des listes connues.
import { h, icon, fill, text } from "../dom.js";
import { api } from "../state.js";
import { L, num, ago, fault } from "../i18n.js";
import { FEED, tabs } from "../feeds.js";
import { A, bar, log, load as actions, plan, watch } from "../actions.js";

const many = n => num(n) + (n > 1 ? L(" adresses ou réseaux", " addresses or networks") : L(" adresse ou réseau", " address or network"));

export default (root, query) => {
  let data = null, gone = false, busy = false;
  const top = h("div.verdict", { hidden: true }), mine = h("div"), known = h("div"), err = h("p.err", { role: "alert" });
  const want = (ips = data.ips, lists = data.lists) => ({ ips, lists });
  /** Chaque changement passe par l'aperçu : refusé ou annulé, l'écran revient à ce qui est en place. */
  const apply = async (args, out = err) => {
    if (busy) return false;
    busy = true; text(out, "");
    try { return await plan("deny.set", args); } catch (x) { text(out, fault(x.code)); return false; }
    finally { busy = false; await load(); }
  };
  const box = h("textarea", { rows: 3, required: true, spellcheck: "false", autocomplete: "off", placeholder: "203.0.113.7\n198.51.100.0/24" }), why = h("input", { maxlength: 80, autocomplete: "off" });
  if (query?.get("ip")) box.value = query.get("ip");
  const add = async e => {
    e.preventDefault();
    if (!data) return;
    const fresh = [...new Set(box.value.split(/[\s,;]+/).filter(Boolean))], note = why.value.trim();
    if (!fresh.length) return;
    if (await apply(want([...data.ips.filter(x => !fresh.includes(x.ip)), ...fresh.map(ip => ({ ip, note }))]))) box.value = why.value = "";
  };

  const state = () => {
    const d = data, bad = d.error || d.left || d.err;
    top.hidden = false; top.className = "verdict " + (bad ? "warn" : "ok");
    const head = d.error ? L("La passerelle ne confirme pas la liste noire", "The gateway does not confirm the blocklist")
      : d.left ? L("La liste noire n'est pas complète sur la passerelle", "The blocklist is incomplete on the gateway")
      : d.n ? L(`${many(d.n)} bloqué${d.n > 1 ? "s" : ""}`, `${many(d.n)} blocked`) : L("Aucune adresse bloquée", "No address blocked");
    fill(top, h("span.vic", icon(bad ? "warn" : d.n ? "check" : "stop")), h("div", h("h2", head),
      h("p", d.error ? fault(d.error) : d.left ? L("Une règle ou une liste a été modifiée dans UniFi depuis votre validation.", "A rule or a list was changed in UniFi since you confirmed it.")
        : d.err ? L(`Dernière mise à jour des listes connues manquée : ${fault(d.err)}. Nouvel essai dans l'heure.`, `Last update of the known lists failed: ${fault(d.err)}. Retrying within the hour.`)
        : d.n ? L("Rien n'entre depuis ces adresses et aucun appareil ne peut les joindre", "Nothing gets in from these addresses and no device can reach them") + (d.at ? L(`, à jour depuis ${ago(Date.now() / 1000 - d.at)}.`, `, updated ${ago(Date.now() / 1000 - d.at)} ago.`) : ".")
        : L("Ajoutez une adresse ou choisissez une liste connue.", "Add an address or choose a known list."))),
      d.left && !d.error ? h("button.pri", { type: "button", onclick: () => apply(want()) }, L("Réparer", "Repair")) : "");
  };
  const row = x => h("li", h("span", h("b", x.ip), x.note && h("span.n2", " " + x.note)), h("button", { type: "button", "aria-label": L(`Retirer ${x.ip}`, `Remove ${x.ip}`), onclick: () => apply(want(data.ips.filter(y => y.ip !== x.ip))) }, icon("trash"), L("Retirer", "Remove")));
  const list = id => {
    const [name, what] = FEED()[id] || [id, ""], f = data.feeds.find(x => x.id === id), on = data.lists.includes(id);
    const c = h("input", { type: "checkbox", checked: on, onchange: async () => { const ok = c.checked; c.disabled = true; await apply(want(data.ips, ok ? [...data.lists, id] : data.lists.filter(x => x !== id))); } });
    return h("label.sw", c, h("span", h("b", name), h("small", what + ", " + (f ? many(f.n) : L("pas encore reçue", "not received yet")))));
  };
  const draw = () => {
    state();
    fill(mine, data.ips.length ? h("ul.norm", data.ips.map(row)) : h("p.empty", L("Aucune adresse ajoutée à la main.", "No address added by hand.")));
    const ids = Object.keys(FEED()).filter(k => data.lists.includes(k) || data.feeds.some(x => x.id === k));
    fill(known, data.on || data.lists.length ? "" : h("p.hint", L("Les listes connues viennent des listes de réputation, qui sont désactivées.", "The known lists come from the reputation lists, which are turned off.")),
      ids.length ? h("div.denylists", ids.map(list)) : data.on && h("p.empty", data.error ? L("Listes indisponibles tant que la passerelle ne répond pas.", "Lists unavailable until the gateway answers.") : L("Les listes n'ont pas encore été reçues.", "The lists have not been received yet.")),
      h("p", h("a.btn", { href: "/#/settings/intel" }, icon("settings"), data.on ? L("Régler les listes", "Set up lists") : L("Activer les listes de réputation", "Enable reputation lists"))));
  };
  const load = async () => {
    try { const d = await api("deny"); if (gone) return; data = d; draw(); }
    catch (x) { if (!gone && !data) fill(mine, h("p.empty", fault(x.code))); }
  };

  const lock = bar(), hist = log(["deny."]);
  fill(root, h("header.head", h("h1", L("Sécurité", "Security")), tabs("deny")), lock.el, top,
    h("div.board",
      h("section.panel.z-x", h("h2", L("Bloquer une adresse", "Block an address")),
        h("form.set.denyadd", { onsubmit: add }, h("label.fld", h("span", L("Adresses ou réseaux, un par ligne", "Addresses or networks, one per line")), box),
          h("label.fld", h("span", L("Note (facultative)", "Note (optional)")), why), err, h("div.acts", h("button.pri", icon("stop"), L("Bloquer", "Block")))), mine),
      h("section.panel.z-x", h("h2", L("Listes connues", "Known lists")), h("p.hint", L("Tenues à jour par des organismes reconnus. NetStat renvoie leur contenu à la passerelle toutes les 12 heures.", "Maintained by recognised organisations. NetStat sends their content to the gateway every 12 hours.")), known),
      h("section.panel.z-x", h("h2", L("Ce que la liste noire bloque", "What the blocklist blocks")), h("p.hint", L("La passerelle refuse ces adresses dans les deux sens, avant vos autres règles. Elle ne voit pas les échanges entre deux appareils d'un même réseau, ni ce qui passe dans un VPN.", "The gateway refuses these addresses in both directions, before your other rules. It does not see traffic between two devices on the same network, nor what goes through a VPN."))),
      h("section.panel.z-x", h("h2", L("Modifications", "Changes")), hist.el)));
  // une annulation, d'ici ou d'un autre écran, change la liste : l'historique le dit
  let sig;
  const un = watch(() => { const s = JSON.stringify((A.d?.log || []).filter(e => e.kind.startsWith("deny.")).map(e => [e.id, e.state, e.undo])); if (sig !== undefined && s !== sig && !busy) load(); sig = s; });
  load(); actions().catch(() => {});
  return () => { gone = true; un(); lock.off(); hist.off(); };
};
