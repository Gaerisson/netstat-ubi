// Règle de pare-feu depuis une ligne ou un constat : menu, formulaire, et choix du VPN d'un appareil.
import { h, icon, fill, text, dialog } from "./dom.js";
import { S, api, client } from "./state.js";
import { L, fault, country } from "./i18n.js";
import { appName } from "./marks.js";
import { targets } from "./target.js";
import { guard, plan, span, PROTO } from "./actions.js";

const TIMES = [0, 60, 240, 1440, 10080, 43200];
const NAMES = () => ({ ip: L("Adresse", "Address"), domain: L("Site", "Site"), app: L("Application", "Application"), country: L("Pays", "Country"), port: "Port" });
const shown = (k, v) => k === "country" ? country(v) : v;
const verb = (t, k) => (t.action === "allow" ? L("Autoriser ", "Allow ") : L("Bloquer ", "Block ")) + ({ ip: L("l'adresse ", "address "), domain: L("le site ", "site "), app: L("l'application ", "app "), country: L("le pays ", "country "), port: L("le port ", "port ") })[k] + shown(k, t.values[k]);
/** Cible d'une ligne, ou null quand aucune règle ne peut la viser. */
export const target = r => { const t = targets(r, { app: appName, known: ip => !!client(ip) }); return t.values ? t : null; };

/** Formulaire. `t` : { way, device, proto, action, values, what? } ; rend true si la règle a été posée. */
export async function ask(t) {
  if (!await guard()) return false;
  return new Promise(ok => {
    let won = false;
    const keys = Object.keys(t.values), names = NAMES(), one = t.values.port, err = h("p.err", { role: "alert" });
    const radio = (n, v, on, label) => h("label", h("input", { type: "radio", name: n, value: v, checked: on }), label);
    const first = keys.includes(t.what) ? t.what : keys[0];
    const devs = (S.net?.clients || []).filter(c => c.ip).sort((a, b) => (a.name || "").localeCompare(b.name || ""));
    const dev = h("select", h("option", { value: "" }, L("Tous les appareils", "All devices")), t.device && !devs.some(c => c.ip === t.device) && h("option", { value: t.device }, t.device), devs.map(c => h("option", { value: c.ip }, `${c.name || c.ip} (${c.ip})`)));
    dev.value = t.device;
    const mins = h("select", TIMES.map(m => h("option", { value: m }, m === 60 ? L("1 heure", "1 hour") : m ? span(m) : L("Sans limite", "No limit"))));
    const narrow = h("input", { type: "checkbox" }), only = h("label.inl", narrow, h("span", L(`Seulement sur le port ${one}`, `Only on port ${one}`)));
    const proto = h("select", Object.entries(PROTO).map(([k, n]) => h("option", { value: k }, n))); proto.value = t.proto || "tcp_udp";
    const kind = h("label.fld", h("span", L("Protocole", "Protocol")), proto);
    const what = h("fieldset", h("legend", L("Quoi ?", "What?")), keys.map(k => radio("what", k, k === first, h("span", h("b", names[k]), " ", shown(k, t.values[k])))));
    const form = h("form.set.popen", { onchange: () => sync(), onsubmit: async e => {
      e.preventDefault(); text(err, "");
      const f = new FormData(form), w = f.get("what"), at = { value: what, way: what, port: what, device: dev, proto, minutes: mins };
      for (const x of Object.values(at)) x.removeAttribute("aria-invalid");
      const part = w !== "port" && one && narrow.checked;
      try {
        if (await plan("rule.add", { action: f.get("action"), way: t.way, what: w, value: t.values[w], device: dev.value, port: part ? one : "", proto: w === "port" || part ? proto.value : "", minutes: +mins.value })) { won = true; d.close(); }
      } catch (x) { text(err, fault(x.code)); const e = at[x.field]; if (e) { e.setAttribute("aria-invalid", "true"); (e === what ? e.querySelector("input:checked") : e).focus(); } }
    } },
      h("p.hint", t.way === "in" ? L("Connexions qui arrivent d'Internet.", "Connections coming from the Internet.") : L("Connexions qui partent de votre réseau.", "Connections leaving your network.")),
      h("fieldset", h("legend", L("Décision", "Decision")), radio("action", "block", t.action !== "allow", h("span", L("Bloquer", "Block"))), radio("action", "allow", t.action === "allow", h("span", L("Autoriser", "Allow")))),
      what, only,
      h("div.two", h("label.fld", h("span", L("Pour", "For")), dev), h("label.fld", h("span", L("Pendant", "For how long")), mins)), kind, err,
      h("div.acts", h("button.pri", { type: "submit" }, L("Voir l'aperçu", "Preview")), h("button", { type: "button", onclick: () => d.close() }, L("Annuler", "Cancel"))));
    const sync = () => { const w = new FormData(form).get("what"); only.hidden = !one || w === "port"; kind.hidden = w !== "port" && !(one && narrow.checked); };
    sync();
    const d = dialog(L("Bloquer ou autoriser", "Block or allow"), form);
    d.done = () => ok(won);
  });
}

/** Menu d'une ligne, au clic droit ou à la touche Menu. */
export function menu(r, ev, detail) {
  const t = target(r), back = document.activeElement;
  document.querySelector(".rmenu")?.shut();
  const item = (i, label, f) => h("button", { type: "button", role: "menuitem", tabindex: -1, onclick: () => { shut(); f(); } }, icon(i), h("span", label));
  const m = h("div.rmenu", { role: "menu", "aria-label": L("Actions sur cette ligne", "Actions on this row") },
    t && Object.keys(t.values).map(k => item(t.action === "allow" ? "check" : "stop", verb(t, k), () => ask({ ...t, what: k }))), item("info", L("Voir le détail", "See details"), detail));
  const items = [...m.children], out = e => { if (!m.contains(e.target)) shut(); };
  const shut = m.shut = () => { m.remove(); removeEventListener("pointerdown", out, true); removeEventListener("scroll", out, true); removeEventListener("resize", shut); if (back?.isConnected) back.focus({ preventScroll: true }); };
  m.addEventListener("keydown", e => {
    const i = items.indexOf(document.activeElement), to = { ArrowDown: i + 1, ArrowUp: i - 1, Home: 0, End: -1 }[e.key];
    if (e.key === "Escape" || e.key === "Tab") { e.preventDefault(); shut(); } else if (to != null) { e.preventDefault(); items.at(to % items.length).focus(); }
  });
  document.body.append(m);
  const b = ev.currentTarget.getBoundingClientRect(), x = ev.clientX || b.left + 40, y = ev.clientY || b.bottom;
  m.style.left = Math.max(8, Math.min(x, innerWidth - m.offsetWidth - 8)) + "px"; m.style.top = Math.max(8, Math.min(y, innerHeight - m.offsetHeight - 8)) + "px";
  addEventListener("pointerdown", out, true); addEventListener("scroll", out, true); addEventListener("resize", shut);
  items[0].focus({ preventScroll: true });
}

/** Bouton du VPN d'un appareil. Reste caché si la passerelle n'a aucun VPN client. */
export async function vpnButton(btn, mac) {
  let v; try { v = await api("vpn"); } catch { return; }
  if (!v.list?.length) return;
  const cur = () => v.on[mac.toLowerCase()], name = () => v.list.find(x => x.id === cur()?.id)?.name;
  const draw = () => fill(btn, icon("lock"), name() ? L("Sort par ", "Goes out through ") + name() : L("Faire sortir par un VPN", "Send through a VPN"));
  btn.onclick = async () => {
    if (!await guard()) return;
    const sel = h("select", h("option", { value: "" }, L("Connexion habituelle", "Usual connection")), v.list.map(x => h("option", { value: x.id }, x.name))), strict = h("input", { type: "checkbox", checked: cur()?.strict ?? true }), err = h("p.err", { role: "alert" });
    sel.value = cur()?.id || v.list[0].id;
    const cut = h("label.inl", strict, h("span", L("Couper Internet pour cet appareil si le VPN tombe", "Cut Internet for this device if the VPN drops"))), sync = () => { cut.hidden = !sel.value; };
    const d = dialog(L("Sortie Internet de l'appareil", "Device Internet access"), h("form.set", { onchange: sync, onsubmit: async e => {
      e.preventDefault(); text(err, "");
      try { if (await plan("vpn", { mac, vpn: sel.value, strict: !!sel.value && strict.checked })) { d.close(); v = await api("vpn").catch(() => v); draw(); } } catch (x) { text(err, fault(x.code)); }
    } }, h("label.fld", h("span", L("Sortir par", "Go out through")), sel), cut, err, h("div.acts", h("button.pri", { type: "submit" }, L("Voir l'aperçu", "Preview")))));
    sync();
  };
  draw(); btn.hidden = false;
}
