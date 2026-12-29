// Section « Partager le Wi-Fi » : tout se passe dans le navigateur, rien n'est envoyé ni enregistré.
import { h, s, fill } from "./dom.js";
import { S } from "./state.js";
import { L } from "./i18n.js";
import { qr, wifiText, check } from "./qr.js";

const WHY = {
  ssid: () => L("Indiquez le nom du Wi-Fi.", "Enter the Wi-Fi name."),
  long: () => L("Ce nom est trop long pour un Wi-Fi.", "This name is too long for a Wi-Fi network."),
  short: () => L("Un mot de passe Wi-Fi compte de 8 à 63 caractères.", "A Wi-Fi password has 8 to 63 characters."),
};
/** Dessin noir sur blanc quel que soit le thème : un téléphone lit mal l'inverse. */
function picture(rows, name) {
  const N = rows.length + 8, d = rows.map((r, y) => r.map((b, x) => b ? `M${x + 4} ${y + 4}h1v1h-1z` : "").join("")).join("");
  return s("svg", { viewBox: `0 0 ${N} ${N}`, role: "img", "aria-label": L("QR code du Wi-Fi ", "QR code for Wi-Fi ") + name, "shape-rendering": "crispEdges" },
    s("rect", { width: N, height: N, fill: "#fff" }), s("path", { d, fill: "#000" }));
}
export function share() {
  const names = [...new Set([...Object.keys(S.net?.wifi || {}), ...(S.net?.aps || []).flatMap(a => (a.ssids || []).map(x => x.name))])].filter(Boolean).sort();
  const ssid = h("input", { value: names[0] || "", list: "ssids", spellcheck: false, autocapitalize: "off", autocomplete: "off" });
  const pass = h("input", { type: "password", spellcheck: false, autocapitalize: "off", autocomplete: "new-password" });
  const open = h("input", { type: "checkbox" }), hidden = h("input", { type: "checkbox" }), out = h("div.wqr", { "aria-live": "polite" });
  const field = (t, e) => h("label.fld", h("span", t), e), box = (t, e) => h("label.sw", e, h("span", h("b", t)));
  const secret = field(L("Mot de passe", "Password"), pass);
  const clear = () => fill(out);
  const form = h("form.set", {
    oninput: () => { secret.hidden = open.checked; clear(); },
    onsubmit: e => {
      e.preventDefault();
      const w = { ssid: ssid.value, pass: pass.value, open: open.checked, hidden: hidden.checked }, bad = check(w);
      if (bad) return fill(out, h("p.err", WHY[bad]()));
      const rows = qr(wifiText(w));
      fill(out, rows ? [picture(rows, w.ssid), h("p", h("b", w.ssid), h("br"), L("Visez ce code avec l'appareil photo d'un téléphone.", "Point a phone's camera at this code."))] : h("p.err", WHY.long()));
    },
  }, field(L("Nom du Wi-Fi", "Wi-Fi name"), ssid), h("datalist", { id: "ssids" }, names.map(n => h("option", { value: n }))), secret,
    box(L("Sans mot de passe", "No password"), open), box(L("Nom masqué", "Hidden name"), hidden), h("div.acts", h("button.pri", L("Afficher le QR code", "Show the QR code"))));
  return h("section.panel.z-x", h("h2", L("Partager le Wi-Fi", "Share the Wi-Fi")),
    h("p.hint", L("Le mot de passe reste dans cette page : il n'est ni envoyé ni enregistré. Toute personne qui voit le code peut le lire.", "The password stays in this page: it is neither sent nor saved. Anyone who sees the code can read it.")), h("div.two", form, out));
}
