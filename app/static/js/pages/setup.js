import { h, icon, fill, text } from "../dom.js";
import { S, api, loadConf, connect, on } from "../state.js";
import { L, fault } from "../i18n.js";
import { gateway, extras } from "../detect.js";
import { source, journal, langs, themes } from "./settings.js";

const shell = (root, ...k) => fill(root, h("main.gate", h("div.brand", h("img", { src: "/icon.svg", alt: "", width: 44, height: 44 }), h("b", "NetStat Ubi"), h("span.grow"), langs()), k));
const pass = (label, ac, min) => { const e = h("input", { type: "password", autocomplete: ac, required: true, minlength: min }); return [e, h("label.fld", h("span", label), e)]; };

export function login(root, done) {
  const [p, el] = pass(L("Mot de passe", "Password"), "current-password"), err = h("p.err", { role: "alert" }), b = h("button.pri", { type: "submit" }, icon("lock"), L("Ouvrir", "Open"));
  shell(root, h("form.card", { onsubmit: async e => { e.preventDefault(); b.disabled = true; try { await api("login", { password: p.value }); done(); } catch (x) { text(err, fault(x.code)); p.select(); } b.disabled = false; } }, h("h1", L("Votre réseau, en direct", "Your network, live")), el, err, h("div.acts", b)));
  p.focus();
}

/** Premier démarrage : l'accueil, puis trois étapes (passerelle, journal, compléments). */
export function setup(root, done) {
  let at = +(sessionStorage.step || 0), off;
  const step = n => { at = n; sessionStorage.step = n; draw(); };
  const names = () => [L("Passerelle", "Gateway"), L("Journal", "Log"), L("Compléments", "Extras")];
  const next = (label, n, pri) => h("button" + (pri ? ".pri" : ""), { type: "button", onclick: () => step(n) }, label);
  const end = () => { off?.(); delete sessionStorage.step; done(); };
  const pages = [
    () => {
      const [p, a] = pass(L("Mot de passe (10 caractères au moins)", "Password (at least 10 characters)"), "new-password", 10), [q, b] = pass(L("Le même, une seconde fois", "The same, once more"), "new-password", 10), err = h("p.err", { role: "alert" });
      const send = async x => { try { await api("setup", x); await loadConf(); connect(); step(1); } catch (e) { e.code === "done" ? location.reload() : text(err, fault(e.code)); } };
      return h("div.card", h("h1", L("Votre tableau de bord est prêt", "Your dashboard is ready")), h("p.about", L("Il s'ouvre sans mot de passe pour tous les appareils de votre réseau. Ne le publiez pas sur Internet tel quel.", "It opens without a password for every device on your network. Do not publish it on the Internet as is.")),
        h("div.acts", h("button.pri", { type: "button", onclick: () => send({ mode: "open" }) }, icon("check"), L("Continuer sans mot de passe", "Continue without a password"))),
        h("details", h("summary", L("Le protéger par un mot de passe (facultatif)", "Protect it with a password (optional)")),
          h("form.fld", { onsubmit: e => { e.preventDefault(); p.value === q.value ? send({ mode: "password", password: p.value }) : text(err, L("Les deux mots de passe sont différents", "The two passwords differ")); } }, a, b, h("div.acts", h("button", { type: "submit" }, icon("lock"), L("Protéger la page", "Protect the page"))))), err);
    },
    () => { const s = source("unifi", () => step(2)); off = on("status", s.draw); return h("div.card", h("h1", L("Reliez votre passerelle", "Connect your gateway")), gateway(s.suggest), s.el, h("div.acts", next(L("Plus tard", "Later"), 2))); },
    () => { const s = journal(); off = on("status", s.draw); return h("div.card", h("h1", L("Recevez les connexions en direct", "Receive connections live")), s.el, h("div.acts", next(L("Continuer", "Continue"), 3, true))); },
    () => { const s = extras(); off = on("status", s.draw); return h("div.card", h("h1", L("Ajoutez vos compléments", "Add your extras")), s.el, h("h2", L("Votre thème", "Your theme")), themes(theme.own, t => theme.set(t)), h("p.about", L("Tout se règle ensuite dans Réglages, y compris un service que la recherche n'a pas trouvé.", "Everything can be set later in Settings, including a service the search did not find.")), h("div.acts", h("button.pri", { type: "button", onclick: end }, icon("check"), L("Ouvrir le tableau de bord", "Open the dashboard")))); },
  ];
  const draw = () => {
    off?.(); off = null;
    if (at && !S.conf) at = 0;
    shell(root, at > 0 && h("ol.progress", names().map((n, i) => h("li", { "aria-current": i + 1 === at && "step", class: i + 1 < at ? "past" : "" }, n))), pages[at]());
    scrollTo(0, 0);
  };
  draw();
  return { draw, stop: () => off?.() };
}
