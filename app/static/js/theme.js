// Chargé avant le premier affichage, pour ne pas montrer un autre thème pendant une fraction de seconde.
(() => {
  const THEMES = ["abysse", "aurore", "neon", "braise", "givre", "prairie"], light = matchMedia("(prefers-color-scheme: light)");
  let own = localStorage.theme || "", base = localStorage.themeBase || "auto";
  const apply = () => {
    const want = own || base, t = THEMES.includes(want) ? want : light.matches ? "givre" : "abysse";
    document.documentElement.dataset.theme = t;
    const m = document.querySelector("meta[name=theme-color]");
    if (m) requestAnimationFrame(() => { m.content = getComputedStyle(document.documentElement).getPropertyValue("--bg").trim() || m.content; });
    dispatchEvent(new Event("theme"));
  };
  light.addEventListener("change", apply);
  window.theme = {
    list: THEMES, get own() { return own; },
    base(t) { base = localStorage.themeBase = t; apply(); },
    set(t) { own = t; t ? localStorage.theme = t : delete localStorage.theme; apply(); },
    show(t) { own = t; apply(); },          // thème d'une vue, sans l'enregistrer dans ce navigateur
  };
  apply();
})();
