/** Fait d'un plan affiché un fichier autonome : SVG sans feuille de style, ou image PNG. */
const ATTRS = ["fill", "stroke", "stroke-width", "stroke-dasharray", "stroke-linecap", "stroke-linejoin", "opacity", "font-size", "font-weight", "text-anchor", "paint-order"];
const MARGIN = 28, SIDE = 8000, AREA = 4e7;

/** Couleur du thème en rgb : les autres logiciels ne lisent pas tous oklch ou color-mix. */
function plain() {
  const c = Object.assign(document.createElement("canvas"), { width: 1, height: 1 }).getContext("2d", { willReadFrequently: true }), seen = new Map();
  return v => {
    if (!v || v === "none" || v.startsWith("url")) return v;
    if (!seen.has(v)) {
      c.clearRect(0, 0, 1, 1); c.fillStyle = "#000"; c.fillStyle = v; c.fillRect(0, 0, 1, 1);
      const [r, g, b, a] = c.getImageData(0, 0, 1, 1).data;
      seen.set(v, a === 255 ? `rgb(${r},${g},${b})` : a ? `rgba(${r},${g},${b},${(a / 255).toFixed(3)})` : "none");
    }
    return seen.get(v);
  };
}

/** stage : le groupe déplacé et agrandi à l'écran ; area : [x, y, largeur, hauteur] du plan entier. */
export function toSvg(stage, area, title) {
  const svg = stage.ownerSVGElement, off = [...svg.querySelectorAll(".tn.on, .tn.dim")].map(e => [e, e.classList.contains("on") ? "on" : "dim"]);
  svg.classList.add("still"); for (const [e, c] of off) e.classList.remove(c);
  try {
    const rgb = plain(), [x, y, w, h] = [area[0] - MARGIN, area[1] - MARGIN, area[2] + 2 * MARGIN, area[3] + 2 * MARGIN], ns = svg.namespaceURI;
    const make = (tag, at, ...kids) => { const e = document.createElementNS(ns, tag); for (const [k, v] of Object.entries(at)) e.setAttribute(k, v); e.append(...kids); return e; };
    const copy = e => {
      const st = getComputedStyle(e), cls = e.classList;
      if (st.display === "none" || cls.contains("fd") || cls.contains("fu")) return null;                     // tirets animés : sans objet sur une image fixe
      if (cls.contains("fo") && e.textContent === "−") return null;                                           // bouton de repli
      const at = {};
      for (const { name, value } of e.attributes) if (["d", "x", "y", "width", "height", "rx", "r", "cx", "cy", "viewBox", "transform"].includes(name) && e !== stage) at[name] = value;
      const shape = !["g", "svg"].includes(e.localName);
      for (const k of ATTRS) {
        if (!shape && k !== "opacity") continue;
        if (/^(font|text)/.test(k) && e.localName !== "text") continue;
        const v = st.getPropertyValue(k);
        if (v && !(k === "opacity" && v === "1") && !(k !== "fill" && k !== "stroke" && (v === "none" || v === "normal"))) at[k] = k === "fill" || k === "stroke" ? rgb(v) : v;
      }
      if (e.localName === "text") return e.textContent ? make("text", at, e.textContent) : null;
      return make(e.localName, at, ...[...e.children].map(copy).filter(Boolean));
    };
    const st = getComputedStyle(svg), out = make("svg", { width: Math.ceil(w), height: Math.ceil(h), viewBox: `${x} ${y} ${w} ${h}`, "font-family": st.fontFamily },
      make("title", {}, title), make("rect", { x, y, width: w, height: h, fill: rgb(getComputedStyle(svg.parentElement).backgroundColor) }), copy(stage));
    return { text: new XMLSerializer().serializeToString(out), w, h };
  } finally { for (const [e, c] of off) e.classList.add(c); svg.classList.remove("still"); }
}
/** Image deux fois plus fine que l'écran, réduite si le plan dépasse ce qu'un navigateur sait dessiner. */
export async function toPng({ text, w, h }) {
  const k = Math.min(2, SIDE / Math.max(w, h), Math.sqrt(AREA / (w * h))), img = new Image();
  img.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(text);
  await img.decode();
  const c = Object.assign(document.createElement("canvas"), { width: Math.round(w * k), height: Math.round(h * k) });
  c.getContext("2d").drawImage(img, 0, 0, c.width, c.height);
  return new Promise((ok, no) => c.toBlob(b => b ? ok(b) : no(new Error("png")), "image/png"));
}
export function give(data, name, type) {
  const url = URL.createObjectURL(data instanceof Blob ? data : new Blob([data], { type })), a = Object.assign(document.createElement("a"), { href: url, download: name });
  document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 10000);
}
