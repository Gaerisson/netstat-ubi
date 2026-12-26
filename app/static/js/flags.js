// Drapeaux dessinés ici, simplifiés pour être lus à 20 px : aucun fichier ni appel extérieur.
import { h, s } from "./dom.js";
import { country } from "./i18n.js";

const C = { R: "#d52b36", W: "#fdfdfd", B: "#17479e", G: "#118a4c", Y: "#fbd116", K: "#16181c", O: "#f58220", S: "#58b4e5", N: "#0b2a63", M: "#8a1f3f", T: "#00a3a1" };
/* Une lettre d'ouvrage puis ses valeurs :
   h/v bandes (chiffre = largeur), n croix nordique, p croix centrée, x croix de Saint-André, t triangle à la hampe,
   r rectangle, o disque, a étoile, k croissant, d losange, u croix britannique (cadre seul si suivi d'un nombre) */
const F = {
  AD: "vBYR oR15,10,2.5", AE: "hGWK rR0,0,8,20", AF: "vKRG oW15,10,3", AL: "hR oK15,8.5,4 rK13.5,9,3,7", AM: "hRBO", AO: "hRK aY15,10,4", AR: "hSWS oY15,10,2.6", AT: "hRWR", AU: "hN u aW7.5,15,3 aW23,4,1.6 aW23,16,1.6 aW27,8.5,1.4 aW19,9,1.4",
  AZ: "hSRG kW14,10,2.8,R aW17.5,10,1.6", BA: "hN tY", BD: "hG oR13.5,10,5.5", BE: "vKYR", BF: "hRG aY15,10,4", BG: "hWGR", BH: "vW1R2", BJ: "hYR rG0,0,11,20", BN: "hY xW4", BO: "hRYG", BR: "hG dY oB15,10,4", BW: "hS4W1K2W1S4", BY: "hR2G1 rW0,0,3,20",
  CA: "vR1W2R1 aR15,10,5", CD: "hS xY5 xR3 aY5,5,3", CG: "hG xY7", CH: "hR rW12.8,4,4.4,12 rW9,7.8,12,4.4", CI: "vOWG", CL: "hWR rB0,0,10,10 aW5,5,3", CM: "vGRY aY15,10,2.6", CN: "hR aY6,6,4 aY12,3,1.4 aY14,6,1.4 aY14,9.5,1.4 aY12,12,1.4", CO: "hY2B1R1", CR: "hB1W1R2W1B1",
  CU: "hBWBWB tR aW4.5,10,2.6", CY: "hW oO15,8.5,4 rG11,14.5,8,1.2", CZ: "hWR tB", DE: "hKRY", DK: "nRW", DO: "hBR rR0,0,15,10 rB15,10,15,10 rW12.5,0,5,20 rW0,7.5,30,5", DZ: "vGW kR15,10,4.5,W aR17.5,10,2.2", EC: "hY2B1R1 oS15,9,2.8", EE: "hBKW", EG: "hRWK oY15,10,2",
  ES: "hR1Y2R1 rR7,8,3.5,4", ET: "hGYR oB15,10,4.5 aY15,10,3.5", EU: "hB oY15,4,1 oY15,16,1 oY9,10,1 oY21,10,1 oY10.8,5.8,1 oY19.2,5.8,1 oY10.8,14.2,1 oY19.2,14.2,1", FI: "nWB", FO: "nWRB", FR: "vBWR", GA: "hGYB", GB: "u.",
  GE: "hW pR3.5 rR5,3,3,1.4 rR22,3,3,1.4 rR5,15.5,3,1.4 rR22,15.5,3,1.4", GH: "hRYG aK15,10,3.2", GI: "hW2R1 rR11,6,8,6", GL: "hWR oR11,10,5 rW6,10,10,5", GN: "vRYG", GR: "hBWBWBWBWB rB0,0,11,11 rW4.4,0,2.2,11 rW0,4.4,11,2.2", GT: "vSWS oG15,10,2",
  HK: "hR oW15,10,4.5 oR15,10,1.5", HN: "hSWS aS15,10,2", HR: "hRWB rR12,6,6,7 rW12,6,2,2.3 rW16,6,2,2.3 rW14,8.3,2,2.3", HT: "hBR rW12,7,6,6", HU: "hRWG", ID: "hRW", IE: "vGWO", IL: "hW rB0,2.5,30,2.5 rB0,15,30,2.5 aB15,10,3.6", IM: "hR aW15,10,5", IN: "hOWG oB15,10,2.4 oW15,10,1.5",
  IQ: "hRWK rG10,8.5,10,3", IR: "hGWR oR15,10,2", IS: "nBWR", IT: "vGWR", JM: "hG tK xY4", JO: "hKWG tR aW4,10,2", JP: "hW oR15,10,5.5", KE: "hK6W1R6W1G6 oR15,10,4 oW15,10,1.4", KG: "hR oY15,10,5", KH: "hB1R2B1 rW10,8,10,5", KR: "hW oR15,9,4 oB15,11.5,3 rK5,4,4,1.8 rK21,4,4,1.8 rK5,14.5,4,1.8 rK21,14.5,4,1.8",
  KW: "hGWR rK0,0,7,20", KZ: "hT oY15,10,4.5", LA: "hR1B2R1 oW15,10,3.8", LB: "hR1W2R1 oG15,10,3.5", LI: "hBR oY8,5.5,2.5", LK: "hY rG2,2,4,16 rO6,2,4,16 rM12,2,16,16 aY20,10,4", LT: "hYGR", LU: "hRWS", LV: "hM2W1M2", LY: "hR1K2G1 kW14,10,3,K aW18,10,1.6",
  MA: "hR aG15,10,5", MC: "hRW", MD: "vBYR rM13,7.5,4,5", ME: "hR rY0,0,30,1.5 rY0,18.5,30,1.5 rY0,0,1.5,20 rY28.5,0,1.5,20 aY15,10,4.5", MG: "hRG rW0,0,10,20", MK: "hR xY4 oY15,10,4", ML: "vGYR", MM: "hYGR aW15,10,5", MN: "vRBR aY5,10,3", MO: "hG oW15,11,4", MT: "vWR", MU: "hRBYG", MX: "vGWR oG15,10,2.6",
  MY: "hRWRWRWRW rB0,0,15,10 kY6,5,3,B aY10.5,5,2.2", NG: "vGWG", NI: "hBWB oY15,10,2", NL: "hRWB", NO: "nRWB", NP: "hW rR0,0,14,20 oW6,14,2.6", NZ: "hN u aR23,4,1.6 aR23,16,1.8 aR27,9,1.5 aR19,9.5,1.5", OM: "hWRG rR0,0,8,20", PA: "hWR rB0,10,15,10 rR15,0,15,10 rW15,10,15,10 aB7,5,2.5 aR22,15,2.5",
  PE: "vRWR", PH: "hBR tW oY4,10,2.2", PK: "hG rW0,0,7,20 kW18,10,5,G aW21,7,1.8", PL: "hWR", PR: "hRWRWR tB aW4.5,10,2.6", PS: "hKWG tR", PT: "vG2R3 oY12,10,4 oR12,10,2.4 oW12,10,1.2", PY: "hRWB oY15,10,2", QA: "vW2M5", RO: "vBYR", RS: "hRBW rR8,6,5,7", RU: "hWBR", RW: "hS2Y1G1 oY25,4,2",
  SA: "hG rW7,6,16,3 rW8,13,14,1.3", SC: "vBYRWG", SE: "nBY", SG: "hRW kW7,5,3.2,R aW12,5,1.8", SI: "hWBR rB7,5,4,5", SK: "hWBR rW5,5,8,9 rR6,6,6,7 rW8.4,7,1.2,5 rW7,8.5,4,1.2", SM: "hWS oY15,10,2.5", SN: "vGYR aG15,10,2.6", SV: "hBWB oG15,10,1.8", SY: "hGWK aR10,10,2 aR20,10,2",
  TH: "hR1W1B2W1R1", TN: "hR oW15,10,5.5 kR15,10,3.5,W", TR: "hR kW12,10,5,R aW19,10,2.4", TW: "hR rB0,0,15,10 oW7.5,5,3", TZ: "hGS xY9 xK6", UA: "hBY", UG: "hKYRKYR oW15,10,3", US: "hRWRWRWRWRWR rB0,0,13,10.9 oW3,3,.8 oW6.5,3,.8 oW10,3,.8 oW4.7,5.5,.8 oW8.3,5.5,.8 oW3,8,.8 oW6.5,8,.8 oW10,8,.8",
  UY: "hWBWBWBWBW rW0,0,11,11 oY5.5,5.5,3.2", UZ: "hSWG kW6,3.3,2,S", VA: "vYW oY22,10,3", VE: "hYBR aW15,9,2", VN: "hR aY15,10,5.5", XK: "hB aY15,11,4", YE: "hRWK", ZA: "hRB rW0,6,30,8 tK rG0,8,30,4", ZM: "hG rR20,8,3.3,12 rK23.3,8,3.3,12 rO26.6,8,3.4,12", ZW: "hGYRKRYG tW aR4,10,2.6",
};
// même drapeau que le pays de rattachement
for (const [k, v] of Object.entries({ FR: "RE GP MQ GF YT PM BL MF WF NC PF TF", US: "UM", NO: "SJ BV", AU: "HM", FI: "AX" })) for (const c of v.split(" ")) F[c] ||= F[k];

const R = (f, x, y, w, t) => s("rect", { fill: f, x, y, width: w, height: t });
const star = (x, y, r) => "M" + Array.from({ length: 10 }, (_, i) => { const a = -Math.PI / 2 + i * Math.PI / 5, d = i % 2 ? r * .42 : r; return (x + d * Math.cos(a)).toFixed(2) + " " + (y + d * Math.sin(a)).toFixed(2); }).join("L") + "z";
const X = "M0 0L30 20M30 0L0 20", P = "M15 0V20M0 10H30", stroke = (d, c, w) => s("path", { d, stroke: C[c] || c, "stroke-width": w, fill: "none" });
const union = () => [R(C.N, 0, 0, 30, 20), stroke(X, "W", 4), stroke(X, "R", 1.5), stroke(P, "W", 6.6), stroke(P, "R", 4)];
function draw(code) {
  const out = [];
  for (const w of code.split(" ")) {
    const op = w[0], c = C[w[1]], rest = w.slice(2), v = rest.split(",");
    if (op === "h" || op === "v") {
      const l = [...w.slice(1).matchAll(/([A-Z])(\d*)/g)].map(m => [C[m[1]], +m[2] || 1]), full = op === "h" ? 20 : 30, sum = l.reduce((a, b) => a + b[1], 0);
      let at = 0;
      for (const [f, n] of l) { const z = full * n / sum; out.push(op === "h" ? R(f, 0, at, 30, z + .05) : R(f, at, 0, z + .05, 20)); at += z; }
    } else if (op === "n") {
      out.push(R(c, 0, 0, 30, 20), stroke("M11 0V20M0 10H30", rest[0], rest[1] ? 6 : 4));
      if (rest[1]) out.push(stroke("M11 0V20M0 10H30", rest[1], 3));
    } else if (op === "p") out.push(stroke(P, w[1], rest));
    else if (op === "x") out.push(stroke(X, w[1], rest));
    else if (op === "t") out.push(s("path", { fill: c, d: "M0 0L13 10L0 20z" }));
    else if (op === "d") out.push(s("path", { fill: c, d: "M15 2L27 10L15 18L3 10z" }));
    else if (op === "r") out.push(R(c, ...v));
    else if (op === "o") out.push(s("circle", { fill: c, cx: v[0], cy: v[1], r: v[2] }));
    else if (op === "a") out.push(s("path", { fill: c, d: star(+v[0], +v[1], +v[2]) }));
    else if (op === "k") out.push(s("circle", { fill: c, cx: v[0], cy: v[1], r: v[2] }), s("circle", { fill: C[v[3]], cx: +v[0] + v[2] * .32, cy: v[1], r: v[2] * .8 }));
    else if (op === "u") out.push(w[1] ? union() : s("svg", { x: 0, y: 0, width: 15, height: 10, viewBox: "0 0 30 20" }, union()));
  }
  return s("svg", { viewBox: "0 0 30 20", "aria-hidden": "true" }, out);
}
const made = new Map();
/** Drapeau avec le nom du pays au survol et pour la lecture d'écran ; le code du pays s'il n'est pas dessiné. mute : le nom est déjà écrit à côté. */
export function flag(cc, mute) {
  cc = String(cc || "").toUpperCase();
  if (!cc) return null;
  const n = country(cc), a = mute ? { "aria-hidden": "true" } : { role: "img", "aria-label": n, title: n };
  if (!F[cc]) return h("span.cc", a, cc);
  if (!made.has(cc)) made.set(cc, draw(F[cc]));
  return h("span.flag", a, made.get(cc).cloneNode(true));
}
export const drawn = () => Object.keys(F);
