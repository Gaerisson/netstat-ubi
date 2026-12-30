// Mappemonde des connexions : continents en points, arcs entre la maison et les pays, une comète par connexion réelle.
import { h, fill, icon } from "./dom.js";
import { L, num, country } from "./i18n.js";
import { S, muted } from "./state.js";
import { canvas, colors, calm, wheelZoom } from "./canvas.js";
import { tip } from "./charts.js";
import { blaster, mix } from "./blast.js";
import { look } from "./flowset.js";
import { counted, traced } from "./look.js";

// Contours volontairement simplifiés (longitude, latitude), tracés pour ce projet.
const LAND = [
  "-168,66 -162,70 -156,71 -141,70 -128,70 -115,68 -108,68 -95,68 -94,72 -85,70 -81,67 -87,64 -94,61 -94,58 -88,56.5 -82,55 -82,52 -79,51.5 -79,55 -77,58 -78,62 -70,61.5 -65,59 -62,57 -56,53 -56,51.5 -60,50 -66,50 -65,48.5 -61,46 -65,43.7 -70,43.5 -70,41.7 -74,40.5 -76,37 -76,35 -81,31.5 -80,26 -81,25.3 -82.7,28 -84,30 -89,30 -94,29.5 -97,28 -97.5,22 -95,18.5 -91,18.5 -90,21 -87,21.3 -88,16 -83.5,15 -83.5,11 -82,9 -79,9.3 -77.5,8 -80,7.5 -83,8.3 -86,11.5 -92,14.5 -97,16 -105,20 -106,23 -109,26 -112.5,30.5 -114.5,31.5 -109.5,23 -112,25 -115,29 -117,32.5 -120.5,34.5 -124,40 -124,47 -123,49 -128,51.5 -131,55 -135,58.5 -140,60 -146,61 -152,59.5 -158,56.5 -164,54.7 -158,58.5 -162,60 -166,62 -161,64.5",
  "-73,78 -60,82 -32,83.5 -18,80 -20,74 -24,70 -32,68 -40,65 -43,60 -48,61 -52,65 -54,70 -58,75.5 -68,76", "-80,73.5 -73,71 -62,66.5 -65,62.5 -72,64 -78,65 -73,67.5 -82,70 -90,73", "-117,73 -105,73 -102,69 -115,69.3", "-90,81 -65,82.5 -76,78.5 -89,76.5", "-125,74 -116,73 -122,71.5",
  "-77.5,8 -72,12 -62,10.5 -52,5 -50,0 -44,-2.5 -37,-5 -35,-8 -39,-13 -39,-18 -41,-22 -48,-26 -50,-30 -54,-34.5 -58,-34.5 -57,-38 -62,-39 -65,-42 -66,-46 -69,-51 -68,-54.5 -73,-53 -75,-48 -73,-40 -71.5,-32 -70,-19 -76,-14 -81,-6 -80,-2.5 -78,1.5 -77,5",
  "-6,35.8 10,37.2 11,33.8 20,31 22,32.8 32,31.2 32.5,30 35.5,24 37,20 39,15.5 43,11.8 51,12 48,5 42,-1 39,-6 40.5,-14 35,-20 35,-24 32.5,-27 30,-31 26,-34 18.5,-34.3 15,-27 12,-18 13.5,-11 12,-5 9,0 9.5,4 5,5.5 2,6.3 -7.5,4.5 -13,9 -17,14.5 -16.5,20 -13,27.5 -9.5,31", "49.5,-12.5 50,-16 47,-25 44,-24.5 44.5,-17",
  "-9,37 -9.3,43 -1.5,43.5 -1.2,46 -4.5,48.5 -1.5,49 2,51 5,53.3 8.5,54 8.2,57 10.5,57.5 10.5,54.3 14,54 19,54.5 21.5,57.5 24,57.3 23.7,59.2 30,60 22.5,60.3 21.5,63 25.5,65 22,65.7 17.5,61.5 18.5,59.7 16,56.2 13,55.5 11,59 6,58.2 5,61.5 13,66.5 19,70 26,71 41,67.5 40,66 33,66.5 36,64 43,66.5 46,68 54,68.5 60,69.5 68,68.5 70,73 80,73 100,77.5 113,74 130,71 140,72.5 160,70 180,69 180,65 177,62.5 170,60 163,58 162,55.5 156.5,51.5 156,57 163,62 155,59.3 142,59 135.5,54.7 141,53 140,48 135,43.5 130.5,42.5 127.5,40 129.3,36 126.5,34.5 126.5,37.5 121.5,39 122,40.7 118,39 122.5,37 119.5,35 122,31 121,28 116.5,23 110.5,21 108,21.5 106,19 109,13 107,10.5 105,9 105,10.5 102.5,12 100.5,13.4 99.5,10 103.5,4.5 104,1.3 101,3 98.5,8 98,16 94.5,16 94,19 91,22.5 87,21.5 80.3,15.5 80,11 77.5,8 74.5,13.5 72.7,19 72.5,21.5 69,22.3 66.5,25.3 57.5,25.7 54,26.6 51,28 48.5,30 50,26.5 51.5,25.5 54,24 56.3,26 59.7,22.5 55,17 43.5,12.7 42.5,16.5 39,21 35,28 34.5,29.5 34.3,31.3 36,36.5 30.5,36.5 27.5,37 26.5,39.5 29,41.2 35,42 41.5,41.5 37,45 39,47.2 35,46.3 36.5,45.3 33.5,44.5 33,46 30.5,46.3 28,43 28.5,41.3 26,40.7 23.5,40.3 24,38 22.5,36.5 21,38.5 19.5,41.5 13.5,45.5 12.5,44.5 14,42 18.3,40 16.8,40.3 16,38 15,40 10.5,43 8.8,44.4 4.5,43.4 3,42.3 0,39.5 -0.5,37.8 -2,36.8 -5.5,36.1",
  "-5.5,50 1,51 1.5,52.7 -1.5,55 -2,57.5 -5,58.6 -6,56.5 -3,54 -4.7,52", "-10,52 -6.3,52.2 -6,55 -8.5,55 -10,54", "-24,65.5 -22,64 -18.5,63.4 -14,65 -16,66.5 -22,66.3", "130,31.5 132,33.5 135.5,33.6 140.5,35.5 142,39.5 141.3,41.3 145.3,43.3 142,45.4 140,42.5 139.5,38.5 136,36 131,34.4", "121,25.2 121.8,24.8 120.8,22 120.1,23.3", "120.5,18.5 122.2,18.3 121.7,14 124.3,12.5 126.3,7.5 125,6 122,7.5 122.5,11 120.3,14.5", "80,9.5 81.8,7.5 80.5,6", "109,1.5 113,3 117,7 119,5 117.5,1 116,-4 110.5,-3", "95.3,5.5 98.7,3.7 104,-1 106,-5.8 102,-4 98.7,1.5", "105.2,-6.7 110.5,-6.5 114.5,-8 114,-8.8 106.5,-7.4", "119.5,0 121,1.2 125,1.5 121,0.4 123,-4 120.5,-5.5 119,-3", "131,-1 135,-3.3 141,-2.6 147.5,-6 150.5,-10.5 146,-8.5 143,-9 138,-8 137,-5 132.5,-4",
  "114,-22 122,-18 126,-14 131,-12 136.5,-12 135.7,-15 140.5,-17.5 142.5,-10.8 146,-19 153,-25.5 153,-31 150,-37.5 144,-38.5 138.5,-35 135.5,-34.7 131,-31.5 124,-33.5 117.5,-35 115,-34 115.5,-31", "145,-41 148.2,-41 147,-43.5", "173,-34.7 178.3,-37.8 175,-41.5 171,-46 166.7,-46 172,-41 174.7,-38.5", "-84.5,22 -80,23 -74.5,20.2 -78,20", "-74,19.8 -68.5,18.7 -74,18.3", "12,79.5 24,80 18,77", "52,71.5 57,71 68,76.7 60,75.8", "142,54 144,50 142.5,46.5",
].map(p => p.split(" ").map(c => c.split(",").map(Number)));
const SEA = "47.5,45.5 53,46.5 53.5,41 53.5,37 49.5,37.5 49.5,41".split(" ").map(c => c.split(",").map(Number));
const AT = Object.fromEntries("AD1.5,42.5 AE54,24 AF66,34 AG-62,17 AI-63,18 AL20,41 AM45,40 AO18,-12 AR-64,-34 AS-171,-14 AT14,47.5 AU134,-25 AW-70,12.5 AZ48,40.5 BA18,44 BB-59.5,13 BD90,24 BE4.5,50.8 BF-2,12.5 BG25,42.8 BH50.5,26 BI30,-3.5 BJ2.3,9.5 BM-64.7,32.3 BN114.7,4.5 BO-65,-17 BR-52,-11 BS-77,25 BT90.5,27.5 BW24,-22 BY28,53.5 BZ-88.7,17.2 CA-100,56 CD24,-3 CF21,7 CG15,-1 CH8,46.8 CI-5.5,7.5 CL-71,-33 CM12.5,5.5 CN104,35 CO-73,4 CR-84,10 CU-79,21.8 CV-24,16 CW-69,12 CY33,35 CZ15.5,49.8 DE10.4,51 DJ42.6,11.6 DK9.5,56 DM-61.4,15.4 DO-70.5,19 DZ3,28 EC-78.5,-1.5 EE25.5,58.7 EG30,27 ER39,15 ES-3.7,40.2 ET39.5,8.5 FI26,63 FJ178,-18 FO-7,62 FR2.5,46.8 GA11.7,-.7 GB-1.8,53 GD-61.7,12 GE43.5,42.2 GF-53,4 GG-2.6,49.5 GH-1,8 GI-5.3,36.1 GL-41,72 GM-15.4,13.4 GN-11,10.5 GP-61.5,16.2 GQ10.3,1.7 GR22,39.5 GT-90.3,15.6 GU144.8,13.4 GW-15,12 GY-59,5 HK114.2,22.3 HN-86.6,14.8 HR16,45.4 HT-72.5,19 HU19.3,47.2 ID113,-2 IE-8,53.2 IL35,31.5 IM-4.5,54.2 IN79,22.5 IQ43.7,33 IR53.5,32.5 IS-18.8,65 IT12,43 JE-2.1,49.2 JM-77.3,18.1 JO36.5,31.2 JP138,36.5 KE38,.5 KG74.5,41.5 KH105,12.7 KM43.7,-12 KN-62.7,17.3 KP127,40 KR127.8,36.4 KW47.6,29.3 KY-81,19.3 KZ67,48 LA103,18.5 LB35.8,33.9 LC-61,14 LI9.5,47.1 LK80.7,7.7 LR-9.5,6.4 LS28.2,-29.5 LT24,55.3 LU6.1,49.8 LV25,56.9 LY17.5,27 MA-6.5,32 MC7.4,43.7 MD28.5,47.2 ME19.3,42.8 MG46.7,-19.5 MK21.7,41.6 ML-2,17.5 MM96,21.5 MN103.5,46.8 MO113.5,22.2 MQ-61,14.6 MR-10.5,20 MT14.4,35.9 MU57.6,-20.3 MV73.3,3.5 MW34,-13.3 MX-102,23.6 MY102,4 MZ38,-14 NA17,-22 NC165.5,-21.3 NE9,17.5 NG8,9.5 NI-85,12.9 NL5.4,52.2 NO9.5,61.5 NP84,28.2 NZ172,-42 OM56,20.7 PA-80,8.5 PE-75,-9.5 PF-149.5,-17.6 PG144,-6.5 PH122.5,12.5 PK69.5,30 PL19.4,52.1 PR-66.5,18.2 PS35.2,31.9 PT-8,39.6 PY-58,-23.3 QA51.2,25.3 RE55.5,-21.1 RO25,45.9 RS20.8,44 RU60,58 RW30,-2 SA45,24 SC55.5,-4.7 SD30,15.5 SE16,62 SG103.8,1.4 SI14.8,46.1 SK19.5,48.7 SL-11.8,8.5 SM12.5,43.9 SN-14.5,14.4 SO46,5.5 SR-56,4 SS30,7.5 SV-88.9,13.7 SY38.5,35 SZ31.5,-26.5 TD18.7,15.4 TG1,8.6 TH101,15.5 TJ71,38.8 TL126,-8.8 TM59.5,39 TN9.5,34 TR35,39 TT-61.3,10.5 TW121,23.7 TZ35,-6.3 UA31.5,49 UG32.4,1.3 US-98,39.5 UY-56,-33 UZ64,41.5 VA12.5,41.9 VC-61.2,13.2 VE-66,7.5 VG-64.6,18.4 VN106.3,16 VU167,-16 WS-172,-13.7 XK21,42.6 YE47.5,15.8 YT45.2,-12.8 ZA24.5,-29 ZM27.8,-13.5 ZW29.8,-19".split(" ").map(e => [e.slice(0, 2), e.slice(2).split(",").map(Number)]));
export const COUNTRIES = Object.keys(AT);
export const homeCountry = () => { try { return new Intl.Locale(navigator.language).maximize().region; } catch { return "FR"; } };

const inside = (p, lon, lat) => { let r = false; for (let i = 0, j = p.length - 1; i < p.length; j = i++) { const [a, b] = p[i], [c, d] = p[j]; if (b > lat !== d > lat && lon < (c - a) * (lat - b) / (d - b) + a) r = !r; } return r; };
const T = 80, B = -56, miller = d => 1.25 * Math.log(Math.tan(Math.PI / 4 + .4 * d * Math.PI / 180)), yT = miller(T), yB = miller(B);
const lonAt = u => u * 360 - 170, latAt = v => (Math.atan(Math.exp((yT - v * (yT - yB)) / 1.25)) - Math.PI / 4) / .4 * 180 / Math.PI;

const ZOOM = 10, SHOWN = 40;
export function world(box, { home = homeCountry(), onpick } = {}) {
  const HOME = AT[home] || AT.FR, land = document.createElement("canvas"), note = h("p.wnote", { hidden: true }), shots = [], fx = blaster(Math.random, L(false, true)), lit = new Map();
  // B : la carte entière ; M : la carte telle qu'affichée ; D : celle pour laquelle les continents ont été dessinés
  let B = { x: 0, y: 0, w: 1, h: 1 }, M = B, D = B, z = 1, rows = [], way = "", want = null, theme = "", hot = null, marks = [], late = 0, held = null, last = [1, 1];
  const pos = ([lon, lat]) => [M.x + ((lon + 170 + 360) % 360) / 360 * M.w, M.y + (yT - miller(lat)) / (yT - yB) * M.h];
  const dots = () => {
    const [W, H] = cv.size, d = Math.min(2, devicePixelRatio || 1), C = colors(), step = Math.max(3.1, Math.min(6, M.w / 235)), r = step * .31, dy = step * .87;
    land.width = W * d; land.height = H * d; D = M;
    const x = land.getContext("2d"); x.scale(d, d); x.fillStyle = C.ink3; x.globalAlpha = .5; x.beginPath();
    // seule la partie visible est dessinée, quel que soit le grossissement
    for (let j = Math.max(0, Math.floor((-M.y - step / 2) / dy)); ; j++) {
      const py = M.y + step / 2 + j * dy; if (py > Math.min(H, M.y + M.h)) break;
      const x0 = M.x + (j % 2 ? step : step / 2);
      for (let px = x0 + Math.max(0, Math.floor(-x0 / step)) * step; px < Math.min(W, M.x + M.w); px += step) {
        const lon = lonAt((px - M.x) / M.w), lat = latAt((py - M.y) / M.h), l = lon > 180 ? lon - 360 : lon;
        if (LAND.some(p => inside(p, l, lat)) && !inside(SEA, l, lat)) { x.moveTo(px + r, py); x.arc(px, py, r, 0, 7); }
      }
    }
    x.fill(); theme = document.documentElement.dataset.theme;
  };
  // sortant : l'arc passe au-dessus ; entrant : il passe au-dessous. Les deux sens ne se recouvrent jamais.
  const arc = (a, b, inb) => { const n = Math.hypot(b[0] - a[0], b[1] - a[1]) || 1, y = (a[1] + b[1]) / 2; return [(a[0] + b[0]) / 2, inb ? y + n * .2 + 6 : z > 1 ? y - n * .28 - 8 : Math.max(4, y - n * .28 - 8)]; };
  const at = (a, m, b, t) => [(1 - t) ** 2 * a[0] + 2 * (1 - t) * t * m[0] + t * t * b[0], (1 - t) ** 2 * a[1] + 2 * (1 - t) * t * m[1] + t * t * b[1]];
  const head = (x, a, m, b, inb, size) => {
    const p = at(a, m, b, .56), q = at(a, m, b, .53);
    x.save(); x.translate(...p); x.rotate(Math.atan2(p[1] - q[1], p[0] - q[0])); x.beginPath();
    if (inb) { x.moveTo(-size, -size); x.lineTo(size * .5, 0); x.lineTo(-size, size); x.lineWidth = 2; x.stroke(); }
    else { x.moveTo(-size, -size); x.lineTo(size, 0); x.lineTo(-size, size); x.closePath(); x.fill(); }
    x.restore();
  };
  const cv = canvas(box, (x, W, H, t, dt) => {
    const C = colors(), H0 = pos(HOME), s0 = M.w / D.w;
    if (theme !== document.documentElement.dataset.theme) dots();
    const fun = look().fun && !calm.matches; fx.step(dt);
    x.save(); x.translate(...fx.shift());
    x.drawImage(land, M.x - D.x * s0, M.y - D.y * s0, W * s0, H * s0);
    for (const m of marks) {
      const [px, py] = m.p, bad = m.b > m.a;
      for (const w of m.ways) {
        const c = arc(H0, m.p, w.inb), on = hot === m;
        x.strokeStyle = x.fillStyle = w.inb ? C.in : C.out; x.globalAlpha = on ? .8 : .2; x.lineWidth = on ? 2.4 : 1 + 1.4 * w.k;
        x.beginPath(); x.moveTo(...H0); x.quadraticCurveTo(...c, px, py); x.stroke();
        // le courant : des perles vers le pays, des traits vers la maison ; le sens se lit donc aussi sans la couleur
        x.globalAlpha = on ? 1 : .75; x.lineWidth = w.inb ? 1.3 + w.k : 2 + 1.4 * w.k; x.lineCap = w.inb ? "butt" : "round"; x.setLineDash(w.inb ? [7, 13] : [.1, 11]);
        x.lineDashOffset = (calm.matches ? 0 : t / 1000 * (18 + 22 * w.k)) * (w.inb ? 1 : -1); x.stroke(); x.setLineDash([]); x.lineCap = "butt";
        if (Math.hypot(px - H0[0], py - H0[1]) > 34) { x.globalAlpha = on ? 1 : .85; head(x, ...(w.inb ? [m.p, c, H0] : [H0, c, m.p]), w.inb, on ? 5 : 3.6); }
      }
      // le disque est partagé : part autorisée et part bloquée
      const flash = Math.max(0, 1 - (t - (lit.get(m.cc) ?? -1e4)) / 700), r = 3 + 6 * m.k + 2.5 * flash, q = m.b / (m.a + m.b || 1) * Math.PI * 2;
      x.globalAlpha = .22 + .4 * flash; x.fillStyle = bad ? C.no : C.ok; x.beginPath(); x.arc(px, py, r + 4 + (calm.matches ? 0 : 2 * Math.sin(t / 600 + px)), 0, 7); x.fill();
      x.globalAlpha = 1; x.fillStyle = C.ok; x.beginPath(); x.arc(px, py, r, 0, 7); x.fill();
      if (q > 0) { x.fillStyle = C.no; x.beginPath(); x.moveTo(px, py); x.arc(px, py, r, -Math.PI / 2, -Math.PI / 2 + q); x.fill(); }
      x.strokeStyle = C.sf; x.lineWidth = 1.5; x.beginPath(); x.arc(px, py, r, 0, 7); x.stroke();
    }
    x.font = "600 11px system-ui, sans-serif"; x.textAlign = "center"; x.lineJoin = "round";
    const used = [];
    for (const m of marks.slice(0, z > 1 ? SHOWN : W < 500 ? 5 : 12)) {
      const y = m.p[1] - 13 - 5 * m.k, n = z >= 2.5 ? country(m.cc) : m.cc, half = z >= 2.5 ? n.length * 3.4 : 12;
      if (used.some(u => Math.abs(u[0] - m.p[0]) < half + u[2] && Math.abs(u[1] - y) < 13)) continue;
      used.push([m.p[0], y, half]); x.lineWidth = 3; x.strokeStyle = C.sf; x.strokeText(n, m.p[0], y); x.fillStyle = C.ink; x.fillText(n, m.p[0], y);
    }
    x.textAlign = "start";
    for (let i = shots.length - 1; i >= 0; i--) {
      const o = shots[i]; o.t += dt / o.d;
      if (o.t < 0) continue;
      const far = pos(AT[o.cc]), a = o.inb ? far : H0, b = o.inb ? H0 : far, m = arc(a, b, o.inb), k = o.tr ? "warn" : o.inb ? "in" : "out";
      // la passerelle arrête tout près de la maison : une entrée juste avant d'arriver, une sortie juste après son départ
      const near = Math.min(.3, 20 / (Math.hypot(b[0] - a[0], b[1] - a[1]) || 1)), end = !o.b && !o.tr ? 1 : o.inb ? 1 - near : near;
      if (o.t >= end) {
        const p = at(a, m, b, end), q = at(a, m, b, Math.max(0, end - .02));
        if (o.b) fx.block(...p, { fun, back: Math.atan2(q[1] - p[1], q[0] - p[0]) }); else { fx.arrive(...p, o.tr ? "warn" : "ok", { fun }); if (!o.inb) lit.set(o.cc, t); }
        shots.splice(i, 1); continue;
      }
      x.strokeStyle = x.fillStyle = C[k]; x.lineCap = "round";
      let p = at(a, m, b, o.t);
      if (fun && Math.random() < .6) fx.trail(...p, k);
      x.globalAlpha = .25; x.beginPath(); x.arc(...p, 6.5, 0, 7); x.fill();
      x.globalAlpha = 1; x.beginPath(); x.arc(...p, 2.9, 0, 7); x.fill();
      for (let n = 1; n < 15; n++) { const u = o.t - n * .012; if (u < 0) break; const q = at(a, m, b, u); x.globalAlpha = (1 - n / 15) * .8; x.lineWidth = 4.4 * (1 - n / 15); x.beginPath(); x.moveTo(...p); x.lineTo(...q); x.stroke(); p = q; }
      x.globalAlpha = 1; x.lineCap = "butt";
    }
    const s = calm.matches ? .4 : (t / 1800) % 1;
    x.strokeStyle = C.ac; x.lineWidth = 2; x.globalAlpha = 1 - s; x.beginPath(); x.arc(...H0, 6 + s * 16, 0, 7); x.stroke(); x.globalAlpha = 1;
    x.fillStyle = C.ink; x.beginPath(); x.arc(...H0, 5, 0, 7); x.fill(); x.fillStyle = C.ac; x.beginPath(); x.arc(...H0, 3, 0, 7); x.fill();
    fx.draw(x, C); x.restore();
    if (fun) fx.score(x, W / 2, H - 10, C, L("bloquées", "blocked"));
  }, { label: L("Carte du monde des connexions des 15 dernières minutes", "World map of the connections of the last 15 minutes"), resize(W, H) {
    const k = 2 * Math.PI / (yT - yB), w = Math.min(W, H * k); // le grossissement et le point au centre survivent à un changement de taille
    const cx = (last[0] / 2 - M.x) / M.w, cy = (last[1] / 2 - M.y) / M.h; last = [W, H];
    B = M = { w, h: w / k, x: (W - w) / 2, y: (H - w / k) / 2 };
    if (z > 1) M = put(W / 2 - cx * w * z, H / 2 - cy * w / k * z, W, H);
    fx.clear(); shown(); dots(); place();
  } });
  const place = () => {
    const sum = r => (way !== "out" ? r[1] + r[2] : 0) + (way !== "in" ? r[3] + r[4] : 0), max = Math.max(1, ...rows.map(sum));
    marks = rows.filter(r => AT[r[0]] && r[0] !== home && sum(r)).map(r => {
      const [cc, ia, ib, oa, ob] = r, i = way !== "out", o = way !== "in", k = n => Math.sqrt(n / max);
      return { cc, r, a: (i && ia) + (o && oa), b: (i && ib) + (o && ob), p: pos(AT[cc]), k: k(sum(r)), ways: [o && oa + ob && { inb: false, k: k(oa + ob) }, i && ia + ib && { inb: true, k: k(ia + ib) }].filter(Boolean) };
    }).sort((u, v) => v.a + v.b - u.a - u.b).slice(0, SHOWN);
    hot = hot && marks.find(m => m.cc === hot.cc) || null;
  };

  let dev;
  // ── Grossissement et déplacement
  const zin = h("button", { type: "button", onclick: () => zoom(1.6) }, icon("plus", L("Agrandir la carte", "Zoom in"))), zout = h("button", { type: "button", onclick: () => zoom(1 / 1.6) }, icon("minus", L("Réduire la carte", "Zoom out"))),
    zero = h("button", { type: "button", onclick: () => zoom(0) }, icon("home", L("Revoir le monde entier", "Show the whole world")));
  function shown() { box.classList.toggle("zoomed", z > 1); zout.disabled = zero.disabled = z <= 1; zin.disabled = z >= ZOOM; };
  function put(x, y, W, H) {
    const w = B.w * z, ht = B.h * z, fit = (v, size, room) => size <= room ? (room - size) / 2 : Math.min(0, Math.max(room - size, v));
    return { w, h: ht, x: fit(x, w, W), y: fit(y, ht, H) };
  }
  const move = (x, y) => {
    M = put(x, y, ...cv.size); place(); fx.clear(); cv.kick();
    clearTimeout(late); late = setTimeout(() => { dots(); cv.kick(); }, 120);
  };
  function zoom(by, x, y) {
    // sans pointeur, on grossit autour de la maison : c'est de là que partent les connexions
    if (x == null) [x, y] = z > 1 ? cv.size.map(v => v / 2) : pos(HOME);
    const n = by ? Math.min(ZOOM, Math.max(1, z * by)) : 1, k = n / z; z = n; tip.hide(); shown();
    move(x - (x - M.x) * k, y - (y - M.y) * k);
  }
  box.classList.add("wmap"); box.append(note, h("div.wzoom", zin, zout, zero)); shown();
  const near = e => { let best = null, d = 20; for (const m of marks) { const n = Math.hypot(m.p[0] - e.offsetX, m.p[1] - e.offsetY); if (n < d) { d = n; best = m; } } return best; };
  wheelZoom(cv.c, () => z > 1, zoom);
  cv.c.addEventListener("dblclick", e => { if (!near(e)) zoom(2, e.offsetX, e.offsetY); });
  cv.c.addEventListener("pointerdown", e => { held = { x: e.clientX, y: e.clientY, mx: M.x, my: M.y, moved: false }; });
  cv.c.addEventListener("pointermove", e => {
    if (held && e.buttons && z > 1) {
      const dx = e.clientX - held.x, dy = e.clientY - held.y;
      if (!held.moved && Math.hypot(dx, dy) > 4) { held.moved = true; cv.c.setPointerCapture(e.pointerId); tip.hide(); }
      if (held.moved) { cv.c.style.cursor = "grabbing"; return move(held.mx + dx, held.my + dy); }
    }
    hot = near(e); cv.c.style.cursor = hot ? "pointer" : ""; cv.kick();
    if (!hot) return tip.hide();
    const [, ia, ib, oa, ob] = hot.r, line = (n, a, b, inb) => a + b > 0 && h("div.tk", h("span", n), h("b", inb ? L(`${num(a)} reçues, ${num(b)} bloquées`, `${num(a)} received, ${num(b)} blocked`) : L(`${num(a)} autorisées, ${num(b)} bloquées`, `${num(a)} allowed, ${num(b)} blocked`)));
    tip.show(e, h("strong", country(hot.cc)), way !== "in" && line(L("Vers ce pays", "To this country"), oa, ob), way !== "out" && line(L("Venues de ce pays", "From this country"), ia, ib, true));
  });
  cv.c.addEventListener("pointerleave", () => { hot = null; tip.hide(); cv.kick(); });
  cv.c.addEventListener("click", e => { cv.c.style.cursor = ""; if (held?.moved) { held = null; return; } held = null; const m = near(e); if (m) { tip.hide(); onpick?.(m.cc); } });
  return {
    /** `list` : [pays, entrantes autorisées, entrantes bloquées, sortantes autorisées, sortantes bloquées]. */
    draw(list = S.panels?.world || []) { rows = list; place(); note.hidden = !!S.status?.geo || !S.status; if (!note.hidden && !note.firstChild) fill(note, L("Le fichier des pays n'est pas installé : la carte ne peut pas placer les adresses. ", "The country file is not installed: the map cannot place addresses. "), h("a", { href: "#/settings/data" }, L("L'ajouter dans les réglages", "Add it in settings"))); cv.kick(); },
    /** `s` : sens affiché ; `test` : connexions à animer ; `who` : appareil regardé, montré même masqué. */
    only(s, test, who) { way = s; want = test; dev = who; shots.length = 0; fx.clear(); place(); cv.kick(); },
    rows() {
      if (calm.matches || document.hidden) return;
      const all = S.fresh.filter(r => r.cc && AT[r.cc] && r.cc !== home && counted(r, S.slow?.geo) && (!way || r.s === way) && !muted(r, dev) && (!want || want(r))), f = mix(all.filter(r => r.s !== "in"), all.filter(r => r.s === "in"), 14);
      f.forEach((r, i) => { if (shots.length < 60) shots.push({ cc: r.cc, b: r.b, tr: traced(r), inb: r.s === "in", t: -i / f.length * .7, d: 1500 }); });
    },
    stop() { clearTimeout(late); cv.stop(); },
  };
}
