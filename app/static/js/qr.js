// QR code du Wi-Fi, calculé dans le navigateur : le mot de passe n'en sort jamais. Niveau M, octets UTF-8, 213 au plus.
// Par taille : octets de correction par bloc, puis octets utiles de chaque bloc.
const SIZE = [[10, [16]], [16, [28]], [26, [44]], [18, [32, 32]], [24, [43, 43]], [16, [27, 27, 27, 27]], [18, [31, 31, 31, 31]], [22, [38, 38, 39, 39]], [22, [36, 36, 36, 37, 37]], [26, [43, 43, 43, 43, 44]]];
const ALIGN = [[], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50]];
const EXP = [], LOG = [];
for (let i = 0, v = 1; i < 255; i++) { EXP[i] = v; LOG[v] = i; v <<= 1; if (v > 255) v ^= 0x11d; }
const mul = (a, b) => a && b ? EXP[(LOG[a] + LOG[b]) % 255] : 0;

/** Octets de correction Reed-Solomon. */
function fix(data, n) {
  let g = [1];
  for (let i = 0; i < n; i++) { const q = [...g, 0]; g.forEach((v, j) => q[j + 1] ^= mul(v, EXP[i])); g = q; }
  const r = [...data, ...Array(n).fill(0)];
  for (let i = 0; i < data.length; i++) { const f = r[i]; if (f) g.forEach((v, j) => r[i + j] ^= mul(v, f)); }
  return r.slice(data.length);
}
function words(bytes, v) {
  const [n, blocks] = SIZE[v - 1], room = blocks.reduce((a, b) => a + b, 0), bits = [], put = (x, l) => { for (let i = l - 1; i >= 0; i--) bits.push(x >> i & 1); };
  put(4, 4); put(bytes.length, v < 10 ? 8 : 16); bytes.forEach(b => put(b, 8));
  put(0, Math.min(4, room * 8 - bits.length)); while (bits.length % 8) bits.push(0);
  const d = []; for (let i = 0; i < bits.length; i += 8) d.push(parseInt(bits.slice(i, i + 8).join(""), 2));
  for (let i = 0; d.length < room; i++) d.push(i % 2 ? 0x11 : 0xec);
  let at = 0; const parts = blocks.map(l => d.slice(at, at += l)), ec = parts.map(p => fix(p, n)), out = [];
  for (let i = 0; i < Math.max(...blocks); i++) for (const p of parts) if (i < p.length) out.push(p[i]);
  for (let i = 0; i < n; i++) for (const e of ec) out.push(e[i]);
  return out;
}
const MASK = [(r, c) => (r + c) % 2, r => r % 2, (r, c) => c % 3, (r, c) => (r + c) % 3, (r, c) => ((r >> 1) + Math.floor(c / 3)) % 2, (r, c) => r * c % 2 + r * c % 3, (r, c) => (r * c % 2 + r * c % 3) % 2, (r, c) => ((r + c) % 2 + r * c % 3) % 2];
const bch = (x, poly, n) => { let r = x << n; for (let i = 31 - Math.clz32(r); i >= n; i--) if (r >> i & 1) r ^= poly << i - n; return x << n | r; };

function draw(data, v, m) {
  const N = 17 + 4 * v, q = Array.from({ length: N }, () => Array(N).fill(null)), set = (r, c, x) => { if (r >= 0 && c >= 0 && r < N && c < N) q[r][c] = x ? 1 : 0; };
  for (const [y, x] of [[0, 0], [0, N - 7], [N - 7, 0]]) for (let r = -1; r < 8; r++) for (let c = -1; c < 8; c++) {
    const d = Math.max(Math.abs(r - 3), Math.abs(c - 3)); set(y + r, x + c, d !== 2 && d < 4);
  }
  const al = ALIGN[v - 1], end = al.at(-1);
  for (const y of al) for (const x of al) {
    if (y === 6 && (x === 6 || x === end) || y === end && x === 6) continue;
    for (let r = -2; r < 3; r++) for (let c = -2; c < 3; c++) set(y + r, x + c, Math.max(Math.abs(r), Math.abs(c)) !== 1);
  }
  for (let i = 8; i < N - 8; i++) { set(6, i, i % 2 === 0); set(i, 6, i % 2 === 0); }
  const f = bch(m, 0x537, 10) ^ 0x5412;       // niveau M : les deux premiers bits valent 00
  for (let i = 0; i < 15; i++) {
    const b = f >> i & 1;
    set(i < 6 ? i : i < 8 ? i + 1 : N - 15 + i, 8, b);
    set(8, i < 8 ? N - 1 - i : i < 9 ? 7 : 14 - i, b);
  }
  set(N - 8, 8, 1);
  if (v > 6) { const w = bch(v, 0x1f25, 12); for (let i = 0; i < 18; i++) { const b = w >> i & 1, a = Math.floor(i / 3), z = N - 11 + i % 3; set(a, z, b); set(z, a, b); } }
  let k = 0, up = true;
  for (let c = N - 1; c > 0; c -= 2) {
    if (c === 6) c--;
    for (let i = 0; i < N; i++) for (const x of [c, c - 1]) {
      const r = up ? N - 1 - i : i;
      if (q[r][x] == null) { const b = k < data.length * 8 ? data[k >> 3] >> 7 - k % 8 & 1 : 0; k++; q[r][x] = MASK[m](r, x) ? b : b ^ 1; }
    }
    up = !up;
  }
  return q;
}
/** Défaut de lisibilité d'un dessin : plus il est bas, mieux un téléphone le lit. */
function cost(q) {
  const N = q.length, lines = [...q, ...q.map((_, c) => q.map(r => r[c]))]; let s = 0;
  for (const l of lines) {
    const t = l.join("");
    for (const run of t.match(/0+|1+/g)) if (run.length > 4) s += run.length - 2;
    for (const w of ["10111010000", "00001011101"]) for (let i = t.indexOf(w); i >= 0; i = t.indexOf(w, i + 1)) s += 40;
  }
  for (let r = 1; r < N; r++) for (let c = 1; c < N; c++) if (q[r][c] === q[r - 1][c] && q[r][c] === q[r][c - 1] && q[r][c] === q[r - 1][c - 1]) s += 3;
  return s + 10 * Math.floor(Math.abs(q.flat().reduce((a, b) => a + b, 0) / N / N * 20 - 10));
}
/** Lignes de 0 et de 1, ou `null` si le texte est trop long. */
export function qr(text, mask) {
  const b = [...new TextEncoder().encode(text)], v = 1 + SIZE.findIndex(([, l], i) => l.reduce((a, x) => a + x, 0) * 8 >= 4 + (i < 9 ? 8 : 16) + 8 * b.length);
  if (!v) return null;
  const d = words(b, v);
  if (mask != null) return draw(d, v, mask);
  return MASK.map((_, m) => draw(d, v, m)).map(q => [cost(q), q]).reduce((a, x) => x[0] < a[0] ? x : a)[1];
}
const esc = t => t.replace(/[\\;,:"]/g, "\\$&");
/** Texte compris par Android et iOS pour rejoindre un Wi-Fi. */
export const wifiText = ({ ssid, pass, open, hidden }) => `WIFI:T:${open ? "nopass" : "WPA"};S:${esc(ssid)};${open ? "" : `P:${esc(pass)};`}${hidden ? "H:true;" : ""};`;
/** Ce qui empêche de faire le code : rien, nom absent, nom trop long, mot de passe hors des 8 à 63 caractères (ou 64 en hexadécimal). */
export const check = ({ ssid, pass = "", open }) => !ssid ? "ssid" : new TextEncoder().encode(ssid).length > 32 ? "long" : open || pass.length > 7 && pass.length < 64 || /^[0-9a-f]{64}$/i.test(pass) ? "" : "short";
