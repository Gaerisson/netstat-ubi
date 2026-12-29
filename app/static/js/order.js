// Ordre des valeurs d'une colonne : adresses, nombres, puis textes ; les cases vides toujours à la fin.
const NUM = /^-?\d+(\.\d+)?(e[+-]?\d+)?$/i, IP = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const rank = v => { const m = IP.exec(v); return m ? [1, m.slice(1).reduce((n, x) => n * 256 + +x, 0)] : NUM.test(v) ? [0, +v] : [2, v]; };
export function order(values, down) {
  const words = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" }), k = values.map(v => { v = String(v ?? "").trim(); return /^[–—-]?$/.test(v) ? null : rank(v); });
  return k.map((_, i) => i).sort((i, j) => {
    const a = k[i], b = k[j];
    if (!a || !b) return (a ? 0 : 1) - (b ? 0 : 1) || i - j;
    const d = a[0] - b[0] || (a[0] === 2 ? words.compare(a[1], b[1]) : a[1] - b[1]);
    return (down ? -d : d) || i - j;
  });
}
