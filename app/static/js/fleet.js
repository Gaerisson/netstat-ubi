// PC et serveurs : ce qui mérite un regard, filtres et courbe. Sans import, pour être testé seul.
const low = s => String(s ?? "").toLowerCase();

/** "windows", "linux" ou "" d'après le système, le noyau ou le lecteur. */
export function system(o) {
  const os = low(o.os), from = o.from || [];
  if (/windows|^w(in|2k|vista|xp)/.test(os) || from.includes("windows_exporter")) return "windows";
  return os && !/bsd|mac ?os|darwin|solaris|other/.test(os) || o.kernel || from.includes("node_exporter") ? "linux" : "";
}

/** Raisons de regarder une machine, la plus gênante d'abord. Les services Windows arrêtés n'en sont pas une : Windows en arrête de lui-même. */
export function watch(o) {
  if (o.quiet) return o.asleep ? [] : ["off"];
  return [["cpu", o.cpu >= .9], ["mem", o.maxmem > 0 && o.mem / o.maxmem >= .9], ["disk", (o.disks || []).some(d => d.total > 0 && d.used / d.total >= .9)], ["temp", o.temp >= 85], ["reboot", o.reboot],
    ["failed", o.failed?.length > 0 && system(o) !== "windows"]].filter(([, on]) => on).map(([k]) => k);
}

const TESTS = { windows: o => system(o) === "windows", linux: o => system(o) === "linux", watch: o => watch(o).length > 0, off: o => !!o.quiet };
/** rows : [{ name, ip, o }] ; d'abord ce qui mérite un regard, puis par nom, les machines éteintes exprès à la fin. */
export function pick(rows, q, kind) {
  const w = low(q).trim(), rank = r => watch(r.o).length ? 0 : r.o.quiet ? 2 : 1;
  return rows.filter(r => (!kind || TESTS[kind](r.o)) && (!w || [r.name, r.ip, r.o.os, r.o.model].some(x => low(x).includes(w))))
    .sort((a, b) => rank(a) - rank(b) || low(a.name).localeCompare(low(b.name)));
}

/** Tracé de la dernière heure dans un cadre de 100 × 22 ; hist : [[secondes, …valeurs]], i : colonne, end : maintenant, top : haut de l'échelle. */
export function curve(hist, i, end, top) {
  let out = "", last = null;
  for (const r of hist) {
    const t = r[0], v = r[i];
    if (v == null) { last = null; continue; }
    const x = Math.max(0, 100 - (end - t) / 36), y = 20 - (top > 0 ? Math.min(1, v / top) : 0) * 18;
    out += (last !== null && t - last <= 90 ? "L" : "M") + +x.toFixed(1) + " " + +y.toFixed(1);
    last = t;
  }
  return out;
}
