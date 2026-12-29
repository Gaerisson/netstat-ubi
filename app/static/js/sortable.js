// Tri d'un tableau par clic sur ses en-têtes. Le choix est gardé d'un rafraîchissement à l'autre.
import { h } from "./dom.js";
import { order } from "./order.js";

const kept = new Map();
/** Valeur d'une case : `data-v` quand le texte affiché ne se compare pas (débits, dates, durées). */
const value = (row, i) => { const c = row.cells[i]; return c ? c.dataset.v ?? c.textContent : ""; };

/** Rend `table` triable sous le nom `id`. `table.resort()` réapplique le tri après une mise à jour des lignes. */
export function sortable(id, table) {
  const ths = [...table.tHead.rows[0].cells], body = table.tBodies[0];
  const mark = () => { const [c, down] = kept.get(id) || []; ths.forEach((th, i) => i === c ? th.setAttribute("aria-sort", down ? "descending" : "ascending") : th.removeAttribute("aria-sort")); };
  table.resort = () => {
    const [c, down] = kept.get(id) || [], rows = [...body.rows];
    if (c == null) return;
    const next = order(rows.map(r => value(r, c)), down).map(i => rows[i]);
    if (next.some((r, i) => r !== rows[i])) body.append(...next);
  };
  ths.forEach((th, i) => {
    const t = th.textContent.trim(); if (!t) return;
    th.replaceChildren(h("button.srt", { type: "button", onclick: () => {
      const [c, down] = kept.get(id) || [];
      kept.set(id, [i, c === i ? !down : false]); mark(); table.resort();
    } }, t));
  });
  mark(); table.resort();
  return table;
}
