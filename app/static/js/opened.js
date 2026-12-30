/* Ports ouverts connus de chaque appareil : un relevé partagé, relu de temps en temps, plus vite pendant un contrôle. */
import { api } from "./state.js";
let rows = {}, run = null;
export const doors = id => rows[id] || rows[String(id || "").toLowerCase()], state = () => run;
/** Suit le relevé tant que la page est ouverte ; `now()` le relit, `stop()` l'arrête. */
export function watch(draw) {
  let off = false, timer = 0;
  const now = async () => {
    try { const x = await api("opened"); rows = x.rows; run = x.run; } catch { /* on garde le dernier relevé */ }
    if (off) return;
    clearTimeout(timer); timer = setTimeout(now, run?.on ? 3000 : 60000); draw();
  };
  now();
  return { now, stop() { off = true; clearTimeout(timer); } };
}
