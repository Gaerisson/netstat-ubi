// Liaison avec le serveur : quand la dire coupée, quand la refaire. Un onglet caché est mis en sommeil par le navigateur,
// sa liaison tombe sans que rien ne soit en panne : au retour on la refait, et le bandeau rouge n'arrive que si elle ne revient pas.
const GRACE = 5000, AWAY = 45000;
export function keeper({ dial, say, hidden, later, drop, clock }) {
  let was = "wait", timer, left = 0, run = false;
  const tell = s => { if (s !== was) say(was = s); };
  const wait = () => { drop(timer); timer = later(() => { timer = 0; if (run && !hidden() && was !== "on") tell("off"); }, GRACE); };
  return {
    start() { run = true; },
    stop() { run = false; drop(timer); timer = 0; },
    up() { drop(timer); timer = 0; tell("on"); },
    down() { if (was === "on") tell("wait"); if (was === "wait" && !timer) wait(); },
    /** L'onglet change de visibilité, ou le réseau de l'ordinateur revient. */
    back() {
      if (!run) return;
      if (hidden()) { left ||= clock(); return; }
      const away = left && clock() - left; left = 0;
      if (was === "on" && !(away > AWAY)) return;
      if (was !== "on") { tell("wait"); wait(); }
      dial();
    },
  };
}
