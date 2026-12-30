// Effets de la carte en direct : ondes d'arrivée, impacts des blocages, étincelles et secousse du mode Fun.
// Module sans import ni DOM : le moteur avance avec step(ms) et se dessine avec draw(contexte, couleurs).
export const CAP = 420, RINGS = 48;
/** Entrelace deux listes : un sens très bavard ne cache jamais l'autre. */
export const mix = (a, b, max) => { const l = []; for (let i = 0; l.length < max && (i < a.length || i < b.length); i++) { if (i < a.length) l.push(a[i]); if (i < b.length && l.length < max) l.push(b[i]); } return l; };
/** Lignes à animer : les bloquées passent d'abord, chaque groupe est borné. */
export const pick = (l, blocked, most, rest) => [...l.filter(blocked).slice(0, most), ...l.filter(x => !blocked(x)).slice(0, rest)];
const SHAKE = 5, PAUSE = 2200, MEGA = 10, POPS = 5, SHARDS = 200;
const WORDS = ["BOUM", "PAF", "CRAC", "VLAN", "ZAP", "BAM"], BIG = ["KABOUM", "MÉGA BOUM", "PULVÉRISÉ", "BADABOUM"];
const WORDS_EN = ["BOOM", "POW", "CRACK", "WHAM", "ZAP", "BAM"], BIG_EN = ["KABOOM", "MEGA BOOM", "SMASHED", "KAPOW"];

export function blaster(rnd = Math.random, en = false) {
  let sparks = [], rings = [], pops = [], shards = [], amp = 0, mega = 0, combo = 0, total = 0, idle = 0, clock = 0;
  const push = (list, max, o) => { list.push(o); if (list.length > max) list.splice(0, list.length - max); };
  const ring = (x, y, k, r, life, o) => push(rings, RINGS, { x, y, k, r, life, t: 0, ...o });
  // back : direction de rebond, en radians ; sans elle, les éclats partent tout autour
  const burst = (x, y, k, n, speed, back) => {
    for (let i = 0; i < n; i++) {
      const a = back == null ? rnd() * Math.PI * 2 : back + (rnd() - .5) * 2.4, v = speed * (.25 + rnd() * .75);
      push(sparks, CAP, { x, y, vx: Math.cos(a) * v, vy: Math.sin(a) * v, r: .7 + rnd() * 1.3, t: 0, life: 380 + rnd() * 620, k: rnd() < .3 ? "warn" : k });
    }
  };
  const say = (x, y, l, size, k, life) => push(pops, POPS, { x, y, word: l[Math.floor(rnd() * l.length)], size, k, tilt: (rnd() - .5) * .5, t: 0, life });
  return {
    get pops() { return pops; }, get shards() { return shards; }, get mega() { return mega; },
    get sparks() { return sparks; }, get rings() { return rings; }, get combo() { return combo; }, get total() { return total; },
    get busy() { return !!(sparks.length || rings.length || pops.length || shards.length || amp || combo); },
    /** Une connexion autorisée atteint son but. */
    arrive(x, y, k = "ok", { fun = false, r = 20 } = {}) {
      ring(x, y, k, fun ? r : 14, fun ? 900 : 700);
      if (fun) { ring(x, y, k, r * .55, 1100, { wait: 140 }); burst(x, y, k, 5, .05); }
    },
    /** Une connexion bloquée s'écrase : éclats courts, ou explosion, secousse et compteur en mode Fun. */
    block(x, y, { fun = false, back, k = "no" } = {}) {
      if (!fun) { ring(x, y, k, 12, 520); burst(x, y, k, 7, .07, back); return; }
      ring(x, y, k, 17, 260, { disc: true }); ring(x, y, k, 34, 720); ring(x, y, "warn", 20, 560, { wait: 80 });
      burst(x, y, k, 30, .22, back);
      amp = Math.min(SHAKE, amp + 1.6); combo++; total++; idle = 0;
      if (combo % MEGA) { if (rnd() < .3) say(x, y - 14, en ? WORDS_EN : WORDS, 17, k, 800); return; }
      // toutes les dix de suite : onde de choc
      mega++; amp = SHAKE;
      ring(x, y, k, 46, 420, { disc: true }); ring(x, y, "warn", 90, 900); ring(x, y, k, 130, 1150, { wait: 90 }); ring(x, y, "warn", 170, 1300, { wait: 180 });
      burst(x, y, k, 100, .42); say(x, y - 22, en ? BIG_EN : BIG, 30, "warn", 1500);
    },
    /** Une ligne bloquée vole en éclats : des morceaux partent de toute sa surface et tombent. */
    shatter(x, y, w, hh, k = "no") {
      const n = Math.min(26, Math.max(8, Math.round(w / 40)));
      for (let i = 0; i < n; i++) {
        const u = (i + rnd()) / n, s = 4 + rnd() * 9;
        push(shards, SHARDS, { x: x + u * w, y: y + rnd() * hh, vx: (u - .5) * .22 + (rnd() - .5) * .12, vy: -.08 - rnd() * .2, a: rnd() * 6.3, va: (rnd() - .5) * .018, w: s * 1.7, h: s * .8, k: rnd() < .25 ? "warn" : rnd() < .3 ? "ink3" : k, t: 0, life: 800 + rnd() * 800 });
      }
    },
    /** Poussière laissée par une comète. */
    trail(x, y, k) { if (sparks.length < CAP * .6) push(sparks, CAP, { x, y, vx: (rnd() - .5) * .014, vy: (rnd() - .5) * .014, r: .5 + rnd() * .7, t: 0, life: 260 + rnd() * 380, k }); },
    shift: () => amp ? [Math.sin(clock * .09) * amp, Math.cos(clock * .073) * amp] : [0, 0],
    step(dt) {
      const d = Math.min(dt, 50), slow = Math.exp(-d / 330);
      clock += d;
      for (const s of sparks) { s.t += dt; s.x += s.vx * d; s.y += s.vy * d; s.vx *= slow; s.vy = s.vy * slow + (s.k === "in" || s.k === "out" ? 0 : .00006 * d); }
      for (const r of rings) r.t += dt;
      for (const p of pops) p.t += dt;
      for (const s of shards) { s.t += dt; s.x += s.vx * d; s.y += s.vy * d; s.vy += .0006 * d; s.a += s.va * d; }
      pops = pops.filter(p => p.t < p.life); shards = shards.filter(s => s.t < s.life);
      sparks = sparks.filter(s => s.t < s.life); rings = rings.filter(r => r.t < r.life + (r.wait || 0));
      amp *= Math.exp(-dt / 130); if (amp < .15) amp = 0;
      if (combo && (idle += dt) > PAUSE) combo = 0;
    },
    draw(x, C) {
      x.save(); x.lineCap = "round";
      if (!C.light) x.globalCompositeOperation = "lighter";
      for (const r of rings) {
        const p = (r.t - (r.wait || 0)) / r.life; if (p < 0) continue;
        const out = 1 - (1 - p) ** 3, left = 1 - p;
        x.beginPath(); x.arc(r.x, r.y, 1 + r.r * out, 0, 7);
        if (r.disc) { x.globalAlpha = left * .55; x.fillStyle = C[r.k]; x.fill(); }
        else { x.globalAlpha = left * .9; x.strokeStyle = C[r.k]; x.lineWidth = .4 + 2 * left; x.stroke(); }
      }
      for (const s of sparks) {
        const left = 1 - s.t / s.life;
        x.globalAlpha = left; x.strokeStyle = C[s.k]; x.lineWidth = s.r * (.5 + left);
        x.beginPath(); x.moveTo(s.x - s.vx * 26, s.y - s.vy * 26); x.lineTo(s.x + .01, s.y); x.stroke();
      }
      x.globalCompositeOperation = "source-over";
      for (const s of shards) {
        x.save(); x.globalAlpha = Math.min(1, 2 * (1 - s.t / s.life)); x.translate(s.x, s.y); x.rotate(s.a); x.fillStyle = C[s.k];
        x.beginPath(); x.moveTo(-s.w / 2, -s.h / 2); x.lineTo(s.w / 2, -s.h / 3); x.lineTo(s.w / 3, s.h / 2); x.lineTo(-s.w / 3, s.h / 3); x.fill(); x.restore();
      }
      x.textAlign = "center"; x.textBaseline = "middle"; x.lineJoin = "round";
      for (const p of pops) {
        const u = p.t / p.life, big = u < .16 ? .4 + u / .16 * .8 : 1.2 - Math.min(1, (u - .16) / .1) * .2;
        x.save(); x.globalAlpha = Math.min(1, (1 - u) * 3); x.translate(p.x, p.y - 20 * u); x.rotate(p.tilt); x.scale(big, big);
        x.font = `900 italic ${p.size}px system-ui, sans-serif`; x.lineWidth = p.size / 4; x.strokeStyle = C.sf; x.strokeText(p.word, 0, 0); x.fillStyle = C[p.k]; x.fillText(p.word, 0, 0); x.restore();
      }
      x.restore();
    },
    /** Compteur du mode Fun, centré sur (px, py) : blocages vus, et série en cours. */
    score(x, px, py, C, word) {
      if (!total) return;
      x.save(); x.textAlign = "center"; x.textBaseline = "alphabetic"; x.lineJoin = "round"; x.strokeStyle = C.sf; x.lineWidth = 4;
      const put = (t, y, font, k) => { x.font = font + " system-ui, sans-serif"; x.strokeText(t, px, y); x.fillStyle = k; x.fillText(t, px, y); };
      put(total + " " + word, py, "600 12px", C.ink2);
      if (combo > 1) { x.globalAlpha = Math.min(1, (PAUSE - idle) / 500); put("×" + combo, py - 18, `800 ${Math.min(34, 20 + combo) + Math.max(0, 8 - idle / 20)}px`, C.no); }
      x.restore();
    },
    clear() { sparks = []; rings = []; pops = []; shards = []; amp = combo = idle = 0; },
  };
}
