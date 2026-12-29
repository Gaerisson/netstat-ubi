"""Effets de la carte en direct : arrivées, impacts, mode Fun. Le nombre d'effets et la secousse restent bornés."""
import json, os, shutil, subprocess, unittest

JS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app", "static", "js", "blast.js")
NODE = shutil.which("node")
RIG = """
let seed = 7; const rnd = () => (seed = seed * 16807 % 2147483647) / 2147483647;
const run = (b, ms, by = 16) => { for (let t = 0; t < ms; t += by) b.step(by); return b; };
const size = b => [b.sparks.length, b.rings.length];
"""


@unittest.skipUnless(NODE, "node absent")
class Blast(unittest.TestCase):
    def js(self, body):
        with open(JS, encoding="utf8") as f:
            code = f.read() + RIG + f"\nconsole.log(JSON.stringify((() => {{ {body} }})()));"
        r = subprocess.run([NODE, "--input-type=module"], input=code, capture_output=True, text=True, encoding="utf8", timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def test_arrival_is_a_ring_without_sparks_and_fades(self):
        got = self.js("const b = blaster(rnd); b.arrive(5, 6, 'ok'); const s = size(b), y = b.busy; run(b, 1500); return [s, y, size(b), b.busy];")
        self.assertEqual(got, [[0, 1], True, [0, 0], False])

    def test_sober_impact_never_shakes(self):
        got = self.js("const b = blaster(rnd); b.block(5, 6); return [b.sparks.length, b.shift(), b.combo];")
        self.assertGreater(got[0], 0)
        self.assertEqual(got[1:], [[0, 0], 0])

    def test_fun_impact_is_bigger_and_shakes_within_bounds(self):
        got = self.js("""const a = blaster(rnd), b = blaster(rnd); a.block(5, 6); b.block(5, 6, { fun: true });
            const more = b.sparks.length > a.sparks.length * 2; let top = 0;
            for (let i = 0; i < 200; i++) { b.block(5, 6, { fun: true }); b.step(4); top = Math.max(top, ...b.shift().map(Math.abs)); }
            run(b, 4000); return [more, top, b.shift(), b.busy];""")
        self.assertTrue(got[0])
        self.assertGreater(got[1], 0)
        self.assertLessEqual(got[1], 5)
        self.assertEqual(got[2:], [[0, 0], False])

    def test_number_of_effects_is_capped_and_the_newest_stay(self):
        got = self.js("""const b = blaster(rnd); for (let i = 0; i < 300; i++) { b.block(i, 0, { fun: true }); b.arrive(i, 0, 'ok'); b.trail(i, 0, 'in'); }
            return [b.sparks.length <= CAP, b.rings.length <= RINGS, b.rings.at(-1).x, CAP, RINGS];""")
        self.assertEqual(got[:3], [True, True, 299])
        self.assertLessEqual(got[3], 600)
        self.assertLessEqual(got[4], 60)

    def test_combo_grows_then_stops_after_a_pause(self):
        got = self.js("""const b = blaster(rnd), out = []; for (let i = 0; i < 3; i++) { b.block(0, 0, { fun: true }); run(b, 300); } out.push(b.combo);
            run(b, 3000); out.push(b.combo); b.block(0, 0, { fun: true }); out.push(b.combo); return out;""")
        self.assertEqual(got, [3, 0, 1])

    def test_sparks_bounce_towards_the_given_side(self):
        got = self.js("const b = blaster(rnd); b.block(0, 0, { fun: true, back: Math.PI }); return b.sparks.every(s => s.vx < 0);")
        self.assertTrue(got)

    def test_a_long_pause_does_not_throw_effects_away_from_the_map(self):
        got = self.js("const b = blaster(rnd); b.block(0, 0, { fun: true }); b.step(1e6); return [b.busy, b.shift()];")
        self.assertEqual(got, [False, [0, 0]])

    def test_trails_never_push_out_an_explosion(self):
        got = self.js("const b = blaster(rnd); b.block(0, 0, { fun: true }); const n = b.sparks.length; for (let i = 0; i < 900; i++) b.trail(9, 9, 'in'); return [n, b.sparks.filter(s => s.x === 0).length];")
        self.assertEqual(got[0], got[1])

    def test_total_survives_the_pause_and_clear(self):
        got = self.js("const b = blaster(rnd); b.block(0, 0, { fun: true }); b.block(0, 0, { fun: true }); run(b, 3000); b.clear(); return [b.total, b.combo];")
        self.assertEqual(got, [2, 0])

    def test_both_directions_get_their_share(self):
        got = self.js("return [mix([1, 2, 3, 4, 5, 6], [7], 4), mix([1], [7, 8, 9], 3), mix([], [7, 8], 5), mix([1, 2, 3], [7, 8, 9], 4)].map(l => l.join(''));")
        self.assertEqual(got, ["1723", "178", "78", "1728"])

    def test_clear(self):
        got = self.js("const b = blaster(rnd); b.block(0, 0, { fun: true }); b.arrive(0, 0, 'ok'); b.clear(); return [size(b), b.shift(), b.combo];")
        self.assertEqual(got, [[0, 0], [0, 0], 0])


if __name__ == "__main__":
    unittest.main()
