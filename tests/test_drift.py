"""Particules de la page Topologie : calcul pur, essayé avec Node s'il est présent."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest

SRC = os.path.join(os.path.dirname(__file__), "..", "app", "static", "js", "particles.js")
NODE = shutil.which("node")


@unittest.skipUnless(NODE, "Node absent")
class Particles(unittest.TestCase):
    def run_js(self, body):
        with tempfile.TemporaryDirectory() as d:
            shutil.copy(SRC, os.path.join(d, "p.mjs"))
            with open(os.path.join(d, "run.mjs"), "w", encoding="utf-8") as f:
                f.write('import * as P from "./p.mjs"; process.stdout.write(JSON.stringify((() => {' + body + '})()));')
            r = subprocess.run([NODE, "run.mjs"], cwd=d, capture_output=True, text=True, encoding="utf-8", timeout=30)
        self.assertEqual(r.stderr, "")
        return json.loads(r.stdout)

    def test_more_traffic_means_faster_and_closer(self):
        l = self.run_js("return [.02, 1, 20, 200, 2000, 1e6].map(m => P.pace(m));")
        for a, b in zip(l, l[1:]):
            self.assertGreaterEqual(b["speed"], a["speed"]); self.assertLessEqual(b["gap"], a["gap"]); self.assertGreaterEqual(b["size"], a["size"])
        self.assertGreater(l[3]["speed"], l[0]["speed"] * 3); self.assertGreater(l[0]["gap"], l[3]["gap"] * 3)
        self.assertEqual(l[4], l[5])

    def test_quantity_follows_traffic(self):
        a, b = self.run_js("return [P.pace(.1), P.pace(500)].map(p => p.speed / p.gap);")      # particules par seconde
        self.assertLess(a, .5); self.assertGreater(b, 10)

    def test_every_look_keeps_dots_small_and_traffic_readable(self):
        got = self.run_js("return P.LOOKS.map(m => [m, P.pace(.02, m), P.pace(2000, m)]);")
        self.assertEqual([m for m, *_ in got], ["fine", "comet", "flow", "off"])
        for m, low, high in got[:3]:
            self.assertLessEqual(high["size"], 1.6, m); self.assertLess(high["gap"], low["gap"] / 3, m); self.assertGreater(high["speed"], low["speed"], m)
        self.assertEqual([l["tail"] for _, l, _ in got[:3]][0], 0); self.assertGreater(got[2][2]["tail"], got[1][2]["tail"])
        self.assertEqual(got[3][1:], [None, None])

    def test_dots_stay_fine_on_screen_at_any_zoom(self):
        for k in (.15, .5, 1, 3):
            px = self.run_js(f"return P.pace(2000).size && P.fit(P.pace(2000).size, {k}) * {k};")
            self.assertTrue(.79 <= px <= 2.01, (k, px))

    def test_nothing_below_what_is_worth_showing(self):
        self.assertEqual(self.run_js("return [0, .019, -3, null, undefined, NaN].map(m => P.pace(m));"), [None] * 6)

    def test_dots_stay_on_the_link_in_both_directions(self):
        a, b, none = self.run_js("return [P.dots(100, 1234.5, 30), P.dots(100, 1234.5, 30, true), P.dots(0, 5, 30)];")
        self.assertTrue(a and all(0 <= x <= 100 for x in a)); self.assertEqual([round(100 - x, 6) for x in a], [round(x, 6) for x in b]); self.assertEqual(none, [])

    def test_a_short_link_still_shows_its_traffic(self):
        self.assertTrue(self.run_js("let n = 0; for (let p = 0; p < 200; p += 5) n += P.dots(30, p, 100).length; return n;"))

    def test_the_whole_map_stays_under_the_budget(self):
        k, one = self.run_js("return [P.thin([[10000, 10], [10000, 10]], 500), P.thin([[100, 10]], 500)];")
        self.assertEqual((k, one), (4, 1))

    def test_position_along_the_way(self):
        self.assertEqual(self.run_js("const w = P.way([[0, 0], [10, 0], [10, 30]]); return [w.total, P.at(w, 5), P.at(w, 25), P.at(w, 99), P.at(w, -1)];"), [40, [5, 0], [10, 15], [10, 30], [0, 0]])


if __name__ == "__main__":
    unittest.main()
