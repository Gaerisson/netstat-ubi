"""Occupation des canaux : calcul pur, essayé avec Node s'il est présent."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest

SRC = os.path.join(os.path.dirname(__file__), "..", "app", "static", "js", "spectrum.js")
NODE = shutil.which("node")


def radio(band, ch, bw=20, util=40, interf=10):
    return {"band": band, "ch": ch, "bw": bw, "util": util, "interf": interf}


@unittest.skipUnless(NODE, "Node absent")
class Spectrum(unittest.TestCase):
    def run_js(self, aps, near=None):
        with tempfile.TemporaryDirectory() as d:
            shutil.copy(SRC, os.path.join(d, "s.mjs"))
            with open(os.path.join(d, "run.mjs"), "w", encoding="utf-8") as f:
                f.write(f'import {{ spectrum }} from "./s.mjs"; process.stdout.write(JSON.stringify(spectrum({json.dumps(aps)}, {json.dumps(near)})));')
            r = subprocess.run([NODE, "run.mjs"], cwd=d, capture_output=True, text=True, encoding="utf-8", timeout=30)
        self.assertEqual(r.stderr, "")
        return {b["band"]: b for b in json.loads(r.stdout)}

    def one(self, *r, near=None):
        return self.run_js([{"id": "a", "name": "Salon", "radios": list(r)}], near)

    def test_nothing_without_access_point(self):
        self.assertEqual((self.run_js([]), self.run_js([], [{"band": "5", "ch": 36, "n": 2, "sig": -70}])), ({}, {}))

    def test_wide_channel_covers_its_block(self):
        b = self.one(radio("5", 44, 80), radio("6", 37, 160))
        self.assertEqual([b["5"]["rows"][0][k] for k in ("lo", "hi")], [36, 48])
        self.assertEqual([b["6"]["rows"][0][k] for k in ("lo", "hi")], [33, 61])
        r = self.one(radio("5", 157, 80))["5"]["rows"][0]
        self.assertEqual((r["lo"], r["hi"]), (149, 161))

    def test_24_ghz_overlaps_neighbour_channels(self):
        b = self.one(radio("2.4", 6))["2.4"]; t = {x["ch"]: x["x"] for x in b["ticks"]}; r = b["rows"][0]
        self.assertTrue(t[4] < r["x0"] + .02 and t[8] > r["x1"] - .02 and r["x0"] < t[6] < r["x1"])
        self.assertTrue(r["x1"] < t[9])

    def test_own_share_is_what_interference_does_not_take(self):
        r = self.one(radio("5", 36, 20, 40, 10))["5"]["rows"][0]
        self.assertEqual((r["util"], r["interf"], r["own"]), (40, 10, 30))
        r = self.one(radio("5", 36, 20, 5, 20))["5"]["rows"][0]
        self.assertEqual((r["util"], r["interf"], r["own"]), (5, 5, 0))

    def test_missing_width_and_unknown_channel(self):
        b = self.one(radio("5", 36, None, None, None), radio("2.4", None), radio("60", 2))
        self.assertEqual((b["5"]["rows"][0]["lo"], b["5"]["rows"][0]["hi"], b["5"]["rows"][0]["util"]), (36, 36, None))
        self.assertIsNone(b["2.4"]["rows"][0]["x0"]); self.assertNotIn("60", b)

    def test_everything_stays_inside(self):
        # un seul lancement de Node pour tous les cas
        cases = [("2.4", 1, 40), ("2.4", 13, 40), ("2.4", 14, 20), ("5", 177, 160), ("5", 36, 160), ("6", 233, 320), ("6", 1, 320)]
        got = self.run_js([{"id": str(i), "name": "x", "radios": [radio(*c)]} for i, c in enumerate(cases)])
        rows = [r for b in got.values() for r in b["rows"]]
        self.assertEqual(len(rows), len(cases))
        for r in rows:
            self.assertTrue(0 <= r["x0"] < r["x1"] <= 1, (cases[int(r["id"])], r))

    def test_neighbours(self):
        b = self.one(radio("5", 36), near=[{"band": "5", "ch": 100, "n": 4, "sig": -71}, {"band": "5", "ch": 999, "n": 1, "sig": -80}, {"band": "6", "ch": 5, "n": 1, "sig": -80}])
        self.assertEqual([(n["ch"], n["n"], n["sig"]) for n in b["5"]["near"]], [(100, 4, -71)]); self.assertNotIn("6", b)
        self.assertIsNone(self.one(radio("5", 36))["5"]["near"])
