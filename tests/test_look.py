"""Réglages de la carte en direct : lecture sûre, couleurs, tailles et épaisseurs."""
import json, os, shutil, subprocess, unittest

JS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app", "static", "js", "look.js")
NODE = shutil.which("node")


@unittest.skipUnless(NODE, "node absent")
class Look(unittest.TestCase):
    def js(self, expr):
        with open(JS, encoding="utf8") as f:
            code = f.read() + f"\nconsole.log(JSON.stringify({expr}));"
        r = subprocess.run([NODE, "--input-type=module"], input=code, capture_output=True, text=True, encoding="utf8", timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def test_defaults_and_bad_storage(self):
        base = {"dns": "right", "hue": "way", "size": "rate", "link": True, "pace": 1, "fun": False}
        got = self.js("[null, '', '{', '[]', '{\"dns\":\"x\",\"hue\":3,\"pace\":99,\"link\":\"no\"}'].map(read)")
        self.assertEqual(got, [base] * 5)

    def test_link_speeds_come_from_the_plan_by_device(self):
        nodes = "[{id:'a',link:{speed:2500,wifi:false}},{id:'b',link:{speed:866,wifi:true}},{id:'s',ip:'192.0.2.3',link:{speed:10000,wifi:false}},{id:'c',link:{}}]"
        people = "[{id:'a',ip:'192.0.2.10',link:1000},{id:'b',ip:'192.0.2.11',link:866},{id:'c',ip:'192.0.2.12',link:1000,wired:true}]"
        self.assertEqual(self.js(f"[...speeds({nodes}, {people})]"), [["192.0.2.10", 2500], ["192.0.2.3", 10000]])
        self.assertEqual(self.js("[...speeds(undefined, undefined)]"), [])

    def test_keeps_valid_choices(self):
        mine = {"dns": "mid", "hue": "verdict", "size": "same", "link": False, "pace": 0.5, "fun": True}
        self.assertEqual(self.js(f"read({json.dumps(json.dumps(mine))})"), mine)

    def test_hue_tells_directions_apart(self):
        rows = "[{s:'in'},{s:'out'},{s:'lan'},{s:'dns'},{s:'in',b:1},{s:'dns',b:1}]"
        self.assertEqual(self.js(f"{rows}.map(r => hue(r, 'way'))"), ["in", "out", "lan", "dns", "no", "no"])
        self.assertEqual(self.js(f"{rows}.map(r => hue(r, 'verdict'))"), ["ok", "ok", "ok", "dns", "no", "no"])

    def test_bulk_grows_and_stays_bounded(self):
        got = self.js("[0, .1, 1, 100, 1e4, 1e9, null, -4].map(v => bulk(v, 'rate'))")
        self.assertEqual(got[0], 0)
        self.assertEqual(got[:6], sorted(got[:6]))
        self.assertLess(got[1], got[2]); self.assertLess(got[2], got[3])
        self.assertEqual((max(got), got[6], got[7]), (1, 0, 0))
        self.assertEqual(self.js("[bulk(50, 'same'), bulk(1, 'count') < bulk(50, 'count')]"), [0, True])


if __name__ == "__main__":
    unittest.main()
