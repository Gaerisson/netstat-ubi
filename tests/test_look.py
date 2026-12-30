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
        self.assertEqual(self.js(f"read({json.dumps(json.dumps(mine))})"), {**mine, "fun": False})      # le mode Fun se relance à chaque visite

    def test_country_totals_leave_undecided_traces_out(self):
        rows = "[{cc:'US',redir:1},{cc:'FR',redir:1},{cc:'US',redir:1,b:1},{cc:'US'}]"
        self.assertEqual(self.js(f"{rows}.map(r => counted(r, null))"), [False, False, True, True])
        self.assertEqual(self.js(f"{rows}.map(r => counted(r, {{allow:true,countries:['FR']}}))"), [False, True, True, True])

    def test_only_real_outages_are_down(self):
        self.assertEqual(self.js("['ok','maintenance','minor','major','critical',null].map(state => down({state}))"), [False, False, False, True, True, False])

    def test_hue_tells_directions_apart(self):
        rows = "[{s:'in'},{s:'out'},{s:'lan'},{s:'dns'},{s:'in',b:1},{s:'dns',b:1}]"
        self.assertEqual(self.js(f"{rows}.map(r => hue(r, 'way'))"), ["in", "out", "lan", "dns", "no", "no"])
        self.assertEqual(self.js(f"{rows}.map(r => hue(r, 'verdict'))"), ["ok", "ok", "ok", "dns", "no", "no"])

    def test_port_forward_trace_is_neither_allowed_nor_blocked(self):
        rows = "[{s:'in',k:'fw',redir:1},{s:'in',k:'fw',redir:1,b:1},{s:'in',k:'fw'},{s:'dns',k:'dns',redir:1}]"
        self.assertEqual(self.js(f"{rows}.map(traced)"), [True, False, False, False])
        self.assertEqual(self.js(f"{rows}.map(r => hue(r, 'way'))"), ["warn", "no", "in", "dns"])
        self.assertEqual(self.js(f"{rows}.map(r => hue(r, 'verdict'))"), ["warn", "no", "ok", "dns"])

    def test_country_restriction_hints_at_blocked_traces(self):
        far = lambda cc, geo, more="redir:1": self.js(f"abroad({{s:'in',k:'fw',cc:'{cc}',{more}}}, {json.dumps(geo)})")
        only = {"allow": True, "countries": ["FR", "BE"]}
        self.assertEqual([far(c, only) for c in ("FR", "US", "")], [False, True, False])
        self.assertEqual([far(c, {"allow": False, "countries": ["US"]}) for c in ("FR", "US")], [False, True])
        self.assertEqual([far("US", None), far("US", only, "b:1,redir:1"), far("US", only, "redir:0")], [False, False, False])

    def test_bulk_grows_and_stays_bounded(self):
        got = self.js("[0, .1, 1, 100, 1e4, 1e9, null, -4].map(v => bulk(v, 'rate'))")
        self.assertEqual(got[0], 0)
        self.assertEqual(got[:6], sorted(got[:6]))
        self.assertLess(got[1], got[2]); self.assertLess(got[2], got[3])
        self.assertEqual((max(got), got[6], got[7]), (1, 0, 0))
        self.assertEqual(self.js("[bulk(50, 'same'), bulk(1, 'count') < bulk(50, 'count')]"), [0, True])

    def test_a_trend_needs_enough_points_to_mean_something(self):
        self.assertEqual(self.js("[[], [80, 82], [80, 80, 80, 80, 80, 80], [80, 81, 80, 82, 83]].map(trend)"), [False, False, False, True])


if __name__ == "__main__":
    unittest.main()
