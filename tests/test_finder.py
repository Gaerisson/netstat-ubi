"""Recherche de la barre du haut et résumé de l'outil en cours."""
import json, os, shutil, subprocess, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
JS = os.path.join(ROOT, "app", "static", "js", "finder.js")
NODE = shutil.which("node")
PAGES = "[{name:'Réseau',href:'/#/network'},{name:'Mon réseau Wi-Fi',href:'/#/wifi'},{name:'Alertes',href:'/#/alerts'}]"
DEVS = "[{id:'AA:BB',ip:'10.0.0.50',name:'Télé salon',on:true},{id:'CC:DD',ip:'10.0.0.5',name:'Box',on:false},{id:'EE:FF',ip:'10.0.0.7',name:'',on:true}]"


@unittest.skipUnless(NODE, "node absent")
class Finder(unittest.TestCase):
    def js(self, expr):
        with open(JS, encoding="utf8") as f:
            code = f.read() + f"\nconst en = (a, b) => b; console.log(JSON.stringify({expr}));"
        r = subprocess.run([NODE, "--input-type=module"], input=code, capture_output=True, text=True, encoding="utf8", timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def names(self, q):
        return self.js(f"find({json.dumps(q)}, {PAGES}, {DEVS}, en).map(x => [x.kind, x.name])")

    def test_nothing_typed_gives_nothing(self):
        self.assertEqual(self.names("  "), [])

    def test_accents_and_case_do_not_matter_and_a_name_that_starts_so_comes_first(self):
        self.assertEqual(self.names("RESEAU"), [["page", "Réseau"], ["page", "Mon réseau Wi-Fi"]])
        self.assertEqual(self.names("salon tele"), [["device", "Télé salon"]])

    def test_the_exact_address_comes_first_with_what_can_be_done(self):
        got = self.names("10.0.0.5")
        self.assertEqual(got[:2], [["device", "Box"], ["device", "Télé salon"]])
        self.assertEqual([x for x in got if x[0] == "act"], [["act", "See its connections"], ["act", "Ping"], ["act", "Route"]])

    def test_a_device_without_a_name_shows_its_address(self):
        self.assertEqual(self.names("ee:ff"), [["device", "10.0.0.7"]])

    def test_a_site_can_be_pinged(self):
        self.assertEqual(self.js(f"find(' example.com ', {PAGES}, {DEVS}, en)[1].tool"), {"kind": "ping", "target": "example.com"})

    def test_half_an_address_is_not_a_place_to_ping(self):
        self.assertEqual(self.names("192.168"), [])

    def test_a_ping_says_how_many_were_lost(self):
        self.assertEqual(self.js("summary({kind:'ping',on:true,rows:[{n:41,ms:2,lost:3}]}, en)"), "41 tries, 3 unanswered")
        self.assertEqual(self.js("summary({kind:'ping',on:false,rows:[{n:41,ms:2,lost:3}],sum:{sent:41,got:38}}, en)"), "41 tries, 3 unanswered")
        self.assertEqual(self.js("summary({kind:'ping',on:true,rows:[]}, en)"), "Waiting for the first answer")

    def test_other_tools_say_where_they_are(self):
        self.assertEqual(self.js("[{on:true},{stopped:true},{}].map(r => summary({kind:'trace', ...r}, en))"), ["Running…", "Stopped", "Finished"])


if __name__ == "__main__":
    unittest.main()
