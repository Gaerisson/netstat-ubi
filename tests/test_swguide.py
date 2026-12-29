"""Ajout guidé d'un switch : motifs d'échec, manques et marche à suivre. Calcul pur, essayé avec Node s'il est présent."""
import json, os, shutil, subprocess, unittest

JS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app", "static", "js", "swguide.js")
NODE = shutil.which("node")


@unittest.skipUnless(NODE, "node absent")
class Guide(unittest.TestCase):
    def run_js(self, expr):
        with open(JS, encoding="utf8") as f:
            code = f.read() + f"\nconsole.log(JSON.stringify({expr}));"
        r = subprocess.run([NODE, "--input-type=module"], input=code, capture_output=True, text=True, encoding="utf8", timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def test_silence_depends_on_the_version(self):
        self.assertEqual(self.run_js("[why('silent', '3'), why('timeout', '2c')]"), [["on", "address", "limit"], ["on", "community", "address", "limit"]])

    def test_a_web_page_has_its_own_advice(self):
        self.assertEqual(self.run_js("['silent', 'unreachable', 'auth', 'parse', 'missing', 'http:404'].map(c => why(c, 'web'))"),
                         [["page", "address", "busy"], ["page", "address", "busy"], ["webpass", "webuser"], ["model"], [], ["model"]])

    def test_a_web_page_only_gives_the_ports(self):
        self.assertEqual(self.run_js("gives({ports: 5, fdb: 0, neigh: 0, poe: false}, 'web')"), [{"k": "ports", "n": 5}])

    def test_refused_password(self):
        self.assertEqual(self.run_js("why('auth', '3')"), ["user", "proto", "level"])

    def test_no_advice_for_an_unrelated_error(self):
        self.assertEqual(self.run_js("[why('missing', '3'), why('secret', '2c')]"), [[], []])

    def test_everything_given(self):
        self.assertEqual(self.run_js("gives({ports: 16, fdb: 9, neigh: 2, poe: true})"),
                         [{"k": "ports", "n": 16}, {"k": "fdb", "n": 9}, {"k": "neigh", "n": 2}, {"k": "poe", "n": 1}])

    def test_missing_items_are_zero(self):
        self.assertEqual([x["k"] for x in self.run_js("gives({ports: 8, fdb: 0, neigh: 0, poe: false}).filter(x => !x.n)")], ["fdb", "neigh", "poe"])

    def test_family_from_the_brand_found(self):
        self.assertEqual(self.run_js("['Netgear', 'TP-Link', 'MikroTik', 'Zyxel', 'Cisco', 'Arista', '', undefined].map(family)"),
                         ["netgear", "tplink", "mikrotik", "zyxel", "cisco", "", "", ""])

    def test_a_model_without_snmp_is_never_guessed(self):
        self.assertEqual(self.run_js("FAMILIES.filter(f => f.none).map(f => f.id)"), ["netgear-plus", "tplink-easy"])
        self.assertNotIn("netgear-plus", self.run_js("['Netgear', 'NETGEAR'].map(family)"))


if __name__ == "__main__":
    unittest.main()
