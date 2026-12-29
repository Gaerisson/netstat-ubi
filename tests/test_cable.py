"""Vitesse d'un lien et contenu du fichier exporté : calcul pur, essayé avec Node s'il est présent."""
import json, os, shutil, subprocess, unittest

JS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app", "static", "js", "cable.js")
NODE = shutil.which("node")


@unittest.skipUnless(NODE, "node absent")
class Cable(unittest.TestCase):
    def run_js(self, expr):
        with open(JS, encoding="utf8") as f:
            code = f.read() + f"\nconsole.log(JSON.stringify({expr}));"
        r = subprocess.run([NODE, "--input-type=module"], input=code, capture_output=True, text=True, encoding="utf8", timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def test_bands(self):
        self.assertEqual(self.run_js("[null, 0, 100, 1000, 2500, 5000, 10000, 25000].map(band)"), [0, 0, 1, 2, 3, 3, 4, 4])

    def test_a_faster_link_is_always_thicker(self):
        w = self.run_js("[100, 1000, 2500, 10000].map(v => thick(v))")
        self.assertEqual(w, sorted(set(w)))

    def test_record(self):
        nodes = [{"id": "gw", "k": "gw", "name": "Passerelle", "p": "wan:WAN", "up": True, "sure": True, "how": "unifi", "link": {}, "ports": [{"i": 1}], "x": 4},
                 {"id": "tv", "k": "dev", "name": "Télé", "p": "gw", "port": 3, "up": True, "sure": False, "how": "port", "link": {"speed": 1000, "wifi": False, "net": "Objets", "vlan": 20, "poe": 4.2, "err": 0}}]
        r = self.run_js(f"record({json.dumps(nodes)}, [{{id: 'l1', a: 'gw', b: 'tv', label: 'secours', how: 'manual'}}], id => id === 'tv' ? {{ip: '192.0.2.9', token: 'x'}} : null, 1700000000000)")
        self.assertEqual((r["format"], r["made"]), ("netstat-ubi/topology/1", "2023-11-14T22:13:20.000Z"))
        self.assertEqual(r["nodes"][1], {"id": "tv", "kind": "dev", "name": "Télé", "parent": "gw", "port": 3, "online": True, "certain": False, "from": "port", "ip": "192.0.2.9",
                                         "link": {"mbps": 1000, "wifi": False, "network": "Objets", "vlan": 20, "poe_w": 4.2, "errors": 0}})
        self.assertEqual(r["nodes"][0], {"id": "gw", "kind": "gw", "name": "Passerelle", "parent": "wan:WAN", "online": True, "certain": True, "from": "unifi", "link": {}})
        self.assertEqual(r["links"], [{"a": "gw", "b": "tv", "label": "secours", "from": "manual"}])

    def test_file_name(self):
        self.assertEqual(self.run_js("file('svg', new Date(2026, 0, 5, 9, 7).getTime())"), "topologie-2026-01-05-0907.svg")


if __name__ == "__main__":
    unittest.main()
