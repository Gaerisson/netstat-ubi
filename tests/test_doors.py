"""Ports ouverts : nom, famille de couleur, ordre et recherche."""
import json, os, shutil, subprocess, sys, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from app.modules import checks

JS = os.path.join(ROOT, "app", "static", "js", "doors.js")
NODE = shutil.which("node")


@unittest.skipUnless(NODE, "node absent")
class Doors(unittest.TestCase):
    def js(self, expr):
        with open(JS, encoding="utf8") as f:
            code = f.read() + f"\nconsole.log(JSON.stringify({expr}));"
        r = subprocess.run([NODE, "--input-type=module"], input=code, capture_output=True, text=True, encoding="utf8", timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def test_port_written_with_its_usual_name(self):
        self.assertEqual(self.js("[port(443), port(51111), port(0), port(null)]"), ["HTTPS 443", "51111", "", ""])

    def test_a_known_port_gives_its_usual_protocol(self):
        self.assertEqual(self.js("[443, 51820, 53, 25565, 19132, 123, 51111].map(proto)"), ["tcp", "udp", "tcp_udp", "tcp", "udp", "udp", ""])

    def test_what_is_typed_in_the_form_proposes_a_name_and_a_protocol(self):
        got = self.js("['443', ' 51820 ', '80,443', '53, 443', '51111', '27015-27020', '', '99999', 'abc'].map(guess)")
        self.assertEqual(got[0], {"name": "HTTPS", "proto": "tcp"})
        self.assertEqual(got[1], {"name": "WireGuard", "proto": "udp"})
        self.assertEqual(got[2], {"name": "HTTP, HTTPS", "proto": "tcp"})
        self.assertEqual(got[3], {"name": "DNS, HTTPS", "proto": "tcp_udp"})      # l'un des deux a besoin de l'UDP
        self.assertEqual(got[4], None)
        self.assertEqual(got[5], {"name": "Steam", "proto": "tcp_udp"})
        self.assertEqual(got[6:], [None, None, None])

    def test_devices_are_grouped_by_port(self):
        got = self.js("group([{id: 'a', open: [443, 22], fresh: [22]}, {id: 'b', open: [443]}, {id: 'c', open: []}, {id: 'd', open: [51111, 443, 443]}])")
        self.assertEqual(got, [{"p": 443, "ids": ["a", "b", "d"], "fresh": []}, {"p": 22, "ids": ["a"], "fresh": ["a"]}, {"p": 51111, "ids": ["d"], "fresh": []}])

    def test_each_port_has_its_family(self):
        got = self.js("[80, 443, 22, 3389, 23, 445, 2049, 3306, 6379, 554, 32400, 1883, 8123, 51111].map(family)")
        self.assertEqual(got, ["web", "web", "admin", "admin", "admin", "files", "files", "base", "base", "media", "media", "other", "web", "other"])

    def test_every_probed_port_has_a_name(self):
        self.assertEqual(self.js(f"{json.dumps(list(checks.WIDE))}.filter(p => !NAMES[p])"), [])

    def test_sorted_by_family_then_number_without_doubles(self):
        self.assertEqual(self.js("order([554, 443, 445, 22, 80, 443, 3306, 1883])"), [80, 443, 22, 445, 3306, 554, 1883])
        self.assertEqual(self.js("[order(null), order(undefined), order([0, 'x', 70000, 22])]"), [[], [], [22]])

    def test_search_by_number_name_or_nothing(self):
        self.assertEqual(self.js("[has([22, 443], '22'), has([22, 443], 'ssh'), has([443], 'ssh'), has([2222], '22'), has(null, 'ssh'), has([22], '')]"),
                         [True, True, False, False, False, False])

    def test_only_plain_web_ports_get_a_link(self):
        got = self.js("[site('192.0.2.4', 80), site('192.0.2.4', 443), site('192.0.2.4', 8006), site('192.0.2.4', 8123), site('192.0.2.4', 22), site('', 80), site('fd00::4', 8080)]")
        self.assertEqual(got, ["http://192.0.2.4/", "https://192.0.2.4/", "https://192.0.2.4:8006/", "http://192.0.2.4:8123/", None, None, "http://[fd00::4]:8080/"])


if __name__ == "__main__":
    unittest.main()
