"""Grille des adresses : calcul pur, essayé avec Node s'il est présent."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest

SRC = os.path.join(os.path.dirname(__file__), "..", "app", "static", "js", "cells.js")
NODE = shutil.which("node")
NET = {"subnet": "192.0.2.0/25", "gw": "192.0.2.1", "on": True, "start": "192.0.2.100", "stop": "192.0.2.120",
       "ranges": [{"id": "srv", "from": "192.0.2.10", "to": "192.0.2.19"}, {"id": "cam", "from": "192.0.2.20", "to": "192.0.2.29"}],
       "rows": [{"mac": "a", "name": "NAS", "ip": "192.0.2.10", "fixed": "192.0.2.10", "online": True, "plan": {"st": "ok"}},
                {"mac": "b", "name": "Imprimante", "ip": "192.0.2.21", "fixed": "", "online": True, "plan": {"st": "out"}},
                {"mac": "c", "name": "Veille", "ip": "", "fixed": "192.0.2.12", "online": False, "plan": {"st": "ok"}},
                {"mac": "d", "name": "Ailleurs", "ip": "198.51.100.7", "fixed": "", "online": True, "plan": None}]}


@unittest.skipUnless(NODE, "Node absent")
class Cells(unittest.TestCase):
    def grid(self, **over):
        with tempfile.TemporaryDirectory() as d:
            shutil.copy(SRC, os.path.join(d, "c.mjs"))
            with open(os.path.join(d, "run.mjs"), "w", encoding="utf-8") as f:
                f.write('import { grid } from "./c.mjs"; process.stdout.write(JSON.stringify(grid(' + json.dumps({**NET, **over}) + ')));')
            r = subprocess.run([NODE, "run.mjs"], cwd=d, capture_output=True, text=True, encoding="utf-8", timeout=30)
        self.assertEqual(r.stderr, "")
        return json.loads(r.stdout)

    def at(self, g, ip):
        return next(c for b in g["blocks"] for c in b["cells"] if c["ip"] == ip)

    def test_one_cell_per_address(self):
        g = self.grid()
        self.assertEqual([len(b["cells"]) for b in g["blocks"]], [128])
        self.assertEqual([self.at(g, "192.0.2." + x)["st"] for x in ("0", "1", "10", "21", "12", "50", "127")], ["net", "gw", "fixed", "lease", "fixed", "free", "net"])

    def test_zone_presence_and_plan(self):
        g = self.grid()
        self.assertEqual([self.at(g, "192.0.2." + x)["zone"] for x in ("9", "10", "19", "20", "30")], [-1, 0, 0, 1, -1])
        self.assertEqual([self.at(g, "192.0.2." + x)["on"] for x in ("10", "12")], [True, False])
        self.assertEqual((self.at(g, "192.0.2.21")["out"], self.at(g, "192.0.2.10")["out"]), (True, False))
        self.assertEqual([self.at(g, "192.0.2." + x)["auto"] for x in ("99", "100", "120", "121")], [False, True, True, False])
        self.assertFalse(any(c["auto"] for b in self.grid(on=False)["blocks"] for c in b["cells"]))      # DHCP éteint

    def test_address_outside_the_network_is_counted_not_drawn(self):
        self.assertEqual([r["name"] for r in self.grid()["off"]], ["Ailleurs"])

    def test_moved_device_takes_both_addresses(self):
        row = {"mac": "a", "name": "NAS", "ip": "192.0.2.40", "fixed": "192.0.2.10", "online": True, "plan": None}
        g = self.grid(rows=[row])
        self.assertEqual([(c["st"], c["on"]) for c in (self.at(g, "192.0.2.10"), self.at(g, "192.0.2.40"))], [("fixed", False), ("lease", True)])

    def test_two_devices_on_one_address(self):
        rows = [{"mac": m, "name": m, "ip": "192.0.2.40", "fixed": "", "online": True, "plan": None} for m in "ab"]
        self.assertEqual([r["mac"] for r in self.at(self.grid(rows=rows), "192.0.2.40")["who"]], ["a", "b"])

    def test_large_network_only_shows_useful_blocks(self):
        rows = [{"mac": "a", "name": "A", "ip": "10.0.9.5", "fixed": "", "online": True, "plan": None}]
        g = self.grid(subnet="10.0.0.0/16", gw="10.0.0.1", start="10.0.4.1", stop="10.0.200.254", ranges=[], rows=rows)
        self.assertEqual(([b["from"] for b in g["blocks"]], g["more"]), (["10.0.0.0", "10.0.9.0"], 254))
        self.assertTrue(all(len(b["cells"]) == 256 for b in g["blocks"]))
        many = [{**rows[0], "mac": str(i), "ip": f"10.0.{i}.5"} for i in range(40)]
        self.assertEqual(len(self.grid(subnet="10.0.0.0/8", gw="10.0.0.1", ranges=[], rows=many)["blocks"]), 8)

    def test_subnet_written_with_host_bits_or_unreadable(self):
        self.assertEqual(self.grid(subnet="192.0.2.1/25")["blocks"][0]["from"], "192.0.2.0")
        for bad in ("", None, "192.0.2.0", "x/24", "192.0.2.0/99", "192.0.2.999/24"):
            self.assertEqual(self.grid(subnet=bad)["blocks"], [], bad)
        self.assertEqual([c["st"] for c in self.grid(subnet="192.0.2.0/31", gw="192.0.2.1", ranges=[], rows=[])["blocks"][0]["cells"]], ["free", "gw"])


if __name__ == "__main__":
    unittest.main()
