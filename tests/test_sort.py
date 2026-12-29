"""Tri des tableaux : l'ordre des valeurs, sans page."""
import json
import pathlib
import shutil
import subprocess
import unittest

FILE = pathlib.Path(__file__).parent.parent / "app/static/js/order.js"
NODE = shutil.which("node")


@unittest.skipUnless(NODE, "node absent")
class Order(unittest.TestCase):
    def order(self, values, down=False):
        out = subprocess.run([NODE, "--input-type=module"], input=FILE.read_text("utf-8") + f"\nconsole.log(JSON.stringify(order({json.dumps(values)}, {json.dumps(down)})));",
                             capture_output=True, text=True, encoding="utf-8", timeout=20)
        if out.returncode:
            raise AssertionError(out.stderr[-400:])
        return [values[i] for i in json.loads(out.stdout)]

    def test_addresses_are_not_words(self):
        self.assertEqual(self.order(["192.0.2.100", "192.0.2.9", "198.51.100.1", "192.0.2.20"]), ["192.0.2.9", "192.0.2.20", "192.0.2.100", "198.51.100.1"])

    def test_numbers(self):
        self.assertEqual(self.order(["10", "9", "-1", "2.5"]), ["-1", "2.5", "9", "10"])
        self.assertEqual(self.order(["10", "9", "2.5"], True), ["10", "9", "2.5"])

    def test_words_ignore_case_and_accents(self):
        self.assertEqual(self.order(["zoé", "Été", "ampoule 10", "Ampoule 2"]), ["Ampoule 2", "ampoule 10", "Été", "zoé"])

    def test_empty_cells_stay_last_both_ways(self):
        self.assertEqual(self.order(["–", "b", "", "a"]), ["a", "b", "–", ""])
        self.assertEqual(self.order(["–", "b", "", "a"], True), ["b", "a", "–", ""])

    def test_equal_values_keep_their_place(self):
        self.assertEqual(self.order(["b", "a", "B", "A"], True), ["b", "B", "a", "A"])
