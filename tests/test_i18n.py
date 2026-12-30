"""Accords au pluriel des textes, essayés avec Node s'il est présent."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest

SRC = os.path.join(os.path.dirname(__file__), "..", "app", "static", "js", "i18n.js")
NODE = shutil.which("node")


@unittest.skipUnless(NODE, "Node absent")
class Plural(unittest.TestCase):
    def test_plural(self):
        cases = [("1 appareil(s) sur 24 h", True, "1 appareil sur 24 h"),
                 ("0 appareil(s)", True, "0 appareil"), ("0 device(s)", False, "0 devices"),
                 ("1 page(s) d'état illisible(s)", True, "1 page d'état illisible"),
                 ("Canal 6 : 3 réseau(x) voisin(s)", True, "Canal 6 : 3 réseaux voisins"),
                 ("2 borne(s), 1 appareil(s)", True, "2 bornes, 1 appareil"),
                 ("1\u202f234 essai(s)", True, "1\u202f234 essais"), ("1,234 attempt(s)", False, "1,234 attempts"),
                 ("Durée (s)", True, "Durée (s)"), ("Domaine(s)", True, "Domaine(s)")]
        with tempfile.TemporaryDirectory() as d:
            shutil.copy(SRC, os.path.join(d, "i.mjs"))
            with open(os.path.join(d, "run.mjs"), "w", encoding="utf-8") as f:
                f.write('import { plural } from "./i.mjs"; process.stdout.write(JSON.stringify('
                        + json.dumps([c[:2] for c in cases]) + '.map(c => plural(...c))));')
            r = subprocess.run([NODE, "run.mjs"], cwd=d, capture_output=True, text=True, encoding="utf-8", timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr[-300:])
        self.assertEqual(json.loads(r.stdout), [c[2] for c in cases])


if __name__ == "__main__":
    unittest.main()
