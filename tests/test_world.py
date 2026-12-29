"""Carte du monde : chaque nouvelle connexion part une fois, même quand elle arrive avec de nouveaux totaux."""
import json, os, re, shutil, subprocess, unittest

JS = os.environ.get("WIDGETS_JS") or os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app", "static", "js", "widgets.js")
NODE = shutil.which("node")


@unittest.skipUnless(NODE, "node absent")
class World(unittest.TestCase):
    def shots(self, steps):
        """Rejoue le vrai corps de draw() du widget avec un état factice ; renvoie [tirs, listes redessinées]."""
        with open(JS, encoding="utf8") as f:
            body = re.search(r"m\.stop\(\); \}, draw\(\) \{\n(.*?)\n    \} \};", f.read(), re.S).group(1)
        code = f"""let seen = [], fired = 0, listed = 0; const bar = null, S = {{ panels: 0, status: 0, net: 0, fresh: [] }};
const m = {{ rows() {{ fired += S.fresh.length; }} }}, list = () => listed++, lists = () => {{}};
const draw = () => {{ {body} }};
for (const step of {json.dumps(steps)}) {{ Object.assign(S, step); if (step.fresh) S.fresh = [...step.fresh]; draw(); }}
console.log(JSON.stringify([fired, listed]));"""
        r = subprocess.run([NODE, "--input-type=module"], input=code, capture_output=True, text=True, encoding="utf8", timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def test_rows_arriving_with_new_totals_are_fired(self):
        self.assertEqual(self.shots([{"panels": 1, "fresh": [1, 2]}, {"panels": 2, "fresh": [3]}]), [3, 2])

    def test_same_rows_are_fired_once(self):
        self.assertEqual(self.shots([{"panels": 1, "fresh": [1, 2]}, {"status": 5}, {"net": 2}]), [2, 2])

    def test_rows_alone_do_not_rebuild_the_list(self):
        self.assertEqual(self.shots([{"panels": 1, "fresh": []}, {"fresh": [1]}]), [1, 1])


if __name__ == "__main__":
    unittest.main()
