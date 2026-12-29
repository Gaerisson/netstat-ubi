"""Une icône mal nommée s'affiche sans erreur sous la forme « info » : seul un test le voit."""
import re
import unittest
from pathlib import Path

JS = Path(__file__).parents[1] / "app" / "static" / "js"


class TestIcons(unittest.TestCase):
    def test_every_icon_asked_by_the_pages_exists(self):
        known = set()
        for f in JS.rglob("*.js"):
            text = f.read_text(encoding="utf-8")
            known |= set(re.findall(r"\bP\.([a-z0-9]+) = ", text))
            for block in re.findall(r"(?:export const P = |Object\.assign\(P, )\{(.*?)\n\}", text, re.S):
                known |= set(re.findall(r'["\']?([a-z][a-z0-9-]*)["\']?\s*:\s*["\'`]', block))
        self.assertIn("lock", known)
        asked = {(n, f.name) for f in JS.rglob("*.js") for n in re.findall(r'\bicon\("([a-z0-9-]+)"', f.read_text(encoding="utf-8")) if not n.endswith("-")}
        self.assertEqual([x for x in sorted(asked) if x[0] not in known], [])
