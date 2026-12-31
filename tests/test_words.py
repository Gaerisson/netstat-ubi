import os, re, unittest

ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app")


def read(*p):
    with open(os.path.join(ROOT, *p), encoding="utf8") as f:
        return f.read()


def keys(text, start, end):
    part = text.split(start, 1)[1].split(end, 1)[0]
    return {a or b for a, b in re.findall(r'(?:^|[{,]\s*)(?:"([^"\n]+)"|([a-z_]+)):', part, re.M)}


class Words(unittest.TestCase):
    """Un code envoyé par le serveur sans phrase à l'écran s'afficherait tel quel."""

    def setUp(self):
        self.js, self.back = read("static", "js", "actions.js"), read("rules.py") + read("gate.py") + read("actions.py") + read("deny.py")

    def test_every_refusal_has_a_sentence(self):
        known = keys(read("static", "js", "i18n.js"), "export const fault", "})[c]")
        self.assertEqual(set(re.findall(r'Refus\("([a-z-]+)"', self.back)) - known, set())

    def test_every_action_has_a_title_and_a_button(self):
        kinds = set(re.findall(r'"([a-z.]+)": "_', self.back.split("KINDS = {", 1)[1].split("}", 1)[0]))
        self.assertIn("rule.add", kinds)
        for name in ("KIND", "GO", "ICON"):
            self.assertEqual(kinds - keys(self.js, f"const {name} = ", "};"), set(), name)

    def test_every_warning_has_a_sentence(self):
        said = set(re.findall(r'\["([a-z-]+)", ', read("rules.py") + read("deny.py")))
        self.assertLessEqual({"country-blocked", "deny-auto"}, said)
        self.assertEqual(said - keys(self.js, "const WARN = ", "};"), set())


if __name__ == "__main__":
    unittest.main()
