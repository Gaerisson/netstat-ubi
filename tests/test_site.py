import json, os, shutil, subprocess, unittest

JS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app", "static", "js", "site.js")
NODE = shutil.which("node")


@unittest.skipUnless(NODE, "node absent")
class Site(unittest.TestCase):
    """Un nom vu dans le trafic n'est cliquable que s'il désigne vraiment un site."""

    def urls(self, *a):
        with open(JS, encoding="utf8") as f:
            code = f.read() + f"\nconsole.log(JSON.stringify({json.dumps(a)}.map(x => site(...[x].flat()))));"
        r = subprocess.run([NODE, "--input-type=module"], input=code, capture_output=True, text=True, encoding="utf8", timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def test_names(self):
        self.assertEqual(self.urls("www.Example.org", "example.org.", "*.example.org", ["nas.example.org", "http"], "xn--bcher-kva.example"),
                         ["https://www.example.org/", "https://example.org/", "https://example.org/", "http://nas.example.org/", "https://xn--bcher-kva.example/"])

    def test_not_a_site(self):
        bad = ["", None, "192.0.2.1", "2001:db8::1", "imprimante", "1.2.0.192.in-addr.arpa", "_dns-sd._udp.example.org", "a b.example.org", "example.org/x", "example.org:81",
               "user@example.org", "javascript:alert(1).example.org", "<b>.example.org", "a..example.org", "-a.example.org", "a" * 64 + ".example.org", ".".join(["abcdefg"] * 40)]
        self.assertEqual(self.urls(*bad), [""] * len(bad))


if __name__ == "__main__":
    unittest.main()
