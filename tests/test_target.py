import json, os, shutil, subprocess, unittest

JS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app", "static", "js", "target.js")
NODE = shutil.which("node")


@unittest.skipUnless(NODE, "node absent")
class Target(unittest.TestCase):
    """Ce qu'on propose de bloquer ou d'autoriser à partir d'une ligne ou d'un constat."""

    def run_js(self, expr):
        with open(JS, encoding="utf8") as f:
            code = f.read() + f"\nconsole.log(JSON.stringify({expr}));"
        r = subprocess.run([NODE, "--input-type=module"], input=code, capture_output=True, text=True, encoding="utf8", timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def of(self, **r):
        return self.run_js(f"targets({json.dumps(r)}, {{ app: a => ({{ yt: 'YouTube' }})[a] || a }})")

    def test_outbound(self):
        x = self.of(k="fw", s="out", b=0, src="192.168.9.20", sp=51000, dst="203.0.113.7", p=443, pr="TCP", dom="www.example.org", cc="DE", a="yt")
        self.assertEqual((x["way"], x["device"], x["proto"], x["action"]), ("out", "192.168.9.20", "tcp", "block"))
        self.assertEqual(x["values"], {"ip": "203.0.113.7", "domain": "www.example.org", "app": "YouTube", "country": "DE", "port": "443"})

    def test_device_known_outside_private_ranges(self):
        r = {"k": "fw", "s": "out", "b": 0, "src": "192.0.2.23", "dst": "203.0.113.7", "p": 443, "pr": "TCP"}
        self.assertEqual(self.of(**r)["device"], "")
        self.assertEqual(self.run_js(f"targets({json.dumps(r)}, {{ known: x => x === '192.0.2.23' }})")["device"], "192.0.2.23")

    def test_inbound_targets_the_remote_side(self):
        x = self.of(k="fw", s="in", b=1, src="198.51.100.9", sp=40000, dst="192.168.9.5", p=22, pr="TCP", cc="NL", dom="", a="")
        self.assertEqual((x["way"], x["device"], x["action"]), ("in", "192.168.9.5", "allow"))
        self.assertEqual(x["values"], {"ip": "198.51.100.9", "country": "NL", "port": "22"})

    def test_between_devices(self):
        x = self.of(k="fw", s="lan", b=0, src="192.168.9.20", dst="192.168.10.4", p=445, pr="TCP")
        self.assertEqual((x["way"], x["device"], x["values"]), ("out", "192.168.9.20", {"ip": "192.168.10.4", "port": "445"}))

    def test_dns(self):
        x = self.of(k="dns", s="", b=0, src="192.168.9.20", dst="", p=0, pr="A", dom="ads.example.org.")
        self.assertEqual((x["way"], x["device"], x["proto"], x["values"]), ("out", "192.168.9.20", "", {"domain": "ads.example.org"}))

    def test_what_a_rule_cannot_carry_is_left_out(self):
        self.assertEqual(self.of(k="fw", s="out", b=0, src="2001:db8::5", dst="2001:db8::9", p=0, pr="ICMP", dom="imprimante", cc="?"), {})
        self.assertEqual(self.of(k="dns", s="", b=0, src="", dst="", p=0, dom="_dns-sd._udp.example.org"), {})
        x = self.of(k="fw", s="in", b=1, src="198.51.100.9", dst="203.0.113.1", p=0, pr="ICMP", cc="", wan=1)
        self.assertEqual(x["values"], {"ip": "198.51.100.9"})

    def test_a_public_target_is_not_a_device(self):
        x = self.of(k="fw", s="in", b=1, src="198.51.100.9", dst="203.0.113.1", p=22, pr="TCP", cc="NL")
        self.assertEqual(x["device"], "")

    def test_findings(self):
        f = lambda **r: self.run_js(f"remedy({json.dumps(r)}, {json.dumps({'198.51.100.9': {'cc': 'NL'}})})")
        x = f(kind="scan", src="198.51.100.9", data={"ports": [22, 80], "open": [80], "way": "in"})
        self.assertEqual((x["action"], x["way"], x["device"], x["what"], x["values"]), ("block", "in", "", "ip", {"ip": "198.51.100.9", "country": "NL"}))
        x = f(kind="risky", src="192.168.9.20", data={"dst": "203.0.113.7", "port": 23, "dom": "", "cc": "DE"})
        self.assertEqual((x["way"], x["device"], x["what"], x["values"]), ("out", "192.168.9.20", "ip", {"ip": "203.0.113.7", "country": "DE", "port": "23"}))
        x = f(kind="inner", src="192.168.9.20", data={"port": 445, "way": "out"})
        self.assertEqual((x["way"], x["device"], x["what"], x["values"]), ("out", "192.168.9.20", "port", {"port": "445"}))
        x = f(kind="ips", src="198.51.100.9", data={"dst": "192.168.9.5", "port": 80, "blocked": 0})
        self.assertEqual((x["way"], x["what"]), ("in", "ip"))
        x = f(kind="ips", src="192.168.9.20", data={"dst": "203.0.113.7", "port": 80, "blocked": 0})
        self.assertEqual((x["way"], x["device"], x["values"]["ip"]), ("out", "192.168.9.20", "203.0.113.7"))
        self.assertIsNone(f(kind="inner", src="192.168.9.20", data={"port": 445, "way": "lan"}))      # une règle vers Internet n'y changerait rien
        x = self.run_js("remedy({kind: 'inner', src: '192.0.2.23', data: {port: 445, way: 'out'}}, {}, x => x === '192.0.2.23')")
        self.assertEqual((x["way"], x["device"]), ("out", "192.0.2.23"))      # réseau local en adresses publiques : la liste des appareils tranche
        self.assertIsNone(f(kind="flood", src="", data={"value": 900}))
        self.assertIsNone(f(kind="inner", src="192.168.9.20", data={"dst": "192.168.9.5", "way": "lan", "ports": [1, 2]}))
        self.assertIsNone(f(kind="ips", src="198.51.100.9", data={"dst": "192.168.9.5", "port": 80, "blocked": 1}))

    def test_suspect_devices(self):
        f = lambda kind, **d: self.run_js(f"remedy({json.dumps({'kind': kind, 'src': '192.168.9.20', 'data': d})})")
        x = f("c2", name="45.66.77.88", dst="45.66.77.88", dom="", port=443)
        self.assertEqual((x["what"], x["values"]["ip"], x["device"], x["way"]), ("ip", "45.66.77.88", "192.168.9.20", "out"))
        for kind, d in (("malware", {"name": "evil.example", "dst": "", "dom": "evil.example"}), ("beacon", {"name": "evil.example", "dst": "evil.example", "port": 443})):
            with self.subTest(kind=kind): x = f(kind, **d); self.assertEqual((x["what"], x["values"]), ("domain", {"domain": "evil.example"}))
        self.assertEqual(f("beacon", dst="45.66.77.88", port=443)["values"]["ip"], "45.66.77.88")
        x = f("spam", dst="45.66.77.88", port=25); self.assertEqual((x["what"], x["values"]), ("port", {"port": "25"}))
        self.assertIsNone(f("dga", count=80, doms=["a.example"])); self.assertIsNone(f("exfil", value=12, usual=1)); self.assertIsNone(f("malware", dom="evil.example", blocked=True))
