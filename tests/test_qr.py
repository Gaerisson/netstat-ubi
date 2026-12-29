"""QR code du Wi-Fi : comparé module par module à une bibliothèque de référence (segno), dont voici les empreintes."""
import hashlib, json, os, shutil, subprocess, unittest

JS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app", "static", "js", "qr.js")
NODE = shutil.which("node")
# segno ajoute un octet nul de trop quand les données finissent sur un octet entier (contraire à ISO 18004, 7.4.10) :
# empreintes prises avec ce seul point corrigé.
# niveau M, octets UTF-8 : longueur du texte → [version, empreinte], masque 3
SIZES = {"5": [1, "08f9168bf5bbfd04"], "14": [1, "b19af91a3b675227"], "15": [2, "c29ab8e36af944d7"], "42": [3, "2b4620576d2ce071"], "62": [4, "46d66ed746cec722"], "84": [5, "85377274817ad96a"], "106": [6, "07874e24c899164d"], "122": [7, "9436f0ac1737721f"], "152": [8, "11c7007a55d22c96"], "180": [9, "3941f904e82bc39d"], "213": [10, "f7df273d649c8268"]}
MASKS = ["83ddf3167cc8581f", "8093f7c3d3db8291", "b327eb1fad62a67c", "0c2285524cfda718", "6fcd539a5299d192", "d081b151c3890f30", "975aab08f2964b37", "c0a844d9deee294b"]


@unittest.skipUnless(NODE, "node absent")
class Qr(unittest.TestCase):
    def run_js(self, expr):
        with open(JS, encoding="utf8") as f:
            code = f.read() + f"\nconsole.log(JSON.stringify({expr}));"
        r = subprocess.run([NODE, "--input-type=module"], input=code, capture_output=True, text=True, encoding="utf8", timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def mark(self, rows):
        return hashlib.sha256("\n".join("".join(map(str, r)) for r in rows).encode()).hexdigest()[:16]

    def test_every_size(self):
        got = self.run_js("[" + ",".join(f"qr('a'.repeat({n}), 3)" for n in SIZES) + "]")
        self.assertEqual({n: [(len(m) - 17) // 4, self.mark(m)] for n, m in zip(SIZES, got)}, SIZES)

    def test_every_mask_and_accents(self):
        got = self.run_js("[0,1,2,3,4,5,6,7].map(m => qr('WIFI:T:WPA;S:Café;P:essai-1234;;', m))")
        self.assertEqual([self.mark(m) for m in got], MASKS)

    def test_picks_a_mask_alone(self):
        self.assertIn(self.mark(self.run_js("qr('WIFI:T:WPA;S:Café;P:essai-1234;;')")), MASKS)

    def test_too_long(self):
        self.assertIsNone(self.run_js("qr('a'.repeat(214))"))

    def test_wifi_text(self):
        self.assertEqual(self.run_js("wifiText({ssid: 'Maison', pass: 'essai-1234'})"), "WIFI:T:WPA;S:Maison;P:essai-1234;;")
        self.assertEqual(self.run_js("wifiText({ssid: 'Invités', open: true, pass: 'reste'})"), "WIFI:T:nopass;S:Invités;;")
        self.assertEqual(self.run_js("wifiText({ssid: 'a', pass: 'essai-1234', hidden: true})"), "WIFI:T:WPA;S:a;P:essai-1234;H:true;;")

    def test_special_characters_are_escaped(self):
        self.assertEqual(self.run_js(r"""wifiText({ssid: 'a;b', pass: 'x\\y,z:"1'})"""), r'WIFI:T:WPA;S:a\;b;P:x\\y\,z\:\"1;;')

    def test_wrong_entries(self):
        self.assertEqual(self.run_js("[check({ssid: '', pass: 'essai-1234'}), check({ssid: 'é'.repeat(17), pass: 'essai-1234'}), check({ssid: 'a', pass: 'court'}),"
                                     " check({ssid: 'a', pass: 'x'.repeat(64)}), check({ssid: 'a', pass: 'f'.repeat(64)}), check({ssid: 'a', open: true}), check({ssid: 'a', pass: 'essai-1234'})]"),
                         ["ssid", "long", "short", "short", "", "", ""])
