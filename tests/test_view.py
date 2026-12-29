"""Cartes : grossissement à la molette sans retenir la page, et appareils masqués ou muets absents partout."""
import json, os, pathlib, shutil, subprocess, unittest

DIR = pathlib.Path(__file__).resolve().parent.parent / "app" / "static" / "js"
NODE = shutil.which("node")


def node(code):
    r = subprocess.run([NODE, "--input-type=module"], input=code, capture_output=True, text=True, encoding="utf8", timeout=20)
    if r.returncode:
        raise AssertionError(r.stderr)
    return json.loads(r.stdout)


@unittest.skipUnless(NODE, "node absent")
class View(unittest.TestCase):
    def js(self, body):
        return node((DIR / "view.js").read_text("utf8") + f"\nconsole.log(JSON.stringify((() => {{ {body} }})()));")

    def test_zoom_keeps_the_point_under_the_pointer(self):
        self.assertEqual(self.js("""const v = scale({ z: 1, x: 0, y: 0 }, 2, 100, 50, 400, 200), p = under(v, 100, 50);
            const w = scale(v, 1.5, 300, 120, 400, 200), a = under(v, 300, 120), b = under(w, 300, 120);
            return [v.z, p, Math.hypot(a[0] - b[0], a[1] - b[1]) < 1e-9];"""), [2, [100, 50], True])

    def test_zoom_is_bounded_and_comes_back_whole(self):
        self.assertEqual(self.js("""let v = { z: 1, x: 0, y: 0 }; for (let i = 0; i < 40; i++) v = scale(v, 1.5, 10, 10, 400, 200, 4); const top = v.z;
            for (let i = 0; i < 40; i++) v = scale(v, .5, 390, 190, 400, 200, 4); return [top, v];"""), [4, {"z": 1, "x": 0, "y": 0}])

    def test_the_map_never_leaves_its_frame(self):
        self.assertEqual(self.js("return [slide({ z: 2, x: 0, y: 0 }, 900, 900, 400, 200), slide({ z: 2, x: 0, y: 0 }, -9000, -9000, 400, 200)];"),
                         [{"z": 2, "x": 0, "y": 0}, {"z": 2, "x": -400, "y": -200}])

    def test_wheel(self):
        # (évènement, déjà grossie, ms depuis le défilement de la page, ms depuis le dernier cran pris) -> prise, retenue ou laissée à la page
        cases = [({"deltaY": -100}, False, 9999, 9999, "zoom"),                     # vers l'avant : grossit
                 ({"deltaY": 100}, False, 9999, 9999, ""),                          # vue entière, vers l'arrière : la page défile
                 ({"deltaY": 100}, True, 9999, 9999, "zoom"),                       # carte grossie : réduit
                 ({"deltaY": -100}, False, 100, 9999, ""),                          # la page défilait déjà : la carte passe sous le pointeur
                 ({"deltaY": 100}, False, 9999, 100, "hold"),                       # on vient de tout réduire : la page ne part pas d'un coup
                 ({"deltaY": 100, "ctrlKey": True}, False, 100, 9999, "zoom")]
        got = self.js(f"return {json.dumps([c[:4] for c in cases])}.map(c => wheel(...c));")
        self.assertEqual(got, [c[4] for c in cases])

    def test_wheel_step_is_bounded_for_every_unit(self):
        a, b, c = self.js("return [factor({ deltaY: -100, deltaMode: 0 }), factor({ deltaY: -3, deltaMode: 1 }), factor({ deltaY: -90000, deltaMode: 0 })];")
        self.assertTrue(1.05 < a < 2 and 1.05 < b < 2 and c < 3, (a, b, c))


@unittest.skipUnless(NODE, "node absent")
class Muted(unittest.TestCase):
    def js(self, body):
        return node(f"""globalThis.localStorage = {{}}; globalThis.document = {{ documentElement: {{}}, addEventListener() {{}} }}; globalThis.addEventListener = () => {{}};
const {{ S, muted, veiled, match }} = await import({json.dumps((DIR / 'state.js').as_uri())});
S.byIp = new Map([["10.0.0.1", {{ ip: "10.0.0.1" }}], ["10.0.0.2", {{ ip: "10.0.0.2", hidden: true }}], ["10.0.0.3", {{ ip: "10.0.0.3", quiet: true }}]]);
const r = (src, b = 0) => ({{ src, dst: "1.1.1.1", b, s: "out" }});
console.log(JSON.stringify((() => {{ {body} }})())); process.exit(0);""")

    def test_hidden_and_quiet_devices_are_muted_unless_asked_for(self):
        self.assertEqual(self.js("""return [muted(r("10.0.0.1")), muted(r("10.0.0.2")), muted(r("10.0.0.3")), muted({ src: "1.1.1.1", dst: "10.0.0.2" }), muted(r("10.0.0.2"), "10.0.0.2")];"""),
                         [False, True, True, True, False])

    def test_table_says_how_many_lines_it_hides(self):
        self.assertEqual(self.js("""const l = [r("10.0.0.1", 1), r("10.0.0.2", 1), r("10.0.0.3", 1), r("10.0.0.3", 0)];
            return [veiled(l, {}), veiled(l, { b: 1 }), veiled(l, { hidden: 1 }), veiled(l, { dev: "10.0.0.2" })];"""), [[3, 2], [2, 2], [0, 0], [0, 0]])


if __name__ == "__main__":
    unittest.main()
