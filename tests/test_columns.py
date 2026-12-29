import json, shutil, subprocess, unittest
from pathlib import Path

NODE = shutil.which("node")
JS = Path(__file__).parent.parent / "app/static/js/columns.js"


@unittest.skipUnless(NODE, "node absent")
class Columns(unittest.TestCase):
    def run_js(self, expr):
        code = JS.read_text(encoding="utf-8") + f"\nconst K=['t','v','src','dst'];console.log(JSON.stringify({expr}));"
        r = subprocess.run([NODE, "--input-type=module"], input=code, capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(r.returncode, 0, r.stderr); return json.loads(r.stdout)

    def test_default_order_is_not_stored(self):
        self.assertEqual(self.run_js("[parse('',K).map(c=>c.k).join(), dump(parse('',K),K)]"), ["t,v,src,dst", ""])

    def test_order_width_and_hidden_come_back(self):
        self.assertEqual(self.run_js("dump(parse('dst:220,-v,t,src',K),K)"), "dst:220,-v,t,src")

    def test_unknown_and_repeated_are_dropped_new_ones_added_in_place(self):
        self.assertEqual(self.run_js("parse('dst,old:99,t,t,src',K).map(c=>c.k)"), ["dst", "t", "v", "src"])
        self.assertEqual(self.run_js("parse('dst,src',K).map(c=>c.k)"), ["t", "v", "dst", "src"])

    def test_width_is_bounded(self):
        self.assertEqual(self.run_js("parse('t:2,v:9999,src:abc',K).map(c=>c.w)"), [48, 900, 0, 0])

    def test_move(self):
        self.assertEqual(self.run_js("[move(parse('',K),'t',2),move(parse('',K),'dst',0),move(parse('',K),'v',99),move(parse('',K),'nope',0)].map(l=>l.map(c=>c.k).join())"),
                         ["v,src,t,dst", "dst,t,v,src", "t,src,dst,v", "t,v,src,dst"])

    def test_step_skips_hidden_neighbours(self):
        self.assertEqual(self.run_js("[step(parse('t,-v,src,dst',K),'t',1),step(parse('t,-v,src,dst',K),'src',-1),step(parse('',K),'t',-1)].map(l=>l.map(c=>c.k).join())"),
                         ["v,src,t,dst", "src,t,v,dst", "t,v,src,dst"])

    def test_the_last_visible_one_cannot_be_hidden(self):
        self.assertEqual(self.run_js("dump(show(parse('-t,-v,-src,dst',K),'dst',false),K)"), "-t,-v,-src,dst")
        self.assertEqual(self.run_js("parse('-t,-v,-src,-dst',K).some(c=>!c.off)"), True)
