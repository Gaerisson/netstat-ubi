import json, re, shutil, subprocess, unittest
from pathlib import Path

NODE = shutil.which("node")
STATIC = Path(__file__).parent.parent / "app/static"

# Une horloge à la main : `go(ms)` fait passer le temps, `hid` dit si l'onglet est caché.
RIG = """
let hid=false,t=0,q=[],n=0; const said=[]; let dials=0;
const k=keeper({dial:()=>dials++,say:s=>said.push(s),hidden:()=>hid,later:(f,d)=>{q.push({id:++n,at:t+d,f});return n},drop:id=>{q=q.filter(x=>x.id!==id)},clock:()=>t});
const go=d=>{t+=d;const due=q.filter(x=>x.at<=t);q=q.filter(x=>x.at>t);due.forEach(x=>x.f())};
"""


@unittest.skipUnless(NODE, "node absent")
class Link(unittest.TestCase):
    def run_js(self, steps):
        code = (STATIC / "js/keeper.js").read_text(encoding="utf-8") + RIG + steps + "\nconsole.log(JSON.stringify([said,dials]));"
        r = subprocess.run([NODE, "--input-type=module"], input=code, capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(r.returncode, 0, r.stderr); return json.loads(r.stdout)

    def test_a_short_cut_never_shows_the_red_bar(self):
        self.assertEqual(self.run_js("k.start();k.up();k.down();go(2000);k.up();go(60000);"), [["on", "wait", "on"], 0])

    def test_a_real_cut_shows_it_after_a_moment(self):
        self.assertEqual(self.run_js("k.start();k.up();k.down();go(2000);k.down();go(4000);"), [["on", "wait", "off"], 0])

    def test_a_hidden_tab_says_nothing_and_redials_when_it_comes_back(self):
        self.assertEqual(self.run_js("k.start();k.up();hid=true;k.down();go(600000);hid=false;k.back();k.up();go(60000);"), [["on", "wait", "on"], 1])

    def test_red_bar_leaves_as_soon_as_the_tab_comes_back(self):
        self.assertEqual(self.run_js("k.start();k.down();go(9000);hid=true;k.back();hid=false;k.back();"), [["off", "wait"], 1])

    def test_a_server_still_down_ends_in_the_red_bar(self):
        self.assertEqual(self.run_js("k.start();k.up();hid=true;k.down();go(600000);hid=false;k.back();k.down();go(6000);"), [["on", "wait", "off"], 1])

    def test_a_long_absence_redials_even_when_nothing_was_said(self):
        """Après une mise en veille, la liaison peut être morte sans que le navigateur le sache."""
        self.assertEqual(self.run_js("k.start();k.up();hid=true;k.back();go(5000);hid=false;k.back();hid=true;k.back();go(120000);hid=false;k.back();"), [["on"], 1])

    def test_nothing_redials_once_stopped(self):
        self.assertEqual(self.run_js("k.start();k.up();k.down();k.stop();go(60000);k.back();"), [["on", "wait"], 0])


class Look(unittest.TestCase):
    def css(self):
        return "".join(re.sub(r"/\*.*?\*/", "", f.read_text(encoding="utf-8"), flags=re.S) for f in sorted((STATIC / "css").glob("*.css")))

    def test_settings_rows_do_not_wear_the_gauge(self):
        """La jauge de « Consommation » fait 10 px de haut : une ligne de réglage qui porte son nom est écrasée."""
        gauge = {c for c, body in re.findall(r"(?<![\w.\-\s>:)])\s*\.([\w-]+) \{([^}]*)\}", self.css()) if "height: 10px" in body and "overflow: hidden" in body}
        self.assertIn("rt", gauge)
        used = re.search(r'const row = \(t, \.\.\.k\) => h\("div\.row", h\("div\.([\w-]+)"', (STATIC / "js/pages/settings.js").read_text(encoding="utf-8"))[1]
        self.assertNotIn(used, gauge)

    def test_a_tall_picture_stays_in_its_box(self):
        rule = re.search(r"\.dev img \{([^}]*)\}", self.css())[1]
        self.assertIn("position: absolute", rule); self.assertIn("object-fit: contain", rule)

    def test_link_speeds_go_through_one_function(self):
        for f in (STATIC / "js").rglob("*.js"):
            if f.name != "i18n.js":
                self.assertNotRegex(f.read_text(encoding="utf-8"), r"num\([\w.?]+\)(\}| \+ \") Mbit/s", f.name)

    @unittest.skipUnless(NODE, "node absent")
    def test_ten_gigabits_reads_as_such(self):
        code = (STATIC / "js/i18n.js").read_text(encoding="utf-8") + "\nconsole.log(JSON.stringify([10000,2500,1000,100,0,null].map(speed)));"
        r = subprocess.run([NODE, "--input-type=module"], input=code, capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(r.returncode, 0, r.stderr); self.assertEqual(json.loads(r.stdout), ["10 Gb/s", "2,5 Gb/s", "1 Gb/s", "100 Mb/s", "", ""])


if __name__ == "__main__":
    unittest.main()
