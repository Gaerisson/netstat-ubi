import json, shutil, subprocess, unittest
from pathlib import Path

NODE = shutil.which("node")
JS = Path(__file__).parent.parent / "app/static/js/wifi-audit.js"
SETUP = """
const r=(band,ch,x={})=>({band,ch,bw:band==='2.4'?20:80,pw:10,util:10,interf:5,retry:2,n:3,...x});
const a=(id,radios,x={})=>({id,name:id,up:true,update:false,link:1000,radios,...x});
const c=(id,sig,x={})=>({id,name:id,wired:false,on:true,sig,ap:'A',...x});
const ks=(aps,cl=[])=>audit(aps,cl).map(f=>[f.k,f.sev,f.dev||f.ap]);
"""


@unittest.skipUnless(NODE, "node absent")
class Audit(unittest.TestCase):
    def js(self, expr):
        code = JS.read_text(encoding="utf-8") + SETUP + f"console.log(JSON.stringify({expr}));"
        r = subprocess.run([NODE, "--input-type=module"], input=code, capture_output=True, text=True, encoding="utf-8", timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr); return json.loads(r.stdout)

    def test_healthy_network_says_nothing(self):
        self.assertEqual(self.js("ks([a('A',[r('2.4',1),r('5',36)]),a('B',[r('2.4',6),r('5',100)])],[c('x',-60)])"), [])

    def test_24ghz_channels_that_overlap(self):
        self.assertEqual(self.js("ks([a('A',[r('2.4',3)])])"), [["channel", "warn", "A"]])
        self.assertEqual(self.js("ks([a('A',[r('2.4',6,{bw:40})])])"), [["width", "warn", "A"]])

    def test_two_access_points_on_the_same_channel(self):
        self.assertEqual(self.js("audit([a('A',[r('2.4',6)]),a('B',[r('2.4',6)]),a('C',[r('2.4',1)])],[]).map(f=>[f.k,f.band,f.ch,f.with])"), [["same", "2.4", 6, ["A", "B"]]])

    def test_5ghz_wide_channels_share_their_block(self):
        self.assertEqual(self.js("audit([a('A',[r('5',36)]),a('B',[r('5',44)])],[]).map(f=>[f.k,f.with])"), [["same", ["A", "B"]]])
        self.assertEqual(self.js("ks([a('A',[r('5',36,{bw:20})]),a('B',[r('5',44,{bw:20})])])"), [])

    def test_6ghz_blocks_are_not_5ghz_blocks(self):
        self.assertEqual(self.js("[span('6',37,160),span('5',44,80),span('5',149,80),span('2.4',6,20),span('5',null,80)]"), [[33, 61], [36, 48], [149, 161], [4, 8], None])

    def test_measured_trouble(self):
        self.assertEqual(self.js("ks([a('A',[r('5',36,{util:75,interf:45,retry:18})])])"), [["busy", "warn", "A"], ["interf", "warn", "A"], ["retry", "warn", "A"]])
        self.assertEqual(self.js("ks([a('A',[r('5',36,{util:92})])])"), [["busy", "bad", "A"]])
        self.assertEqual(self.js("ks([a('A',[r('5',36,{util:null,interf:null,retry:null})])])"), [])

    def test_loud_24ghz_only_when_there_is_another_access_point(self):
        self.assertEqual(self.js("ks([a('A',[r('2.4',1,{pw:23})])])"), [])
        self.assertEqual(self.js("ks([a('A',[r('2.4',1,{pw:23})]),a('B',[r('2.4',6)])])"), [["power", "info", "A"]])

    def test_offline_access_point_reports_only_that_and_comes_first(self):
        self.assertEqual(self.js("ks([a('A',[r('2.4',3)]),a('B',[r('2.4',3)],{up:false,update:true})])"), [["down", "bad", "B"], ["channel", "warn", "A"]])

    def test_slow_cable_and_update(self):
        self.assertEqual(self.js("ks([a('A',[],{link:100,update:true})])"), [["cable", "warn", "A"], ["update", "info", "A"]])
        self.assertEqual(self.js("ks([a('A',[],{link:null})])"), [])

    def test_weak_devices(self):
        self.assertEqual(self.js("ks([],[c('far',-81),c('ok',-70),c('gone',-90,{on:false}),c('wire',-90,{wired:true}),c('none',null),c('hid',-90,{hidden:true})])"), [["weak", "warn", "far"]])

    def test_every_finding_has_a_text(self):
        """Un constat sans phrase ferait tomber toute la page Wi-Fi."""
        import re
        page = (JS.parent / "pages/wifi.js").read_text(encoding="utf8")
        said = set(re.findall(r"^  (\w+): f =>", page, re.M))
        self.assertEqual(set(re.findall(r'add\("(\w+)"', JS.read_text(encoding="utf8"))) - said, set())
        self.assertGreater(len(said), 8)


if __name__ == "__main__":
    unittest.main()
