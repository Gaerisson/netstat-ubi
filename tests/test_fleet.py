"""PC et serveurs : ce qui mérite un regard, filtres et courbe d'une heure."""
import json, os, shutil, subprocess, sys, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

JS = os.path.join(ROOT, "app", "static", "js", "fleet.js")
NODE = shutil.which("node")


@unittest.skipUnless(NODE, "node absent")
class Fleet(unittest.TestCase):
    def js(self, expr):
        with open(JS, encoding="utf8") as f:
            code = f.read() + f"\nconsole.log(JSON.stringify({expr}));"
        r = subprocess.run([NODE, "--input-type=module"], input=code, capture_output=True, text=True, encoding="utf8", timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def test_watch(self):
        self.assertEqual(self.js('watch({os:"Windows 11", cpu:.2, mem:4, maxmem:10, disks:[{name:"C:",used:50,total:100}], failed:[]})'), [])
        self.assertEqual(self.js('watch({os:"Debian", cpu:.95, mem:9.5, maxmem:10, disks:[{name:"/",used:93,total:100},{name:"/x",used:1,total:0}], temp:88, reboot:true, failed:["cron.service"]})'),
                         ["cpu", "mem", "disk", "temp", "reboot", "failed"])
        self.assertEqual(self.js("watch({quiet:true, disks:[]})"), ["off"])
        self.assertEqual(self.js("watch({quiet:true, asleep:true})"), [], "une machine Proxmox arrêtée exprès n'est pas une panne")

    def test_windows_services_are_only_information(self):
        """Windows arrête de lui-même des services automatiques : ce n'est pas une panne."""
        self.assertEqual(self.js('watch({os:"Windows Server 2022", failed:["Google Update"]})'), [])

    def test_system(self):
        self.assertEqual(self.js('["Microsoft Windows 11","Debian GNU/Linux 13","l26","win11",""].map(os => system({os}))'), ["windows", "linux", "linux", "windows", ""])
        self.assertEqual(self.js('[system({kernel:"6.8"}), system({from:["windows_exporter"]}), system({from:["Proxmox"]})]'), ["linux", "windows", ""])

    def test_pick(self):
        rows = '[{name:"Nas",o:{os:"Debian",quiet:true}},{name:"Atelier",ip:"10.0.0.5",o:{os:"Windows 11",reboot:true}},{name:"Bureau",o:{os:"Windows 10"}}]'
        self.assertEqual(self.js(f'pick({rows},"","").map(r=>r.name)'), ["Atelier", "Nas", "Bureau"])
        self.assertEqual(self.js(f'pick({rows},"","windows").map(r=>r.name)'), ["Atelier", "Bureau"])
        self.assertEqual(self.js(f'pick({rows},"","watch").map(r=>r.name)'), ["Atelier", "Nas"])
        self.assertEqual(self.js(f'pick({rows},"","off").map(r=>r.name)'), ["Nas"])
        self.assertEqual(self.js(f'pick({rows},"10.0.0","").map(r=>r.name)'), ["Atelier"])
        self.assertEqual(self.js(f'pick({rows},"DEBIAN","").map(r=>r.name)'), ["Nas"])

    def test_curve(self):
        """Une heure de large, coupée quand les lectures manquent."""
        self.assertEqual(self.js("curve([[3600,.5],[5400,1],[7200,0]], 1, 7200, 1)"), "M0 11M50 2M100 20")
        self.assertEqual(self.js("curve([[7160,.5],[7180,null],[7200,.5]], 1, 7200, 1)"), "M98.9 11M100 11")
        self.assertEqual(self.js("curve([[7180,.5],[7200,.5]], 1, 7200, 1)"), "M99.4 11L100 11")
        self.assertEqual(self.js("curve([], 1, 7200, 1)"), "")
        self.assertEqual(self.js("curve([[7180,5],[7200,5]], 1, 7200, 0)"), "M99.4 20L100 20", "échelle nulle : ligne au sol")


if __name__ == "__main__":
    unittest.main()
