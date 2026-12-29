"""Générateur de commandes de perte et de latence simulées : pur, limité dans le temps, sans rien d'injectable."""
import json, pathlib, shutil, subprocess, unittest

NODE = shutil.which("node")
FILE = pathlib.Path(__file__).parent.parent / "app/static/js/netem.js"


def js(expr):
    r = subprocess.run([NODE, "--input-type=module"], input=FILE.read_text("utf-8") + f"\nconsole.log(JSON.stringify({expr}));", capture_output=True, text=True, encoding="utf-8", timeout=20)
    if r.returncode:
        raise AssertionError(r.stderr[-600:])
    return json.loads(r.stdout)


@unittest.skipUnless(NODE, "node absent")
class Netem(unittest.TestCase):
    def test_the_link_of_a_proxmox_guest(self):
        self.assertEqual(js('[card({kind: "lxc", id: 102}), card({kind: "qemu", id: 100}), card(null)]'), ["veth102i0", "tap100i0", ""])

    def test_start_plans_its_own_end(self):
        c = js('netem({dev: "tap100i0", delay: 80, jitter: 20, loss: 2, rate: 10, secs: 120})')
        self.assertEqual(c["error"], "")
        self.assertIn("tc qdisc add dev tap100i0 root netem delay 80ms 20ms loss 2% rate 10mbit", c["start"])
        self.assertIn("sleep 120", c["start"])
        self.assertIn("tc qdisc del dev tap100i0 root netem", c["start"])
        # le retrait est programmé avant la dégradation : une coupure de la session ne la laisse pas en place
        self.assertLess(c["start"].index("sleep 120"), c["start"].index("qdisc add"))
        self.assertEqual(c["stop"], "tc qdisc del dev tap100i0 root netem")

    def test_only_what_is_asked_is_written(self):
        self.assertTrue(js('netem({dev: "eth0", loss: 5, secs: 60})')["start"].endswith("netem loss 5%"))
        self.assertTrue(js('netem({dev: "eth0", delay: 50, secs: 60})')["start"].endswith("netem delay 50ms"))

    def test_bad_values_are_refused(self):
        for o, field in (('{dev: "eth0; reboot", loss: 1, secs: 60}', "dev"), ('{dev: "", loss: 1, secs: 60}', "dev"), ('{dev: "-x", loss: 1, secs: 60}', "dev"), ('{dev: "a".repeat(16), loss: 1, secs: 60}', "dev"),
                         ('{dev: "eth0", secs: 60}', "empty"), ('{dev: "eth0", loss: 101, secs: 60}', "loss"), ('{dev: "eth0", loss: "1;id", secs: 60}', "loss"), ('{dev: "eth0", delay: 5001, secs: 60}', "delay"),
                         ('{dev: "eth0", delay: 10, jitter: 20, secs: 60}', "jitter"), ('{dev: "eth0", rate: -1, secs: 60}', "rate"), ('{dev: "eth0", loss: 1, secs: 4000}', "secs"), ('{dev: "eth0", loss: 1}', "secs")):
            with self.subTest(o):
                c = js(f"netem({o})")
                self.assertEqual((c["error"], c["start"]), (field, ""))


if __name__ == "__main__":
    unittest.main()
