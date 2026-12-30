"""Disposition de la page Topologie : calcul pur, essayé avec Node s'il est présent."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest

SRC = os.path.join(os.path.dirname(__file__), "..", "app", "static", "js", "tree.js")
NODE = shutil.which("node")


def node(id, k, p, **x):
    return {"id": id, "k": k, "p": p, "port": None, "name": id, "sure": True, "up": True, "link": {}, **x}


def net(*more):
    return [node("net", "net", None), node("wan:WAN", "wan", "net"), node("wan:WAN2", "wan", "net"), node("gw", "gw", "wan:WAN"),
            node("sw", "sw", "gw"), node("ap", "ap", "sw"), node("pc", "dev", "sw"), node("tv", "dev", "ap"), *more]


@unittest.skipUnless(NODE, "Node absent")
class Tree(unittest.TestCase):
    def lay(self, nodes, closed=(), hidden=False, leaf=None):
        with tempfile.TemporaryDirectory() as d:
            shutil.copy(SRC, os.path.join(d, "tree.mjs"))
            with open(os.path.join(d, "run.mjs"), "w", encoding="utf-8") as f:
                f.write('import { layout } from "./tree.mjs"; const [n, c, h, l] = JSON.parse(process.argv[2]);'
                        'process.stdout.write(JSON.stringify((r => [r.nodes.map(({ kids, ...x }) => x), r.stages])(layout(n, new Set(c), h, l || undefined))));')
            r = subprocess.run([NODE, "run.mjs", json.dumps([nodes, list(closed), hidden, leaf])], cwd=d, capture_output=True, text=True, encoding="utf-8", timeout=30)
        self.assertEqual(r.stderr, "")
        nodes, self.stages = json.loads(r.stdout)
        return {x["id"]: x for x in nodes}

    def apart(self, n):
        l = list(n.values())
        for i, a in enumerate(l):
            for b in l[i + 1:]:
                self.assertFalse(abs(a["x"] - b["x"]) < (a["w"] + b["w"]) / 2 and a["y"] < b["y"] + b["h"] and b["y"] < a["y"] + a["h"], (a["id"], b["id"]))

    def test_wider_leaves_do_not_overlap(self):
        n = self.lay(net(*[node(f"d{i}", "dev", "ap") for i in range(23)], *[node(f"e{i}", "dev", "sw") for i in range(9)]), leaf=[250, 38])
        self.assertEqual((n["d0"]["w"], n["d0"]["h"], n["sw"]["w"]), (250, 38, 196)); self.apart(n)

    def test_top_down_without_overlap(self):
        n = self.lay(net(*[node(f"d{i}", "dev", "ap") for i in range(23)], *[node(f"e{i}", "dev", "sw") for i in range(9)]))
        self.assertEqual(n["net"]["x"], 0)
        self.assertTrue(n["net"]["y"] < n["wan:WAN"]["y"] == n["wan:WAN2"]["y"] < n["gw"]["y"] < n["sw"]["y"] < n["ap"]["y"])
        self.assertEqual(len(n), 40)
        self.apart(n)

    def test_one_row_per_stage(self):
        n = self.lay(net(node("sw2", "sw", "sw"), node("ap2", "ap", "gw"), node("ap3", "ap", "sw2"), node("cam", "dev", "gw"), node("nas", "dev", "sw2"), node("lost", "dev", None)))
        self.assertTrue(n["gw"]["y"] < n["sw"]["y"] < n["sw2"]["y"] < n["ap"]["y"])
        self.assertEqual({n[i]["y"] for i in ("ap", "ap2", "ap3")}, {n["ap"]["y"]})
        self.assertEqual({n[i]["y"] for i in ("cam", "nas", "pc", "tv", "lost")}, {n["tv"]["y"]})
        self.assertGreater(n["tv"]["y"], n["ap"]["y"]); self.apart(n)
        self.assertEqual([s["k"] for s in self.stages], ["net", "wan", "gw", "sw", "ap", "dev"])
        for a, b in zip(self.stages, self.stages[1:]): self.assertEqual(a["y"] + a["h"], b["y"])
        for i, k in (("sw", 3), ("sw2", 3), ("ap3", 4), ("nas", 5)):
            self.assertTrue(self.stages[k]["y"] <= n[i]["y"] and n[i]["y"] + n[i]["h"] <= self.stages[k]["y"] + self.stages[k]["h"], i)

    def test_a_stage_nobody_uses_takes_no_room(self):
        n = self.lay([node("gw", "gw", None), node("sw", "sw", "gw"), node("pc", "dev", "sw")])
        self.assertEqual([s["k"] for s in self.stages], ["gw", "sw", "dev"])
        self.assertEqual(n["pc"]["y"] - n["sw"]["y"], n["sw"]["y"] - n["gw"]["y"])

    def test_odd_chains_stay_apart(self):
        n = self.lay(net(node("mesh", "ap", "ap"), node("box", "guess", "ap"), node("x", "dev", "box"), node("y", "dev", "mesh"),
                         node("host", "dev", "sw"), node("vm", "dev", "host"), node("vsw", "sw", "host2"), node("host2", "dev", "sw"), node("z", "dev", "vsw")))
        self.assertGreater(n["mesh"]["y"], n["ap"]["y"]); self.assertGreater(n["vm"]["y"], n["host"]["y"]); self.assertGreater(n["vsw"]["y"], n["host2"]["y"])
        self.assertEqual(n["x"]["y"], n["host"]["y"]); self.apart(n)

    def test_devices_follow_the_real_port_or_the_band(self):
        n = self.lay([node("sw", "sw", None), *[node(f"p{p}", "dev", "sw", port=p) for p in (10, 2, None, 1)], node("ap", "ap", "sw"),
                      *[node(i, "dev", "ap", link={"wifi": True, "band": b}) for i, b in (("a", "2.4"), ("b", "5"), ("c", "6"), ("d", "5"))]])
        self.assertEqual(sorted((i for i in n if i[0] == "p"), key=lambda i: n[i]["y"]), ["p1", "p2", "p10", "pNone"])
        self.assertEqual(sorted("abcd", key=lambda i: n[i]["y"]), ["c", "b", "d", "a"])

    def test_fold_counts_what_it_hides(self):
        n = self.lay(net(), ["sw"])
        self.assertNotIn("ap", n)
        self.assertNotIn("tv", n)
        self.assertEqual(n["sw"]["inside"], 3)

    def test_hidden_gives_children_to_ancestor(self):
        l = net()
        l[4]["hidden"] = True
        n = self.lay(l)
        self.assertNotIn("sw", n)
        self.assertEqual((n["ap"]["up1"], n["pc"]["up1"]), ("gw", "gw"))
        self.assertIn("sw", self.lay(l, (), True))

    def test_moved_node_takes_its_branch(self):
        a, l = self.lay(net()), net()
        l[4].update(x=900, y=700)
        b = self.lay(l)
        self.assertEqual((b["sw"]["x"], b["sw"]["y"]), (900, 700))
        self.assertEqual(b["tv"]["x"] - a["tv"]["x"], 900 - a["sw"]["x"])
        self.assertEqual(b["gw"]["x"], a["gw"]["x"])

    def test_group(self):
        l = net(*[node(f"c{i}", "dev", "sw", group="Caméras") for i in range(3)])
        n = self.lay(l)
        g = n["g:sw:Caméras"]
        self.assertEqual((g["k"], n["c0"]["up1"]), ("grp", "g:sw:Caméras"))
        n = self.lay(l, ["g:sw:Caméras"])
        self.assertNotIn("c0", n)
        self.assertEqual(n["g:sw:Caméras"]["inside"], 3)

    def test_odd_input(self):
        self.assertEqual(self.lay([]), {})
        n = self.lay([node("a", "sw", "b"), node("b", "sw", "a"), node("c", "dev", "gone")])
        self.assertEqual(set(n), {"a", "b", "c"})
